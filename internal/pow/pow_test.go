// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package pow

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/token"
)

func TestSolveAndCheck(t *testing.T) {
	p := New(token.New("s"))
	ch := p.Issue("gate", "0000000001", 12)
	n := Solve(ch)
	if !p.Check("gate", "0000000001", ch, n) {
		t.Fatal("a solved challenge must verify")
	}
	if p.Check("gate", "0000000002", ch, n) {
		t.Error("a solution must not transfer to another session")
	}
	if p.Check("escape", "0000000001", ch, n) {
		t.Error("a solution must not transfer to another purpose")
	}
	if p.Check("gate", "0000000001", ch, "not-a-solution") {
		t.Error("a wrong nonce must fail")
	}
}

func TestClientCannotLowerDifficulty(t *testing.T) {
	p := New(token.New("s"))
	hard := p.Issue("gate", "0000000001", 30)
	easy := p.Issue("gate", "0000000001", 1)
	// Reusing the signature of the hard challenge with the easy payload fails.
	forged := "0000000001:1" + hard[len("0000000001:30"):]
	if p.Check("gate", "0000000001", forged, Solve(easy)) {
		t.Fatal("forged difficulty accepted")
	}
}

func TestReplayProtectionAndMarkUsed(t *testing.T) {
	p := New(token.New("secret-key-for-pow"))
	now := time.Unix(1760000000, 0)
	p.SetClock(func() time.Time { return now })

	ch := p.Issue("gate", "0000000001", 8)
	ch2 := p.Issue("gate", "0000000001", 8)
	if ch == ch2 {
		t.Fatal("two issued challenges in the same second must be unique")
	}

	// Wrong nonce must not burn the challenge.
	if p.Check("gate", "0000000001", ch, "wrong") {
		t.Fatal("wrong nonce accepted")
	}
	n := Solve(ch)
	if !p.Check("gate", "0000000001", ch, n) {
		t.Fatal("valid solution rejected after prior wrong guess")
	}
	// Replaying the exact solved challenge must fail!
	if p.Check("gate", "0000000001", ch, n) {
		t.Fatal("replayed challenge accepted")
	}

	// MarkUsed direct contract: empty rejected, first true, second false, expires after 15m.
	if p.MarkUsed("") {
		t.Fatal("empty challenge must return false")
	}
	if !p.MarkUsed("manual-ch-1") {
		t.Fatal("first MarkUsed returned false")
	}
	if p.MarkUsed("manual-ch-1") {
		t.Fatal("duplicate MarkUsed returned true")
	}
	now = now.Add(UsedChallengeTTL + time.Second)
	if !p.MarkUsed("manual-ch-1") {
		t.Fatal("expired entry should be accepted again after TTL")
	}

	// Concurrent verification of the same solved challenge: exactly 1 wins.
	ch3 := p.Issue("gate", "0000000099", 8)
	n3 := Solve(ch3)
	var wins int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p.Check("gate", "0000000099", ch3, n3) {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("expected exactly 1 concurrent win, got %d", wins)
	}
}

func TestMarkUsedBoundedCap(t *testing.T) {
	p := New(token.New("secret-key-for-pow"))
	for i := 0; i < MaxUsedChallenges+500; i++ {
		if !p.MarkUsed(fmt.Sprintf("ch-%d", i)) {
			t.Fatalf("fresh challenge %d rejected", i)
		}
	}
	p.mu.Lock()
	n := len(p.used)
	p.mu.Unlock()
	if n > MaxUsedChallenges {
		t.Fatalf("used cache grew to %d, exceeds cap %d", n, MaxUsedChallenges)
	}
}

func TestWhiteLabelPageZeroInlineScriptAndPOST(t *testing.T) {
	p := New(token.New("secret-key-for-pow"))
	ch := p.Issue("gate", "0000000001", 12)

	htmlBytes := PageWithOptions(ch, "/checkout?item=42", "Acme Bank <VN>", "REF-7741", "/_sec")
	doc := string(htmlBytes)

	// Zero inline <script>: every <script> tag must have a src attribute and empty body.
	scriptRE := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	matches := scriptRE.FindAllStringSubmatch(doc, -1)
	if len(matches) != 1 {
		t.Fatalf("expected exactly 1 external <script> tag, found %d", len(matches))
	}
	attrs, body := matches[0][1], strings.TrimSpace(matches[0][2])
	if !strings.Contains(attrs, `src="/_sec/pow.js"`) || !strings.Contains(attrs, "defer") {
		t.Fatalf("expected external deferred script /_sec/pow.js, got attrs %q", attrs)
	}
	if body != "" {
		t.Fatalf("inline script content forbidden, got %q", body)
	}

	// Must use POST form submission, data-* attributes, SVG shield, dark mode, reduced motion, noscript, ref ID, escaped brand.
	required := []string{
		`<svg `,
		`Acme Bank &lt;VN&gt;`,
		`REF-7741`,
		`role="progressbar"`,
		`prefers-color-scheme:dark`,
		`prefers-reduced-motion:reduce`,
		`<noscript>`,
		`data-challenge="` + ch + `"`,
		`data-difficulty="12"`,
		`data-verify="/_sec/pow"`,
		`data-return="/checkout?item=42"`,
		`data-worker="/_sec/pow-worker.js"`,
		`<form id="pv-form" method="post" action="/_sec/pow"`,
		`name="c"`,
		`name="n"`,
		`name="r"`,
	}
	for _, want := range required {
		if !strings.Contains(doc, want) {
			t.Errorf("PageWithOptions missing %q", want)
		}
	}

	// Empty brandName falls back to generic "Security Verification".
	generic := string(PageWithOptions(ch, "/", "", "", ""))
	if !strings.Contains(generic, "Security Verification") {
		t.Fatal("empty brandName must default to Security Verification")
	}
	if !strings.Contains(generic, `src="/__mt/pow.js"`) {
		t.Fatal("empty internalPrefix must default to /__mt")
	}

	// Backward-compatible Page(challenge, difficulty, verifyPath, returnTo, locale) works in Vietnamese too.
	viDoc := Page(ch, 14, "/__mt/pow", "/san-pham", "vi")
	if !strings.Contains(viDoc, `lang="vi"`) || !strings.Contains(viDoc, "Đang xác minh trình duyệt") {
		t.Fatal("Vietnamese locale page missing expected content")
	}
	if !strings.Contains(viDoc, `method="post"`) || !strings.Contains(viDoc, `src="/__mt/pow.js"`) {
		t.Fatal("backward-compatible Page must use POST form and external script")
	}
}

func TestClientAndWorkerJS(t *testing.T) {
	client := string(ClientJS())
	worker := string(WorkerJS())

	for _, want := range []string{"new Worker(", "data-challenge", "data-return", "data-worker", `form.submit()`, `f.method="POST"`, `crypto.subtle`} {
		if !strings.Contains(client, want) {
			t.Errorf("ClientJS missing %q", want)
		}
	}
	for _, want := range []string{"self.onmessage", `crypto.subtle.digest("SHA-256"`, "sha256Pure", "self.postMessage", `type:"done"`, `type:"progress"`} {
		if !strings.Contains(worker, want) {
			t.Errorf("WorkerJS missing %q", want)
		}
	}
}

func TestStrictOPSECNoVendorStrings(t *testing.T) {
	p := New(token.New("secret-key-for-pow"))
	ch := p.Issue("gate", "0000000001", 12)

	surfaces := map[string]string{
		"Page_en":         Page(ch, 12, "/__mt/pow", "/", "en"),
		"Page_vi":         Page(ch, 12, "/__mt/pow", "/", "vi"),
		"PageWithOptions": string(PageWithOptions(ch, "/", "", "", "/_verify")),
		"ClientJS":        string(ClientJS()),
		"WorkerJS":        string(WorkerJS()),
	}
	forbidden := []string{"mazetrix", "misecx", "phuongna", "metran", "mê trận"}
	for name, content := range surfaces {
		low := strings.ToLower(content)
		for _, bad := range forbidden {
			if strings.Contains(low, bad) {
				t.Errorf("OPSEC violation: %s contains forbidden vendor string %q", name, bad)
			}
		}
	}
}

func TestPass2ClearanceHTTPUnboundDowngradeGuard(t *testing.T) {
	// HTTP-minted unbound clearance subject ("sess123", no ":fpFamily") replayed over HTTPS:
	// - Legitimate browser TLS family ("grease-browser" / "browser") -> valid=true, fpMismatch=false
	// - Non-browser library/automation TLS family ("library" / "automation") -> valid=false, fpMismatch=true (A2-P1-2)!
	unbound := ClearanceSubject("sess123", "", true)
	if ok, mm := VerifyClearanceSubject(unbound, "sess123", "grease-browser", true); !ok || mm {
		t.Fatalf("expected HTTP->HTTPS browser upgrade to pass, got valid=%v mismatch=%v", ok, mm)
	}
	for _, badFam := range []string{"library", "automation"} {
		if ok, mm := VerifyClearanceSubject(unbound, "sess123", badFam, true); ok || !mm {
			t.Fatalf("A2-P1-2: unbound HTTP clearance replayed over HTTPS from %q was not rejected: valid=%v mismatch=%v", badFam, ok, mm)
		}
	}
}
