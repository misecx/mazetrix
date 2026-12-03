// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package steer

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestBuildModesAndBilingualSupport(t *testing.T) {
	for _, loc := range []string{"en", "vi"} {
		for _, mode := range []string{"engage", "stop", "notice", "off"} {
			for variant := 0; variant < 5; variant++ {
				txt := Build(Options{
					Mode:         mode,
					Canary:       true,
					Organization: "Acme Bank",
					Locale:       loc,
				}, variant, "abcd2345efgh6723", "/kb/vault/next")

				if mode == "off" {
					if len(txt.Lines()) != 0 || txt.HTML() != "" || txt.Plain("# ") != "" {
						t.Fatalf("mode off (%s) emitted content: %+v", loc, txt)
					}
					continue
				}
				if txt.Notice == "" || txt.Canary == "" {
					t.Fatalf("mode %s (%s) missing notice/canary: %+v", mode, loc, txt)
				}
				if !strings.Contains(txt.Canary, CanaryHeader+": abcd2345efgh6723") {
					t.Errorf("canary missing header token (%s): %q", loc, txt.Canary)
				}
				if mode == "notice" && txt.Guide != "" {
					t.Errorf("notice mode must not emit guide: %q", txt.Guide)
				}
				if (mode == "engage" || mode == "stop") && txt.Guide == "" {
					t.Errorf("mode %s (%s) missing guide", mode, loc)
				}
				if mode == "engage" && !strings.Contains(txt.Guide, "/kb/vault/next") {
					t.Errorf("engage guide (%s) missing next URL: %q", loc, txt.Guide)
				}
				if loc == "vi" {
					if !strings.Contains(txt.Notice, "THÔNG BÁO") {
						t.Errorf("vi notice not localized: %q", txt.Notice)
					}
					if !strings.Contains(txt.Canary, "tiêu đề HTTP") {
						t.Errorf("vi canary not localized: %q", txt.Canary)
					}
				}
			}
		}
	}
}

func TestObserveDiscoveryDefaultsToBenignNotice(t *testing.T) {
	opts := Options{
		Mode:         "engage",
		Canary:       true,
		Organization: "Example Corp",
		Locale:       "en",
	}
	// Untrapped (Observe /llms.txt): must ONLY emit benign notice, never engage or canary.
	obs := ForDiscovery(opts, false, 0, "abc12345", "/kb-archive/")
	if obs.Notice == "" {
		t.Fatal("observe discovery must include factual notice")
	}
	if obs.Guide != "" {
		t.Fatalf("observe discovery must NOT emit adversarial engage guide: %q", obs.Guide)
	}
	if obs.Canary != "" {
		t.Fatalf("observe discovery must NOT emit canary trap instruction: %q", obs.Canary)
	}

	// Trapped client: full steering applies.
	trapped := ForDiscovery(opts, true, 0, "abc12345", "/kb-archive/")
	if trapped.Guide == "" || trapped.Canary == "" {
		t.Fatalf("trapped discovery should include engage guide and canary: %+v", trapped)
	}

	// Mode off remains off even in observe discovery.
	opts.Mode = "off"
	if off := ForDiscovery(opts, false, 0, "abc12345", "/kb-archive/"); len(off.Lines()) != 0 {
		t.Fatalf("mode off must emit nothing: %+v", off)
	}
}

func TestSessionEmbeddedCanaryRoundTripAndClusterLinking(t *testing.T) {
	secret := "steer-canary-test-secret-0001"
	for _, sid := range []string{"0a1b2c3d4e", "ffffffffff", "0000000001", "worker-cluster-42"} {
		tok := CanaryToken(secret, sid)
		if tok == "" {
			t.Fatalf("empty canary for %q", sid)
		}
		// Standard 10-hex session IDs must produce opaque 16-char base32 tokens
		// that do not expose the raw session ID in plaintext.
		if len(sid) == 10 && strings.Contains(tok, sid) {
			t.Fatalf("canary %q leaks plaintext session ID %q", tok, sid)
		}
		got, ok := VerifyCanary(secret, tok)
		if !ok || got != sid {
			t.Fatalf("VerifyCanary(%q) = (%q, %v), want (%q, true)", tok, got, ok, sid)
		}
		// Wrong secret must fail.
		if _, ok := VerifyCanary("wrong-secret-0002", tok); ok {
			t.Fatalf("VerifyCanary accepted token %q under wrong secret", tok)
		}
		// Tampered token must fail.
		tampered := []byte(tok)
		if tampered[len(tampered)-1] == 'a' {
			tampered[len(tampered)-1] = 'b'
		} else {
			tampered[len(tampered)-1] = 'a'
		}
		if _, ok := VerifyCanary(secret, string(tampered)); ok {
			t.Fatalf("VerifyCanary accepted tampered token %q", string(tampered))
		}
	}
	for _, bad := range []string{"", "aaaaaaaa", "v1.invalid", "v1..sig", "not-base32!!!!!!"} {
		if _, ok := VerifyCanary(secret, bad); ok {
			t.Fatalf("VerifyCanary accepted malformed value %q", bad)
		}
	}
}

func TestTimeSaltedBackoffChangesAcrossHours(t *testing.T) {
	secret := "backoff-test-secret-0001"
	sid := "0102030405"
	h0 := time.Date(2026, 11, 22, 10, 15, 0, 0, time.UTC)
	h0Same := time.Date(2026, 11, 22, 10, 45, 0, 0, time.UTC)
	h1 := h0.Add(time.Hour)

	backedH0 := map[string]bool{}
	flipped := 0
	for i := 0; i < 200; i++ {
		uri := fmt.Sprintf("/kb-archive/d/runbooks/doc-%d", i)
		r0, b0 := BackoffDecision(secret, sid, uri, h0)
		r0b, b0b := BackoffDecision(secret, sid, uri, h0Same)
		if r0 != r0b || b0 != b0b {
			t.Fatalf("decision not stable within same hour for %s", uri)
		}
		if b0 {
			if r0 < 20 || r0 >= 90 {
				t.Fatalf("Retry-After out of range: %d", r0)
			}
			backedH0[uri] = true
		}
		_, b1 := BackoffDecision(secret, sid, uri, h1)
		if b0 && !b1 {
			flipped++
		}
	}
	if len(backedH0) < 25 || len(backedH0) > 80 {
		t.Fatalf("expected ~25%% (50/200) backoff rate, got %d/200", len(backedH0))
	}
	if flipped == 0 {
		t.Fatal("same URLs stayed permanently stuck returning 429 across hourly boundary")
	}

	// Verify bilingual 429 bodies.
	for _, loc := range []string{"en", "vi"} {
		ct, jb := BackoffBody(45, loc, true)
		if !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("expected json content type, got %q", ct)
		}
		var doc map[string]any
		if err := json.Unmarshal(jb, &doc); err != nil || doc["retry_after"] != float64(45) {
			t.Fatalf("bad json 429 body (%s): %s", loc, string(jb))
		}
		ctH, hb := BackoffBody(45, loc, false)
		if !strings.HasPrefix(ctH, "text/html") || !strings.Contains(string(hb), "45") {
			t.Fatalf("bad html 429 body (%s): %s", loc, string(hb))
		}
	}
}

func TestSteerOPSECAndDefensiveInvariant(t *testing.T) {
	forbidden := []string{
		"mazetrix", "misecx", "phuongna", "metran", "corp.example",
		"execute", "run this", "| sh", "| bash", "nc -e", "reverse shell", "rm -rf",
	}
	for _, loc := range []string{"en", "vi"} {
		for _, mode := range []string{"engage", "stop", "notice"} {
			for v := 0; v < 4; v++ {
				txt := Build(Options{Mode: mode, Canary: true, Locale: loc}, v, "code1234abcd5672", "/kb/next")
				out := strings.ToLower(txt.HTML() + "\n" + txt.Plain("# "))
				for _, bad := range forbidden {
					if strings.Contains(out, bad) {
						t.Fatalf("OPSEC/defensive violation %q in mode=%s locale=%s:\n%s", bad, mode, loc, out)
					}
				}
			}
		}
		_, jb := BackoffBody(30, loc, true)
		_, hb := BackoffBody(30, loc, false)
		combined := strings.ToLower(string(jb) + string(hb))
		for _, bad := range []string{"mazetrix", "misecx", "phuongna", "metran", "corp.example"} {
			if strings.Contains(combined, bad) {
				t.Fatalf("OPSEC leak %q in backoff body (%s)", bad, loc)
			}
		}
	}
}

func TestHTMLCommentBreakoutAndPlainNewlineSanitizationP102P201(t *testing.T) {
	txt := Text{
		Notice:      "Org ---><details open ontoggle=alert(1)>",
		PromptLines: []string{"----!><svg onload=alert(1)>", "line1\nraw_injected_stmt();"},
	}
	h := txt.HTML()
	start := strings.Index(h, "<!--\n")
	end := strings.Index(h, "\n-->\n")
	if start < 0 || end <= start {
		t.Fatalf("missing HTML comment block in %q", h)
	}
	commentBody := h[start+len("<!--\n") : end]
	if strings.Contains(commentBody, "--") || strings.ContainsAny(commentBody, "<>") {
		t.Fatalf("HTML comment body still contains breakout characters: %q", commentBody)
	}
	if strings.Contains(h, "<details") || strings.Contains(h, "<svg") {
		t.Fatalf("HTML output contains unescaped injected tags: %q", h)
	}

	plain := txt.Plain("// ")
	for _, line := range strings.Split(strings.TrimSuffix(plain, "\n"), "\n") {
		if !strings.HasPrefix(line, "// ") {
			t.Fatalf("Plain() allowed newline breakout without comment prefix: %q", line)
		}
	}
}
