// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package botauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestSignedRequestVerifiesAndTamperingFails(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	kid := Thumbprint(pub)
	v, err := New(map[string]string{kid: base64.RawURLEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest("GET", "https://shop.example/products", nil)
	Sign(r, priv, kid, "https://agent.example", time.Minute)
	res, err := v.Verify(r)
	if err != nil || res.KeyID != kid || res.Agent != "https://agent.example" {
		t.Fatalf("valid signature: %v %+v", err, res)
	}
	// A long-lived signature is refused: it could be replayed for hours.
	rl, _ := http.NewRequest("GET", "https://shop.example/products", nil)
	Sign(rl, priv, kid, "", 2*time.Hour)
	if _, err := v.Verify(rl); err == nil {
		t.Fatal("two-hour signature accepted")
	}
	// Replayed against another host.
	r2 := r.Clone(r.Context())
	r2.Host = "other.example"
	if _, err := v.Verify(r2); err == nil {
		t.Fatal("signature accepted for another authority")
	}
	// Different agent claimed.
	r3 := r.Clone(r.Context())
	r3.Header.Set("Signature-Agent", `"https://evil.example"`)
	if _, err := v.Verify(r3); err == nil {
		t.Fatal("signature accepted with a changed Signature-Agent")
	}
	// Expired.
	v.SetClock(func() time.Time { return time.Now().Add(2 * time.Minute) })
	if _, err := v.Verify(r); err == nil {
		t.Fatal("expired signature accepted")
	}
	v.SetClock(time.Now)
	// Unknown key.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	r4, _ := http.NewRequest("GET", "https://shop.example/", nil)
	Sign(r4, other, "unknown-key", "", time.Minute)
	if _, err := v.Verify(r4); err == nil {
		t.Fatal("untrusted key accepted")
	}
	r5, _ := http.NewRequest("GET", "https://shop.example/", nil)
	if _, err := v.Verify(r5); err != ErrNoSignature {
		t.Fatalf("unsigned request: %v", err)
	}
}

func TestReplayRejectionAndCrossPath(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	kid := Thumbprint(pub)
	v, err := New(map[string]string{kid: base64.RawURLEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}

	r1, _ := http.NewRequest("GET", "https://shop.example/products", nil)
	Sign(r1, priv, kid, "https://agent.example", 2*time.Minute)
	if _, err := v.Verify(r1); err != nil {
		t.Fatalf("first verify failed: %v", err)
	}

	// Exact same request replayed must be rejected with ErrReplay.
	if _, err := v.Verify(r1); !errors.Is(err, ErrReplay) {
		t.Fatalf("exact replay: got %v, want ErrReplay", err)
	}

	// Replayed against a different method and path (even though only @authority
	// and signature-agent were covered) must also be rejected!
	rCross, _ := http.NewRequest("DELETE", "https://shop.example/admin/users", nil)
	rCross.Header = r1.Header.Clone()
	if _, err := v.Verify(rCross); !errors.Is(err, ErrReplay) {
		t.Fatalf("cross-method/path replay: got %v, want ErrReplay", err)
	}

	// Two fresh signatures in the same second get distinct nonces and both verify.
	rFresh, _ := http.NewRequest("GET", "https://shop.example/products", nil)
	Sign(rFresh, priv, kid, "https://agent.example", 2*time.Minute)
	if _, err := v.Verify(rFresh); err != nil {
		t.Fatalf("fresh signed request rejected: %v", err)
	}
}

func TestGenericRFC9421PartnerPassThrough(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	kid := Thumbprint(pub)
	v, err := New(map[string]string{kid: base64.RawURLEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}

	// Generic RFC 9421 partner API without tag="web-bot-auth" or Signature-Agent
	// must return ErrNoSignature so gateway does not penalize it.
	partner1, _ := http.NewRequest("POST", "https://api.example/webhook", nil)
	partner1.Header.Set("Signature-Input", `sig1=("@method" "@path" "content-digest");created=1760000000;keyid="partner-rsa";alg="rsa-pss-sha512"`)
	partner1.Header.Set("Signature", "sig1=:dGVzdA==:")
	if _, err := v.Verify(partner1); !errors.Is(err, ErrNoSignature) {
		t.Fatalf("generic RFC 9421 without tag: got %v, want ErrNoSignature", err)
	}

	partner2, _ := http.NewRequest("POST", "https://api.example/webhook", nil)
	partner2.Header.Set("Signature-Input", `sig1=("@method" "@path");created=1760000000;keyid="stripe";tag="partner-webhook"`)
	partner2.Header.Set("Signature", "sig1=:dGVzdA==:")
	if _, err := v.Verify(partner2); !errors.Is(err, ErrNoSignature) {
		t.Fatalf("generic RFC 9421 with non-wba tag: got %v, want ErrNoSignature", err)
	}

	// Carrying Signature-Agent with a non-web-bot-auth tag IS a failed WBA attempt.
	badAgent := partner2.Clone(partner2.Context())
	badAgent.Header.Set("Signature-Agent", `"https://fake-agent.example"`)
	if _, err := v.Verify(badAgent); err == nil || errors.Is(err, ErrNoSignature) {
		t.Fatalf("Signature-Agent with non-wba tag: got %v, want verification error", err)
	}

	// Coexistence: partner signature + valid web-bot-auth signature in one request.
	combo, _ := http.NewRequest("GET", "https://shop.example/catalog", nil)
	Sign(combo, priv, kid, "https://agent.example", time.Minute)
	combo.Header.Set("Signature-Input", `partner=("@method");keyid="stripe", `+combo.Header.Get("Signature-Input"))
	combo.Header.Set("Signature", `partner=:AAAA:, `+combo.Header.Get("Signature"))
	res, err := v.Verify(combo)
	if err != nil || res.KeyID != kid {
		t.Fatalf("coexisting partner + web-bot-auth failed: %v %+v", err, res)
	}
}

func TestUncoveredSignatureAgentAndSkewRejection(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	kid := Thumbprint(pub)
	v, err := New(map[string]string{kid: base64.RawURLEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}

	// Sign ONLY @authority, then inject an unsigned Signature-Agent header.
	r, _ := http.NewRequest("GET", "https://shop.example/products", nil)
	Sign(r, priv, kid, "", time.Minute)
	r.Header.Set("Signature-Agent", `"https://spoofed.example"`)
	if _, err := v.Verify(r); err == nil || errors.Is(err, ErrNoSignature) {
		t.Fatalf("uncovered Signature-Agent accepted: %v", err)
	}

	// Signature with created > 5m in the past (even though expires is still valid).
	baseNow := time.Unix(1760000000, 0)
	v.SetClock(func() time.Time { return baseNow })
	rOld, _ := http.NewRequest("GET", "https://shop.example/products", nil)
	created := baseNow.Add(-6 * time.Minute).Unix()
	expires := baseNow.Add(2 * time.Minute).Unix() // total 8m <= MaxValidity(10m)
	params := fmt.Sprintf(`("@authority");created=%d;expires=%d;keyid="%s";alg="ed25519";tag="web-bot-auth"`, created, expires, kid)
	sigBase, err := Base(rOld, []string{"@authority"}, params)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, []byte(sigBase))
	rOld.Header.Set("Signature-Input", "sig1="+params)
	rOld.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")
	if _, err := v.Verify(rOld); err == nil || errors.Is(err, ErrNoSignature) {
		t.Fatalf("signature with >5m created skew accepted: %v", err)
	}
}

func TestConcurrentReplaySafety(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	kid := Thumbprint(pub)
	v, err := New(map[string]string{kid: base64.RawURLEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest("GET", "https://shop.example/items", nil)
	Sign(r, priv, kid, "https://agent.example", time.Minute)

	const n = 24
	var okCount int
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		req := r.Clone(r.Context())
		go func() {
			defer wg.Done()
			if _, err := v.Verify(req); err == nil {
				mu.Lock()
				okCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if okCount != 1 {
		t.Fatalf("exactly 1 concurrent replay should succeed, got %d", okCount)
	}
}
