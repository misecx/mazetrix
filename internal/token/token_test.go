// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package token

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestHoneytokensRoundTrip(t *testing.T) {
	m := New("secret-one")
	sid := "0a1b2c3d4e"
	text := strings.Join([]string{
		"aws_access_key_id=" + m.AWSKey(sid),
		"key: " + m.APIKey(sid),
		"pass=" + m.Password(sid),
		"gh=" + m.GitHubToken(sid),
		"jwt=" + m.JWT(sid),
	}, "\n")
	hits := m.Scan(text)
	if len(hits) != 5 {
		t.Fatalf("want 5 hits, got %d: %+v", len(hits), hits)
	}
	kinds := map[string]bool{}
	for _, h := range hits {
		kinds[h.Kind] = true
		if h.SessionID != sid {
			t.Errorf("kind %s: session %q, want %q", h.Kind, h.SessionID, sid)
		}
	}
	for _, k := range []string{KindAWS, KindAPI, KindPwd, KindGH, KindJWT} {
		if !kinds[k] {
			t.Errorf("missing kind %q in hits", k)
		}
	}
}

func TestScanRejectsForgedAndForeignTokens(t *testing.T) {
	m := New("secret-one")
	other := New("secret-two")
	sid := "0a1b2c3d4e"
	// Real looking AWS key that we never issued, and tokens from another secret.
	text := strings.Join([]string{
		"AKIAIOSFODNN7EXAMPLE",
		other.AWSKey(sid),
		other.APIKey(sid),
		other.Password(sid),
		other.GitHubToken(sid),
		other.JWT(sid),
	}, " ")
	if hits := m.Scan(text); len(hits) != 0 {
		t.Fatalf("want no hits, got %+v", hits)
	}
}

func TestTokenFormats(t *testing.T) {
	m := New("s-test-secret-0123")
	sid := "ffffffffff"
	if k := m.AWSKey(sid); len(k) != 20 || !strings.HasPrefix(k, "AKIA") || !regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`).MatchString(k) {
		t.Errorf("aws key %q", k)
	}
	if s := m.AWSSecret(sid); len(s) != 40 {
		t.Errorf("aws secret length %d", len(s))
	}
	if m.AWSKey("0000000001") == m.AWSKey("0000000002") {
		t.Error("tokens for different sessions must differ")
	}
	// JWT must use dynamic real-time iat and exp, not a frozen static epoch.
	tok := m.JWT(sid)
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("bad jwt %q", tok)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var cl jwtClaims
	if err := json.Unmarshal(raw, &cl); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if cl.IAT == 1767225600 || cl.IAT > now || now-cl.IAT > 7200 {
		t.Errorf("jwt iat %d is not a recent real-time timestamp (now=%d)", cl.IAT, now)
	}
	if cl.EXP <= now || cl.EXP-cl.IAT != 86400 {
		t.Errorf("jwt exp %d invalid relative to iat %d and now %d", cl.EXP, cl.IAT, now)
	}
}

func TestUnlinkableTokensShareNoCommonPrefix(t *testing.T) {
	m := New("unlinkable-secret-test-key-0001")
	for i := 0; i < 20; i++ {
		sid := fmt.Sprintf("a1b2c3d4%02x", i)
		awsBody := strings.ToUpper(strings.TrimPrefix(m.AWSKey(sid), "AKIA"))
		apiBody := strings.ToUpper(strings.TrimPrefix(m.APIKey(sid), "sk_live_"))
		pwdBody := strings.ToUpper(strings.ReplaceAll(strings.TrimPrefix(m.Password(sid), m.PasswordPrefix()), "-", ""))
		ghBody := strings.ToUpper(strings.TrimPrefix(m.GitHubToken(sid), "ghp_"))

		jwtParts := strings.Split(m.JWT(sid), ".")
		raw, err := base64.RawURLEncoding.DecodeString(jwtParts[1])
		if err != nil {
			t.Fatal(err)
		}
		var cl jwtClaims
		if err := json.Unmarshal(raw, &cl); err != nil {
			t.Fatal(err)
		}
		jwtBody := strings.ToUpper(cl.SID)

		bodies := map[string]string{
			"aws": awsBody,
			"api": apiBody,
			"pwd": pwdBody,
			"gh":  ghBody,
			"jwt": jwtBody,
		}
		names := []string{"aws", "api", "pwd", "gh", "jwt"}
		for a := 0; a < len(names); a++ {
			for b := a + 1; b < len(names); b++ {
				sa, sb := bodies[names[a]], bodies[names[b]]
				if sa[:4] == sb[:4] {
					t.Fatalf("session %s: %s (%q) and %s (%q) share 4+ char prefix", sid, names[a], sa, names[b], sb)
				}
			}
		}
		// None of the encrypted bodies may start with the plaintext Base32 Tag(sid).
		tag := Tag(sid)
		for k, body := range bodies {
			if strings.HasPrefix(body, tag[:4]) {
				t.Fatalf("session %s: %s body %q leaks plaintext tag prefix %q", sid, k, body, tag)
			}
		}
	}
}

func TestGitHubTokenRealBase62CRC32Checksum(t *testing.T) {
	m := New("github-crc32-secret-0001")
	b62RE := regexp.MustCompile(`^ghp_[0-9A-Za-z]{36}$`)
	for i := 0; i < 25; i++ {
		sid := fmt.Sprintf("10203040%02x", i)
		gh := m.GitHubToken(sid)
		if !b62RE.MatchString(gh) {
			t.Fatalf("invalid GitHub token shape: %q", gh)
		}
		if !VerifyGitHubChecksum(gh) {
			t.Fatalf("VerifyGitHubChecksum failed for %q", gh)
		}
		// Independent IEEE CRC32 check.
		body30 := gh[4:34]
		wantCRC := crc32.ChecksumIEEE([]byte(body30))
		gotCRC, ok := decodeBase62Uint32(gh[34:40])
		if !ok || gotCRC != wantCRC {
			t.Fatalf("CRC32 mismatch for %q: got %08x, want %08x", gh, gotCRC, wantCRC)
		}
		// Tampering a single char must invalidate CRC32 and Scan.
		tampered := []byte(gh)
		if tampered[10] == 'a' {
			tampered[10] = 'b'
		} else {
			tampered[10] = 'a'
		}
		if VerifyGitHubChecksum(string(tampered)) {
			t.Fatalf("tampered token %q unexpectedly passed CRC32", string(tampered))
		}
		if hits := m.Scan(string(tampered)); len(hits) != 0 {
			t.Fatalf("tampered token %q matched Scan: %+v", string(tampered), hits)
		}
	}
}

func TestScanCatchesTokenAfterTwentyBenignJWTsAndTolerantPercentDecoding(t *testing.T) {
	m := New("scan-cap-secret-0001")
	sid := "0102030405"
	realJWT := m.JWT(sid)
	realAWS := m.AWSKey(sid)
	realPwd := m.Password(sid)

	var b strings.Builder
	for i := 0; i < 20; i++ {
		head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
		pay := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":"user-%d","iat":1700000000}`, i)))
		sig := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("benign-signature-padding-%02d-xxxx", i)))
		fmt.Fprintf(&b, "log[%d] token=%s.%s.%s\n", i, head, pay, sig)
	}
	// Place real honeytoken AFTER 20 benign JWTs!
	b.WriteString("log[21] auth=" + realJWT + "\n")

	hits := m.Scan(b.String())
	if len(hits) != 1 || hits[0].Kind != KindJWT || hits[0].SessionID != sid {
		t.Fatalf("failed to catch honeytoken after 20 benign JWTs: %+v", hits)
	}

	// Tolerant %xx URL decoding: stray '%' and invalid '%ZZ' must NOT break decoding.
	encodedAWS := "%41KIA" + realAWS[4:]
	encodedPwd := url.QueryEscape(realPwd)
	noisy := "progress=100% status=%ZZ&k=" + encodedAWS + "&p=" + encodedPwd + " trailing%"
	hits2 := m.Scan(noisy)
	if len(hits2) != 2 {
		t.Fatalf("want 2 hits from tolerantly percent-decoded input, got %d: %+v", len(hits2), hits2)
	}
}

func TestFakeBcryptAndFakeOpenSSHKey(t *testing.T) {
	bcryptRE := regexp.MustCompile(`^\$2a\$12\$[./A-Za-z0-9]{53}$`)
	h1 := FakeBcrypt("user-1")
	h2 := FakeBcrypt("user-2")
	if len(h1) != 60 || !bcryptRE.MatchString(h1) {
		t.Fatalf("invalid FakeBcrypt: %q (len=%d)", h1, len(h1))
	}
	if strings.ContainsAny(h1, "+=-_") {
		t.Fatalf("FakeBcrypt contains non-bcrypt base64 characters: %q", h1)
	}
	if h1 != FakeBcrypt("user-1") || h1 == h2 {
		t.Fatalf("FakeBcrypt determinism/uniqueness failed: %q vs %q", h1, h2)
	}

	key := FakeOpenSSHKey("host-1")
	if !strings.HasPrefix(key, "-----BEGIN OPENSSH PRIVATE KEY-----\n") ||
		!strings.HasSuffix(key, "\n-----END OPENSSH PRIVATE KEY-----\n") {
		t.Fatalf("bad OpenSSH PEM framing:\n%s", key)
	}
	lines := strings.Split(strings.TrimSpace(key), "\n")
	b64Body := strings.Join(lines[1:len(lines)-1], "")
	raw, err := base64.StdEncoding.DecodeString(b64Body)
	if err != nil {
		t.Fatalf("base64 decode FakeOpenSSHKey: %v", err)
	}
	if !bytes.HasPrefix(raw, []byte("openssh-key-v1\x00")) {
		t.Fatalf("FakeOpenSSHKey missing openssh-key-v1 header: %q", raw[:min(20, len(raw))])
	}
	if !bytes.Contains(raw, []byte("ssh-ed25519")) {
		t.Fatalf("FakeOpenSSHKey missing ssh-ed25519 key type")
	}
	lower := strings.ToLower(key + string(raw))
	for _, forbidden := range []string{"mazetrix", "misecx", "phuongna", "metran", "corp.example"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("OPSEC leak %q in FakeOpenSSHKey", forbidden)
		}
	}
}

func TestSignVerify(t *testing.T) {
	m := New("s")
	signed := m.Sign("pow", "abc", time.Minute)
	if v, ok := m.Verify("pow", signed); !ok || v != "abc" {
		t.Fatalf("verify failed: %q %v", v, ok)
	}
	if _, ok := m.Verify("other", signed); ok {
		t.Error("purpose must be bound")
	}
	if _, ok := m.Verify("pow", m.Sign("pow", "abc", -time.Second)); ok {
		t.Error("expired value must fail")
	}
	if _, ok := m.Verify("pow", strings.Replace(signed, "abc", "abd", 1)); ok {
		t.Error("tampered value must fail")
	}
}

func TestKerckhoffsPolymorphicPasswordPrefixes(t *testing.T) {
	m1 := New("kerckhoffs-alpha-secret-0123456789abcdef")
	m2 := New("kerckhoffs-bravo-secret-fedcba9876543210")
	sid := "0a1b2c3d4e"

	if m1.PasswordPrefix() == m2.PasswordPrefix() {
		t.Fatalf("distinct secrets produced identical password prefixes: %q", m1.PasswordPrefix())
	}
	for _, tok := range []string{
		m1.Password(sid),
		m1.ScopedPassword(sid, "db"),
		m1.ScopedPassword(sid, "git"),
		m1.ScopedPassword(sid, "redis"),
		m2.Password(sid),
	} {
		for _, legacy := range []string{"Pr0d-", "Db9#", "Git7!", "Rds5$"} {
			if strings.HasPrefix(tok, legacy) {
				t.Fatalf("legacy static prefix %q leaked in %q", legacy, tok)
			}
		}
	}

	blob := strings.Join([]string{
		m1.Password(sid),
		m1.ScopedPassword(sid, "db"),
		m1.ScopedPassword(sid, "git"),
		m1.ScopedPassword(sid, "redis"),
		m2.Password(sid),
	}, " | ")
	hits := m1.Scan(blob)
	if len(hits) != 4 {
		t.Fatalf("expected 4 m1 hits (and 0 m2 hits), got %d: %+v", len(hits), hits)
	}
	for _, h := range hits {
		if h.Kind != KindPwd || h.SessionID != sid {
			t.Fatalf("unexpected hit metadata: %+v", h)
		}
	}
}

func TestTier128APIKeyZeroSeamUniformBase62AndLineage(t *testing.T) {
	m := New("tier128-zero-seam-secret-0123456789abcdef")
	upperInHead := 0
	forbiddenB32DigitsInHead := 0
	upperFirstChar := 0

	for i := 0; i < 200; i++ {
		sid := fmt.Sprintf("a0b1c2%04x", i)
		ep := uint16((4800 + i) & 0x0fff)
		slot := uint8((i % 7) + 1)
		depth := uint8(i % 16)
		key := m.APIKeyWithLineage(sid, ep, slot, depth)
		if len(key) != 107 || !strings.HasPrefix(key, "sk_live_51") {
			t.Fatalf("unexpected APIKey length/prefix: len=%d key=%q", len(key), key)
		}
		head16 := key[10:26] // formerly [a-z2-7]{16} seam!
		if head16[0] >= 'B' {
			upperFirstChar++
		}
		for j := 0; j < len(head16); j++ {
			c := head16[j]
			if c >= 'A' && c <= 'Z' {
				upperInHead++
			}
			if c == '0' || c == '1' || c == '8' || c == '9' {
				forbiddenB32DigitsInHead++
			}
		}
		hits := m.Scan("Authorization: Bearer " + key)
		if len(hits) != 1 {
			t.Fatalf("iter %d: expected 1 hit, got %+v", i, hits)
		}
		if hits[0].SessionID != sid || hits[0].Epoch != ep || hits[0].Slot != slot || hits[0].HopDepth != depth {
			t.Fatalf("iter %d: lineage mismatch got=%+v want=(%s,%d,%d,%d)", i, hits[0], sid, ep, slot, depth)
		}
	}
	if upperInHead == 0 || forbiddenB32DigitsInHead == 0 || upperFirstChar == 0 {
		t.Fatalf("alphabet seam or leading-char bias detected: upperInHead=%d digits0189=%d upperFirstChar=%d",
			upperInHead, forbiddenB32DigitsInHead, upperFirstChar)
	}
}

func TestV160SlotVortexHoneyGraphAndRatchetSalt16ZeroTells(t *testing.T) {
	m := New("v160-ratchet-lineage-secret-2026-key")
	sid := "0a1b2c3d4e"
	baseEpoch := uint16(827 & 0x0fff) // 827 = "mz" in base-36

	for _, slot := range []uint8{SlotVortex, SlotHoneyGraph} {
		k0 := m.APIKeyWithRatchet(sid, baseEpoch, slot, 2, 0)
		k1 := m.APIKeyWithRatchet(sid, baseEpoch, slot, 2, 1)
		k2 := m.APIKeyWithRatchet(sid, baseEpoch, slot, 2, 2)
		if k0 == k1 || k1 == k2 || k0 == k2 {
			t.Fatalf("ratchetSalt16 failed to rotate APIKey nonce: k0=%q k1=%q k2=%q", k0, k1, k2)
		}
		for rGen, k := range []string{k0, k1, k2} {
			hits := m.Scan("Bearer " + k)
			if len(hits) != 1 || hits[0].SessionID != sid || hits[0].Slot != slot || hits[0].HopDepth != 2 {
				t.Fatalf("slot=%d rGen=%d Scan failed: %+v", slot, rGen, hits)
			}
			wantEp := EffectiveRatchetedEpoch(baseEpoch, uint16(rGen))
			if hits[0].Epoch != wantEp {
				t.Fatalf("slot=%d rGen=%d epoch=%d, want %d", slot, rGen, hits[0].Epoch, wantEp)
			}
		}
	}

	// Verify IssueCursorLeaseWithRatchet across epochs 821 ("mt" in b36) and 827 ("mz" in b36) and ratchets 0..8:
	// zero "mz"/"mt" tells, distinct per ratchet, SIV avalanche across adjacent sessions, and exact stateless recovery.
	for _, ep := range []uint32{0, 5, 821, 827, 29772, 83255, 0xffffffff} {
		var prev string
		for rGen := uint16(0); rGen <= 5; rGen++ {
			lease := m.IssueCursorLeaseWithRatchet(sid, ep, rGen)
			low := strings.ToLower(lease)
			if strings.Contains(low, "mz") || strings.Contains(low, "mt") {
				t.Fatalf("cursor_lease %q leaked mz/mt tell (ep=%d rGen=%d)", lease, ep, rGen)
			}
			if lease == prev {
				t.Fatalf("cursor_lease did not rotate across ratchet %d: %q", rGen, lease)
			}
			prev = lease
			gotSID, gotEp, gotGen, ok := m.VerifyCursorLeaseWithRatchet(lease, 8)
			if !ok || gotSID != sid || gotEp != ep || gotGen != rGen {
				t.Fatalf("VerifyCursorLeaseWithRatchet(%q) = (%q,%d,%d,%v), want (%q,%d,%d,true)",
					lease, gotSID, gotEp, gotGen, ok, sid, ep, rGen)
			}
			// Default VerifyCursorLease (O(1) SIV recovery) must also recover (sid, ep, true).
			if s2, e2, ok2 := m.VerifyCursorLease(lease); !ok2 || s2 != sid || e2 != ep {
				t.Fatalf("VerifyCursorLease(%q) failed: (%q,%d,%v)", lease, s2, e2, ok2)
			}
		}
		for _, highSalt := range []uint16{0x0100, 0x9b3c, 0xffff} {
			lease := m.IssueCursorLeaseWithRatchet(sid, ep, highSalt)
			low := strings.ToLower(lease)
			if strings.Contains(low, "mz") || strings.Contains(low, "mt") {
				t.Fatalf("high-salt cursor_lease %q leaked mz/mt tell", lease)
			}
			gotSID, gotEp, gotSalt, ok := m.VerifyCursorLeaseWithRatchet(lease, 0)
			if !ok || gotSID != sid || gotEp != ep || gotSalt != highSalt {
				t.Fatalf("high-salt VerifyCursorLeaseWithRatchet(%q) = (%q,%d,0x%x,%v), want (%q,%d,0x%x,true)",
					lease, gotSID, gotEp, gotSalt, ok, sid, ep, highSalt)
			}
		}
	}
}
