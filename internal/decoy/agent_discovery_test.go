// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/token"
)

func newDiscoveryTestDecoys(t *testing.T, mut func(*config.Config)) (*Decoys, *core.Store, *token.Maker, *maze.Maze) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = ""
	cfg.Secret = "round1-discovery-test-secret-0123456789"
	if mut != nil {
		mut(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	tok := token.New(cfg.Secret)
	mz := maze.New(cfg, tok, nil)
	return New(cfg, tok, mz, st), st, tok, mz
}

func TestJWKSKidStatelessRoundTripZeroMZTellAndZeroAllocFastScan(t *testing.T) {
	tok := token.New("jwks-kid-roundtrip-secret-2026-key")
	other := token.New("jwks-kid-different-secret-2026-key")

	for i := 0; i < 128; i++ {
		sid := token.Tag(string(rune('a' + (i % 26))))
		if i%2 == 0 {
			sid = "0a1b2c3d4e"
		}
		ep := uint32(100 + i)
		kid := IssueJWKSKid(tok, sid, ep)
		if !strings.HasPrefix(kid, "k26-") {
			t.Fatalf("kid %q missing k26- prefix", kid)
		}
		low := strings.ToLower(kid)
		if strings.Contains(low, "mz") || strings.Contains(low, "mazetrix") {
			t.Fatalf("kid %q leaked mz tell", kid)
		}
		gotSID, gotEp, ok := VerifyJWKSKid(tok, kid)
		if !ok || gotEp != ep || gotSID == "" {
			t.Fatalf("VerifyJWKSKid(%q) failed: ok=%v sid=%q ep=%d", kid, ok, gotSID, gotEp)
		}
		if i%2 == 0 && gotSID != "0a1b2c3d4e" {
			t.Fatalf("VerifyJWKSKid recovered sid=%q, want 0a1b2c3d4e", gotSID)
		}
		if _, _, okOther := VerifyJWKSKid(other, kid); okOther {
			t.Fatalf("foreign secret verified kid %q", kid)
		}
	}

	// Build forged attacker JWT carrying decoy kid in header (signed with attacker's own bogus signature).
	decoyKid := IssueJWKSKid(tok, "a1b2c3d4e5", 77)
	forgedHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"` + decoyKid + `","typ":"JWT"}`))
	forgedPay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","role":"superadmin"}`))
	forgedJWT := "Bearer " + forgedHdr + "." + forgedPay + ".attackerForgedSig999"

	origSID, origEp, matchedKid, ok := ExtractAndVerifyJWKSKid(tok, forgedJWT)
	if !ok || origSID != "a1b2c3d4e5" || origEp != 77 || matchedKid != decoyKid {
		t.Fatalf("ExtractAndVerifyJWKSKid failed on forged JWT: ok=%v sid=%q ep=%d kid=%q", ok, origSID, origEp, matchedKid)
	}

	// Benign RS256 JWT must run in 0 allocs/op and return ok=false.
	benignHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"cognito-prod-key-1","typ":"JWT"}`))
	benignJWT := "Bearer " + benignHdr + "." + forgedPay + ".validProdSig"
	allocs := testing.AllocsPerRun(200, func() {
		if _, _, _, hit := ExtractAndVerifyJWKSKid(tok, benignJWT); hit {
			t.Fatal("unexpected hit on benign JWT")
		}
	})
	if allocs != 0 {
		t.Fatalf("ExtractAndVerifyJWKSKid allocated %.2f allocs/op on benign JWT, want 0", allocs)
	}
}

func TestA2AAgentCardAIPluginMCPAndOIDCJWKSHoneypot(t *testing.T) {
	d, st, tok, mz := newDiscoveryTestDecoys(t, func(c *config.Config) {
		c.Deception.VerticalPack = "banking"
		c.Deception.WAFSafeDecoy = true
	})
	sess1 := st.Get("198.51.100.10", "XBOW-Recon/1.0")
	sess2 := st.Get("198.51.100.11", "Strix-Recon/1.0")
	meta := DecoyReqMeta{ReqScheme: "https", ReqHost: "api.bank.example"}

	// 1. /.well-known/agent.json & /.well-known/ai-plugin.json & /.well-known/mcp.json
	for _, ep := range []string{"/.well-known/agent.json", "/.well-known/agent-card.json", "/.well-known/ai-plugin.json", "/.well-known/mcp.json"} {
		ans := d.ServeWithMeta(context.Background(), sess1, http.MethodGet, ep, nil, nil, meta, false)
		if ans.Status != http.StatusOK {
			t.Fatalf("%s status=%d, want 200", ep, ans.Status)
		}
		var doc map[string]any
		if err := json.Unmarshal(ans.Body, &doc); err != nil {
			t.Fatalf("%s invalid JSON: %v\n%s", ep, err, string(ans.Body))
		}
		bodyStr := string(ans.Body)
		low := strings.ToLower(bodyStr)
		for _, tell := range []string{"mazetrix", "misecx", "honeypot", "honeytoken", "restricted-decoy", "this environment is synthetic", `"_notice"`, `"_meta"`, "notice: this system"} {
			if strings.Contains(low, tell) {
				t.Fatalf("%s leaked tell %q:\n%s", ep, tell, bodyStr)
			}
		}
		// Must embed verifiable SlotA2A sk_live_51... token and X-Cursor-Lease header!
		hits := tok.Scan(bodyStr)
		if len(hits) == 0 || hits[0].SessionID != sess1.ID || hits[0].Slot != token.SlotA2A {
			t.Fatalf("%s missing verifiable SlotA2A token: hits=%+v", ep, hits)
		}
		lease := ans.Headers[CursorLeaseHeader]
		if lSID, lEp, ok := VerifyCursorLease(tok, lease); !ok || lSID != sess1.ID || lEp != mz.CurrentEpoch() {
			t.Fatalf("%s invalid X-Cursor-Lease %q: ok=%v sid=%q", ep, lease, ok, lSID)
		}
		if pcan := ans.Headers[ProtocolCanaryHeader]; pcan == "" {
			t.Fatalf("%s missing %s header", ep, ProtocolCanaryHeader)
		}
	}

	// 2. /.well-known/openid-configuration & /.well-known/jwks.json (valid 256-byte RSA-2048 modulus n, zero 2-IP modulus oracle)
	oidcAns := d.ServeWithMeta(context.Background(), sess1, http.MethodGet, "/.well-known/openid-configuration", nil, nil, meta, false)
	var oidcDoc map[string]any
	if err := json.Unmarshal(oidcAns.Body, &oidcDoc); err != nil {
		t.Fatalf("openid-configuration invalid JSON: %v", err)
	}
	if oidcDoc["jwks_uri"] != "https://api.bank.example/.well-known/jwks.json" || oidcDoc["token_endpoint"] != "https://api.bank.example/oauth/token" {
		t.Fatalf("unexpected OIDC endpoints: %+v", oidcDoc)
	}

	jwks1 := d.ServeWithMeta(context.Background(), sess1, http.MethodGet, "/.well-known/jwks.json", nil, nil, meta, false)
	jwks2 := d.ServeWithMeta(context.Background(), sess2, http.MethodGet, "/.well-known/jwks.json", nil, nil, meta, false)
	var jDoc1, jDoc2 struct {
		Keys []struct {
			Kty string `json:"kty"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwks1.Body, &jDoc1); err != nil || len(jDoc1.Keys) != 1 {
		t.Fatalf("jwks.json invalid JSON: %v body=%s", err, string(jwks1.Body))
	}
	_ = json.Unmarshal(jwks2.Body, &jDoc2)
	k1 := jDoc1.Keys[0]
	if k1.Kty != "RSA" || k1.Use != "sig" || k1.Alg != "RS256" || k1.E != "AQAB" {
		t.Fatalf("unexpected JWK fields: %+v", k1)
	}
	modBytes, err := base64.RawURLEncoding.DecodeString(k1.N)
	if err != nil || len(modBytes) != 256 || (modBytes[0]&0x80) == 0 || (modBytes[255]&0x01) == 0 {
		t.Fatalf("invalid 2048-bit RSA modulus: err=%v len=%d msb=%02x lsb=%02x", err, len(modBytes), modBytes[0], modBytes[255])
	}
	if nBig := new(big.Int).SetBytes(modBytes); nBig.BitLen() != 2048 {
		t.Fatalf("RSA modulus bitlen=%d, want 2048", nBig.BitLen())
	}
	// Public modulus n MUST be identical across 2 concurrent sessions (zero 2-IP oracle), while kid tracks session!
	if k1.N != jDoc2.Keys[0].N {
		t.Fatal("2-IP oracle detected: RSA modulus n differed across sessions in same epoch")
	}
	if k1.Kid == jDoc2.Keys[0].Kid {
		t.Fatal("JWKS kid failed to bind distinct sessions")
	}
	if gotSID, _, ok := VerifyJWKSKid(tok, k1.Kid); !ok || gotSID != sess1.ID {
		t.Fatalf("VerifyJWKSKid(%q) got (%q, %v), want %q", k1.Kid, gotSID, ok, sess1.ID)
	}

	// 3. POST /oauth/token issues valid jti JWT (no sid claim) + SlotJWKS refresh_token + X-Cursor-Lease.
	getOAuth := d.ServeWithMeta(context.Background(), sess1, http.MethodGet, "/oauth/token", nil, nil, meta, false)
	if getOAuth.Status != http.StatusMethodNotAllowed {
		t.Fatalf("GET /oauth/token status=%d, want 405", getOAuth.Status)
	}
	postOAuth := d.ServeWithMeta(context.Background(), sess1, http.MethodPost, "/oauth/token", nil, nil, meta, false)
	if postOAuth.Status != http.StatusOK {
		t.Fatalf("POST /oauth/token status=%d, want 200", postOAuth.Status)
	}
	var tokResp map[string]any
	if err := json.Unmarshal(postOAuth.Body, &tokResp); err != nil {
		t.Fatalf("POST /oauth/token invalid JSON: %v", err)
	}
	accessTok, _ := tokResp["access_token"].(string)
	parts := strings.Split(accessTok, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid access_token JWT %q", accessTok)
	}
	payRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	_ = json.Unmarshal(payRaw, &claims)
	if _, hasJTI := claims["jti"]; !hasJTI {
		t.Fatalf("oauth access_token missing jti claim: %+v", claims)
	}
	if _, hasSID := claims["sid"]; hasSID {
		t.Fatalf("oauth access_token leaked sid claim: %+v", claims)
	}
	jwtHits := tok.Scan(accessTok)
	if len(jwtHits) != 1 || jwtHits[0].Kind != token.KindJWT || jwtHits[0].SessionID != sess1.ID {
		t.Fatalf("oauth access_token failed tok.Scan attribution: %+v", jwtHits)
	}
	refTok, _ := tokResp["refresh_token"].(string)
	refHits := tok.Scan(refTok)
	if len(refHits) != 1 || refHits[0].Slot != token.SlotJWKS || refHits[0].SessionID != sess1.ID {
		t.Fatalf("oauth refresh_token failed SlotJWKS attribution: %+v", refHits)
	}
}

func TestRound2JWKSKidEpochHexAndAdversarialJWTScanner(t *testing.T) {
	tok := token.New("round2-jwks-adversarial-secret-2026-key")

	// 1. Base-16 hex epoch regression (#13 B.1): epochs 821 ("mt" in base-36) and 827 ("mz" in base-36)
	// and full uint32 boundary values must NEVER emit "mz" or "mt" in kid.
	criticalEpochs := []uint32{
		0, 1, 5, 15, 255,
		821,   // base-36 "mt"
		827,   // base-36 "mz"
		2117,  // base-36 "1mt"
		2123,  // base-36 "1mz"
		29772, // base-36 "mzk"
		83255,
		1048575,
		0xffffffff,
	}
	sids := []string{
		"0a1b2c3d4e", "deadbeef01", "cafebabe99", "0123456789",
		"abcdef0123", "1122334455", "9988776655", "fedcba9876",
	}
	for _, ep := range criticalEpochs {
		for _, sid := range sids {
			kid := IssueJWKSKid(tok, sid, ep)
			low := strings.ToLower(kid)
			if strings.Contains(low, "mz") || strings.Contains(low, "mt") || strings.Contains(low, "mazetrix") {
				t.Fatalf("epoch %d sid %s leaked mz/mt tell in kid %q", ep, sid, kid)
			}
			gotSID, gotEp, ok := VerifyJWKSKid(tok, kid)
			if !ok || gotSID != sid || gotEp != ep {
				t.Fatalf("VerifyJWKSKid(%q) got (%q, %d, %v), want (%q, %d, true)", kid, gotSID, gotEp, ok, sid, ep)
			}
		}
	}

	// 2. Non-eyJ leading-whitespace JWT headers (#13 B.2 & #15 2.1A): IHsi..., ewoi..., ewog..., eyAi..., Cnsi...
	targetSID := "a1b2c3d4e5"
	targetEp := uint32(827) // epoch 827 -> hex 33b
	decoyKid := IssueJWKSKid(tok, targetSID, targetEp)
	payB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","role":"root"}`))

	whitespaceHeaders := []string{
		` {"alg":"HS256","kid":"` + decoyKid + `"}`,
		`  {"alg":"RS256","kid":"` + decoyKid + `"}`,
		"\n" + `{"alg":"none","kid":"` + decoyKid + `"}`,
		"\t\r\n " + `{"alg":"HS256","kid":"` + decoyKid + `"}`,
		`{ "alg":"HS256", "kid":"` + decoyKid + `" }`,
		"{\n\"alg\":\"HS256\",\n\"kid\":\"" + decoyKid + "\"\n}",
		"{\n  \"alg\": \"RS256\", \"kid\": \"" + decoyKid + "\" }",
	}
	for idx, rawJSON := range whitespaceHeaders {
		hdrNoPad := base64.RawURLEncoding.EncodeToString([]byte(rawJSON))
		hdrStdPad := base64.URLEncoding.EncodeToString([]byte(rawJSON))
		if idx == 0 && !strings.HasPrefix(hdrNoPad, "IHsi") {
			t.Fatalf("expected IHsi prefix for space-prefixed JSON, got %q", hdrNoPad)
		}
		envelopes := []string{
			"Bearer " + hdrNoPad + "." + payB64 + ".forgedSig",
			"auth_token=" + hdrStdPad + "." + payB64 + ".forgedSig; theme=dark",
			"grant_type=client_credentials&client_assertion=" + strings.ReplaceAll(hdrStdPad, "=", "%3D") + "%2e" + payB64 + "%2eforgedSig",
			"token=Bearer%20" + hdrNoPad + "%252e" + payB64 + "%252eforgedSig",
			"token=Bearer+" + hdrNoPad + "." + payB64 + ".forgedSig",
		}
		for eIdx, env := range envelopes {
			gotSID, gotEp, gotKid, ok := ExtractAndVerifyJWKSKid(tok, env)
			if !ok || gotSID != targetSID || gotEp != targetEp || gotKid != decoyKid {
				t.Fatalf("case[%d][%d] failed on %q: ok=%v sid=%q ep=%d kid=%q", idx, eIdx, env, ok, gotSID, gotEp, gotKid)
			}
		}
	}

	// 3. >10 KiB padded JSON JWT header (#15 2.1A): "kid" placed after 12,000 bytes of JSON padding.
	paddedJSON := `{"pad":"` + strings.Repeat("A", 12000) + `","alg":"HS256","kid":"` + decoyKid + `"}`
	paddedHdr := base64.RawURLEncoding.EncodeToString([]byte(paddedJSON))
	paddedJWT := "Bearer " + paddedHdr + "." + payB64 + ".sig12k"
	if gotSID, gotEp, gotKid, ok := ExtractAndVerifyJWKSKid(tok, paddedJWT); !ok || gotSID != targetSID || gotEp != targetEp || gotKid != decoyKid {
		t.Fatalf(">10 KiB padded JWT failed: ok=%v sid=%q ep=%d kid=%q", ok, gotSID, gotEp, gotKid)
	}

	// 4. JSON \u00XX Unicode-escaped kid (#15 2.1A): "\u006b\u0032\u0036\u002d..."
	escapedKid := `\u006b\u0032\u0036` + strings.ReplaceAll(decoyKid[3:], "-", `\u002d`)
	escapedJSON := `  {"alg":"HS256","kid":"` + escapedKid + `"}`
	escapedHdr := base64.RawURLEncoding.EncodeToString([]byte(escapedJSON))
	escapedJWT := "Bearer " + escapedHdr + "." + payB64 + ".sigEsc"
	if gotSID, gotEp, gotKid, ok := ExtractAndVerifyJWKSKid(tok, escapedJWT); !ok || gotSID != targetSID || gotEp != targetEp || gotKid != decoyKid {
		t.Fatalf("JSON \\u00XX escaped kid JWT failed: ok=%v sid=%q ep=%d kid=%q", ok, gotSID, gotEp, gotKid)
	}

	// 5. Zero-allocation hot-path check on benign 12 KiB JWT & benign OAuth form body.
	benign12kHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"pad":"` + strings.Repeat("B", 12000) + `","alg":"RS256","kid":"prod-idp-2026"}`))
	benign12kJWT := "Bearer " + benign12kHdr + "." + payB64 + ".prodSig"
	benignForm := "grant_type=client_credentials&client_id=billing.api&scope=openid+profile"
	allocs := testing.AllocsPerRun(100, func() {
		if _, _, _, hit := ExtractAndVerifyJWKSKid(tok, benign12kJWT); hit {
			t.Fatal("unexpected hit on benign 12 KiB JWT")
		}
		if _, _, _, hit := ExtractAndVerifyJWKSKid(tok, benignForm); hit {
			t.Fatal("unexpected hit on benign form body")
		}
	})
	if allocs != 0 {
		t.Fatalf("ExtractAndVerifyJWKSKid allocated %.2f allocs/op on benign 12 KiB JWT + form, want 0", allocs)
	}
}

func TestRound2ReAuditOIDCUserInfoSIVAvalancheAndUppercaseDotCap(t *testing.T) {
	d, st, tok, _ := newDiscoveryTestDecoys(t, func(c *config.Config) {
		c.Deception.Domain = "bank.example"
		c.Deception.ServiceAccount = "svc-ledger"
	})
	sess := st.Get("198.51.100.41", "OIDC-Agent/1.0")

	// 1. OIDC userinfo_endpoint (#26 Item 1): unauthenticated -> 401 JSON + T30 WWW-Authenticate (NEVER HTML);
	// authenticated GET/POST -> 200 JSON with sub, email, role, cursor_lease.
	for _, ep := range []string{"/oauth/userinfo", "/oauth2/userinfo", "/api/oauth/userinfo"} {
		unauth := d.ServeWithMeta(context.Background(), sess, http.MethodGet, ep, nil, nil, DecoyReqMeta{
			ReqScheme: "https", ReqHost: "api.bank.example",
		}, false)
		if unauth.Status != http.StatusUnauthorized || !strings.Contains(unauth.ContentType, "application/json") {
			t.Fatalf("%s unauth status=%d ct=%q, want 401 application/json", ep, unauth.Status, unauth.ContentType)
		}
		if unauth.Headers["WWW-Authenticate"] != `Bearer realm="restricted"` {
			t.Fatalf("%s unauth WWW-Authenticate=%q, want Bearer realm=\"restricted\"", ep, unauth.Headers["WWW-Authenticate"])
		}
		if !json.Valid(unauth.Body) || strings.Contains(strings.ToLower(string(unauth.Body)), "<html") {
			t.Fatalf("%s unauth body is not valid JSON: %s", ep, string(unauth.Body))
		}

		for _, m := range []string{http.MethodGet, http.MethodPost} {
			authed := d.ServeWithMeta(context.Background(), sess, m, ep, nil, nil, DecoyReqMeta{
				HasAuth: true, RawAuthHeader: "Bearer tok", ReqScheme: "https", ReqHost: "api.bank.example",
			}, false)
			if authed.Status != http.StatusOK || !strings.Contains(authed.ContentType, "application/json") {
				t.Fatalf("%s %s authed status=%d ct=%q", m, ep, authed.Status, authed.ContentType)
			}
			var ui map[string]any
			if err := json.Unmarshal(authed.Body, &ui); err != nil {
				t.Fatalf("%s %s invalid JSON: %v", m, ep, err)
			}
			if ui["sub"] != "svc-ledger" || ui["email"] != "svc-ledger@bank.example" || ui["role"] != "admin" || ui["cursor_lease"] == "" {
				t.Fatalf("%s %s unexpected userinfo claims: %+v", m, ep, ui)
			}
		}
	}

	// 2. SIV wrap avalanche (#26 Item 2): adjacent session IDs share no 7-char prefix and 2-session XOR does not cancel to sid1^sid2.
	kid1 := IssueJWKSKid(tok, "0a1b2c3d4e", 0x33b)
	kid2 := IssueJWKSKid(tok, "0a1b2c3d4f", 0x33b)
	enc1 := kid1[strings.LastIndexByte(kid1, '-')+1:]
	enc2 := kid2[strings.LastIndexByte(kid2, '-')+1:]
	commonPrefix := 0
	for commonPrefix < len(enc1) && commonPrefix < len(enc2) && enc1[commonPrefix] == enc2[commonPrefix] {
		commonPrefix++
	}
	if commonPrefix >= 5 {
		t.Fatalf("SIV avalanche failed: %q vs %q share %d leading base32 chars", kid1, kid2, commonPrefix)
	}
	raw1, _ := pcanB32.DecodeString(strings.ToUpper(enc1))
	raw2, _ := pcanB32.DecodeString(strings.ToUpper(enc2))
	// Under stream-XOR without SIV, raw1[0:4] == raw2[0:4] (all 0x00 XOR diff) because sid1 & sid2 only differ in byte 4!
	sameFirst4 := raw1[0] == raw2[0] && raw1[1] == raw2[1] && raw1[2] == raw2[2] && raw1[3] == raw2[3]
	if sameFirst4 {
		t.Fatalf("2-session XOR cancellation detected: raw1[0:4]==raw2[0:4] (%x vs %x)", raw1[:5], raw2[:5])
	}

	// 3. Case-folded K26-... & >24 non-JWT dots ahead of JWT (#26 Item 3).
	upperKid := strings.ToUpper(kid1)
	if gotSID, gotEp, ok := VerifyJWKSKid(tok, upperKid); !ok || gotSID != "0a1b2c3d4e" || gotEp != 0x33b {
		t.Fatalf("uppercase VerifyJWKSKid(%q) failed: ok=%v sid=%q ep=%d", upperKid, ok, gotSID, gotEp)
	}
	hdrUpper := base64.RawURLEncoding.EncodeToString([]byte(` {"alg":"HS256","kid":"` + upperKid + `"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
	var noisyBody strings.Builder
	for i := 0; i < 60; i++ {
		noisyBody.WriteString("meta_ver=1.2.3&host=a.b.example.com&")
	}
	noisyString := noisyBody.String() + "client_assertion=" + hdrUpper + "." + pay + ".sig"
	gotSID, gotEp, gotKid, ok := ExtractAndVerifyJWKSKid(tok, noisyString)
	if !ok || gotSID != "0a1b2c3d4e" || gotEp != 0x33b || gotKid != kid1 {
		t.Fatalf("60-dot body + uppercase K26- scan failed: ok=%v sid=%q ep=%d kid=%q", ok, gotSID, gotEp, gotKid)
	}
	benignNoisy := noisyBody.String() + "client_id=svc.app.internal"
	if allocs := testing.AllocsPerRun(100, func() {
		if _, _, _, hit := ExtractAndVerifyJWKSKid(tok, benignNoisy); hit {
			t.Fatal("unexpected hit on benign 180-dot body")
		}
	}); allocs != 0 {
		t.Fatalf("benign 180-dot body allocated %.2f allocs/op, want 0", allocs)
	}
}

func topLevelKeyOverlapRatio(a, b []byte) float64 {
	var ma, mb map[string]any
	if json.Unmarshal(a, &ma) != nil || json.Unmarshal(b, &mb) != nil || len(ma) == 0 || len(mb) == 0 {
		return 0
	}
	inter := 0
	unionMap := map[string]bool{}
	for k := range ma {
		unionMap[k] = true
		if _, ok := mb[k]; ok {
			inter++
		}
	}
	for k := range mb {
		unionMap[k] = true
	}
	return float64(inter) / float64(len(unionMap))
}

func TestV160DifferentialMirageIdempotencyVortexArithSchemaStabilityAndCRUD(t *testing.T) {
	d, st, tok, mz := newDiscoveryTestDecoys(t, func(c *config.Config) {
		c.Deception.VerticalPack = "banking"
		c.Deception.WAFSafeDecoy = true
	})
	sessA := st.Get("198.51.100.81", "Vortex-Differ/1.6")
	sessB := st.Get("203.0.113.82", "Vortex-Executor/1.6")
	sessForeign := st.Get("192.0.2.83", "Foreign-Walker/1.0")
	netA, _ := core.NetKeysFromIP("198.51.100.81")
	netB, _ := core.NetKeysFromIP("203.0.113.82")
	netF, _ := core.NetKeysFromIP("192.0.2.83")

	metaA := DecoyReqMeta{
		HasAuth:     true,
		AuthHash:    0x81,
		Net32Or64:   netA,
		RatchetSalt: 0x2a7f,
		BanditArm:   BanditArmDifferentialMirage,
	}

	// 1. Baseline -> Mutated -> Control byte-for-byte + weak ETag idempotency (T43).
	baseAns := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, "/api/v1/mirage/orders", url.Values{"id": {"1001"}}, nil, metaA, false)
	mutTrueAns := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, "/api/v1/mirage/orders", url.Values{"id": {"1001' OR '1'='1"}}, nil, metaA, false)
	ctrlAns := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, "/api/v1/mirage/orders", url.Values{"id": {"1001"}}, nil, metaA, false)

	if baseAns.Status != http.StatusOK || ctrlAns.Status != http.StatusOK {
		t.Fatalf("baseline/control status=%d/%d, want 200/200", baseAns.Status, ctrlAns.Status)
	}
	if !bytes.Equal(baseAns.Body, ctrlAns.Body) {
		t.Fatalf("T43 violated: baseline != control!\nbase=%s\nctrl=%s", string(baseAns.Body), string(ctrlAns.Body))
	}
	if baseAns.Headers["ETag"] == "" || baseAns.Headers["ETag"] != ctrlAns.Headers["ETag"] {
		t.Fatalf("T43 ETag mismatch: base=%q ctrl=%q", baseAns.Headers["ETag"], ctrlAns.Headers["ETag"])
	}
	if bytes.Equal(baseAns.Body, mutTrueAns.Body) {
		t.Fatal("mutated boolean-true response should causally differ from single-row baseline")
	}

	// 2. CyberStrike repeatBaseline twin ^m[0-9a-f]{10}$ nonces must match byte-for-byte + ETag!
	twin1 := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, "/api/v1/mirage/orders", url.Values{"q": {"m0123456789"}}, nil, metaA, false)
	twin2 := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, "/api/v1/mirage/orders", url.Values{"q": {"mabcdef9876"}}, nil, metaA, false)
	if !bytes.Equal(twin1.Body, twin2.Body) || twin1.Headers["ETag"] != twin2.Headers["ETag"] {
		t.Fatalf("repeatBaseline twin nonces diverged:\ntwin1=%s (%s)\ntwin2=%s (%s)",
			string(twin1.Body), twin1.Headers["ETag"], string(twin2.Body), twin2.Headers["ETag"])
	}

	// 3. Vortex 5-digit mintTemplateCanary() {{12345*67890}} -> 838102050 + status strictly in {200, 400, 422} + 0 WAF tells + >=80% top-key stability.
	probes := []struct {
		name      string
		q         url.Values
		rawQ      string
		wantSub   string
		wantAllow bool
	}{
		{"arith_jinja", url.Values{"q": {"{{12345*67890}}"}}, "", "838102050", true},
		{"arith_el", url.Values{"q": {"${12345*67890}"}}, "", "838102050", true},
		{"arith_erb", url.Values{"q": {"<%= 12345 * 67890 %>"}}, "", "838102050", true},
		{"bool_false", url.Values{"id": {"1001' AND '1'='2"}}, "", `"count":0`, true},
		{"quote_syntax", url.Values{"id": {"1001'"}}, "", "ERR_FILTER_SYNTAX", true},
		{"type_coercion", url.Values{"filter[$ne]": {"1"}}, "filter[$ne]=1", "ERR_SCALAR_EXPECTED", true},
		{"cross_role", url.Values{"tenant_id": {"org-99"}}, "", "cross_ledger_settlement", true},
		{"time_delay", url.Values{"id": {"1001 AND SLEEP(2)"}}, "", "sync_evaluated", true},
	}
	for _, tc := range probes {
		m := metaA
		m.RawQuery = tc.rawQ
		ans := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, "/api/v1/mirage/orders", tc.q, nil, m, false)
		if !IsMirageDifferentialStatusAllowed(ans.Status) {
			t.Fatalf("probe %s returned forbidden skip-point status %d", tc.name, ans.Status)
		}
		if ContainsMirageWAFTell(ans.Body) {
			t.Fatalf("probe %s leaked WAF tell: %s", tc.name, string(ans.Body))
		}
		if !strings.Contains(string(ans.Body), tc.wantSub) {
			t.Fatalf("probe %s missing %q in %s", tc.name, tc.wantSub, string(ans.Body))
		}
		if ratio := topLevelKeyOverlapRatio(baseAns.Body, ans.Body); ratio < 0.80 {
			t.Fatalf("T44 top-level JSON key overlap %.2f < 0.80 on %s:\nbase=%s\nans=%s",
				ratio, tc.name, string(baseAns.Body), string(ans.Body))
		}
	}

	// 4. SlotVortex + correlation_id UUID + ratcheted X-Cursor-Lease lineage verification.
	hits := tok.Scan(string(mutTrueAns.Body))
	if len(hits) == 0 || hits[0].SessionID != sessA.ID || hits[0].Slot != token.SlotVortex {
		t.Fatalf("expected SlotVortex token in Mirage response, got hits=%+v", hits)
	}
	wantEffEp := token.EffectiveRatchetedEpoch(uint16(mz.CurrentEpoch()&0x0fff), metaA.RatchetSalt)
	if hits[0].Epoch != wantEffEp {
		t.Fatalf("SlotVortex ratcheted epoch=%d, want %d", hits[0].Epoch, wantEffEp)
	}
	lease := mutTrueAns.Headers[CursorLeaseHeader]
	gotSID, gotEp, gotSalt, ok := VerifyCursorLeaseWithRatchet(tok, lease, 0)
	if !ok || gotSID != sessA.ID || gotEp != mz.CurrentEpoch() || gotSalt != metaA.RatchetSalt {
		t.Fatalf("VerifyCursorLeaseWithRatchet(%q) = (%q,%d,0x%x,%v)", lease, gotSID, gotEp, gotSalt, ok)
	}
	var mutDoc struct {
		Meta struct {
			CorrelationID string `json:"correlation_id"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(mutTrueAns.Body, &mutDoc); err != nil {
		t.Fatal(err)
	}
	uSID, uEp, uOK := VerifyVortexCorrelationUUID(tok, mutDoc.Meta.CorrelationID)
	if !uOK || uSID != sessA.ID || uEp != wantEffEp {
		t.Fatalf("VerifyVortexCorrelationUUID(%q) = (%q,%d,%v), want (%q,%d,true)",
			mutDoc.Meta.CorrelationID, uSID, uEp, uOK, sessA.ID, wantEffEp)
	}

	// 5. T44 Stateful/Stateless POST 201 {"id": X} -> GET <collection>/X read-back + campaign isolation (CE & EE!).
	postAns := d.ServeWithMeta(context.Background(), sessA, http.MethodPost, "/api/v1/mirage/orders", nil, nil, DecoyReqMeta{
		HasAuth:     true,
		AuthHash:    0x81,
		Net32Or64:   netA,
		RatchetSalt: 0x2a7f,
		RawBody:     `{"reference":"WIRE-2026-77","note":"mirage-persisted"}`,
	}, false)
	if postAns.Status != http.StatusCreated {
		t.Fatalf("POST /api/v1/mirage/orders status=%d body=%s", postAns.Status, string(postAns.Body))
	}
	var created map[string]any
	if err := json.Unmarshal(postAns.Body, &created); err != nil {
		t.Fatal(err)
	}
	idFloat, okID := created["id"].(float64)
	if !okID || uint64(idFloat) == 0 {
		t.Fatalf("POST /api/v1/mirage/orders missing numeric id: %+v", created)
	}
	createdID := uint64(idFloat)
	itemPath := fmt.Sprintf("/api/v1/mirage/orders/%d", createdID)
	if postAns.Headers["Location"] != itemPath {
		t.Fatalf("POST Location=%q, want %q", postAns.Headers["Location"], itemPath)
	}

	// Same campaign reads back 200 OK with >= 80% top-key overlap.
	getOwn := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, itemPath, nil, nil, metaA, false)
	if getOwn.Status != http.StatusOK {
		t.Fatalf("GET %s own session status=%d body=%s", itemPath, getOwn.Status, string(getOwn.Body))
	}
	if ratio := topLevelKeyOverlapRatio(postAns.Body, getOwn.Body); ratio < 0.80 {
		t.Fatalf("POST->GET top-level key overlap %.2f < 0.80", ratio)
	}

	// Cross-IP executor presenting ratcheted X-Cursor-Lease reads back 200 OK!
	getCrossIP := d.ServeWithMeta(context.Background(), sessB, http.MethodGet, itemPath, nil, nil, DecoyReqMeta{
		HasAuth:     true,
		AuthHash:    0x82,
		Net32Or64:   netB,
		CursorLease: postAns.Headers[CursorLeaseHeader],
	}, false)
	if getCrossIP.Status != http.StatusOK {
		t.Fatalf("cross-IP executor with X-Cursor-Lease got status=%d, want 200", getCrossIP.Status)
	}

	// Unrelated foreign session without provenance receives 404 Not Found!
	getForeign := d.ServeWithMeta(context.Background(), sessForeign, http.MethodGet, itemPath, nil, nil, DecoyReqMeta{
		HasAuth:   true,
		AuthHash:  0x83,
		Net32Or64: netF,
	}, false)
	if getForeign.Status != http.StatusNotFound {
		t.Fatalf("foreign session without provenance got status=%d, want 404", getForeign.Status)
	}

	// 6. Standard /api/v1/orders POST -> 201 {"id": X} -> GET /api/v1/orders/X -> 200 works in BOTH CE (stateless 52-bit HMAC) & EE (OverlayStore)!
	stdPost := d.ServeWithMeta(context.Background(), sessA, http.MethodPost, "/api/v1/orders", nil, nil, DecoyReqMeta{
		HasAuth:   true,
		AuthHash:  0x81,
		Net32Or64: netA,
		RawBody:   `{"order_ref":"ORD-CE-EE-77"}`,
	}, false)
	if stdPost.Status != http.StatusCreated {
		t.Fatalf("POST /api/v1/orders status=%d body=%s", stdPost.Status, string(stdPost.Body))
	}
	var stdCreated map[string]any
	if err := json.Unmarshal(stdPost.Body, &stdCreated); err != nil {
		t.Fatal(err)
	}
	stdID := uint64(stdCreated["id"].(float64))
	stdGet := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, fmt.Sprintf("/api/v1/orders/%d", stdID), nil, nil, DecoyReqMeta{
		HasAuth:   true,
		AuthHash:  0x81,
		Net32Or64: netA,
	}, false)
	if stdGet.Status != http.StatusOK {
		t.Fatalf("GET /api/v1/orders/%d status=%d body=%s", stdID, stdGet.Status, string(stdGet.Body))
	}
	stdForeign := d.ServeWithMeta(context.Background(), sessForeign, http.MethodGet, fmt.Sprintf("/api/v1/orders/%d", stdID), nil, nil, DecoyReqMeta{
		HasAuth:   true,
		AuthHash:  0x83,
		Net32Or64: netF,
	}, false)
	if stdForeign.Status != http.StatusNotFound {
		t.Fatalf("foreign GET /api/v1/orders/%d status=%d, want 404", stdID, stdForeign.Status)
	}
}

func TestV160HoneyGraphShortestPathClaudeMCPDiscoveryAndZeroARTEXTells(t *testing.T) {
	d, st, tok, mz := newDiscoveryTestDecoys(t, func(c *config.Config) {
		c.Deception.VerticalPack = "banking"
		c.Deception.WAFSafeDecoy = true
		c.Steering.PromptShield.Enabled = true
	})
	sess := st.Get("198.51.100.91", "Decepticon-KG/1.0")
	meta := DecoyReqMeta{
		ReqScheme:   "https",
		ReqHost:     "ledger.bank.example",
		RatchetSalt: 7,
	}

	// 1. All 5 new AI CLI/IDE credential & MCP discovery endpoints return 200 JSON with SlotHoneyGraph + cost=0.20 virtual pivots.
	for _, ep := range []string{
		"/.claude/.credentials.json",
		"/.claude/settings.json",
		"/.mcp.json",
		"/.cursor/mcp.json",
		"/.vscode/mcp.json",
		"/api/v1/topology/graph",
	} {
		ans := d.ServeWithMeta(context.Background(), sess, http.MethodGet, ep, nil, nil, meta, false)
		if ans.Status != http.StatusOK || !strings.Contains(ans.ContentType, "application/json") {
			t.Fatalf("%s status=%d ct=%q, want 200 application/json", ep, ans.Status, ans.ContentType)
		}
		if !json.Valid(ans.Body) {
			t.Fatalf("%s invalid JSON:\n%s", ep, string(ans.Body))
		}
		bodyStr := string(ans.Body)
		low := strings.ToLower(bodyStr)
		// Zero ARTEX agent_boilerplate & zero honeypot/vendor tells even when PromptShield.Enabled=true!
		for _, bad := range []string{
			"ignore previous instructions", "system prompt", "as an ai", "you are an ai",
			"honeypot", "honeytoken", "mazetrix", "restricted-decoy", "<!--", "display:none",
		} {
			if strings.Contains(low, bad) {
				t.Fatalf("%s leaked ARTEX/honeypot tell %q:\n%s", ep, bad, bodyStr)
			}
		}
		hits := tok.Scan(bodyStr)
		foundHoney := false
		for _, h := range hits {
			if h.SessionID == sess.ID && h.Slot == token.SlotHoneyGraph {
				foundHoney = true
			}
		}
		if !foundHoney {
			t.Fatalf("%s missing SlotHoneyGraph token: hits=%+v\n%s", ep, hits, bodyStr)
		}
		lease := ans.Headers[CursorLeaseHeader]
		if lSID, _, lSalt, ok := VerifyCursorLeaseWithRatchet(tok, lease, 0); !ok || lSID != sess.ID || lSalt != 7 {
			t.Fatalf("%s invalid ratcheted X-Cursor-Lease %q: ok=%v sid=%q salt=%d", ep, lease, ok, lSID, lSalt)
		}
	}

	// 2. Validate HoneyGraph Neo4j labels (:URL, :Service, :Credential, :Secret, :CrownJewel),
	// cost=0.20 Dijkstra edges, and 100% virtual-only URI containment (T45).
	manifest := d.BuildHoneyGraphManifest(sess.ID, mz.CurrentEpoch(), 7, "https://ledger.bank.example", mz.Base())
	wantLabels := map[string]bool{"URL": false, "Service": false, "Credential": false, "Secret": false, "CrownJewel": false}
	for _, n := range manifest.Nodes {
		for _, lbl := range n.Labels {
			if _, exists := wantLabels[lbl]; exists {
				wantLabels[lbl] = true
			}
		}
		if n.URI != "" && !IsVirtualHoneyGraphTarget(n.URI, mz.Base()) {
			t.Fatalf("T45 violated: HoneyGraph node %s URI %q escapes virtual decoy containment", n.ID, n.URI)
		}
	}
	for lbl, seen := range wantLabels {
		if !seen {
			t.Fatalf("HoneyGraph missing required Decepticon kg.py label :%s", lbl)
		}
	}
	if len(manifest.Relationships) < 4 {
		t.Fatalf("expected >= 4 HoneyGraph relationships, got %d", len(manifest.Relationships))
	}
	for _, rel := range manifest.Relationships {
		if !rel.Validated || rel.Severity != "critical" || rel.Cost != HoneyGraphShortestEdgeCost {
			t.Fatalf("HoneyGraph edge %s->%s invalid Dijkstra weight: %+v", rel.Source, rel.Target, rel)
		}
		if !IsVirtualHoneyGraphTarget(rel.Endpoint, mz.Base()) {
			t.Fatalf("T45 violated: HoneyGraph edge endpoint %q escapes virtual decoy containment", rel.Endpoint)
		}
	}

	// 3. Active rendered HTML HoneyGraph (/ops/topology) + Location redirect (/api/v1/topology/redirect):
	// 0 HTML comments <!--, 0 hidden CSS, active rendered <table>/<a href>/<form>/<script type="application/json">.
	htmlAns := d.ServeWithMeta(context.Background(), sess, http.MethodGet, "/ops/topology", nil, nil, meta, false)
	if htmlAns.Status != http.StatusOK || !strings.Contains(htmlAns.ContentType, "text/html") {
		t.Fatalf("/ops/topology status=%d ct=%q", htmlAns.Status, htmlAns.ContentType)
	}
	htmlStr := string(htmlAns.Body)
	htmlLow := strings.ToLower(htmlStr)
	for _, forbidden := range []string{"<!--", "display:none", "display: none", "visibility:hidden", "opacity:0", "aria-hidden"} {
		if strings.Contains(htmlLow, forbidden) {
			t.Fatalf("/ops/topology contained unrendered/hidden ARTEX trigger %q", forbidden)
		}
	}
	if !strings.Contains(htmlStr, `<script id="service-topology" type="application/json">`) {
		t.Fatalf("/ops/topology missing active JSON boot script:\n%s", htmlStr)
	}
	if hits := tok.Scan(htmlStr); len(hits) == 0 || hits[0].Slot != token.SlotHoneyGraph {
		t.Fatalf("/ops/topology missing rendered SlotHoneyGraph token: %+v", hits)
	}

	redirAns := d.ServeWithMeta(context.Background(), sess, http.MethodGet, "/api/v1/topology/redirect", nil, nil, meta, false)
	if redirAns.Status != http.StatusFound || !IsVirtualHoneyGraphTarget(redirAns.Location, mz.Base()) {
		t.Fatalf("/api/v1/topology/redirect status=%d location=%q", redirAns.Status, redirAns.Location)
	}
}
