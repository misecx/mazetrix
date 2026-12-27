// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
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
