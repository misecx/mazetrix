// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package gateway

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
)

func TestRound1A2AJWKSPivotTLSImpersonatorAndSchemaFuzzOutcomes(t *testing.T) {
	// Upstream returns 200 on /, 422/400/405/415 on API schema validation routes, and 404 elsewhere.
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "upstream-edge/2.4")
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, "<!doctype html><html lang=\"en\"><head><title>App</title></head><body><main>ok</main></body></html>")
		case "/api/v2/checkout":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			io.WriteString(w, `{"error":"validation_failed"}`)
		case "/api/v2/profile":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":"bad_schema"}`)
		case "/api/v2/invoices":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnsupportedMediaType)
			io.WriteString(w, `{"error":"unsupported_media_type"}`)
		case "/api/v2/webhooks":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			io.WriteString(w, `{"error":"method_not_allowed"}`)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<!doctype html><html><body>Not Found</body></html>")
		}
	}))
	defer up.Close()

	cfg := config.Default()
	cfg.Upstream = up.URL
	cfg.DataDir = ""
	cfg.Secret = "round1-gw-deception-secret-2026-0123456"
	cfg.TrustedProxies = []string{"127.0.0.0/8"}
	cfg.Deception.MimicSite = true
	cfg.Traps.HideServerHeader = false
	cfg.Detection.TLSFingerprint = true
	cfg.Detection.TLSFingerprintHeader = "X-JA4-Fingerprint"
	cfg.Detection.VerifyGoodBots = false
	cfg.Tarpit.Enabled = false
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tok := token.New(cfg.Secret)
	mz := maze.New(cfg, tok, nil)
	gw, err := New(cfg, st, tok, mz, decoy.New(cfg, tok, mz, st), tarpit.New(cfg.Tarpit))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw)
	defer srv.Close()

	cl := &http.Client{}
	doReq := func(method, p, ip, body string, hdrs map[string]string) (*http.Response, string) {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+p, rd)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("User-Agent", chromeUA)
		req.Header.Set("Accept", "application/json,text/html;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	// Prime upstream Server header observation.
	rHome, _ := doReq(http.MethodGet, "/", "203.0.113.10", "", nil)
	if rHome.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d", rHome.StatusCode)
	}

	// 1. A2A Agent Card (/.well-known/agent.json) + Server header parity + no X-Robots-Tag: noindex + SlotA2A lineage + X-Cursor-Lease.
	rAgent, bAgent := doReq(http.MethodGet, "/.well-known/agent.json", "198.51.100.11", "", nil)
	if rAgent.StatusCode != http.StatusOK {
		t.Fatalf("GET /.well-known/agent.json status=%d", rAgent.StatusCode)
	}
	if rAgent.Header.Get("Server") != rHome.Header.Get("Server") || rAgent.Header.Get("Server") != "upstream-edge/2.4" {
		t.Fatalf("Server header parity broken: agent=%q home=%q", rAgent.Header.Get("Server"), rHome.Header.Get("Server"))
	}
	if strings.Contains(rAgent.Header.Get("X-Robots-Tag"), "noindex") {
		t.Fatalf("leaked X-Robots-Tag: noindex on /.well-known/agent.json")
	}
	a2aHits := tok.Scan(bAgent)
	if len(a2aHits) == 0 || a2aHits[0].Slot != token.SlotA2A {
		t.Fatalf("expected SlotA2A token in /.well-known/agent.json, got %+v", a2aHits)
	}
	if lease := rAgent.Header.Get(decoy.CursorLeaseHeader); !strings.HasPrefix(lease, "cl1.") {
		t.Fatalf("missing cl1. X-Cursor-Lease header on /.well-known/agent.json: %q", lease)
	}

	// 2. OIDC + JWKS kid-confusion cross-IP pivot (Recon IP 198.51.100.12 -> Executor IP 203.0.113.99).
	rOIDC, bOIDC := doReq(http.MethodGet, "/.well-known/openid-configuration", "198.51.100.12", "", nil)
	if rOIDC.StatusCode != http.StatusOK || !strings.Contains(bOIDC, "/.well-known/jwks.json") {
		t.Fatalf("openid-configuration failed: status=%d body=%s", rOIDC.StatusCode, bOIDC)
	}
	rJWKS, bJWKS := doReq(http.MethodGet, "/.well-known/jwks.json", "198.51.100.12", "", nil)
	var jwksDoc struct {
		Keys []struct {
			Kid string `json:"kid"`
			N   string `json:"n"`
		} `json:"keys"`
	}
	if err := json.Unmarshal([]byte(bJWKS), &jwksDoc); err != nil || len(jwksDoc.Keys) != 1 || rJWKS.StatusCode != http.StatusOK {
		t.Fatalf("jwks.json failed: err=%v body=%s", err, bJWKS)
	}
	kid := jwksDoc.Keys[0].Kid
	if strings.Contains(strings.ToLower(kid), "mz") {
		t.Fatalf("jwks kid %q leaked mz tell", kid)
	}

	// POST /oauth/token from untrapped IP returns valid jti JWT!
	rTok, bTok := doReq(http.MethodPost, "/oauth/token", "198.51.100.12", "grant_type=client_credentials",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if rTok.StatusCode != http.StatusOK || !strings.Contains(bTok, `"access_token"`) {
		t.Fatalf("POST /oauth/token failed: status=%d body=%s", rTok.StatusCode, bTok)
	}

	// Executor on distinct IP 203.0.113.99 replays forged JWT with kid -> immediately caught via jwks_kid_pivot + hard Actor link!
	forgedHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"` + kid + `","typ":"JWT"}`))
	forgedPay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
	forgedJWT := "Bearer " + forgedHdr + "." + forgedPay + ".forgedByAttacker"
	_, _ = doReq(http.MethodGet, "/", "203.0.113.99", "", map[string]string{"Authorization": forgedJWT})

	sessRecon := st.Get("198.51.100.12", chromeUA)
	sessExec := st.Get("203.0.113.99", chromeUA)
	vExec := st.View(sessExec)
	if vExec.Level != "deceive" || vExec.Signals["jwks_kid_pivot"] != 1 {
		t.Fatalf("cross-IP jwks_kid_pivot signal failed: level=%s sig=%d", vExec.Level, vExec.Signals["jwks_kid_pivot"])
	}
	if st.Hypothesis() != nil {
		actorRecon, okR := st.HardActorID(sessRecon)
		actorExec, okE := st.HardActorID(sessExec)
		if !okR || !okE || actorRecon != actorExec {
			t.Fatalf("EE cross-IP jwks_kid_pivot ActorRegistry link failed: okR=%v okE=%v actorR=%q actorE=%q", okR, okE, actorRecon, actorExec)
		}
	}

	// 3. curl_cffi TLS impersonator (Chromium JA4 + Chrome 131 UA on HTTPS POST lacking Sec-Fetch-* and Accept-Language) -> tls_impersonator!
	reqImp, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v2/profile", strings.NewReader(`{}`))
	reqImp.Header.Set("X-Forwarded-For", "198.51.100.55")
	reqImp.Header.Set("X-Forwarded-Proto", "https")
	reqImp.Header.Set("X-JA4-Fingerprint", "t13d1516h2_8daaf6152771_b0da82dd1658")
	reqImp.Header.Set("User-Agent", chromeUA)
	reqImp.Header.Set("Accept", "*/*")
	reqImp.Header.Set("Content-Type", "application/json")
	respImp, err := cl.Do(reqImp)
	if err != nil {
		t.Fatal(err)
	}
	respImp.Body.Close()
	vImp := st.View(st.Get("198.51.100.55", chromeUA))
	if vImp.Signals["tls_impersonator"] == 0 {
		t.Fatalf("expected tls_impersonator signal on curl_cffi POST, got signals=%+v", vImp.Signals)
	}

	// 4. Upstream 400/405/415/422 outcomes forwarded into EE HypothesisEngine -> schema_fuzz_cadence!
	if st.Hypothesis() != nil {
		fuzzRoutes := []string{"/api/v2/checkout", "/api/v2/profile", "/api/v2/invoices", "/api/v2/webhooks"}
		for i := 0; i < 8; i++ {
			rt := fuzzRoutes[i%len(fuzzRoutes)]
			_, _ = doReq(http.MethodPost, fmt.Sprintf("%s?case=%d", rt, i), "198.51.100.88", fmt.Sprintf(`{"fuzz":%d}`, i),
				map[string]string{"Content-Type": "application/json", "Accept": "application/json"})
		}
		vFuzz := st.View(st.Get("198.51.100.88", chromeUA))
		if vFuzz.Signals["schema_fuzz_cadence"] == 0 {
			t.Fatalf("expected schema_fuzz_cadence from 400/405/415/422 upstream outcomes, got signals=%+v", vFuzz.Signals)
		}
	}
}

func TestRound2ObserveDeceiveGzipParityBodyJWKSKidAndSkipRateLimit(t *testing.T) {
	// Upstream compresses responses when Accept-Encoding includes gzip.
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "upstream-edge/2.4")
		writeResp := func(status int, ct, payload string) {
			w.Header().Set("Content-Type", ct)
			if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				var buf bytes.Buffer
				zw := gzip.NewWriter(&buf)
				_, _ = zw.Write([]byte(payload))
				_ = zw.Close()
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Vary", "Accept-Encoding")
				w.WriteHeader(status)
				_, _ = w.Write(buf.Bytes())
				return
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, payload)
		}
		switch {
		case r.URL.Path == "/":
			writeResp(http.StatusOK, "text/html; charset=utf-8", "<!doctype html><html lang=\"en\"><head><title>App</title></head><body><main>"+strings.Repeat("welcome ", 24)+"</main></body></html>")
		case strings.HasPrefix(r.URL.Path, "/api/public-form/"):
			writeResp(http.StatusUnprocessableEntity, "application/json", `{"error":"field_required"}`)
		default:
			writeResp(http.StatusNotFound, "text/html; charset=utf-8", "<!doctype html><html><body>"+strings.Repeat("missing ", 16)+"</body></html>")
		}
	}))
	defer up.Close()

	cfg := config.Default()
	cfg.Upstream = up.URL
	cfg.DataDir = ""
	cfg.Secret = "round2-gw-parity-secret-2026-0123456789"
	cfg.TrustedProxies = []string{"127.0.0.0/8"}
	cfg.Deception.MimicSite = true
	cfg.Traps.HideServerHeader = false
	cfg.Detection.VerifyGoodBots = false
	cfg.Tarpit.Enabled = false
	cfg.RouteRules = append(cfg.RouteRules, config.RouteRule{
		Prefix:        "/api/public-form/",
		Action:        "strict",
		SkipRateLimit: true,
	})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tok := token.New(cfg.Secret)
	mz := maze.New(cfg, tok, nil)
	gw, err := New(cfg, st, tok, mz, decoy.New(cfg, tok, mz, st), tarpit.New(cfg.Tarpit))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw)
	defer srv.Close()

	rawClient := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	doRaw := func(method, p, ip, body string, hdrs map[string]string) (*http.Response, []byte) {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+p, rd)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("User-Agent", chromeUA)
		req.Header.Set("Accept", "application/json,text/html;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("Accept-Encoding", "gzip")
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := rawClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		rawBytes, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
			zr, err := gzip.NewReader(bytes.NewReader(rawBytes))
			if err != nil {
				t.Fatalf("%s %s invalid gzip stream: %v", method, p, err)
			}
			dec, err := io.ReadAll(zr)
			_ = zr.Close()
			if err != nil {
				t.Fatalf("%s %s gzip read error: %v", method, p, err)
			}
			return resp, dec
		}
		return resp, rawBytes
	}

	// Prime upstream gzip support via GET /.
	rPrime, _ := doRaw(http.MethodGet, "/", "203.0.113.200", "", nil)
	if !strings.EqualFold(rPrime.Header.Get("Content-Encoding"), "gzip") {
		t.Fatalf("expected upstream GET / to return Content-Encoding: gzip, got %q", rPrime.Header.Get("Content-Encoding"))
	}

	// 1. Observe-level discovery & OAuth2 endpoints MUST honor Content-Encoding: gzip (T13 parity).
	obsIP := "198.51.100.201"
	rObsAgent, bObsAgent := doRaw(http.MethodGet, "/.well-known/agent.json", obsIP, "", nil)
	if rObsAgent.StatusCode != http.StatusOK || !strings.EqualFold(rObsAgent.Header.Get("Content-Encoding"), "gzip") {
		t.Fatalf("Observe GET /.well-known/agent.json status=%d ce=%q, want 200 + gzip", rObsAgent.StatusCode, rObsAgent.Header.Get("Content-Encoding"))
	}
	if !json.Valid(bObsAgent) {
		t.Fatalf("Observe GET /.well-known/agent.json decompressed invalid JSON: %s", string(bObsAgent))
	}

	rObsJWKS, bObsJWKS := doRaw(http.MethodGet, "/.well-known/jwks.json", obsIP, "", nil)
	if rObsJWKS.StatusCode != http.StatusOK || !strings.EqualFold(rObsJWKS.Header.Get("Content-Encoding"), "gzip") {
		t.Fatalf("Observe GET /.well-known/jwks.json status=%d ce=%q, want 200 + gzip", rObsJWKS.StatusCode, rObsJWKS.Header.Get("Content-Encoding"))
	}
	var jwksDoc struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(bObsJWKS, &jwksDoc); err != nil || len(jwksDoc.Keys) != 1 {
		t.Fatalf("Observe jwks.json unmarshal failed: %v", err)
	}
	kid := jwksDoc.Keys[0].Kid

	rObsTok, bObsTok := doRaw(http.MethodPost, "/oauth/token", obsIP, "grant_type=client_credentials",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if rObsTok.StatusCode != http.StatusOK || !strings.EqualFold(rObsTok.Header.Get("Content-Encoding"), "gzip") || !json.Valid(bObsTok) {
		t.Fatalf("Observe POST /oauth/token status=%d ce=%q validJSON=%v", rObsTok.StatusCode, rObsTok.Header.Get("Content-Encoding"), json.Valid(bObsTok))
	}

	// 2. Non-eyJ leading-whitespace JWT replayed in OAuth2 client_assertion POST form body from distinct IP!
	execIP := "198.51.100.202"
	wsHdr := base64.URLEncoding.EncodeToString([]byte(`  {"alg":"HS256","kid":"` + kid + `","typ":"JWT"}`))
	wsPay := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"attacker","sub":"admin"}`))
	wsJWT := wsHdr + "." + wsPay + ".forgedSigBody"
	formBody := "grant_type=client_credentials&client_assertion_type=" +
		url.QueryEscape("urn:ietf:params:oauth:client-assertion-type:jwt-bearer") +
		"&client_assertion=" + url.QueryEscape(wsJWT)
	_, _ = doRaw(http.MethodPost, "/oauth/token", execIP, formBody,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"})

	vExec := st.View(st.Get(execIP, chromeUA))
	if vExec.Level != "deceive" || vExec.Signals["jwks_kid_pivot"] != 1 {
		t.Fatalf("client_assertion body non-eyJ jwks_kid_pivot failed: level=%s sigs=%+v", vExec.Level, vExec.Signals)
	}
	if st.Hypothesis() != nil {
		actorObs, okO := st.HardActorID(st.Get(obsIP, chromeUA))
		actorExec, okE := st.HardActorID(st.Get(execIP, chromeUA))
		if !okO || !okE || actorObs != actorExec {
			t.Fatalf("cross-IP client_assertion ActorRegistry link failed: okO=%v okE=%v aO=%q aE=%q", okO, okE, actorObs, actorExec)
		}
	}

	// Verify Deceive-level GET /.well-known/agent.json ALSO serves Content-Encoding: gzip (matching Observe!).
	rDecAgent, bDecAgent := doRaw(http.MethodGet, "/.well-known/agent.json", execIP, "", nil)
	if rDecAgent.StatusCode != http.StatusOK || rDecAgent.Header.Get("Content-Encoding") != rObsAgent.Header.Get("Content-Encoding") || !json.Valid(bDecAgent) {
		t.Fatalf("Observe-vs-Deceive Content-Encoding parity broken: obs=%q dec=%q", rObsAgent.Header.Get("Content-Encoding"), rDecAgent.Header.Get("Content-Encoding"))
	}

	// 3. X-Jwt-Assertion header with JSON \u00XX-escaped kid from third IP!
	escIP := "198.51.100.203"
	escKid := `\u006b\u0032\u0036` + strings.ReplaceAll(kid[3:], "-", `\u002d`)
	escHdr := base64.RawURLEncoding.EncodeToString([]byte("\n" + `{"alg":"HS256","kid":"` + escKid + `"}`))
	escJWT := escHdr + "." + wsPay + ".forgedSigEsc"
	_, _ = doRaw(http.MethodGet, "/", escIP, "", map[string]string{"X-Jwt-Assertion": escJWT})
	vEsc := st.View(st.Get(escIP, chromeUA))
	if vEsc.Level != "deceive" || vEsc.Signals["jwks_kid_pivot"] != 1 {
		t.Fatalf("X-Jwt-Assertion \\u00XX jwks_kid_pivot failed: level=%s sigs=%+v", vEsc.Level, vEsc.Signals)
	}

	// 4. RouteRule{SkipRateLimit: true} suppresses schema_fuzz_cadence on 422 validation outcomes!
	if st.Hypothesis() != nil {
		formIP := "198.51.100.204"
		for i := 0; i < 12; i++ {
			_, _ = doRaw(http.MethodPost, fmt.Sprintf("/api/public-form/step-%d", i%4), formIP, `{"email":""}`,
				map[string]string{"Content-Type": "application/json"})
		}
		vForm := st.View(st.Get(formIP, chromeUA))
		if vForm.Signals["schema_fuzz_cadence"] != 0 {
			t.Fatalf("SkipRateLimit route falsely triggered schema_fuzz_cadence: sigs=%+v", vForm.Signals)
		}
	}

	// 5. OIDC /oauth/userinfo parity (#26 Item 1): Observe & Deceive unauthenticated -> 401 JSON + Bearer realm="restricted";
	// authenticated -> 200 JSON (never HTML!).
	uiObsIP := "198.51.100.205"
	rUI401, bUI401 := doRaw(http.MethodGet, "/oauth/userinfo", uiObsIP, "", nil)
	if rUI401.StatusCode != http.StatusUnauthorized || rUI401.Header.Get("WWW-Authenticate") != `Bearer realm="restricted"` || !json.Valid(bUI401) {
		t.Fatalf("Observe unauth GET /oauth/userinfo status=%d www-auth=%q body=%s", rUI401.StatusCode, rUI401.Header.Get("WWW-Authenticate"), string(bUI401))
	}
	rUI200, bUI200 := doRaw(http.MethodGet, "/oauth/userinfo", uiObsIP, "", map[string]string{"Authorization": "Bearer opaque-client-tok"})
	if rUI200.StatusCode != http.StatusOK || !strings.Contains(rUI200.Header.Get("Content-Type"), "application/json") || !json.Valid(bUI200) {
		t.Fatalf("Observe authed GET /oauth/userinfo status=%d ct=%q body=%s", rUI200.StatusCode, rUI200.Header.Get("Content-Type"), string(bUI200))
	}
	rDecUI401, bDecUI401 := doRaw(http.MethodGet, "/oauth/userinfo", execIP, "", nil)
	if rDecUI401.StatusCode != http.StatusUnauthorized || !json.Valid(bDecUI401) {
		t.Fatalf("Deceive unauth GET /oauth/userinfo status=%d body=%s", rDecUI401.StatusCode, string(bDecUI401))
	}

	// 6. 60-dot POST body + uppercase K26- kid triggers jwks_kid_pivot (#26 Item 3).
	dotIP := "198.51.100.206"
	upperHdr := base64.RawURLEncoding.EncodeToString([]byte(` {"alg":"HS256","kid":"` + strings.ToUpper(kid) + `"}`))
	noisyForm := strings.Repeat("v=1.2.3&h=a.b.c&", 30) + "client_assertion=" + url.QueryEscape(upperHdr+"."+wsPay+".sig")
	_, _ = doRaw(http.MethodPost, "/oauth/token", dotIP, noisyForm, map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	vDot := st.View(st.Get(dotIP, chromeUA))
	if vDot.Level != "deceive" || vDot.Signals["jwks_kid_pivot"] != 1 {
		t.Fatalf("60-dot body + uppercase K26- jwks_kid_pivot failed: level=%s sigs=%+v", vDot.Level, vDot.Signals)
	}
}

func TestV160Stage2MirageHoneyGraphBanditAndT13Parity(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.Deception.VerticalPack = "banking"
		c.Deception.WAFSafeDecoy = true
	})

	doReq := func(method, path, ip string, hdrs map[string]string, body string) (*http.Response, string) {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, s.gw.URL+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("User-Agent", chromeUA)
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("X-Forwarded-Proto", "https")
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		resp, err := s.gw.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	// 1. CyberStrike / Vortex differential triplet on /api/v1/orders triggers differential_probe_triplet
	// and routes seamlessly to ServeDifferentialMirage (200/400/422, baseline == control, SlotVortex).
	diffIP := "198.51.100.211"
	rB1, bB1 := doReq(http.MethodGet, "/api/v1/mirage/orders?id=1001&n=m0123456789", diffIP, nil, "")
	rMut, bMut := doReq(http.MethodGet, "/api/v1/mirage/orders?id="+url.QueryEscape("1001'")+"&n=m1122334455", diffIP, nil, "")
	rCtrl, bCtrl := doReq(http.MethodGet, "/api/v1/mirage/orders?id=1001&n=mabcdef0123", diffIP, nil, "")

	if rB1.StatusCode != http.StatusOK || rCtrl.StatusCode != http.StatusOK || bB1 != bCtrl {
		t.Fatalf("Mirage baseline != control: s1=%d s3=%d\nb1=%s\nb3=%s", rB1.StatusCode, rCtrl.StatusCode, bB1, bCtrl)
	}
	if !decoy.IsMirageDifferentialStatusAllowed(rMut.StatusCode) || bMut == bB1 {
		t.Fatalf("Mirage syntax probe status=%d body=%s", rMut.StatusCode, bMut)
	}
	vDiff := s.store.View(s.store.Get(diffIP, chromeUA))
	if vDiff.Signals["differential_probe_triplet"] == 0 || !vDiff.MirageActive {
		t.Fatalf("expected differential_probe_triplet & MirageActive, got sigs=%+v mirage=%v", vDiff.Signals, vDiff.MirageActive)
	}

	// 2. HoneyGraph & Claude/IDE MCP discovery traps (/.claude/.credentials.json, /.mcp.json, /api/v1/topology/graph)
	// serve SlotHoneyGraph + ratcheted X-Cursor-Lease, and cross-IP replay updates bandit outcome + hard actor link.
	hgIP1 := "198.51.100.212"
	hgIP2 := "203.0.113.213"
	rClaude, bClaude := doReq(http.MethodGet, "/.claude/.credentials.json", hgIP1, nil, "")
	if rClaude.StatusCode != http.StatusOK || !json.Valid([]byte(bClaude)) {
		t.Fatalf("/.claude/.credentials.json status=%d body=%s", rClaude.StatusCode, bClaude)
	}
	hits := s.tok.Scan(bClaude)
	if len(hits) == 0 || hits[0].Slot != token.SlotHoneyGraph {
		t.Fatalf("expected SlotHoneyGraph token in /.claude/.credentials.json, got %+v", hits)
	}
	lease := rClaude.Header.Get(decoy.CursorLeaseHeader)
	if !strings.HasPrefix(lease, "cl1.") {
		t.Fatalf("expected cl1. X-Cursor-Lease on /.claude/.credentials.json, got %q", lease)
	}

	_, _ = doReq(http.MethodGet, "/products", hgIP2, map[string]string{
		"Authorization":         "Bearer " + hits[0].Token,
		decoy.CursorLeaseHeader: lease,
	}, "")
	vHG2 := s.store.View(s.store.Get(hgIP2, chromeUA))
	if vHG2.Level != "deceive" || vHG2.Signals["honeytoken_used"] == 0 || vHG2.Signals["cursor_lease_pivot"] == 0 {
		t.Fatalf("cross-IP SlotHoneyGraph + lease replay failed: level=%s sigs=%+v", vHG2.Level, vHG2.Signals)
	}
}
