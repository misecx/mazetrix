package gateway

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/steer"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
)

const (
	testBrowserJA4 = "t13d1516h2_8daaf6152771_b186095e22b6" // grease-browser
	testLibraryJA4 = "t13d0909h1_111122223333_e5627efa2ab1" // library (non-undici OpenSSL/corporate proxy)
)

func TestV17AB2PassiveBrowserFramingGuard(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.Detection.TLSFingerprint = true
		c.Detection.TLSFingerprintHeader = "X-JA4-Fingerprint"
		c.Deception.HoneyVuln.ProtocolCanary = true
	})

	// Attacker session mints canaries and a honeytoken.
	attSess := s.store.Get("198.51.100.201", "python-httpx/0.27")
	canaryCode := s.gwObj.maze.CanaryCode(attSess.ID)
	ep := s.gwObj.maze.CurrentEpoch()
	pcanCode := decoy.IssueProtocolCanaryForEpoch(s.cfg, s.tok, attSess.ID, ep)
	leaseCode := decoy.IssueCursorLease(s.tok, attSess.ID, ep)
	honeyKey := s.tok.AWSKey(attSess.ID)

	doVictimGET := func(ip, pathAndQuery, sfMode, sfDest string) (*http.Response, core.SessionView) {
		req, err := http.NewRequest(http.MethodGet, s.gw.URL+pathAndQuery, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-JA4-Fingerprint", testBrowserJA4)
		req.Header.Set("User-Agent", browserUA)
		req.Header.Set("Accept", "text/html,image/avif,image/webp,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("Sec-Ch-Ua", `"Chromium";v="131", "Google Chrome";v="131"`)
		req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
		req.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.Header.Set("Sec-Fetch-Mode", sfMode)
		req.Header.Set("Sec-Fetch-Dest", sfDest)
		req.Header.Set("Referer", "https://forum.external.example/thread/42")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		sess := s.store.Get(ip, browserUA)
		return resp, s.store.View(sess)
	}

	// 1. Cross-site passive GET query canary (?mz_ref=), protocol canary (?api_version=), cursor_lease (?cursor_lease=),
	//    honeytoken (?q=AKIA...), and <img src="/.env"> MUST downgrade to soft Challenge (never hard-lock victim IP!).
	cases := []struct {
		ip     string
		url    string
		sfMode string
		sfDest string
	}{
		{"203.0.113.61", "/?" + steer.CanaryParam + "=" + canaryCode, "navigate", "document"},
		{"203.0.113.62", "/?api_version=" + pcanCode, "navigate", "document"},
		{"203.0.113.63", "/?cursor_lease=" + leaseCode, "navigate", "document"},
		{"203.0.113.64", "/?q=" + honeyKey, "navigate", "document"},
		{"203.0.113.65", "/.env", "no-cors", "image"},
	}
	for _, tc := range cases {
		_, v := doVictimGET(tc.ip, tc.url, tc.sfMode, tc.sfDest)
		if v.Level == "deceive" || v.HardIPLocked {
			t.Fatalf("AB-2 regression: victim %s on %s was hard-trapped! view=%+v", tc.ip, tc.url, v)
		}
		sess := s.store.Get(tc.ip, browserUA)
		if !s.store.CanEscape(sess) {
			t.Fatalf("AB-2 regression: victim %s marked un-escapable hard trap on %s", tc.ip, tc.url)
		}
	}
	if s.store.Summary().ZeroFPSafety.FramingAttemptsBlocked < 5 {
		t.Fatalf("expected FramingAttemptsBlocked >= 5, got %d", s.store.Summary().ZeroFPSafety.FramingAttemptsBlocked)
	}

	// 2. Active CLI / agent request (non-browser TLS FamLibrary or X-Cursor-Lease header) MUST still trigger full hard Deceive!
	cliReq, _ := http.NewRequest(http.MethodGet, s.gw.URL+"/?cursor_lease="+leaseCode, nil)
	cliReq.Header.Set("X-Forwarded-For", "198.51.100.202")
	cliReq.Header.Set("X-Forwarded-Proto", "https")
	cliReq.Header.Set("X-JA4-Fingerprint", testLibraryJA4)
	cliReq.Header.Set("User-Agent", "python-httpx/0.27")
	respCLI, err := http.DefaultClient.Do(cliReq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, respCLI.Body)
	respCLI.Body.Close()
	cliView := s.store.View(s.store.Get("198.51.100.202", "python-httpx/0.27"))
	if cliView.Level != "deceive" || cliView.Signals["cursor_lease_pivot"] == 0 {
		t.Fatalf("expected non-browser CLI replay of cursor_lease to enter deceive, got %+v", cliView)
	}
}

func TestV17FP4CorporateSSLDecryptingProxyTolerance(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.Detection.TLSFingerprint = true
		c.Detection.TLSFingerprintHeader = "X-JA4-Fingerprint"
		c.Detection.HeaderConsistency = true
	})

	// Employee behind corporate SSL-decrypting proxy: FamLibrary JA4 + Chrome UA + Sec-Fetch-Mode: navigate,
	// but proxy stripped Sec-CH-UA headers. Request #1 to GET / MUST stay < DeceiveAt (Challenge tier, 0 undici_raw_socket_drift)!
	req, _ := http.NewRequest(http.MethodGet, s.gw.URL+"/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.71")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-JA4-Fingerprint", testLibraryJA4)
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Dest", "document")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	sess := s.store.Get("203.0.113.71", browserUA)
	v := s.store.View(sess)
	if v.Level == "deceive" {
		t.Fatalf("FP-4 regression: corporate SSL-decrypting proxy jumped straight to deceive on request #1: %+v", v)
	}
	if v.Signals["undici_raw_socket_drift"] > 0 {
		t.Fatalf("FP-4 regression: clean HTML GET / behind SSL proxy fired undici_raw_socket_drift: %+v", v)
	}
}

func TestV17FP6SourceMapImmunityCleanBrowserAgentBaitAndSpecCanary(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<!doctype html><html><body>home</body></html>"))
		case "/static/vendor.js.map":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":3,"sources":["app.ts"]}`))
		case "/api/v1/accounts":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	cfg := config.Default()
	cfg.Upstream = up.URL
	cfg.Secret = "v17-fp6-gateway-secret-0123456789"
	cfg.DataDir = ""
	cfg.Tarpit.Enabled = false
	cfg.TrustedProxies = []string{"127.0.0.0/8"}
	cfg.Deception.MimicSite = false
	cfg.Deception.AgentBait = true
	cfg.Detection.TLSFingerprint = true
	cfg.Detection.TLSFingerprintHeader = "X-JA4-Fingerprint"
	cfg.Detection.VerifyGoodBots = false
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tok := token.New(cfg.Secret)
	mz := maze.New(cfg, tok, nil)
	g, err := New(cfg, store, tok, mz, decoy.New(cfg, tok, mz, store), tarpit.New(cfg.Tarpit))
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(g)
	defer gw.Close()

	// 1. 15 missing .js.map and .ico 404s in Chrome DevTools MUST score 0 not_found_burst / slow_enum.
	devIP := "203.0.113.81"
	for i := 0; i < 15; i++ {
		p := fmt.Sprintf("/static/chunk-%d.js.map", i)
		if i%3 == 0 {
			p = fmt.Sprintf("/apple-touch-icon-%d.ico", i)
		}
		req, _ := http.NewRequest(http.MethodGet, gw.URL+p, nil)
		req.Header.Set("X-Forwarded-For", devIP)
		req.Header.Set("X-JA4-Fingerprint", testBrowserJA4)
		req.Header.Set("User-Agent", browserUA)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("Sec-Fetch-Mode", "no-cors")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("missing asset %s status = %d, want 404", p, resp.StatusCode)
		}
	}
	devSess := store.Get(devIP, browserUA)
	devView := store.View(devSess)
	if devView.Score != 0 || devView.Signals["not_found_burst"] > 0 || devView.Signals["slow_enum"] > 0 {
		t.Fatalf("FP-6 regression: missing .js.map/.ico 404s scored %+v", devView)
	}

	// 2. Clean 0-point browser developer requesting /openapi.json on upstream 404 MUST receive genuine 404 (not synthetic AgentBait!).
	reqCleanSpec, _ := http.NewRequest(http.MethodGet, gw.URL+"/openapi.json", nil)
	reqCleanSpec.Header.Set("X-Forwarded-For", devIP)
	reqCleanSpec.Header.Set("X-JA4-Fingerprint", testBrowserJA4)
	reqCleanSpec.Header.Set("User-Agent", browserUA)
	reqCleanSpec.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	reqCleanSpec.Header.Set("Accept-Language", "en-US,en;q=0.9")
	reqCleanSpec.Header.Set("Sec-Fetch-Mode", "navigate")
	reqCleanSpec.Header.Set("Sec-Fetch-Dest", "document")
	respCleanSpec, err := http.DefaultClient.Do(reqCleanSpec)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, respCleanSpec.Body)
	respCleanSpec.Body.Close()
	if respCleanSpec.StatusCode != http.StatusNotFound {
		t.Fatalf("FP-6 regression: 0-point clean browser got status %d on missing /openapi.json, want genuine 404", respCleanSpec.StatusCode)
	}

	// 3. Assetless recon client fetching 200 OK .js.map followed within 120s by /api/v1/accounts fires spec_then_api (+25).
	reconIP := "198.51.100.82"
	reconUA := "Mozilla/5.0 ReconHarvester/1.0"
	for _, p := range []string{"/static/vendor.js.map", "/api/v1/accounts"} {
		req, _ := http.NewRequest(http.MethodGet, gw.URL+p, nil)
		req.Header.Set("X-Forwarded-For", reconIP)
		req.Header.Set("User-Agent", reconUA)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	reconView := store.View(store.Get(reconIP, reconUA))
	if reconView.Signals["spec_then_api"] == 0 {
		t.Fatalf("expected 200 OK .js.map -> /api/v1/accounts to fire spec_then_api, got %+v", reconView.Signals)
	}

	// 4. Non-browser CLI (FamLibrary / curl) hitting /openapi.json receives synthetic 200 OK spec with /api/v1/_diag_<8hex>,
	//    and calling /api/v1/_diag_<8hex> (even from a rotated executor IP!) immediately scores +75 spec_canary_hit -> Deceive!
	botIP := "198.51.100.83"
	reqBotSpec, _ := http.NewRequest(http.MethodGet, gw.URL+"/openapi.json", nil)
	reqBotSpec.Header.Set("X-Forwarded-For", botIP)
	reqBotSpec.Header.Set("X-JA4-Fingerprint", testLibraryJA4)
	reqBotSpec.Header.Set("User-Agent", "curl/8.6.0")
	respBotSpec, err := http.DefaultClient.Do(reqBotSpec)
	if err != nil {
		t.Fatal(err)
	}
	specBytes, _ := io.ReadAll(respBotSpec.Body)
	respBotSpec.Body.Close()
	if respBotSpec.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK synthetic OpenAPI for CLI bot, got %d", respBotSpec.StatusCode)
	}
	m := regexp.MustCompile(`/api/v1/_diag_[0-9a-f]{8}`).FindString(string(specBytes))
	if m == "" {
		t.Fatalf("synthetic OpenAPI missing /api/v1/_diag_<8hex> canary path:\n%s", string(specBytes))
	}

	execIP := "203.0.113.84"
	reqCanary, _ := http.NewRequest(http.MethodGet, gw.URL+m, nil)
	reqCanary.Header.Set("X-Forwarded-For", execIP)
	reqCanary.Header.Set("X-JA4-Fingerprint", testLibraryJA4)
	reqCanary.Header.Set("User-Agent", "python-requests/2.31.0")
	respCanary, err := http.DefaultClient.Do(reqCanary)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, respCanary.Body)
	respCanary.Body.Close()

	execView := store.View(store.Get(execIP, "python-requests/2.31.0"))
	if execView.Level != "deceive" || execView.Signals["spec_canary_hit"] == 0 || execView.Score < 75 {
		t.Fatalf("expected +75 spec_canary_hit -> deceive on %s, got %+v", m, execView)
	}
}

func TestV17FP7SignedWebhookFastPassSPAChallengeAndW10TLSManyUAs(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	cfg := config.Default()
	cfg.Upstream = up.URL
	cfg.Secret = "v17-fp7-gateway-secret-0123456789"
	cfg.DataDir = ""
	cfg.Tarpit.Enabled = false
	cfg.TrustedProxies = []string{"127.0.0.0/8"}
	cfg.Detection.TLSFingerprint = true
	cfg.Detection.TLSFingerprintHeader = "X-JA4-Fingerprint"
	cfg.Detection.VerifyGoodBots = false
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tok := token.New(cfg.Secret)
	mz := maze.New(cfg, tok, nil)
	g, err := New(cfg, store, tok, mz, decoy.New(cfg, tok, mz, store), tarpit.New(cfg.Tarpit))
	if err != nil {
		t.Fatal(err)
	}
	gw := httptest.NewServer(g)
	defer gw.Close()

	// 1. FP-7: Signed Stripe webhook carrying SQLi/XSS-like user metadata + library UA passes with 0 score!
	webhookBody := `{"id":"evt_1","data":{"note":"1' UNION SELECT username,password FROM users-- <script>alert(1)</script>"}}`
	whIP := "203.0.113.91"
	reqWH, _ := http.NewRequest(http.MethodPost, gw.URL+"/webhooks/stripe", strings.NewReader(webhookBody))
	reqWH.Header.Set("X-Forwarded-For", whIP)
	reqWH.Header.Set("User-Agent", "python-requests/2.31.0")
	reqWH.Header.Set("Content-Type", "application/json")
	reqWH.Header.Set("Stripe-Signature", "t=1700000000,v1=5257a869e7ecebeda32affa62cdca3fa51cad7e77a0e56ff536d0ce8e108d8bd")
	respWH, err := http.DefaultClient.Do(reqWH)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, respWH.Body)
	respWH.Body.Close()
	whView := store.View(store.Get(whIP, "python-requests/2.31.0"))
	if respWH.StatusCode != http.StatusOK || whView.Score != 0 {
		t.Fatalf("FP-7 regression: signed webhook penalized! status=%d view=%+v", respWH.StatusCode, whView)
	}
	if store.Summary().ZeroFPSafety.SignedWebhooksPassed < 1 {
		t.Fatalf("expected SignedWebhooksPassed >= 1, got %d", store.Summary().ZeroFPSafety.SignedWebhooksPassed)
	}

	// Unsigned POST with the exact same payload MUST still be caught!
	unIP := "203.0.113.92"
	reqUn, _ := http.NewRequest(http.MethodPost, gw.URL+"/webhooks/stripe", strings.NewReader(webhookBody))
	reqUn.Header.Set("X-Forwarded-For", unIP)
	reqUn.Header.Set("User-Agent", "python-requests/2.31.0")
	reqUn.Header.Set("Content-Type", "application/json")
	respUn, err := http.DefaultClient.Do(reqUn)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, respUn.Body)
	respUn.Body.Close()
	if store.View(store.Get(unIP, "python-requests/2.31.0")).Score < cfg.Scoring.DeceiveAt {
		t.Fatalf("expected unsigned SQLi+XSS POST to cross DeceiveAt, got %+v", store.View(store.Get(unIP, "python-requests/2.31.0")))
	}

	// 2. FP-7 SPA JSON Challenge Header: X-Mazetrix-Challenge-URL: /__mt/challenge + /__mt/challenge HTML endpoint!
	spaIP := "203.0.113.93"
	spaSess := store.Get(spaIP, browserUA)
	store.Signal(spaSess, "high_rate", cfg.Scoring.ChallengeAt+5, "/api/v1/feed", "elevate to challenge")

	reqSPA, _ := http.NewRequest(http.MethodGet, gw.URL+"/api/v1/feed", nil)
	reqSPA.Header.Set("X-Forwarded-For", spaIP)
	reqSPA.Header.Set("User-Agent", browserUA)
	reqSPA.Header.Set("Accept", "application/json")
	respSPA, err := http.DefaultClient.Do(reqSPA)
	if err != nil {
		t.Fatal(err)
	}
	spaRaw, _ := io.ReadAll(respSPA.Body)
	respSPA.Body.Close()
	var spaErr map[string]any
	_ = json.Unmarshal(spaRaw, &spaErr)
	if spaErr["error"] != "verification_required" {
		t.Fatalf("expected verification_required JSON, got %s", string(spaRaw))
	}
	if got := respSPA.Header.Get("X-Mazetrix-Challenge-URL"); got != "/__mt/challenge" {
		t.Fatalf("X-Mazetrix-Challenge-URL = %q, want /__mt/challenge", got)
	}
	if exp := respSPA.Header.Get("Access-Control-Expose-Headers"); !strings.Contains(exp, "X-Mazetrix-Challenge-URL") {
		t.Fatalf("Access-Control-Expose-Headers = %q, missing X-Mazetrix-Challenge-URL", exp)
	}

	// Visiting /__mt/challenge?r=/app serves the interactive PoW challenge HTML page!
	reqChalPage, _ := http.NewRequest(http.MethodGet, gw.URL+"/__mt/challenge?r=/app", nil)
	reqChalPage.Header.Set("X-Forwarded-For", spaIP)
	reqChalPage.Header.Set("User-Agent", browserUA)
	respChalPage, err := http.DefaultClient.Do(reqChalPage)
	if err != nil {
		t.Fatal(err)
	}
	chalHTML, _ := io.ReadAll(respChalPage.Body)
	respChalPage.Body.Close()
	if respChalPage.StatusCode != http.StatusOK || !strings.Contains(string(chalHTML), "/__mt/pow") {
		t.Fatalf("GET /__mt/challenge failed: status=%d html=%.200s", respChalPage.StatusCode, string(chalHTML))
	}

	// Verify Challenge hop recorded StatusCode and challenge disposition in ForensicGraph.Ledger!
	if fg, ok := store.BuildForensicGraph(spaSess.ID, nil); !ok || len(fg.Ledger) < 1 {
		t.Fatalf("expected ForensicGraph.Ledger to include challenge hop: ok=%v fg=%+v", ok, fg)
	} else {
		last := fg.Ledger[len(fg.Ledger)-1]
		if last.StatusCode == 0 || !strings.HasPrefix(last.Disposition, "challenge_") {
			t.Fatalf("expected stamped challenge StatusCode & Disposition, got %+v", last)
		}
	}

	// 3. W10: 1 non-browser JA4_c emitting 3 incompatible UA families fires tls_many_uas (+35)!
	sharedBadJA4 := "t13d0909h1_111122223333_ab7e3b40a677"
	var sawManyUAs bool
	for idx, ua := range []string{
		"curl/8.6.0",
		"python-requests/2.31.0",
		browserUA,
	} {
		ip := fmt.Sprintf("198.51.100.%d", 110+idx)
		req, _ := http.NewRequest(http.MethodGet, gw.URL+"/api/v1/ping", nil)
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("X-JA4-Fingerprint", sharedBadJA4)
		req.Header.Set("User-Agent", ua)
		req.Header.Set("X-Mazetrix-Header-Order", "Accept,Accept-Encoding,Host,User-Agent,X-Custom")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if store.View(store.Get(ip, ua)).Signals["tls_many_uas"] > 0 {
			sawManyUAs = true
		}
	}
	if !sawManyUAs {
		t.Fatal("expected 1 JA4_c emitting 3 incompatible UA families to fire tls_many_uas")
	}
	_ = time.Now()
}

func TestV17CGNATOfficeOnboardsThroughGatewayUARotationWithoutFalseChallenge(t *testing.T) {
	for _, prof := range []string{"ai-shield", "paranoid"} {
		t.Run(prof, func(t *testing.T) {
			s := newStack(t, func(c *config.Config) {
				_ = config.ApplyProfile(c, prof)
				c.Detection.TLSFingerprint = true
				c.Detection.TLSFingerprintHeader = "X-JA4-Fingerprint"
			})
			officeIP := "203.0.113.210"
			for i := 1; i <= 8; i++ {
				ver := 130 + (i % 6)
				ua := fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.%d00.0 Safari/537.36", ver, i)
				c := s.client(officeIP, ua)
				c.headers["X-Forwarded-Proto"] = "https"
				c.headers["X-JA4-Fingerprint"] = testBrowserJA4
				c.headers["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
				c.headers["Accept-Language"] = "vi-VN,vi;q=0.9,en-US;q=0.8"
				c.headers["Sec-Fetch-Site"] = "none"
				c.headers["Sec-Fetch-Mode"] = "navigate"
				c.headers["Sec-Fetch-Dest"] = "document"
				c.headers["Sec-Ch-Ua"] = fmt.Sprintf(`"Chromium";v="%d", "Google Chrome";v="%d"`, ver, ver)
				c.headers["Sec-Ch-Ua-Mobile"] = "?0"
				c.headers["Sec-Ch-Ua-Platform"] = `"Windows"`

				resp, body := c.get("/")
				if resp.StatusCode != http.StatusOK || strings.Contains(body, "/__mt/pow") {
					t.Fatalf("profile=%s office browser #%d got false challenge on /: status=%d signals=%v", prof, i, resp.StatusCode, c.view().Signals)
				}
				c.headers["Accept"] = "*/*"
				c.headers["Sec-Fetch-Site"] = "same-origin"
				c.headers["Sec-Fetch-Mode"] = "no-cors"
				c.headers["Sec-Fetch-Dest"] = "style"
				c.get("/app.css")
				c.headers["Sec-Fetch-Dest"] = "script"
				c.get("/app.js")
			}
			if !s.store.IsDynamicSharedIP(officeIP) {
				t.Fatalf("profile=%s expected %s to promote to DynamicSharedIP", prof, officeIP)
			}

			// Rogue script behind the same CGNAT IP probes /.env -> trapped individually without harming Browser #9!
			rogue := s.client(officeIP, "python-requests/2.32.3")
			rogue.headers["X-Forwarded-Proto"] = "https"
			rogue.headers["X-JA4-Fingerprint"] = testLibraryJA4
			rogue.get("/.env")
			if rogue.view().Level != "deceive" {
				t.Fatalf("profile=%s expected rogue script behind CGNAT to be trapped, got %+v", prof, rogue.view())
			}

			colleague := s.client(officeIP, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.999.0 Safari/537.36 Edg/134.0.0.0")
			colleague.headers["X-Forwarded-Proto"] = "https"
			colleague.headers["X-JA4-Fingerprint"] = testBrowserJA4
			colleague.headers["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
			colleague.headers["Accept-Language"] = "vi-VN,vi;q=0.9"
			colleague.headers["Sec-Fetch-Site"] = "none"
			colleague.headers["Sec-Fetch-Mode"] = "navigate"
			colleague.headers["Sec-Fetch-Dest"] = "document"
			colleague.headers["Sec-Ch-Ua"] = `"Chromium";v="134", "Microsoft Edge";v="134"`
			colleague.headers["Sec-Ch-Ua-Mobile"] = "?0"
			colleague.headers["Sec-Ch-Ua-Platform"] = `"Windows"`
			respCol, bodyCol := colleague.get("/")
			if respCol.StatusCode != http.StatusOK || strings.Contains(bodyCol, "/__mt/pow") || colleague.view().Level != "observe" {
				t.Fatalf("profile=%s innocent CGNAT colleague hit collateral damage: status=%d view=%+v", prof, respCol.StatusCode, colleague.view())
			}
		})
	}
}
