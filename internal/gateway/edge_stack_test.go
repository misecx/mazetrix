// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package gateway

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/demosite"
	"github.com/misecx/mazetrix/internal/fingerprint"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
)

func TestOriginPullTLSNoFalsePositiveAndJA4Preference(t *testing.T) {
	up := httptest.NewServer(demosite.Handler())
	defer up.Close()

	cfg := config.Default()
	cfg.Upstream = up.URL
	cfg.Secret = "origin-pull-tls-secret-01234567"
	cfg.DataDir = ""
	cfg.TrustedProxies = []string{"127.0.0.0/8"}
	cfg.Network.TrustOriginPullTLS = true
	cfg.Detection.TLSFingerprint = true
	cfg.Detection.TLSFingerprintHeader = "X-JA4-Fingerprint"
	cfg.Detection.HeaderConsistency = false
	cfg.Detection.VerifyGoodBots = false
	cfg.Deception.MimicSite = false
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
	reg := &fingerprint.Registry{}
	g.SetFingerprints(reg)

	srv := httptest.NewUnstartedServer(g)
	srv.TLS = reg.WrapTLS(&tls.Config{})
	srv.Config.ConnState = reg.ConnState
	srv.StartTLS()
	defer srv.Close()

	// 1. Real Chrome UA arriving over origin-pull Go TLS from a trusted proxy (127.0.0.1)
	// WITHOUT a forwarded JA4 header must NEVER trigger tls_ua_mismatch!
	req1, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	req1.Header.Set("User-Agent", chromeUA)
	req1.Header.Set("Accept", "text/html")
	req1.Header.Set("Accept-Language", "en-US")
	req1.Header.Set("X-Forwarded-For", "198.51.100.10")
	resp1, err := srv.Client().Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	resp1.Body.Close()

	v1 := store.View(store.Get("198.51.100.10", chromeUA))
	if v1.Signals["tls_ua_mismatch"] > 0 {
		t.Fatalf("P1-1 REGRESSION: origin-pull TLS from trusted proxy triggered tls_ua_mismatch: %+v", v1)
	}

	// 2. When a trusted proxy forwards a library JA4 header over TLS, forwarded JA4 MUST win!
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	req2.Header.Set("User-Agent", chromeUA)
	req2.Header.Set("Accept", "text/html")
	req2.Header.Set("Accept-Language", "en-US")
	req2.Header.Set("X-Forwarded-For", "198.51.100.11")
	req2.Header.Set("X-JA4-Fingerprint", "t13d190900_9dc949149365_97f8aa674fd9")
	resp2, err := srv.Client().Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	resp2.Body.Close()

	v2 := store.View(store.Get("198.51.100.11", chromeUA))
	if v2.Signals["tls_ua_mismatch"] == 0 || v2.FP != "t13d190900_9dc949149365_97f8aa674fd9" {
		t.Fatalf("forwarded JA4 header was not preferred over origin-pull TLS: %+v", v2)
	}
}

func TestUnifiedClientIPMultiHeaderPortRFC7239EdgeAntiSpoof(t *testing.T) {
	// 1. Ordered ClientIPHeaders + StripClientIPPort (IPv4:port, [IPv6]:port, quoted, CloudFront-Viewer-Address).
	s := newStack(t, func(c *config.Config) {
		c.TrustedProxies = []string{"10.0.0.0/8", "127.0.0.0/8"}
		c.Network.ClientIPHeaders = []string{"Incap-Client-IP", "CloudFront-Viewer-Address", "X-Forwarded-For"}
		c.Network.StripClientIPPort = true
		c.Network.SupportForwardedHeader = true
	})

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = "10.0.0.5:44321"
	req.Header.Set("Incap-Client-IP", `"198.51.100.10:46532"`)
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	if got := s.gwObj.ClientIP(req); got != "198.51.100.10" {
		t.Fatalf("Incap-Client-IP with port/quotes = %q, want 198.51.100.10", got)
	}

	reqCF := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqCF.RemoteAddr = "10.0.0.5:44321"
	reqCF.Header.Set("CloudFront-Viewer-Address", "[2001:db8::1]:443")
	if got := s.gwObj.ClientIP(reqCF); got != "2001:db8::1" {
		t.Fatalf("CloudFront-Viewer-Address IPv6:port = %q, want 2001:db8::1", got)
	}

	// 2. RFC 7239 Forwarded fallback when primary headers are absent.
	reqFwd := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqFwd.RemoteAddr = "10.0.0.5:44321"
	reqFwd.Header.Add("Forwarded", `for="198.51.100.44:55123";proto=https, for=10.0.0.9;proto=http`)
	if got := s.gwObj.ClientIP(reqFwd); got != "198.51.100.44" {
		t.Fatalf("RFC 7239 Forwarded = %q, want 198.51.100.44", got)
	}

	// Malformed/obfuscated rightmost Forwarded fails closed to peer IP.
	reqBadFwd := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqBadFwd.RemoteAddr = "10.0.0.5:44321"
	reqBadFwd.Header.Add("Forwarded", `for=198.51.100.44, for=_hidden`)
	if got := s.gwObj.ClientIP(reqBadFwd); got != "10.0.0.5" {
		t.Fatalf("obfuscated Forwarded = %q, want fail-closed 10.0.0.5", got)
	}

	// 3. EdgeProxyCIDRs anti-spoofing: internal LB (10.1.0.5) is in trusted_proxies
	// but NOT in edge_proxy_cidrs (10.2.0.0/24), so spoofed CF-Connecting-IP must be ignored!
	sEdge := newStack(t, func(c *config.Config) {
		c.TrustedProxies = []string{"10.1.0.0/24", "10.2.0.0/24"}
		c.Network.EdgeProxyCIDRs = []string{"10.2.0.0/24"}
		c.Network.ClientIPHeaders = []string{"CF-Connecting-IP", "X-Forwarded-For"}
	})

	spoofReq := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	spoofReq.RemoteAddr = "10.1.0.5:12345"
	spoofReq.Header.Set("CF-Connecting-IP", "10.99.1.1") // spoofed!
	spoofReq.Header.Set("X-Forwarded-For", "198.51.100.77")
	if got := sEdge.gwObj.ClientIP(spoofReq); got != "198.51.100.77" {
		t.Fatalf("EdgeProxyCIDRs failed to block spoofed CF-Connecting-IP from internal LB: got %q, want 198.51.100.77", got)
	}

	edgeReq := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	edgeReq.RemoteAddr = "10.2.0.10:12345"
	edgeReq.Header.Set("CF-Connecting-IP", "203.0.113.88")
	edgeReq.Header.Set("X-Forwarded-For", "198.51.100.77")
	if got := sEdge.gwObj.ClientIP(edgeReq); got != "203.0.113.88" {
		t.Fatalf("EdgeProxyCIDRs rejected legitimate edge peer: got %q, want 203.0.113.88", got)
	}
}

func TestMultiHeaderSecureHostHeaderAndPrefixHeader(t *testing.T) {
	// 1. Multi-header HTTPS detection via g.secure(r).
	s := newStack(t, func(c *config.Config) {
		c.TrustedProxies = []string{"127.0.0.0/8"}
		c.Network.SupportForwardedHeader = true
	})

	httpsCases := []struct {
		name string
		hdr  string
		val  string
	}{
		{"X-Forwarded-Proto", "X-Forwarded-Proto", "https"},
		{"CloudFront-Forwarded-Proto", "CloudFront-Forwarded-Proto", "https"},
		{"Front-End-Https", "Front-End-Https", "on"},
		{"X-Forwarded-Ssl", "X-Forwarded-Ssl", "on"},
		{"X-ARR-SSL", "X-ARR-SSL", "2048|256|C=US, O=Let's Encrypt|CN=app.example"},
		{"CF-Visitor", "CF-Visitor", `{"scheme":"https"}`},
		{"Forwarded", "Forwarded", `for=198.51.100.1;proto=https`},
	}
	for _, tc := range httpsCases {
		r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set(tc.hdr, tc.val)
		if !s.gwObj.secure(r) {
			t.Errorf("secure() failed to detect HTTPS for %s: %q", tc.name, tc.val)
		}
		// Must be false from untrusted peer.
		rUntrusted := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		rUntrusted.RemoteAddr = "198.51.100.9:1234"
		rUntrusted.Header.Set(tc.hdr, tc.val)
		if s.gwObj.secure(rUntrusted) {
			t.Errorf("secure() trusted %s from untrusted peer", tc.name)
		}
	}

	// 2. Router honors HostHeader when peer is in trusted_proxies.
	upA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "SITE_A")
	}))
	defer upA.Close()
	upB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "SITE_B")
	}))
	defer upB.Close()

	root := config.Default()
	root.Secret = "router-hostheader-secret-0123456"
	root.DataDir = ""
	root.TrustedProxies = []string{"127.0.0.0/8"}
	root.UpstreamProfile = "nginx-proxy"
	root.Deception.MimicSite = false
	root.Detection.VerifyGoodBots = false
	root.Sites = []config.Site{
		{Name: "a", Hosts: []string{"a.example"}, Upstream: upA.URL, UpstreamProfile: "nginx-proxy"},
		{Name: "b", Hosts: []string{"b.example"}, Upstream: upB.URL, UpstreamProfile: "nginx-proxy"},
	}
	if err := root.Validate(); err != nil {
		t.Fatal(err)
	}
	b := NewBuilder(time.Second)
	gws, err := b.Build(root)
	if err != nil {
		t.Fatal(err)
	}
	rt := NewRouter(gws)

	reqHost := httptest.NewRequest(http.MethodGet, "http://internal-backend/", nil)
	reqHost.RemoteAddr = "127.0.0.1:4444"
	reqHost.Host = "internal-backend"
	reqHost.Header.Set("X-Forwarded-Host", "b.example")
	reqHost.Header.Set("X-Forwarded-For", "198.51.100.30")
	reqHost.Header.Set("User-Agent", chromeUA)
	reqHost.Header.Set("Accept", "text/html")
	reqHost.Header.Set("Accept-Language", "en-US")
	rrHost := httptest.NewRecorder()
	rt.ServeHTTP(rrHost, reqHost)
	if !strings.Contains(rrHost.Body.String(), "SITE_B") {
		t.Fatalf("Router did not route via trusted X-Forwarded-Host: body=%q", rrHost.Body.String())
	}

	// Untrusted peer must NOT be able to override Host via X-Forwarded-Host.
	reqUntrustedHost := httptest.NewRequest(http.MethodGet, "http://a.example/", nil)
	reqUntrustedHost.RemoteAddr = "198.51.100.31:4444"
	reqUntrustedHost.Host = "a.example"
	reqUntrustedHost.Header.Set("X-Forwarded-Host", "b.example")
	reqUntrustedHost.Header.Set("User-Agent", chromeUA)
	reqUntrustedHost.Header.Set("Accept", "text/html")
	reqUntrustedHost.Header.Set("Accept-Language", "en-US")
	rrUntrustedHost := httptest.NewRecorder()
	rt.ServeHTTP(rrUntrustedHost, reqUntrustedHost)
	if !strings.Contains(rrUntrustedHost.Body.String(), "SITE_A") {
		t.Fatalf("Router trusted X-Forwarded-Host from untrusted peer: body=%q", rrUntrustedHost.Body.String())
	}

	// 3. PrefixHeader prefixes /__mt/ URLs and sanitizes malicious values.
	sPre := newStack(t, func(c *config.Config) {
		c.Network.PrefixHeader = "X-Forwarded-Prefix"
		c.Detection.SensorJS = true
	})
	if got := sanitizeForwardedPrefix("/app/"); got != "/app" {
		t.Fatalf("sanitizeForwardedPrefix(/app/) = %q, want /app", got)
	}
	for _, bad := range []string{"//evil.com", "/app/../etc", `/app"<script>`, "http://evil", "/app?x=1"} {
		if got := sanitizeForwardedPrefix(bad); got != "" {
			t.Errorf("sanitizeForwardedPrefix(%q) = %q, want empty", bad, got)
		}
	}
	c := sPre.browser("198.51.100.32")
	c.headers["X-Forwarded-Prefix"] = "/portal"
	_, page := c.get("/")
	if !strings.Contains(page, `<script src="/portal/__mt/s.js"`) {
		t.Fatalf("expected /portal/__mt/s.js in injected page: %s", page)
	}
	_, js := c.get("/__mt/s.js")
	if !strings.Contains(js, `"/portal/__mt/s"`) {
		t.Fatalf("expected /portal/__mt/s in sensor JS: %s", js)
	}
}

func TestHealthcheckBypassAndAtomicLiveCIDRRefresh(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.TrustedProxies = []string{"127.0.0.0/8"}
		c.Network.BypassHealthchecks = true
		c.Network.HealthcheckUserAgents = []string{"ELB-HealthChecker/2.0", "BIG-IP"}
	})

	// 1. Direct probe from trusted proxy with NO forwarded client-IP header and empty UA -> allow, 0 score.
	probeNoXFF := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	probeNoXFF.RemoteAddr = "127.0.0.1:54321"
	if dec := s.gwObj.InspectRequest(nil, probeNoXFF); dec.Action != "allow" || dec.Session != nil {
		t.Fatalf("trusted healthcheck without XFF was not bypassed: %+v", dec)
	}

	// 2. Recognized healthcheck UA directly from trusted proxy (NO forwarded client-IP header) -> allow.
	probeUA := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	probeUA.RemoteAddr = "127.0.0.1:54321"
	probeUA.Header.Set("User-Agent", "ELB-HealthChecker/2.0")
	if dec := s.gwObj.InspectRequest(nil, probeUA); dec.Action != "allow" || dec.Session != nil {
		t.Fatalf("trusted direct healthcheck UA was not bypassed: %+v", dec)
	}

	// 3. P0 regression: proxied external attacker behind trusted proxy spoofing ELB-HealthChecker/2.0
	// with X-Forwarded-For set MUST NOT bypass deception!
	proxiedSpoof := httptest.NewRequest(http.MethodGet, "http://example.com/.env", nil)
	proxiedSpoof.RemoteAddr = "127.0.0.1:54321"
	proxiedSpoof.Header.Set("X-Forwarded-For", "198.51.100.55")
	proxiedSpoof.Header.Set("User-Agent", "ELB-HealthChecker/2.0")
	if dec := s.gwObj.InspectRequest(nil, proxiedSpoof); dec.Action != "deceive" {
		t.Fatalf("P0 REGRESSION: proxied attacker spoofing ELB-HealthChecker/2.0 bypassed deception: %+v", dec)
	}

	// 4. Untrusted peer spoofing healthcheck UA on /.env must NOT bypass!
	spoofProbe := httptest.NewRequest(http.MethodGet, "http://example.com/.env", nil)
	spoofProbe.RemoteAddr = "198.51.100.56:54321"
	spoofProbe.Header.Set("User-Agent", "ELB-HealthChecker/2.0")
	if dec := s.gwObj.InspectRequest(nil, spoofProbe); dec.Action != "deceive" {
		t.Fatalf("untrusted peer spoofing healthcheck UA bypassed deception: %+v", dec)
	}

	// 4. Atomic live CIDR refresh under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			r.RemoteAddr = "10.77.1.2:443"
			r.Header.Set("X-Forwarded-For", "198.51.100.88")
			for j := 0; j < 100; j++ {
				_ = s.gwObj.ClientIP(r)
				_ = s.gwObj.IsSharedIP("100.64.0.1")
				_ = s.gwObj.isAllowlisted("198.51.100.88")
			}
		}()
	}
	next := *s.store.Config()
	next.TrustedProxies = []string{"127.0.0.0/8", "10.77.0.0/16"}
	next.AllowCIDRs = []string{"198.51.100.88/32"}
	next.SharedIPCIDRs = []string{"100.64.0.0/10"}
	next.Network.UpstreamTimeoutSec = 30
	s.store.SetConfig(&next)
	s.gwObj.RefreshRuntimeConfig()
	wg.Wait()

	if !s.gwObj.isAllowlisted("198.51.100.88") || !s.gwObj.IsSharedIP("100.64.0.1") {
		t.Fatal("RefreshRuntimeConfig did not activate updated AllowCIDRs/SharedIPCIDRs")
	}
	reqLive := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqLive.RemoteAddr = "10.77.1.2:443"
	reqLive.Header.Set("X-Forwarded-For", "203.0.113.7")
	if got := s.gwObj.ClientIP(reqLive); got != "203.0.113.7" {
		t.Fatalf("live-refreshed TrustedProxies got %q, want 203.0.113.7", got)
	}
}

func TestEvaluateDryRunComprehensive(t *testing.T) {
	cfg, err := config.PreviewConfig("balanced", "wordpress", "f5-awaf")
	if err != nil {
		t.Fatal(err)
	}
	cfg.TrustedProxies = []string{"10.0.0.0/8"}

	// 1. Safe Gutenberg POST with HTML -> allow, matched /wp-json/wp/v2/, no payload_xss!
	reqWP := httptest.NewRequest(http.MethodPost, "http://shop.example/wp-json/wp/v2/posts", nil)
	reqWP.RemoteAddr = "10.0.0.2:443"
	reqWP.Header.Set("X-Forwarded-For", "198.51.100.1")
	reqWP.Header.Set("User-Agent", chromeUA)
	reqWP.Header.Set("Accept", "application/json")
	resWP := EvaluateDryRun(cfg, reqWP, `{"content":"<script>ok()</script>"}`)
	if resWP.Action != "allow" || resWP.MatchedSafeRoute != "/wp-json/wp/v2/" || !resWP.WAFSafeDecoy {
		t.Fatalf("DryRun WordPress Gutenberg unexpected result: %+v", resWP)
	}
	if resWP.StackProfile != "wordpress" || resWP.UpstreamProfile != "f5-awaf" {
		t.Fatalf("DryRun missing profiles: %+v", resWP)
	}
	for _, f := range resWP.Findings {
		if f == "payload_xss" {
			t.Fatalf("DryRun fired payload_xss despite SkipPayloadClasses: %+v", resWP)
		}
	}

	// 2. Fallback404 decoy path in fallback_404 mode.
	reqDecoy := httptest.NewRequest(http.MethodGet, "http://shop.example/wp-config.php.bak", nil)
	reqDecoy.RemoteAddr = "10.0.0.2:443"
	reqDecoy.Header.Set("X-Forwarded-For", "198.51.100.2")
	reqDecoy.Header.Set("User-Agent", chromeUA)
	reqDecoy.Header.Set("Accept", "text/html")
	resDecoy := EvaluateDryRun(cfg, reqDecoy, "")
	if !resDecoy.Fallback404 || resDecoy.TrapScore != 80 {
		t.Fatalf("DryRun fallback_404 decoy unexpected: %+v", resDecoy)
	}

	// 3. Trusted F5 healthcheck -> healthcheck_bypass.
	reqHC := httptest.NewRequest(http.MethodGet, "http://shop.example/", nil)
	reqHC.RemoteAddr = "10.0.0.2:443"
	resHC := EvaluateDryRun(cfg, reqHC, "")
	if resHC.Action != "allow" || resHC.Reason != "healthcheck_bypass" {
		t.Fatalf("DryRun healthcheck unexpected: %+v", resHC)
	}

	// 4. Scanner + SQLi -> deceive.
	reqAtk := httptest.NewRequest(http.MethodGet, "http://shop.example/search?q=1%27+UNION+SELECT+1,2--", nil)
	reqAtk.RemoteAddr = "10.0.0.2:443"
	reqAtk.Header.Set("X-Forwarded-For", "198.51.100.3")
	reqAtk.Header.Set("User-Agent", "sqlmap/1.8")
	resAtk := EvaluateDryRun(cfg, reqAtk, "")
	if resAtk.Action != "deceive" || len(resAtk.Findings) == 0 {
		t.Fatalf("DryRun attacker unexpected: %+v", resAtk)
	}
}
