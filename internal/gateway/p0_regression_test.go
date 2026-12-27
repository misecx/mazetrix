// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package gateway

import (
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/pow"
	"github.com/misecx/mazetrix/internal/steer"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
)

func TestP001HealthzTraversalCannotBypass(t *testing.T) {
	s := newStack(t, nil)
	c := s.client("198.51.100.111", "sqlmap/1.8")
	c.get("/.env")
	if c.level() != core.Deceive {
		t.Fatalf("expected Deceive, got %v", c.level())
	}
	// Attempt /healthz/../products traversal while trapped — MUST NOT reach real upstream!
	resp, body := c.get("/healthz/../products")
	if strings.Contains(body, realMarker) {
		t.Fatalf("P0-01 REGRESSION: /healthz/../products bypassed Deceive! status=%d", resp.StatusCode)
	}
	// Direct /healthz must still bypass cleanly.
	hResp, hBody := c.get("/healthz")
	if hResp.StatusCode != 200 || !strings.Contains(hBody, "ok") {
		t.Fatalf("/healthz failed: status=%d body=%q", hResp.StatusCode, hBody)
	}
	// /./.env and /phpmyadmin (no trailing slash) must still trigger decoy_path.
	c2 := s.browser("198.51.100.112")
	c2.get("/./.env")
	if c2.level() != core.Deceive {
		t.Fatalf("P0-01 REGRESSION: /./.env evaded DecoyPaths: level=%v", c2.level())
	}
	c3 := s.browser("198.51.100.113")
	c3.get("/phpmyadmin")
	if c3.level() != core.Deceive {
		t.Fatalf("P0-01 REGRESSION: /phpmyadmin without slash evaded DecoyPaths: level=%v", c3.level())
	}
}

func TestP002XForwardedProtoPreservedBehindLB(t *testing.T) {
	var seenProto string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProto = r.Header.Get("X-Forwarded-Proto")
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><body>OK</body></html>"))
	}))
	defer up.Close()

	cfg := config.Default()
	cfg.Upstream = up.URL
	cfg.Secret = "p002-test-secret-01234567"
	cfg.DataDir = ""
	cfg.TrustedProxies = []string{"127.0.0.0/8"}
	cfg.Deception.MimicSite = false
	cfg.Detection.VerifyGoodBots = false
	cfg.Validate()
	store, _ := core.NewStore(cfg)
	tok := token.New(cfg.Secret)
	mz := maze.New(cfg, tok, nil)
	g, err := New(cfg, store, tok, mz, decoy.New(cfg, tok, mz, store), tarpit.New(cfg.Tarpit))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g)
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.5")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Accept-Language", "vi-VN")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Ch-Ua", `"Chromium";v="131"`)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if seenProto != "https" {
		t.Fatalf("P0-02 REGRESSION: X-Forwarded-Proto overwritten to %q, want \"https\"", seenProto)
	}
}

func TestP003MultiLineXFFSpoofingBlocked(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.AllowCIDRs = []string{"10.99.0.0/16"}
	})
	// Attacker injects allowlisted IP on XFF line 1 while outer proxy appends real attacker IP on line 2.
	req, _ := http.NewRequest("GET", s.gw.URL+"/.env", nil)
	req.Header.Add("X-Forwarded-For", "10.99.1.5")
	req.Header.Add("X-Forwarded-For", "198.51.100.200")
	req.Header.Set("User-Agent", "curl/8.5.0")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// Real attacker IP 198.51.100.200 MUST be resolved and trapped (not 10.99.1.5 allowlisted!).
	sess := s.store.Get("198.51.100.200", "curl/8.5.0")
	if s.store.Level(sess) != core.Deceive {
		t.Fatalf("P0-03 REGRESSION: multi-header XFF spoofed allowlist; attacker level=%v", s.store.Level(sess))
	}
}

func TestP004MonitorModeNeverHijacksRealPaths(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "REAL_WP_LOGIN:%s", r.URL.Path)
	}))
	defer up.Close()

	cfg := config.Default()
	config.ApplyProfile(cfg, "monitor")
	cfg.Upstream = up.URL
	cfg.Secret = "p004-test-secret-01234567"
	cfg.DataDir = ""
	cfg.TrustedProxies = []string{"127.0.0.0/8"}
	cfg.Deception.MimicSite = false
	cfg.Validate()
	store, _ := core.NewStore(cfg)
	tok := token.New(cfg.Secret)
	mz := maze.New(cfg, tok, nil)
	g, _ := New(cfg, store, tok, mz, decoy.New(cfg, tok, mz, store), tarpit.New(cfg.Tarpit))
	srv := httptest.NewServer(g)
	defer srv.Close()

	for _, p := range []string{"/wp-login.php", "/console", "/actuator/env"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(b), "REAL_WP_LOGIN:"+p) {
			t.Fatalf("P0-04 REGRESSION: monitor mode hijacked real path %s -> %q", p, string(b))
		}
	}
}

func TestP008SensorEndpointGatedAndNoGlobalTrustPoisoning(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.Detection.SensorJS = false
	})
	resp, _ := s.browser("198.51.100.120").get("/__mt/s.js")
	if resp.StatusCode != 404 {
		t.Fatalf("P0-08 REGRESSION: /__mt/s.js responded %d when SensorJS=false, want 404", resp.StatusCode)
	}
}

func TestP009OpenRedirectControlCharsBlocked(t *testing.T) {
	s := newStack(t, nil)
	a := s.client("198.51.100.121", "nikto/2.5.0")
	a.headers["Accept"] = "text/html"
	_, body := a.get("/")
	ch := regexp.MustCompile(`data-challenge="([^"]+)"`).FindStringSubmatch(body)[1]
	// Tab control-character open redirect payload /%09/evil.example
	resp, _ := a.get("/__mt/pow?c=" + url.QueryEscape(ch) + "&n=" + pow.Solve(ch) + "&r=%2F%09%2Fevil.example")
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Fatalf("P0-09 REGRESSION: control-char open redirect leaked Location=%q", loc)
	}
}

func TestP011StrictCSPHidesTrapWithoutInlineStyleAndNoFalseNoJS(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'none'")
		w.Write([]byte("<!doctype html><html><body><h1>Bank Portal</h1></body></html>"))
	}))
	defer up.Close()

	cfg := config.Default()
	config.ApplyProfile(cfg, "strict")
	cfg.Upstream = up.URL
	cfg.Secret = "p011-test-secret-01234567"
	cfg.DataDir = ""
	cfg.TrustedProxies = []string{"127.0.0.0/8"}
	cfg.Deception.MimicSite = false
	cfg.Detection.VerifyGoodBots = false
	cfg.Validate()
	store, _ := core.NewStore(cfg)
	tok := token.New(cfg.Secret)
	mz := maze.New(cfg, tok, nil)
	g, _ := New(cfg, store, tok, mz, decoy.New(cfg, tok, mz, store), tarpit.New(cfg.Tarpit))
	srv := httptest.NewServer(g)
	defer srv.Close()

	for i := 0; i < 8; i++ {
		req, _ := http.NewRequest("GET", fmt.Sprintf("%s/page-%d", srv.URL, i), nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.88")
		req.Header.Set("User-Agent", browserUA)
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Accept-Language", "vi-VN")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		body := string(b)
		if strings.Contains(body, `style="position:absolute`) {
			t.Fatalf("P0-11 REGRESSION: inline style emitted despite strict style-src 'self': %s", body)
		}
		if !strings.Contains(body, " hidden>") {
			t.Fatalf("P0-11 REGRESSION: missing CSP-safe hidden attribute on trap link: %s", body)
		}
		if strings.Contains(body, "/__mt/s.js") {
			t.Fatalf("P0-11 REGRESSION: injected s.js despite script-src 'none'")
		}
	}
	v := store.View(store.Get("203.0.113.88", browserUA))
	if v.Signals["no_js"] > 0 {
		t.Fatalf("P0-11 REGRESSION: false positive no_js triggered on strict-CSP site: %+v", v.Signals)
	}
}

func TestP012GzippedRobotsTxtNotCorrupted(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Upstream always gzips /robots.txt even if Accept-Encoding is omitted!
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		gz.Write([]byte("User-agent: *\nDisallow: /private\n"))
		gz.Close()
	}))
	defer up.Close()

	cfg := config.Default()
	cfg.Upstream = up.URL
	cfg.Secret = "p012-test-secret-01234567"
	cfg.DataDir = ""
	cfg.TrustedProxies = []string{"127.0.0.0/8"}
	cfg.Deception.MimicSite = false
	cfg.Validate()
	store, _ := core.NewStore(cfg)
	tok := token.New(cfg.Secret)
	mz := maze.New(cfg, tok, nil)
	g, _ := New(cfg, store, tok, mz, decoy.New(cfg, tok, mz, store), tarpit.New(cfg.Tarpit))
	srv := httptest.NewServer(g)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/robots.txt")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	txt := string(b)
	today := g.dailyPrefix(time.Now())
	if !strings.Contains(txt, "Disallow: /private") || !strings.Contains(txt, "Disallow: "+today+"/") {
		t.Fatalf("P0-12 REGRESSION: gzipped robots.txt corrupted: %q", txt)
	}
}

func TestP015EightUARotationCaughtAndJA4HeaderWorks(t *testing.T) {
	// 1. 8-UA fast burst from 1 IP must now trigger IP-level rate limit instead of slipping 176/176 pages!
	s := newStack(t, func(c *config.Config) {
		c.Scoring.RateLimit = 20
		c.Detection.IPRateMultiplier = 2 // IP cap = 40 req / 10s
	})
	caught := false
	for i := 0; i < 60; i++ {
		ua := fmt.Sprintf("Mozilla/5.0 (Windows NT 10.0) Chrome/131.0.%d.0 Safari/537.36", i%8)
		c := s.client("198.51.100.155", ua)
		c.headers["Accept"] = "text/html"
		c.headers["Accept-Language"] = "en-US"
		c.get("/products")
		if c.view().Signals["high_rate"] > 0 {
			caught = true
			break
		}
	}
	if !caught {
		t.Fatal("P0-15 REGRESSION: 8-UA rotation burst from 1 IP evaded IP-aggregate rate detection")
	}

	// 2. JA4 header from trusted LB must classify library vs Chrome UA!
	s2 := newStack(t, func(c *config.Config) {
		c.Detection.TLSFingerprintHeader = "X-JA4-Fingerprint"
	})
	c := s2.client("198.51.100.156", browserUA)
	c.headers["X-JA4-Fingerprint"] = "t13d190900_9dc949149365_97f8aa674fd9" // library TLS (no h2)
	c.headers["Accept"] = "text/html"
	c.get("/")
	if c.view().Signals["tls_ua_mismatch"] == 0 {
		t.Fatalf("P0-15 REGRESSION: JA4 header behind LB failed to trigger tls_ua_mismatch: %+v", c.view())
	}
}

func TestOPSECZeroVendorLeakOnPublicAndDeceptionSurfaces(t *testing.T) {
	s := newStack(t, nil)
	forbidden := []string{"mazetrix", "misecx", "phuongna", "metran"}

	// Check real page, robots.txt, llms.txt, PoW challenge page, and decoy world.
	c := s.client("198.51.100.199", "sqlmap/1.8")
	c.headers["Accept"] = "text/html"
	pages := []string{"/", "/robots.txt", "/llms.txt", "/.env", "/kb-archive/"}
	for _, p := range pages {
		resp, body := c.get(p)
		low := strings.ToLower(body)
		for _, w := range forbidden {
			if strings.Contains(low, w) {
				t.Errorf("OPSEC VIOLATION: %q leaked in body of %s", w, p)
			}
			for hk, hvals := range resp.Header {
				for _, hv := range hvals {
					if strings.Contains(strings.ToLower(hk+":"+hv), w) {
						t.Errorf("OPSEC VIOLATION: %q leaked in header %s: %s on %s", w, hk, hv, p)
					}
				}
			}
		}
	}
}

type countSink struct{ n int }

func (c *countSink) OnEvent(core.Event) { c.n++ }

func TestCrossIPAICanaryAndAddSinkDedupRegression(t *testing.T) {
	s := newStack(t, nil)

	// MEDIUM-02: IP A obtains a maze canary, then IP B presents it in X-Client-Trace -> IP B is caught!
	cA := s.client("198.51.100.210", "Mozilla/5.0")
	cA.get("/")
	sessA := cA.view()
	canary := s.gwObj.maze.CanaryCode(sessA.ID)
	if canary == "" {
		t.Fatal("expected non-empty Feistel AI canary")
	}

	cB := s.client("198.51.100.211", "Mozilla/5.0")
	cB.headers[steer.CanaryHeader] = canary
	cB.get("/")
	vB := cB.view()
	if vB.Signals["ai_canary"] == 0 || vB.Level != "deceive" {
		t.Fatalf("MEDIUM-02 REGRESSION: cross-IP AI canary was not caught on IP B: %+v", vB)
	}

	// MEDIUM-01: Adding the same EventSink twice (e.g. SIGHUP reload) MUST NOT duplicate events!
	sink := &countSink{}
	s.store.AddSink(sink)
	s.store.AddSink(sink)
	before := sink.n
	sess := s.store.Get("198.51.100.212", "test-ua")
	s.store.Signal(sess, "test_dedup", 10, "/", "once")
	if sink.n-before != 1 {
		t.Fatalf("MEDIUM-01 REGRESSION: AddSink duplicated event delivery (%d calls, want 1)", sink.n-before)
	}
}
