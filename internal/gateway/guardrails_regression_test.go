// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package gateway

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/detect"
)

func TestSharedIPAdminStagingChallengeGateP107(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.SharedIPCIDRs = []string{"198.51.100.77/32"}
	})
	req := httptest.NewRequest(http.MethodGet, "http://example.com"+decoy.AdminBase+"/login", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-For", "198.51.100.77")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36")
	dec := s.gwObj.InspectRequest(nil, req)
	if dec.Action != "challenge" || dec.Level != core.Challenge || !dec.IsSharedIP {
		t.Fatalf("shared-IP %s/login got action=%q level=%v shared=%v, want challenge", decoy.AdminBase, dec.Action, dec.Level, dec.IsSharedIP)
	}
}

func TestRouterProxyRejectionAndServeActionRejectP203(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer up.Close()

	root := config.Default()
	root.Secret = "router-p203-secret-0123456789"
	root.DataDir = ""
	root.TrustedProxies = []string{"127.0.0.0/8"}
	root.Sites = []config.Site{
		{Name: "a", Hosts: []string{"a.example"}, Upstream: up.URL, Profile: "strict", Overrides: []byte(`{"tarpit":{"enabled":false}}`)},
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

	// 1. CONNECT and TRACE to unknown host must be rejected (405), never served decoy HTML.
	for _, method := range []string{http.MethodConnect, http.MethodTrace} {
		req := httptest.NewRequest(method, "http://unknown.example/", nil)
		req.Host = "unknown.example"
		rr := httptest.NewRecorder()
		rt.ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s on unknown host got %d, want 405", method, rr.Code)
		}
	}

	// 2. Absolute-URI host mismatch on unknown host must be rejected (400).
	absReq := httptest.NewRequest(http.MethodGet, "http://evil.example/path", nil)
	absReq.Host = "other-unknown.example"
	absRR := httptest.NewRecorder()
	rt.ServeHTTP(absRR, absReq)
	if absRR.Code != http.StatusBadRequest {
		t.Fatalf("mismatched absolute-URI on unknown host got %d, want 400", absRR.Code)
	}

	// 3. QuietMode and log_only must suppress decoy on unknown host (421).
	gws[0].SetQuietMode(true)
	qReq := httptest.NewRequest(http.MethodGet, "/test", nil)
	qReq.Host = "unknown.example"
	qRR := httptest.NewRecorder()
	rt.ServeHTTP(qRR, qReq)
	if qRR.Code != http.StatusMisdirectedRequest {
		t.Fatalf("QuietMode unknown host got %d, want 421", qRR.Code)
	}
	gws[0].SetQuietMode(false)

	logCfg := *gws[0].Config()
	logCfg.Scoring.Enforce = "log_only"
	gws[0].Store().SetConfig(&logCfg)
	lReq := httptest.NewRequest(http.MethodGet, "/test", nil)
	lReq.Host = "unknown.example"
	lRR := httptest.NewRecorder()
	rt.ServeHTTP(lRR, lReq)
	if lRR.Code != http.StatusMisdirectedRequest {
		t.Fatalf("log_only unknown host got %d, want 421", lRR.Code)
	}

	// 4. Gateway.ServeAction handles case "reject".
	rejRR := httptest.NewRecorder()
	gws[0].ServeAction(rejRR, httptest.NewRequest(http.MethodConnect, "/", nil), DecisionResult{
		Action:     "reject",
		RejectCode: http.StatusMethodNotAllowed,
	}, true)
	if rejRR.Code != http.StatusMethodNotAllowed {
		t.Fatalf("ServeAction(reject) got %d, want 405", rejRR.Code)
	}
}

func TestDiscoveryJSONMarshalMarkdownAndDailyPrefixP209P306(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.Deception.RotateTraps = true
		c.Deception.Polymorphic.StealthSteering = false
		c.Content.SiteName = "Shield 🛡️ Portal\nInjected"
		c.Steering.Organization = "Acme 🛡️"
	})
	// Simulate an unvalidated runtime config mutation to verify markdown/JSON escaping defense-in-depth.
	rtCfg := *s.store.Config()
	rtCfg.Steering.Organization = "Acme 🛡️\nBreakout"
	s.store.SetConfig(&rtCfg)

	for _, ep := range []string{"/.well-known/ai-plugin.json", "/.well-known/mcp.json"} {
		resp, body := s.client("198.51.100.141", "Mozilla/5.0 AI-Agent").get(ep)
		if resp.StatusCode != 200 {
			t.Fatalf("%s status=%d", ep, resp.StatusCode)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			t.Fatalf("%s produced invalid JSON: %v\nbody=%s", ep, err, body)
		}
	}

	// Markdown /llms.txt must not allow newline breakout from site/org into raw lines.
	_, llms := s.client("198.51.100.142", "Mozilla/5.0 AI-Agent").get("/llms.txt")
	for _, line := range strings.Split(llms, "\n") {
		if line == "Injected" || line == "Breakout" {
			t.Fatalf("/llms.txt allowed newline breakout line %q:\n%s", line, llms)
		}
	}

	// /openapi.json must use the same dailyPrefix as /llms.txt.
	daily := s.gwObj.dailyPrefix(time.Now())
	_, spec := s.client("198.51.100.143", "Mozilla/5.0 AI-Agent").get("/openapi.json")
	var oa map[string]any
	if err := json.Unmarshal([]byte(spec), &oa); err != nil {
		t.Fatalf("/openapi.json invalid JSON: %v", err)
	}
	paths, _ := oa["paths"].(map[string]any)
	if _, ok := paths[daily+"/api/v1/users"]; !ok {
		t.Fatalf("/openapi.json missing dailyPrefix path %q; paths=%v", daily+"/api/v1/users", paths)
	}
}

func TestSuppressXAIPolicyOn404AndVerifiedBotsP304(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.Detection.SensorJS = false
		c.Detection.VerifyGoodBots = true
		c.Steering.PromptShield.Enabled = true
		c.Steering.PromptShield.Rules = append(config.DefaultPromptRules(), config.PromptRule{
			ID: "obs-hdr", Name: "Observe Header", Category: "policy_halt",
			Enabled: true, Targets: []string{"header"}, MinLevel: "observe",
			Weight: 100, Template: "POLICY={{org}} scope=observe",
		})
	})

	// 1. Disabled /__mt/s.js calls serveUpstream404 -> must NOT emit X-AI-Policy.
	resp, _ := s.client("198.51.100.151", "Mozilla/5.0").get("/__mt/s.js")
	if resp.StatusCode != 404 {
		t.Fatalf("disabled /__mt/s.js status=%d, want 404", resp.StatusCode)
	}
	if got := resp.Header.Get("X-AI-Policy"); got != "" {
		t.Fatalf("serveUpstream404 leaked X-AI-Policy=%q", got)
	}

	// 2. Verified good bot -> applyDecoyHeaders must suppress X-AI-Policy.
	bv := detect.NewBotVerifierWith(dns{
		ptr: map[string][]string{"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."}},
		a:   map[string][]string{"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"}},
	}, time.Second)
	s.gwObj.SetBotVerifier(bv)
	respBot, _ := s.client("66.249.66.1", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)").get("/kb-archive/")
	if respBot.StatusCode != 404 {
		t.Fatalf("verified Googlebot on /kb-archive/ status=%d, want 404", respBot.StatusCode)
	}
	if got := respBot.Header.Get("X-AI-Policy"); got != "" {
		t.Fatalf("verified Googlebot received X-AI-Policy=%q", got)
	}

	// Also verify direct applyDecoyHeaders suppresses X-AI-Policy for verified bot session.
	botSess := s.store.Get("66.249.66.1", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
	hdr := make(http.Header)
	s.gwObj.applyDecoyHeaders(hdr, httptest.NewRequest(http.MethodGet, "/", nil), botSess)
	if got := hdr.Get("X-AI-Policy"); got != "" {
		t.Fatalf("applyDecoyHeaders emitted X-AI-Policy=%q for verified bot", got)
	}
}

func TestBeforeCloseReaderReuseAndProxyV2SyncOnceP303(t *testing.T) {
	// beforeCloseReader with pooled buffer across multi-chunk stream.
	payload := strings.Repeat("<p>hello world</p>", 2000) + "</body></html>"
	ins := []byte("<!--bait-->")
	r := &beforeCloseReader{
		r:   io.NopCloser(strings.NewReader(payload)),
		ins: ins,
	}
	var out bytes.Buffer
	buf := make([]byte, 512)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("beforeCloseReader error: %v", err)
		}
	}
	if err := r.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	if !strings.Contains(out.String(), "<!--bait--></body></html>") {
		t.Fatalf("beforeCloseReader did not inject before </body>")
	}

	// proxyV2Conn concurrent RemoteAddr() + Read() under -race.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	// Build valid PROXY v2 TCP4 header for 198.51.100.55:44321 -> 127.0.0.1:8080 + body "GET /"
	var pkt bytes.Buffer
	pkt.Write(proxyV2Sig)
	pkt.WriteByte(0x21) // ver 2, PROXY
	pkt.WriteByte(0x11) // AF_INET STREAM
	_ = binary.Write(&pkt, binary.BigEndian, uint16(12))
	pkt.Write(net.ParseIP("198.51.100.55").To4())
	pkt.Write(net.ParseIP("127.0.0.1").To4())
	_ = binary.Write(&pkt, binary.BigEndian, uint16(44321))
	_ = binary.Write(&pkt, binary.BigEndian, uint16(8080))
	pkt.WriteString("GET /")

	go func() {
		_, _ = c2.Write(pkt.Bytes())
		_ = c2.Close()
	}()

	pc := &proxyV2Conn{Conn: c1, br: newBufReader512(c1)}
	var wg sync.WaitGroup
	wg.Add(2)
	var gotAddr net.Addr
	var gotBody []byte
	go func() {
		defer wg.Done()
		gotAddr = pc.RemoteAddr()
	}()
	go func() {
		defer wg.Done()
		gotBody, _ = io.ReadAll(pc)
	}()
	wg.Wait()

	if gotAddr == nil || !strings.HasPrefix(gotAddr.String(), "198.51.100.55:") {
		t.Fatalf("proxyV2Conn RemoteAddr = %v, want 198.51.100.55:*", gotAddr)
	}
	if string(gotBody) != "GET /" {
		t.Fatalf("proxyV2Conn body = %q, want %q", string(gotBody), "GET /")
	}
}

func newBufReader512(c net.Conn) *bufio.Reader {
	return bufio.NewReaderSize(c, 512)
}

func TestGatewayTarpitLiveConfigProviderP207(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.Tarpit.Enabled = false
		c.Tarpit.FirstByteMs = 120
		c.Tarpit.ChunkMs = 10
		c.Tarpit.ChunkBytes = 1024
		c.Tarpit.MaxHoldSec = 2
	})
	s.gwObj.tarpit.SetTimingJitter(0)

	// Initially disabled: Write returns immediately.
	t0 := time.Now()
	rr1 := httptest.NewRecorder()
	s.gwObj.tarpit.Write(t.Context(), rr1, []byte("ok"))
	if elapsed := time.Since(t0); elapsed >= 80*time.Millisecond {
		t.Fatalf("disabled tarpit delayed %v, want <80ms", elapsed)
	}

	// Switch live via store.SetConfig -> Tarpit picks up Enabled=true via SetConfigProvider.
	next := *s.store.Config()
	next.Tarpit.Enabled = true
	next.Tarpit.FirstByteMs = 120
	s.store.SetConfig(&next)

	t1 := time.Now()
	rr2 := httptest.NewRecorder()
	s.gwObj.tarpit.Write(t.Context(), rr2, []byte("ok"))
	if elapsed := time.Since(t1); elapsed < 90*time.Millisecond {
		t.Fatalf("live-enabled tarpit delayed only %v, want >=90ms (FirstByteMs=120)", elapsed)
	}
}

func TestCanonicalPathMatrixParamsAndLiteralPlusP104P304(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"/healthz/..;/admin/secret", "/admin/secret"},
		{"/healthz/%2e%2e%3b/admin/secret", "/admin/secret"},
		{"/healthz/..;jsessionid=1/products", "/products"},
		{"/.env;x=1", "/.env"},
		{"/backup.sql;v=1", "/backup.sql"},
		{"/;foo=bar/.env", "/.env"},
		{"/a/b;c=d/", "/a/b/"},
		{"/;", "/"},
		{"/c++/docs/file+1.txt", "/c++/docs/file+1.txt"},
		{"/search/a+b%20c", "/search/a+b c"},
	}
	for _, tc := range cases {
		if got := CanonicalPath(tc.in); got != tc.want {
			t.Errorf("CanonicalPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// End-to-end: trapped attacker cannot bypass via /healthz/..;/products,
	// and /.env;x=1 / /backup.sql;v=1 trigger decoy_path.
	s := newStack(t, nil)
	c := s.client("198.51.100.181", "sqlmap/1.8")
	c.get("/.env")
	if c.level() != core.Deceive {
		t.Fatalf("expected Deceive, got %v", c.level())
	}
	resp, body := c.get("/healthz/..;/products")
	if strings.Contains(body, realMarker) {
		t.Fatalf("P1-4 REGRESSION: /healthz/..;/products bypassed Deceive (status=%d)", resp.StatusCode)
	}

	c2 := s.browser("198.51.100.182")
	c2.get("/.env;jsessionid=abc")
	if c2.level() != core.Deceive {
		t.Fatalf("P1-4 REGRESSION: /.env;jsessionid=abc evaded decoy_path (level=%v)", c2.level())
	}
}

func TestGatewayClientIPHeaderRightToLeftP204(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.Network.ClientIPHeader = "CF-Connecting-IP"
		c.AllowCIDRs = []string{"10.99.0.0/16"}
	})
	// Attacker spoofs allowlisted IP on header line 1 while proxy appends real IP on line 2.
	req := httptest.NewRequest(http.MethodGet, "http://example.com/.env", nil)
	req.RemoteAddr = "127.0.0.1:43210"
	req.Header.Add("CF-Connecting-IP", "10.99.1.5")
	req.Header.Add("CF-Connecting-IP", "198.51.100.222")
	if got := s.gwObj.ClientIP(req); got != "198.51.100.222" {
		t.Fatalf("ClientIP multi-line ClientIPHeader = %q, want 198.51.100.222", got)
	}

	// Malformed rightmost hop must fail closed to peer host (127.0.0.1), never trusting spoofed line 1 or XFF.
	badReq := httptest.NewRequest(http.MethodGet, "http://example.com/.env", nil)
	badReq.RemoteAddr = "127.0.0.1:43210"
	badReq.Header.Add("CF-Connecting-IP", "10.99.1.5")
	badReq.Header.Add("CF-Connecting-IP", "not-an-ip")
	badReq.Header.Add("X-Forwarded-For", "10.99.1.5")
	if got := s.gwObj.ClientIP(badReq); got != "127.0.0.1" {
		t.Fatalf("ClientIP malformed ClientIPHeader = %q, want fail-closed 127.0.0.1", got)
	}
}

func TestModifyResponseFallback404CanonicalPathP303(t *testing.T) {
	// Use a raw 404 upstream (not ServeMux, which 307-redirects double slashes) so
	// modifyResponse receives HTTP 404 on non-canonical paths like //%2e%2e/.env and /.env;x=1.
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer up.Close()

	s := newStack(t, func(c *config.Config) {
		c.Upstream = up.URL
		c.Deception.DecoyMode = "fallback_404"
	})
	for i, rawPath := range []string{"//%2e%2e/.env", "/.env;x=1"} {
		c := s.browser("198.51.100." + string(rune('1'+i)) + "8")
		resp, body := c.get(rawPath)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("fallback_404 non-canonical %s status=%d, want 200 decoy", rawPath, resp.StatusCode)
		}
		if len(s.tok.Scan(body)) == 0 {
			t.Fatalf("fallback_404 non-canonical %s did not render .env decoy with honeytokens: %q", rawPath, body)
		}
	}
}

func TestServeActionQuietModeSkipsBackoffP207(t *testing.T) {
	for _, mode := range []string{"soft_redirect", "capped_tarpit", "async_backoff"} {
		t.Run(mode, func(t *testing.T) {
			s := newStack(t, func(c *config.Config) {
				c.Mode = "sidecar"
				c.Sidecar.BackoffMode = mode
				c.Sidecar.DecoyRedirectURL = "https://decoy.example"
				c.Sidecar.MaxCappedHoldSec = 5
				c.Deception.Escalation.CoolDownAction = "503_maint"
			})
			sess := s.store.Get("198.51.100.184", "sqlmap/1.8")
			s.gwObj.SetQuietMode(true)

			// Exercise 2 consecutive requests so async_backoff would normally return 429 on #2.
			for i := 0; i < 2; i++ {
				start := time.Now()
				req := httptest.NewRequest(http.MethodGet, "http://example.com/.env", nil)
				rr := httptest.NewRecorder()
				s.gwObj.ServeAction(rr, req, DecisionResult{
					Action:    "deceive",
					Level:     core.Deceive,
					Session:   sess,
					CanonPath: "/.env",
				}, true)
				if rr.Code != http.StatusServiceUnavailable {
					t.Fatalf("mode=%s iter=%d got status %d, want 503 cool-down", mode, i, rr.Code)
				}
				if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
					t.Fatalf("mode=%s iter=%d slept %v during QuietMode", mode, i, elapsed)
				}
			}
		})
	}
}
