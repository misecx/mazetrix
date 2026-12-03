package gateway

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/botauth"
	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/demosite"
	"github.com/misecx/mazetrix/internal/detect"
	"github.com/misecx/mazetrix/internal/fingerprint"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
)

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func has(v core.SessionView, sig string) bool { return v.Signals[sig] > 0 }

func TestTLSHandshakeThatContradictsTheUserAgentIsFlagged(t *testing.T) {
	cfg := config.Default()
	up := httptest.NewServer(demosite.Handler())
	defer up.Close()
	cfg.Upstream, cfg.Secret, cfg.DataDir = up.URL, "gateway-test-secret", ""
	cfg.Deception.MimicSite, cfg.Detection.VerifyGoodBots = false, false
	cfg.Validate()
	store, _ := core.NewStore(cfg)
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

	get := func(ua string) core.SessionView {
		cl := srv.Client()
		req, _ := http.NewRequest("GET", srv.URL+"/", nil)
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "text/html")
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return store.View(store.Get("127.0.0.1", ua))
	}
	// Go's TLS stack claiming to be Chrome: caught.
	v := get(chromeUA)
	if !has(v, "tls_ua_mismatch") || v.FPFamily != fingerprint.FamLibrary || !strings.HasPrefix(v.FP, "t13") {
		t.Fatalf("Chrome UA over Go TLS: %+v", v)
	}
	// Honest client: no mismatch.
	if v := get("Go-http-client/1.1"); has(v, "tls_ua_mismatch") {
		t.Fatal("an honest library was flagged for its handshake")
	}
}

func TestBrowserHeadersAreCheckedOnlyOverHTTPS(t *testing.T) {
	s := newStack(t, nil)
	c := s.client("198.51.100.81", chromeUA)
	c.headers["Accept"] = "text/html"
	c.get("/")
	if has(c.view(), "header_mismatch") {
		t.Fatal("judged over plain HTTP")
	}
	c2 := s.client("198.51.100.82", chromeUA)
	c2.headers["Accept"] = "text/html"
	c2.headers["X-Forwarded-Proto"] = "https"
	c2.get("/")
	if !has(c2.view(), "header_mismatch") {
		t.Fatal("Chrome UA without Chrome's headers over HTTPS was not noticed")
	}
}

type dns struct{ ptr, a map[string][]string }

func (d dns) LookupAddr(_ context.Context, ip string) ([]string, error) {
	if v, ok := d.ptr[ip]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}
func (d dns) LookupHost(_ context.Context, h string) ([]string, error) {
	if v, ok := d.a[h]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func TestFakeGooglebotLosesItsPass(t *testing.T) {
	s := newStack(t, nil)
	s.gwObj.SetBotVerifier(detect.NewBotVerifierWith(dns{
		ptr: map[string][]string{"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."}},
		a:   map[string][]string{"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"}},
	}, time.Second))
	s.gwObj.cfg.Detection.VerifyGoodBots = true
	gb := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	real := s.client("66.249.66.1", gb)
	real.get("/.env")
	if real.view().BotStatus != detect.BotVerified {
		t.Fatalf("real Googlebot: %+v", real.view())
	}
	fake := s.client("203.0.113.66", gb)
	fake.get("/")
	fake.get("/search?q=1%27+UNION+SELECT+1--")
	v := fake.view()
	if v.BotStatus != detect.BotSpoofed || !has(v, "fake_good_bot") || v.Level != "deceive" {
		t.Fatalf("spoofed Googlebot: %+v", v)
	}
}

func TestUserAgentRotationIsNoticed(t *testing.T) {
	s := newStack(t, nil)
	var last *client
	for i := 0; i < 10; i++ {
		last = s.client("198.51.100.90", "Mozilla/5.0 Rotator/"+string(rune('a'+i)))
		last.get("/")
	}
	if !has(last.view(), "ua_rotation") {
		t.Fatalf("10 user agents from one address: %+v", last.view().Signals)
	}
}

func TestLLMsTxtLeadsAgentsIntoTheMaze(t *testing.T) {
	s := newStack(t, nil)
	c := s.client("198.51.100.91", "Mozilla/5.0 AI-Agent")
	resp, body := c.get("/llms.txt")
	if resp.StatusCode != 200 || !strings.Contains(body, "## Documentation") {
		t.Fatalf("llms.txt bait: %d %s", resp.StatusCode, body)
	}
	m := regexp.MustCompile(`\]\((/[a-z]+-[a-z2-7]{6}/[^)]+)\)`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no rotating trap link in llms.txt:\n%s", body)
	}
	if c.level() == core.Deceive {
		t.Fatal("reading llms.txt alone must not trap")
	}
	c.get(m[1])
	if c.level() != core.Deceive {
		t.Fatal("following the llms.txt link did not lead into the virtual world")
	}
	_, spec := s.client("198.51.100.92", "x").get("/openapi.json")
	if !strings.Contains(spec, `"openapi": "3.0.3"`) {
		t.Fatal("no OpenAPI bait")
	}
}

func TestDecoysWearTheSiteLayout(t *testing.T) {
	s := newStack(t, func(c *config.Config) { c.Deception.MimicSite = true })
	c := s.browser("198.51.100.93")
	c.get("/.env")
	_, page := c.get("/products")
	if !strings.Contains(page, `<link rel="stylesheet" href="/static/site.css">`) || !strings.Contains(page, `href="/products">Sản phẩm</a>`) {
		t.Fatalf("decoy does not carry the site's layout:\n%.600s", page)
	}
	if strings.Contains(page, "Gói Lưu trữ") {
		t.Fatal("real content leaked into the decoy")
	}
	if !strings.Contains(page, "/__mt/verify") {
		t.Fatal("the way out for people was lost in the site layout")
	}
	if strings.Contains(strings.ToLower(page), "<script") {
		t.Fatal("scripts of the real site must not run in decoys")
	}
}

func TestSensorCatchesWebdriverAndCreditsRealBrowsers(t *testing.T) {
	s := newStack(t, func(c *config.Config) { c.Detection.SensorJS = true })
	for _, wd := range []bool{true, false} {
		ip := "198.51.100.94"
		if !wd {
			ip = "198.51.100.95"
		}
		c := s.browser(ip)
		_, page := c.get("/")
		if !strings.Contains(page, `<script src="/__mt/s.js" async></script>`) {
			t.Fatal("no sensor in the page")
		}
		_, js := c.get("/__mt/s.js")
		k := regexp.MustCompile(`k:"([a-z2-7]+)"`).FindStringSubmatch(js)
		if k == nil {
			t.Fatalf("sensor key missing: %s", js)
		}
		c.headers["Content-Type"] = "application/json"
		body := `{"k":"` + k[1] + `","d":{"w":` + map[bool]string{true: "true", false: "false"}[wd] + `,"h":false,"cdp":false,"p":5}}`
		req, _ := http.NewRequest("POST", s.gw.URL+"/__mt/s", strings.NewReader(body))
		req.Header.Set("User-Agent", c.ua)
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		v := c.view()
		if wd && !has(v, "automation_js") {
			t.Fatalf("webdriver not reported: %v", v.Signals)
		}
		if !wd && (!has(v, "sensor_ok") || has(v, "automation_js")) {
			t.Fatalf("normal browser: %v", v.Signals)
		}
	}
}

func TestNewHoneytokensAreRecognised(t *testing.T) {
	s := newStack(t, nil)
	thief := s.client("198.51.100.96", "curl/8.5")
	_, env := thief.get("/.env")
	gh := regexp.MustCompile(`ghp_[0-9A-Za-z]{36}`).FindString(env)
	jwt := regexp.MustCompile(`INTERNAL_SERVICE_JWT=(\S+)`).FindStringSubmatch(env)
	if gh == "" || jwt == nil {
		t.Fatalf("no GitHub token or JWT in .env:\n%s", env)
	}
	user := s.client("192.0.2.77", "Mozilla/5.0")
	user.headers["Authorization"] = "Bearer " + jwt[1]
	user.get("/api/products")
	if !has(user.view(), "honeytoken_used") {
		t.Fatal("JWT honeytoken not recognised")
	}
	u2 := s.client("192.0.2.78", "git/2.43")
	u2.headers["Authorization"] = "token " + gh
	u2.get("/")
	if !has(u2.view(), "honeytoken_used") {
		t.Fatal("GitHub token not recognised")
	}
}

func TestStreamingInjectionKeepsCompression(t *testing.T) {
	s := newStack(t, nil)
	for _, gz := range []bool{true, false} {
		req, _ := http.NewRequest("GET", s.gw.URL+"/news/launch", nil)
		req.Header.Set("User-Agent", chromeUA)
		req.Header.Set("Accept", "text/html")
		req.Header.Set("X-Forwarded-For", "203.0.113.200")
		if gz {
			req.Header.Set("Accept-Encoding", "gzip")
		}
		tr := &http.Transport{DisableCompression: true}
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		body := raw
		if gz {
			if resp.Header.Get("Content-Encoding") != "gzip" {
				t.Fatal("gzip client received an uncompressed page")
			}
			zr, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			body, _ = io.ReadAll(zr)
		} else if resp.ContentLength >= 0 && int(resp.ContentLength) != len(raw) {
			t.Fatalf("Content-Length %d but %d bytes", resp.ContentLength, len(raw))
		}
		if !strings.Contains(string(body), "Đoạn 400.") || !hiddenLink.Match(body) {
			t.Fatalf("gzip=%v: page incomplete or bait missing", gz)
		}
	}
}

func TestVerifiedSignedAgentIsLetThrough(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	kid := botauth.Thumbprint(pub)
	s := newStack(t, func(c *config.Config) {
		c.Detection.WebBotAuth.Keys = map[string]string{kid: base64.RawURLEncoding.EncodeToString(pub)}
	})
	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest("GET", s.gw.URL+"/products", nil)
		req.Header.Set("User-Agent", "python-requests/2.32 PartnerAgent")
		req.Header.Set("X-Forwarded-For", "198.51.100.97")
		botauth.Sign(req, priv, kid, "https://partner.example", time.Minute)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if !strings.Contains(string(b), "Gói Lưu trữ") {
			t.Fatal("verified agent did not reach the real site")
		}
	}
	v := s.store.View(s.store.Get("198.51.100.97", "python-requests/2.32 PartnerAgent"))
	if v.Score != 0 || v.Agent != "https://partner.example" {
		t.Fatalf("verified agent: %+v", v)
	}
	// A forged signature counts against the client.
	c := s.client("198.51.100.98", "python-requests/2.32")
	c.headers["Signature-Input"] = `sig1=("@authority");keyid="` + kid + `";tag="web-bot-auth"`
	c.headers["Signature"] = "sig1=:AAAA:"
	c.get("/")
	if !has(c.view(), "bad_signature") {
		t.Fatal("forged signature not noticed")
	}
}

func TestMonitorProfileNeverBlocksRealPages(t *testing.T) {
	s := newStack(t, func(c *config.Config) { config.ApplyProfile(c, "monitor") })
	c := s.browser("198.51.100.99")
	c.get("/search?q=1%27+UNION+SELECT+1--")
	c.get("/products/1?f=../../../../etc/passwd")
	if c.level() != core.Deceive {
		t.Fatalf("scores must still be computed: %s", c.level())
	}
	if _, body := c.get("/products"); !strings.Contains(body, "Gói Lưu trữ") {
		t.Fatal("monitor profile kept a client from the real site")
	}
}

func TestAPIProfileAnswers429InsteadOfAPuzzle(t *testing.T) {
	s := newStack(t, func(c *config.Config) { config.ApplyProfile(c, "api") })
	c := s.client("198.51.100.100", "okhttp/4.12")
	c.headers["Accept"] = "application/json"
	c.get("/api/products?id=1%27+OR+%271%27=%271")
	if c.level() != core.Challenge {
		t.Fatalf("level %s", c.level())
	}
	resp, _ := c.get("/api/products")
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, body := s.client("198.51.100.101", "okhttp/4.12").get("/"); strings.Contains(body, "kb-archive") {
		t.Fatal("api profile must not add HTML bait")
	}
}

func TestRouterSendsEachHostToItsSiteAndDecoysUnknownHosts(t *testing.T) {
	upA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "site A") }))
	upB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "site B") }))
	defer upA.Close()
	defer upB.Close()
	root := config.Default()
	root.Secret, root.DataDir = "router-test-secret-0123", ""
	root.TrustedProxies = []string{"127.0.0.0/8"}
	root.Sites = []config.Site{
		{Name: "a", Hosts: []string{"a.example"}, Upstream: upA.URL, Profile: "balanced", Overrides: []byte(`{"tarpit":{"enabled":false}}`)},
		{Name: "b", Hosts: []string{"*.b.example"}, Upstream: upB.URL, Profile: "strict", Overrides: []byte(`{"tarpit":{"enabled":false}}`)},
	}
	if err := root.Validate(); err != nil {
		t.Fatal(err)
	}
	b := NewBuilder(time.Second)
	gws, err := b.Build(root)
	if err != nil {
		t.Fatal(err)
	}
	gws[0].cfg.Deception.UnknownHost = "decoy"
	srv := httptest.NewServer(NewRouter(gws))
	defer srv.Close()
	get := func(host, ip string, path ...string) string {
		p := "/"
		if len(path) > 0 {
			p = path[0]
		}
		req, _ := http.NewRequest("GET", srv.URL+p, nil)
		req.Host = host
		req.Header.Set("X-Forwarded-For", ip)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		x, _ := io.ReadAll(resp.Body)
		return string(x)
	}
	if get("a.example", "192.0.2.1") != "site A" || get("www.b.example:443", "192.0.2.1") != "site B" {
		t.Fatal("wrong routing")
	}
	if body := get("203.0.113.250", "192.0.2.9"); strings.Contains(body, "site A") || strings.Contains(body, "site B") {
		t.Fatal("bare IP host reached a real site")
	}
	// Shared reputation: trapped on A means suspected on B.
	get("a.example", "192.0.2.10", "/.env")
	if st := b.Stores()["b"]; st.Score(st.Get("192.0.2.10", "Mozilla/5.0")) == 0 {
		t.Fatal("reputation was not shared between sites")
	}
}

func TestAgentsAreToldToWait(t *testing.T) {
	s := newStack(t, nil)
	c := s.client("198.51.100.102", "python-httpx/0.27")
	c.get("/.env")
	n429 := 0
	for i := 0; i < 24; i++ {
		resp, _ := c.get("/kb-archive/d/runbooks/page-" + string(rune('a'+i)) + "-000001")
		if resp.StatusCode == 429 {
			n429++
			if resp.Header.Get("Retry-After") == "" {
				t.Fatal("429 without Retry-After")
			}
		}
	}
	if n429 == 0 || n429 > 14 {
		t.Fatalf("%d of 24 decoy answers were 429", n429)
	}
}

func TestVerifiedCrawlerIsToldAndNotTrapped(t *testing.T) {
	s := newStack(t, nil)
	s.gwObj.SetBotVerifier(detect.NewBotVerifierWith(dns{
		ptr: map[string][]string{
			"66.249.66.1": {"crawl-66-249-66-1.googlebot.com."},
			"34.1.2.3":    {"3.2.1.34.bc.googleusercontent.com."}, // any Google Cloud VM
		},
		a: map[string][]string{
			"crawl-66-249-66-1.googlebot.com":   {"66.249.66.1"},
			"3.2.1.34.bc.googleusercontent.com": {"34.1.2.3"},
		},
	}, time.Second))
	s.gwObj.cfg.Detection.VerifyGoodBots = true
	gb := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

	// robots.txt names today's rotating prefix, which the pages link to.
	today := s.gwObj.dailyPrefix(time.Now())
	if _, robots := s.client("66.249.66.1", gb).get("/robots.txt"); !strings.Contains(robots, "Disallow: "+today+"/") {
		t.Fatalf("robots.txt does not disallow the daily prefix %s:\n%s", today, robots)
	}
	// A verified crawler that follows the hidden link anyway gets a 404.
	real := s.client("66.249.66.1", gb)
	resp, _ := real.get(today + "/x")
	if v := real.view(); resp.StatusCode != http.StatusNotFound || v.Score != 0 || v.BotStatus != detect.BotVerified {
		t.Fatalf("verified Googlebot on a trap link: %d %+v", resp.StatusCode, v)
	}
	// A Google Cloud VM is not Googlebot.
	vm := s.client("34.1.2.3", gb)
	vm.get("/")
	if v := vm.view(); v.BotStatus != detect.BotSpoofed {
		t.Fatalf("Google Cloud VM claiming Googlebot: %+v", v)
	}
	// A good bot without published DNS names keeps no exemption.
	ddg := s.client("203.0.113.70", "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)")
	ddg.get("/search?q=1%27+UNION+SELECT+1--")
	if v := ddg.view(); v.Score == 0 {
		t.Fatalf("unverifiable good bot was not scored: %+v", v)
	}
}

// A browser opens several connections at once for its first page. Signals
// counted once must be counted once, and the race detector must stay quiet.
func TestParallelFirstRequests(t *testing.T) {
	s := newStack(t, nil)
	c := s.client("198.51.100.30", "python-requests/2.32.3")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); c.get("/") }()
	}
	wg.Wait()
	if n := c.view().Signals["library_ua"]; n != 1 {
		t.Fatalf("a once-only signal was counted %d times", n)
	}
}
