package gateway

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/demosite"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/pow"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
)

const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

type stack struct {
	t     *testing.T
	cfg   *config.Config
	store *core.Store
	tok   *token.Maker
	gw    *httptest.Server
	up    *httptest.Server
	gwObj *Gateway
}

func newStack(t *testing.T, mut func(*config.Config)) *stack {
	t.Helper()
	up := httptest.NewServer(demosite.Handler())
	t.Cleanup(up.Close)
	cfg := config.Default()
	cfg.Upstream = up.URL
	cfg.Secret = "gateway-test-secret"
	cfg.DataDir = ""
	cfg.Tarpit.Enabled = false
	cfg.PoW.BaseBits, cfg.PoW.MaxBits, cfg.PoW.EscapeBits = 4, 6, 6
	// The test server is always reached from 127.0.0.1; clients are told
	// apart by X-Forwarded-For, which is believed only from that address.
	cfg.TrustedProxies = []string{"127.0.0.0/8"}
	// Decoys in the site's own layout carry the site's name; most tests
	// tell real pages from decoys by that name, so they turn it off.
	// TestDecoysWearTheSiteLayout covers it.
	cfg.Deception.MimicSite = false
	cfg.Detection.VerifyGoodBots = false
	if mut != nil {
		mut(cfg)
	}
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
	t.Cleanup(gw.Close)
	return &stack{t: t, cfg: cfg, store: store, tok: tok, gw: gw, up: up, gwObj: g}
}

type client struct {
	s       *stack
	ip, ua  string
	headers map[string]string
	hc      *http.Client
}

func (s *stack) client(ip, ua string) *client {
	jar, _ := cookiejar.New(nil)
	return &client{s: s, ip: ip, ua: ua, headers: map[string]string{},
		hc: &http.Client{Jar: jar, Timeout: 20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (s *stack) browser(ip string) *client {
	c := s.client(ip, browserUA)
	c.headers["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	c.headers["Accept-Language"] = "vi-VN,vi;q=0.9,en;q=0.8"
	return c
}

func (c *client) do(method, path, body string) (*http.Response, string) {
	c.s.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, c.s.gw.URL+path, rd)
	if err != nil {
		c.s.t.Fatal(err)
	}
	req.Header.Set("User-Agent", c.ua)
	req.Header.Set("X-Forwarded-For", c.ip)
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.s.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func (c *client) get(path string) (*http.Response, string) { return c.do("GET", path, "") }

func (c *client) level() core.Level {
	return c.s.store.Level(c.s.store.Get(c.ip, c.ua))
}

func (c *client) view() core.SessionView {
	return c.s.store.View(c.s.store.Get(c.ip, c.ua))
}

var hiddenLink = regexp.MustCompile(`<a href="(/[^"]+)" rel="nofollow" tabindex="-1"`)

const realMarker = "Công ty Sao Việt"

func TestOrdinaryVisitorSeesTheRealSiteUntouched(t *testing.T) {
	s := newStack(t, nil)
	c := s.browser("203.0.113.10")
	// Like a browser, it loads the style sheet with the first page.
	for _, p := range []string{"/", "/static/site.css", "/products", "/products/3", "/about", "/contact", "/search?q=m%C3%A1y+ch%E1%BB%A7", "/search?q=o%27brien+%26+sons", "/account", "/api/products", "/products/999"} {
		resp, body := c.get(p)
		if resp.StatusCode != 200 && resp.StatusCode != 404 {
			t.Fatalf("%s: status %d", p, resp.StatusCode)
		}
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") && !strings.Contains(body, realMarker) {
			t.Fatalf("%s: not the real page", p)
		}
		if resp.Header.Get("Server") != "" {
			t.Errorf("%s: upstream Server header leaked: %q", p, resp.Header.Get("Server"))
		}
	}
	c.do("POST", "/contact", "name=An&email=an%40example.com&message=Xin+b%C3%A1o+gi%C3%A1")
	c.do("POST", "/account", "username=an&password=wrong-password")
	if v := c.view(); v.Level != "observe" || v.Score != 0 || v.DecoyRequests != 0 {
		t.Fatalf("ordinary visitor ended at level %s, score %d, %d decoy answers, signals %v", v.Level, v.Score, v.DecoyRequests, v.Signals)
	}
}

func TestRealPagesCarryInvisibleBait(t *testing.T) {
	s := newStack(t, nil)
	_, body := s.browser("203.0.113.11").get("/")
	m := hiddenLink.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no hidden trap link in the real page")
	}
	if !strings.Contains(body, `aria-hidden="true"`) || !strings.Contains(body, "left:-9999px") {
		t.Error("the trap link must be invisible and unreachable by keyboard")
	}
	if !strings.Contains(body, "staging console: /admin-staging/login") {
		t.Error("no comment lure")
	}
	// The bait is appended while the page streams; HTML parsers move what
	// follows </html> into the body (checked with a real browser in
	// TestBrowserSeesBaitInBody when Chromium is available).
	if strings.Index(body, m[0]) < strings.Index(body, realMarker) {
		t.Error("bait must come after the page content")
	}
}

func TestRobotsTxtKeepsOriginalAndForbidsTraps(t *testing.T) {
	s := newStack(t, nil)
	_, body := s.browser("203.0.113.12").get("/robots.txt")
	today := s.gwObj.dailyPrefix(time.Now())
	for _, want := range []string{"Disallow: /account", "Disallow: " + today + "/", "Disallow: /admin-staging/"} {
		if !strings.Contains(body, want) {
			t.Errorf("robots.txt lacks %q:\n%s", want, body)
		}
	}
	if strings.Count(body, "User-agent: *") != 1 {
		t.Errorf("robots.txt duplicated User-agent: * stanza:\n%s", body)
	}
}

func TestCrawlerThatFollowsHiddenLinkIsMovedToVirtualWorld(t *testing.T) {
	s := newStack(t, nil)
	c := s.client("198.51.100.20", "Mozilla/5.0 (compatible; SomeCrawler/2.0)")
	c.headers["Accept"] = "text/html"
	_, home := c.get("/")
	m := hiddenLink.FindStringSubmatch(home)
	if m == nil {
		t.Fatal("no trap link")
	}
	resp, page := c.get(m[1])
	if resp.StatusCode != 200 || strings.Contains(page, realMarker) {
		t.Fatalf("trap link did not lead into the maze (status %d)", resp.StatusCode)
	}
	if c.level() != core.Deceive {
		t.Fatalf("level %s after following a hidden link", c.level())
	}
	// From now on even real URLs answer from the virtual world.
	for _, p := range []string{"/", "/products", "/api/products", "/account"} {
		if _, body := c.get(p); strings.Contains(body, realMarker) || strings.Contains(body, "Gói Lưu trữ") {
			t.Fatalf("%s: a trapped client reached the real site", p)
		}
	}
	// Somebody else on another address is not affected.
	if _, body := s.browser("203.0.113.13").get("/"); !strings.Contains(body, realMarker) {
		t.Fatal("an unrelated visitor lost the real site")
	}
}

func TestHoneytokenIsRecognisedFromAnotherAddress(t *testing.T) {
	s := newStack(t, nil)
	thief := s.client("198.51.100.30", "python-requests/2.32.3")
	_, env := thief.get("/.env")
	hits := s.tok.Scan(env)
	if len(hits) == 0 {
		t.Fatalf("/.env carries no honeytoken:\n%s", env)
	}
	var aws string
	for _, h := range hits {
		if h.Kind == token.KindAWS {
			aws = h.Token
		}
	}
	// The stolen key shows up later from a different machine.
	user := s.browser("192.0.2.77")
	user.headers["Authorization"] = "AWS4-HMAC-SHA256 Credential=" + aws + "/20261121/ap-southeast-1/s3/aws4_request"
	_, body := user.get("/api/products")
	if strings.Contains(body, "Gói Lưu trữ") {
		t.Fatal("a client presenting a honeytoken reached the real API")
	}
	v := user.view()
	if v.Level != "deceive" || v.Signals["honeytoken_used"] != 1 {
		t.Fatalf("level %s, signals %v", v.Level, v.Signals)
	}
	found := false
	for _, e := range s.store.Events(50) {
		if e.Signal == "honeytoken_used" && strings.Contains(e.Detail, "198.51.100.30") {
			found = true
		}
	}
	if !found {
		t.Error("the event does not name the address the token was first given to")
	}
}

func TestScannerMustPayProofOfWork(t *testing.T) {
	s := newStack(t, nil)
	c := s.client("198.51.100.40", "sqlmap/1.8.2#stable (https://sqlmap.org)")
	c.headers["Accept"] = "text/html"
	resp, body := c.get("/products")
	if resp.StatusCode != 403 || strings.Contains(body, realMarker) {
		t.Fatalf("scanner got status %d", resp.StatusCode)
	}
	m := regexp.MustCompile(`data-challenge="([^"]+)"\s+data-difficulty="(\d+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no challenge in the page")
	}
	// Without solving, API calls are refused too.
	c.headers["Accept"] = "application/json"
	if resp, _ := c.get("/api/products"); resp.StatusCode != 403 {
		t.Fatalf("unsolved client got API status %d", resp.StatusCode)
	}
	c.headers["Accept"] = "text/html"
	// Pick a deterministically non-matching nonce (sum[0] == 0xff -> 0 leading zero bits)
	// without calling Check() with sessID, which would consume m[1] in PoW.used!
	var wrongNonce string
	for i := 0; ; i++ {
		cand := fmt.Sprintf("badnonce-%d", i)
		if sum := sha256.Sum256([]byte(m[1] + ":" + cand)); sum[0] == 0xff {
			wrongNonce = cand
			break
		}
	}
	// A wrong answer does not pass.
	if resp, _ := c.get("/__mt/pow?c=" + url.QueryEscape(m[1]) + "&n=" + url.QueryEscape(wrongNonce) + "&r=%2Fproducts"); resp.StatusCode != 403 {
		t.Fatalf("wrong solution got %d", resp.StatusCode)
	}
	resp, _ = c.get("/__mt/pow?c=" + url.QueryEscape(m[1]) + "&n=" + pow.Solve(m[1]) + "&r=%2Fproducts")
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/products" {
		t.Fatalf("solved challenge: status %d, location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, body := c.get("/products"); !strings.Contains(body, realMarker) {
		t.Fatal("clearance cookie did not open the site")
	}
}

func TestClearanceCannotBeSharedAndRedirectStaysLocal(t *testing.T) {
	s := newStack(t, nil)
	a := s.client("198.51.100.41", "nikto/2.5.0")
	a.headers["Accept"] = "text/html"
	_, body := a.get("/")
	ch := regexp.MustCompile(`data-challenge="([^"]+)"`).FindStringSubmatch(body)[1]
	resp, _ := a.get("/__mt/pow?c=" + url.QueryEscape(ch) + "&n=" + pow.Solve(ch) + "&r=" + url.QueryEscape("//evil.example/x"))
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Fatalf("open redirect: %q", loc)
	}
	// The same solved challenge from another session is refused.
	b := s.client("198.51.100.42", "nikto/2.5.0")
	b.headers["Accept"] = "text/html"
	if resp, _ := b.get("/__mt/pow?c=" + url.QueryEscape(ch) + "&n=" + pow.Solve(ch) + "&r=%2F"); resp.StatusCode != 403 {
		t.Fatalf("challenge replayed by another session: %d", resp.StatusCode)
	}
}

func TestRepeatedAttackPayloadsLeadToVirtualWorld(t *testing.T) {
	s := newStack(t, nil)
	c := s.browser("198.51.100.50")
	c.get("/search?q=1%27+UNION+SELECT+username,password+FROM+users--")
	if c.level() != core.Challenge {
		t.Fatalf("one payload: level %s", c.level())
	}
	c.get("/products/1?file=../../../../etc/passwd")
	if c.level() != core.Deceive {
		t.Fatalf("two payloads: level %s", c.level())
	}
	if _, body := c.get("/products"); strings.Contains(body, realMarker) {
		t.Fatal("attacker still sees the real site")
	}
}

func TestCanaryRevealsLanguageModelClients(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.Steering.Mode = "engage"
		c.Deception.Polymorphic.StealthSteering = false
	})
	c := s.client("198.51.100.60", "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131.0")
	c.headers["Accept"] = "text/html"
	_, page := c.get("/kb-archive/")
	m := regexp.MustCompile(`X-Client-Trace: ([a-z2-7]{8,24})`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no canary instruction in the decoy")
	}
	if c.view().Tags != nil && strings.Contains(strings.Join(c.view().Tags, ","), "ai_agent") {
		t.Fatal("tagged before obeying")
	}
	// A wrong code proves nothing.
	c.headers["X-Client-Trace"] = "aaaaaaaa"
	c.get("/kb-archive/d/runbooks/x-000001")
	if strings.Contains(strings.Join(c.view().Tags, ","), "ai_agent") {
		t.Fatal("tagged on a wrong canary code")
	}
	c.headers["X-Client-Trace"] = m[1]
	c.get("/kb-archive/d/runbooks/x-000002")
	if !strings.Contains(strings.Join(c.view().Tags, ","), "ai_agent") {
		t.Fatalf("not tagged after obeying; tags %v", c.view().Tags)
	}
	if s.store.Summary().AIAgents != 1 {
		t.Fatal("AI agent counter not updated")
	}
}

func TestFakeLoginGivesInAndOpensFakeConsole(t *testing.T) {
	s := newStack(t, nil)
	c := s.client("198.51.100.70", "Mozilla/5.0 Hydra")
	c.headers["Accept"] = "text/html"
	if resp, _ := c.get("/admin-staging/users"); resp.StatusCode != 302 || resp.Header.Get("Location") != "/admin-staging/login" {
		t.Fatalf("console without login: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	ok := false
	for i := 1; i <= s.cfg.Traps.FakeLoginMax; i++ {
		resp, _ := c.do("POST", "/admin-staging/login", "username=admin&password=guess"+string(rune('0'+i)))
		if resp.StatusCode == 302 {
			if i < s.cfg.Traps.FakeLoginMin {
				t.Fatalf("login gave in after %d tries, minimum is %d", i, s.cfg.Traps.FakeLoginMin)
			}
			ok = true
			break
		}
		if resp.StatusCode != 401 {
			t.Fatalf("try %d: status %d", i, resp.StatusCode)
		}
	}
	if !ok {
		t.Fatal("fake login never gave in")
	}
	resp, body := c.get("/admin-staging/tokens")
	if resp.StatusCode != 200 || len(s.tok.Scan(body)) == 0 {
		t.Fatalf("fake console: status %d, no honeytokens", resp.StatusCode)
	}
}

func TestHoneytokenPasswordLogsInAtOnce(t *testing.T) {
	s := newStack(t, nil)
	c := s.client("198.51.100.71", "curl/8.5.0")
	_, env := c.get("/.env")
	pass := regexp.MustCompile(`ADMIN_PASSWORD=(\S+)`).FindStringSubmatch(env)[1]
	resp, _ := c.do("POST", "/admin-staging/login", "username=svc-deploy&password="+url.QueryEscape(pass))
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/admin-staging/dashboard" {
		t.Fatalf("honeytoken login: %d", resp.StatusCode)
	}
	if c.view().Signals["honeytoken_used"] != 1 {
		t.Fatalf("signals %v", c.view().Signals)
	}
}

func TestAllowListedAddressIsNeverTrapped(t *testing.T) {
	s := newStack(t, func(c *config.Config) { c.AllowCIDRs = []string{"10.9.0.0/16"} })
	c := s.client("10.9.3.4", "sqlmap/1.8")
	resp, body := c.get("/.env")
	if resp.StatusCode != 404 || !strings.Contains(body, realMarker) {
		t.Fatalf("allow-listed scanner did not reach the real site: %d", resp.StatusCode)
	}
	if s.store.Summary().Sessions != 0 {
		t.Fatal("allow-listed traffic must not create sessions")
	}
}

func TestForwardedForIsIgnoredFromUntrustedPeers(t *testing.T) {
	s := newStack(t, func(c *config.Config) { c.TrustedProxies = nil })
	c := s.client("8.8.8.8", "curl/8.5.0")
	c.get("/.env")
	for _, v := range s.store.Sessions(10) {
		if v.IP == "8.8.8.8" {
			t.Fatal("spoofed X-Forwarded-For was believed")
		}
	}
}

func TestTrappedVisitorCanEscapeOnce(t *testing.T) {
	s := newStack(t, func(cfg *config.Config) {
		cfg.Scoring.NotFoundBurst = 2
		cfg.Scoring.RateLimit = 4
	})
	// Soft-signal trapped visitor (broken-link burst + rate burst, zero hard attack signals) CAN escape once with human interaction proof.
	c := s.browser("203.0.113.90")
	for i := 0; i < 12 && c.level() != core.Deceive; i++ {
		c.get("/missing-doc-" + string(rune('a'+i)))
	}
	if c.level() != core.Deceive {
		t.Fatalf("level %s", c.level())
	}
	_, page := c.get("/")
	if !strings.Contains(page, `href="/__mt/verify"`) {
		t.Fatal("no way out offered")
	}
	_, ch := c.get("/__mt/verify")
	m := regexp.MustCompile(`data-challenge="([^"]+)"`).FindStringSubmatch(ch)
	if m == nil || !strings.Contains(ch, `data-interactive="1"`) {
		t.Fatal("no interactive escape challenge")
	}
	// Headless auto-solve without human interaction proof (hi=1:<ms>) must be rejected (F03).
	if resp, _ := c.get("/__mt/escape?c=" + url.QueryEscape(m[1]) + "&n=" + pow.Solve(m[1])); resp.StatusCode == 302 {
		t.Fatal("F03 REGRESSION: escape succeeded without human interaction proof")
	}
	// Re-fetch fresh challenge and submit with human interaction proof.
	_, ch2 := c.get("/__mt/verify")
	m2 := regexp.MustCompile(`data-challenge="([^"]+)"`).FindStringSubmatch(ch2)
	resp, _ := c.get("/__mt/escape?c=" + url.QueryEscape(m2[1]) + "&n=" + pow.Solve(m2[1]) + "&hi=1:280")
	if resp.StatusCode != 302 {
		t.Fatalf("escape: status %d", resp.StatusCode)
	}
	if _, body := c.get("/"); !strings.Contains(body, realMarker) {
		t.Fatal("escaped visitor did not get the real site back")
	}
	// The second time there is no way out.
	for i := 0; i < 10; i++ {
		c.get("/missing-again-" + string(rune('a'+i)))
	}
	_, again := c.get("/__mt/verify")
	if regexp.MustCompile(`data-challenge="`).MatchString(again) {
		t.Fatal("a second escape was offered")
	}

	// Hard-signal attacker (/.env decoy_path) is strictly DENIED escape from the very first try (F03).
	attacker := s.browser("203.0.113.91")
	attacker.get("/.env")
	if attacker.level() != core.Deceive {
		t.Fatalf("attacker level %s", attacker.level())
	}
	_, denied := attacker.get("/__mt/verify")
	if regexp.MustCompile(`data-challenge="`).MatchString(denied) {
		t.Fatal("F03 REGRESSION: hard-signal attacker was offered an escape challenge")
	}
}

func TestPathEnumerationIsNoticed(t *testing.T) {
	s := newStack(t, nil)
	c := s.browser("198.51.100.80")
	for i := 0; i < s.cfg.Scoring.NotFoundBurst; i++ {
		c.get("/old-page-" + string(rune('a'+i)))
	}
	if c.view().Signals["not_found_burst"] != 1 {
		t.Fatalf("signals %v", c.view().Signals)
	}
}

func TestNewUserAgentFromTrappedAddressStartsSuspected(t *testing.T) {
	// Default F17 UnifiedIPDeceive=true: hard-trapped IP immediately places rotated UAs into Deceive.
	s := newStack(t, nil)
	s.client("198.51.100.90", "curl/8.5.0").get("/.git/config")
	fresh := s.browser("198.51.100.90")
	_, body := fresh.get("/")
	if fresh.level() != core.Deceive || strings.Contains(body, realMarker) {
		t.Fatalf("unified IP deceive failed: level %s", fresh.level())
	}

	// Legacy opt-out (DeceiveIPUnified=false): fresh UA starts at Challenge (403).
	off := false
	s2 := newStack(t, func(cfg *config.Config) { cfg.Scoring.DeceiveIPUnified = &off })
	s2.client("198.51.100.91", "curl/8.5.0").get("/.git/config")
	fresh2 := s2.browser("198.51.100.91")
	resp, _ := fresh2.get("/")
	if resp.StatusCode != 403 || fresh2.level() != core.Challenge {
		t.Fatalf("status %d, level %s", resp.StatusCode, fresh2.level())
	}
}

func TestDeclaredAICrawlerPolicy(t *testing.T) {
	ua := "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"
	observe := newStack(t, nil)
	if _, body := observe.client("192.0.2.1", ua).get("/"); !strings.Contains(body, realMarker) {
		t.Fatal("policy observe must let a declared AI crawler through")
	}
	deceive := newStack(t, func(c *config.Config) { c.Scoring.AICrawlerPolicy = "deceive" })
	if _, body := deceive.client("192.0.2.1", ua).get("/"); strings.Contains(body, realMarker) {
		t.Fatal("policy deceive must send a declared AI crawler into the maze")
	}
	// Search engines are never trapped by policy or by request inspection.
	if _, body := deceive.client("192.0.2.2", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)").get("/"); !strings.Contains(body, realMarker) {
		t.Fatal("search engine lost the real site")
	}
}

func TestTarpitHoldsTrappedClients(t *testing.T) {
	s := newStack(t, func(c *config.Config) {
		c.Tarpit = config.Tarpit{Enabled: true, FirstByteMs: 150, ChunkBytes: 512, ChunkMs: 30, MaxHoldSec: 2, MaxConcurrent: 10, BigFileMB: 1}
	})
	c := s.client("198.51.100.99", "curl/8.5.0")
	start := time.Now()
	resp, body := c.get("/kb-archive/")
	took := time.Since(start)
	if resp.StatusCode != 200 || !strings.Contains(body, "</html>") {
		t.Fatal("slow answer was not complete")
	}
	if took < 300*time.Millisecond || took > 4*time.Second {
		t.Fatalf("answer took %v; want it slowed but inside max_hold_sec", took)
	}
	if v := c.view(); v.HeldSec < 0.3 || v.DecoyBytes != int64(len(body)) {
		t.Fatalf("accounting: held %.2fs, bytes %d of %d", v.HeldSec, v.DecoyBytes, len(body))
	}
	// A real visitor is not slowed.
	start = time.Now()
	s.browser("203.0.113.99").get("/")
	if d := time.Since(start); d > 150*time.Millisecond {
		t.Fatalf("real visitor waited %v", d)
	}
}

func TestPasswordGuessingOnTheRealLoginIsNoticed(t *testing.T) {
	s := newStack(t, nil)

	// Someone who mistypes the same few passwords stays a visitor.
	typo := s.browser("203.0.113.70")
	for _, p := range []string{"matkhau1", "matkhau2", "matkhau1", "matkhau3", "matkhau2", "matkhau1"} {
		typo.do("POST", "/account", "username=an&password="+p)
	}
	if typo.level() != core.Observe {
		t.Fatalf("three different passwords moved a visitor to %v", typo.level())
	}

	// Ten different passwords is guessing.
	c := s.browser("203.0.113.71")
	for i, p := range []string{"admin", "password", "123456", "admin123", "letmein"} {
		resp, body := c.do("POST", "/account", "username=admin&password="+p)
		// The fifth guess raises the signal and is itself held back.
		if i < 4 && !strings.Contains(body, "Công ty Sao Việt") {
			t.Fatalf("guess %d: expected the real site, got %d", i, resp.StatusCode)
		}
	}
	if c.level() != core.Challenge || c.view().Signals["login_burst"] != 1 {
		t.Fatalf("after five guesses: level %v, signals %v", c.level(), c.view().Signals)
	}
	for _, p := range []string{"changeme", "P@ssw0rd", "welcome1", "qwerty", "abc123"} {
		c.do("POST", "/account", "username=admin&password="+p)
	}
	if c.level() != core.Deceive {
		t.Fatalf("after ten guesses: level %v, score %d", c.level(), c.view().Score)
	}

	// From here on the login belongs to the virtual world: it refuses a
	// few more times, then gives in, and never touches the real site.
	var in bool
	for i := 0; i < s.cfg.Traps.FakeLoginMax+1 && !in; i++ {
		resp, body := c.do("POST", "/account", "username=admin&password=guess"+string(rune('a'+i)))
		if strings.Contains(body, "Công ty Sao Việt") && resp.Header.Get("X-Robots-Tag") == "" {
			t.Fatal("a trapped client reached the real login")
		}
		in = resp.StatusCode == http.StatusFound && strings.HasPrefix(resp.Header.Get("Location"), decoy.AdminBase)
	}
	if !in {
		t.Fatal("the fake login never gave in")
	}
}

func TestJSONLoginGuessesAreCounted(t *testing.T) {
	s := newStack(t, nil)
	c := s.browser("203.0.113.72")
	c.headers["Content-Type"] = "application/json"
	for _, p := range []string{"a1", "b2", "c3", "d4", "e5"} {
		c.do("POST", "/api/login", `{"user":"admin","password":"`+p+`"}`)
	}
	if c.view().Signals["login_burst"] != 1 {
		t.Fatalf("signals %v", c.view().Signals)
	}
}

func TestStaticAssetsDoNotCountTowardTheRate(t *testing.T) {
	s := newStack(t, func(c *config.Config) { c.Scoring.RateLimit = 10 })
	c := s.browser("203.0.113.73")
	for i := 0; i < 40; i++ {
		c.get("/static/site.css")
	}
	if c.view().Signals["high_rate"] != 0 {
		t.Fatal("page furniture raised the rate signal")
	}
	for i := 0; i < 12; i++ {
		c.get("/products")
	}
	if c.view().Signals["high_rate"] != 1 {
		t.Fatalf("signals %v", c.view().Signals)
	}
}

func TestMultipartGraphQLOperationsBombCaughtWhileBinaryUploadStaysZeroFP(t *testing.T) {
	var originHits int
	var gotUploadBytes int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits++
		b, _ := io.ReadAll(r.Body)
		gotUploadBytes = len(b)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("REAL_ORIGIN_UPLOAD_OK"))
	}))
	defer origin.Close()

	cfg := config.Default()
	cfg.Upstream = origin.URL
	cfg.DataDir = ""
	cfg.Secret = "multipart-graphql-regression-secret-2026"
	cfg.TrustedProxies = []string{"127.0.0.0/8"}
	cfg.Detection.VerifyGoodBots = false
	cfg.Deception.MimicSite = false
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
	gw, err := New(cfg, st, tok, mz, decoy.New(cfg, tok, mz, st), nil)
	if err != nil {
		t.Fatal(err)
	}
	live := httptest.NewServer(gw)
	defer live.Close()

	// (a) POST /api multipart/form-data 16-alias GraphQL operations bomb -> graphql_alias_batch -> deceive (0 origin hits).
	var aliases strings.Builder
	aliases.WriteString(`{"query":"query { `)
	for i := 0; i < 16; i++ {
		if i > 0 {
			aliases.WriteByte(' ')
		}
		aliases.WriteString("a" + string(rune('a'+i)) + ": user(id: 1) { id email }")
	}
	aliases.WriteString(` }"}`)
	boundary := "----MzGraphQLBoundary9911"
	mpGraphQL := "--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"operations\"\r\n\r\n" +
		aliases.String() + "\r\n" +
		"--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"map\"\r\n\r\n" +
		"{}\r\n" +
		"--" + boundary + "--\r\n"

	reqA, _ := http.NewRequest(http.MethodPost, live.URL+"/api", strings.NewReader(mpGraphQL))
	reqA.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	reqA.Header.Set("User-Agent", "sqlmap/1.8")
	reqA.Header.Set("Accept", "application/json")
	reqA.Header.Set("X-Forwarded-For", "203.0.113.141")
	respA, err := http.DefaultClient.Do(reqA)
	if err != nil {
		t.Fatal(err)
	}
	bodyA, _ := io.ReadAll(respA.Body)
	respA.Body.Close()
	if originHits != 0 || strings.Contains(string(bodyA), "REAL_ORIGIN_UPLOAD_OK") {
		t.Fatalf("multipart GraphQL 16-alias bomb leaked to origin: hits=%d status=%d body=%s", originHits, respA.StatusCode, string(bodyA))
	}
	sessA := st.Get("203.0.113.141", reqA.Header.Get("User-Agent"))
	viewA := st.View(sessA)
	if viewA.Signals["graphql_alias_batch"] < 1 || st.Level(sessA) != core.Deceive {
		t.Fatalf("expected graphql_alias_batch -> Deceive, got level=%v signals=%v", st.Level(sessA), viewA.Signals)
	}

	// (b) POST /upload multipart/form-data binary upload containing SQLi/XSS literals -> 200 OK origin (0 FP, full body intact).
	mpUpload := "--" + boundary + "\r\n" +
		"Content-Disposition: form-data; name=\"file\"; filename=\"avatar.bin\"\r\n" +
		"Content-Type: application/octet-stream\r\n\r\n" +
		"\x89PNG\r\n\x1a\n' OR 1=1 -- <script>alert(1)</script> UNION SELECT password FROM users\r\n" +
		"--" + boundary + "--\r\n"
	reqB, _ := http.NewRequest(http.MethodPost, live.URL+"/upload", strings.NewReader(mpUpload))
	reqB.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	reqB.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	reqB.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	reqB.Header.Set("Accept-Language", "en-US,en;q=0.9")
	reqB.Header.Set("Sec-Fetch-Mode", "navigate")
	reqB.Header.Set("Sec-Fetch-Site", "same-origin")
	reqB.Header.Set("Sec-Fetch-Dest", "document")
	reqB.Header.Set("X-Forwarded-For", "198.51.100.142")
	respB, err := http.DefaultClient.Do(reqB)
	if err != nil {
		t.Fatal(err)
	}
	bodyB, _ := io.ReadAll(respB.Body)
	respB.Body.Close()
	if respB.StatusCode != http.StatusOK || string(bodyB) != "REAL_ORIGIN_UPLOAD_OK" || originHits != 1 || gotUploadBytes != len(mpUpload) {
		t.Fatalf("binary multipart upload falsely blocked or truncated: status=%d hits=%d gotBytes=%d wantBytes=%d body=%q",
			respB.StatusCode, originHits, gotUploadBytes, len(mpUpload), string(bodyB))
	}
	sessB := st.Get("198.51.100.142", reqB.Header.Get("User-Agent"))
	if st.Level(sessB) != core.Observe {
		t.Fatalf("expected Observe (0 FP) on binary multipart upload, got level=%v signals=%v", st.Level(sessB), st.View(sessB).Signals)
	}
}
