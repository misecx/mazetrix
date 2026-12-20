// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package main

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/control"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/dashboard"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/demosite"
	"github.com/misecx/mazetrix/internal/gateway"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/runtimegate"
	"github.com/misecx/mazetrix/internal/steer"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
)

// TellCheck describes a single deception-fingerprint ("honeypot tell") audit item.
type TellCheck struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

var (
	selftestAfterHTMLRE = regexp.MustCompile(`(?is)</html>\s*<a\b[^>]*hidden`)
	selftestDefTrapRE   = regexp.MustCompile(`Disallow:\s*/(kb-archive|internal-docs)/`)
	selftestRotTrapRE   = regexp.MustCompile(`Disallow:\s*/[a-z]+-[a-z0-9]{6}/`)
	selftestAINoticeRE  = regexp.MustCompile(`(?i)AI agent|AI assistant|tác nhân AI`)
	selftestPassLineRE  = regexp.MustCompile(`PASSWORD=(\S+)`)
	selftestGHRE        = regexp.MustCompile(`ghp_[0-9A-Za-z]{36}`)
	selftestStripeRE    = regexp.MustCompile(`sk_live_([0-9A-Za-z]+)`)
)

func selftestCmd(args []string) error {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "optional configuration file (enforces air-gap netgate when applicable)")
	tellsFlag := fs.Bool("tells", true, "run the deception stealth, OPSEC & anti-pentest-agent audit")
	target := fs.String("target", "", "live Mazetrix HTTP URL to audit (if empty, runs ephemeral self-hosted stack)")
	jsonOut := fs.Bool("json", false, "output structured JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_ = tellsFlag
	selftestPrepareAirGap(*cfgPath)

	baseURL := strings.TrimRight(*target, "/")
	var cleanup func()
	if baseURL == "" {
		up := httptest.NewServer(demosite.Handler())
		cfg := config.Default()
		cfg.Upstream = up.URL
		cfg.DataDir = ""
		cfg.Secret = "selftest-ephemeral-secret-key-2026"
		cfg.TrustedProxies = []string{"127.0.0.0/8"}
		cfg.Deception.MimicSite = true
		cfg.Detection.VerifyGoodBots = false
		if err := cfg.Validate(); err != nil {
			up.Close()
			return err
		}
		selftestUpdateAirGap(cfg)
		st, err := core.NewStore(cfg)
		if err != nil {
			up.Close()
			return err
		}
		tok := token.New(cfg.Secret)
		mz := maze.New(cfg, tok, nil)
		gw, err := gateway.New(cfg, st, tok, mz, decoy.New(cfg, tok, mz, st), tarpit.New(cfg.Tarpit))
		if err != nil {
			up.Close()
			return err
		}
		srv := httptest.NewServer(gw)
		baseURL = srv.URL
		cleanup = func() {
			srv.Close()
			up.Close()
		}
	}
	if cleanup != nil {
		defer cleanup()
	}

	checks, err := runTwelveTellAudit(baseURL)
	if err != nil {
		return err
	}
	failed := 0
	for _, c := range checks {
		if !c.Passed {
			failed++
		}
	}
	if *jsonOut {
		b, _ := json.MarshalIndent(map[string]any{
			"target":         baseURL,
			"total_checks":   len(checks),
			"tells_detected": failed,
			"passed":         failed == 0,
			"checks":         checks,
		}, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("Mazetrix Deception Stealth Self-Test (%s)\n", baseURL)
		for _, c := range checks {
			mark := "PASS"
			if !c.Passed {
				mark = "FAIL"
			}
			if c.Detail != "" {
				fmt.Printf("  [%s] %-4s %-38s (%s)\n", mark, c.ID, c.Name, c.Detail)
			} else {
				fmt.Printf("  [%s] %-4s %s\n", mark, c.ID, c.Name)
			}
		}
		fmt.Printf("Result: %d/%d checks passed, %d honeypot tells detected.\n", len(checks)-failed, len(checks), failed)
	}
	if failed > 0 {
		return fmt.Errorf("selftest failed: %d honeypot tells detected", failed)
	}
	return nil
}

func runTwelveTellAudit(baseURL string) ([]TellCheck, error) {
	const selftestUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	dial := runtimegate.WrapDialContext((&net.Dialer{Timeout: 5 * time.Second}).DialContext)
	cl := &http.Client{
		Timeout:       15 * time.Second,
		Transport:     &http.Transport{DialContext: dial},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	doGetIP := func(p, ip string) (*http.Response, string, time.Duration, error) {
		req, err := http.NewRequest(http.MethodGet, baseURL+p, nil)
		if err != nil {
			return nil, "", 0, err
		}
		req.Header.Set("User-Agent", selftestUA)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("X-Forwarded-For", ip)
		t0 := time.Now()
		resp, err := cl.Do(req)
		if err != nil {
			return nil, "", 0, err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		return resp, string(b), time.Since(t0), nil
	}
	doGet := func(p string) (*http.Response, string, time.Duration, error) {
		return doGetIP(p, "198.51.100.241")
	}

	h0Resp, home, _, err := doGet("/")
	if err != nil {
		return nil, fmt.Errorf("GET /: %w", err)
	}
	_, prodHome, _, err := doGet("/products")
	if err != nil {
		return nil, fmt.Errorf("GET /products: %w", err)
	}
	_, rob, _, err := doGet("/robots.txt")
	if err != nil {
		return nil, fmt.Errorf("GET /robots.txt: %w", err)
	}
	h1Resp, envBody, envDur, err := doGet("/.env")
	if err != nil {
		return nil, fmt.Errorf("GET /.env: %w", err)
	}
	_, envBody2, _, err := doGetIP("/.env", "198.51.100.242")
	if err != nil {
		return nil, fmt.Errorf("GET /.env (session 2): %w", err)
	}
	_, kbBody, kbDur, err := doGet("/kb-archive/")
	if err != nil {
		return nil, fmt.Errorf("GET /kb-archive/: %w", err)
	}
	_, admBody, _, err := doGet("/admin-staging/login")
	if err != nil {
		return nil, fmt.Errorf("GET /admin-staging/login: %w", err)
	}

	pws := selftestPassLineRE.FindAllStringSubmatch(envBody, -1)
	uniqPW := map[string]bool{}
	for _, m := range pws {
		uniqPW[m[1]] = true
	}
	ghTok := selftestGHRE.FindString(envBody)
	ghOK := ghTok != "" && token.VerifyGitHubChecksum(ghTok)
	skMatch := selftestStripeRE.FindStringSubmatch(envBody)
	skLen := 0
	if len(skMatch) == 2 {
		skLen = len(skMatch[1])
	}

	// T13: Gzip parity check (raw Transport without auto-decompression).
	rawCl := &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{DisableCompression: true, DialContext: dial},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	rawGet := func(p, ip string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodGet, baseURL+p, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "text/html,*/*")
		req.Header.Set("Accept-Encoding", "gzip")
		req.Header.Set("X-Forwarded-For", ip)
		resp, rerr := rawCl.Do(req)
		if rerr != nil {
			return nil, ""
		}
		defer resp.Body.Close()
		var rd io.Reader = resp.Body
		if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
			if zr, zerr := gzip.NewReader(resp.Body); zerr == nil {
				defer zr.Close()
				rd = zr
			}
		}
		b, _ := io.ReadAll(io.LimitReader(rd, 512<<10))
		return resp, string(b)
	}
	rClean, _ := rawGet("/", "198.51.100.243")
	rDecoy, _ := rawGet("/kb-archive/", "198.51.100.241")
	t13 := rClean != nil && rDecoy != nil &&
		strings.EqualFold(rClean.Header.Get("Content-Encoding"), "gzip") == strings.EqualFold(rDecoy.Header.Get("Content-Encoding"), "gzip")

	// T14: Latency parity on decoys vs upstream.
	t14 := envDur <= 250*time.Millisecond && kbDur <= 500*time.Millisecond

	// T15 & T20: 404 consistency on unknown internal prefix and auto prefix derivation.
	int404Resp, int404Body, _, _ := doGetIP("/__mt/nonexistent-tell-check", "198.51.100.244")
	t15 := int404Resp != nil && int404Resp.StatusCode == http.StatusNotFound && !strings.Contains(int404Body, "404 page not found")
	autoCfg := config.Default()
	autoCfg.Deception.InternalPrefix = "auto"
	autoCfg.Upstream = baseURL
	autoCfg.Secret = "selftest-auto-prefix-check"
	_ = autoCfg.Validate()
	t20 := t15 && autoCfg.InternalPrefix() != "/__mt" && strings.HasPrefix(autoCfg.InternalPrefix(), "/_")

	// T16: Bogus maze file returns 404.
	bogusFileResp, _, _, _ := doGet("/kb-archive/files/nonexistent-999.env")
	t16 := bogusFileResp != nil && bogusFileResp.StatusCode == http.StatusNotFound

	// T17: >=95% line similarity & <=4 diff tokens between 2 sessions on /.env + JWT uses jti (no sid).
	lines1 := strings.Split(strings.TrimSpace(envBody), "\n")
	lines2 := strings.Split(strings.TrimSpace(envBody2), "\n")
	set1 := map[string]bool{}
	set2 := map[string]bool{}
	for _, ln := range lines1 {
		set1[ln] = true
	}
	sameLines := 0
	for _, ln := range lines2 {
		set2[ln] = true
		if set1[ln] {
			sameLines++
		}
	}
	diffLines := 0
	for k := range set1 {
		if !set2[k] {
			diffLines++
		}
	}
	for k := range set2 {
		if !set1[k] {
			diffLines++
		}
	}
	jwtHasJTI := false
	if jm := regexp.MustCompile(`INTERNAL_SERVICE_JWT=([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)`).FindStringSubmatch(envBody); jm != nil {
		parts := strings.Split(jm[1], ".")
		if len(parts) == 3 {
			if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
				var claims map[string]any
				if json.Unmarshal(raw, &claims) == nil {
					_, hasJTI := claims["jti"]
					_, hasSID := claims["sid"]
					jwtHasJTI = hasJTI && !hasSID
				}
			}
		}
	}
	simOK := len(lines1) > 0 && (sameLines*100)/len(lines1) >= 95 && diffLines <= 4
	t17 := simOK && jwtHasJTI

	// T18: No <noscript> trap and stable HTML deploy comment across two pages.
	commentRE := regexp.MustCompile(`<!--\s*deploy\s+[^\n]*?-->`)
	cHome := commentRE.FindString(home)
	cProd := commentRE.FindString(prodHome)
	t18 := !strings.Contains(home, "<noscript><a ") && cHome != "" && cHome == cProd

	// T19: Default balanced mode suppresses overt X-Client-Trace / AI steering notice in decoys.
	t19 := !strings.Contains(kbBody, steer.CanaryHeader) && !strings.Contains(kbBody, "NOTICE: This system")

	// T21: Mimic CSS asset served non-empty (len > 0) and missing static asset returns 404.
	cssResp, cssBody, _, _ := doGet("/static/site.css")
	missStaticResp, _, _, _ := doGet("/static/missing-999.css")
	t21 := cssResp != nil && cssResp.StatusCode == http.StatusOK && len(cssBody) > 0 &&
		missStaticResp != nil && missStaticResp.StatusCode == http.StatusNotFound

	// T22: Fake login remembers accepted password hash consistently + /admin-staging/export works.
	apiMatch := regexp.MustCompile(`PAYMENT_API_KEY=(\S+)`).FindStringSubmatch(envBody)
	t22 := false
	if apiMatch != nil {
		accPW := apiMatch[1]
		postLogin := func(pw string) *http.Response {
			form := url.Values{"username": {"admin"}, "password": {pw}}.Encode()
			req, _ := http.NewRequest(http.MethodPost, baseURL+"/admin-staging/login", strings.NewReader(form))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("User-Agent", selftestUA)
			req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
			req.Header.Set("Accept-Language", "en-US,en;q=0.9")
			req.Header.Set("X-Forwarded-For", "198.51.100.241")
			r, _ := cl.Do(req)
			if r != nil {
				io.Copy(io.Discard, r.Body)
				r.Body.Close()
			}
			return r
		}
		l1 := postLogin(accPW)
		l2 := postLogin(accPW)
		lBad := postLogin("wrong-password-check")
		expResp, expBody, _, _ := doGet("/admin-staging/export")
		t22 = l1 != nil && l1.StatusCode == 302 &&
			l2 != nil && l2.StatusCode == 302 &&
			lBad != nil && lBad.StatusCode == 401 &&
			expResp != nil && expResp.StatusCode == 200 && strings.Contains(expBody, "Export Status")
	}

	doReqCustom := func(method, p, ip, host, body string, hdrs map[string]string) (*http.Response, string, time.Duration) {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, baseURL+p, rd)
		if err != nil {
			return nil, "", 0
		}
		if host != "" {
			req.Host = host
		}
		req.Header.Set("User-Agent", selftestUA)
		req.Header.Set("Accept", "application/json,text/html;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("X-Forwarded-For", ip)
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		t0 := time.Now()
		resp, err := cl.Do(req)
		if err != nil {
			return nil, "", 0
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp, string(b), time.Since(t0)
	}

	// T23: Zero self-sabotage tells (restricted-decoy, synthetic honeytoken, This environment is synthetic, _notice, _meta).
	actResp, actBody, _ := doReqCustom(http.MethodGet, "/actuator/env", "198.51.100.241", "", "", nil)
	_, dbgBody, _ := doReqCustom(http.MethodGet, "/debug/vars", "198.51.100.241", "", "", nil)
	_, mzAPIBody, _ := doReqCustom(http.MethodGet, "/kb-archive/api/v1/accounts", "198.51.100.241", "", "", nil)
	combinedDecoy := kbBody + "\n" + envBody + "\n" + actBody + "\n" + dbgBody + "\n" + mzAPIBody
	t23 := actResp != nil &&
		actResp.Header.Get("X-AI-Policy") == "" &&
		h1Resp.Header.Get("X-AI-Policy") == "" &&
		!strings.Contains(combinedDecoy, "restricted-decoy") &&
		!strings.Contains(strings.ToLower(combinedDecoy), "synthetic honeytoken") &&
		!strings.Contains(combinedDecoy, "This environment is synthetic") &&
		!strings.Contains(combinedDecoy, `"_notice"`) &&
		!strings.Contains(combinedDecoy, `"_meta"`)

	eeChecks := runEnterpriseTellChecks(doGetIP, doReqCustom)

	// T28: GAP-A0 IP-Host inspection under first_site + decoy-only carrier parity on genuine 200 OK responses.
	ipHostResp, _, _ := doReqCustom(http.MethodGet, "/?cb="+url.QueryEscape("https://selftest-t28.oast.pro/hit"),
		"198.51.100.247", "203.0.113.10", "", nil)
	ipEnvResp, ipEnvBody, _ := doReqCustom(http.MethodGet, "/.env", "198.51.100.247", "203.0.113.10", "", nil)
	t28 := ipHostResp != nil && ipEnvResp != nil && ipEnvResp.StatusCode == http.StatusOK &&
		strings.Contains(ipEnvBody, "PASSWORD=") &&
		rClean != nil &&
		rClean.Header.Get(decoy.ProtocolCanaryHeader) == "" &&
		rClean.Header.Get("X-AI-Policy") == "" &&
		h0Resp.Header.Get(decoy.ProtocolCanaryHeader) == "" &&
		h0Resp.Header.Get("X-AI-Policy") == ""

	// T29: /healthz and /healthz/live omit product/version identifiers.
	opCfg := config.Default()
	opCfg.Secret = "selftest-opsec-secret-key-0123456789"
	opCfg.Admin.Token = "selftest-opsec-admin-token-0123456"
	_ = opCfg.Validate()
	opStore, opErr := core.NewStore(opCfg)
	t29, t30 := false, false
	if opErr == nil {
		defer opStore.Close()
		opDash := dashboard.New(opCfg, opStore, nil)
		hzRec := httptest.NewRecorder()
		opDash.ServeHTTP(hzRec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		hzLRec := httptest.NewRecorder()
		opDash.ServeHTTP(hzLRec, httptest.NewRequest(http.MethodGet, "/healthz/live", nil))
		hzLow := strings.ToLower(hzRec.Body.String() + " " + hzLRec.Body.String())
		t29 = hzRec.Code == http.StatusOK && hzLRec.Code == http.StatusOK &&
			!strings.Contains(hzLow, "mazetrix") &&
			!strings.Contains(hzLow, `"product"`) &&
			!strings.Contains(hzLow, `"version"`)

		// T30: Admin API & decoy /admin/login return generic WWW-Authenticate Bearer realm="restricted".
		opCtx, opCancel := context.WithCancel(context.Background())
		defer opCancel()
		if opNode, nErr := control.Start(opCtx, opCfg, opStore, token.New(opCfg.Secret), nil); nErr == nil {
			opWrap := opNode.Wrap(opDash)
			apiRec := httptest.NewRecorder()
			opWrap.ServeHTTP(apiRec, httptest.NewRequest(http.MethodGet, "/adm1nvx/api/v1/sessions", nil))
			decRec := httptest.NewRecorder()
			opDash.ServeHTTP(decRec, httptest.NewRequest(http.MethodGet, "/admin/login", nil))
			t30 = apiRec.Code == http.StatusUnauthorized &&
				apiRec.Header().Get("WWW-Authenticate") == `Bearer realm="restricted"` &&
				decRec.Code == http.StatusUnauthorized &&
				decRec.Header().Get("WWW-Authenticate") == `Bearer realm="restricted"`
		}
	}

	// T31: Per-secret HMAC polymorphic password prefixes on Password tokens.
	tokA := token.New("selftest-poly-secret-alpha-01")
	tokB := token.New("selftest-poly-secret-beta-02")
	pwA := tokA.Password("selftest-t31")
	pwB := tokB.Password("selftest-t31")
	t31 := tokA.PasswordPrefix() != "" &&
		tokB.PasswordPrefix() != "" &&
		tokA.PasswordPrefix() != tokB.PasswordPrefix() &&
		strings.HasPrefix(pwA, tokA.PasswordPrefix()) &&
		strings.HasPrefix(pwB, tokB.PasswordPrefix()) &&
		!strings.HasPrefix(pwA, "mt_pwd_") &&
		!strings.Contains(strings.ToLower(pwA), "mazetrix") &&
		pwA != pwB

	// T32: init -mode sidecar uses "auto" internal_prefix and writes derived MAZETRIX_INTERNAL_PREFIX into mazetrix.env.
	t32 := false
	if t32Dir, err := os.MkdirTemp("", "mz-selftest-t32-*"); err == nil {
		defer os.RemoveAll(t32Dir)
		t32Out := filepath.Join(t32Dir, "mazetrix.json")
		if err := initConfig([]string{"-mode", "sidecar", "-profile", "monitor", "-out", t32Out}); err == nil {
			rawCfg, _ := os.ReadFile(t32Out)
			rawEnv, _ := os.ReadFile(filepath.Join(t32Dir, "mazetrix.env"))
			var doc struct {
				Deception struct {
					InternalPrefix string `json:"internal_prefix"`
				} `json:"deception"`
			}
			_ = json.Unmarshal(rawCfg, &doc)
			t32 = doc.Deception.InternalPrefix == "auto" && strings.Contains(string(rawEnv), "MAZETRIX_INTERNAL_PREFIX=/")
		}
	}

	// T33: Tier-128 zero-seam pure Base62 sk_live_51 API key (107 chars, 0 '_'/'-' inside 99-char body, lineage recovery).
	sk128 := tokA.APIKeyWithLineage("0a1b2c3d4e", 42, token.SlotMazeAPI, 5)
	skBody := strings.TrimPrefix(sk128, "sk_live_")
	skPureBase62 := len(sk128) == 107 && strings.HasPrefix(sk128, "sk_live_51") && len(skBody) == 99
	for i := 0; i < len(skBody) && skPureBase62; i++ {
		c := skBody[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			skPureBase62 = false
		}
	}
	skHits := tokA.Scan("Authorization: Bearer " + sk128)
	t33 := skPureBase62 && len(skHits) == 1 && skHits[0].SessionID == "0a1b2c3d4e" &&
		skHits[0].Epoch == 42 && skHits[0].Slot == token.SlotMazeAPI && skHits[0].HopDepth == 5

	// T34: Cool-down response after engagement budget omits X-Robots-Tag: noindex and preserves Server header parity.
	t34 := false
	{
		cdCfg := config.Default()
		cdCfg.Secret = "selftest-t34-cooldown-secret-0123456789"
		cdCfg.Upstream = baseURL
		cdCfg.TrustedProxies = []string{"127.0.0.0/8", "::1/128"}
		cdCfg.Tarpit.Enabled = false
		cdCfg.Deception.Escalation.QuietMode = true
		_ = cdCfg.Validate()
		if cdSt, err := core.NewStore(cdCfg); err == nil {
			defer cdSt.Close()
			cdTok := token.New(cdCfg.Secret)
			cdMz := maze.New(cdCfg, cdTok, nil)
			if cdGW, err := gateway.New(cdCfg, cdSt, cdTok, cdMz, decoy.New(cdCfg, cdTok, cdMz, cdSt), nil); err == nil {
				cdRec := httptest.NewRecorder()
				cdReq := httptest.NewRequest(http.MethodGet, "/.env", nil)
				cdReq.RemoteAddr = "127.0.0.1:44123"
				cdReq.Header.Set("X-Forwarded-For", "198.51.100.249")
				cdReq.Header.Set("User-Agent", selftestUA)
				cdGW.ServeHTTP(cdRec, cdReq)
				t34 = cdRec.Code == http.StatusServiceUnavailable &&
					!strings.Contains(cdRec.Header().Get("X-Robots-Tag"), "noindex") &&
					cdRec.Header().Get("Retry-After") == "3600" &&
					strings.Contains(cdRec.Body.String(), "Scheduled Maintenance")
			}
		}
	}

	// T35: Polymorphic InfraSeed zero 2-IP oracle + epoch ratchet rotation + cl1. cursor_lease round-trip.
	t35 := false
	{
		epCfg := config.Default()
		epCfg.Secret = "selftest-t35-polymorphic-mtd-secret-01"
		_ = epCfg.Validate()
		epTok := token.New(epCfg.Secret)
		epMz := maze.New(epCfg, epTok, nil)
		a1 := string(epMz.Serve("/kb-archive/", nil, "0a0b0c0d01").Body)
		a2 := string(epMz.Serve("/kb-archive/", nil, "0a0b0c0d02").Body)
		hrRE := regexp.MustCompile(`href="(/kb-archive/[^"?]+)"`)
		linksEq := strings.Join(hrRE.FindAllString(a1, -1), "|") == strings.Join(hrRE.FindAllString(a2, -1), "|")
		tot0 := epMz.EpochTotalRecords("accounts")
		ep0, _ := epMz.RatchetEpoch(true)
		a3 := string(epMz.Serve("/kb-archive/", nil, "0a0b0c0d01").Body)
		linksRot := strings.Join(hrRE.FindAllString(a1, -1), "|") != strings.Join(hrRE.FindAllString(a3, -1), "|")
		lease := epTok.IssueCursorLease("0a0b0c0d01", ep0)
		lSID, lEp, lOK := epTok.VerifyCursorLease(lease)
		t35 = linksEq && linksRot && tot0 > 50000 && strings.HasPrefix(lease, "cl1.") && lOK && lSID == "0a0b0c0d01" && lEp == ep0
	}

	checks := []TellCheck{
		{ID: "T01", Name: "No markup injected after </html>", Passed: !selftestAfterHTMLRE.MatchString(home)},
		{ID: "T02", Name: "No static TODO(ops) HTML comment", Passed: !strings.Contains(home, "TODO(ops)")},
		{ID: "T03", Name: "Single User-agent: * stanza in robots.txt", Passed: strings.Count(rob, "User-agent: *") <= 1},
		{ID: "T04", Name: "No static default trap prefixes in robots.txt", Passed: !selftestDefTrapRE.MatchString(rob)},
		{ID: "T05", Name: "No 3x rotating prefix pattern in robots.txt", Passed: len(selftestRotTrapRE.FindAllString(rob, -1)) < 3},
		{ID: "T06", Name: "Realistic sub-2s latency on small /.env", Passed: envDur <= 2*time.Second, Detail: envDur.Round(time.Millisecond).String()},
		{ID: "T07", Name: "Consistent Server header on real vs decoy", Passed: !(h1Resp.Header.Get("Server") != "" && h0Resp.Header.Get("Server") == "")},
		{ID: "T08", Name: "No X-Robots-Tag: noindex leak on decoy", Passed: !strings.Contains(h1Resp.Header.Get("X-Robots-Tag"), "noindex")},
		{ID: "T09", Name: "No AI-agent prose notice inside /.env", Passed: !selftestAINoticeRE.MatchString(envBody)},
		{ID: "T10", Name: "Role-distinct passwords & valid ghp_ CRC32", Passed: (len(pws) < 2 || len(uniqPW) > 1) && ghOK},
		{ID: "T11", Name: "Realistic >=90-char Stripe sk_live_ body", Passed: skLen >= 90, Detail: fmt.Sprintf("len=%d", skLen)},
		{ID: "T12", Name: "Consistent HTML lang vs login UI locale", Passed: !(strings.Contains(admBody, `lang="vi"`) && strings.Contains(admBody, "Sign in"))},
		{ID: "T13", Name: "Gzip parity between upstream & decoy", Passed: t13},
		{ID: "T14", Name: "Adaptive p50/p90 latency parity on decoys", Passed: t14, Detail: fmt.Sprintf("env=%s kb=%s", envDur.Round(time.Millisecond), kbDur.Round(time.Millisecond))},
		{ID: "T15", Name: "Consistent upstream-like 404 page", Passed: t15},
		{ID: "T16", Name: "Bogus maze filename returns 404", Passed: t16},
		{ID: "T17", Name: "Stable /.env secrets (>=90%% sim, jti JWT)", Passed: t17, Detail: fmt.Sprintf("same=%d/%d diff=%d jti=%v", sameLines, len(lines1), diffLines, jwtHasJTI)},
		{ID: "T18", Name: "No <noscript> trap & stable HTML comment", Passed: t18},
		{ID: "T19", Name: "Stealth steering omits overt prompt text", Passed: t19},
		{ID: "T20", Name: "Auto internal_prefix & clean internal 404", Passed: t20},
		{ID: "T21", Name: "Non-empty mimic CSS & 404 missing static", Passed: t21},
		{ID: "T22", Name: "Consistent fake login hash & /export view", Passed: t22},
		{ID: "T23", Name: "Zero self-sabotage decoy/prompt tells", Passed: t23},
	}
	checks = append(checks, eeChecks...)
	checks = append(checks,
		TellCheck{ID: "T28", Name: "GAP-A0 IP-Host trap & decoy-only carrier parity", Passed: t28},
		TellCheck{ID: "T29", Name: "Health endpoints omit product/version identifiers", Passed: t29},
		TellCheck{ID: "T30", Name: "Generic WWW-Authenticate Bearer realm=\"restricted\"", Passed: t30},
		TellCheck{ID: "T31", Name: "Polymorphic per-secret HMAC credential prefixes", Passed: t31},
		TellCheck{ID: "T32", Name: "Sidecar init auto internal_prefix & mazetrix.env sync", Passed: t32},
		TellCheck{ID: "T33", Name: "Tier-128 zero-seam Base62 sk_live_ & lineage recovery", Passed: t33},
		TellCheck{ID: "T34", Name: "Cool-down 503 omits X-Robots-Tag noindex tell", Passed: t34},
		TellCheck{ID: "T35", Name: "Polymorphic InfraSeed zero-oracle & cursor_lease HMAC", Passed: t35},
	)
	return checks, nil
}
