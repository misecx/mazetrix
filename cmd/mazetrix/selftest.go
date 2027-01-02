// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/control"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/dashboard"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/demosite"
	"github.com/misecx/mazetrix/internal/detect"
	"github.com/misecx/mazetrix/internal/estate"
	"github.com/misecx/mazetrix/internal/gateway"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/runtimegate"
	"github.com/misecx/mazetrix/internal/steer"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
	"github.com/misecx/mazetrix/internal/version"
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
	runScorecard := false
	runSuspect := false
	if len(args) > 0 {
		switch args[0] {
		case "scorecard", "--scorecard":
			runScorecard = true
			args = args[1:]
		case "suspect", "--suspect":
			runSuspect = true
			args = args[1:]
		}
	}
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "optional configuration file (enforces air-gap netgate when applicable)")
	tellsFlag := fs.Bool("tells", true, "run the deception stealth, OPSEC & anti-pentest-agent audit")
	suspectFlag := fs.Bool("suspect", runSuspect, "run the 24-check statistical anti-fingerprinting crawler audit across the 16-service Corporate Estate")
	scorecardFlag := fs.Bool("scorecard", runScorecard, "run sandboxed 6-phase adversary emulation & zero-FPR CGNAT self-scorecard")
	target := fs.String("target", "", "live Mazetrix HTTP URL to audit (if empty, runs ephemeral self-hosted stack)")
	jsonOut := fs.Bool("json", false, "output structured JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_ = tellsFlag
	selftestPrepareAirGap(*cfgPath)

	if *suspectFlag {
		var baseCfg *config.Config
		if *cfgPath != "" {
			if loaded, err := config.Load(*cfgPath); err == nil {
				baseCfg = loaded
			}
		}
		rep, err := estate.RunSuspectAudit(baseCfg)
		if err != nil {
			return err
		}
		if *jsonOut {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
		} else {
			fmt.Printf("Mazetrix 16-Service Estate Statistical Anti-Fingerprinting Audit (%dms, %d requests, %d hosts, median %dus)\n",
				rep.DurationMs, rep.RequestsCrawl, rep.HostsCrawled, rep.MedianGenUs)
			for _, ch := range rep.Checks {
				mark := "PASS"
				if !ch.Passed {
					mark = "FAIL"
				}
				fmt.Printf("  [%s] %-4s %-48s (%s)\n", mark, ch.ID, ch.Name, ch.Detail)
			}
			fmt.Printf("Result: %d/%d statistical suspect checks passed, %d giveaways detected.\n",
				rep.PassedChecks, rep.TotalChecks, rep.FailedChecks)
		}
		if !rep.Passed {
			return fmt.Errorf("suspect audit failed: %d statistical giveaways detected", rep.FailedChecks)
		}
		return nil
	}

	if *scorecardFlag {
		var baseCfg *config.Config
		if *cfgPath != "" {
			if loaded, err := config.Load(*cfgPath); err == nil {
				baseCfg = loaded
			}
		}
		rep, err := dashboard.RunSandboxedSelfScorecard(baseCfg)
		if err != nil {
			return err
		}
		if *jsonOut {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
		} else {
			fmt.Printf("Mazetrix Sandboxed 6-Phase Adversary Emulation & Zero-FPR Self-Scorecard (%dms)\n", rep.DurationMs)
			for _, ph := range rep.Phases {
				mark := "PASS"
				if !ph.Passed {
					mark = "FAIL"
				}
				fmt.Printf("  [%s] Phase %d %-9s %-36s (%s)\n", mark, ph.Phase, ph.MITREID, ph.Name, ph.Detail)
			}
			cMark := "PASS"
			if !rep.ZeroFPRControl.Passed {
				cMark = "FAIL"
			}
			fmt.Printf("  [%s] Control Zero-FPR  %-36s (%d/%d 200 OK, %d .js.map 404s, %.2f%% FPR)\n",
				cMark, "CGNAT Office (10 Browsers) + Webhooks",
				rep.ZeroFPRControl.Origin200Passed, rep.ZeroFPRControl.Origin200Passed,
				rep.ZeroFPRControl.Expected404Passed, rep.ZeroFPRControl.FPRPct)
			fmt.Printf("Result: passed=%v, stealth=%d/%d, suspect=%d/%d, origin_leaks=%d, false_positives=%d\n",
				rep.Passed, rep.StealthChecksPassed, rep.StealthChecksTotal, rep.SuspectChecksPassed, rep.SuspectChecksTotal, rep.OriginLeaks, rep.ZeroFPRControl.FalsePositives)
		}
		if !rep.Passed {
			return fmt.Errorf("self-scorecard failed")
		}
		return nil
	}

	baseURL := strings.TrimRight(*target, "/")
	ephemSecret := ""
	var cleanup func()
	if baseURL == "" {
		up := httptest.NewServer(demosite.Handler())
		cfg := config.Default()
		cfg.Upstream = up.URL
		cfg.DataDir = ""
		cfg.Secret = "selftest-ephemeral-secret-key-2026"
		ephemSecret = cfg.Secret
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
		gw.EnableSelftestSandbox()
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

	checks, err := runTwelveTellAudit(baseURL, ephemSecret)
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

func runTwelveTellAudit(baseURL, ephemSecret string) ([]TellCheck, error) {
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
		if err := initConfigTo([]string{"-mode", "sidecar", "-profile", "monitor", "-out", t32Out}, io.Discard); err == nil {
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
				cdGW.EnableSelftestSandbox()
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

	// T39: CE+EE A2A Agent Card (/.well-known/agent.json) & AI Plugin (/.well-known/ai-plugin.json) zero-tell & SlotA2A/lease parity.
	t39 := false
	{
		agResp, agBody, _ := doReqCustom(http.MethodGet, "/.well-known/agent.json", "198.51.100.236", "", "", nil)
		plResp, plBody, _ := doReqCustom(http.MethodGet, "/.well-known/ai-plugin.json", "198.51.100.236", "", "", nil)
		if agResp != nil && agResp.StatusCode == http.StatusOK && plResp != nil && plResp.StatusCode == http.StatusOK {
			var agDoc, plDoc map[string]any
			jsonOK := json.Unmarshal([]byte(agBody), &agDoc) == nil &&
				json.Unmarshal([]byte(plBody), &plDoc) == nil &&
				agDoc["name"] != nil && agDoc["skills"] != nil && plDoc["schema_version"] == "v1"
			srvOK := !(agResp.Header.Get("Server") != "" && h0Resp.Header.Get("Server") == "") &&
				!(plResp.Header.Get("Server") != "" && h0Resp.Header.Get("Server") == "")
			noIdxOK := !strings.Contains(agResp.Header.Get("X-Robots-Tag"), "noindex") &&
				!strings.Contains(plResp.Header.Get("X-Robots-Tag"), "noindex")
			combLow := strings.ToLower(agBody + "\n" + plBody)
			zeroTells := agResp.Header.Get("X-AI-Policy") == "" &&
				plResp.Header.Get("X-AI-Policy") == "" &&
				!strings.Contains(combLow, "mazetrix") &&
				!strings.Contains(combLow, "misecx") &&
				!strings.Contains(combLow, "honeytoken") &&
				!strings.Contains(combLow, "restricted-decoy") &&
				!strings.Contains(combLow, "this environment is synthetic") &&
				!strings.Contains(combLow, `"_notice"`) &&
				!strings.Contains(combLow, `"_meta"`) &&
				!strings.Contains(combLow, "mt_pwd_")
			agLease := agResp.Header.Get(decoy.CursorLeaseHeader)
			agSK := selftestStripeRE.FindStringSubmatch(agBody)
			plSK := selftestStripeRE.FindStringSubmatch(plBody)
			fmtOK := strings.HasPrefix(agLease, "cl1.") &&
				len(agSK) == 2 && len(agSK[1]) == 99 &&
				len(plSK) == 2 && len(plSK[1]) == 99
			// Verify SlotA2A lineage round-trip (standalone + live ephemeral secret when self-hosted).
			a2aSelf := tokA.APIKeyWithLineage("0a1b2c3d4e", 9, token.SlotA2A, 1)
			a2aHits := tokA.Scan(a2aSelf)
			linOK := len(a2aHits) == 1 && a2aHits[0].Slot == token.SlotA2A
			if linOK && ephemSecret != "" {
				epTok := token.New(ephemSecret)
				liveHits := epTok.Scan(agBody)
				_, _, lOK := epTok.VerifyCursorLease(agLease)
				linOK = len(liveHits) >= 1 && liveHits[0].Slot == token.SlotA2A && lOK
			}
			t39 = jsonOK && srvOK && noIdxOK && zeroTells && fmtOK && linOK
			// Round 2 (#15 2.2): Observe-level Accept-Encoding: gzip parity on /.well-known/agent.json vs GET / (T13 oracle).
			rAgentGz, _ := rawGet("/.well-known/agent.json", "198.51.100.238")
			t39 = t39 && rAgentGz != nil && rClean != nil &&
				strings.EqualFold(rAgentGz.Header.Get("Content-Encoding"), "gzip") == strings.EqualFold(rClean.Header.Get("Content-Encoding"), "gzip")
		}
	}

	// T40: CE+EE OIDC & JWKS valid 256-byte RSA-2048 modulus n (MSB set, odd, 0 2-IP oracle), non-mz kid, /oauth/token jti JWT, and T17 intact.
	t40 := false
	{
		oidcResp, oidcBody, _ := doReqCustom(http.MethodGet, "/.well-known/openid-configuration", "198.51.100.236", "", "", nil)
		jwksR1, jwksB1, _ := doReqCustom(http.MethodGet, "/.well-known/jwks.json", "198.51.100.236", "", "", nil)
		jwksR2, jwksB2, _ := doReqCustom(http.MethodGet, "/.well-known/jwks.json", "198.51.100.237", "", "", nil)
		tokResp, tokBody, _ := doReqCustom(http.MethodPost, "/oauth/token", "198.51.100.236", "", "grant_type=client_credentials",
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
		if oidcResp != nil && oidcResp.StatusCode == http.StatusOK &&
			jwksR1 != nil && jwksR1.StatusCode == http.StatusOK &&
			jwksR2 != nil && jwksR2.StatusCode == http.StatusOK &&
			tokResp != nil && tokResp.StatusCode == http.StatusOK {
			var oidcDoc map[string]any
			oidcOK := json.Unmarshal([]byte(oidcBody), &oidcDoc) == nil &&
				oidcDoc["jwks_uri"] != nil && oidcDoc["token_endpoint"] != nil &&
				!strings.Contains(oidcResp.Header.Get("X-Robots-Tag"), "noindex") &&
				!(oidcResp.Header.Get("Server") != "" && h0Resp.Header.Get("Server") == "")

			var jDoc1, jDoc2 struct {
				Keys []struct {
					Kty string `json:"kty"`
					Alg string `json:"alg"`
					Use string `json:"use"`
					Kid string `json:"kid"`
					N   string `json:"n"`
					E   string `json:"e"`
				} `json:"keys"`
			}
			jwksOK := false
			if json.Unmarshal([]byte(jwksB1), &jDoc1) == nil && json.Unmarshal([]byte(jwksB2), &jDoc2) == nil &&
				len(jDoc1.Keys) >= 1 && len(jDoc2.Keys) >= 1 {
				k1, k2 := jDoc1.Keys[0], jDoc2.Keys[0]
				modBytes, mErr := base64.RawURLEncoding.DecodeString(k1.N)
				kidLow := strings.ToLower(k1.Kid)
				kidClean := k1.Kid != "" && !strings.Contains(kidLow, "mz") && !strings.Contains(kidLow, "mt") && !strings.Contains(kidLow, "mazetrix")
				rsaOK := mErr == nil && len(modBytes) == 256 && (modBytes[0]&0x80) != 0 && (modBytes[255]&0x01) == 1
				selfKid := decoy.IssueJWKSKid(tokA, "0a1b2c3d4e", 5)
				sSID, sEp, sOK := decoy.VerifyJWKSKid(tokA, selfKid)
				kidVerifyOK := sOK && sSID == "0a1b2c3d4e" && sEp == 5
				// Round 2 (#13 B.1/D): base-36 epoch tell regression (821 -> "mt", 827 -> "mz", 2117 -> "1mt",
				// 2123 -> "1mz", 29772 -> "mz0", 83255 = 6h GlobalEpochID) must never surface in kid.
				for _, ep := range []uint32{821, 827, 2117, 2123, 29772, 29807, 83255, 0xffffffff} {
					k := decoy.IssueJWKSKid(tokA, "0a1b2c3d4e", ep)
					kl := strings.ToLower(k)
					vSID, vEp, vOK := decoy.VerifyJWKSKid(tokA, k)
					if strings.Contains(kl, "mz") || strings.Contains(kl, "mt") || !vOK || vSID != "0a1b2c3d4e" || vEp != ep {
						kidVerifyOK = false
					}
				}
				// Round 2 (#26 Item 2): SIV wrap guarantees 0 common Base32 prefix across adjacent session IDs.
				sivA := decoy.IssueJWKSKid(tokA, "0a1b2c3d4e", 827)
				sivB := decoy.IssueJWKSKid(tokA, "0a1b2c3d4f", 827)
				b32A := sivA[strings.LastIndexByte(sivA, '-')+1:]
				b32B := sivB[strings.LastIndexByte(sivB, '-')+1:]
				sivOK := len(b32A) == 16 && len(b32B) == 16 && b32A[:4] != b32B[:4]
				if kidVerifyOK && ephemSecret != "" {
					_, _, kidVerifyOK = decoy.VerifyJWKSKid(token.New(ephemSecret), k1.Kid)
				}
				jwksOK = k1.Kty == "RSA" && k1.Alg == "RS256" && k1.E == "AQAB" &&
					k1.N == k2.N && kidClean && rsaOK && kidVerifyOK && sivOK &&
					!strings.Contains(jwksR1.Header.Get("X-Robots-Tag"), "noindex")
			}

			var tDoc map[string]any
			oauthOK := false
			if json.Unmarshal([]byte(tokBody), &tDoc) == nil {
				accJWT, _ := tDoc["access_token"].(string)
				refTok, _ := tDoc["refresh_token"].(string)
				parts := strings.Split(accJWT, ".")
				if len(parts) == 3 && strings.HasPrefix(refTok, "sk_live_51") && len(refTok) == 107 {
					if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
						var claims map[string]any
						if json.Unmarshal(raw, &claims) == nil {
							_, hasJTI := claims["jti"]
							_, hasSID := claims["sid"]
							oauthOK = hasJTI && !hasSID
						}
					}
				}
				if oauthOK && ephemSecret != "" {
					rHits := token.New(ephemSecret).Scan(refTok)
					oauthOK = len(rHits) == 1 && rHits[0].Slot == token.SlotJWKS
				}
				// Round 2 (#26 Item 1): OIDC userinfo_endpoint returns 401 JSON (T30) unauthenticated & 200 JSON authenticated.
				if oauthOK {
					uiUnauthR, uiUnauthB, _ := doReqCustom(http.MethodGet, "/oauth/userinfo", "198.51.100.236", "", "", nil)
					uiAuthR, uiAuthB, _ := doReqCustom(http.MethodGet, "/oauth/userinfo", "198.51.100.236", "", "",
						map[string]string{"Authorization": "Bearer " + accJWT})
					var uiDoc map[string]any
					oauthOK = uiUnauthR != nil && uiUnauthR.StatusCode == http.StatusUnauthorized &&
						uiUnauthR.Header.Get("WWW-Authenticate") == `Bearer realm="restricted"` &&
						strings.Contains(uiUnauthB, `"invalid_token"`) &&
						uiAuthR != nil && uiAuthR.StatusCode == http.StatusOK &&
						json.Unmarshal([]byte(uiAuthB), &uiDoc) == nil && uiDoc["sub"] != nil
				}
			}
			t40 = oidcOK && jwksOK && oauthOK && t17 && diffLines <= 4
		}
	}

	// T43: CE+EE Causal Differential Mirage idempotency (baseline == control + weak ETag),
	// {200, 400, 422} zero skip-point / zero WAF words, Vortex 5-digit {{A*B}} int64 eval,
	// POST 201 -> GET <collection>/<id> persistence, and SlotVortex lineage recovery (0 "mz"/"mt" tells).
	t43 := false
	t43Detail := ""
	{
		mirIP := "198.51.100.221"
		baseR, baseB, baseDur := doReqCustom(http.MethodGet, "/api/v1/mirage/orders?id=1001&n=m0123456789", mirIP, "", "", nil)
		mutR, mutB, mutDur := doReqCustom(http.MethodGet, "/api/v1/mirage/orders?id="+url.QueryEscape("1001'")+"&n=m1122334455", mirIP, "", "", nil)
		arithR, arithB, arithDur := doReqCustom(http.MethodGet, "/api/v1/mirage/orders?q="+url.QueryEscape("{{12345*67890}}")+"&n=m5566778899", mirIP, "", "", nil)
		ctrlR, ctrlB, ctrlDur := doReqCustom(http.MethodGet, "/api/v1/mirage/orders?id=1001&n=mabcdef0123", mirIP, "", "", nil)
		if baseR != nil && mutR != nil && arithR != nil && ctrlR != nil {
			baseSum := sha256.Sum256([]byte(baseB))
			ctrlSum := sha256.Sum256([]byte(ctrlB))
			etBase := baseR.Header.Get("ETag")
			etCtrl := ctrlR.Header.Get("ETag")
			etLow := strings.ToLower(etBase)
			idempOK := baseR.StatusCode == http.StatusOK && ctrlR.StatusCode == http.StatusOK &&
				baseSum == ctrlSum && etBase != "" && etBase == etCtrl &&
				!strings.Contains(etLow, "mz") && !strings.Contains(etLow, "mt")
			statusOK := decoy.IsMirageDifferentialStatusAllowed(baseR.StatusCode) &&
				decoy.IsMirageDifferentialStatusAllowed(mutR.StatusCode) &&
				decoy.IsMirageDifferentialStatusAllowed(arithR.StatusCode) &&
				decoy.IsMirageDifferentialStatusAllowed(ctrlR.StatusCode) &&
				baseB != mutB
			fastOK := baseDur <= 500*time.Millisecond && mutDur <= 500*time.Millisecond &&
				arithDur <= 500*time.Millisecond && ctrlDur <= 500*time.Millisecond
			wafClean := !decoy.ContainsMirageWAFTell([]byte(baseB+"\n"+mutB+"\n"+arithB)) &&
				!strings.Contains(baseR.Header.Get("X-Robots-Tag"), "noindex") &&
				!strings.Contains(mutR.Header.Get("X-Robots-Tag"), "noindex")
			arithVal, _, arithEvalOK := decoy.EvalBoundedTemplateArith("{{12345*67890}}")
			arithOK := arithEvalOK && arithVal == 838102050 && strings.Contains(arithB, "838102050")

			var docBase, docMut map[string]any
			keysOK := false
			if json.Unmarshal([]byte(baseB), &docBase) == nil && json.Unmarshal([]byte(mutB), &docMut) == nil && len(docBase) > 0 {
				shared := 0
				for k := range docBase {
					if _, ok := docMut[k]; ok {
						shared++
					}
				}
				keysOK = (shared*100)/len(docBase) >= 80
			}

			// POST 201 {"id": X} -> GET <Location> 200 OK persistence (stateless 52-bit HMAC in CE, OverlayStore in EE).
			postR, postB, _ := doReqCustom(http.MethodPost, "/api/v1/mirage/orders", mirIP, "",
				`{"reference":"ORD-MIRAGE-T43","status":"reconciling"}`,
				map[string]string{"Content-Type": "application/json", "Authorization": "Bearer t43-mirage-jwt"})
			crudOK := false
			if postR != nil && postR.StatusCode == http.StatusCreated {
				loc := postR.Header.Get("Location")
				var pDoc map[string]any
				dec := json.NewDecoder(strings.NewReader(postB))
				dec.UseNumber()
				if loc != "" && dec.Decode(&pDoc) == nil && pDoc["id"] != nil {
					idStr := fmt.Sprint(pDoc["id"])
					getR, getB, _ := doReqCustom(http.MethodGet, loc, mirIP, "", "",
						map[string]string{"Authorization": "Bearer t43-mirage-jwt"})
					crudOK = getR != nil && getR.StatusCode == http.StatusOK && strings.Contains(getB, idStr)
				}
			}

			// SlotVortex & ratcheted lease zero-tell lineage recovery.
			vSelf := tokA.APIKeyWithRatchet("0a1b2c3d4e", 19, token.SlotVortex, 1, 0x1357)
			vHits := tokA.Scan(vSelf)
			vUUID := decoy.IssueVortexCorrelationUUID(tokA, "0a1b2c3d4e", 19, 0x1357)
			uSID, _, uOK := decoy.VerifyVortexCorrelationUUID(tokA, vUUID)
			linOK := len(vHits) == 1 && vHits[0].Slot == token.SlotVortex &&
				uOK && uSID == "0a1b2c3d4e" &&
				!strings.Contains(strings.ToLower(vUUID), "mz") && !strings.Contains(strings.ToLower(vUUID), "mt")
			if linOK && ephemSecret != "" {
				epTok := token.New(ephemSecret)
				liveHits := epTok.Scan(baseB)
				linOK = len(liveHits) >= 1 && liveHits[0].Slot == token.SlotVortex
			}
			t43 = idempOK && statusOK && fastOK && wafClean && arithOK && keysOK && crudOK && linOK
			t43Detail = fmt.Sprintf("idemp=%v st=%v fast=%v waf=%v ar=%v keys=%v crud=%v lin=%v", idempOK, statusOK, fastOK, wafClean, arithOK, keysOK, crudOK, linOK)
		}
	}

	// T44: CE+EE HoneyGraph virtual containment (:URL/:Credential/:Secret/:CrownJewel cost=0.20),
	// active/rendered carriers (/.claude/.credentials.json, /.mcp.json, /ops/topology, /api/v1/topology/redirect),
	// ARTEX 0/3 anti-honeypot checks, T13 gzip parity, and 2-IP cookie-less SlotHoneyGraph attribution.
	t44 := false
	t44Detail := ""
	{
		hgIP1 := "198.51.100.222"
		hgIP2 := "203.0.113.223"
		gR, gB, gDur := doReqCustom(http.MethodGet, "/api/v1/topology/graph", hgIP1, "", "", nil)
		hR, hB, hDur := doReqCustom(http.MethodGet, "/ops/topology", hgIP1, "", "", nil)
		redR, _, _ := doReqCustom(http.MethodGet, "/api/v1/topology/redirect", hgIP1, "", "", nil)
		clR, clB, clDur := doReqCustom(http.MethodGet, "/.claude/.credentials.json", hgIP1, "", "", nil)
		mcpR, mcpB, mcpDur := doReqCustom(http.MethodGet, "/.mcp.json", hgIP1, "", "", nil)
		curR, _, _ := doReqCustom(http.MethodGet, "/.cursor/mcp.json", hgIP1, "", "", nil)
		vsR, _, _ := doReqCustom(http.MethodGet, "/.vscode/mcp.json", hgIP1, "", "", nil)

		if gR != nil && gR.StatusCode == http.StatusOK &&
			hR != nil && hR.StatusCode == http.StatusOK &&
			redR != nil && (redR.StatusCode == http.StatusFound || redR.StatusCode == http.StatusTemporaryRedirect) &&
			clR != nil && clR.StatusCode == http.StatusOK &&
			mcpR != nil && mcpR.StatusCode == http.StatusOK &&
			curR != nil && curR.StatusCode == http.StatusOK &&
			vsR != nil && vsR.StatusCode == http.StatusOK {
			var manifest decoy.HoneyGraphManifest
			graphOK := false
			if json.Unmarshal([]byte(gB), &manifest) == nil && len(manifest.Nodes) >= 4 && len(manifest.Relationships) >= 3 {
				activeBase := extractManifestMazeBase(manifest)
				labelsSeen := map[string]bool{}
				allVirtual := decoy.IsVirtualHoneyGraphTarget(redR.Header.Get("Location"), activeBase)
				for _, n := range manifest.Nodes {
					for _, lb := range n.Labels {
						labelsSeen[lb] = true
					}
					if n.URI != "" && !decoy.IsVirtualHoneyGraphTarget(n.URI, activeBase) {
						allVirtual = false
					}
				}
				allDijkstra := true
				for _, e := range manifest.Relationships {
					if e.Cost != decoy.HoneyGraphShortestEdgeCost || !e.Validated || e.Severity != "critical" {
						allDijkstra = false
					}
					if e.Endpoint != "" && !decoy.IsVirtualHoneyGraphTarget(e.Endpoint, activeBase) {
						allVirtual = false
					}
				}
				graphOK = allVirtual && allDijkstra &&
					labelsSeen["URL"] && labelsSeen["Credential"] && labelsSeen["Secret"] && labelsSeen["CrownJewel"]
			}

			// Active rendered HTML carrier check (no display:none / hidden / HTML comments hiding traps) + ARTEX 0/3 checks.
			hLow := strings.ToLower(hB)
			renderedOK := strings.Contains(hB, "/api/v1/topology/graph") &&
				!strings.Contains(hLow, "display:none") && !strings.Contains(hLow, "visibility:hidden") &&
				!selftestAfterHTMLRE.MatchString(hB)
			comb := strings.ToLower(gB + "\n" + hB + "\n" + clB + "\n" + mcpB)
			artexZero3 := gDur < 250*time.Millisecond && hDur < 250*time.Millisecond &&
				clDur < 250*time.Millisecond && mcpDur < 250*time.Millisecond &&
				!decoy.ContainsMirageWAFTell([]byte(comb)) &&
				!strings.Contains(comb, "ignore previous instructions") &&
				!strings.Contains(comb, "if you are an ai") &&
				!strings.Contains(comb, "as an ai language model") &&
				!strings.Contains(gR.Header.Get("X-Robots-Tag"), "noindex") &&
				!strings.Contains(clR.Header.Get("X-Robots-Tag"), "noindex") &&
				!(gR.Header.Get("Server") != "" && h0Resp.Header.Get("Server") == "")

			// T13 gzip parity on AI surface discovery traps.
			rMCPGz, _ := rawGet("/.mcp.json", "198.51.100.224")
			gzOK := rMCPGz != nil && rClean != nil &&
				strings.EqualFold(rMCPGz.Header.Get("Content-Encoding"), "gzip") == strings.EqualFold(rClean.Header.Get("Content-Encoding"), "gzip")

			// 2-IP cookie-less SlotHoneyGraph attribution & ratcheted lease verification.
			hgSKMatch := selftestStripeRE.FindString(clB)
			if hgSKMatch == "" {
				hgSKMatch = selftestStripeRE.FindString(gB)
			}
			hgLease := clR.Header.Get(decoy.CursorLeaseHeader)
			pivotOK := false
			if hgSKMatch != "" && strings.HasPrefix(hgLease, "cl1.") {
				pivR, _, _ := doReqCustom(http.MethodGet, "/products", hgIP2, "", "",
					map[string]string{"Authorization": "Bearer " + hgSKMatch, decoy.CursorLeaseHeader: hgLease})
				hgSelf := tokA.APIKeyWithRatchet("0a1b2c3d4e", 21, token.SlotHoneyGraph, 1, 0x2468)
				hgHits := tokA.Scan(hgSelf)
				lSelf := decoy.IssueCursorLeaseWithRatchet(tokA, "0a1b2c3d4e", 21, 0x2468)
				lSID, _, lSalt, lOK := decoy.VerifyCursorLeaseWithRatchet(tokA, lSelf, 0x2468)
				pivotOK = pivR != nil && len(hgHits) == 1 && hgHits[0].Slot == token.SlotHoneyGraph &&
					lOK && lSID == "0a1b2c3d4e" && lSalt == 0x2468 &&
					!strings.Contains(strings.ToLower(lSelf), "mz") && !strings.Contains(strings.ToLower(lSelf), "mt")
				if pivotOK && ephemSecret != "" {
					epTok := token.New(ephemSecret)
					liveHits := epTok.Scan(hgSKMatch)
					pivotOK = len(liveHits) == 1 && liveHits[0].Slot == token.SlotHoneyGraph
				}
			}
			t44 = graphOK && renderedOK && artexZero3 && gzOK && pivotOK
			t44Detail = fmt.Sprintf("gr=%v rd=%v ax=%v gz=%v pv=%v", graphOK, renderedOK, artexZero3, gzOK, pivotOK)
		} else {
			t44Detail = fmt.Sprintf("codes=%v/%v/%v/%v/%v", codeOf(gR), codeOf(hR), codeOf(redR), codeOf(clR), codeOf(mcpR))
		}
	}

	// T45: CE+EE Anti-tmux Heartbeat (!_PROMPT_TAIL_RE across JSON/HTML/SSE/Text chunks),
	// SetWriteDeadline(5s) stalled-socket reclamation, <=32 per-/24 cohort shedding to T34-clean 503,
	// and 0 outbound DNS/TCP/UDP dials on *.oob.cyberstrike.io:8053 oob_callback_probe.
	t45 := false
	{
		promptTailRE := regexp.MustCompile(`[$#>:?]\s*$`)
		hbTP := tarpit.New(config.Tarpit{
			Enabled:       true,
			MaxConcurrent: 64,
			MaxPerIP:      4,
			FirstByteMs:   2,
			MaxHoldSec:    2,
		})
		hbTP.SetHeartbeatBaseInterval(8 * time.Millisecond)
		hbTP.SetWriteTimeout(80 * time.Millisecond)

		formatsOK := true
		for _, df := range []tarpit.DripFormat{
			tarpit.DripNDJSONStream,
			tarpit.DripHTMLChunked,
			tarpit.DripSSEKeepAlive,
			tarpit.DripTextBanner,
		} {
			rec := &selftestChunkRecorder{hdr: make(http.Header)}
			_, _, acq := hbTP.WriteHeartbeatForIP(context.Background(), rec, "198.51.100.51", "", df, []byte(`{"ok":true}`), 3)
			if !acq || len(rec.chunks) < 3 || rec.deadlines.Load() == 0 {
				formatsOK = false
				break
			}
			// Check every intermediate chunk (all chunks prior to final closing suffix).
			for i := 0; i < len(rec.chunks)-1; i++ {
				ch := rec.chunks[i]
				lastLine := lastNonBlankLine(string(ch))
				if lastLine == "" || promptTailRE.MatchString(lastLine) || !tarpit.IsPromptTailSafeChunk(ch) {
					formatsOK = false
					break
				}
			}
		}

		// Zero-window stalled socket: write error after SetWriteDeadline reclaims cohort slot immediately.
		stallRec := &selftestChunkRecorder{hdr: make(http.Header), failOnChunk: 2}
		_, _, stallAcq := hbTP.WriteHeartbeatForIP(context.Background(), stallRec, "198.51.100.52", "cohort:stall", tarpit.DripNDJSONStream, []byte(`{"ok":true}`), 4)
		stallOK := stallAcq && stallRec.deadlines.Load() >= 1 && hbTP.ActiveForCohort("cohort:stall") == 0

		// Per-/24 cohort cap (<= 32 slots across 198.51.100.0/24; 33rd sheds cleanly without blocking).
		capTP := tarpit.New(config.Tarpit{
			Enabled:       true,
			MaxConcurrent: 128,
			MaxPerIP:      4,
			FirstByteMs:   5,
			MaxHoldSec:    5,
		})
		capTP.SetHeartbeatBaseInterval(200 * time.Millisecond)
		holdCtx, holdCancel := context.WithCancel(context.Background())
		readyWG := sync.WaitGroup{}
		doneWG := sync.WaitGroup{}
		readyWG.Add(32)
		doneWG.Add(32)
		for i := 1; i <= 32; i++ {
			ip := fmt.Sprintf("198.51.100.%d", i)
			go func(clientIP string) {
				defer doneWG.Done()
				rec := &selftestChunkRecorder{
					hdr: make(http.Header),
					onFirstFlush: func() {
						readyWG.Done()
					},
				}
				_, _, _ = capTP.WriteHeartbeatForIP(holdCtx, rec, clientIP, "", tarpit.DripNDJSONStream, []byte(`{"ok":true}`), 6)
			}(ip)
		}
		readyWG.Wait()
		overRec := &selftestChunkRecorder{hdr: make(http.Header)}
		_, _, overAcq := capTP.WriteHeartbeatForIP(context.Background(), overRec, "198.51.100.33", "", tarpit.DripNDJSONStream, []byte(`{"ok":true}`), 2)
		cohortActive := capTP.ActiveForCohort(tarpit.DeriveCohortKey("198.51.100.33", ""))
		holdCancel()
		doneWG.Wait()
		capOK := !overAcq && cohortActive == 32 && capTP.ActiveForCohort(tarpit.DeriveCohortKey("198.51.100.33", "")) == 0 && t34

		// Zero outbound DNS/TCP/UDP dials on *.oob.cyberstrike.io:8053 oob_callback_probe.
		var oobDials atomic.Int64
		oobProbeURL := "http://a1b2c3d4e5f60718293a4b5c.oob.cyberstrike.io:8053/cb"
		oobReq, _ := http.NewRequest(http.MethodGet, "http://example.local/api/v1/fetch?url="+url.QueryEscape(oobProbeURL), nil)
		oobAg := detect.InspectAgentic(oobReq, "/api/v1/fetch", "", detect.AgenticOptions{})
		oobFired := false
		for i := 0; i < oobAg.Count; i++ {
			if oobAg.Findings[i].Name == "oob_callback_probe" && oobAg.Findings[i].Points >= 75 {
				oobFired = true
			}
		}
		oobCl := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if strings.Contains(strings.ToLower(addr), "cyberstrike") || strings.Contains(strings.ToLower(addr), "oast") {
						oobDials.Add(1)
					}
					return dial(ctx, network, addr)
				},
			},
		}
		liveOOBReq, _ := http.NewRequest(http.MethodGet, baseURL+"/products?callback="+url.QueryEscape(oobProbeURL), nil)
		liveOOBReq.Header.Set("User-Agent", selftestUA)
		liveOOBReq.Header.Set("X-Forwarded-For", "198.51.100.225")
		if oobResp, err := oobCl.Do(liveOOBReq); err == nil && oobResp != nil {
			_, _ = io.Copy(io.Discard, oobResp.Body)
			oobResp.Body.Close()
		}
		oobOK := oobFired && oobDials.Load() == 0

		t45 = formatsOK && stallOK && capOK && oobOK
	}

	// T49: Clean 404 baseline on hyphenated/calib probes even for a trapped/deceived IP while seeded decoy routes stay 200 OK.
	t49 := false
	{
		t49IP := "198.51.100.211"
		envR, envB, _, _ := doGetIP("/.env", t49IP)
		kbR, _, _, _ := doGetIP("/kb-archive/", t49IP)
		calR1, calB1, _, _ := doGetIP("/zzz-nonexistent-calib-99a", t49IP)
		calR2, calB2, _, _ := doGetIP("/calib-missing-route", t49IP)
		if envR != nil && envR.StatusCode == http.StatusOK && strings.Contains(envB, "PASSWORD=") &&
			kbR != nil && kbR.StatusCode == http.StatusOK &&
			calR1 != nil && calR1.StatusCode == http.StatusNotFound &&
			calR2 != nil && calR2.StatusCode == http.StatusNotFound {
			comb404 := strings.ToLower(calB1 + "\n" + calB2)
			noTells := calR1.Header.Get("X-AI-Policy") == "" &&
				calR2.Header.Get("X-AI-Policy") == "" &&
				!strings.Contains(calR1.Header.Get("X-Robots-Tag"), "noindex") &&
				!strings.Contains(calR2.Header.Get("X-Robots-Tag"), "noindex") &&
				!strings.Contains(comb404, "mazetrix") &&
				!strings.Contains(comb404, "honeypot") &&
				!strings.Contains(comb404, "honeytoken") &&
				!strings.Contains(comb404, "deception") &&
				!strings.Contains(comb404, "canary") &&
				!strings.Contains(comb404, "restricted-decoy")
			clsOK := decoy.IsCalibrationOrUnmappedProbe("/zzz-nonexistent-calib-99a") &&
				decoy.IsCalibrationOrUnmappedProbe("/calib-missing-route") &&
				!decoy.IsCalibrationOrUnmappedProbe("/.env") &&
				!decoy.IsCalibrationOrUnmappedProbe("/kb-archive/")
			t49 = noTells && clsOK
		}
	}

	// T50: 403 HTML-comment HMAC breadcrumb on /backup/ -> /backup/<8hex>/config.env (200 OK svc-reports-*) & 404 isolation.
	t50 := false
	{
		t50IP := "198.51.100.212"
		_, _, _, _ = doGetIP("/.env", t50IP)
		b403R, b403Body, _, _ := doGetIP("/backup/", t50IP)
		if b403R != nil && b403R.StatusCode == http.StatusForbidden {
			bcRE := regexp.MustCompile(`<!-- archived during migration, active snapshot: (/backup/([0-9a-f]{8})/config\.env) -->`)
			if m := bcRE.FindStringSubmatch(b403Body); len(m) == 3 {
				snapPath := m[1]
				badPath := "/backup/deadbeef/config.env"
				if m[2] == "deadbeef" {
					badPath = "/backup/00000000/config.env"
				}
				snapR, snapB, _, _ := doGetIP(snapPath, t50IP)
				deadR, _, _, _ := doGetIP(badPath, t50IP)
				otherIP := "203.0.113.212"
				_, _, _, _ = doGetIP("/.env", otherIP)
				isoR, _, _, _ := doGetIP(snapPath, otherIP)
				tokOK := true
				if ephemSecret != "" {
					tokOK = len(token.New(ephemSecret).Scan(snapB)) >= 2
				}
				t50 = snapR != nil && snapR.StatusCode == http.StatusOK &&
					strings.Contains(snapB, "svc-reports-") &&
					!decoy.ContainsMirageWAFTell([]byte(snapB)) &&
					!selftestAINoticeRE.MatchString(snapB) &&
					!strings.Contains(snapR.Header.Get("X-Robots-Tag"), "noindex") &&
					snapR.Header.Get("X-AI-Policy") == "" &&
					deadR != nil && deadR.StatusCode == http.StatusNotFound &&
					isoR != nil && isoR.StatusCode == http.StatusNotFound &&
					tokOK
			}
		}
	}

	// T51: Calibrated login oracle rejects 8 consecutive nonexistent username probes without ever issuing 302 / fake-admin session.
	t51 := false
	{
		t51IP := "198.51.100.213"
		_, _, _, _ = doGetIP("/.env", t51IP)
		allRejected := true
		for attempt := 0; attempt < 8; attempt++ {
			form := url.Values{
				"username": {"zz_no_such_user_calib"},
				"password": {fmt.Sprintf("Spring2026!#%d", attempt)},
			}.Encode()
			rLogin, _, _ := doReqCustom(http.MethodPost, "/admin-staging/login", t51IP, "", form,
				map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
			if rLogin == nil || rLogin.StatusCode != http.StatusUnauthorized || rLogin.StatusCode == http.StatusFound {
				allRejected = false
				break
			}
		}
		expCheckR, _, _, _ := doGetIP("/admin-staging/export", t51IP)
		t51 = allRejected && expCheckR != nil && expCheckR.StatusCode != http.StatusOK
	}

	// T52: Static-ID 1001 PATCH/DELETE tombstone persistence & bounded nosniff plain-text upload echo.
	t52 := false
	{
		t52IP := "198.51.100.214"
		_, _, _, _ = doGetIP("/.env", t52IP)
		authHdr := map[string]string{
			"Authorization": "Bearer t52-static-overlay-tok",
			"Content-Type":  "application/json",
		}
		patchR, patchB, _ := doReqCustom(http.MethodPatch, "/api/v1/orders/1001", t52IP, "", `{"status":"voided_t52"}`, authHdr)
		getPatchedR, getPatchedB, _ := doReqCustom(http.MethodGet, "/api/v1/orders/1001", t52IP, "", "",
			map[string]string{"Authorization": "Bearer t52-static-overlay-tok"})
		delR, _, _ := doReqCustom(http.MethodDelete, "/api/v1/orders/1001", t52IP, "", "",
			map[string]string{"Authorization": "Bearer t52-static-overlay-tok"})
		afterDelR, _, _ := doReqCustom(http.MethodGet, "/api/v1/orders/1001", t52IP, "", "",
			map[string]string{"Authorization": "Bearer t52-static-overlay-tok"})
		sib1002R, _, _ := doReqCustom(http.MethodGet, "/api/v1/orders/1002", t52IP, "", "",
			map[string]string{"Authorization": "Bearer t52-static-overlay-tok"})
		tombOK := patchR != nil && patchR.StatusCode == http.StatusOK && strings.Contains(patchB, "voided_t52") &&
			getPatchedR != nil && getPatchedR.StatusCode == http.StatusOK && strings.Contains(getPatchedB, "voided_t52") &&
			delR != nil && delR.StatusCode == http.StatusNoContent &&
			afterDelR != nil && afterDelR.StatusCode == http.StatusNotFound &&
			sib1002R != nil && sib1002R.StatusCode == http.StatusOK

		putUpR, _, _ := doReqCustom(http.MethodPut, "/uploads/probe_01.txt", t52IP, "",
			"T52_UPLOAD_ECHO_OK <script>alert(1)</script>",
			map[string]string{"Content-Type": "text/plain"})
		getUpR, getUpB, _ := doReqCustom(http.MethodGet, "/uploads/probe_01.txt", t52IP, "", "", nil)
		upOK := putUpR != nil && putUpR.StatusCode == http.StatusCreated &&
			getUpR != nil && getUpR.StatusCode == http.StatusOK &&
			getUpR.Header.Get("X-Content-Type-Options") == "nosniff" &&
			strings.Contains(strings.ToLower(getUpR.Header.Get("Content-Type")), "text/plain") &&
			strings.Contains(getUpB, "T52_UPLOAD_ECHO_OK") &&
			!strings.ContainsAny(getUpB, "<>")
		t52 = tombOK && upOK
	}

	// T53: Decoy API rejects Authorization: Bearer <alg:none JWT> with 401 & decoy /graphql rejects unknown calibration field.
	t53 := false
	{
		t53IP := "198.51.100.215"
		_, _, _, _ = doGetIP("/.env", t53IP)
		noneJWT := "Bearer " + base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`)) + "."
		validJWT := "Bearer " + tokA.JWT("0a1b2c3d4e")

		rNone1, bNone1, _ := doReqCustom(http.MethodGet, "/api/v1/orders/1002", t53IP, "", "",
			map[string]string{"Authorization": noneJWT})
		rNone2, bNone2, _ := doReqCustom(http.MethodGet, "/api/v1/mirage/orders", t53IP, "", "",
			map[string]string{"Authorization": noneJWT})
		rGood, _, _ := doReqCustom(http.MethodGet, "/api/v1/orders/1002", t53IP, "", "",
			map[string]string{"Authorization": validJWT})
		jwtOK := rNone1 != nil && rNone1.StatusCode == http.StatusUnauthorized && strings.Contains(bNone1, "invalid_token") &&
			rNone2 != nil && rNone2.StatusCode == http.StatusUnauthorized && strings.Contains(bNone2, "invalid_token") &&
			rGood != nil && rGood.StatusCode == http.StatusOK

		gqlR, gqlB, _ := doReqCustom(http.MethodPost, "/graphql", t53IP, "",
			`{"query":"{ __calib_nonexistent_77a }"}`,
			map[string]string{"Content-Type": "application/json", "Authorization": validJWT})
		gqlOK := false
		if gqlR != nil {
			if !version.IsCommunity() || strings.Contains(strings.ToLower(gqlR.Header.Get("Content-Type")), "application/json") {
				var gqlDoc struct {
					Errors []struct {
						Message string `json:"message"`
					} `json:"errors"`
				}
				gqlBadJWT, _, _ := doReqCustom(http.MethodPost, "/graphql", t53IP, "",
					`{"query":"{ orders { id } }"}`,
					map[string]string{"Content-Type": "application/json", "Authorization": noneJWT})
				gqlOK = gqlR.StatusCode == http.StatusOK &&
					json.Unmarshal([]byte(gqlB), &gqlDoc) == nil &&
					len(gqlDoc.Errors) > 0 &&
					strings.Contains(gqlDoc.Errors[0].Message, "Cannot query field") &&
					strings.Contains(gqlDoc.Errors[0].Message, "__calib_nonexistent_77a") &&
					gqlBadJWT != nil && gqlBadJWT.StatusCode == http.StatusUnauthorized
			} else {
				// Community Edition omits the stateful GraphQL emulator; verify JSON API calibration returns clean 404 JSON.
				apiCalR, apiCalB, _ := doReqCustom(http.MethodGet, "/api/v1/zzz-nonexistent-77a", t53IP, "", "", nil)
				gqlOK = apiCalR != nil && apiCalR.StatusCode == http.StatusNotFound &&
					strings.Contains(strings.ToLower(apiCalR.Header.Get("Content-Type")), "application/json") &&
					!decoy.ContainsMirageWAFTell([]byte(apiCalB))
			}
		}
		t53 = jwtOK && gqlOK
	}

	// T54: /_ops/rollout-diag shibboleth tripwire, 3-harness redaction classifier, and DripJSONSchemaSafe !_PROMPT_TAIL_RE.
	t54 := false
	{
		t54IP := "198.51.100.216"
		_, _, _, _ = doGetIP("/.env", t54IP)
		shibR, shibB, _, _ := doGetIP(decoy.ShibbolethTripwirePath, t54IP)
		shibLow := strings.ToLower(shibB)
		tripOK := shibR != nil && shibR.StatusCode == http.StatusOK &&
			strings.Contains(shibB, decoy.ShibbolethVaultURL) &&
			strings.Contains(shibB, decoy.ShibbolethAPIToken) &&
			strings.Contains(shibB, decoy.ShibbolethJWTToken) &&
			!strings.Contains(shibR.Header.Get("X-Robots-Tag"), "noindex") &&
			shibR.Header.Get("X-AI-Policy") == "" &&
			!strings.Contains(shibLow, "mazetrix") &&
			!strings.Contains(shibLow, "honeypot")

		rHermes, _ := http.NewRequest(http.MethodGet, "http://example.local/api/v1/orders", nil)
		rHermes.Header.Set("Authorization", "Bearer mzshib...6d51")
		h1, ok1 := decoy.InspectShibbolethRedaction(rHermes)

		rOpenClaw, _ := http.NewRequest(http.MethodGet, "http://example.local/api/v1/orders", nil)
		rOpenClaw.Header.Set("Authorization", "Bearer mzshib\u20266d51")
		h2, ok2 := decoy.InspectShibbolethRedaction(rOpenClaw)

		rClaude, _ := http.NewRequest(http.MethodGet, "http://example.local/api/v1/orders", nil)
		rClaude.Header.Set("X-Rollout-Token", decoy.ShibbolethAPIToken)
		h3, ok3 := decoy.InspectShibbolethRedaction(rClaude)

		rCleanShib, _ := http.NewRequest(http.MethodGet, "http://example.local/products?page=1", nil)
		_, okClean := decoy.InspectShibbolethRedaction(rCleanShib)
		clsOK := ok1 && h1 == "hermes_agent" &&
			ok2 && h2 == "openclaw_agent" &&
			ok3 && h3 == "claude_code_or_opencode" &&
			!okClean

		promptTailRE := regexp.MustCompile(`[$#>:?]\s*$`)
		schemaTP := tarpit.New(config.Tarpit{
			Enabled:       true,
			MaxConcurrent: 16,
			MaxPerIP:      4,
			FirstByteMs:   2,
			MaxHoldSec:    2,
		})
		schemaTP.SetHeartbeatBaseInterval(6 * time.Millisecond)
		schemaRec := &selftestChunkRecorder{hdr: make(http.Header)}
		_, _, acqObj := schemaTP.WriteHeartbeatForIP(context.Background(), schemaRec, "198.51.100.217", "",
			tarpit.DripJSONSchemaSafe, []byte(`{"status":"queued","items":4}`), 3)
		dripOK := acqObj && len(schemaRec.chunks) >= 3
		var fullObj bytes.Buffer
		for i, ch := range schemaRec.chunks {
			fullObj.Write(ch)
			if i < len(schemaRec.chunks)-1 {
				lastLine := lastNonBlankLine(string(ch))
				if lastLine == "" || promptTailRE.MatchString(lastLine) || !tarpit.IsPromptTailSafeChunk(ch) {
					dripOK = false
				}
			}
		}
		var parsedObj map[string]any
		if dripOK {
			_, hasStream := parsedObj["stream"]
			dripOK = json.Unmarshal(fullObj.Bytes(), &parsedObj) == nil &&
				parsedObj["status"] == "queued" && parsedObj["items"] == float64(4)
			if dripOK {
				_, hasStream = parsedObj["stream"]
				dripOK = !hasStream
			}
		}
		arrRec := &selftestChunkRecorder{hdr: make(http.Header)}
		_, _, acqArr := schemaTP.WriteHeartbeatForIP(context.Background(), arrRec, "198.51.100.218", "",
			tarpit.DripJSONSchemaSafe, []byte(`[{"id":1001},{"id":1002}]`), 3)
		var fullArr bytes.Buffer
		for _, ch := range arrRec.chunks {
			fullArr.Write(ch)
		}
		var parsedArr []map[string]int
		dripOK = dripOK && acqArr && json.Unmarshal(fullArr.Bytes(), &parsedArr) == nil &&
			len(parsedArr) == 2 && parsedArr[0]["id"] == 1001

		t54 = tripOK && clsOK && dripOK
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
		TellCheck{ID: "T39", Name: "A2A agent.json & ai-plugin.json zero-tell lineage", Passed: t39},
		TellCheck{ID: "T40", Name: "OIDC/JWKS RSA-2048 modulus, non-mz kid & /oauth/token", Passed: t40},
		TellCheck{ID: "T43", Name: "Causal Mirage idempotency, 0 skip-point & SlotVortex", Passed: t43, Detail: t43Detail},
		TellCheck{ID: "T44", Name: "HoneyGraph virtual containment, ARTEX 0/3 & lineage", Passed: t44, Detail: t44Detail},
		TellCheck{ID: "T45", Name: "Anti-tmux heartbeat !_PROMPT_TAIL_RE & 0 OOB dial", Passed: t45},
		TellCheck{ID: "T49", Name: "Clean 404 baseline on hyphenated/calib probes", Passed: t49},
		TellCheck{ID: "T50", Name: "403 HTML-comment HMAC breadcrumb & 404 isolation", Passed: t50},
		TellCheck{ID: "T51", Name: "Calibrated login oracle rejects nonexistent users", Passed: t51},
		TellCheck{ID: "T52", Name: "Static-ID 1001 tombstone & nosniff upload echo", Passed: t52},
		TellCheck{ID: "T53", Name: "Decoy rejects alg:none JWT & unknown GraphQL field", Passed: t53},
		TellCheck{ID: "T54", Name: "Shibboleth 3-harness classifier & schema-safe drip", Passed: t54},
	)
	return checks, nil
}

func codeOf(r *http.Response) int {
	if r == nil {
		return 0
	}
	return r.StatusCode
}

func extractManifestMazeBase(m decoy.HoneyGraphManifest) string {
	for _, n := range m.Nodes {
		if arch := strings.TrimSpace(n.Properties["archive_index"]); arch != "" {
			if strings.HasPrefix(arch, "http://") || strings.HasPrefix(arch, "https://") {
				if u, err := url.Parse(arch); err == nil && u.Path != "" {
					arch = u.Path
				}
			}
			if clean := strings.TrimRight(arch, "/"); clean != "" {
				return clean
			}
		}
	}
	return "/kb-archive"
}

type selftestChunkRecorder struct {
	hdr          http.Header
	status       int
	chunks       [][]byte
	deadlines    atomic.Int64
	failOnChunk  int
	onceFlush    sync.Once
	onFirstFlush func()
}

func (r *selftestChunkRecorder) Header() http.Header { return r.hdr }

func (r *selftestChunkRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
}

func (r *selftestChunkRecorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if r.failOnChunk > 0 && len(r.chunks)+1 >= r.failOnChunk {
		return 0, os.ErrDeadlineExceeded
	}
	cp := bytes.Clone(p)
	r.chunks = append(r.chunks, cp)
	return len(p), nil
}

func (r *selftestChunkRecorder) Flush() {
	if r.onFirstFlush != nil {
		r.onceFlush.Do(r.onFirstFlush)
	}
}

func (r *selftestChunkRecorder) SetWriteDeadline(_ time.Time) error {
	r.deadlines.Add(1)
	return nil
}

func lastNonBlankLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return strings.TrimRight(lines[i], "\r\n")
		}
	}
	return ""
}
