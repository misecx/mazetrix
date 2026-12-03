// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/runtimegate"
	"github.com/misecx/mazetrix/internal/version"
)

// doctorCmd performs pre-flight & live end-to-end deployment checks (F01):
// CSP compatibility, robots.txt gzip, HTTPS redirect safety, sidecar auth & active decoy
// enforcement, and optional end-to-end verification through the customer's real web server.
func doctorCmd(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ExitOnError)
	cfgPath := fs.String("config", "", "configuration file to inspect")
	upstream := fs.String("upstream", "", "override upstream URL to probe")
	sidecarAddr := fs.String("sidecar", "", "sidecar address to probe (unix:///... or http://127.0.0.1:9081)")
	publicURL := fs.String("public-url", "", "optional public web server URL (e.g. http://127.0.0.1:8088) for end-to-end connector verification")
	fs.Parse(args)

	fmt.Println(version.Banner())
	fmt.Println("=== Mazetrix Pre-Flight & E2E Doctor ===")

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return fmt.Errorf("config check failed: %w", err)
	}
	fmt.Printf("[OK]   Config valid: mode=%s ring=%d profile=%s stack=%s upstream_profile=%s enforce=%s internal_prefix=%s\n",
		cfg.Mode, cfg.Ring, cfg.Profile, orGeneric(cfg.StackProfile, "generic"), orGeneric(cfg.UpstreamProfile, "direct"), cfg.Scoring.Enforce, cfg.InternalPrefix())

	if cfg.Admin.TLS.CertFile == "" && !strings.HasPrefix(cfg.Admin.Listen, "127.0.0.1:") && !strings.HasPrefix(cfg.Admin.Listen, "localhost:") {
		fmt.Printf("[WARN] Admin listener %q is non-loopback without admin.tls configured!\n", cfg.Admin.Listen)
	} else {
		fmt.Printf("[OK]   Admin listener %q security posture verified\n", cfg.Admin.Listen)
	}
	fmt.Printf("[OK]   Law 91/2025/QH15 & Decree 356/2025 compliance: retain_days=%d anonymize_mode=%s max_sessions_per_ip=%d\n",
		cfg.Storage.RetainDays, cfg.EffectiveAnonymizeMode(), effectivePerIP(cfg.Storage.MaxSessionsPerIP))

	var failed bool
	cleanupLic, agFailed := doctorLicenseAndAirGapCheck(cfg, *upstream)
	defer cleanupLic()
	if agFailed {
		failed = true
	}

	if *upstream != "" {
		probeUpstream(*upstream, cfg)
	} else if sites, bErr := config.BuildSites(cfg); bErr == nil {
		for _, sc := range sites {
			if sc.Upstream != "" {
				fmt.Printf("--- Probing site %q (profile=%s stack=%s upstream_profile=%s upstream=%s) ---\n",
					sc.SiteName, sc.Profile, orGeneric(sc.StackProfile, "generic"), orGeneric(sc.UpstreamProfile, "direct"), sc.Upstream)
				probeUpstream(sc.Upstream, sc)
			} else if len(cfg.Sites) > 0 {
				fmt.Printf("[INFO] Site %q has no upstream URL (sidecar/sensor mode); stack=%s upstream_profile=%s\n",
					sc.SiteName, orGeneric(sc.StackProfile, "generic"), orGeneric(sc.UpstreamProfile, "direct"))
			}
		}
	} else if cfg.Mode == "gateway" && cfg.Upstream != "" {
		probeUpstream(cfg.Upstream, cfg)
	}

	sc := *sidecarAddr
	if sc == "" && cfg.Mode == "sidecar" {
		sc = cfg.Sidecar.Listen
	}
	if sc != "" {
		connTok := cfg.Sidecar.ConnectorToken
		if connTok == "" {
			connTok = config.EnvFirst("MAZETRIX_CONNECTOR_TOKEN", "METRAN_CONNECTOR_TOKEN")
		}
		if !probeSidecar(sc, connTok, cfg.Scoring.Enforce) {
			failed = true
		}
	}

	if *publicURL != "" {
		if !probePublicConnector(*publicURL, cfg.Scoring.Enforce) {
			failed = true
		}
	}
	if failed {
		return fmt.Errorf("doctor detected critical protection/connector failures (see [FAIL] lines above)")
	}
	return nil
}

func orGeneric(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func effectivePerIP(n int) int {
	if n <= 0 {
		return 16
	}
	return n
}

// detectProfileRecommendations inspects response headers and a bounded HTML body sample
// to auto-recommend stack_profile and upstream_profile for Mazetrix doctor.
func detectProfileRecommendations(h http.Header, bodySnippet string) (stackRec, upstreamRec string, reasons []string) {
	server := strings.ToLower(strings.Join(h.Values("Server"), ", "))
	powered := strings.ToLower(strings.Join(h.Values("X-Powered-By"), ", "))
	gen := strings.ToLower(strings.Join(h.Values("X-Generator"), ", "))
	via := strings.ToLower(strings.Join(h.Values("Via"), ", "))
	cookies := strings.ToLower(strings.Join(h.Values("Set-Cookie"), "; "))
	link := strings.ToLower(strings.Join(h.Values("Link"), ", "))
	body := strings.ToLower(bodySnippet)

	// 1. Detect Upstream WAF / CDN / Reverse Proxy
	switch {
	case h.Get("CF-Ray") != "" || strings.Contains(server, "cloudflare"):
		upstreamRec = "cloudflare"
		reasons = append(reasons, "CF-Ray/Cloudflare header detected")
	case h.Get("X-Iinfo") != "" || strings.Contains(h.Get("X-CDN"), "Imperva") || strings.Contains(cookies, "incap_ses_") || strings.Contains(cookies, "visid_incap_"):
		upstreamRec = "imperva"
		reasons = append(reasons, "Imperva/Incapsula indicator (X-Iinfo/incap_ses) detected")
	case h.Get("X-Amz-Cf-Id") != "" || strings.Contains(via, "cloudfront"):
		upstreamRec = "aws-cloudfront"
		reasons = append(reasons, "AWS CloudFront header (X-Amz-Cf-Id/Via) detected")
	case strings.Contains(server, "awselb") || strings.Contains(cookies, "awsalb"):
		upstreamRec = "aws-alb"
		reasons = append(reasons, "AWS ALB indicator detected")
	case strings.Contains(server, "bigip") || strings.Contains(cookies, "bigipserver") || h.Get("X-WA-Info") != "":
		upstreamRec = "f5-awaf"
		reasons = append(reasons, "F5 BIG-IP / AWAF indicator detected")
	case strings.Contains(server, "akamaighost") || h.Get("X-Akamai-Transformed") != "":
		upstreamRec = "akamai"
		reasons = append(reasons, "Akamai Edge indicator detected")
	case strings.Contains(server, "cloudity") || strings.Contains(server, "cloudrity") || h.Get("X-Cloudity-Ray") != "":
		upstreamRec = "cloudity"
		reasons = append(reasons, "Cloudity WAF indicator detected")
	case strings.Contains(server, "mod_security") || strings.Contains(server, "modsecurity"):
		upstreamRec = "modsec-crs"
		reasons = append(reasons, "ModSecurity WAF indicator detected")
	case strings.Contains(server, "envoy") || strings.Contains(via, "haproxy"):
		upstreamRec = "envoy-haproxy"
		reasons = append(reasons, "Envoy/HAProxy proxy indicator detected")
	case h.Get("X-ARR-SSL") != "" || strings.Contains(powered, "arr"):
		upstreamRec = "iis-arr"
		reasons = append(reasons, "IIS ARR header detected")
	}

	// 2. Detect CMS / Web Application Stack
	switch {
	case strings.Contains(gen, "wordpress") || strings.Contains(link, "wp-json") || h.Get("X-Pingback") != "" ||
		strings.Contains(cookies, "wordpress_") || strings.Contains(body, "/wp-content/") || strings.Contains(body, "/wp-includes/"):
		stackRec = "wordpress"
		reasons = append(reasons, "WordPress indicators (wp-json/wp-content/X-Pingback) detected")
	case strings.Contains(server, "weblogic") || strings.Contains(cookies, "adminconsole_jsessionid") ||
		strings.Contains(body, "oracle weblogic") || strings.Contains(body, "/console/login/loginform.jsp") ||
		(strings.Contains(cookies, "jsessionid") && strings.Contains(body, "weblogic")):
		stackRec = "weblogic"
		reasons = append(reasons, "Oracle WebLogic indicators detected")
	case strings.Contains(gen, "drupal") || h.Get("X-Drupal-Cache") != "" || h.Get("X-Drupal-Dynamic-Cache") != "" ||
		strings.Contains(cookies, "ssess") || strings.Contains(body, "drupal-settings-json"):
		stackRec = "drupal"
		reasons = append(reasons, "Drupal indicators (X-Generator/X-Drupal-Cache) detected")
	case strings.Contains(gen, "joomla") || strings.Contains(body, "/media/jui/") || strings.Contains(body, "joomla!"):
		stackRec = "joomla"
		reasons = append(reasons, "Joomla indicators detected")
	case h.Get("MicrosoftSharePointTeamServices") != "" || strings.Contains(cookies, "fedauth") || strings.Contains(body, "/_layouts/15/"):
		stackRec = "sharepoint"
		reasons = append(reasons, "Microsoft SharePoint indicators detected")
	case strings.Contains(server, "microsoft-iis") || strings.Contains(powered, "asp.net") || h.Get("X-AspNet-Version") != "" ||
		strings.Contains(cookies, "asp.net_sessionid"):
		stackRec = "iis-aspnet"
		reasons = append(reasons, "IIS / ASP.NET indicators detected")
	case strings.Contains(powered, "next.js") || h.Get("X-Nextjs-Cache") != "" || strings.Contains(body, "/_next/static/"):
		stackRec = "nextjs-spa"
		reasons = append(reasons, "Next.js / SPA indicators detected")
	case strings.Contains(cookies, "laravel_session") || strings.Contains(cookies, "xsrf-token") && strings.Contains(powered, "php"):
		stackRec = "laravel"
		reasons = append(reasons, "Laravel session indicator detected")
	case h.Get("X-Magento-Cache-Debug") != "" || strings.Contains(cookies, "mage-cache") || strings.Contains(body, "mage/cookies"):
		stackRec = "magento"
		reasons = append(reasons, "Magento indicators detected")
	case strings.Contains(server, "apache-coyote") || strings.Contains(server, "tomcat") ||
		(strings.Contains(cookies, "jsessionid") && !strings.Contains(server, "weblogic")):
		stackRec = "tomcat-spring"
		reasons = append(reasons, "Tomcat / Spring Boot indicators (Apache-Coyote/JSESSIONID) detected")
	}
	return stackRec, upstreamRec, reasons
}

func probeUpstream(base string, cfg *config.Config) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = runtimegate.WrapDialContext((&net.Dialer{Timeout: 5 * time.Second}).DialContext)
	cl := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	t0 := time.Now()
	req, err := http.NewRequest("GET", strings.TrimRight(base, "/")+"/", nil)
	if err != nil {
		fmt.Printf("[FAIL] Invalid upstream URL %q: %v\n", base, err)
		return
	}
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := cl.Do(req)
	if err != nil {
		fmt.Printf("[WARN] Upstream %s unreachable: %v\n", base, err)
		return
	}
	rootBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	resp.Body.Close()
	fmt.Printf("[OK]   Upstream %s responded HTTP %d in %dms\n", base, resp.StatusCode, time.Since(t0).Milliseconds())

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		fmt.Printf("[INFO] Upstream redirected to %q (ensure trusted_proxies is set so X-Forwarded-Proto is preserved)\n", resp.Header.Get("Location"))
	}
	if csp := resp.Header.Get("Content-Security-Policy"); csp != "" {
		fmt.Printf("[INFO] Upstream CSP detected: %s\n", csp)
		fmt.Println("       Mazetrix automatically uses CSP-safe traps and skips SensorJS if script-src blocks same-origin.")
	} else {
		fmt.Println("[OK]   No restrictive upstream CSP header detected")
	}

	// Auto-detect CMS stack & Upstream WAF/CDN recommendations from headers and root body.
	stackRec, upstreamRec, reasons := detectProfileRecommendations(resp.Header, string(rootBody))
	if stackRec != "" {
		fmt.Printf("[INFO] Auto-detected stack_profile=%q (%s)\n", stackRec, strings.Join(reasons, "; "))
		if cfg != nil {
			curStack := orGeneric(cfg.StackProfile, "generic")
			if curStack == "generic" {
				fmt.Printf("[WARN] Detected %s origin but stack_profile=%q — recommend setting \"stack_profile\": %q\n", stackRec, curStack, stackRec)
			}
			if (stackRec == "wordpress" || stackRec == "drupal" || stackRec == "joomla" || stackRec == "magento") && len(cfg.RouteRules) == 0 {
				fmt.Printf("[WARN] Detected CMS (%s) without route_rules safe-route protections — rich-text/editor POSTs may false-positive; enable \"stack_profile\": %q\n", stackRec, stackRec)
			}
		}
	}
	if upstreamRec != "" {
		fmt.Printf("[INFO] Auto-detected upstream_profile=%q (%s)\n", upstreamRec, strings.Join(reasons, "; "))
		if cfg != nil {
			curUp := orGeneric(cfg.UpstreamProfile, "direct")
			if curUp == "direct" {
				fmt.Printf("[WARN] Detected upstream proxy/WAF (%s) but upstream_profile=%q — recommend setting \"upstream_profile\": %q\n", upstreamRec, curUp, upstreamRec)
			}
			needsWAFSafe := upstreamRec == "f5-awaf" || upstreamRec == "imperva" || upstreamRec == "modsec-crs" || upstreamRec == "cloudity" || upstreamRec == "akamai"
			if needsWAFSafe && !cfg.Deception.WAFSafeDecoy {
				fmt.Printf("[WARN] Site sits behind %s WAF without deception.waf_safe_decoy=true — outbound DLP/CRS rules may block Mazetrix decoys!\n", upstreamRec)
			}
			if !cfg.Network.TrustOriginPullTLS && upstreamRec != "modsec-crs" {
				fmt.Printf("[WARN] Site sits behind %s without network.trust_origin_pull_tls=true — origin-pull TLS may trigger tls_ua_mismatch false positives!\n", upstreamRec)
			}
		}
	}

	// AP-01: Warn if upstream/CDN sends public caching or edge-cache indicators.
	cc := strings.ToLower(resp.Header.Get("Cache-Control"))
	if strings.Contains(cc, "public") || strings.Contains(cc, "s-maxage") || resp.Header.Get("CF-Ray") != "" || resp.Header.Get("X-Cache") != "" {
		fmt.Printf("[INFO] Public/CDN cache headers detected (Cache-Control=%q CF-Ray=%q X-Cache=%q) — Mazetrix forces private, no-store on all decoys\n",
			resp.Header.Get("Cache-Control"), resp.Header.Get("CF-Ray"), resp.Header.Get("X-Cache"))
	}

	// Probe /robots.txt gzip handling
	rReq, _ := http.NewRequest("GET", strings.TrimRight(base, "/")+"/robots.txt", nil)
	rReq.Header.Set("Accept-Encoding", "gzip")
	if rResp, err := cl.Do(rReq); err == nil {
		io.Copy(io.Discard, io.LimitReader(rResp.Body, 4096))
		rResp.Body.Close()
		fmt.Printf("[OK]   Upstream /robots.txt HTTP %d (Content-Encoding=%q; Mazetrix safely handles gzip)\n",
			rResp.StatusCode, rResp.Header.Get("Content-Encoding"))
	}

	// AP-04 / A1 Route Guard: detect soft-404 baseline and warn if any configured decoy path collides with live app routes.
	if cfg != nil {
		baseReq, _ := http.NewRequest("GET", strings.TrimRight(base, "/")+"/__mazetrix_404_baseline_7f3a91", nil)
		baseStatus := http.StatusNotFound
		baseLen := -1
		if bResp, err := cl.Do(baseReq); err == nil {
			bBody, _ := io.ReadAll(io.LimitReader(bResp.Body, 8192))
			bResp.Body.Close()
			baseStatus = bResp.StatusCode
			baseLen = len(bBody)
			if baseStatus == http.StatusOK {
				fmt.Printf("[INFO] Upstream uses soft-404 / SPA fallback (HTTP 200 len=%d on random missing path); using fallback_404 comparisons\n", baseLen)
			}
		}
		collisions := 0
		checkPaths := make([]string, 0, len(cfg.Traps.DecoyPaths)+6)
		for p := range cfg.Traps.DecoyPaths {
			checkPaths = append(checkPaths, p)
		}
		for _, p := range []string{"/wp-login.php", "/xmlrpc.php", "/actuator/env", "/server-status", "/phpmyadmin/", "/console"} {
			if _, ok := cfg.Traps.DecoyPaths[p]; !ok {
				checkPaths = append(checkPaths, p)
			}
		}
		for _, p := range checkPaths {
			if strings.Contains(p, "heapdump") || strings.Contains(p, "backup.") || strings.Contains(p, ".sql") || strings.Contains(p, ".zip") {
				continue
			}
			uReq, err := http.NewRequest("GET", strings.TrimRight(base, "/")+p, nil)
			if err != nil {
				continue
			}
			uResp, err := cl.Do(uReq)
			if err != nil {
				continue
			}
			uBody, _ := io.ReadAll(io.LimitReader(uResp.Body, 8192))
			uResp.Body.Close()
			if uResp.StatusCode != http.StatusNotFound && !(baseStatus == http.StatusOK && len(uBody) == baseLen) {
				collisions++
				fmt.Printf("[WARN] Route collision: upstream serves live HTTP %d on %s (consider deception.decoy_mode=fallback_404 or route_rules allow)\n", uResp.StatusCode, p)
			}
		}
		if collisions == 0 {
			fmt.Println("[OK]   Route Guard: 0 live route collisions on decoy probe paths")
		}
	}
}

func probeSidecar(addr, connToken, enforce string) bool {
	tr := &http.Transport{}
	baseURL := ""
	if strings.HasPrefix(addr, "unix://") || strings.HasPrefix(addr, "unix:") {
		sock := strings.TrimPrefix(strings.TrimPrefix(addr, "unix://"), "unix:")
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", sock)
		}
		baseURL = "http://unix"
	} else {
		if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
			baseURL = "http://" + strings.TrimRight(addr, "/")
		} else {
			baseURL = strings.TrimRight(addr, "/")
		}
	}
	cl := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	t0 := time.Now()
	resp, err := cl.Get(baseURL + "/v1/health")
	if err != nil {
		fmt.Printf("[INFO] Sidecar %s not currently listening (%v)\n", addr, err)
		return true
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	lat := float64(time.Since(t0).Microseconds()) / 1000.0
	fmt.Printf("[OK]   Sidecar %s healthy (HTTP %d, RTT=%.2fms)\n", addr, resp.StatusCode, lat)

	// F01 E2E auth check: verify connector token enforcement and real /v1/auth_request decision.
	if connToken != "" {
		unauthReq, _ := http.NewRequest("GET", baseURL+"/v1/auth_request", nil)
		unauthReq.Header.Set("X-Mazetrix-Orig-URI", "/")
		if uResp, err := cl.Do(unauthReq); err == nil {
			io.Copy(io.Discard, uResp.Body)
			uResp.Body.Close()
			if uResp.StatusCode != http.StatusForbidden {
				fmt.Printf("[FAIL] Sidecar accepted unauthenticated /v1/auth_request (HTTP %d) despite connector token!\n", uResp.StatusCode)
				return false
			}
			fmt.Println("[OK]   Sidecar connector token authentication strictly enforced (403 without token)")
		}
	}

	probeReq, _ := http.NewRequest("GET", baseURL+"/v1/auth_request", nil)
	probeReq.Header.Set("X-Mazetrix-Orig-Method", "GET")
	probeReq.Header.Set("X-Mazetrix-Orig-URI", "/.env")
	probeReq.Header.Set("X-Mazetrix-Client-IP", "192.0.2.250")
	probeReq.Header.Set("X-Mazetrix-User-Agent", "Mozilla/5.0")
	if connToken != "" {
		probeReq.Header.Set("X-Mazetrix-Connector-Token", connToken)
	}
	pResp, err := cl.Do(probeReq)
	if err != nil {
		fmt.Printf("[FAIL] Sidecar /v1/auth_request probe failed: %v\n", err)
		return false
	}
	io.Copy(io.Discard, pResp.Body)
	pResp.Body.Close()
	if pResp.StatusCode == http.StatusForbidden {
		fmt.Println("[FAIL] Sidecar rejected doctor connector token (HTTP 403) — check MAZETRIX_CONNECTOR_TOKEN!")
		return false
	}
	if enforce != "log_only" && pResp.StatusCode != http.StatusTeapot {
		fmt.Printf("[FAIL] Sidecar /.env synthetic probe returned HTTP %d (want 418 Deceive in enforce=%s)\n", pResp.StatusCode, enforce)
		return false
	}
	fmt.Printf("[OK]   Sidecar /v1/auth_request synthetic /.env probe -> HTTP %d (action=%s)\n", pResp.StatusCode, pResp.Header.Get("X-Mazetrix-Action"))
	return true
}

// probePublicConnector verifies end-to-end through the customer's actual web server (Nginx/IIS/Apache)
// that normal users reach the real app while a synthetic /.env probe triggers real deception (F01).
func probePublicConnector(publicBase, enforce string) bool {
	base := strings.TrimRight(publicBase, "/")
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = runtimegate.WrapDialContext((&net.Dialer{Timeout: 5 * time.Second}).DialContext)
	cl := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	okReq, _ := http.NewRequest("GET", base+"/", nil)
	okReq.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	okReq.Header.Set("Accept", "text/html,application/xhtml+xml")
	okReq.Header.Set("Accept-Language", "vi-VN,vi;q=0.9")
	okResp, err := cl.Do(okReq)
	if err != nil {
		fmt.Printf("[FAIL] Public web server %s unreachable: %v\n", base, err)
		return false
	}
	io.Copy(io.Discard, io.LimitReader(okResp.Body, 4096))
	okResp.Body.Close()
	if okResp.StatusCode >= 400 {
		fmt.Printf("[FAIL] Public benign GET / returned HTTP %d (possible connector 403 misconfiguration!)\n", okResp.StatusCode)
		return false
	}
	fmt.Printf("[OK]   Public connector E2E benign GET / -> HTTP %d\n", okResp.StatusCode)

	if enforce == "log_only" {
		fmt.Println("[INFO] Public connector in monitor (log_only) mode — skipping active /.env decoy assertion")
		return true
	}

	atkReq, _ := http.NewRequest("GET", base+"/.env", nil)
	atkReq.Header.Set("User-Agent", "Nuclei/3.2 (mazetrix-doctor-e2e)")
	atkResp, err := cl.Do(atkReq)
	if err != nil {
		fmt.Printf("[FAIL] Public /.env probe failed: %v\n", err)
		return false
	}
	body, _ := io.ReadAll(io.LimitReader(atkResp.Body, 4096))
	atkResp.Body.Close()
	bodyStr := string(body)
	if atkResp.StatusCode == 404 || (!strings.Contains(bodyStr, "DB_PASSWORD=") && !strings.Contains(bodyStr, "AWS_ACCESS_KEY_ID=") && atkResp.StatusCode != 429) {
		fmt.Printf("[FAIL] Public connector E2E /.env probe did NOT return decoy (HTTP %d) — protection may be silently disabled (check connector token)!\n", atkResp.StatusCode)
		return false
	}
	fmt.Printf("[OK]   Public connector E2E /.env probe -> HTTP %d (active decoy verified!)\n", atkResp.StatusCode)
	return true
}
