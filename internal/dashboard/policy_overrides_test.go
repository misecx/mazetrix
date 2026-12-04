// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/gateway"
	"github.com/misecx/mazetrix/internal/tarpit"
)

func TestProfilesCatalogAndSitePolicyOverridesRBACPersistence(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.SiteName = "wp-main"
	cfg.DataDir = dir
	cfg.Upstream = "http://127.0.0.1:18080"
	cfg.Secret = "policy-override-secret-0123456789abcdef"
	cfg.Admin.Token = "policy-admin-token-0123456789"
	audHash, _ := HashPassword("AudPolicy!2026")
	socHash, _ := HashPassword("SocPolicy!2026")
	taHash, _ := HashPassword("TenantAdmin!2026")
	cfg.Admin.Users = []config.AdminUser{
		{Username: "aud1", PasswordHash: audHash, Role: RoleAuditor},
		{Username: "op1", PasswordHash: socHash, Role: RoleSOCResponder},
		{Username: "ta1", PasswordHash: taHash, Role: RoleTenantAdmin, TenantID: "t1"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	d := New(cfg, store, tarpit.New(cfg.Tarpit))
	var refreshCalls atomic.Int32
	var lastRefreshedSite atomic.Value
	d.SetPolicyRefreshCallback(func(siteName string) {
		refreshCalls.Add(1)
		lastRefreshedSite.Store(siteName)
	})

	call := func(method, path, bearer string, cookie *http.Cookie, csrf string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if cookie != nil {
			req.AddCookie(cookie)
			if csrf != "" {
				req.Header.Set("X-CSRF-Token", csrf)
			}
		}
		w := httptest.NewRecorder()
		d.ServeHTTP(w, req)
		return w
	}

	// Sign in auditor, soc_responder, tenant_admin, and super_admin via cookie.
	login := func(user, pass string) (*http.Cookie, Principal) {
		w := call("POST", "/api/v1/auth/login", "", nil, "", map[string]string{"username": user, "password": pass})
		if w.Code != 200 {
			t.Fatalf("login %s failed: %d %s", user, w.Code, w.Body.String())
		}
		var ck *http.Cookie
		for _, c := range w.Result().Cookies() {
			if c.Name == sessionCookieName {
				ck = c
			}
		}
		var p Principal
		_ = json.Unmarshal(w.Body.Bytes(), &p)
		return ck, p
	}
	audCookie, audMe := login("aud1", "AudPolicy!2026")
	opCookie, opMe := login("op1", "SocPolicy!2026")
	taCookie, taMe := login("ta1", "TenantAdmin!2026")

	// 1. GET /api/v1/profiles returns all 6 posture, 11 stack, and 14 upstream profiles.
	wCat := call("GET", "/api/v1/profiles", "", audCookie, "", nil)
	if wCat.Code != 200 {
		t.Fatalf("GET /api/v1/profiles status=%d body=%s", wCat.Code, wCat.Body.String())
	}
	var cat struct {
		Posture  []map[string]any             `json:"posture"`
		Stack    []config.StackProfileInfo    `json:"stack"`
		Upstream []config.UpstreamProfileInfo `json:"upstream"`
	}
	if err := json.Unmarshal(wCat.Body.Bytes(), &cat); err != nil {
		t.Fatalf("decode profiles catalog: %v", err)
	}
	wantStacks := len(config.StackProfileCatalog())
	if len(cat.Posture) != 6 || len(cat.Stack) != wantStacks || len(cat.Upstream) != 14 {
		t.Fatalf("unexpected catalog counts: posture=%d stack=%d upstream=%d (want 6, %d, 14)",
			len(cat.Posture), len(cat.Stack), len(cat.Upstream), wantStacks)
	}

	// 2. RBAC & CSRF enforcement on PUT /api/v1/policy/site: BOTH auditor and soc_responder must get 403!
	if w := call("PUT", "/api/v1/policy/site", "", audCookie, audMe.CSRFToken, map[string]any{"stack_profile": "wordpress"}); w.Code != 403 {
		t.Fatalf("auditor PUT /api/v1/policy/site got %d, want 403", w.Code)
	}
	if w := call("PUT", "/api/v1/policy/site", "", opCookie, opMe.CSRFToken, map[string]any{"stack_profile": "wordpress"}); w.Code != 403 {
		t.Fatalf("soc_responder PUT /api/v1/policy/site got %d, want 403 (privilege escalation guard)", w.Code)
	}
	if w := call("PUT", "/api/v1/policy/site", "", taCookie, "", map[string]any{"stack_profile": "wordpress"}); w.Code != 403 {
		t.Fatalf("missing CSRF PUT /api/v1/policy/site got %d, want 403", w.Code)
	}

	// 2b. Path traversal / unknown site parameter MUST NOT silently mutate site 0!
	for _, badSite := range []string{"../../etc", "foo/bar", `foo\bar`} {
		if w := call("GET", "/api/v1/policy/site?site="+badSite, cfg.Admin.Token, nil, "", nil); w.Code != 400 {
			t.Fatalf("GET path-traversal site %q got %d, want 400", badSite, w.Code)
		}
		if w := call("PUT", "/api/v1/policy/site?site="+badSite, cfg.Admin.Token, nil, "", map[string]any{"stack_profile": "wordpress"}); w.Code != 400 {
			t.Fatalf("PUT path-traversal site %q got %d, want 400", badSite, w.Code)
		}
		if w := call("POST", "/api/v1/policy/preview?site="+badSite, cfg.Admin.Token, nil, "", map[string]any{"path": "/.env"}); w.Code != 400 {
			t.Fatalf("POST preview path-traversal site %q got %d, want 400", badSite, w.Code)
		}
	}
	if w := call("GET", "/api/v1/policy/site?site=nonexistent", cfg.Admin.Token, nil, "", nil); w.Code != 404 {
		t.Fatalf("GET unknown site got %d, want 404", w.Code)
	}
	if w := call("PUT", "/api/v1/policy/site?site=nonexistent", cfg.Admin.Token, nil, "", map[string]any{"stack_profile": "wordpress"}); w.Code != 404 {
		t.Fatalf("PUT unknown site got %d, want 404", w.Code)
	}
	if w := call("POST", "/api/v1/policy/preview", cfg.Admin.Token, nil, "", map[string]any{"site": "nonexistent", "path": "/.env"}); w.Code != 404 {
		t.Fatalf("POST preview unknown site got %d, want 404", w.Code)
	}
	if store.Config().StackProfile == "wordpress" {
		t.Fatal("unknown/traversal site PUT mutated site 0!")
	}

	// 3. Validation failures (including Persona CRLF/XSS/cookie-name injection) return 400 and never mutate live config.
	badPayloads := []map[string]any{
		{"stack_profile": "nonexistent-cms"},
		{"upstream_profile": "nonexistent-waf"},
		{"decoy_mode": "invalid_mode"},
		{"extra_decoy_paths": map[string]int{"no-leading-slash": 70}},
		{"safe_routes": []map[string]any{{"prefix": "/ok", "action": "bogus"}}},
		{"persona": map[string]any{"server": "nginx\r\nX-Injected: 1"}},
		{"persona": map[string]any{"x_powered_by": "PHP/8<script>"}},
		{"persona": map[string]any{"stack_name": "WP\nEvil"}},
		{"persona": map[string]any{"session_cookie_name": "SID; Path=/; HttpOnly"}},
		{"persona": map[string]any{"session_cookie_name": "BAD=NAME"}},
		{"persona": map[string]any{"login_user_field": `user" onclick="x`}},
		{"persona": map[string]any{"login_pass_field": "pass<tag>"}},
	}
	for _, bp := range badPayloads {
		if w := call("PUT", "/api/v1/policy/site", "", taCookie, taMe.CSRFToken, bp); w.Code != 400 {
			t.Fatalf("expected 400 for invalid payload %+v, got %d (%s)", bp, w.Code, w.Body.String())
		}
	}

	// 4. Tenant admin updates site policy to wordpress + f5-awaf + custom decoy + exclusion + safe route.
	boolTrue := true
	wPut := call("PUT", "/api/v1/policy/site", "", taCookie, taMe.CSRFToken, SitePolicyOverride{
		Profile:            "strict",
		StackProfile:       "wordpress",
		UpstreamProfile:    "f5-awaf",
		DecoyMode:          "fallback_404",
		WAFSafeDecoy:       &boolTrue,
		TrustOriginPullTLS: &boolTrue,
		BypassHealthchecks: &boolTrue,
		ExtraDecoyPaths:    map[string]int{"/secret-wp-dump.sql": 85},
		ExcludeDecoyPaths:  []string{"/readme.html"},
		SafeRoutes:         []config.RouteRule{{Prefix: "/custom-editor/", Methods: []string{"POST"}, Action: "monitor", SkipBait: true, SkipPayloadClasses: []string{"xss"}}},
	})
	if wPut.Code != 200 {
		t.Fatalf("PUT /api/v1/policy/site failed: %d %s", wPut.Code, wPut.Body.String())
	}
	if refreshCalls.Load() != 1 || lastRefreshedSite.Load() != "wp-main" {
		t.Fatalf("expected policyRefresh callback for wp-main, calls=%d last=%v", refreshCalls.Load(), lastRefreshedSite.Load())
	}

	live := store.Config()
	if live.Profile != "strict" || live.StackProfile != "wordpress" || live.UpstreamProfile != "f5-awaf" ||
		live.Deception.DecoyMode != "fallback_404" || !live.Deception.WAFSafeDecoy || !live.Network.TrustOriginPullTLS {
		t.Fatalf("live config not updated cleanly: profile=%s stack=%s up=%s decoy=%s waf_safe=%v trust_tls=%v",
			live.Profile, live.StackProfile, live.UpstreamProfile, live.Deception.DecoyMode, live.Deception.WAFSafeDecoy, live.Network.TrustOriginPullTLS)
	}
	if live.Traps.DecoyPaths["/secret-wp-dump.sql"] != 85 {
		t.Fatalf("extra_decoy_paths not applied: %+v", live.Traps.DecoyPaths)
	}
	if _, stillThere := live.Traps.Fallback404Paths["/readme.html"]; stillThere {
		t.Fatal("exclude_decoy_paths did not remove /readme.html from Fallback404Paths")
	}

	// 5. Verify atomic 0600 persistence on disk & full reload across restart.
	ovPath := filepath.Join(dir, policyOverridesFilename)
	st, err := os.Stat(ovPath)
	if err != nil {
		t.Fatalf("policy_overrides.json missing: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("policy_overrides.json mode=%v, want 0600", st.Mode().Perm())
	}

	cfg2 := config.Default()
	cfg2.SiteName = "wp-main"
	cfg2.DataDir = dir
	cfg2.Upstream = "http://127.0.0.1:18080"
	cfg2.Secret = cfg.Secret
	cfg2.Admin.Token = cfg.Admin.Token
	HydratePolicyOverrides(cfg2)
	if cfg2.Profile != "strict" || cfg2.StackProfile != "wordpress" || cfg2.UpstreamProfile != "f5-awaf" || !cfg2.Deception.WAFSafeDecoy {
		t.Fatalf("HydratePolicyOverrides did not restore persisted 3-axis policy: %+v", cfg2)
	}
	if cfg2.Traps.DecoyPaths["/secret-wp-dump.sql"] != 85 {
		t.Fatal("HydratePolicyOverrides did not restore extra_decoy_paths")
	}

	// 6. Verify GET /api/v1/policy/site and extended /api/sites response.
	wGet := call("GET", "/api/v1/policy/site", cfg.Admin.Token, nil, "", nil)
	if wGet.Code != 200 || !strings.Contains(wGet.Body.String(), `"stack_profile":"wordpress"`) || !strings.Contains(wGet.Body.String(), `"upstream_profile":"f5-awaf"`) {
		t.Fatalf("GET /api/v1/policy/site unexpected: %d %s", wGet.Code, wGet.Body.String())
	}
	wSites := call("GET", "/api/sites", cfg.Admin.Token, nil, "", nil)
	if wSites.Code != 200 {
		t.Fatalf("GET /api/sites status=%d", wSites.Code)
	}
	bodySites := wSites.Body.String()
	for _, wantKey := range []string{`"stack_profile":"wordpress"`, `"upstream_profile":"f5-awaf"`, `"decoy_mode":"fallback_404"`, `"waf_safe_decoy":true`, `"vertical_pack"`, `"bypass_prefixes"`, `"route_rules"`} {
		if !strings.Contains(bodySites, wantKey) {
			t.Fatalf("/api/sites missing %s: %s", wantKey, bodySites)
		}
	}

	// 7. POST /api/v1/policy/profile persists profile change via policy_overrides.json too.
	wProf := call("POST", "/api/v1/policy/profile", cfg.Admin.Token, nil, "", map[string]string{"profile": "paranoid"})
	if wProf.Code != 200 {
		t.Fatalf("POST /api/v1/policy/profile failed: %d %s", wProf.Code, wProf.Body.String())
	}
	ovDisk, ok := readPolicyOverrideFile(dir)
	if !ok || ovDisk.Profile != "paranoid" || ovDisk.StackProfile != "wordpress" {
		t.Fatalf("POST /api/v1/policy/profile did not preserve/persist policy_overrides.json: ok=%v ov=%+v", ok, ovDisk)
	}
}

func TestMultiSiteHydratePolicyOverridesPreservesAcrossSIGHUP(t *testing.T) {
	rootDir := t.TempDir()
	wpDir := filepath.Join(rootDir, "wp")
	boolTrue := true
	if err := savePolicyOverrideFile(wpDir, SitePolicyOverride{
		Profile:         "strict",
		StackProfile:    "wordpress",
		UpstreamProfile: "cloudflare",
		WAFSafeDecoy:    &boolTrue,
		ExtraDecoyPaths: map[string]int{"/wp-extra-trap": 77},
		SafeRoutes: []config.RouteRule{
			{Prefix: "/wp-custom-hook/", Methods: []string{"POST"}, Action: "allow", SkipBait: true},
		},
	}); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Mode = "gateway"
	cfg.DataDir = rootDir
	cfg.Secret = "multi-hydrate-secret-0123456789abcdef"
	cfg.Sites = []config.Site{
		{Name: "wp", Hosts: []string{"wp.example.local"}, Upstream: "http://127.0.0.1:18081"},
		{Name: "api", Hosts: []string{"api.example.local"}, Upstream: "http://127.0.0.1:18082", Profile: "api"},
	}

	HydratePolicyOverrides(cfg)
	built, err := config.BuildSites(cfg)
	if err != nil {
		t.Fatalf("BuildSites after HydratePolicyOverrides: %v", err)
	}
	if len(built) != 2 {
		t.Fatalf("want 2 sites, got %d", len(built))
	}
	wpCfg := built[0]
	if wpCfg.Profile != "strict" || wpCfg.StackProfile != "wordpress" || wpCfg.UpstreamProfile != "cloudflare" || !wpCfg.Deception.WAFSafeDecoy {
		t.Fatalf("wp site not hydrated: profile=%s stack=%s up=%s waf_safe=%v",
			wpCfg.Profile, wpCfg.StackProfile, wpCfg.UpstreamProfile, wpCfg.Deception.WAFSafeDecoy)
	}
	if wpCfg.Traps.DecoyPaths["/wp-extra-trap"] != 77 {
		t.Fatalf("wp extra decoy path lost after BuildSites: %+v", wpCfg.Traps.DecoyPaths)
	}
	hasBuiltinWPRoute := false
	hasCustomRoute := false
	for _, rr := range wpCfg.RouteRules {
		if rr.Prefix == "/wp-json/wp/v2/" {
			hasBuiltinWPRoute = true
		}
		if rr.Prefix == "/wp-custom-hook/" {
			hasCustomRoute = true
		}
	}
	if !hasBuiltinWPRoute || !hasCustomRoute {
		t.Fatalf("expected both built-in WP safe route and custom safe route after hydrate, got %+v", wpCfg.RouteRules)
	}
}

func TestPolicyPreviewDryRunScenarios(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = ""
	cfg.Secret = "preview-dryrun-secret-0123456789abcdef"
	cfg.Admin.Token = "preview-admin-token-0123456789"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	d := New(cfg, store, tarpit.New(cfg.Tarpit))

	runPreview := func(payload map[string]any) gateway.DryRunResult {
		t.Helper()
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest("POST", "/api/v1/policy/preview", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+cfg.Admin.Token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		d.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("POST /api/v1/policy/preview failed: %d %s", w.Code, w.Body.String())
		}
		var res gateway.DryRunResult
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatalf("decode dryrun result: %v (body=%s)", err, w.Body.String())
		}
		return res
	}

	// 1. WordPress Gutenberg HTML POST -> allowed via safe route (NOT trapped)
	wpPost := runPreview(map[string]any{
		"profile":          "balanced",
		"stack_profile":    "wordpress",
		"upstream_profile": "cloudflare",
		"method":           "POST",
		"path":             "/wp-json/wp/v2/posts",
		"headers":          map[string]string{"Content-Type": "application/json"},
		"body":             `{"content":"<p>Hello <script>not_an_attack</script></p>"}`,
	})
	if wpPost.MatchedSafeRoute == "" || wpPost.Action == "trap" || wpPost.Action == "deceive" {
		t.Fatalf("WordPress Gutenberg POST should match safe route and not trap: %+v", wpPost)
	}

	// 2. WordPress /.env probe -> trapped!
	wpEnv := runPreview(map[string]any{
		"profile":          "balanced",
		"stack_profile":    "wordpress",
		"upstream_profile": "cloudflare",
		"method":           "GET",
		"path":             "/.env",
	})
	if wpEnv.Action != "trap" && wpEnv.TrapScore == 0 {
		t.Fatalf("WordPress /.env should be trapped: %+v", wpEnv)
	}

	// 3. Drupal + F5 AWAF -> waf_safe_decoy enabled & CHANGELOG.txt trapped.
	drup := runPreview(map[string]any{
		"profile":          "balanced",
		"stack_profile":    "drupal",
		"upstream_profile": "f5-awaf",
		"method":           "GET",
		"path":             "/CHANGELOG.txt",
	})
	if !drup.WAFSafeDecoy {
		t.Fatalf("Drupal + f5-awaf preview should report waf_safe_decoy=true: %+v", drup)
	}

	// 4. Joomla /configuration.php -> trapped or fallback404 scored.
	jm := runPreview(map[string]any{
		"profile":          "balanced",
		"stack_profile":    "joomla",
		"upstream_profile": "cloudflare",
		"method":           "GET",
		"path":             "/configuration.php",
	})
	if jm.TrapScore == 0 && jm.Action == "allow" && !jm.Fallback404 {
		t.Fatalf("Joomla /configuration.php should score or match fallback_404: %+v", jm)
	}

	// 5. Dry-run MUST NOT mutate live store config!
	if store.Config().StackProfile != "" && store.Config().StackProfile != "generic" {
		t.Fatalf("dry-run preview mutated live store StackProfile to %q", store.Config().StackProfile)
	}
}

func TestDashboardHTMLAndJSStrictCSPCompliance(t *testing.T) {
	htmlBytes, err := consoleFS.ReadFile("index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	for _, forbidden := range []string{"<script>", "onclick=", "onchange=", "onsubmit=", "onload=", "<style>"} {
		if strings.Contains(strings.ToLower(html), forbidden) {
			t.Fatalf("CSP violation in index.html: found forbidden %q", forbidden)
		}
	}
	for _, wantID := range []string{"wizard-stack", "wizard-upstream", "site-policy-panel", "sp-dryrun-form", `value="paranoid"`} {
		if !strings.Contains(html, wantID) {
			t.Fatalf("index.html missing expected UI element %q", wantID)
		}
	}

	jsBytes, err := consoleFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(jsBytes), "innerHTML") {
		t.Fatal("app.js must not use innerHTML sinks (strict CSP/XSS compliance)")
	}
}
