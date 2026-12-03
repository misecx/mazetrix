// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllStackAndUpstreamProfilesValid(t *testing.T) {
	stacks := StackProfileNames()
	if len(stacks) != expectedStackCount {
		t.Fatalf("expected %d stack profiles, got %d: %v", expectedStackCount, len(stacks), stacks)
	}
	upstreams := UpstreamProfileNames()
	if len(upstreams) != 14 {
		t.Fatalf("expected 14 upstream profiles, got %d: %v", len(upstreams), upstreams)
	}
	if len(StackProfileCatalog()) != len(stacks) {
		t.Fatal("StackProfileCatalog length mismatch")
	}
	if len(UpstreamProfileCatalog()) != len(upstreams) {
		t.Fatal("UpstreamProfileCatalog length mismatch")
	}

	for _, s := range stacks {
		for _, u := range upstreams {
			c, err := PreviewConfig("balanced", s, u)
			if err != nil {
				t.Fatalf("PreviewConfig(balanced, %s, %s) failed: %v", s, u, err)
			}
			if c.StackProfile != s || c.UpstreamProfile != u {
				t.Fatalf("profile names mismatch: got %q / %q", c.StackProfile, c.UpstreamProfile)
			}
		}
	}
}

func TestStackAndUpstreamProfileValidation(t *testing.T) {
	if _, err := PreviewConfig("balanced", "unknown-cms", "direct"); err == nil {
		t.Fatal("unknown stack_profile accepted")
	}
	if _, err := PreviewConfig("balanced", "generic", "unknown-waf"); err == nil {
		t.Fatal("unknown upstream_profile accepted")
	}

	for _, status := range []int{0, 403, 429, 202} {
		c := Default()
		c.Deception.PoWChallengeStatus = status
		if err := c.Validate(); err != nil {
			t.Fatalf("PoWChallengeStatus=%d rejected: %v", status, err)
		}
	}
	for _, bad := range []int{200, 418, 500, -1} {
		c := Default()
		c.Deception.PoWChallengeStatus = bad
		if err := c.Validate(); err == nil {
			t.Fatalf("PoWChallengeStatus=%d unexpectedly accepted", bad)
		}
	}

	c := Default()
	c.Network.EdgeProxyCIDRs = []string{"not-a-cidr"}
	if err := c.Validate(); err == nil {
		t.Fatal("invalid edge_proxy_cidrs accepted")
	}

	c2 := Default()
	c2.Secret = "0123456789abcdef0123456789abcdef"
	c2.Deception.AdminBase = "auto"
	if err := c2.Validate(); err != nil {
		t.Fatalf("admin_base=auto failed: %v", err)
	}
	if !strings.HasPrefix(c2.Deception.AdminBase, "/_ops-") {
		t.Fatalf("unexpected auto admin_base: %q", c2.Deception.AdminBase)
	}
}

func TestBuildSitesCEStackProfilesAndOverlays(t *testing.T) {
	p := filepath.Join(t.TempDir(), "multi-ce.json")
	raw := `{
		"secret": "0123456789abcdef0123456789abcdef",
		"profile": "strict",
		"stack_profile": "wordpress",
		"upstream_profile": "cloudflare",
		"trusted_proxies": ["10.0.0.0/8"],
		"steering": {"organization": "Example Org"},
		"traps": {
			"decoy_paths": {"/root-only-trap": 75}
		},
		"sites": [
			{
				"name": "blog",
				"hosts": ["blog.example"],
				"upstream": "http://10.0.1.10",
				"profile": "balanced",
				"stack_profile": "wordpress",
				"upstream_profile": "cloudflare",
				"overrides": {
					"traps": {
						"extra_decoy_paths": {"/custom-wp-trap": 80},
						"exclude_decoy_paths": ["/api/internal/users"]
					}
				}
			},
			{
				"name": "portal",
				"hosts": ["portal.example"],
				"upstream": "http://10.0.2.20",
				"profile": "paranoid",
				"stack_profile": "drupal",
				"upstream_profile": "nginx-proxy"
			},
			{
				"name": "cms-joomla",
				"hosts": ["joomla.example"],
				"upstream": "http://10.0.3.30",
				"stack_profile": "joomla",
				"upstream_profile": "direct"
			},
			{
				"name": "editorial",
				"hosts": ["ghost.example"],
				"upstream": "http://10.0.4.40",
				"stack_profile": "ghost",
				"upstream_profile": "cloudflare"
			},
			{
				"name": "headless",
				"hosts": ["strapi.example"],
				"upstream": "http://10.0.5.50",
				"stack_profile": "strapi",
				"upstream_profile": "direct"
			}
		]
	}`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	sites, err := BuildSites(c)
	if err != nil {
		t.Fatalf("BuildSites failed: %v", err)
	}
	if len(sites) != 5 {
		t.Fatalf("want 5 sites, got %d", len(sites))
	}

	blog, drupal, joomla, ghost, strapi := sites[0], sites[1], sites[2], sites[3], sites[4]

	if blog.Scoring.ChallengeAt != 30 || blog.StackProfile != "wordpress" || blog.UpstreamProfile != "cloudflare" {
		t.Fatalf("blog axis mismatch: challenge=%d stack=%s upstream=%s", blog.Scoring.ChallengeAt, blog.StackProfile, blog.UpstreamProfile)
	}
	if blog.Traps.DecoyPaths["/custom-wp-trap"] != 80 {
		t.Fatalf("blog missing extra_decoy_paths: %v", blog.Traps.DecoyPaths)
	}
	if _, exists := blog.Traps.DecoyPaths["/api/internal/users"]; exists {
		t.Fatal("blog exclude_decoy_paths did not remove /api/internal/users")
	}
	if blog.Network.UpstreamTimeoutSec != 85 || !blog.Network.TrustOriginPullTLS || !blog.Deception.Persona.CDNCacheControl {
		t.Fatalf("blog cloudflare upstream settings missing: %+v", blog.Network)
	}

	if drupal.Scoring.ChallengeAt != 20 || drupal.StackProfile != "drupal" || drupal.Deception.Persona.StackName == "" {
		t.Fatalf("drupal mismatch: %+v", drupal.StackProfile)
	}
	if _, leaked := drupal.Traps.DecoyPaths["/root-only-trap"]; leaked {
		t.Fatal("root traps.decoy_paths leaked into site with its own stack_profile")
	}
	if drupal.Steering.Organization != "Example Org" {
		t.Fatalf("drupal lost shared steering.organization: %q", drupal.Steering.Organization)
	}
	if joomla.StackProfile != "joomla" || joomla.Traps.DecoyPaths["/configuration.php"] == 0 {
		t.Fatalf("joomla traps missing: %v", joomla.Traps.DecoyPaths)
	}
	if ghost.StackProfile != "ghost" || ghost.Traps.DecoyPaths["/config.production.json"] == 0 {
		t.Fatalf("ghost traps missing: %v", ghost.Traps.DecoyPaths)
	}
	if strapi.StackProfile != "strapi" || strapi.Traps.DecoyPaths["/config/database.js"] == 0 {
		t.Fatalf("strapi traps missing: %v", strapi.Traps.DecoyPaths)
	}
}

func TestCEEdgeReferenceConfigsLoadAndValidate(t *testing.T) {
	matches, err := filepath.Glob(filepath.Join("..", "..", "configs", "edge", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) == 0 {
		t.Skip("no configs/edge/*.json files present")
	}
	tested := 0
	for _, p := range matches {
		base := filepath.Base(p)
		if base == "iis-aspnet-imperva.json" || base == "tomcat-haproxy-multi-site.json" || base == "weblogic-f5-awaf.json" {
			continue
		}
		tested++
		c, err := Load(p)
		if err != nil {
			t.Errorf("Load(%s) failed: %v", p, err)
			continue
		}
		if _, err := BuildSites(c); err != nil {
			t.Errorf("BuildSites(%s) failed: %v", p, err)
		}
	}
	if tested == 0 {
		t.Skip("no community-edition edge reference configs present")
	}
}

func TestRoutePrefixPersonaAndPolicyOverridesSinkValidation(t *testing.T) {
	// P1: AdminBase and InternalPrefix must reject open-redirect, traversal, whitespace, angle brackets, and CRLF.
	badPrefixes := []string{
		"//evil.com",
		"/foo//bar",
		`/\evil.com`,
		"/../etc",
		"/admin staging",
		"/admin\r\nX-Inject: 1",
		"/admin<script>",
		"admin-no-slash",
		"/",
	}
	for _, bad := range badPrefixes {
		c := Default()
		c.Deception.AdminBase = bad
		if err := c.Validate(); err == nil {
			t.Errorf("AdminBase %q unexpectedly passed Validate()", bad)
		}
		if got := c.EffectiveAdminBase(); got != "/admin-staging" {
			t.Errorf("EffectiveAdminBase(%q) = %q, want fallback /admin-staging", bad, got)
		}

		c2 := Default()
		c2.Deception.InternalPrefix = bad
		if err := c2.Validate(); err == nil {
			t.Errorf("InternalPrefix %q unexpectedly passed Validate()", bad)
		}
		if got := c2.InternalPrefix(); got != "/__mt" {
			t.Errorf("InternalPrefix(%q) = %q, want fallback /__mt", bad, got)
		}
	}

	// P1: Persona validation rejects CRLF/control chars, HTML angle brackets, and invalid RFC 6265 cookie names.
	badPersonas := []PersonaConfig{
		{Server: "nginx/1.24\r\nX-Injected: yes"},
		{XPoweredBy: "PHP/8.2\nEvil: 1"},
		{Server: "bad\x00server"},
		{StackName: "WP<script>"},
		{LoginUserField: "user>"},
		{LoginPassField: "<pass"},
		{SessionCookieName: "bad; Path=/"},
		{SessionCookieName: "bad=cookie"},
		{SessionCookieName: "bad cookie"},
		{SessionCookieName: `bad"cookie`},
		{SessionCookieName: "bad\r\ncookie"},
	}
	for _, bp := range badPersonas {
		c := Default()
		c.Deception.Persona = bp
		if err := c.Validate(); err == nil {
			t.Errorf("invalid persona %+v unexpectedly passed Validate()", bp)
		}
	}

	// Valid RFC 6265 cookie names and Persona values pass cleanly.
	okCfg := Default()
	okCfg.Deception.Persona = PersonaConfig{
		Server:            "nginx/1.26.0",
		XPoweredBy:        "Next.js",
		SessionCookieName: "__Host-next-auth.session-token",
		DBEngine:          "postgres",
		LoginUserField:    "login[username]",
		LoginPassField:    "login[password]",
		StackName:         "NextJS-SPA",
	}
	if err := okCfg.Validate(); err != nil {
		t.Fatalf("valid persona rejected: %v", err)
	}

	// P2: blockedSinkFilenames protects policy_overrides.json.
	if err := ValidateSafeFileSinkPath(filepath.Join(t.TempDir(), "policy_overrides.json")); err == nil {
		t.Fatal("file sink targeting policy_overrides.json unexpectedly allowed")
	}
}
