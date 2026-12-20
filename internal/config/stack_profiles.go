// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package config

import (
	"fmt"
	"sort"
	"strings"
)

// StackProfileInfo describes a built-in CMS or web-application stack preset.
type StackProfileInfo struct {
	Name                string         `json:"name"`
	Title               string         `json:"title"`
	Description         string         `json:"description"`
	DefaultDecoyMode    string         `json:"default_decoy_mode,omitempty"`
	AdminBase           string         `json:"admin_base,omitempty"`
	CaseInsensitivePath bool           `json:"case_insensitive_path,omitempty"`
	DisableHTMLBait     bool           `json:"disable_html_bait,omitempty"`
	DisableAssetCheck   bool           `json:"disable_asset_behavior,omitempty"`
	Persona             PersonaConfig  `json:"persona,omitempty"`
	SafeRoutes          []RouteRule    `json:"safe_routes,omitempty"`
	DecoyPaths          map[string]int `json:"decoy_paths,omitempty"`
	Fallback404Paths    map[string]int `json:"fallback_404_paths,omitempty"`
	BypassPrefixes      []string       `json:"bypass_prefixes,omitempty"`
	ExtraPasswordFields []string       `json:"extra_password_fields,omitempty"`
}

var stackProfiles = map[string]StackProfileInfo{
	"generic": {
		Name:        "generic",
		Title:       "Generic Web Application",
		Description: "Default baseline preserving standard Mazetrix traps, headers, and detection behavior.",
	},
	"wordpress": {
		Name:             "wordpress",
		Title:            "WordPress CMS",
		Description:      "Safe Gutenberg/wp-admin editor rules, fallback_404 for live WP login/xmlrpc, WP backup & plugin CVE traps, and PHP/MySQL persona.",
		DefaultDecoyMode: "fallback_404",
		AdminBase:        "/wp-admin-staging",
		Persona: PersonaConfig{
			Server:            "Apache/2.4.58 (Ubuntu)",
			XPoweredBy:        "PHP/8.2.18",
			SessionCookieName: "wordpress_logged_in_9c4e7a1b",
			DBEngine:          "mysql",
			LoginUserField:    "log",
			LoginPassField:    "pwd",
			StackName:         "WordPress",
		},
		SafeRoutes: []RouteRule{
			{Prefix: "/wp-admin/", Methods: []string{"POST", "PUT"}, Action: "monitor", SkipBait: true, SkipPayloadClasses: []string{"xss"}},
			{Prefix: "/wp-admin/", Methods: []string{"GET"}, Action: "monitor", SkipBait: true},
			{Prefix: "/wp-json/wp/v2/", Methods: []string{"POST", "PUT", "PATCH"}, Action: "monitor", SkipBait: true, SkipPayloadClasses: []string{"xss"}},
			{Prefix: "/wp-login.php", Action: "monitor", SkipBait: true},
			{Prefix: "/wp-cron.php", Action: "allow", SkipDetect: true, SkipBait: true, SkipRateLimit: true},
			{Prefix: "/wc-api/", Action: "monitor", SkipBait: true, SkipBodyInspect: true},
			{Prefix: "/wp-content/uploads/", Action: "allow", SkipBait: true},
		},
		DecoyPaths: map[string]int{
			"/wp-config.php~":                                       80,
			"/wp-config.php.bak":                                    80,
			"/wp-config.php.save":                                   80,
			"/wp-config.php.swp":                                    80,
			"/wp-content/debug.log":                                 70,
			"/wp-content/plugins/revslider/":                        70,
			"/wp-content/plugins/wp-file-manager/lib/php/connector": 80,
			"/wp-admin-staging/":                                    60,
			"/wp-admin-staging/login":                               60,
		},
		Fallback404Paths: map[string]int{
			"/wp-login.php": 60,
			"/xmlrpc.php":   60,
			"/readme.html":  40,
			"/phpinfo.php":  70,
			"/info.php":     60,
		},
		ExtraPasswordFields: []string{"pwd", "user_pass"},
	},
	"drupal": {
		Name:             "drupal",
		Title:            "Drupal CMS",
		Description:      "CKEditor/node-edit XSS exemptions, JSON:API-friendly rules, Drupalgeddon2 & settings.php traps, and PHP/PostgreSQL persona.",
		DefaultDecoyMode: "fallback_404",
		AdminBase:        "/admin-staging",
		Persona: PersonaConfig{
			Server:            "Apache/2.4.58 (Debian)",
			XPoweredBy:        "PHP/8.2.18",
			SessionCookieName: "SSESS7d4a2f1c9b",
			DBEngine:          "postgres",
			LoginUserField:    "name",
			LoginPassField:    "pass",
			StackName:         "Drupal",
		},
		SafeRoutes: []RouteRule{
			{Prefix: "/node/", Methods: []string{"POST", "PUT", "PATCH"}, Action: "monitor", SkipBait: true, SkipPayloadClasses: []string{"xss"}},
			{Prefix: "/admin/", Methods: []string{"POST", "PUT"}, Action: "monitor", SkipBait: true, SkipPayloadClasses: []string{"xss"}},
			{Prefix: "/admin/", Methods: []string{"GET"}, Action: "monitor", SkipBait: true},
			{Prefix: "/user/login", Action: "monitor", SkipBait: true},
			{Prefix: "/views/ajax", Action: "monitor", SkipBait: true},
			{Prefix: "/jsonapi/", Action: "monitor", SkipBait: true, SkipRateLimit: true},
		},
		DecoyPaths: map[string]int{
			"/sites/default/settings.php":     80,
			"/sites/default/settings.php.bak": 80,
			"/sites/default/settings.php~":    80,
			"/sites/default/services.yml":     70,
			"/core/install.php":               70,
		},
		Fallback404Paths: map[string]int{
			"/CHANGELOG.txt":      45,
			"/core/CHANGELOG.txt": 45,
			"/user/login":         60,
			"/phpinfo.php":        70,
		},
		ExtraPasswordFields: []string{"pass"},
	},
	"joomla": {
		Name:             "joomla",
		Title:            "Joomla CMS",
		Description:      "TinyMCE/administrator editor rules, CVE-2023-23752 JSON:API & configuration.php traps, and Joomla PHP/MySQL persona.",
		DefaultDecoyMode: "fallback_404",
		AdminBase:        "/administrator-staging",
		Persona: PersonaConfig{
			Server:            "Apache/2.4.58 (Ubuntu)",
			XPoweredBy:        "PHP/8.2.18",
			SessionCookieName: "joomla_user_state",
			DBEngine:          "mysql",
			LoginUserField:    "username",
			LoginPassField:    "passwd",
			StackName:         "Joomla",
		},
		SafeRoutes: []RouteRule{
			{Prefix: "/administrator/", Methods: []string{"POST", "PUT"}, Action: "monitor", SkipBait: true, SkipPayloadClasses: []string{"xss", "php_exploit"}},
			{Prefix: "/administrator/", Methods: []string{"GET"}, Action: "monitor", SkipBait: true},
			{Prefix: "/components/", Action: "monitor", SkipBait: true},
			{Prefix: "/modules/", Action: "monitor", SkipBait: true},
			{Prefix: "/media/", Action: "allow", SkipBait: true},
		},
		DecoyPaths: map[string]int{
			"/configuration.php":                        80,
			"/configuration.php~":                       80,
			"/configuration.php.bak":                    80,
			"/installation/":                            70,
			"/administrator/manifests/files/joomla.xml": 60,
			"/api/index.php/v1/config/application":      80,
			"/administrator-staging/":                   60,
			"/administrator-staging/login":              60,
		},
		Fallback404Paths: map[string]int{
			"/administrator/":          60,
			"/administrator/index.php": 60,
			"/phpinfo.php":             70,
		},
		ExtraPasswordFields: []string{"passwd"},
	},
	"ghost": {
		Name:             "ghost",
		Title:            "Ghost Publishing CMS",
		Description:      "Safe Ghost Admin & Content API exemptions, config.production.json & routes.yaml decoys, and Node/MySQL persona.",
		DefaultDecoyMode: "fallback_404",
		AdminBase:        "/ghost-staging",
		Persona: PersonaConfig{
			Server:            "nginx/1.26.0",
			XPoweredBy:        "Express",
			SessionCookieName: "ghost-admin-api-session",
			DBEngine:          "mysql",
			LoginUserField:    "identification",
			LoginPassField:    "password",
			StackName:         "Ghost",
		},
		SafeRoutes: []RouteRule{
			{Prefix: "/ghost/", Methods: []string{"POST", "PUT", "PATCH"}, Action: "monitor", SkipBait: true, SkipPayloadClasses: []string{"xss"}},
			{Prefix: "/ghost/", Methods: []string{"GET"}, Action: "monitor", SkipBait: true},
			{Prefix: "/ghost/api/", Action: "monitor", SkipBait: true},
			{Prefix: "/members/api/", Action: "monitor", SkipBait: true},
		},
		DecoyPaths: map[string]int{
			"/config.production.json":       85,
			"/content/settings/routes.yaml": 75,
			"/ghost-staging/":               60,
			"/ghost-staging/login":          60,
		},
		Fallback404Paths: map[string]int{
			"/ghost/api/admin/site/": 55,
			"/package.json":          50,
		},
		ExtraPasswordFields: []string{"identification", "password"},
	},
	"strapi": {
		Name:             "strapi",
		Title:            "Strapi Headless CMS",
		Description:      "Safe Content-Manager & Media Library exemptions, database.js / .env config traps, and Node/PostgreSQL persona.",
		DefaultDecoyMode: "fallback_404",
		AdminBase:        "/strapi-staging",
		Persona: PersonaConfig{
			Server:            "nginx/1.26.0",
			XPoweredBy:        "Strapi",
			SessionCookieName: "strapi.sid",
			DBEngine:          "postgres",
			LoginUserField:    "email",
			LoginPassField:    "password",
			StackName:         "Strapi",
		},
		SafeRoutes: []RouteRule{
			{Prefix: "/admin/", Methods: []string{"POST", "PUT", "PATCH"}, Action: "monitor", SkipBait: true, SkipPayloadClasses: []string{"xss"}},
			{Prefix: "/content-manager/", Action: "monitor", SkipBait: true, SkipPayloadClasses: []string{"xss"}},
			{Prefix: "/upload/", Action: "monitor", SkipBait: true, SkipBodyInspect: true},
			{Prefix: "/api/", Action: "monitor", SkipBait: true},
		},
		DecoyPaths: map[string]int{
			"/config/database.js":   85,
			"/config/server.js":     80,
			"/config/admin.js":      80,
			"/strapi-staging/":      60,
			"/strapi-staging/login": 60,
		},
		Fallback404Paths: map[string]int{
			"/_health":           55,
			"/admin/init":        65,
			"/users-permissions": 60,
		},
		ExtraPasswordFields: []string{"password"},
	},
	"laravel": {
		Name:             "laravel",
		Title:            "Laravel PHP Framework",
		Description:      "Ignition RCE, Telescope/Horizon, PHPUnit eval-stdin, storage/logs/laravel.log & .env traps with PHP/MySQL persona.",
		DefaultDecoyMode: "fallback_404",
		AdminBase:        "/admin-staging",
		Persona: PersonaConfig{
			Server:            "nginx/1.24.0",
			XPoweredBy:        "PHP/8.3.4",
			SessionCookieName: "laravel_session",
			DBEngine:          "mysql",
			LoginUserField:    "email",
			LoginPassField:    "password",
			StackName:         "Laravel",
		},
		DecoyPaths: map[string]int{
			"/_ignition/execute-solution":                         85,
			"/storage/logs/laravel.log":                           75,
			"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php": 85,
			"/composer.json":                                      55,
		},
		Fallback404Paths: map[string]int{
			"/telescope":   70,
			"/horizon":     70,
			"/phpinfo.php": 70,
			"/info.php":    60,
		},
	},
	"nextjs-spa": {
		Name:              "nextjs-spa",
		Title:             "Next.js / Modern SPA (SSR)",
		Description:       "Hydration-safe (disables inline HTML bait injection), CDN-asset friendly, Next.js middleware bypass detection, and Node/PostgreSQL persona.",
		DefaultDecoyMode:  "fallback_404",
		AdminBase:         "/admin-staging",
		DisableHTMLBait:   true,
		DisableAssetCheck: true,
		Persona: PersonaConfig{
			Server:            "nginx/1.26.0",
			XPoweredBy:        "Next.js",
			SessionCookieName: "__Host-next-auth.session-token",
			DBEngine:          "postgres",
			LoginUserField:    "email",
			LoginPassField:    "password",
			StackName:         "NextJS-SPA",
		},
		SafeRoutes: []RouteRule{
			{Prefix: "/_next/", Action: "allow", SkipBait: true, SkipRateLimit: true},
			{Prefix: "/api/", Action: "monitor", SkipBait: true},
		},
		Fallback404Paths: map[string]int{
			"/api/internal/users": 60,
			"/api/internal/keys":  70,
		},
	},
}

// StackProfileNames returns all built-in stack profile names in sorted order.
func StackProfileNames() []string {
	out := make([]string, 0, len(stackProfiles))
	for k := range stackProfiles {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// StackProfileCatalog returns the full metadata catalog of built-in stack profiles in sorted order.
func StackProfileCatalog() []StackProfileInfo {
	names := StackProfileNames()
	out := make([]StackProfileInfo, 0, len(names))
	for _, n := range names {
		out = append(out, cloneStackProfileInfo(stackProfiles[n]))
	}
	return out
}

// GetStackProfileInfo returns metadata for a named stack profile.
func GetStackProfileInfo(name string) (StackProfileInfo, bool) {
	if name == "" {
		name = "generic"
	}
	info, ok := stackProfiles[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return StackProfileInfo{}, false
	}
	return cloneStackProfileInfo(info), true
}

func cloneStackProfileInfo(in StackProfileInfo) StackProfileInfo {
	out := in
	if len(in.SafeRoutes) > 0 {
		out.SafeRoutes = make([]RouteRule, len(in.SafeRoutes))
		for i, r := range in.SafeRoutes {
			r.Methods = append([]string(nil), r.Methods...)
			r.SkipPayloadClasses = append([]string(nil), r.SkipPayloadClasses...)
			out.SafeRoutes[i] = r
		}
	}
	if len(in.DecoyPaths) > 0 {
		out.DecoyPaths = make(map[string]int, len(in.DecoyPaths))
		for k, v := range in.DecoyPaths {
			out.DecoyPaths[k] = v
		}
	}
	if len(in.Fallback404Paths) > 0 {
		out.Fallback404Paths = make(map[string]int, len(in.Fallback404Paths))
		for k, v := range in.Fallback404Paths {
			out.Fallback404Paths[k] = v
		}
	}
	out.BypassPrefixes = append([]string(nil), in.BypassPrefixes...)
	out.ExtraPasswordFields = append([]string(nil), in.ExtraPasswordFields...)
	return out
}

func appendUniqueStrings(dst []string, items ...string) []string {
	seen := make(map[string]bool, len(dst))
	for _, s := range dst {
		seen[s] = true
	}
	out := append([]string(nil), dst...)
	for _, s := range items {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func mergeRouteRules(dst []RouteRule, add []RouteRule) []RouteRule {
	out := make([]RouteRule, 0, len(dst)+len(add))
	for _, r := range dst {
		cp := r
		cp.Methods = append([]string(nil), r.Methods...)
		cp.SkipPayloadClasses = append([]string(nil), r.SkipPayloadClasses...)
		out = append(out, cp)
	}
	for _, r := range add {
		dup := false
		for _, ex := range out {
			if ex.Prefix == r.Prefix && ex.Action == r.Action && strings.Join(ex.Methods, ",") == strings.Join(r.Methods, ",") {
				dup = true
				break
			}
		}
		if !dup {
			cp := r
			cp.Methods = append([]string(nil), r.Methods...)
			cp.SkipPayloadClasses = append([]string(nil), r.SkipPayloadClasses...)
			out = append(out, cp)
		}
	}
	return out
}

// ApplyStackProfile applies a built-in CMS/application-stack preset onto c.
// Applying "" or "generic" preserves standard baseline behavior.
func ApplyStackProfile(c *Config, name string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		name = "generic"
	}
	info, ok := stackProfiles[name]
	if !ok {
		return fmt.Errorf("stack_profile %q: want one of %s", name, strings.Join(StackProfileNames(), ", "))
	}
	c.StackProfile = name
	if name == "generic" {
		return nil
	}

	// Clone DecoyPaths so callers never alias shared defaults.
	dp := make(map[string]int, len(c.Traps.DecoyPaths)+len(info.DecoyPaths))
	for k, v := range c.Traps.DecoyPaths {
		dp[k] = v
	}
	for k, v := range info.DecoyPaths {
		dp[k] = v
	}
	// For Next.js/SPA, move /api/internal/* out of unconditional intercept into fallback_404.
	if name == "nextjs-spa" {
		delete(dp, "/api/internal/users")
		delete(dp, "/api/internal/keys")
	}
	c.Traps.DecoyPaths = dp

	if len(info.Fallback404Paths) > 0 {
		fb := make(map[string]int, len(c.Traps.Fallback404Paths)+len(info.Fallback404Paths))
		for k, v := range c.Traps.Fallback404Paths {
			fb[k] = v
		}
		for k, v := range info.Fallback404Paths {
			fb[k] = v
		}
		c.Traps.Fallback404Paths = fb
	}

	if len(info.SafeRoutes) > 0 {
		c.RouteRules = mergeRouteRules(c.RouteRules, info.SafeRoutes)
	}
	if len(info.BypassPrefixes) > 0 {
		c.BypassPrefixes = appendUniqueStrings(c.BypassPrefixes, info.BypassPrefixes...)
	}
	if len(info.ExtraPasswordFields) > 0 {
		c.Detection.ExtraPasswordFields = appendUniqueStrings(c.Detection.ExtraPasswordFields, info.ExtraPasswordFields...)
	}

	if info.DefaultDecoyMode != "" {
		c.Deception.DecoyMode = info.DefaultDecoyMode
	}
	if info.AdminBase != "" {
		c.Deception.AdminBase = info.AdminBase
	}
	if info.CaseInsensitivePath {
		c.Network.CaseInsensitivePath = true
	}
	if info.DisableHTMLBait {
		c.Traps.InjectLinks = false
		c.Traps.InjectComment = false
	}
	if info.DisableAssetCheck {
		c.Detection.AssetBehavior = false
	}

	// Apply stack persona while preserving any upstream-set CDNCacheControl flag.
	cdnCache := c.Deception.Persona.CDNCacheControl
	c.Deception.Persona = info.Persona
	if cdnCache {
		c.Deception.Persona.CDNCacheControl = true
	}
	if info.Persona.DBEngine != "" {
		c.Deception.HoneyVuln.Engine = info.Persona.DBEngine
	}
	return nil
}
