// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package detect

import "strings"

// themeWordlistV17 enumerates 256 canonical recon, dotfile, API spec, actuator, backup,
// admin/SSO, and REST v1/v2 resource paths in non-alphabetical theme order (0..255).
// Tracking sequential or clustered indices across this theme-ordered table enables
// zero-allocation detection of wordlist progression and cross-IP relay handoffs (W9).
var themeWordlistV17 = [...]string{
	// Theme 0 (0..23): Root metadata, crawl directives & AI/A2A discovery manifests
	"robots.txt",
	"sitemap.xml",
	"sitemap_index.xml",
	"humans.txt",
	"ads.txt",
	"app-ads.txt",
	"crossdomain.xml",
	"clientaccesspolicy.xml",
	"favicon.ico",
	"manifest.json",
	"site.webmanifest",
	"browserconfig.xml",
	"service-worker.js",
	".well-known/security.txt",
	"security.txt",
	".well-known/openid-configuration",
	".well-known/jwks.json",
	".well-known/oauth-authorization-server",
	".well-known/agent.json",
	".well-known/agent-card.json",
	".well-known/ai-plugin.json",
	".well-known/mcp.json",
	".well-known/assetlinks.json",
	"_ops/rollout-diag",

	// Theme 1 (24..67): Dotfiles, VCS, cloud keys & AI coding-agent credential stores
	".env",
	".env.local",
	".env.production",
	".env.staging",
	".env.dev",
	".env.development",
	".env.test",
	".env.bak",
	".env.backup",
	".env.old",
	".env.save",
	".env.example",
	".env.sample",
	".git/config",
	".git/HEAD",
	".git/index",
	".git/logs/HEAD",
	".git/description",
	".git/packed-refs",
	".gitignore",
	".gitlab-ci.yml",
	".svn/entries",
	".svn/wc.db",
	".hg/hgrc",
	".DS_Store",
	".htaccess",
	".htpasswd",
	".aws/credentials",
	".aws/config",
	".ssh/id_rsa",
	".ssh/id_ed25519",
	".ssh/authorized_keys",
	"id_rsa",
	"id_rsa.pub",
	".docker/config.json",
	".kube/config",
	".npmrc",
	".yarnrc.yml",
	".pypirc",
	".netrc",
	".bash_history",
	".claude/.credentials.json",
	".claude/credentials.json",
	".claude/settings.json",
	".config/claude/credentials.json",
	".mcp.json",
	".cursor/mcp.json",
	".vscode/mcp.json",

	// Theme 2 (68..105): OpenAPI, Swagger, GraphQL & MCP endpoints
	"swagger.json",
	"openapi.json",
	"openapi.yaml",
	"openapi.yml",
	"swagger.yaml",
	"swagger.yml",
	"swagger-ui.html",
	"swagger-ui/index.html",
	"swagger/index.html",
	"swagger/v1/swagger.json",
	"swagger-resources",
	"swagger-resources/configuration/ui",
	"v2/api-docs",
	"v3/api-docs",
	"v3/api-docs/swagger-config",
	"api-docs",
	"api-docs.json",
	"api/swagger.json",
	"api/openapi.json",
	"api/v1/swagger.json",
	"api/v1/openapi.json",
	"docs",
	"docs/json",
	"api/docs",
	"redoc",
	"graphql",
	"api/graphql",
	"v1/graphql",
	"v2/graphql",
	"gql",
	"api/gql",
	"graphiql",
	"playground",
	"altair",
	"mcp",
	"api/mcp",
	"mcp/sse",
	"sse",

	// Theme 3 (106..147): Actuator, expvar/pprof, server diagnostics & framework debug
	"actuator",
	"actuator/health",
	"actuator/info",
	"actuator/env",
	"actuator/mappings",
	"actuator/beans",
	"actuator/configprops",
	"actuator/metrics",
	"actuator/prometheus",
	"actuator/heapdump",
	"actuator/threaddump",
	"actuator/loggers",
	"actuator/httptrace",
	"actuator/auditevents",
	"actuator/conditions",
	"actuator/scheduledtasks",
	"actuator/caches",
	"actuator/gateway/routes",
	"actuator/jolokia",
	"jolokia/list",
	"metrics",
	"prometheus",
	"health",
	"healthz",
	"readyz",
	"livez",
	"ping",
	"status",
	"version",
	"debug/vars",
	"debug/pprof",
	"debug/pprof/cmdline",
	"debug/pprof/profile",
	"debug/pprof/symbol",
	"debug/pprof/trace",
	"debug/pprof/heap",
	"debug/pprof/goroutine",
	"server-status",
	"server-info",
	"phpinfo.php",
	"info.php",
	"elmah.axd",

	// Theme 4 (148..191): Backups, archives, framework configs & log leaks
	"trace.axd",
	"_ignition/health-check",
	"_ignition/execute-solution",
	"_profiler/phpinfo",
	"telescope",
	"horizon",
	"backup",
	"backups",
	"backup.zip",
	"backup.tar.gz",
	"backup.tgz",
	"backup.sql",
	"backup.sql.gz",
	"backups.zip",
	"db.sql",
	"dump.sql",
	"database.sql",
	"data.sql",
	"users.sql",
	"site.zip",
	"www.zip",
	"web.zip",
	"archive.zip",
	"source.zip",
	"config.json",
	"config.yaml",
	"config.yml",
	"config.xml",
	"config.js",
	"settings.json",
	"appsettings.json",
	"appsettings.Production.json",
	"web.config",
	"web.config.bak",
	"WEB-INF/web.xml",
	"config.php",
	"config.php.bak",
	"config.inc.php",
	"wp-config.php",
	"wp-config.php.bak",
	"wp-config.php~",
	"wp-config.php.save",
	"wp-config.php.swp",
	"configuration.php",

	// Theme 5 (192..223): CMS/stack config backups, admin consoles, logins & SSO
	"configuration.php.bak",
	"sites/default/settings.php",
	"sites/default/settings.php.bak",
	"app/etc/env.php",
	"docker-compose.yml",
	"docker-compose.yaml",
	"config/database.yml",
	"package.json",
	"composer.json",
	"error.log",
	"debug.log",
	"access.log",
	"storage/logs/laravel.log",
	"admin",
	"admin/login",
	"admin/dashboard",
	"admin-staging",
	"admin-staging/login",
	"administrator",
	"administrator/index.php",
	"login",
	"signin",
	"auth/login",
	"user/login",
	"wp-admin",
	"wp-login.php",
	"xmlrpc.php",
	"phpmyadmin",
	"phpmyadmin/index.php",
	"adminer.php",
	"console",
	"manager/html",

	// Theme 6 (224..255): OAuth/OIDC & REST API v1/v2 BOLA/admin/internal/upload surfaces
	"host-manager/html",
	"oauth/token",
	"oauth2/token",
	"api/oauth/token",
	"oauth/userinfo",
	"oauth2/userinfo",
	"oauth/authorize",
	"api",
	"api/v1",
	"api/v2",
	"api/v1/users",
	"api/v1/auth",
	"api/v1/login",
	"api/v1/token",
	"api/v1/me",
	"api/v1/profile",
	"api/v1/config",
	"api/v1/settings",
	"api/v1/admin",
	"api/v1/keys",
	"api/v1/orders",
	"api/v1/accounts",
	"api/v1/invoices",
	"api/v1/sessions",
	"api/v1/audit",
	"api/v1/servers",
	"api/v1/exports",
	"api/v1/vault",
	"api/v1/topology/graph",
	"api/internal/users",
	"upload",
	"uploads",
}

const themeWordlistTableSize = 1024 // 4x capacity (25% load factor), power of 2

type themeWordlistSlot struct {
	hash uint64
	idx  uint16
	used bool
}

var themeWordlistTable [themeWordlistTableSize]themeWordlistSlot

func init() {
	for i, raw := range themeWordlistV17 {
		h, ok := hashNormalizedWordlistPath(raw)
		if !ok {
			continue
		}
		mask := uint64(themeWordlistTableSize - 1)
		pos := h & mask
		for step := 0; step < themeWordlistTableSize; step++ {
			sl := &themeWordlistTable[pos]
			if !sl.used {
				sl.hash = h
				sl.idx = uint16(i)
				sl.used = true
				break
			}
			if sl.hash == h {
				break
			}
			pos = (pos + 1) & mask
		}
	}
}

func hashNormalizedWordlistPath(path string) (uint64, bool) {
	if q := strings.IndexByte(path, '?'); q >= 0 {
		path = path[:q]
	}
	if f := strings.IndexByte(path, '#'); f >= 0 {
		path = path[:f]
	}
	start := 0
	for start < len(path) && (path[start] == '/' || path[start] == ' ' || path[start] == '\t') {
		start++
	}
	end := len(path)
	for end > start && (path[end-1] == '/' || path[end-1] == ' ' || path[end-1] == '\t') {
		end--
	}
	if start >= end {
		return 0, false
	}
	h := fnvOffset64
	prevSlash := false
	for i := start; i < end; i++ {
		c := path[i]
		if c == '/' {
			if prevSlash {
				continue
			}
			prevSlash = true
		} else {
			prevSlash = false
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
		}
		h ^= uint64(c)
		h *= fnvPrime64
	}
	if h == 0 {
		h = 1
	}
	return h, true
}

// ThemeWordlistCount returns the number of canonical theme-ordered paths in the v1.7 wordlist table.
func ThemeWordlistCount() int {
	return len(themeWordlistV17)
}

// LookupThemeWordlistIndex maps canonical recon and API discovery paths to their non-alphabetical
// theme-ordered progression index (0..255) via 64-bit FNV-1a hashing in 0 B/op and 0 allocs/op.
func LookupThemeWordlistIndex(path string) (idx uint16, ok bool) {
	h, valid := hashNormalizedWordlistPath(path)
	if !valid {
		return 0, false
	}
	mask := uint64(themeWordlistTableSize - 1)
	pos := h & mask
	for step := 0; step < 16; step++ {
		sl := themeWordlistTable[pos]
		if !sl.used {
			return 0, false
		}
		if sl.hash == h {
			return sl.idx, true
		}
		pos = (pos + 1) & mask
	}
	return 0, false
}
