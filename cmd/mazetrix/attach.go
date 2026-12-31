// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	attachBegin = "# >>> MAZETRIX ADD-ON BEGIN (managed by mazetrix attach) >>>"
	attachEnd   = "# <<< MAZETRIX ADD-ON END <<<"
)

// readEnvValue extracts KEY=VAL from a dotenv file (e.g. mazetrix.env) if present.
func readEnvValue(envPath, key string) string {
	if envPath == "" {
		return ""
	}
	f, err := os.Open(envPath)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(k) == key {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

// attachCmd installs a Model 1 (Add-on) Thin Connector snippet into an existing
// customer web server configuration (nginx, apache, iis, envoy, cloudflare, tomcat, haproxy, traefik, f5, modsecurity)
// with automatic backup for instant 1-command rollback via `mazetrix detach`.
// F01 fix: auto-loads MAZETRIX_CONNECTOR_TOKEN from -connector-token, -env, ./mazetrix.env, or env.
func attachCmd(args []string) error {
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	stack := fs.String("stack", "nginx", "web server / WAF / proxy stack: nginx, apache, iis, envoy, cloudflare, tomcat, haproxy, traefik, f5, modsecurity")
	target := fs.String("target", "", "config file to attach to (or output file)")
	sidecar := fs.String("sidecar", "127.0.0.1:9081", "sidecar address (unix:/run/mazetrix/sidecar.sock or 127.0.0.1:9081)")
	timeoutMs := fs.Int("timeout-ms", 10, "hard fail-open timeout in milliseconds")
	envFile := fs.String("env", "", "optional path to mazetrix.env to auto-load MAZETRIX_CONNECTOR_TOKEN")
	connToken := fs.String("connector-token", "", "override X-Mazetrix-Connector-Token value")
	internalPrefix := fs.String("internal-prefix", "/__mt", "internal prefix matching deception.internal_prefix")
	dryRun := fs.Bool("dry-run", false, "print generated snippet without writing files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	prefixSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "internal-prefix" {
			prefixSet = true
		}
	})
	if !prefixSet {
		resolved := ""
		if *envFile != "" {
			resolved = readEnvValue(*envFile, "MAZETRIX_INTERNAL_PREFIX")
		}
		if resolved == "" {
			resolved = strings.TrimSpace(os.Getenv("MAZETRIX_INTERNAL_PREFIX"))
		}
		if resolved == "" {
			resolved = readEnvValue("mazetrix.env", "MAZETRIX_INTERNAL_PREFIX")
		}
		if resolved == "" && *target != "" {
			resolved = readEnvValue(filepath.Join(filepath.Dir(*target), "mazetrix.env"), "MAZETRIX_INTERNAL_PREFIX")
		}
		if resolved != "" {
			*internalPrefix = resolved
		}
	}

	tok := strings.TrimSpace(*connToken)
	if tok == "" && *envFile != "" {
		tok = readEnvValue(*envFile, "MAZETRIX_CONNECTOR_TOKEN")
	}
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("MAZETRIX_CONNECTOR_TOKEN"))
	}
	if tok == "" {
		tok = readEnvValue("mazetrix.env", "MAZETRIX_CONNECTOR_TOKEN")
	}
	if tok == "" && *target != "" {
		tok = readEnvValue(filepath.Join(filepath.Dir(*target), "mazetrix.env"), "MAZETRIX_CONNECTOR_TOKEN")
	}

	snippet, defaultFile, err := renderConnectorSnippet(*stack, *sidecar, *timeoutMs, tok, *internalPrefix)
	if err != nil {
		return err
	}
	if *dryRun || *target == "" {
		fmt.Println(snippet)
		if *target == "" {
			fmt.Fprintf(os.Stderr, "\nTip: pass -target %s to write with automatic .mazetrix.bak backup.\n", defaultFile)
		}
		if tok == "" {
			fmt.Fprintf(os.Stderr, "Note: no MAZETRIX_CONNECTOR_TOKEN found; pass -env /path/to/mazetrix.env if sidecar auth is enabled.\n")
		}
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(*target), 0o750); err != nil {
		return err
	}
	existing, err := os.ReadFile(*target)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(existing) > 0 {
		bak := *target + ".mazetrix.bak"
		if _, err := os.Stat(bak); os.IsNotExist(err) {
			if err := os.WriteFile(bak, existing, 0o640); err != nil {
				return fmt.Errorf("backup %s: %w", bak, err)
			}
		}
	}

	cleaned := stripManagedBlock(string(existing))
	var out strings.Builder
	out.WriteString(strings.TrimRight(cleaned, "\n"))
	if out.Len() > 0 {
		out.WriteString("\n\n")
	}
	out.WriteString(attachBegin + "\n")
	out.WriteString(snippet)
	if !strings.HasSuffix(snippet, "\n") {
		out.WriteByte('\n')
	}
	out.WriteString(attachEnd + "\n")

	mode := os.FileMode(0o640)
	if tok != "" {
		mode = 0o600 // protect embedded connector token on disk
	}
	if err := os.WriteFile(*target, []byte(out.String()), mode); err != nil {
		return err
	}
	fmt.Printf("Attached Mazetrix Model-1 Add-on (%s, fail-open <= %dms -> %s, token=%v) to %s\n",
		*stack, *timeoutMs, *sidecar, tok != "", *target)
	fmt.Printf("Rollback anytime: mazetrix detach -target %s\n", *target)
	return nil
}

// detachCmd cleanly removes the managed Mazetrix snippet or restores .mazetrix.bak.
func detachCmd(args []string) error {
	fs := flag.NewFlagSet("detach", flag.ExitOnError)
	target := fs.String("target", "", "config file to detach from (required)")
	restore := fs.Bool("restore-backup", false, "restore original .mazetrix.bak verbatim")
	fs.Parse(args)
	if *target == "" {
		return errors.New("detach: -target is required")
	}
	bak := *target + ".mazetrix.bak"
	if *restore {
		b, err := os.ReadFile(bak)
		if err != nil {
			return fmt.Errorf("restore backup %s: %w", bak, err)
		}
		if err := os.WriteFile(*target, b, 0o640); err != nil {
			return err
		}
		_ = os.Remove(bak)
		fmt.Printf("Restored %s from backup and removed %s\n", *target, bak)
		return nil
	}
	raw, err := os.ReadFile(*target)
	if err != nil {
		return err
	}
	cleaned := stripManagedBlock(string(raw))
	if cleaned == string(raw) {
		fmt.Printf("No managed Mazetrix block found in %s\n", *target)
		return nil
	}
	if err := os.WriteFile(*target, []byte(cleaned), 0o640); err != nil {
		return err
	}
	fmt.Printf("Detached Mazetrix Add-on cleanly from %s\n", *target)
	return nil
}

func stripManagedBlock(s string) string {
	for {
		i := strings.Index(s, attachBegin)
		if i < 0 {
			return s
		}
		j := strings.Index(s[i:], attachEnd)
		if j < 0 {
			return s[:i]
		}
		end := i + j + len(attachEnd)
		if end < len(s) && s[end] == '\n' {
			end++
		}
		s = strings.TrimRight(s[:i], "\n") + "\n" + strings.TrimLeft(s[end:], "\n")
	}
}

func renderConnectorSnippet(stack, sidecar string, timeoutMs int, connToken, internalPrefix string) (string, string, error) {
	if timeoutMs <= 0 {
		timeoutMs = 10
	}
	bodyTimeoutMs := timeoutMs
	if bodyTimeoutMs < 15 {
		bodyTimeoutMs = 15
	}
	pre := strings.TrimRight(strings.TrimSpace(internalPrefix), "/")
	if pre == "" || !strings.HasPrefix(pre, "/") {
		pre = "/__mt"
	}
	tokLine := ""
	if connToken != "" {
		safeTok := strings.NewReplacer("\r", "", "\n", "", `"`, `\"`).Replace(connToken)
		tokLine = fmt.Sprintf("    proxy_set_header X-Mazetrix-Connector-Token %q;\n", safeTok)
	}
	switch strings.ToLower(stack) {
	case "nginx", "openresty":
		return fmt.Sprintf(`# Reference templates: connectors/nginx/mazetrix_upstream.conf, mazetrix_addon.conf, mazetrix.js
# Step 1 (http {} context, e.g. /etc/nginx/conf.d/mazetrix_upstream.conf):
#   # Optional njs >= 0.8.0 local deceive cache (F02):
#   # js_shared_dict_zone zone=mz_trapped:8m timeout=60s;
#   upstream mazetrix_sidecar {
#       server %s max_fails=3 fail_timeout=5s;
#       keepalive 64;
#   }
#
# Step 2 (server {} context — SAFE stock Nginx pattern without njs; NEVER mix error_page 401/403
#   with proxy_intercept_errors on the upstream proxy_pass location!):
#   location / {
#       auth_request /_mazetrix_auth_request;
#       error_page 403 = @mazetrix_handle;    # ONLY catches auth_request 403, NOT upstream 401/403!
#       mirror /_mazetrix_inspect_body;
#       mirror_request_body on;
#       try_files /nonexistent @real_upstream;
#   }
#   location @real_upstream {
#       proxy_pass http://app_backend;
#       proxy_intercept_errors on;
#       error_page 404 = @mazetrix_fallback404;  # 404-only fallback; real 401/403 reach client intact
#   }
location = /_mazetrix_inspect {
    internal;
    proxy_pass http://mazetrix_sidecar/v1/auth_request;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Real-IP "";
    proxy_set_header X-JA4-Fingerprint "";
    proxy_set_header X-Mazetrix-Orig-Method $request_method;
    proxy_set_header X-Mazetrix-Orig-URI $request_uri;
    proxy_set_header X-Mazetrix-Orig-Host $http_host;
    proxy_set_header X-Mazetrix-Client-IP $remote_addr;
    proxy_set_header X-Mazetrix-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Mazetrix-Scheme $scheme;
    proxy_set_header X-Mazetrix-User-Agent $http_user_agent;
    proxy_set_header X-Mazetrix-Accept $http_accept;
    proxy_set_header X-Mazetrix-Accept-Lang $http_accept_language;
    proxy_set_header X-Mazetrix-Cookie $http_cookie;
    proxy_set_header X-Mazetrix-Auth $http_authorization;
%s    proxy_connect_timeout %dms;
    proxy_send_timeout %dms;
    proxy_read_timeout %dms;
}
location = /_mazetrix_inspect_body {
    internal;
    if ($request_method !~ ^(POST|PUT|PATCH)$) {
        return 204;
    }
    proxy_pass http://mazetrix_sidecar/v1/auth_request;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_pass_request_body on;
    client_body_buffer_size 64k;
    proxy_set_header X-Real-IP "";
    proxy_set_header X-JA4-Fingerprint "";
    proxy_set_header X-Mazetrix-Orig-Method $request_method;
    proxy_set_header X-Mazetrix-Orig-URI $request_uri;
    proxy_set_header X-Mazetrix-Orig-Host $http_host;
    proxy_set_header X-Mazetrix-Client-IP $remote_addr;
    proxy_set_header X-Mazetrix-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Mazetrix-Scheme $scheme;
    proxy_set_header X-Mazetrix-User-Agent $http_user_agent;
    proxy_set_header X-Mazetrix-Accept $http_accept;
    proxy_set_header X-Mazetrix-Accept-Lang $http_accept_language;
    proxy_set_header X-Mazetrix-Content-Type $content_type;
    proxy_set_header X-Mazetrix-Cookie $http_cookie;
    proxy_set_header X-Mazetrix-Auth $http_authorization;
%s    proxy_connect_timeout %dms;
    proxy_send_timeout %dms;
    proxy_read_timeout %dms;
}
location = /_mazetrix_auth_request {
    internal;
    proxy_pass http://mazetrix_sidecar/v1/auth_request?deny_status=403;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header X-Real-IP "";
    proxy_set_header X-JA4-Fingerprint "";
    proxy_set_header X-Mazetrix-Orig-Method $request_method;
    proxy_set_header X-Mazetrix-Orig-URI $request_uri;
    proxy_set_header X-Mazetrix-Orig-Host $http_host;
    proxy_set_header X-Mazetrix-Client-IP $remote_addr;
    proxy_set_header X-Mazetrix-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Mazetrix-Scheme $scheme;
    proxy_set_header X-Mazetrix-User-Agent $http_user_agent;
    proxy_set_header X-Mazetrix-Accept $http_accept;
    proxy_set_header X-Mazetrix-Accept-Lang $http_accept_language;
    proxy_set_header X-Mazetrix-Cookie $http_cookie;
    proxy_set_header X-Mazetrix-Auth $http_authorization;
%s    proxy_connect_timeout %dms;
    proxy_send_timeout %dms;
    proxy_read_timeout %dms;
    proxy_intercept_errors on;
    error_page 500 502 503 504 = @mazetrix_auth_failopen;
}
location @mazetrix_auth_failopen {
    internal;
    return 204;
}
location ^~ %s/ {
    rewrite ^ /v1/decoy$uri break;
    proxy_pass http://mazetrix_sidecar;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP "";
    proxy_set_header X-JA4-Fingerprint "";
    proxy_set_header X-Mazetrix-Orig-Method $request_method;
    proxy_set_header X-Mazetrix-Orig-URI $request_uri;
    proxy_set_header X-Mazetrix-Orig-Host $http_host;
    proxy_set_header X-Mazetrix-Client-IP $remote_addr;
    proxy_set_header X-Mazetrix-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Mazetrix-Scheme $scheme;
    proxy_set_header X-Mazetrix-User-Agent $http_user_agent;
    proxy_set_header X-Mazetrix-Accept $http_accept;
    proxy_set_header X-Mazetrix-Accept-Lang $http_accept_language;
    proxy_set_header X-Mazetrix-Cookie $http_cookie;
    proxy_set_header X-Mazetrix-Auth $http_authorization;
    proxy_hide_header X-Mazetrix-Cache-Trap;
    proxy_hide_header X-Mazetrix-Action;
    proxy_hide_header X-Mazetrix-Decoy;
    proxy_hide_header X-Mazetrix-Session;
%s    proxy_connect_timeout 50ms;
    proxy_read_timeout 3s;
}
location @mazetrix_handle {
    rewrite ^ /v1/decoy$uri break;
    proxy_pass http://mazetrix_sidecar;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP "";
    proxy_set_header X-JA4-Fingerprint "";
    proxy_set_header X-Mazetrix-Orig-Method $request_method;
    proxy_set_header X-Mazetrix-Orig-URI $request_uri;
    proxy_set_header X-Mazetrix-Orig-Host $http_host;
    proxy_set_header X-Mazetrix-Client-IP $remote_addr;
    proxy_set_header X-Mazetrix-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Mazetrix-Scheme $scheme;
    proxy_set_header X-Mazetrix-User-Agent $http_user_agent;
    proxy_set_header X-Mazetrix-Accept $http_accept;
    proxy_set_header X-Mazetrix-Accept-Lang $http_accept_language;
    proxy_set_header X-Mazetrix-Cookie $http_cookie;
    proxy_set_header X-Mazetrix-Auth $http_authorization;
    proxy_hide_header X-Mazetrix-Cache-Trap;
    proxy_hide_header X-Mazetrix-Action;
    proxy_hide_header X-Mazetrix-Decoy;
    proxy_hide_header X-Mazetrix-Session;
%s    proxy_connect_timeout 50ms;
    proxy_read_timeout 3s;
}
location @mazetrix_fallback404 {
    rewrite ^ /v1/fallback404$uri break;
    proxy_pass http://mazetrix_sidecar;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-Real-IP "";
    proxy_set_header X-JA4-Fingerprint "";
    proxy_set_header X-Mazetrix-Orig-Method $request_method;
    proxy_set_header X-Mazetrix-Orig-URI $request_uri;
    proxy_set_header X-Mazetrix-Orig-Host $http_host;
    proxy_set_header X-Mazetrix-Client-IP $remote_addr;
    proxy_set_header X-Mazetrix-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Mazetrix-Scheme $scheme;
    proxy_set_header X-Mazetrix-User-Agent $http_user_agent;
    proxy_set_header X-Mazetrix-Accept $http_accept;
    proxy_set_header X-Mazetrix-Accept-Lang $http_accept_language;
    proxy_set_header X-Mazetrix-Cookie $http_cookie;
    proxy_set_header X-Mazetrix-Auth $http_authorization;
    proxy_hide_header X-Mazetrix-Cache-Trap;
    proxy_hide_header X-Mazetrix-Action;
    proxy_hide_header X-Mazetrix-Decoy;
    proxy_hide_header X-Mazetrix-Session;
%s    proxy_connect_timeout 20ms;
    proxy_read_timeout 200ms;
}
`, sidecar,
			tokLine, timeoutMs, timeoutMs, timeoutMs,
			tokLine, bodyTimeoutMs, bodyTimeoutMs, bodyTimeoutMs,
			tokLine, timeoutMs, timeoutMs, timeoutMs,
			pre, tokLine,
			tokLine,
			tokLine), "/etc/nginx/snippets/mazetrix_addon.conf", nil
	case "apache":
		tokEnv := "# SetEnvIf Request_URI \"^\" \"MAZETRIX_CONNECTOR_TOKEN=change-me-connector-token\"\n"
		if connToken != "" {
			safeTok := strings.NewReplacer("\r", "", "\n", "", `"`, `\"`).Replace(connToken)
			tokEnv = fmt.Sprintf("SetEnvIf Request_URI \"^\" \"MAZETRIX_CONNECTOR_TOKEN=%s\"\n", safeTok)
		}
		return fmt.Sprintf(`# Reference templates: connectors/apache/mazetrix_addon.conf & connectors/apache/mazetrix_bouncer.lua
# Note: SetEnvIf populates r.subprocess_env["MAZETRIX_*"] before LuaHookTranslateName (early).
ProxyPreserveHost On
%sSetEnvIf Request_URI "^" "MAZETRIX_TIMEOUT_MS=%d"
LuaHookTranslateName /etc/apache2/mazetrix_bouncer.lua mazetrix_inspect early
<IfModule mod_headers.c>
    Header always unset X-Mazetrix-Cache-Trap
    Header always unset X-Mazetrix-Action
    Header always unset X-Mazetrix-Decoy
    Header always unset X-Mazetrix-Session
</IfModule>
ProxyPass        %s/ http://%s/v1/decoy%s/ connectiontimeout=1 timeout=3
ProxyPassReverse %s/ http://%s/v1/decoy%s/
`, tokEnv, timeoutMs, pre, sidecar, pre, pre, sidecar, pre), "/etc/apache2/conf-available/mazetrix_addon.conf", nil
	case "iis":
		tokArg := ""
		if connToken != "" {
			tokArg = fmt.Sprintf(` -ConnectorToken %q`, connToken)
		}
		return fmt.Sprintf(`<!-- Reference templates: connectors/iis/MazetrixHttpModule.cs, connectors/iis/web.config, connectors/iis/Install-MazetrixIIS.ps1 -->
<!-- Register Mazetrix.IIS.MazetrixHttpModule FIRST in IIS <system.webServer><modules> with preCondition="" -->
<!-- Ensure <httpErrors existingResponse="PassThrough" /> is set so IIS does not overwrite Mazetrix 403/429 responses. -->
<!-- Automated compile + web.config merge (with .mazetrix.bak backup & rollback): -->
<!--   .\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl http://%s -TimeoutMs %d -InternalPrefix %q%s -->`,
			sidecar, timeoutMs, pre, tokArg), "web.config", nil
	case "envoy":
		tokComment := "# Set x-mazetrix-connector-token on BOTH ext_authz and /__mt/ direct route"
		if connToken != "" {
			tokComment = fmt.Sprintf("# Inject header x-mazetrix-connector-token: %q on ext_authz & %s/ route", connToken, pre)
		}
		return fmt.Sprintf(`# Reference template: connectors/envoy/envoy_ext_authz.yaml
# Target sidecar: %s | fail-open: failure_mode_allow: true | timeout: 0.%03ds (use 0.25s for inline decoy responses)
%s
# Recommended Mazetrix config: "upstream_profile": "envoy-haproxy"
# Apply: kubectl apply -f connectors/envoy/envoy_ext_authz.yaml
`, sidecar, timeoutMs, tokComment), "envoy_ext_authz.yaml", nil
	case "cloudflare":
		cfTimeout := timeoutMs
		if cfTimeout < 200 {
			cfTimeout = 200
		}
		return fmt.Sprintf(`# Reference templates: connectors/cloudflare/worker.js & connectors/cloudflare/wrangler.toml
# Recommended Mazetrix config: "upstream_profile": "cloudflare", "detection": {"trust_connector_ja4": true}
# 1. Configure secrets & timeout (default 200ms over WAN to origin sidecar):
#      cd connectors/cloudflare
#      wrangler secret put MAZETRIX_SIDECAR_URL     # https://<your-sidecar-endpoint>
#      wrangler secret put MAZETRIX_CONNECTOR_TOKEN # matches MAZETRIX_CONNECTOR_TOKEN in mazetrix.env
#      # Set MAZETRIX_TIMEOUT_MS = "%d" in wrangler.toml
# 2. Deploy Worker:
#      wrangler deploy
`, cfTimeout), "wrangler.toml", nil
	case "tomcat":
		tokParam := "change-me-connector-token"
		if connToken != "" {
			tokParam = connToken
		}
		return fmt.Sprintf(`<!-- Reference templates: connectors/tomcat/MazetrixFilter.java & connectors/tomcat/web.xml.snippet -->
<!-- Recommended Mazetrix config: "stack_profile": "tomcat-spring", "upstream_profile": "tomcat-proxy" -->
<!-- Compile MazetrixFilter.java into WEB-INF/classes (supports both Jakarta Servlet 5+ and Javax Servlet 4) -->
<filter>
  <filter-name>MazetrixFilter</filter-name>
  <filter-class>io.github.misecx.mazetrix.connector.MazetrixFilter</filter-class>
  <init-param>
    <param-name>sidecarUrl</param-name>
    <param-value>http://%s</param-value>
  </init-param>
  <init-param>
    <param-name>connectorToken</param-name>
    <param-value>%s</param-value>
  </init-param>
  <init-param>
    <param-name>timeoutMs</param-name>
    <param-value>%d</param-value>
  </init-param>
  <init-param>
    <param-name>internalPrefix</param-name>
    <param-value>%s</param-value>
  </init-param>
</filter>
<filter-mapping>
  <filter-name>MazetrixFilter</filter-name>
  <url-pattern>/*</url-pattern>
  <dispatcher>REQUEST</dispatcher>
</filter-mapping>
`, sidecar, tokParam, timeoutMs, pre), "web.xml.snippet", nil
	case "haproxy":
		return fmt.Sprintf(`# Reference template: connectors/haproxy/mazetrix_haproxy.cfg
# Recommended Mazetrix config: "upstream_profile": "envoy-haproxy", "network": {"proxy_protocol_v2": true}
# Add to haproxy.cfg (60s tarpit-aligned timeout, PROXY protocol v2, /healthz probe):
backend bk_mazetrix_gateway
    mode http
    option httpchk GET /healthz
    http-check expect status 200
    timeout connect 5s
    timeout server  60s
    server mazetrix1 %s check send-proxy-v2
`, sidecar), "/etc/haproxy/conf.d/mazetrix.cfg", nil
	case "traefik":
		tokMiddleware := ""
		tokRef := ""
		if connToken != "" {
			safeTok := strings.NewReplacer("\r", "", "\n", "", `"`, `\"`).Replace(connToken)
			tokMiddleware = fmt.Sprintf(`    mazetrix-token:
      headers:
        customRequestHeaders:
          X-Mazetrix-Connector-Token: %q
`, safeTok)
			tokRef = "        - mazetrix-token\n"
		}
		return fmt.Sprintf(`# Reference template: connectors/traefik/mazetrix_forwardauth.yaml
# Recommended Mazetrix config: "upstream_profile": "envoy-haproxy"
http:
  middlewares:
%s    mazetrix-internal-rewrite:
      replacePathRegex:
        regex: "^%s/(.*)"
        replacement: "/v1/decoy%s/$1"
    mazetrix-auth:
      forwardAuth:
        address: "http://%s/v1/ext_authz"
        trustForwardHeader: true
        authRequestHeaders:
          - "User-Agent"
          - "Accept"
          - "Accept-Language"
          - "Content-Type"
          - "Cookie"
          - "Authorization"
          - "X-Forwarded-For"
          - "X-Forwarded-Proto"
          - "X-Forwarded-Host"
          - "X-Forwarded-Method"
          - "X-Forwarded-Uri"
          - "X-Forwarded-Prefix"
          - "Forwarded"
          - "X-Mazetrix-Connector-Token"
        addAuthCookiesToResponse:
          - "mt_clr"
    mazetrix-strip-internal:
      headers:
        customResponseHeaders:
          X-Mazetrix-Cache-Trap: ""
          X-Mazetrix-Action: ""
          X-Mazetrix-Decoy: ""
          X-Mazetrix-Session: ""
  routers:
    mazetrix-internal:
      rule: "PathPrefix(`+"`%s/`"+`)"
      priority: 100
      middlewares:
%s        - mazetrix-internal-rewrite
        - mazetrix-strip-internal
      service: mazetrix-sidecar
  services:
    mazetrix-sidecar:
      loadBalancer:
        passHostHeader: true
        servers:
          - url: "http://%s"
`, tokMiddleware, pre, pre, sidecar, pre, tokRef, sidecar), "mazetrix_forwardauth.yaml", nil
	case "f5":
		return fmt.Sprintf(`# Reference template: connectors/f5/mazetrix_irule.tcl
# Recommended Mazetrix config: "upstream_profile": "f5-awaf", "deception": {"waf_safe_decoy": true}
# Reference full edge config: configs/edge/weblogic-f5-awaf.json
# Steps on F5 BIG-IP LTM / AWAF (ASM):
#   1. Create iRule from connectors/f5/mazetrix_irule.tcl and attach to your Virtual Server.
#   2. Add ASM DataGuard URL exceptions for %s/*, /kb-archive/*, /internal-docs/*, /admin-staging/*
#      so DataGuard does not redact synthetic honeytokens or overwrite PoW challenges.
#   3. Configure HTTP health monitor: GET /healthz (expect HTTP 200).
#   4. Add BIG-IP Self-IP CIDR to Mazetrix trusted_proxies and network.edge_proxy_cidrs.
`, pre), "mazetrix_irule.tcl", nil
	case "modsecurity":
		return fmt.Sprintf(`# Reference template: connectors/modsecurity/mazetrix_crs_exclusions.conf
# Recommended Mazetrix config: "upstream_profile": "modsec-crs", "deception": {"waf_safe_decoy": true}
# Reference full edge config: configs/edge/drupal-nginx-modsec.json
# Steps for ModSecurity v2/v3 + OWASP CRS 3.x/4.x:
#   1. Copy connectors/modsecurity/mazetrix_crs_exclusions.conf into your CRS rules directory
#      (e.g. /etc/modsecurity/crs/RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf or Include after CRS).
#   2. Rules 990100-990152 exempt CRS 950000-959999 outbound data-leakage triggers on Mazetrix
#      decoys and %s/* PoW routes while preserving full inbound WAF protection for real app routes.
`, pre), "/etc/modsecurity/mazetrix_crs_exclusions.conf", nil
	default:
		return "", "", fmt.Errorf("attach: unknown stack %q (want nginx, apache, iis, envoy, cloudflare, tomcat, haproxy, traefik, f5 or modsecurity)", stack)
	}
}
