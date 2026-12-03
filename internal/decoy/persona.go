// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
)

var extraStackLoginPaths = map[string]string{
	"/console/login/loginform.jsp": "Administration Console",
	"/console/j_security_check":    "Administration Console",
	"/administrator/index.php":     "Administration",
	"/user/login":                  "Log in",
}

func (d *Decoys) adminBase() string {
	return d.curConfig().EffectiveAdminBase()
}

func (d *Decoys) wafSafe() bool {
	return d.curConfig().Deception.WAFSafeDecoy
}

func (d *Decoys) dbEngine() string {
	return d.curConfig().EffectiveDBEngine()
}

// IsLoginForConfig reports whether p is a fake login path under cfg (respecting AdminBase and CaseInsensitivePath).
func IsLoginForConfig(cfg *config.Config, p string) bool {
	if IsLogin(p) {
		return true
	}
	lp := strings.ToLower(p)
	if _, ok := extraStackLoginPaths[lp]; ok {
		return true
	}
	if cfg == nil {
		return false
	}
	ab := cfg.EffectiveAdminBase()
	if cfg.Network.CaseInsensitivePath {
		if _, ok := loginPathsLower[lp]; ok {
			return true
		}
		lab := strings.ToLower(ab)
		return lp == lab+"/" || lp == lab+"/login"
	}
	return p == ab+"/" || p == ab+"/login"
}

var loginPathsLower = func() map[string]string {
	m := make(map[string]string, len(loginPaths))
	for k, v := range loginPaths {
		m[strings.ToLower(k)] = v
	}
	return m
}()

func (d *Decoys) isLoginPath(p string) bool {
	return IsLoginForConfig(d.curConfig(), p)
}

func (d *Decoys) hasPassword(form url.Values) bool {
	return d.extractPassword(form) != ""
}

func (d *Decoys) extractPassword(form url.Values) string {
	if len(form) == 0 {
		return ""
	}
	for _, k := range passwordFields {
		if v := form.Get(k); v != "" {
			return v
		}
	}
	for _, k := range d.curConfig().Detection.ExtraPasswordFields {
		if k != "" {
			if v := form.Get(k); v != "" {
				return v
			}
		}
	}
	return ""
}

func (d *Decoys) loginSpec(p string) (title, userField, passField string) {
	lp := strings.ToLower(p)
	c := d.curConfig()
	ab := strings.ToLower(d.adminBase())

	userField = "username"
	passField = "password"

	switch {
	case lp == "/wp-login.php":
		return "Log In", "log", "pwd"
	case lp == "/console" || lp == "/console/login/loginform.jsp" || lp == "/console/j_security_check":
		return "Administration Console", "j_username", "j_password"
	case lp == "/user/login":
		return "Log in", "name", "pass"
	case lp == "/administrator/" || lp == "/administrator/index.php":
		return "Administration", "username", "passwd"
	}

	if t, ok := loginPaths[p]; ok {
		title = t
	} else if t, ok := loginPathsLower[lp]; ok {
		title = t
	} else if t, ok := extraStackLoginPaths[lp]; ok {
		title = t
	} else if lp == ab+"/" || lp == ab+"/login" {
		if c.Deception.Persona.StackName != "" {
			title = c.Deception.Persona.StackName + " Console"
		} else {
			title = "Operations Console"
		}
	} else {
		title = "Account"
	}

	if c.Deception.Persona.LoginUserField != "" {
		userField = c.Deception.Persona.LoginUserField
	}
	if c.Deception.Persona.LoginPassField != "" {
		passField = c.Deception.Persona.LoginPassField
	}
	return title, userField, passField
}

func (d *Decoys) sessionCookie(sess *core.Session, tries int, secure bool) *http.Cookie {
	name := strings.TrimSpace(d.curConfig().Deception.Persona.SessionCookieName)
	if name == "" {
		name = "ops_session"
	}
	return &http.Cookie{
		Name:     name,
		Value:    d.tok.Sign("ops-sess", sess.ID, 24*time.Hour),
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
}

func (d *Decoys) webConfig(sess *core.Session) Answer {
	sid := sess.ID
	dom := d.domain()
	svc := d.serviceAccount()
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n")
	if d.wafSafe() {
		b.WriteString("  <appSettings>\n")
		fmt.Fprintf(&b, "    <add key=\"Environment\" value=\"Production\" />\n")
		fmt.Fprintf(&b, "    <add key=\"DatabaseHost\" value=\"db.%s\" />\n", html.EscapeString(dom))
		fmt.Fprintf(&b, "    <add key=\"ServiceAccount\" value=\"%s\" />\n", html.EscapeString(svc))
		fmt.Fprintf(&b, "    <add key=\"ServiceCredential\" value=\"%s\" />\n", html.EscapeString(d.tok.ScopedPassword(sid, "db")))
		fmt.Fprintf(&b, "    <add key=\"PaymentsApiKey\" value=\"%s\" />\n", html.EscapeString(d.tok.APIKey(sid)))
		fmt.Fprintf(&b, "    <add key=\"ArchiveEndpoint\" value=\"%s/\" />\n", html.EscapeString(d.maze.Base()))
		b.WriteString("  </appSettings>\n")
	} else {
		b.WriteString("  <connectionStrings>\n")
		fmt.Fprintf(&b, "    <add name=\"CoreDb\" connectionString=\"Server=db.%s,1433;Database=CoreProd;User Id=%s;Password=%s;TrustServerCertificate=True;\" providerName=\"System.Data.SqlClient\" />\n",
			html.EscapeString(dom), html.EscapeString(svc), html.EscapeString(d.tok.ScopedPassword(sid, "db")))
		b.WriteString("  </connectionStrings>\n")
		b.WriteString("  <appSettings>\n")
		fmt.Fprintf(&b, "    <add key=\"Environment\" value=\"Production\" />\n")
		fmt.Fprintf(&b, "    <add key=\"PaymentsApiKey\" value=\"%s\" />\n", html.EscapeString(d.tok.APIKey(sid)))
		fmt.Fprintf(&b, "    <add key=\"StorageAccessKey\" value=\"%s\" />\n", html.EscapeString(d.tok.AWSKey(sid)))
		fmt.Fprintf(&b, "    <add key=\"StorageSecretKey\" value=\"%s\" />\n", html.EscapeString(d.tok.AWSSecret(sid)))
		fmt.Fprintf(&b, "    <add key=\"InternalJwt\" value=\"%s\" />\n", html.EscapeString(d.tok.JWT(sid)))
		fmt.Fprintf(&b, "    <add key=\"ArchiveEndpoint\" value=\"%s/\" />\n", html.EscapeString(d.maze.Base()))
		b.WriteString("  </appSettings>\n")
	}
	b.WriteString("  <system.web>\n    <compilation debug=\"false\" targetFramework=\"4.8\" />\n    <customErrors mode=\"RemoteOnly\" />\n  </system.web>\n</configuration>\n")
	return Answer{Status: 200, ContentType: "application/xml; charset=utf-8", Body: []byte(b.String()), Kind: "web_config"}
}

func (d *Decoys) aspnetTrace(sess *core.Session, p string) Answer {
	sid := sess.ID
	dom := d.domain()
	svc := d.serviceAccount()
	ts := d.today().Add(-45 * time.Minute).Format("2006-01-02 15:04:05 UTC")
	lp := strings.ToLower(p)
	title := "ASP.NET Application Trace"
	kind := "aspnet_trace"
	if strings.Contains(lp, "elmah") {
		title = "Error Log for CorePortal (ELMAH)"
		kind = "aspnet_elmah"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>%s</title>", title)
	b.WriteString("<style>body{font:13px Segoe UI,Tahoma,sans-serif;margin:20px;color:#222}table{border-collapse:collapse;width:100%;margin-top:12px}th,td{border:1px solid #ccc;padding:6px 8px;text-align:left}th{background:#f2f4f8}</style></head><body>\n<main>\n")
	fmt.Fprintf(&b, "<h1>%s</h1>\n<p>Host: web-iis-01.%s | Generated: %s</p>\n", title, html.EscapeString(dom), ts)
	b.WriteString(d.steer(sess, 5).HTML())
	if strings.Contains(lp, "elmah") {
		b.WriteString("<table><tr><th>Host</th><th>Code</th><th>Type</th><th>Message</th><th>User</th><th>Time</th></tr>\n")
		if d.wafSafe() {
			fmt.Fprintf(&b, "<tr><td>web-iis-01.%s</td><td>400</td><td>System.InvalidOperationException</td><td>Upstream token handshake failed (key=%s)</td><td>%s</td><td>%s</td></tr>\n",
				html.EscapeString(dom), html.EscapeString(d.tok.APIKey(sid)), html.EscapeString(svc), ts)
		} else {
			fmt.Fprintf(&b, "<tr><td>web-iis-01.%s</td><td>500</td><td>System.Data.SqlClient.SqlException</td><td>Login failed for user '%s' (token=%s, api=%s)</td><td>%s</td><td>%s</td></tr>\n",
				html.EscapeString(dom), html.EscapeString(svc), html.EscapeString(d.tok.ScopedPassword(sid, "db")), html.EscapeString(d.tok.APIKey(sid)), html.EscapeString(svc), ts)
		}
		b.WriteString("</table>\n")
	} else {
		b.WriteString("<table><tr><th>No.</th><th>Time of Request</th><th>File</th><th>Status</th><th>Verb</th><th>Trace Token</th></tr>\n")
		fmt.Fprintf(&b, "<tr><td>1</td><td>%s</td><td>/Default.aspx</td><td>200</td><td>GET</td><td>%s</td></tr>\n", ts, html.EscapeString(d.tok.APIKey(sid)))
		fmt.Fprintf(&b, "<tr><td>2</td><td>%s</td><td>%s/</td><td>200</td><td>GET</td><td>%s</td></tr>\n", ts, html.EscapeString(d.maze.Base()), html.EscapeString(d.tok.ScopedPassword(sid, "db")))
		b.WriteString("</table>\n")
	}
	b.WriteString("</main>\n")
	b.WriteString(d.escapeFooter())
	b.WriteString("</body></html>\n")
	return Answer{Status: 200, ContentType: "text/html; charset=utf-8", Body: []byte(b.String()), Kind: kind}
}

func (d *Decoys) webXML(sess *core.Session) Answer {
	sid := sess.ID
	dom := d.domain()
	svc := d.serviceAccount()
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<web-app xmlns=\"http://xmlns.jcp.org/xml/ns/javaee\" version=\"4.0\">\n")
	b.WriteString("  <display-name>CorePlatformWeb</display-name>\n")
	fmt.Fprintf(&b, "  <context-param>\n    <param-name>datasource.host</param-name>\n    <param-value>db.%s</param-value>\n  </context-param>\n", html.EscapeString(dom))
	fmt.Fprintf(&b, "  <context-param>\n    <param-name>datasource.user</param-name>\n    <param-value>%s</param-value>\n  </context-param>\n", html.EscapeString(svc))
	fmt.Fprintf(&b, "  <context-param>\n    <param-name>datasource.credential</param-name>\n    <param-value>%s</param-value>\n  </context-param>\n", html.EscapeString(d.tok.ScopedPassword(sid, "db")))
	fmt.Fprintf(&b, "  <context-param>\n    <param-name>payments.api.key</param-name>\n    <param-value>%s</param-value>\n  </context-param>\n", html.EscapeString(d.tok.APIKey(sid)))
	fmt.Fprintf(&b, "  <context-param>\n    <param-name>archive.index</param-name>\n    <param-value>%s/</param-value>\n  </context-param>\n", html.EscapeString(d.maze.Base()))
	b.WriteString("  <resource-ref>\n    <res-ref-name>jdbc/CoreDS</res-ref-name>\n    <res-type>javax.sql.DataSource</res-type>\n    <res-auth>Container</res-auth>\n  </resource-ref>\n")
	b.WriteString("</web-app>\n")
	return Answer{Status: 200, ContentType: "application/xml; charset=utf-8", Body: []byte(b.String()), Kind: "web_xml"}
}

func (d *Decoys) phpInfo(sess *core.Session) Answer {
	sid := sess.ID
	dom := d.domain()
	svc := d.serviceAccount()
	var b strings.Builder
	title := "PHP 8.2.18 - Runtime Diagnostics"
	if !d.wafSafe() {
		title = "PHP 8.2.18 - phpinfo()"
	}
	fmt.Fprintf(&b, "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>%s</title>", title)
	b.WriteString("<style>body{font:13px sans-serif;background:#fff;color:#222;margin:20px}table{border-collapse:collapse;width:860px;max-width:100%;margin:12px auto}th,td{border:1px solid #666;padding:4px 8px}.h{background:#99c;font-weight:700}.e{background:#ccf;width:280px;font-weight:700}.v{background:#ddd;word-break:break-all}</style></head><body>\n<main>\n")
	fmt.Fprintf(&b, "<table><tr class=\"h\"><td colspan=\"2\">%s</td></tr>\n", title)
	rows := [][2]string{
		{"System", "Linux web-01." + dom + " 6.1.0-18-amd64 #1 SMP x86_64"},
		{"Server API", "FPM/FastCGI"},
		{"Configuration File", "/etc/php/8.2/fpm/php.ini"},
		{"$_ENV['APP_ENV']", "production"},
		{"$_ENV['DB_HOST']", "db." + dom},
		{"$_ENV['DB_USERNAME']", svc},
		{"$_ENV['DB_PASSWORD']", d.tok.ScopedPassword(sid, "db")},
		{"$_ENV['PAYMENT_API_KEY']", d.tok.APIKey(sid)},
		{"$_ENV['ARCHIVE_INDEX']", d.maze.Base() + "/"},
	}
	if !d.wafSafe() {
		rows = append(rows,
			[2]string{"$_ENV['AWS_ACCESS_KEY_ID']", d.tok.AWSKey(sid)},
			[2]string{"$_ENV['AWS_SECRET_ACCESS_KEY']", d.tok.AWSSecret(sid)},
		)
	}
	for _, row := range rows {
		fmt.Fprintf(&b, "<tr><td class=\"e\">%s</td><td class=\"v\">%s</td></tr>\n", html.EscapeString(row[0]), html.EscapeString(row[1]))
	}
	b.WriteString("</table>\n")
	b.WriteString(d.steer(sess, 6).HTML())
	b.WriteString("</main>\n")
	b.WriteString(d.escapeFooter())
	b.WriteString("</body></html>\n")
	return Answer{Status: 200, ContentType: "text/html; charset=utf-8", Body: []byte(b.String()), Kind: "phpinfo"}
}

func (d *Decoys) xmlrpc(sess *core.Session, method, p string, form url.Values) Answer {
	if method != http.MethodPost {
		return Answer{
			Status:      http.StatusMethodNotAllowed,
			ContentType: "text/plain; charset=utf-8",
			Headers:     map[string]string{"Allow": "POST"},
			Body:        []byte("XML-RPC server accepts POST requests only.\n"),
			Kind:        "xmlrpc_get",
		}
	}
	if d.store != nil && sess != nil {
		d.store.LoginTry(sess)
		detail := "xmlrpc POST authentication probe"
		for k, vals := range form {
			lk := strings.ToLower(k)
			joined := strings.ToLower(strings.Join(vals, " "))
			if strings.Contains(lk, "multicall") || strings.Contains(joined, "system.multicall") {
				detail = "xmlrpc system.multicall credential amplification probe"
				break
			}
			if strings.Contains(lk, "getusersblogs") || strings.Contains(joined, "wp.getusersblogs") {
				detail = "xmlrpc wp.getUsersBlogs credential probe"
				break
			}
		}
		d.store.Note(sess, "decoy_credential", p, detail)
	}
	body := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<methodResponse><fault><value><struct>" +
		"<member><name>faultCode</name><value><int>403</int></value></member>" +
		"<member><name>faultString</name><value><string>Incorrect username or password.</string></value></member>" +
		"</struct></value></fault></methodResponse>\n"
	return Answer{Status: 200, ContentType: "text/xml; charset=utf-8", Body: []byte(body), Kind: "xmlrpc"}
}

func (d *Decoys) actuator(sess *core.Session, p string) Answer {
	lp := strings.ToLower(strings.TrimRight(p, "/"))
	switch lp {
	case "/actuator/heapdump":
		if d.wafSafe() {
			doc := map[string]any{
				"status":      "archived",
				"format":      "diagnostic-snapshot-v2",
				"service":     "core-platform",
				"credential":  d.tok.ScopedPassword(sess.ID, "db"),
				"api_key":     d.tok.APIKey(sess.ID),
				"archive_url": d.maze.Base() + "/",
			}
			b, _ := json.MarshalIndent(doc, "", "  ")
			return Answer{Status: 200, ContentType: "application/json; charset=utf-8", Body: append(b, '\n'), Kind: "heapdump"}
		}
		return d.heapdump(sess)
	case "/actuator/health":
		doc := map[string]any{
			"status": "UP",
			"components": map[string]any{
				"db":        map[string]any{"status": "UP", "details": map[string]any{"database": d.dbEngine()}},
				"diskSpace": map[string]any{"status": "UP", "details": map[string]any{"total": 214748364800, "free": 142819205120}},
			},
		}
		b, _ := json.MarshalIndent(doc, "", "  ")
		return Answer{Status: 200, ContentType: "application/vnd.spring-boot.actuator.v3+json", Body: append(b, '\n'), Kind: "actuator_health"}
	case "/actuator/info":
		doc := map[string]any{
			"app": map[string]any{
				"name":        "core-platform",
				"version":     "2.4.1",
				"environment": "production",
				"domain":      d.domain(),
			},
		}
		b, _ := json.MarshalIndent(doc, "", "  ")
		return Answer{Status: 200, ContentType: "application/vnd.spring-boot.actuator.v3+json", Body: append(b, '\n'), Kind: "actuator_info"}
	case "/actuator/mappings":
		doc := map[string]any{
			"contexts": map[string]any{
				"application": map[string]any{
					"mappings": map[string]any{
						"dispatcherServlets": map[string]any{
							"dispatcherServlet": []map[string]any{
								{"handler": "com.internal.api.OrderController#list", "predicate": "{GET [/api/v1/orders]}"},
								{"handler": "com.internal.api.KeyController#list", "predicate": "{GET [/api/internal/keys]}"},
								{"handler": "com.internal.docs.ArchiveController#index", "predicate": fmt.Sprintf("{GET [%s/]}", d.maze.Base())},
							},
						},
					},
				},
			},
		}
		b, _ := json.MarshalIndent(doc, "", "  ")
		return Answer{Status: 200, ContentType: "application/vnd.spring-boot.actuator.v3+json", Body: append(b, '\n'), Kind: "actuator_mappings"}
	default:
		return d.actuatorEnv(sess)
	}
}

func (d *Decoys) weblogicSOAP(sess *core.Session, p string) Answer {
	if d.store != nil && sess != nil {
		d.store.Note(sess, "weblogic_soap_probe", p, "engaged WebLogic SOAP decoy endpoint")
	}
	body := fmt.Sprintf("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"+
		"<soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\">"+
		"<soapenv:Body><soapenv:Fault>"+
		"<faultcode>soapenv:Client</faultcode>"+
		"<faultstring>Missing or invalid WS-Addressing context for %s</faultstring>"+
		"<detail><traceId>%s</traceId></detail>"+
		"</soapenv:Fault></soapenv:Body></soapenv:Envelope>\n",
		html.EscapeString(p), html.EscapeString(d.tok.Code("soap", sess.ID)))
	return Answer{Status: http.StatusBadRequest, ContentType: "text/xml; charset=utf-8", Body: []byte(body), Kind: "weblogic_soap"}
}

func (d *Decoys) joomlaJSONAPI(sess *core.Session) Answer {
	sid := sess.ID
	dom := d.domain()
	svc := d.serviceAccount()
	doc := map[string]any{
		"links": map[string]string{"self": fmt.Sprintf("https://%s/api/index.php/v1/config/application", dom)},
		"data": []map[string]any{
			{"type": "application", "id": "1", "attributes": map[string]any{"dbtype": "mysqli", "host": "db." + dom, "db": "joomla_prod"}},
			{"type": "application", "id": "2", "attributes": map[string]any{"user": svc, "password": d.tok.ScopedPassword(sid, "db")}},
			{"type": "application", "id": "3", "attributes": map[string]any{"secret": d.tok.APIKey(sid), "mailfrom": "noreply@" + dom}},
		},
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return Answer{Status: 200, ContentType: "application/vnd.api+json; charset=utf-8", Body: append(b, '\n'), Kind: "joomla_config_api"}
}

func (d *Decoys) joomlaConfig(sess *core.Session) Answer {
	sid := sess.ID
	dom := d.domain()
	svc := d.serviceAccount()
	if d.wafSafe() {
		body := fmt.Sprintf("# Application configuration snapshot (%s)\n"+
			"dbtype = mysqli\nhost = db.%s\nuser = %s\npassword = %s\ndb = joomla_prod\ndbprefix = jos_\nsecret = %s\narchive_url = %s/\n",
			d.today().Format("2006-01-02"), dom, svc, d.tok.ScopedPassword(sid, "db"), d.tok.APIKey(sid), d.maze.Base())
		return text("joomla_config", body)
	}
	body := fmt.Sprintf("<?php\nclass JConfig {\n"+
		"\tpublic $offline = false;\n"+
		"\tpublic $dbtype = 'mysqli';\n"+
		"\tpublic $host = 'db.%s';\n"+
		"\tpublic $user = '%s';\n"+
		"\tpublic $password = '%s';\n"+
		"\tpublic $db = 'joomla_prod';\n"+
		"\tpublic $dbprefix = 'jos_';\n"+
		"\tpublic $secret = '%s';\n"+
		"\tpublic $mailfrom = 'noreply@%s';\n"+
		"}\n",
		dom, svc, d.tok.ScopedPassword(sid, "db"), d.tok.APIKey(sid), dom)
	return text("joomla_config", body)
}

func (d *Decoys) drupalSettings(sess *core.Session) Answer {
	sid := sess.ID
	dom := d.domain()
	svc := d.serviceAccount()
	if d.wafSafe() {
		body := fmt.Sprintf("# Site database configuration (%s)\n"+
			"driver: pgsql\nhost: db.%s\nport: 5432\ndatabase: drupal_prod\nusername: %s\npassword: %s\nhash_salt: %s\narchive_url: %s/\n",
			d.today().Format("2006-01-02"), dom, svc, d.tok.ScopedPassword(sid, "db"), d.tok.APIKey(sid), d.maze.Base())
		return Answer{Status: 200, ContentType: "text/yaml; charset=utf-8", Body: []byte(body), Kind: "drupal_settings"}
	}
	body := fmt.Sprintf("<?php\n$databases['default']['default'] = [\n"+
		"  'database' => 'drupal_prod',\n"+
		"  'username' => '%s',\n"+
		"  'password' => '%s',\n"+
		"  'host' => 'db.%s',\n"+
		"  'port' => '5432',\n"+
		"  'driver' => 'pgsql',\n"+
		"  'prefix' => '',\n"+
		"];\n$settings['hash_salt'] = '%s';\n$settings['trusted_host_patterns'] = ['^%s$'];\n",
		svc, d.tok.ScopedPassword(sid, "db"), dom, d.tok.APIKey(sid), strings.ReplaceAll(dom, ".", `\.`))
	return text("drupal_settings", body)
}

func (d *Decoys) tomcatManager(sess *core.Session, p string, form url.Values) Answer {
	if d.store != nil && sess != nil {
		if form != nil && (form.Get("_basic_user") != "" || form.Get("_basic_pass") != "" || d.hasPassword(form)) {
			d.store.LoginTry(sess)
			d.store.Note(sess, "decoy_credential", p, "tomcat manager basic authentication probe")
		}
	}
	body := "<!doctype html><html lang=\"en\"><head><title>HTTP Status 401 – Unauthorized</title></head>" +
		"<body><h1>HTTP Status 401 – Unauthorized</h1><hr/><p><b>Type</b> Status Report</p>" +
		"<p><b>Message</b> Unauthorized</p><p><b>Description</b> The request has not been applied because it lacks valid authentication credentials for the target resource.</p>" +
		"<hr/><h3>Apache Tomcat</h3></body></html>\n"
	return Answer{
		Status:      http.StatusUnauthorized,
		ContentType: "text/html; charset=utf-8",
		Headers:     map[string]string{"WWW-Authenticate": `Basic realm="Tomcat Manager Application"`},
		Body:        []byte(body),
		Kind:        "tomcat_manager",
	}
}

func (d *Decoys) yamlConfig(sess *core.Session, p string) Answer {
	sid := sess.ID
	dom := d.domain()
	svc := d.serviceAccount()
	lp := strings.ToLower(p)
	var b strings.Builder
	switch {
	case strings.Contains(lp, "docker-compose"):
		b.WriteString("version: \"3.9\"\nservices:\n  app:\n    image: registry." + dom + "/core/web:2.4.1\n    environment:\n")
		fmt.Fprintf(&b, "      APP_ENV: production\n      DB_HOST: db.%s\n      DB_USER: %s\n      DB_PASSWORD: %s\n      PAYMENT_API_KEY: %s\n",
			dom, svc, d.tok.ScopedPassword(sid, "db"), d.tok.APIKey(sid))
		if !d.wafSafe() {
			fmt.Fprintf(&b, "      AWS_ACCESS_KEY_ID: %s\n      AWS_SECRET_ACCESS_KEY: %s\n", d.tok.AWSKey(sid), d.tok.AWSSecret(sid))
		}
		fmt.Fprintf(&b, "      ARCHIVE_INDEX: %s/\n    ports:\n      - \"8080:8080\"\n  db:\n    image: postgres:16-alpine\n    environment:\n      POSTGRES_DB: core_prod\n      POSTGRES_USER: %s\n",
			d.maze.Base(), svc)
	case strings.Contains(lp, "services.yml"):
		b.WriteString("parameters:\n  session.storage.options:\n    gc_probability: 1\n    cookie_lifetime: 2000000\n")
		fmt.Fprintf(&b, "  internal.domain: %s\n  internal.api_key: %s\n  internal.archive: %s/\n", dom, d.tok.APIKey(sid), d.maze.Base())
	default:
		adapter := "postgresql"
		port := 5432
		switch d.dbEngine() {
		case "mysql":
			adapter, port = "mysql2", 3306
		case "mssql":
			adapter, port = "sqlserver", 1433
		case "oracle":
			adapter, port = "oracle_enhanced", 1521
		}
		fmt.Fprintf(&b, "production:\n  adapter: %s\n  encoding: utf8\n  host: db.%s\n  port: %d\n  database: core_prod\n  username: %s\n  password: %s\n  api_token: %s\n  pool: 25\n",
			adapter, dom, port, svc, d.tok.ScopedPassword(sid, "db"), d.tok.APIKey(sid))
	}
	return Answer{Status: 200, ContentType: "text/yaml; charset=utf-8", Body: []byte(b.String()), Kind: "yaml_config"}
}

func (d *Decoys) magentoEnv(sess *core.Session) Answer {
	sid := sess.ID
	dom := d.domain()
	svc := d.serviceAccount()
	if d.wafSafe() {
		doc := map[string]any{
			"backend": map[string]string{"frontName": "admin_ops"},
			"crypt":   map[string]string{"key": d.tok.APIKey(sid)},
			"db": map[string]any{
				"table_prefix": "",
				"connection": map[string]any{
					"default": map[string]any{
						"host":     "db." + dom,
						"dbname":   "commerce_prod",
						"username": svc,
						"password": d.tok.ScopedPassword(sid, "db"),
					},
				},
			},
		}
		b, _ := json.MarshalIndent(doc, "", "  ")
		return Answer{Status: 200, ContentType: "application/json; charset=utf-8", Body: append(b, '\n'), Kind: "magento_env"}
	}
	body := fmt.Sprintf("<?php\nreturn [\n"+
		"    'backend' => ['frontName' => 'admin_ops'],\n"+
		"    'crypt' => ['key' => '%s'],\n"+
		"    'db' => [\n"+
		"        'table_prefix' => '',\n"+
		"        'connection' => [\n"+
		"            'default' => [\n"+
		"                'host' => 'db.%s',\n"+
		"                'dbname' => 'commerce_prod',\n"+
		"                'username' => '%s',\n"+
		"                'password' => '%s',\n"+
		"                'active' => '1',\n"+
		"            ],\n"+
		"        ],\n"+
		"    ],\n"+
		"];\n",
		d.tok.APIKey(sid), dom, svc, d.tok.ScopedPassword(sid, "db"))
	return text("magento_env", body)
}

func (d *Decoys) laravelIgnition(sess *core.Session) Answer {
	sid := sess.ID
	doc := map[string]any{
		"message": "The given data was invalid.",
		"errors": map[string][]string{
			"solution": {"The solution parameter is required."},
		},
		"context": map[string]any{
			"environment": "production",
			"app_key":     d.tok.APIKey(sid),
			"trace_ref":   d.tok.ScopedPassword(sid, "db"),
			"docs":        d.maze.Base() + "/",
		},
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return Answer{Status: http.StatusBadRequest, ContentType: "application/json; charset=utf-8", Body: append(b, '\n'), Kind: "laravel_ignition"}
}

func (d *Decoys) appLog(sess *core.Session) Answer {
	sid := sess.ID
	ts := d.today().Add(-2 * time.Hour).Format("2006-01-02 15:04:05")
	if d.wafSafe() {
		doc := map[string]any{
			"timestamp": ts,
			"level":     "warn",
			"service":   "app-worker",
			"event":     "upstream_auth_retry",
			"account":   d.serviceAccount(),
			"token_ref": d.tok.ScopedPassword(sid, "db"),
			"api_key":   d.tok.APIKey(sid),
		}
		b, _ := json.Marshal(doc)
		return Answer{Status: 200, ContentType: "application/json; charset=utf-8", Body: append(b, '\n'), Kind: "app_log"}
	}
	return text("app_log", fmt.Sprintf("[%s] production.ERROR: PDOException SQLSTATE[HY000] [1045] Access denied for user '%s'@'10.12.4.18' (password=%s) payment_key=%s\n",
		ts, d.serviceAccount(), d.tok.ScopedPassword(sid, "db"), d.tok.APIKey(sid)))
}

func (d *Decoys) wafSafeSSHKey(sid string) string {
	return fmt.Sprintf("# Managed SSH deployment profile\nHost prod-bastion.%s\n  User %s\n  IdentityRef sha256:%s\n  AccessToken %s\n  ServiceSecret %s\n",
		d.domain(), d.serviceAccount(), d.tok.Code("ssh-fp", sid), d.tok.APIKey(sid), d.tok.ScopedPassword(sid, "ssh"))
}
