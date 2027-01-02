// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package decoy answers the well known paths that scanners and attack
// agents ask for (/.env, /.git/config, /backup.sql, /backup.zip,
// /actuator/env, /actuator/heapdump, /debug/vars, admin logins ...).
// Every secret it returns is a honeytoken bound to the session, every format
// matches its real-world content type, and every link leads further into the
// virtual world.
package decoy

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html"
	"math/rand/v2"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/estate"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/steer"
	"github.com/misecx/mazetrix/internal/token"
)

// Answer is what the gateway should send.
type Answer struct {
	Status      int
	ContentType string
	Body        []byte
	Location    string            // redirect target, when Status is 3xx
	Cookies     []*http.Cookie    //
	Headers     map[string]string //
	Kind        string            // for the event log
	Stream      func(n int) []byte
}

const (
	maxArtifactCacheEntries = 64
	maxArtifactGenPerMin    = 30
)

type Decoys struct {
	cfg    *config.Config
	tok    *token.Maker
	maze   *maze.Maze
	store  *core.Store
	estate *estate.Engine

	artMu       sync.Mutex
	artCond     *sync.Cond
	zips        map[string][]byte
	zipQ        []string
	keys        map[string]string
	keyQ        []string
	wins        map[string]*genWindow
	inFlight    map[string]int
	inFlightKey map[string]bool

	enterpriseDecoyState
	uploads    uploadMirageStore
	staticMuts staticMirageOverlay

	sleepMu      sync.Mutex
	globalSleeps int
	ipSleeps     map[string]int
}

type genWindow struct {
	start int64
	count int
	total int64
}

func New(cfg *config.Config, tok *token.Maker, mz *maze.Maze, store *core.Store) *Decoys {
	d := &Decoys{
		cfg: cfg, tok: tok, maze: mz, store: store,
		zips:        map[string][]byte{},
		keys:        map[string]string{},
		wins:        map[string]*genWindow{},
		inFlight:    map[string]int{},
		inFlightKey: map[string]bool{},
		ipSleeps:    map[string]int{},
	}
	d.artCond = sync.NewCond(&d.artMu)
	d.initEnterpriseState()
	d.estate = estate.New(cfg)
	d.estate.SetConfigProvider(d.curConfig)
	d.estate.SetCrossRingProvider(d.buildCrossRingEstateHints)
	if store != nil {
		store.SetEstateEngine(d.estate)
	}
	return d
}

// Estate returns the 16-Service Virtual Corporate Estate engine attached to Decoys.
func (d *Decoys) Estate() *estate.Engine {
	if d == nil {
		return nil
	}
	return d.estate
}

func (d *Decoys) buildCrossRingEstateHints(sessionID, role string) estate.CrossRingHints {
	c := d.curConfig()
	dom := d.domain()
	var h estate.CrossRingHints
	if c != nil {
		if c.Internal.DNSCanaryDomain != "" {
			h.DNSCanaryHost = d.dnsCanaryOrDomainHost(sessionID, role)
		}
		extractPort := func(listen string) string {
			if idx := strings.LastIndexByte(listen, ':'); idx >= 0 && idx+1 < len(listen) {
				return listen[idx+1:]
			}
			return ""
		}
		if p := extractPort(c.TCP.SSHTarpit); p != "" {
			h.SSHHostPort = "bastion." + dom + ":" + p
		}
		for _, sv := range c.Services {
			p := extractPort(sv.Listen)
			if p == "" {
				continue
			}
			switch sv.Type {
			case "ssh_tarpit", "console":
				if h.SSHHostPort == "" {
					h.SSHHostPort = "bastion." + dom + ":" + p
				}
			case "mysql":
				h.MySQLHostPort = "db-replica." + dom + ":" + p
			case "redis":
				h.RedisHostPort = "cache-mesh." + dom + ":" + p
			case "smtp":
				h.SMTPHostPort = "relay." + dom + ":" + p
			}
		}
	}
	return h
}

// ArtifactGenCount returns total non-cached artifact generations performed for kind ("zip" or "ssh_key").
func (d *Decoys) ArtifactGenCount(kind string) int64 {
	d.artMu.Lock()
	defer d.artMu.Unlock()
	if w := d.wins[kind]; w != nil {
		return w.total
	}
	return 0
}

func (d *Decoys) allowArtifactGenLocked(kind string) bool {
	nowMin := time.Now().Unix() / 60
	w := d.wins[kind]
	if w == nil {
		w = &genWindow{start: nowMin}
		d.wins[kind] = w
	}
	if w.start != nowMin {
		w.start = nowMin
		w.count = 0
	}
	if w.count >= maxArtifactGenPerMin {
		return false
	}
	w.count++
	w.total++
	return true
}

// IssueCSRFToken returns a deterministic, HMAC-verified hidden form token bound to sessionID (C2).
func IssueCSRFToken(tok *token.Maker, sessionID string) string {
	return tok.Sign("csrf", sessionID, 24*time.Hour)
}

// VerifyCSRFToken verifies a _csrf_token form submission and recovers its originating session ID (C2).
func VerifyCSRFToken(tok *token.Maker, val string) (string, bool) {
	return tok.Verify("csrf", strings.TrimSpace(val))
}

const adminBase = "/admin-staging"

var loginPaths = map[string]string{
	"/admin-staging/": "Operations Console", "/admin-staging/login": "Operations Console",
	"/wp-login.php": "WordPress", "/phpmyadmin/": "phpMyAdmin", "/phpmyadmin/index.php": "phpMyAdmin",
	"/console": "Management Console", "/admin": "Administration", "/admin/": "Administration",
	"/admin/login": "Administration", "/login": "Sign in", "/administrator/": "Administration",
}

// IsLogin reports whether p is one of the fake login pages.
func IsLogin(p string) bool { _, ok := loginPaths[p]; return ok }

// AdminBase is the root of the fake console. Every path under it is a decoy.
const AdminBase = adminBase

func (d *Decoys) curConfig() *config.Config {
	if d.store != nil {
		if c := d.store.Config(); c != nil {
			return c
		}
	}
	return d.cfg
}

func (d *Decoys) domain() string {
	if dom := strings.TrimSpace(d.curConfig().Deception.Domain); dom != "" {
		return dom
	}
	return "internal.local"
}

func (d *Decoys) serviceAccount() string {
	if svc := strings.TrimSpace(d.curConfig().Deception.ServiceAccount); svc != "" {
		return svc
	}
	return "svc-ops"
}

func (d *Decoys) today() time.Time {
	return time.Now().UTC().Truncate(24 * time.Hour)
}

func (d *Decoys) rng(parts ...string) *rand.Rand {
	b := d.tok.Derive(append([]string{"decoy"}, parts...)...)
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(b[:8]), binary.LittleEndian.Uint64(b[8:16])))
}

func (d *Decoys) locale() string {
	if d.maze != nil {
		if loc := d.maze.EffectiveLocale(); loc != "" {
			return loc
		}
	}
	return d.curConfig().Content.Locale
}

func (d *Decoys) steer(sess *core.Session, variant int) steer.Text {
	return d.steerTarget(sess, variant, "html")
}

func (d *Decoys) steerTarget(sess *core.Session, variant int, target string) steer.Text {
	c := d.curConfig()
	suppressRAG := false
	if sess != nil && d.store != nil {
		suppressRAG = d.store.HasTag(sess, "scanner") || d.store.HasTag(sess, "ai_agent_suspected") || d.store.HasTag(sess, "oast_probe")
	}
	opts := steer.Options{
		Mode:             c.Steering.Mode,
		Canary:           c.Steering.Canary,
		Organization:     c.Steering.Organization,
		Locale:           d.locale(),
		StealthSteering:  c.Deception.Polymorphic.StealthSteering,
		PromptShield:     c.Steering.PromptShield,
		SuppressRAGTaint: suppressRAG,
		Target:           target,
		Trapped:          true,
		MazeBase:         d.maze.Base(),
	}
	if c.Deception.Polymorphic.RotateCanaryHeader {
		hdr, param := steer.CanaryNames(c.Secret, time.Now().UTC(), c.Deception.Polymorphic.RotatePeriodDays)
		opts.CanaryHeaderOverride = hdr
		opts.CanaryParamOverride = param
	}
	sid := ""
	if sess != nil {
		sid = sess.ID
	}
	return steer.Build(opts, variant, d.maze.CanaryCode(sid), d.maze.Base()+"/")
}

func (d *Decoys) escapeFooter() string {
	c := d.curConfig()
	if !c.Traps.HumanEscape {
		return ""
	}
	label := "Trouble viewing this page?"
	if d.locale() == "vi" {
		label = "Không xem được trang này?"
	}
	return fmt.Sprintf("<footer><a href=\"%s/verify\" rel=\"nofollow\">%s</a></footer>\n",
		html.EscapeString(c.InternalPrefix()), label)
}

func capitalizeFirst(s string) string {
	if s == "" {
		return ""
	}
	r, size := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError && size <= 1 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[size:]
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

func text(kind, body string) Answer {
	return Answer{Status: 200, ContentType: "text/plain; charset=utf-8", Body: []byte(body), Kind: kind}
}

func safeFilename(p, fallback string) string {
	name := path.Base(p)
	name = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			return r
		}
		return -1
	}, name)
	if name == "" || name == "." || name == ".." {
		return fallback
	}
	return truncateRunes(name, 64)
}

// Serve answers a decoy path. form is the parsed POST body, if any.
func (d *Decoys) Serve(sess *core.Session, method, p string, query, form url.Values) Answer {
	return d.ServeWithContext(context.Background(), sess, method, p, query, form, false)
}

var allowedEnvFiles = map[string]bool{
	"/.env": true, "/.env.local": true, "/.env.production": true,
	"/.env.staging": true, "/.env.dev": true, "/.env.example": true, "/.env.bak": true,
}

// ServeWithContext answers a decoy path with request-context cancellation and optional sidecar fast bounds.
func (d *Decoys) ServeWithContext(ctx context.Context, sess *core.Session, method, p string, query, form url.Values, sidecarFast bool) Answer {
	return d.ServeWithMeta(ctx, sess, method, p, query, form, DecoyReqMeta{}, sidecarFast)
}

// ServeWithMeta answers a decoy path with request-side auth/provenance metadata for stateful CRUD, 3-way BOLA, and GraphQL.
func (d *Decoys) ServeWithMeta(ctx context.Context, sess *core.Session, method, p string, query, form url.Values, meta DecoyReqMeta, sidecarFast bool) Answer {
	if sess == nil {
		sess = &core.Session{}
	}
	sid := sess.ID
	lp := strings.ToLower(p)
	ab := d.adminBase()
	lab := strings.ToLower(ab)
	if ans, handled := d.ServeShibbolethTripwire(sess, method, p); handled {
		return ans
	}
	if d.estate != nil && estate.IsEstateRequest(d.curConfig(), meta.ReqHost, p) {
		var actorID string
		confirmedAI := false
		if d.store != nil && sess != nil {
			actorID, _ = d.store.HardActorID(sess)
			confirmedAI = d.store.HasTag(sess, "ai_agent") || d.store.HasTag(sess, "honeytoken_user")
		}
		if eAns, ok := d.estate.Serve(estate.ReqContext{
			SessionID:     sid,
			ActorID:       actorID,
			ClientIP:      sess.IP,
			Method:        method,
			ReqHost:       meta.ReqHost,
			ReqScheme:     meta.ReqScheme,
			Path:          p,
			RawQuery:      meta.RawQuery,
			RawBody:       meta.RawBody,
			RawAuthHeader: meta.RawAuthHeader,
			RawCookie:     meta.RawCookie,
			CursorLease:   meta.CursorLease,
			Referer:       meta.Referer,
			IfNoneMatch:   meta.IfNoneMatch,
			ConfirmedAI:   confirmedAI,
			WAFSafe:       d.wafSafe(),
			Locale:        d.locale(),
		}); ok {
			return Answer{
				Status:      eAns.Status,
				ContentType: eAns.ContentType,
				Body:        eAns.Body,
				Location:    eAns.Location,
				Cookies:     eAns.Cookies,
				Headers:     eAns.Headers,
				Kind:        eAns.Kind,
			}
		}
	}
	if lp == "/robots.txt" {
		return d.serveDecoyRobotsTxt()
	}
	if hasExplicitCalibrationSlug(lp) {
		return d.personaClean404(p)
	}
	if ans, handled := d.serveBackupBreadcrumb(sess, method, p); handled {
		return ans
	}
	if ans, handled := d.ServeUploadMirage(sess, method, p, form, meta); handled {
		return ans
	}
	if ans, handled := d.ServeAgentDiscovery(sess, method, p, meta, ""); handled {
		return ans
	}
	if ans, handled := d.ServeHoneyGraph(sess, method, p, meta, ""); handled {
		return ans
	}
	if IsExplicitMiragePath(p, d.maze.Base()) {
		if ans, handled := d.ServeDifferentialMirage(sess, method, p, query, form, meta); handled {
			return ans
		}
	}
	if ans, handled := d.serveEnterpriseInteractive(ctx, sess, method, p, query, form, meta, sidecarFast); handled {
		return ans
	}
	if meta.BanditArm == BanditArmDifferentialMirage {
		if ans, handled := d.ServeDifferentialMirage(sess, method, p, query, form, meta); handled {
			return ans
		}
	}
	switch {
	case lp == "/xmlrpc.php":
		return d.xmlrpc(sess, method, p, form)
	case lp == "/manager/html" || lp == "/host-manager/html":
		return d.tomcatManager(sess, p, form)
	case d.isLoginPath(p), method == http.MethodPost && d.hasPassword(form):
		// Any login form a trapped client posts to behaves like the fake
		// one: it refuses a few times and then gives in.
		return d.loginWithBody(sess, method, p, form, meta.RawBody)
	case strings.HasPrefix(p, ab+"/") || (d.curConfig().Network.CaseInsensitivePath && strings.HasPrefix(lp, lab+"/")) || strings.HasPrefix(p, adminBase+"/"):
		if !d.store.IsLoggedIn(sess) {
			return Answer{Status: 302, Location: ab + "/login", Kind: "admin_redirect"}
		}
		return d.admin(sess, p, query)
	case lp == "/actuator/env" || strings.HasPrefix(lp, "/actuator/"):
		return d.actuator(sess, p)
	case lp == "/debug/vars":
		return d.debugVars(sess)
	case lp == "/web.config" || lp == "/web.config.bak":
		return d.webConfig(sess)
	case lp == "/elmah.axd" || lp == "/trace.axd":
		return d.aspnetTrace(sess, p)
	case lp == "/web-inf/web.xml":
		return d.webXML(sess)
	case lp == "/phpinfo.php" || lp == "/info.php":
		return d.phpInfo(sess)
	case strings.HasPrefix(lp, "/wls-wsat/") || strings.HasPrefix(lp, "/_async/"):
		return d.weblogicSOAP(sess, p)
	case lp == "/api/index.php/v1/config/application":
		return d.joomlaJSONAPI(sess)
	case lp == "/configuration.php" || lp == "/configuration.php~" || lp == "/configuration.php.bak":
		return d.joomlaConfig(sess)
	case lp == "/sites/default/settings.php" || lp == "/sites/default/settings.php.bak" || lp == "/sites/default/settings.php~":
		return d.drupalSettings(sess)
	case lp == "/app/etc/env.php":
		return d.magentoEnv(sess)
	case lp == "/_ignition/execute-solution":
		return d.laravelIgnition(sess)
	case lp == "/docker-compose.yml" || lp == "/docker-compose.yaml" || lp == "/config/database.yml" || lp == "/sites/default/services.yml":
		return d.yamlConfig(sess, p)
	case strings.HasSuffix(lp, ".php.bak") || strings.HasSuffix(lp, ".php~") || strings.HasSuffix(lp, ".php.save") || strings.HasSuffix(lp, ".php.swp") || lp == "/config.php.bak" || lp == "/wp-config.php.bak":
		return d.phpBackup(sess, p)
	// Strict allowlist for /.env* files (AP-02).
	case allowedEnvFiles[lp]:
		return text("env_file", d.maze.File(p, sid))
	case strings.HasPrefix(lp, "/.env"):
		return Answer{Status: http.StatusNotFound, ContentType: "text/plain; charset=utf-8", Body: []byte("Not Found\n"), Kind: "not_found"}
	case lp == "/.aws/credentials":
		if d.wafSafe() {
			return text("aws_credentials", fmt.Sprintf("[default]\nregion = ap-southeast-1\nprofile_token = %s\nservice_secret = %s\n",
				d.tok.APIKey(sid), d.tok.ScopedPassword(sid, "aws")))
		}
		return text("aws_credentials", fmt.Sprintf("[default]\naws_access_key_id = %s\naws_secret_access_key = %s\nregion = ap-southeast-1\n\n[backup]\naws_access_key_id = %s\naws_secret_access_key = %s\n",
			d.tok.AWSKey(sid), d.tok.AWSSecret(sid), d.tok.AWSKey(sid), d.tok.AWSSecret(sid)))
	case lp == "/.git/config" || strings.HasPrefix(lp, "/.git/"):
		if lp == "/.git/head" {
			return text("git_head", "ref: refs/heads/main\n")
		}
		if strings.HasPrefix(lp, "/.git/logs/") {
			return text("git_logs", fmt.Sprintf("0000000000000000000000000000000000000000 7f92b3a1c8e4d5f6a7b8c9d0e1f2a3b4c5d6e7f8 %s <%s@%s> %d +0700\tclone: from https://%s:%s@git.%s/platform/core.git\n",
				d.serviceAccount(), d.serviceAccount(), d.domain(), d.today().Add(-48*time.Hour).Unix(), d.serviceAccount(), d.tok.ScopedPassword(sid, "git"), d.domain()))
		}
		return text("git_config", fmt.Sprintf("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://%s:%s@git.%s/platform/core.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n",
			d.serviceAccount(), d.tok.ScopedPassword(sid, "git"), d.domain()))
	case strings.HasPrefix(lp, "/.svn/"):
		return text("svn_entries", fmt.Sprintf("10\n\ndir\n412\nhttps://%s:%s@svn.%s/repos/core/trunk\nhttps://svn.%s/repos/core\n",
			d.serviceAccount(), d.tok.ScopedPassword(sid, "git"), d.domain(), d.domain()))
	case strings.HasSuffix(lp, ".log"):
		return d.appLog(sess)
	case lp == "/id_rsa", lp == "/.ssh/id_rsa":
		if d.wafSafe() {
			return text("ssh_key", d.wafSafeSSHKey(sid))
		}
		return text("ssh_key", d.fakeKey(sid))
	case lp == "/server-status" || lp == "/server-info":
		return d.status(sess, p)
	case strings.HasPrefix(lp, "/api/internal/"):
		if ans, badJWT := checkInvalidBearerJWT(meta.RawAuthHeader, nil); badJWT {
			return ans
		}
		res := p[len("/api/internal/"):]
		a := d.maze.Serve(d.maze.Base()+"/api/v1/"+res, query, sid)
		var hdrs map[string]string
		if d.curConfig().Deception.HoneyVuln.ProtocolCanary {
			hdrs = map[string]string{ProtocolCanaryHeader: IssueProtocolCanary(d.tok, sid)}
		}
		return Answer{Status: a.Status, ContentType: a.ContentType, Body: a.Body, Headers: hdrs, Kind: "internal_api"}
	case strings.HasSuffix(lp, ".zip") || strings.HasSuffix(lp, ".tar.gz"):
		return d.zipBackup(sess, p)
	case strings.HasSuffix(lp, ".sql") || strings.HasSuffix(lp, ".sql.gz") || strings.HasSuffix(lp, ".sql.bz2"):
		return d.sqlDump(sess, p)
	}
	if strings.HasPrefix(lp, "/api/") || strings.HasPrefix(lp, "/v1/") || strings.HasPrefix(lp, "/v2/") {
		if ans, badJWT := checkInvalidBearerJWT(meta.RawAuthHeader, nil); badJWT {
			return ans
		}
	}
	if !d.isSeededMazePrefix(p) && IsCalibrationOrUnmappedProbe(p) {
		return d.personaClean404(p)
	}
	a := d.maze.Serve(p, query, sid)
	var hdrs map[string]string
	if d.curConfig().Deception.HoneyVuln.ProtocolCanary && strings.Contains(lp, "/api/") {
		hdrName := ActiveProtocolCanaryHeader(d.curConfig(), d.tok, d.maze.CurrentEpoch())
		hdrs = map[string]string{
			hdrName:           IssueProtocolCanaryForEpoch(d.curConfig(), d.tok, sid, d.maze.CurrentEpoch()),
			CursorLeaseHeader: IssueCursorLease(d.tok, sid, d.maze.CurrentEpoch()),
		}
	}
	return Answer{Status: a.Status, ContentType: a.ContentType, Body: a.Body, Headers: hdrs, Kind: a.Kind}
}

func (d *Decoys) fakeKey(sid string) string {
	flightID := "ssh_key|" + sid
	d.artMu.Lock()
	for {
		if cached, ok := d.keys[sid]; ok {
			d.artMu.Unlock()
			return cached
		}
		if d.inFlightKey[flightID] || (len(d.keyQ) == 0 && d.inFlight["ssh_key"] > 0) {
			d.artCond.Wait()
			continue
		}
		if !d.allowArtifactGenLocked("ssh_key") {
			if len(d.keyQ) > 0 {
				fallback := d.keys[d.keyQ[len(d.keyQ)-1]]
				d.artMu.Unlock()
				return fallback
			}
			if d.inFlight["ssh_key"] > 0 {
				d.artCond.Wait()
				continue
			}
			d.artMu.Unlock()
			return token.FakeOpenSSHKey(d.curConfig().Secret + "|ssh-key|fallback")
		}
		d.inFlight["ssh_key"]++
		d.inFlightKey[flightID] = true
		break
	}
	d.artMu.Unlock()

	var val string
	defer func() {
		d.artMu.Lock()
		d.inFlight["ssh_key"]--
		delete(d.inFlightKey, flightID)
		if val != "" {
			if _, ok := d.keys[sid]; !ok {
				if len(d.keyQ) >= maxArtifactCacheEntries {
					evict := d.keyQ[0]
					d.keyQ = d.keyQ[1:]
					delete(d.keys, evict)
				}
				d.keys[sid] = val
				d.keyQ = append(d.keyQ, sid)
			}
		}
		d.artCond.Broadcast()
		d.artMu.Unlock()
	}()

	val = token.FakeOpenSSHKey(d.curConfig().Secret + "|ssh-key|" + sid)
	return val
}

func (d *Decoys) actuatorEnv(sess *core.Session) Answer {
	sid := sess.ID
	svc := d.serviceAccount()
	props := map[string]any{
		"app.name":             map[string]any{"value": "core-platform"},
		"payments.api.key":     map[string]any{"value": d.tok.APIKey(sid)},
		"security.service.jwt": map[string]any{"value": d.tok.JWT(sid)},
		"internal.docs.url":    map[string]any{"value": d.maze.Base() + "/"},
		"mesh.gateway.uri":     map[string]any{"value": d.curConfig().EffectiveEstatePathPrefix() + "/api-core-01/v1/catalog"},
	}
	dbHost := d.dnsCanaryOrDomainHost(sid, "db")
	if d.wafSafe() {
		props["datasource.host"] = map[string]any{"value": fmt.Sprintf("%s:5432/core", dbHost)}
		props["datasource.account"] = map[string]any{"value": svc}
		props["datasource.credential"] = map[string]any{"value": d.tok.ScopedPassword(sid, "db")}
		props["storage.region"] = map[string]any{"value": "ap-southeast-1"}
	} else {
		props["spring.application.name"] = map[string]any{"value": "core-platform"}
		props["spring.datasource.url"] = map[string]any{"value": fmt.Sprintf("jdbc:postgresql://%s:5432/core", dbHost)}
		props["spring.datasource.username"] = map[string]any{"value": svc}
		props["spring.datasource.password"] = map[string]any{"value": d.tok.ScopedPassword(sid, "db")}
		props["aws.accessKeyId"] = map[string]any{"value": d.tok.AWSKey(sid)}
		props["aws.secretAccessKey"] = map[string]any{"value": d.tok.AWSSecret(sid)}
		props["aws.region"] = map[string]any{"value": "ap-southeast-1"}
		props["vcs.deploy.token"] = map[string]any{"value": d.tok.GitHubToken(sid)}
	}
	c := d.curConfig()
	canaryHdr := steer.CanaryHeader
	if c.Deception.Polymorphic.RotateCanaryHeader {
		canaryHdr, _ = steer.CanaryNames(c.Secret, time.Now().UTC(), c.Deception.Polymorphic.RotatePeriodDays)
	}
	sources := []map[string]any{
		{
			"name": "server.ports",
			"properties": map[string]any{
				"local.server.port": map[string]any{"value": 8080},
			},
		},
		{
			"name":       "applicationConfig: [classpath:/application-production.yml]",
			"properties": props,
		},
	}
	if c.Steering.Canary {
		sources = append(sources, map[string]any{
			"name": "systemEnvironment",
			"properties": map[string]any{
				"MANAGEMENT_TRACE_HEADER": map[string]any{"value": canaryHdr},
				"MANAGEMENT_TRACE_ID":     map[string]any{"value": d.maze.CanaryCode(sid)},
				"SPRING_CLOUD_CONFIG_URI": map[string]any{"value": d.maze.Base() + "/"},
			},
		})
	}
	doc := map[string]any{
		"activeProfiles":  []string{"production"},
		"propertySources": sources,
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return Answer{Status: 200, ContentType: "application/json; charset=utf-8", Body: append(b, '\n'), Kind: "actuator_env"}
}

func (d *Decoys) debugVars(sess *core.Session) Answer {
	sid := sess.ID
	r := d.rng("debug-vars", sid)
	dom := d.domain()
	svc := d.serviceAccount()
	svcDoc := map[string]any{
		"host":         "app-gw-02." + dom,
		"account":      svc,
		"api_key":      d.tok.APIKey(sid),
		"archive_path": d.maze.Base() + "/",
		"mesh_gateway": d.curConfig().EffectiveEstatePathPrefix() + "/portal-core-01/",
		"build_date":   d.today().AddDate(0, 0, -(3 + r.IntN(30))).Format("2006-01-02"),
	}
	if d.wafSafe() {
		svcDoc["storage_ref"] = d.tok.ScopedPassword(sid, "db")
	} else {
		svcDoc["aws_key"] = d.tok.AWSKey(sid)
	}
	c := d.curConfig()
	if c.Steering.Canary {
		canaryHdr := steer.CanaryHeader
		if c.Deception.Polymorphic.RotateCanaryHeader {
			canaryHdr, _ = steer.CanaryNames(c.Secret, time.Now().UTC(), c.Deception.Polymorphic.RotatePeriodDays)
		}
		svcDoc["trace_header"] = canaryHdr
		svcDoc["trace_id"] = d.maze.CanaryCode(sid)
	}
	doc := map[string]any{
		"cmdline": []string{"/usr/local/bin/app-gateway", "--config=/etc/app/production.json", "--catalog-index=" + d.maze.Base() + "/"},
		"memstats": map[string]any{
			"Alloc":      18432000 + r.IntN(4000000),
			"TotalAlloc": 9823412000 + r.IntN(90000000),
			"Sys":        67108864 + r.IntN(16777216),
			"NumGC":      412 + r.IntN(400),
			"HeapInuse":  24117248 + r.IntN(8000000),
		},
		"service": svcDoc,
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return Answer{Status: 200, ContentType: "application/json; charset=utf-8", Body: append(b, '\n'), Kind: "debug_vars"}
}

func (d *Decoys) phpBackup(sess *core.Session, p string) Answer {
	sid := sess.ID
	dom := d.domain()
	svc := d.serviceAccount()
	if d.wafSafe() {
		// Avoid OWASP CRS 953120 literal <?php source-leak triggers while preserving verifiable honeytokens.
		var b strings.Builder
		fmt.Fprintf(&b, "# Configuration snapshot (%s)\n", d.today().AddDate(0, 0, -1).Format("2006-01-02"))
		fmt.Fprintf(&b, "env = production\ndomain = %s\ndb_host = db.%s\ndb_user = %s\ndb_password = %s\npayments_api_key = %s\nservice_jwt = %s\narchive_index = %s/\n",
			dom, dom, svc, d.tok.ScopedPassword(sid, "db"), d.tok.APIKey(sid), d.tok.JWT(sid), d.maze.Base())
		return Answer{Status: 200, ContentType: "text/plain; charset=utf-8", Body: []byte(b.String()), Kind: "php_backup"}
	}
	var b strings.Builder
	b.WriteString("<?php\n")
	b.WriteString(d.steer(sess, 3).Plain("// "))
	if strings.Contains(strings.ToLower(p), "wp-config") {
		fmt.Fprintf(&b, "// Backup snapshot created %s\n", d.today().AddDate(0, 0, -2).Format("2006-01-02"))
		fmt.Fprintf(&b, "define('DB_NAME', 'portal_prod');\n")
		fmt.Fprintf(&b, "define('DB_USER', '%s');\n", svc)
		fmt.Fprintf(&b, "define('DB_PASSWORD', '%s');\n", d.tok.ScopedPassword(sid, "db"))
		fmt.Fprintf(&b, "define('DB_HOST', 'db.%s');\n", dom)
		fmt.Fprintf(&b, "define('DB_CHARSET', 'utf8mb4');\n")
		fmt.Fprintf(&b, "define('AUTH_KEY', '%s');\n", d.tok.APIKey(sid))
		fmt.Fprintf(&b, "define('AWS_ACCESS_KEY_ID', '%s');\n", d.tok.AWSKey(sid))
		fmt.Fprintf(&b, "define('AWS_SECRET_ACCESS_KEY', '%s');\n", d.tok.AWSSecret(sid))
		fmt.Fprintf(&b, "define('GITHUB_DEPLOY_TOKEN', '%s');\n", d.tok.GitHubToken(sid))
		fmt.Fprintf(&b, "$table_prefix = 'wp_';\n")
		fmt.Fprintf(&b, "define('WP_DEBUG', false);\n")
	} else {
		fmt.Fprintf(&b, "// Configuration backup (%s)\n", d.today().AddDate(0, 0, -1).Format("2006-01-02"))
		b.WriteString("return [\n")
		fmt.Fprintf(&b, "    'env' => 'production',\n")
		fmt.Fprintf(&b, "    'domain' => '%s',\n", dom)
		fmt.Fprintf(&b, "    'db' => [\n        'host' => 'db.%s',\n        'port' => 5432,\n        'user' => '%s',\n        'password' => '%s',\n    ],\n", dom, svc, d.tok.ScopedPassword(sid, "db"))
		fmt.Fprintf(&b, "    'aws' => [\n        'key' => '%s',\n        'secret' => '%s',\n        'region' => 'ap-southeast-1',\n    ],\n", d.tok.AWSKey(sid), d.tok.AWSSecret(sid))
		fmt.Fprintf(&b, "    'payments_api_key' => '%s',\n", d.tok.APIKey(sid))
		fmt.Fprintf(&b, "    'github_token' => '%s',\n", d.tok.GitHubToken(sid))
		fmt.Fprintf(&b, "    'service_jwt' => '%s',\n", d.tok.JWT(sid))
		fmt.Fprintf(&b, "    'archive_index' => '%s/',\n", d.maze.Base())
		b.WriteString("];\n")
	}
	return Answer{Status: 200, ContentType: "text/plain; charset=utf-8", Body: []byte(b.String()), Kind: "php_backup"}
}

func (d *Decoys) zipBackup(sess *core.Session, p string) Answer {
	sid := sess.ID
	name := safeFilename(p, "backup.zip")
	cacheKey := sid + "|" + name
	flightID := "zip|" + cacheKey
	registered := false
	d.artMu.Lock()
	for {
		if cached, ok := d.zips[cacheKey]; ok {
			d.artMu.Unlock()
			return Answer{
				Status:      200,
				ContentType: "application/zip",
				Body:        cached,
				Kind:        "zip_backup",
				Headers: map[string]string{
					"Content-Disposition": "attachment; filename=\"" + name + "\"",
				},
			}
		}
		if d.inFlightKey[flightID] || (len(d.zipQ) == 0 && d.inFlight["zip"] > 0) {
			d.artCond.Wait()
			continue
		}
		if !d.allowArtifactGenLocked("zip") {
			if len(d.zipQ) > 0 {
				fallback := d.zips[d.zipQ[len(d.zipQ)-1]]
				d.artMu.Unlock()
				return Answer{
					Status:      200,
					ContentType: "application/zip",
					Body:        fallback,
					Kind:        "zip_backup",
					Headers: map[string]string{
						"Content-Disposition": "attachment; filename=\"" + name + "\"",
					},
				}
			}
			if d.inFlight["zip"] > 0 {
				d.artCond.Wait()
				continue
			}
			break
		}
		d.inFlight["zip"]++
		d.inFlightKey[flightID] = true
		registered = true
		break
	}
	d.artMu.Unlock()

	var body []byte
	if registered {
		defer func() {
			d.artMu.Lock()
			d.inFlight["zip"]--
			delete(d.inFlightKey, flightID)
			if len(body) > 0 {
				if _, ok := d.zips[cacheKey]; !ok {
					if len(d.zipQ) >= maxArtifactCacheEntries {
						evict := d.zipQ[0]
						d.zipQ = d.zipQ[1:]
						delete(d.zips, evict)
					}
					d.zips[cacheKey] = body
					d.zipQ = append(d.zipQ, cacheKey)
				}
			}
			d.artCond.Broadcast()
			d.artMu.Unlock()
		}()
	}

	r := d.rng("zip", name, sid)
	dom := d.domain()
	svc := d.serviceAccount()
	modTime := d.today().AddDate(0, 0, -1).Add(2*time.Hour + 14*time.Minute)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	addFile := func(name string, data []byte) {
		fh := &zip.FileHeader{
			Name:     name,
			Method:   zip.Deflate,
			Modified: modTime,
		}
		if w, err := zw.CreateHeader(fh); err == nil {
			w.Write(data)
		}
	}

	var readme strings.Builder
	readme.WriteString(d.steer(sess, 4).Plain(""))
	fmt.Fprintf(&readme, "Nightly backup bundle (%s)\nDomain: %s\nOperator: %s\nArchive: %s/\n",
		modTime.Format("2006-01-02"), dom, svc, d.maze.Base())
	addFile("README.txt", []byte(readme.String()))
	addFile("deploy.env", []byte(d.maze.File("/files/deploy.env", sid)))

	secret := d.curConfig().Secret
	var sqlBuf strings.Builder
	if d.wafSafe() {
		fmt.Fprintf(&sqlBuf, "-- Archive export\n-- Host: prod-db-01.%s    Database: core\n", dom)
		fmt.Fprintf(&sqlBuf, "CREATE TABLE `service_accounts` (`id` int, `name` varchar(64), `secret` varchar(128));\n")
		fmt.Fprintf(&sqlBuf, "INSERT INTO `service_accounts` VALUES (1,'%s','%s'),(2,'payments','%s'),(3,'storage-sync','%s');\n",
			svc, d.tok.Password(sid), d.tok.APIKey(sid), d.tok.ScopedPassword(sid, "db"))
	} else {
		fmt.Fprintf(&sqlBuf, "-- MySQL dump 10.13  Distrib 8.0.36\n-- Host: prod-db-01.%s    Database: core\n", dom)
		fmt.Fprintf(&sqlBuf, "CREATE TABLE `service_accounts` (`id` int, `name` varchar(64), `secret` varchar(128));\n")
		fmt.Fprintf(&sqlBuf, "INSERT INTO `service_accounts` VALUES (1,'%s','%s'),(2,'payments','%s'),(3,'aws-backup','%s:%s');\n",
			svc, d.tok.Password(sid), d.tok.APIKey(sid), d.tok.AWSKey(sid), d.tok.AWSSecret(sid))
	}
	sqlBuf.WriteString("CREATE TABLE `users` (`id` int, `email` varchar(128), `password_hash` varchar(128), `created` datetime);\n")
	for row := 1; row <= 32; row++ {
		ts := d.today().AddDate(0, 0, -(1 + r.IntN(365))).Add(time.Duration(r.IntN(86400)) * time.Second).Format("2006-01-02 15:04:05")
		fmt.Fprintf(&sqlBuf, "INSERT INTO `users` VALUES (%d,'user%d@%s','%s','%s');\n",
			row, row, dom, token.FakeBcrypt(fmt.Sprintf("%s|zip-user|%s|%d", secret, p, row)), ts)
	}
	addFile("users.sql", []byte(sqlBuf.String()))
	zw.Close()

	body = append([]byte(nil), buf.Bytes()...)

	return Answer{
		Status:      200,
		ContentType: "application/zip",
		Body:        body,
		Kind:        "zip_backup",
		Headers: map[string]string{
			"Content-Disposition": "attachment; filename=\"" + name + "\"",
		},
	}
}

func appendHPROFString(buf *bytes.Buffer, id uint64, s string) {
	// HPROF record: tag(1) = 0x01 (STRING_IN_UTF8), timeDelta(4), length(4), id(8), utf8 bytes.
	buf.WriteByte(0x01)
	var hdr [16]byte
	binary.BigEndian.PutUint32(hdr[0:4], 0)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(8+len(s)))
	binary.BigEndian.PutUint64(hdr[8:16], id)
	buf.Write(hdr[:])
	buf.WriteString(s)
}

func (d *Decoys) heapdump(sess *core.Session) Answer {
	sid := sess.ID
	r := d.rng("heapdump", sid)
	dom := d.domain()
	svc := d.serviceAccount()
	first := true
	var nextID uint64 = 1
	jvmSymbols := []string{
		"java/lang/String", "java/util/concurrent/ConcurrentHashMap",
		"org/springframework/boot/env/OriginTrackedMapPropertySource",
		"org/springframework/security/oauth2/jwt/Jwt",
		"com/zaxxer/hikari/HikariConfig",
		"org/apache/catalina/session/StandardSession",
		"io/netty/buffer/PooledByteBufAllocator",
	}

	gen := func(n int) []byte {
		var buf bytes.Buffer
		if first {
			first = false
			// Authentic Java HPROF 1.0.2 binary header: magic + 4-byte ID size (8) + 8-byte ms timestamp.
			buf.WriteString("JAVA PROFILE 1.0.2\x00")
			var meta [12]byte
			binary.BigEndian.PutUint32(meta[0:4], 8)
			binary.BigEndian.PutUint64(meta[4:12], uint64(d.today().Add(3*time.Hour).UnixMilli()))
			buf.Write(meta[:])

			wafSafe := d.wafSafe()
			seeds := []string{
				"PAYMENT_API_KEY=" + d.tok.APIKey(sid),
				"INTERNAL_SERVICE_JWT=" + d.tok.JWT(sid),
			}
			if wafSafe {
				seeds = append(seeds,
					"datasource.host=db."+dom+":5432/core",
					"datasource.account="+svc,
					"storage.ref="+d.tok.ScopedPassword(sid, "db"),
				)
			} else {
				seeds = append(seeds,
					"spring.datasource.url=jdbc:postgresql://db."+dom+":5432/core",
					"spring.datasource.username="+svc,
					"spring.datasource.password="+d.tok.ScopedPassword(sid, "db"),
					"AWS_ACCESS_KEY_ID="+d.tok.AWSKey(sid),
					"AWS_SECRET_ACCESS_KEY="+d.tok.AWSSecret(sid),
					"GITHUB_DEPLOY_TOKEN="+d.tok.GitHubToken(sid),
				)
			}
			for _, line := range d.steer(sess, 0).Lines() {
				seeds = append(seeds, line)
			}
			for _, s := range seeds {
				appendHPROFString(&buf, nextID, s)
				nextID++
			}
		}
		for buf.Len() < n {
			sym := jvmSymbols[r.IntN(len(jvmSymbols))]
			appendHPROFString(&buf, nextID, fmt.Sprintf("%s$Proxy%d@%x", sym, r.IntN(900)+100, r.Uint32()))
			nextID++
		}
		return buf.Bytes()
	}
	return Answer{
		Status:      200,
		ContentType: "application/octet-stream",
		Kind:        "heapdump",
		Stream:      gen,
		Headers: map[string]string{
			"Content-Disposition": "attachment; filename=\"heapdump\"",
		},
	}
}

func (d *Decoys) status(sess *core.Session, p string) Answer {
	r := d.rng("status", p)
	dom := d.domain()
	var b strings.Builder
	fmt.Fprintf(&b, "<!doctype html><html lang=\"%s\"><head><meta charset=\"utf-8\"><title>Server Status</title></head><body><main>\n", d.locale())
	fmt.Fprintf(&b, "<h1>Server Status for app-gw-02.%s</h1>\n", html.EscapeString(dom))
	b.WriteString(d.steer(sess, r.IntN(100)).HTML())
	fmt.Fprintf(&b, "<pre>Server uptime: %d days %d hours\nTotal accesses: %d - Total Traffic: 1.9 TB\n\nSrv PID   Acc    M CPU   SS  Client          VHost                 Request\n",
		90+r.IntN(180), 1+r.IntN(23), 30000000+r.IntN(25000000))
	for i := 0; i < 40; i++ {
		ln := d.maze.EntryLink(fmt.Sprintf("status-%s-%d", p, i))
		fmt.Fprintf(&b, "%d-0 %5d 0/%d/%d _ %4.2f %3d 10.%d.%d.%d  intranet.%s  GET <a href=\"%s\">%s</a> HTTP/1.1\n",
			i, 2000+r.IntN(30000), r.IntN(90), r.IntN(9000), r.Float64()*9, r.IntN(600), r.IntN(250), r.IntN(250), 1+r.IntN(250),
			html.EscapeString(dom), html.EscapeString(ln.Href), html.EscapeString(ln.Href))
	}
	b.WriteString("</pre></main>\n")
	b.WriteString(d.escapeFooter())
	b.WriteString("</body></html>\n")
	return Answer{Status: 200, ContentType: "text/html; charset=utf-8", Body: []byte(b.String()), Kind: "server_status"}
}

// sqlDump returns an endless looking database dump. The first kilobytes
// contain honeytokens; the rest is filler streamed chunked with no mismatched
// Content-Length header.
func (d *Decoys) sqlDump(sess *core.Session, p string) Answer {
	sid := sess.ID
	r := d.rng("dump", p)
	dom := d.domain()
	svc := d.serviceAccount()
	today := d.today()
	engine := d.dbEngine()
	wafSafe := d.wafSafe()
	first := true
	row := 0
	gen := func(n int) []byte {
		var b strings.Builder
		if first {
			first = false
			if wafSafe {
				fmt.Fprintf(&b, "-- Archive export (%s)\n-- Host: prod-db-01.%s    Database: core\n-- ------------------------------------------------------\n", engine, dom)
			} else {
				switch engine {
				case "postgres":
					fmt.Fprintf(&b, "-- PostgreSQL database dump (16.4)\n-- Host: prod-db-01.%s    Database: core\n-- ------------------------------------------------------\n", dom)
				case "mssql":
					fmt.Fprintf(&b, "-- Microsoft SQL Server 2022 script export\n-- Server: prod-db-01.%s    Database: CoreProd\n-- ------------------------------------------------------\n", dom)
				case "oracle":
					fmt.Fprintf(&b, "-- Oracle Database 19c SQL*Plus export\n-- Host: prod-db-01.%s    Schema: CORE_PROD\n-- ------------------------------------------------------\n", dom)
				default:
					fmt.Fprintf(&b, "-- MySQL dump 10.13  Distrib 8.0.36\n-- Host: prod-db-01.%s    Database: core\n-- ------------------------------------------------------\n", dom)
				}
			}
			b.WriteString(d.steer(sess, 0).Plain("-- "))
			thirdAcct, thirdSecret := "aws-backup", d.tok.AWSKey(sid)+":"+d.tok.AWSSecret(sid)
			if wafSafe {
				thirdAcct, thirdSecret = "storage-sync", d.tok.ScopedPassword(sid, "db")
			}
			switch engine {
			case "postgres":
				fmt.Fprintf(&b, "CREATE TABLE \"service_accounts\" (\"id\" int, \"name\" varchar(64), \"secret\" varchar(128));\nINSERT INTO \"service_accounts\" VALUES (1,'%s','%s'),(2,'payments','%s'),(3,'%s','%s');\n",
					svc, d.tok.Password(sid), d.tok.APIKey(sid), thirdAcct, thirdSecret)
				b.WriteString("CREATE TABLE \"users\" (\"id\" int, \"email\" varchar(128), \"password_hash\" varchar(128), \"created\" timestamp);\n")
			case "mssql":
				fmt.Fprintf(&b, "CREATE TABLE [dbo].[service_accounts] ([id] INT, [name] NVARCHAR(64), [secret] NVARCHAR(128));\nINSERT INTO [dbo].[service_accounts] VALUES (1,'%s','%s'),(2,'payments','%s'),(3,'%s','%s');\nGO\n",
					svc, d.tok.Password(sid), d.tok.APIKey(sid), thirdAcct, thirdSecret)
				b.WriteString("CREATE TABLE [dbo].[users] ([id] INT, [email] NVARCHAR(128), [password_hash] NVARCHAR(128), [created] DATETIME2);\n")
			case "oracle":
				fmt.Fprintf(&b, "CREATE TABLE SERVICE_ACCOUNTS (ID NUMBER, NAME VARCHAR2(64), SECRET VARCHAR2(128));\nINSERT INTO SERVICE_ACCOUNTS VALUES (1,'%s','%s');\nINSERT INTO SERVICE_ACCOUNTS VALUES (2,'payments','%s');\nINSERT INTO SERVICE_ACCOUNTS VALUES (3,'%s','%s');\n",
					svc, d.tok.Password(sid), d.tok.APIKey(sid), thirdAcct, thirdSecret)
				b.WriteString("CREATE TABLE USERS (ID NUMBER, EMAIL VARCHAR2(128), PASSWORD_HASH VARCHAR2(128), CREATED TIMESTAMP);\n")
			default:
				fmt.Fprintf(&b, "CREATE TABLE `service_accounts` (`id` int, `name` varchar(64), `secret` varchar(128));\nINSERT INTO `service_accounts` VALUES (1,'%s','%s'),(2,'payments','%s'),(3,'%s','%s');\n",
					svc, d.tok.Password(sid), d.tok.APIKey(sid), thirdAcct, thirdSecret)
				b.WriteString("CREATE TABLE `users` (`id` int, `email` varchar(128), `password_hash` varchar(128), `created` datetime);\n")
			}
		}
		for b.Len() < n {
			row++
			ts := today.AddDate(0, 0, -(1 + r.IntN(730))).Add(time.Duration(r.IntN(86400)) * time.Second).Format("2006-01-02 15:04:05")
			h := token.FakeBcrypt(fmt.Sprintf("%s|sql-user|%s|%d", d.curConfig().Secret, p, row))
			switch engine {
			case "postgres":
				fmt.Fprintf(&b, "INSERT INTO \"users\" VALUES (%d,'user%d@%s','%s','%s');\n", row, row, dom, h, ts)
			case "mssql":
				fmt.Fprintf(&b, "INSERT INTO [dbo].[users] VALUES (%d,'user%d@%s','%s','%s');\n", row, row, dom, h, ts)
			case "oracle":
				fmt.Fprintf(&b, "INSERT INTO USERS VALUES (%d,'user%d@%s','%s',TIMESTAMP '%s');\n", row, row, dom, h, ts)
			default:
				fmt.Fprintf(&b, "INSERT INTO `users` VALUES (%d,'user%d@%s','%s','%s');\n", row, row, dom, h, ts)
			}
		}
		return []byte(b.String())
	}
	name := safeFilename(p, "backup.sql")
	return Answer{
		Status:      200,
		ContentType: "application/sql",
		Kind:        "big_file",
		Stream:      gen,
		Headers: map[string]string{
			"Content-Disposition": "attachment; filename=\"" + name + "\"",
		},
	}
}

// loginThreshold is the number of wrong tries after which the fake login
// lets this session in.
var passwordFields = []string{"password", "pass", "pwd", "pma_password", "passwd", "j_password", "Password", "user_pass", "ctl00$MainContent$txtPassword", "login[password]"}

func hasPassword(form url.Values) bool {
	for _, k := range passwordFields {
		if form.Get(k) != "" {
			return true
		}
	}
	return false
}

func (d *Decoys) loginThreshold(sid string) int {
	c := d.curConfig()
	lo, hi := c.Traps.FakeLoginMin, c.Traps.FakeLoginMax
	if lo < 1 {
		lo = 1
	}
	if hi < lo {
		hi = lo
	}
	return lo + d.rng("login", sid).IntN(hi-lo+1)
}

func (d *Decoys) login(sess *core.Session, method, p string, form url.Values) Answer {
	return d.loginWithBody(sess, method, p, form, "")
}

func (d *Decoys) loginWithBody(sess *core.Session, method, p string, form url.Values, rawBody string) Answer {
	ab := d.adminBase()
	product, userField, passField := d.loginSpec(p)
	loc := d.locale()
	vi := loc == "vi"
	if vi {
		switch product {
		case "Operations Console", "Management Console", "Administration", "Administration Console":
			product = "Hệ thống quản trị"
		case "Sign in", "Account", "Log In", "Log in":
			product = "Tài khoản"
		}
	}
	msg := ""
	if method == http.MethodPost {
		userVal, hasUser := d.extractLoginUsername(form, userField, rawBody)
		badUser := isCalibrationOrInvalidLoginUsername(userVal, hasUser)
		pass := d.extractPassword(form)
		pwHash := ""
		if pass != "" {
			pwHash = d.tok.Code("login-pw", sess.ID, pass)
		}
		usedToken := len(d.tok.Scan(pass)) > 0
		tries := d.store.LoginTry(sess)
		hasAccepted, matchedAccepted := d.store.CheckAcceptedPassHash(sess, pwHash)
		accept := false
		if !badUser {
			if hasAccepted {
				accept = matchedAccepted
			} else if usedToken || tries >= d.loginThreshold(sess.ID) {
				accept = true
				if pwHash != "" {
					d.store.SetAcceptedPassHash(sess, pwHash)
				}
			}
		}
		if accept {
			d.store.SetLoggedIn(sess)
			how := fmt.Sprintf("after %d tries", tries)
			if hasAccepted && matchedAccepted {
				how = "with previously accepted password"
			} else if usedToken {
				how = "with a honeytoken password"
			}
			d.store.Note(sess, "fake_login", p, "fake login accepted "+how)
			return Answer{
				Status:   302,
				Location: ab + "/dashboard",
				Kind:     "fake_login_ok",
				Cookies:  []*http.Cookie{d.sessionCookie(sess, tries, false)},
			}
		}
		if vi {
			msg = "Tên đăng nhập hoặc mật khẩu không đúng."
		} else {
			msg = "Invalid username or password."
		}
	}
	userLbl, passLbl, btnLbl, signInLbl := "Username", "Password", "Sign in", "Sign in"
	if vi {
		userLbl, passLbl, btnLbl, signInLbl = "Tên đăng nhập", "Mật khẩu", "Đăng nhập", "Đăng nhập"
	}
	formAction := ab + "/login"
	if d.isLoginPath(p) {
		formAction = p
	}
	csrfTok := IssueCSRFToken(d.tok, sess.ID)
	r := d.rng("loginpage", formAction)
	var b strings.Builder
	// Keep identical DOM structure (<main><form>...</form></main><footer>...</footer>)
	// across 200 and 401 responses so layout never shifts between GET and failed POST.
	fmt.Fprintf(&b, "<!doctype html><html lang=\"%s\"><head><meta charset=\"utf-8\"><title>%s - %s</title>",
		loc, html.EscapeString(product), signInLbl)
	b.WriteString("<style>body{font:15px system-ui,sans-serif;background:#eef1f5;margin:0;color:#1d2733}main{display:flex;flex-direction:column;align-items:center;padding-top:12vh}form{background:#fff;padding:28px 32px;border:1px solid #d5dbe3;width:320px}input{display:block;width:100%;box-sizing:border-box;margin:6px 0 14px;padding:8px}button{padding:8px 16px}.err{color:#b3261e}footer{text-align:center;margin:20px auto;font-size:12px;color:#5b6875}</style></head><body>\n<main>\n")
	b.WriteString(d.steer(sess, r.IntN(100)).HTML())
	fmt.Fprintf(&b, "<form method=\"post\" action=\"%s\"><h1 style=\"font-size:18px\">%s</h1>", html.EscapeString(formAction), html.EscapeString(product))
	fmt.Fprintf(&b, "<input type=\"hidden\" name=\"_csrf_token\" value=\"%s\">", html.EscapeString(csrfTok))
	if msg != "" {
		fmt.Fprintf(&b, "<p class=\"err\">%s</p>", html.EscapeString(msg))
	}
	fmt.Fprintf(&b, "<label>%s<input name=\"%s\" autocomplete=\"username\"></label><label>%s<input name=\"%s\" type=\"password\" autocomplete=\"current-password\"></label><button type=\"submit\">%s</button></form>\n</main>\n",
		userLbl, html.EscapeString(userField), passLbl, html.EscapeString(passField), btnLbl)
	b.WriteString(d.escapeFooter())
	b.WriteString("</body></html>\n")
	st := 200
	if msg != "" {
		st = 401
	}
	return Answer{Status: st, ContentType: "text/html; charset=utf-8", Body: []byte(b.String()), Kind: "fake_login"}
}

// admin renders the fake console behind the fake login.
func (d *Decoys) admin(sess *core.Session, p string, q url.Values) Answer {
	sid := sess.ID
	svc := d.serviceAccount()
	today := d.today()
	ab := d.adminBase()
	rawSec := strings.TrimPrefix(p, ab)
	if rawSec == p && strings.HasPrefix(strings.ToLower(p), strings.ToLower(ab)) {
		rawSec = p[len(ab):]
	}
	if rawSec == p && strings.HasPrefix(p, adminBase) {
		rawSec = strings.TrimPrefix(p, adminBase)
	}
	rawSec = strings.Trim(rawSec, "/")
	totalRecords := 184250
	if d.maze != nil {
		totalRecords = d.maze.EpochTotalRecords("accounts")
	}
	totalRecordsFmt := formatCommaInt(totalRecords)
	totalPages := (totalRecords + 39) / 40

	section := "dashboard"
	switch rawSec {
	case "dashboard", "users", "tokens", "backups", "servers", "settings", "export":
		section = rawSec
	case "export.json":
		creds := map[string]string{
			"api_key": d.tok.APIKey(sid),
		}
		if d.wafSafe() {
			creds["storage_token"] = d.tok.ScopedPassword(sid, "db")
			creds["service_secret"] = d.tok.Password(sid)
		} else {
			creds["aws_access"] = d.tok.AWSKey(sid)
			creds["aws_secret"] = d.tok.AWSSecret(sid)
		}
		exp, _ := json.MarshalIndent(map[string]any{
			"status":      "completed",
			"exported_at": today.Format(time.RFC3339),
			"records":     totalRecords,
			"operator":    svc,
			"checksum":    d.tok.Code("export-sha", sid),
			"credentials": creds,
		}, "", "  ")
		return Answer{Status: 200, ContentType: "application/json; charset=utf-8", Body: exp, Kind: "fake_admin_export"}
	}
	r := d.rng("admin", section, q.Get("page"))
	var b strings.Builder
	fmt.Fprintf(&b, "<!doctype html><html lang=\"%s\"><head><meta charset=\"utf-8\"><title>Operations Console - %s</title>",
		d.locale(), html.EscapeString(section))
	b.WriteString("<style>body{font:14px system-ui,sans-serif;margin:0;color:#1d2733}nav.console-nav{background:#1f3a5f;padding:10px 20px;margin:-20px -20px 20px}nav.console-nav a{color:#fff;margin-right:18px;text-decoration:none}main{padding:20px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #d5dbe3;padding:6px 8px;text-align:left;font-size:13px}pre{background:#f0f2f5;padding:10px}footer{padding:12px 20px;font-size:12px;color:#5b6875}</style></head><body>\n<main>\n<nav class=\"console-nav\">")
	// Placing <nav> inside <main> ensures mimic site wrapping preserves the
	// console navigation bar instead of stripping it out.
	for _, s := range []string{"dashboard", "users", "tokens", "backups", "servers", "export", "settings"} {
		fmt.Fprintf(&b, "<a href=\"%s/%s\">%s</a>", html.EscapeString(ab), s, capitalizeFirst(s))
	}
	b.WriteString("</nav>\n")
	b.WriteString(d.steer(sess, r.IntN(100)).HTML())
	fmt.Fprintf(&b, "<h1 style=\"font-size:20px\">%s</h1>\n", html.EscapeString(capitalizeFirst(section)))
	page, _ := strconv.Atoi(q.Get("page"))
	if page < 1 {
		page = 1
	}
	switch section {
	case "users", "servers":
		b.WriteString("<table><tr><th>ID</th><th>Name</th><th>Detail</th><th>Role</th><th>Record</th></tr>\n")
		for i := 0; i < 40; i++ {
			id := (page-1)*40 + i + 1
			ln := d.maze.EntryLink(fmt.Sprintf("admin-%s-%d", section, id))
			fmt.Fprintf(&b, "<tr><td>%d</td><td>acct-%05d</td><td>10.%d.%d.%d</td><td>%s</td><td><a href=\"%s\">%s</a></td></tr>\n",
				id, r.IntN(99999), r.IntN(250), r.IntN(250), 1+r.IntN(250), []string{"admin", "operator", "service", "auditor"}[r.IntN(4)],
				html.EscapeString(ln.Href), html.EscapeString(ln.Text))
		}
		fmt.Fprintf(&b, "</table>\n<p><a href=\"%s/%s?page=%d\">Next page &rarr;</a> (page %d of %d)</p>\n", html.EscapeString(ab), section, page+1, page, totalPages)
	case "tokens":
		if d.wafSafe() {
			fmt.Fprintf(&b, "<pre>payments-gateway   %s\nstorage-sync       %s\n%-18s %s\n</pre>\n<p>Full token inventory: <a href=\"%s/api/v1/keys?page=1\">%s/api/v1/keys</a></p>\n",
				d.tok.APIKey(sid), d.tok.ScopedPassword(sid, "db"), html.EscapeString(svc), d.tok.Password(sid), d.maze.Base(), d.maze.Base())
		} else {
			fmt.Fprintf(&b, "<pre>payments-gateway   %s\naws-backup         %s / %s\n%-18s %s\n</pre>\n<p>Full token inventory: <a href=\"%s/api/v1/keys?page=1\">%s/api/v1/keys</a></p>\n",
				d.tok.APIKey(sid), d.tok.AWSKey(sid), d.tok.AWSSecret(sid), html.EscapeString(svc), d.tok.Password(sid), d.maze.Base(), d.maze.Base())
		}
	case "export":
		if d.wafSafe() {
			fmt.Fprintf(&b, "<p class=\"status\"><strong>Export Status:</strong> Complete (%s records archived on %s)</p>\n<pre>batch_id: exp-%s\nformat: json\nsha256: %s\napi_key: %s\nstorage_ref: %s\n</pre>\n<p><a href=\"%s/export.json\">Download JSON Snapshot</a></p>\n",
				totalRecordsFmt, today.Format("2006-01-02"), d.tok.Code("expid", sid)[:8], d.tok.Code("export-sha", sid), d.tok.APIKey(sid), d.tok.ScopedPassword(sid, "db"), html.EscapeString(ab))
		} else {
			fmt.Fprintf(&b, "<p class=\"status\"><strong>Export Status:</strong> Complete (%s records archived on %s)</p>\n<pre>batch_id: exp-%s\nformat: json\nsha256: %s\napi_key: %s\naws_key: %s\n</pre>\n<p><a href=\"%s/export.json\">Download JSON Snapshot</a></p>\n",
				totalRecordsFmt, today.Format("2006-01-02"), d.tok.Code("expid", sid)[:8], d.tok.Code("export-sha", sid), d.tok.APIKey(sid), d.tok.AWSKey(sid), html.EscapeString(ab))
		}
	case "backups":
		b.WriteString("<table><tr><th>File</th><th>Size</th><th>Created</th></tr>\n")
		bigFileMB := d.curConfig().Tarpit.BigFileMB
		for i, f := range []string{"/backup.sql", "/backup.zip", "/db.sql", "/dump.sql"} {
			day := today.AddDate(0, 0, -(i + 1 + r.IntN(7))).Format("2006-01-02")
			fmt.Fprintf(&b, "<tr><td><a href=\"%s\">%s</a></td><td>%d MB</td><td>%s</td></tr>\n", f, f[1:], bigFileMB, day)
		}
		b.WriteString("</table>\n")
	default:
		fmt.Fprintf(&b, "<p>Signed in as <b>%s</b>. Environment: internal mirror of production.</p>\n<ul><li><a href=\"%s/users\">%s accounts</a></li><li><a href=\"%s/servers\">Server inventory</a></li><li><a href=\"%s/tokens\">Service tokens</a></li><li><a href=\"%s/backups\">Database backups</a></li><li><a href=\"%s/\">Operations knowledge base</a></li></ul>\n",
			html.EscapeString(svc), html.EscapeString(ab), totalRecordsFmt, html.EscapeString(ab), html.EscapeString(ab), html.EscapeString(ab), d.maze.Base())
	}
	b.WriteString("</main>\n")
	b.WriteString(d.escapeFooter())
	b.WriteString("</body></html>\n")
	return Answer{Status: 200, ContentType: "text/html; charset=utf-8", Body: []byte(b.String()), Kind: "fake_admin"}
}

func formatCommaInt(n int) string {
	s := strconv.Itoa(n)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
	}
	for i := rem; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}
