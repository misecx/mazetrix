// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package dashboard serves the Mazetrix Command Console (Dark SOC + Light CERT)
// with RBAC/PBKDF2/TOTP/OIDC authentication, strict no-unsafe-inline CSP, live SSE,
// full session forensics, active response actions, dual-mode onboarding, and audit logs.
package dashboard

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
	"github.com/misecx/mazetrix/internal/version"
)

//go:embed index.html assets
var consoleFS embed.FS

const sessionCookieName = "mz_session"

// AuditEntry is a hash-chained administrative audit record.
type AuditEntry struct {
	Time     time.Time `json:"time"`
	Actor    string    `json:"actor"`
	Role     string    `json:"role"`
	Action   string    `json:"action"`
	Target   string    `json:"target"`
	Detail   string    `json:"detail,omitempty"`
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

// SiteView is one protected site for multi-site gateways/sidecars.
type SiteView struct {
	Name    string
	Hosts   []string
	Profile string
	Store   *core.Store
	Tarpit  *tarpit.Tarpit
	Config  *config.Config
}

// HubBridge connects the Console to Hub-level APIs when running on a Hub node.
type HubBridge interface {
	ReleaseGlobalIP(ip, actor string)
	ForceDeceiveGlobalIP(ip, actor string, ttl time.Duration)
	RecordAudit(actor, role, action, target, detail string)
}

// Ring1Status summarizes Ring 1 protection state.
type Ring1Status struct {
	State      string `json:"state"` // active | quiet | monitor_only
	Mode       string `json:"mode"`
	Enforce    string `json:"enforce"`
	QuietMode  bool   `json:"quiet_mode"`
	SitesCount int    `json:"sites_count"`
}

// Ring2Listener mirrors one active or failed Ring 2 TCP decoy listener.
type Ring2Listener struct {
	Type      string `json:"type"`
	Label     string `json:"label,omitempty"`
	Listen    string `json:"listen"`
	Listening bool   `json:"listening"`
	Error     string `json:"error,omitempty"`
}

// Ring2Status summarizes actual Ring 2 edge listeners and decoy hosts.
type Ring2Status struct {
	State      string          `json:"state"` // active | degraded | disabled
	Configured int             `json:"configured"`
	Listening  int             `json:"listening"`
	Protocols  []string        `json:"protocols"`
	Listeners  []Ring2Listener `json:"listeners,omitempty"`
	DecoyHosts int             `json:"decoy_hosts"`
}

// Ring3Status summarizes Ring 3 deception readiness and bait telemetry.
type Ring3Status struct {
	State            string `json:"state"` // active | armed | alert | disabled
	EnabledInEdition bool   `json:"enabled_in_edition"`
	BaitCount        int    `json:"bait_count"`
	ADAccounts       int    `json:"ad_accounts"`
	DNSCanaryActive  bool   `json:"dns_canary_active"`
}

// RingsStatus provides authoritative live posture for all three rings.
type RingsStatus struct {
	Ring1 Ring1Status `json:"ring1"`
	Ring2 Ring2Status `json:"ring2"`
	Ring3 Ring3Status `json:"ring3"`
}

type Dashboard struct {
	cfg           *config.Config
	store         *core.Store
	tarpit        *tarpit.Tarpit
	tok           *token.Maker
	auth          *AuthManager
	sites         func() []SiteView
	hub           HubBridge
	quietGet      func() bool
	quietSet      func(bool)
	ring2Fn       func() []Ring2Listener
	policyRefresh func(siteName string)
	auditHook     func(actor, role, action, target, detail string)
	enterpriseDashboardState

	auditMu sync.Mutex
	audit   []AuditEntry
	lastH   string
	psMu    sync.Mutex

	probeMu         sync.Mutex
	probeWinMin     int64
	probeGlobalHits int
	probeByIP       map[string]int64
	decoyProbes     atomic.Int64
	pathPrefix      atomic.Pointer[string]

	triageMu             sync.RWMutex
	triage               map[string]TriageRecord
	scorecardMu          sync.Mutex
	lastScorecardRunNano atomic.Int64
	banditSampleNs       atomic.Int64
}

// New constructs the Mazetrix Command Console handler.
func New(cfg *config.Config, store *core.Store, tp *tarpit.Tarpit) *Dashboard {
	d := &Dashboard{
		cfg:       cfg,
		store:     store,
		tarpit:    tp,
		tok:       token.New(cfg.Secret),
		auth:      NewAuthManager(cfg),
		lastH:     "0000000000000000000000000000000000000000000000000000000000000000",
		probeByIP: make(map[string]int64),
		triage:    make(map[string]TriageRecord),
	}
	if cfg != nil {
		d.SetAdminPathPrefix(cfg.EffectiveAdminPathPrefix())
	}
	d.loadPolicyOverridesFromDisk()
	d.loadPromptShieldFromDisk()
	return d
}

// SetAdminPathPrefix atomically updates the active Admin console path prefix (e.g. on SIGHUP reload).
func (d *Dashboard) SetAdminPathPrefix(raw string) {
	norm, err := config.NormalizeAdminPathPrefix(raw)
	if err != nil {
		norm = ""
	}
	d.pathPrefix.Store(&norm)
}

func (d *Dashboard) currentAdminPrefix() string {
	if p := d.pathPrefix.Load(); p != nil {
		return *p
	}
	if d.cfg != nil {
		return d.cfg.EffectiveAdminPathPrefix()
	}
	return ""
}

// DecoyAdminProbes returns the total count of untrusted /admin or /api/admin probes observed on the console listener.
func (d *Dashboard) DecoyAdminProbes() int64 {
	return d.decoyProbes.Load()
}

func (d *Dashboard) recordDecoyAdminProbe(r *http.Request) {
	d.decoyProbes.Add(1)
	now := time.Now().UTC()
	nowMin := now.Unix() / 60
	clientIP := loginClientIP(r)
	if clientIP == "" {
		clientIP = "unknown"
	}

	d.probeMu.Lock()
	if d.probeWinMin != nowMin {
		d.probeWinMin = nowMin
		d.probeGlobalHits = 0
		clear(d.probeByIP)
	}
	const maxAlertsPerMin = 30
	if d.probeGlobalHits >= maxAlertsPerMin {
		d.probeMu.Unlock()
		return
	}
	if _, seen := d.probeByIP[clientIP]; seen {
		d.probeMu.Unlock()
		return
	}
	if len(d.probeByIP) < 256 {
		d.probeByIP[clientIP] = now.Unix()
	}
	d.probeGlobalHits++
	d.probeMu.Unlock()

	d.recordAudit(
		Principal{Username: clientIP, Role: "untrusted_probe"},
		"decoy_admin_probe",
		r.URL.Path,
		fmt.Sprintf("%s probe against decoy /admin route", r.Method),
	)
}

func hasUnsafeURLTraversal(r *http.Request) bool {
	for _, s := range []string{r.URL.Path, r.URL.RawPath} {
		if s == "" {
			continue
		}
		if strings.Contains(s, "..") || strings.Contains(s, `\`) || strings.Contains(s, "//") || strings.ContainsRune(s, 0) {
			return true
		}
		low := strings.ToLower(s)
		if strings.Contains(low, "%2e") || strings.Contains(low, "%2f") || strings.Contains(low, "%5c") || strings.Contains(low, "%00") {
			return true
		}
	}
	return false
}

func rewriteConsoleIndexForPrefix(raw []byte, prefix string) []byte {
	if prefix == "" {
		return raw
	}
	s := string(raw)
	metaTag := `<meta name="mz-base-prefix" content="` + prefix + `">` + "\n  "
	s = strings.Replace(s, `<link rel="stylesheet" href="/assets/app.css">`, metaTag+`<link rel="stylesheet" href="`+prefix+`/assets/app.css">`, 1)
	s = strings.Replace(s, `<script src="/assets/app.js" defer></script>`, `<script src="`+prefix+`/assets/app.js" defer></script>`, 1)
	s = strings.ReplaceAll(s, `href="/api/hub/`, `href="`+prefix+`/api/hub/`)
	s = strings.ReplaceAll(s, `href="/metrics"`, `href="`+prefix+`/metrics"`)
	return []byte(s)
}

// SetSites registers the multi-site callback (re-evaluated on each request across SIGHUP)
// and loads each site's persisted policy_overrides.json and prompt_shield.json into its Store/Config (P1-04).
func (d *Dashboard) SetSites(f func() []SiteView) {
	d.psMu.Lock()
	d.sites = f
	if f != nil {
		for _, s := range f() {
			LoadPolicyOverridesForSite(s.Store, s.Config)
			d.loadSitePromptShield(s.Store, s.Config)
		}
	}
	d.psMu.Unlock()
}

// SetHubBridge connects Hub global active-response and audit hooks.
func (d *Dashboard) SetHubBridge(h HubBridge) { d.hub = h }

// SetAuditHook connects standalone audit forwarding (e.g. Node.RecordAudit when Hub is disabled).
func (d *Dashboard) SetAuditHook(fn func(actor, role, action, target, detail string)) {
	d.auditHook = fn
}

// SetQuietModeHooks wires the 1-click Ring 1 Quiet Shield kill-switch into active gateways/sidecar.
func (d *Dashboard) SetQuietModeHooks(get func() bool, set func(bool)) {
	d.quietGet = get
	d.quietSet = set
}

// SetRing2ListenersProvider wires live Ring 2 TCP decoy listener states into Console telemetry.
func (d *Dashboard) SetRing2ListenersProvider(fn func() []Ring2Listener) {
	d.ring2Fn = fn
}

func (d *Dashboard) computeRingsStatus(cfg *config.Config, sum core.Summary) RingsStatus {
	if cfg == nil {
		cfg = d.cfg
	}
	quiet := d.isQuietMode()
	sitesCnt := 1
	if d.sites != nil {
		if n := len(d.sites()); n > 0 {
			sitesCnt = n
		}
	}
	r1State := "active"
	if quiet {
		r1State = "quiet"
	} else if cfg != nil && cfg.Scoring.Enforce == "log_only" {
		r1State = "monitor_only"
	}
	r1 := Ring1Status{
		State:      r1State,
		Mode:       cfg.Mode,
		Enforce:    cfg.Scoring.Enforce,
		QuietMode:  quiet,
		SitesCount: sitesCnt,
	}

	var lns []Ring2Listener
	if d.ring2Fn != nil {
		lns = d.ring2Fn()
	}
	configured := 0
	if cfg != nil {
		if cfg.TCP.SSHTarpit != "" {
			configured++
		}
		if !d.isCommunityEdition() && cfg.TCP.FakeShell != "" {
			configured++
		}
		for _, sv := range cfg.Services {
			if d.isCommunityEdition() && sv.Type != "ssh" {
				continue
			}
			configured++
		}
	}
	listening := 0
	seenProto := map[string]bool{}
	var protos []string
	for _, ln := range lns {
		if ln.Listening {
			listening++
			pName := ln.Type
			if ln.Label != "" {
				pName += ":" + ln.Label
			}
			if !seenProto[pName] {
				seenProto[pName] = true
				protos = append(protos, pName)
			}
		}
	}
	decoyHosts := 0
	if cfg != nil {
		decoyHosts = len(cfg.DecoyHosts)
	}
	r2State := "disabled"
	if d.ring2Fn != nil {
		switch {
		case listening > 0 && listening >= configured:
			r2State = "active"
		case configured > 0 && listening < configured:
			r2State = "degraded"
		case decoyHosts > 0:
			r2State = "active"
		}
	} else if configured > 0 || decoyHosts > 0 {
		r2State = "active"
	}
	r2 := Ring2Status{
		State:      r2State,
		Configured: configured,
		Listening:  listening,
		Protocols:  protos,
		Listeners:  lns,
		DecoyHosts: decoyHosts,
	}
	return RingsStatus{
		Ring1: r1,
		Ring2: r2,
		Ring3: d.ring3Status(cfg, sum),
	}
}

func (d *Dashboard) isQuietMode() bool {
	if d.quietGet != nil {
		return d.quietGet()
	}
	if c := d.store.Config(); c != nil {
		return c.Deception.Escalation.QuietMode
	}
	return d.cfg.Deception.Escalation.QuietMode
}

// Auth exposes the AuthManager so Hub/wrapper handlers share identical session auth.
func (d *Dashboard) Auth() *AuthManager { return d.auth }

func (d *Dashboard) recordAudit(p Principal, action, target, detail string) {
	d.auditMu.Lock()
	now := time.Now().UTC()
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s",
		d.lastH, now.Format(time.RFC3339Nano), p.Username, p.Role, action, target, detail)))
	h := hex.EncodeToString(sum[:])
	entry := AuditEntry{
		Time: now, Actor: p.Username, Role: p.Role, Action: action, Target: target, Detail: detail,
		PrevHash: d.lastH, Hash: h,
	}
	d.lastH = h
	d.audit = append(d.audit, entry)
	if len(d.audit) > 1000 {
		d.audit = d.audit[len(d.audit)-1000:]
	}
	d.auditMu.Unlock()
	if d.hub != nil {
		d.hub.RecordAudit(p.Username, p.Role, action, target, detail)
	} else if d.auditHook != nil {
		d.auditHook(p.Username, p.Role, action, target, detail)
	}
}

func (d *Dashboard) auditLog(limit int) []AuditEntry {
	d.auditMu.Lock()
	defer d.auditMu.Unlock()
	n := len(d.audit)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]AuditEntry, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, d.audit[i])
	}
	return out
}

func liveConfig(store *core.Store, fallback *config.Config) *config.Config {
	if store != nil {
		if c := store.Config(); c != nil {
			return c
		}
	}
	return fallback
}

func cloneStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneIntMap(in map[string]int) map[string]int {
	if in == nil {
		return nil
	}
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// cloneConfig deep-copies mutable maps/slices on a Config before live updates (P1-03).
func cloneConfig(cur *config.Config) config.Config {
	if cur == nil {
		return *config.Default()
	}
	next := *cur
	next.Deception.Polymorphic.AutoRatchetSwarm = cloneBoolPtr(cur.Deception.Polymorphic.AutoRatchetSwarm)
	next.Deception.Estate.Enabled = cloneBoolPtr(cur.Deception.Estate.Enabled)
	next.Deception.Estate.CompactGroup = cloneBoolPtr(cur.Deception.Estate.CompactGroup)
	next.Deception.Estate.WriteBack = cloneBoolPtr(cur.Deception.Estate.WriteBack)
	next.Deception.Estate.CrossRingPivots = cloneBoolPtr(cur.Deception.Estate.CrossRingPivots)
	next.Detection.Points = cloneIntMap(cur.Detection.Points)
	next.Detection.GoodBotNoRDNS = cloneStringSlice(cur.Detection.GoodBotNoRDNS)
	next.Detection.IgnoreMissingHeaders = cloneStringSlice(cur.Detection.IgnoreMissingHeaders)
	next.Detection.ExtraPasswordFields = cloneStringSlice(cur.Detection.ExtraPasswordFields)
	next.Detection.WebBotAuth.Keys = cloneStringMap(cur.Detection.WebBotAuth.Keys)
	next.Steering.PromptShield = clonePromptShield(cur.Steering.PromptShield)
	next.Traps.Prefixes = cloneStringSlice(cur.Traps.Prefixes)
	next.Traps.DecoyPaths = cloneIntMap(cur.Traps.DecoyPaths)
	next.Traps.ExtraDecoyPaths = cloneIntMap(cur.Traps.ExtraDecoyPaths)
	next.Traps.ExcludeDecoyPaths = cloneStringSlice(cur.Traps.ExcludeDecoyPaths)
	next.Traps.Fallback404Paths = cloneIntMap(cur.Traps.Fallback404Paths)
	next.Traps.ExcludeBypassPrefixes = cloneStringSlice(cur.Traps.ExcludeBypassPrefixes)
	next.RouteRules = cloneRouteRules(cur.RouteRules)
	next.Network.ClientIPHeaders = cloneStringSlice(cur.Network.ClientIPHeaders)
	next.Network.EdgeProxyCIDRs = cloneStringSlice(cur.Network.EdgeProxyCIDRs)
	next.Network.ProtoHeaders = cloneStringSlice(cur.Network.ProtoHeaders)
	next.Network.HealthcheckUserAgents = cloneStringSlice(cur.Network.HealthcheckUserAgents)
	next.Scoring.GoodBots = cloneStringSlice(cur.Scoring.GoodBots)
	next.AllowCIDRs = cloneStringSlice(cur.AllowCIDRs)
	next.TrustedProxies = cloneStringSlice(cur.TrustedProxies)
	next.SharedIPCIDRs = cloneStringSlice(cur.SharedIPCIDRs)
	next.BypassPrefixes = cloneStringSlice(cur.BypassPrefixes)
	next.DecoyHosts = cloneStringMap(cur.DecoyHosts)
	return next
}

func (d *Dashboard) pick(r *http.Request) (*core.Store, *tarpit.Tarpit, *config.Config) {
	if d.sites != nil {
		list := d.sites()
		want := r.URL.Query().Get("site")
		for _, s := range list {
			if s.Name == want || want == "" {
				return s.Store, s.Tarpit, liveConfig(s.Store, s.Config)
			}
		}
	}
	return d.store, d.tarpit, liveConfig(d.store, d.cfg)
}

func (d *Dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Strict enterprise security headers — ZERO 'unsafe-inline' in CSP!
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'")

	if hasUnsafeURLTraversal(r) {
		http.NotFound(w, r)
		return
	}

	path := r.URL.Path
	prefix := d.currentAdminPrefix()

	// Health probes (K8s loopback liveness/readiness; zero product/version tells).
	switch path {
	case "/healthz", "/healthz/live", "/healthz/ready":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		writeJSON(w, map[string]any{"status": "ok"})
		return
	}
	if prefix != "" {
		switch path {
		case prefix + "/healthz", prefix + "/healthz/live", prefix + "/healthz/ready":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			writeJSON(w, map[string]any{"status": "ok"})
			return
		}
	}

	// Decoy /admin & /api/admin probe trap: never expose real console or leak PathPrefix!
	lowPath := strings.ToLower(path)
	if lowPath == "/admin" || strings.HasPrefix(lowPath, "/admin/") || lowPath == "/api/admin" || strings.HasPrefix(lowPath, "/api/admin/") {
		d.recordDecoyAdminProbe(r)
		w.Header().Set("WWW-Authenticate", `Bearer realm="restricted"`)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized", "code": "ERR_SESSION_REQUIRED"})
		return
	}

	// When Admin.PathPrefix (e.g. "/adm1nvx") is configured, enforce strict segment boundary
	// so "/adm1nvxfoo", "/", "/login", and "/api/*" outside "/adm1nvx/*" return plain 404 with 0 OPSEC leaks.
	if prefix != "" {
		if path == prefix {
			http.Redirect(w, r, prefix+"/", http.StatusFound)
			return
		}
		if !strings.HasPrefix(path, prefix+"/") {
			http.NotFound(w, r)
			return
		}
		path = strings.TrimPrefix(path, prefix)
	}

	// Static embedded assets and SPA entry shell (authentication enforced on all APIs; login screen rendered in SPA).
	if path == "/" || path == "/rings" || path == "/login" {
		if r.URL.Query().Get("token") != "" {
			// P0-10: Never accept ?token= in URLs; strip and redirect cleanly to login screen.
			redirTarget := "/"
			if prefix != "" {
				redirTarget = prefix + "/"
			}
			http.Redirect(w, r, redirTarget, http.StatusFound)
			return
		}
		b, _ := consoleFS.ReadFile("index.html")
		b = rewriteConsoleIndexForPrefix(b, prefix)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(b)
		return
	}
	if strings.HasPrefix(path, "/assets/") {
		sub, err := fs.Sub(consoleFS, "assets")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if strings.HasSuffix(path, ".woff2") {
			w.Header().Set("Content-Type", "font/woff2")
			w.Header().Set("Cache-Control", "public, max-age=86400")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=300")
		}
		rAsset := r
		if r.URL.Path != path {
			rAsset = r.Clone(r.Context())
			rAsset.URL.Path = path
			rAsset.URL.RawPath = ""
		}
		http.StripPrefix("/assets/", http.FileServer(http.FS(sub))).ServeHTTP(w, rAsset)
		return
	}

	// Authentication & First-Run Setup endpoints.
	if path == "/api/v1/auth/bootstrap-status" && r.Method == http.MethodGet {
		d.handleBootstrapStatus(w, r)
		return
	}
	if path == "/api/v1/auth/bootstrap" && r.Method == http.MethodPost {
		d.handleBootstrapAdmin(w, r)
		return
	}
	if path == "/api/v1/auth/login" && r.Method == http.MethodPost {
		d.handleLogin(w, r)
		return
	}
	if path == "/api/v1/auth/logout" && r.Method == http.MethodPost {
		d.handleLogout(w, r)
		return
	}

	// Governed Defensive SOC MCP (/api/v1/soc/mcp) enforces dedicated M2M Bearer-only auth (rejecting Cookie/Origin)
	// and T30-identical zero-banner 401 responses before general console session auth (F1-B / T48).
	if path == "/api/v1/soc/mcp" {
		d.handleSOCMCP(w, r)
		return
	}
	if d.servePreAuthEnterpriseAPI(w, r, path) {
		return
	}

	// All remaining API routes require valid session cookie or Bearer token.
	principal, ok, fromCookie := d.auth.AuthenticateRequest(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="restricted"`)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized", "message": "Sign in via POST " + prefix + "/api/v1/auth/login or provide Authorization: Bearer token"})
		return
	}

	// Enforce CSRF on cookie-authenticated state-changing operations.
	if fromCookie && r.Method != http.MethodGet && r.Method != http.MethodHead {
		if !VerifyCSRF(r, principal) {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, map[string]string{"error": "csrf_failed"})
			return
		}
	}

	limit := func(def int) int {
		n, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil || n <= 0 || n > 1000 {
			return def
		}
		return n
	}

	switch {
	case path == "/api/v1/auth/me":
		writeJSON(w, principal)
	case path == "/api/v1/meta":
		writeJSON(w, map[string]any{
			"product":       version.Product,
			"short_name":    version.ShortName,
			"edition_build": version.EditionBuild,
			"vendor":        version.Vendor,
			"version":       version.Version,
			"commit":        version.Commit,
			"build_date":    version.BuildDate,
			"copyright":     version.Copyright,
			"footer":        version.Footer,
			"mode":          d.cfg.Mode,
			"ring":          d.cfg.Ring,
			"sensor_name":   d.cfg.SensorName,
			"hub_enabled":   d.cfg.Control.AcceptEvents,
			"hub_url":       d.cfg.Control.HubURL,
			"retain_days":   d.cfg.Storage.RetainDays,
			"anonymize":     d.cfg.EffectiveAnonymizeMode(),
			"sidecar": map[string]any{
				"listen":              d.cfg.Sidecar.Listen,
				"timeout_ms":          d.cfg.Sidecar.TimeoutMs,
				"backoff_mode":        d.cfg.Sidecar.BackoffMode,
				"max_capped_hold_sec": d.cfg.Sidecar.MaxCappedHoldSec,
				"enable_local_ring3":  d.cfg.Sidecar.EnableLocalRing3,
				"connector_auth":      d.cfg.Sidecar.ConnectorToken != "",
			},
			"profiles":        config.Profiles,
			"profile_names":   config.ProfileNames(),
			"quiet_mode":      d.isQuietMode(),
			"soc_mcp_enabled": d.cfg == nil || d.cfg.SOC.MCP.Enabled,
			"hitl_enabled":    !d.isCommunityEdition(),
			"license":         d.licenseStatus(),
			"services":        d.cfg.Services,
			"decoy_hosts":     d.cfg.DecoyHosts,
			"rings_status":    d.computeRingsStatus(d.cfg, core.Summary{}),
			"internal": map[string]any{
				"decoy_accounts":    d.cfg.Internal.DecoyAccounts,
				"dns_canary_listen": d.cfg.Internal.DNSCanaryListen,
				"dns_canary_domain": d.cfg.Internal.DNSCanaryDomain,
				"lateral_hold_sec":  d.cfg.Internal.LateralHoldSec,
			},
		})
	case path == "/api/summary":
		store, tp, cfg := d.pick(r)
		sum := store.Summary()
		activeTP := int64(0)
		if tp != nil {
			activeTP = tp.Active()
		}
		writeJSON(w, map[string]any{
			"summary":       sum,
			"tarpit_active": activeTP,
			"locale":        cfg.Content.Locale,
			"unit_prices":   cfg.Cost,
			"thresholds":    map[string]int{"challenge": cfg.Scoring.ChallengeAt, "deceive": cfg.Scoring.DeceiveAt},
			"profile":       cfg.Profile,
			"enforce":       cfg.Scoring.Enforce,
			"mode":          cfg.Mode,
			"rings_status":  d.computeRingsStatus(cfg, sum),
		})
	case path == "/api/sessions":
		store, _, _ := d.pick(r)
		writeJSON(w, store.Sessions(limit(200)))
	case strings.HasPrefix(path, "/api/v1/sessions/"):
		id := strings.TrimPrefix(path, "/api/v1/sessions/")
		d.handleSessionDetail(w, r, id)
	case path == "/api/events":
		store, _, _ := d.pick(r)
		writeJSON(w, store.Events(limit(200)))
	case path == "/api/sites":
		hostsForSite := func(name string, viewHosts []string) []string {
			if len(viewHosts) > 0 {
				return viewHosts
			}
			if d.cfg != nil {
				for _, s := range d.cfg.Sites {
					if s.Name == name {
						return s.Hosts
					}
				}
			}
			return nil
		}
		buildSiteEntry := func(name string, hosts []string, fallbackProf string, sum core.Summary, sc *config.Config) map[string]any {
			if sc == nil {
				sc = d.cfg
			}
			prof := fallbackProf
			if sc.Profile != "" {
				prof = sc.Profile
			}
			stack := sc.StackProfile
			if stack == "" {
				stack = "generic"
			}
			upstreamProf := sc.UpstreamProfile
			if upstreamProf == "" {
				upstreamProf = "direct"
			}
			return map[string]any{
				"name":             name,
				"hosts":            hostsForSite(name, hosts),
				"profile":          prof,
				"stack_profile":    stack,
				"upstream_profile": upstreamProf,
				"enforce":          sc.Scoring.Enforce,
				"upstream":         sc.Upstream,
				"mode":             sc.Mode,
				"decoy_mode":       sc.Deception.DecoyMode,
				"waf_safe_decoy":   sc.Deception.WAFSafeDecoy,
				"vertical_pack":    sc.Deception.VerticalPack,
				"bypass_prefixes":  sc.BypassPrefixes,
				"route_rules":      sc.RouteRules,
				"requests":         sum.Requests,
				"proxied":          sum.Proxied,
				"challenged":       sum.Challenged,
				"decoy_requests":   sum.DecoyRequests,
				"ai_agents":        sum.AIAgents,
				"honeytoken_uses":  sum.HoneytokenUses,
				"trapped":          sum.Trapped,
				"active_deceive":   sum.Levels["deceive"],
				"active_challenge": sum.Levels["challenge"],
				"levels":           sum.Levels,
			}
		}
		var out []map[string]any
		if d.sites != nil {
			for _, s := range d.sites() {
				out = append(out, buildSiteEntry(s.Name, s.Hosts, s.Profile, s.Store.Summary(), liveConfig(s.Store, s.Config)))
			}
		} else {
			sc := liveConfig(d.store, d.cfg)
			out = append(out, buildSiteEntry(sc.SiteName, nil, sc.Profile, d.store.Summary(), sc))
		}
		writeJSON(w, out)
	case path == "/api/v1/stream":
		d.handleSSE(w, r)
	case path == "/api/v1/system/cockpit":
		d.handleSystemCockpit(w, r)
	case path == "/api/v1/forensics/actors":
		d.handleForensicActors(w, r, limit(80))
	case path == "/api/v1/forensics/graph":
		d.handleForensicGraph(w, r)
	case path == "/api/v1/forensics/bundle" || path == "/api/v1/forensics/export":
		d.handleForensicBundle(w, r, principal)
	case path == "/api/v1/forensics/search":
		d.handleForensicSearch(w, r)
	case path == "/api/v1/forensics/triage":
		d.handleForensicTriage(w, r, principal)
	case path == "/api/v1/forensics/estate":
		d.handleEstateOverview(w, r)
	case path == "/api/v1/forensics/estate/map":
		d.handleEstateMap(w, r)
	case path == "/api/v1/forensics/estate/map.svg":
		d.handleEstateAnimatedSVG(w, r)
	case path == "/api/v1/forensics/estate/runs":
		d.handleEstateNewRun(w, r, principal)
	case path == "/api/v1/forensics/estate/compare":
		d.handleEstateCompareRuns(w, r)
	case path == "/api/v1/forensics/estate/materialize":
		d.handleEstateMaterialize(w, r, principal)
	case path == "/api/v1/selftest/run":
		d.handleSelftestRun(w, r, principal)
	case path == "/api/v1/selftest/suspect":
		d.handleSelftestSuspect(w, r, principal)
	case path == "/api/v1/actions/tactical":
		d.handleTacticalAction(w, r, principal)
	case path == "/api/v1/allowlist":
		d.handleAllowlist(w, r, principal)
	case path == "/api/v1/actions/release" && r.Method == http.MethodPost:
		d.handleRelease(w, r, principal)
	case path == "/api/v1/actions/deceive" && r.Method == http.MethodPost:
		d.handleForceDeceive(w, r, principal)
	case path == "/api/v1/profiles":
		d.handleProfilesCatalog(w, r)
	case path == "/api/v1/policy/site":
		d.handleSitePolicy(w, r, principal)
	case path == "/api/v1/policy/preview":
		d.handlePolicyPreview(w, r)
	case path == "/api/v1/policy/profile" && r.Method == http.MethodPost:
		d.handlePolicyProfile(w, r, principal)
	case path == "/api/v1/policy/quiet-mode":
		d.handleQuietMode(w, r, principal)
	case path == "/api/v1/connectors/install":
		d.handleConnectorInstall(w, r)
	case path == "/api/v1/prompt-shield":
		d.handlePromptShieldRoot(w, r)
	case path == "/api/v1/prompt-shield/settings" && r.Method == http.MethodPut:
		d.handlePromptShieldSettings(w, r, principal)
	case path == "/api/v1/prompt-shield/rules" && r.Method == http.MethodPost:
		d.handlePromptShieldRulesCreate(w, r, principal)
	case strings.HasPrefix(path, "/api/v1/prompt-shield/rules/"):
		d.handlePromptShieldRuleItem(w, r, principal, strings.TrimPrefix(path, "/api/v1/prompt-shield/rules/"))
	case path == "/api/v1/prompt-shield/preview" && r.Method == http.MethodPost:
		d.handlePromptShieldPreview(w, r)
	case path == "/api/v1/prompt-shield/reset" && r.Method == http.MethodPost:
		d.handlePromptShieldReset(w, r, principal)
	case d.serveEnterpriseAPI(w, r, path, principal):
		return
	case path == "/api/v1/rbac/users":
		d.handleRBACUsers(w, r, principal)
	case path == "/api/v1/rbac/totp-preview" && r.Method == http.MethodPost:
		d.handleTOTPPreview(w, r, principal)
	case path == "/api/v1/rbac/password" && r.Method == http.MethodPost:
		d.handleOwnPassword(w, r, principal)
	case path == "/api/v1/rbac/apikeys":
		d.handleAPIKeys(w, r, principal)
	case path == "/api/v1/audit":
		writeJSON(w, d.auditLog(limit(200)))
	default:
		http.NotFound(w, r)
	}
}

func loginClientIP(r *http.Request) string {
	addr := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

func (d *Dashboard) handleLogin(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	clientIP := loginClientIP(r)
	if !d.auth.AllowLogin(clientIP, now) {
		w.Header().Set("Retry-After", strconv.Itoa(int(loginRateWindow.Seconds())))
		w.WriteHeader(http.StatusTooManyRequests)
		writeJSON(w, map[string]string{"error": "rate_limited", "message": "too many failed login attempts"})
		return
	}
	var body struct {
		Token    string `json:"token"`
		Username string `json:"username"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_json"})
		return
	}
	p, err := d.auth.AuthenticateCredentials(body.Token, body.Username, body.Password, body.TOTP)
	if err != nil {
		d.auth.RecordLoginFailure(clientIP, now)
		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, map[string]string{"error": "auth_failed", "message": err.Error()})
		return
	}
	sid, csrf, ttl := d.auth.CreateSession(p)
	p.CSRFToken = csrf
	d.setSessionCookie(w, r, sid, ttl)
	d.recordAudit(p, "login", "console", "authenticated session created")
	writeJSON(w, p)
}

func (d *Dashboard) setSessionCookie(w http.ResponseWriter, r *http.Request, sid string, ttl time.Duration) {
	cookiePath := "/"
	if pfx := d.currentAdminPrefix(); pfx != "" {
		cookiePath = pfx
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sid,
		Path:     cookiePath,
		HttpOnly: true,
		Secure:   isSecureRequest(r, d.cfg),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(ttl.Seconds()),
	})
}

func (d *Dashboard) handleBootstrapStatus(w http.ResponseWriter, r *http.Request) {
	needs := !d.auth.HasAnyUsers()
	_, authed, _ := d.auth.AuthenticateRequest(r)
	resp := map[string]any{
		"needs_setup":         needs,
		"requires_setup_code": d.auth.RequiresSetupCode(),
		"authenticated":       authed,
	}
	if needs && r.URL.Query().Get("gen_totp") == "1" {
		userHint := strings.TrimSpace(r.URL.Query().Get("username"))
		sec, uri := GenerateTOTPSecret(userHint)
		resp["totp_secret"] = sec
		resp["otpauth_uri"] = uri
	}
	writeJSON(w, resp)
}

func (d *Dashboard) handleBootstrapAdmin(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	clientIP := loginClientIP(r)
	if !d.auth.AllowLogin(clientIP, now) {
		w.WriteHeader(http.StatusTooManyRequests)
		writeJSON(w, map[string]string{"error": "rate_limited", "message": "too many setup attempts"})
		return
	}
	var body struct {
		SetupCode  string `json:"setup_code"`
		Username   string `json:"username"`
		Password   string `json:"password"`
		TOTPSecret string `json:"totp_secret"`
		TOTPCode   string `json:"totp_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_json"})
		return
	}
	p, err := d.auth.BootstrapFirstAdmin(body.SetupCode, body.Username, body.Password, body.TOTPSecret, body.TOTPCode)
	if err != nil {
		d.auth.RecordLoginFailure(clientIP, now)
		code := http.StatusBadRequest
		if strings.Contains(err.Error(), "already initialized") {
			code = http.StatusConflict
		}
		w.WriteHeader(code)
		writeJSON(w, map[string]string{"error": "bootstrap_failed", "message": err.Error()})
		return
	}
	sid, csrf, ttl := d.auth.CreateSession(p)
	p.CSRFToken = csrf
	d.setSessionCookie(w, r, sid, ttl)
	d.recordAudit(p, "bootstrap_admin", p.Username, "first-run super_admin created (otp="+strconv.FormatBool(strings.TrimSpace(body.TOTPSecret) != "")+")")
	writeJSON(w, p)
}

func (d *Dashboard) handleRBACUsers(w http.ResponseWriter, r *http.Request, p Principal) {
	if !p.CanAdmin() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "forbidden"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		users, keys := d.auth.ListUsers()
		writeJSON(w, map[string]any{"users": users, "api_keys": keys})
	case http.MethodPost:
		if p.Role != RoleSuperAdmin {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, map[string]string{"error": "forbidden", "message": "super_admin role required"})
			return
		}
		var body struct {
			Username   string `json:"username"`
			Password   string `json:"password"`
			Role       string `json:"role"`
			TenantID   string `json:"tenant_id"`
			TOTPMode   string `json:"totp_mode"`
			TOTPSecret string `json:"totp_secret"`
			TOTPCode   string `json:"totp_code"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_json"})
			return
		}
		rec, err := d.auth.UpsertUser(body.Username, body.Password, body.Role, body.TenantID, body.TOTPMode, body.TOTPSecret, body.TOTPCode, true)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "user_update_failed", "message": err.Error()})
			return
		}
		d.recordAudit(p, "rbac_user_upsert", rec.Username, "role="+rec.Role+" otp="+strconv.FormatBool(rec.TOTPEnabled))
		writeJSON(w, rec)
	case http.MethodDelete:
		if p.Role != RoleSuperAdmin {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, map[string]string{"error": "forbidden", "message": "super_admin role required"})
			return
		}
		target := r.URL.Query().Get("username")
		if err := d.auth.DeleteUser(p.Username, target); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "user_delete_failed", "message": err.Error()})
			return
		}
		d.recordAudit(p, "rbac_user_delete", target, "removed user")
		writeJSON(w, map[string]string{"status": "deleted", "username": target})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (d *Dashboard) handleTOTPPreview(w http.ResponseWriter, r *http.Request, p Principal) {
	var body struct {
		Username string `json:"username"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<10)).Decode(&body)
	target := strings.TrimSpace(body.Username)
	if target == "" {
		target = p.Username
	}
	sec, uri := GenerateTOTPSecret(target)
	writeJSON(w, map[string]string{"totp_secret": sec, "otpauth_uri": uri, "username": target})
}

func (d *Dashboard) handleOwnPassword(w http.ResponseWriter, r *http.Request, p Principal) {
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
		TOTPMode        string `json:"totp_mode"`
		TOTPSecret      string `json:"totp_secret"`
		TOTPCode        string `json:"totp_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_json"})
		return
	}
	rec, err := d.auth.ChangeOwnCredentials(p.Username, body.CurrentPassword, body.NewPassword, body.TOTPMode, body.TOTPSecret, body.TOTPCode)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "password_change_failed", "message": err.Error()})
		return
	}
	d.recordAudit(p, "self_credential_update", p.Username, "otp="+strconv.FormatBool(rec.TOTPEnabled))
	writeJSON(w, rec)
}

func (d *Dashboard) handleAPIKeys(w http.ResponseWriter, r *http.Request, p Principal) {
	if p.Role != RoleSuperAdmin {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "forbidden", "message": "super_admin role required"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		_, keys := d.auth.ListUsers()
		writeJSON(w, keys)
	case http.MethodPost:
		var body struct {
			Name     string   `json:"name"`
			Role     string   `json:"role"`
			TenantID string   `json:"tenant_id"`
			Scopes   []string `json:"scopes"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_json"})
			return
		}
		if body.Role == "" {
			body.Role = RoleAuditor
		}
		meta, rawSecret, err := d.auth.CreateScopedAPIKey(p.Username, body.Name, body.Role, body.TenantID, body.Scopes)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "apikey_create_failed", "message": err.Error()})
			return
		}
		d.recordAudit(p, "apikey_create", meta.Name, "prefix="+meta.Prefix+" role="+meta.Role+" scopes="+strings.Join(meta.Scopes, ","))
		writeJSON(w, map[string]any{"key": meta, "token": rawSecret})
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if err := d.auth.RevokeAPIKey(id); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "apikey_revoke_failed", "message": err.Error()})
			return
		}
		d.recordAudit(p, "apikey_revoke", id, "revoked")
		writeJSON(w, map[string]string{"status": "revoked", "id": id})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (d *Dashboard) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		d.auth.DestroySession(c.Value)
	}
	cookiePath := "/"
	if pfx := d.currentAdminPrefix(); pfx != "" {
		cookiePath = pfx
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: cookiePath, HttpOnly: true,
		Secure: isSecureRequest(r, d.cfg), SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
	writeJSON(w, map[string]string{"status": "logged_out"})
}

func (d *Dashboard) handleSessionDetail(w http.ResponseWriter, r *http.Request, id string) {
	store, _, cfg := d.pick(r)
	if cfg == nil {
		cfg = config.Default()
	}
	sess := store.ByID(id)
	if sess == nil {
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, map[string]string{"error": "session_not_found"})
		return
	}
	view := store.View(sess)

	sidSet := map[string]bool{id: true}
	ipSet := map[string]bool{}
	if view.IP != "" {
		ipSet[view.IP] = true
	}

	var g core.ForensicGraph
	hasGraph := false
	if view.ActorID != "" {
		if ag, ok := store.BuildForensicGraph(view.ActorID, lookupMITREForForensics); ok {
			g, hasGraph = ag, true
		}
		for _, it := range store.SnapshotForensicRoster(120) {
			if it.ID == view.ActorID {
				for _, ip := range it.IPs {
					if ip != "" {
						ipSet[ip] = true
					}
				}
				break
			}
		}
	}
	if !hasGraph {
		if sg, ok := store.BuildForensicGraph(id, lookupMITREForForensics); ok {
			g, hasGraph = sg, true
		}
	}
	if hasGraph {
		for _, sv := range g.Sessions {
			if sv.ID != "" {
				sidSet[sv.ID] = true
			}
			if sv.IP != "" {
				ipSet[sv.IP] = true
			}
		}
		for _, pv := range g.Pivots {
			if pv.FromSession != "" {
				sidSet[pv.FromSession] = true
			}
			if pv.ToSession != "" {
				sidSet[pv.ToSession] = true
			}
			if pv.FromIP != "" {
				ipSet[pv.FromIP] = true
			}
			if pv.ToIP != "" {
				ipSet[pv.ToIP] = true
			}
		}
	}

	allEvents := store.Events(500)
	timeline := make([]core.Event, 0, 32)
	for _, ev := range allEvents {
		if sidSet[ev.Session] || (ev.IP != "" && ipSet[ev.IP]) {
			timeline = append(timeline, ev)
		}
	}

	var graphVal any
	var ledgerSteps []core.ForensicLedgerStep
	if hasGraph {
		ensureForensicLedger(&g, timeline)
		ledgerSteps = g.Ledger
		graphVal = g
	}
	if ledgerSteps == nil {
		ledgerSteps = []core.ForensicLedgerStep{}
	}

	siteID := cfg.EffectiveSiteID()
	var triageVal any
	if tr, ok := d.lookupTriageRecord(siteID, view.ActorID, view.ID); ok {
		if view.TriageStatus == "" {
			view.TriageStatus = tr.Status
		}
		triageVal = tr
	}

	rawPointsSum := view.RawPointsSum
	if rawPointsSum == 0 && len(view.SignalPoints) > 0 {
		for _, pts := range view.SignalPoints {
			if pts > 0 {
				rawPointsSum += pts
			}
		}
		view.RawPointsSum = rawPointsSum
	}
	deceiveRemainSec := view.DeceiveRemainSec
	if deceiveRemainSec == 0 && view.Level == "deceive" && sess.IP != "" {
		trapped := store.TrappedIPs()
		if until, ok := trapped[sess.IP]; ok {
			if rem := int64(time.Until(until).Seconds()); rem > 0 {
				deceiveRemainSec = rem
				view.DeceiveRemainSec = rem
			}
		}
	}
	isSharedIP := view.IsSharedIP
	if !isSharedIP && sess.IP != "" && len(cfg.SharedIPCIDRs) > 0 {
		if parsedIP := net.ParseIP(sess.IP); parsedIP != nil {
			for _, rawCIDR := range cfg.SharedIPCIDRs {
				if _, ipNet, err := net.ParseCIDR(strings.TrimSpace(rawCIDR)); err == nil && ipNet != nil && ipNet.Contains(parsedIP) {
					isSharedIP = true
					view.IsSharedIP = true
					break
				}
			}
		}
	}
	hardIPLocked := view.HardIPLocked
	if !hardIPLocked && sess.IP != "" && view.HasHardSignal && !isSharedIP && !view.DynamicSharedIP && store.IsIPTrappedFast(sess.IP) {
		hardIPLocked = true
		view.HardIPLocked = true
	}
	chalAt := cfg.Scoring.ChallengeAt
	if chalAt <= 0 {
		chalAt = 30
	}
	decAt := cfg.Scoring.DeceiveAt
	if decAt <= 0 {
		decAt = 60
	}
	halfLifeMin := cfg.Scoring.HalfLifeMin
	if halfLifeMin <= 0 {
		halfLifeMin = 15
	}

	siblingIPs := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		siblingIPs = append(siblingIPs, ip)
	}
	sort.Strings(siblingIPs)

	siblingSessions := make([]string, 0, len(sidSet))
	for sid := range sidSet {
		siblingSessions = append(siblingSessions, sid)
	}
	sort.Strings(siblingSessions)

	writeJSON(w, map[string]any{
		"session":          view,
		"timeline":         timeline,
		"graph":            graphVal,
		"graph_ledger":     ledgerSteps,
		"sibling_ips":      siblingIPs,
		"sibling_sessions": siblingSessions,
		"triage":           triageVal,
		"verdict_explainer": map[string]any{
			"score":              view.Score,
			"level":              view.Level,
			"raw_points_sum":     rawPointsSum,
			"decayed_points":     max(0, rawPointsSum-view.Score),
			"deceive_remain_sec": deceiveRemainSec,
			"is_shared_ip":       isSharedIP,
			"dynamic_shared_ip":  view.DynamicSharedIP,
			"hard_ip_locked":     hardIPLocked,
			"has_hard_signal":    view.HasHardSignal,
			"challenge_at":       chalAt,
			"deceive_at":         decAt,
			"half_life_min":      halfLifeMin,
			"tactical_mode":      view.TacticalMode,
			"bandit_arm":         view.BanditArm,
			"ratchet_salt16":     view.RatchetSalt16,
		},
	})
}

func (d *Dashboard) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	store, _, _ := d.pick(r)
	ch := store.Subscribe()
	defer store.Unsubscribe(ch)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	fmt.Fprintf(w, "event: connected\ndata: {\"status\":\"live\"}\n\n")
	flusher.Flush()

	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			b, err := json.Marshal(ev)
			if err == nil {
				fmt.Fprintf(w, "event: telemetry\ndata: %s\n\n", b)
				flusher.Flush()
			}
		case <-ping.C:
			fmt.Fprintf(w, "event: ping\ndata: {\"ts\":%d}\n\n", time.Now().Unix())
			flusher.Flush()
		}
	}
}

func (d *Dashboard) handleRelease(w http.ResponseWriter, r *http.Request, p Principal) {
	if !p.CanWrite() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "forbidden_role"})
		return
	}
	var req struct {
		SessionID string `json:"session_id"`
		IP        string `json:"ip"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_json"})
		return
	}
	store, _, _ := d.pick(r)
	releasedIP := req.IP
	if req.SessionID != "" {
		if ip, ok := store.ReleaseSession(req.SessionID, p.Username); ok {
			releasedIP = ip
		}
	}
	if releasedIP != "" {
		store.UnmarkIP(releasedIP)
		if d.hub != nil {
			d.hub.ReleaseGlobalIP(releasedIP, p.Username)
		}
	}
	d.recordAudit(p, "release", firstNonEmpty(req.SessionID, releasedIP), "released ip="+releasedIP)
	writeJSON(w, map[string]any{"status": "released", "ip": releasedIP})
}

func (d *Dashboard) handleForceDeceive(w http.ResponseWriter, r *http.Request, p Principal) {
	if !p.CanWrite() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "forbidden_role"})
		return
	}
	var req struct {
		Target string `json:"target"` // session ID or IP
		TTLMin int    `json:"ttl_min"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil || req.Target == "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "target_required"})
		return
	}
	ttl := time.Duration(req.TTLMin) * time.Minute
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	store, _, _ := d.pick(r)
	ok := store.ForceDeceive(req.Target, p.Username, ttl)
	if d.hub != nil {
		d.hub.ForceDeceiveGlobalIP(req.Target, p.Username, ttl)
	}
	d.recordAudit(p, "force_deceive", req.Target, fmt.Sprintf("ttl=%s ok=%v", ttl, ok))
	writeJSON(w, map[string]any{"status": "deceived", "target": req.Target, "applied": ok})
}

func (d *Dashboard) handleAllowlist(w http.ResponseWriter, r *http.Request, p Principal) {
	store, _, cfg := d.pick(r)
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{
			"static":  cfg.AllowCIDRs,
			"dynamic": store.DynamicAllowlist(),
		})
	case http.MethodPost:
		if !p.CanWrite() {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, map[string]string{"error": "forbidden_role"})
			return
		}
		var req struct {
			CIDR          string `json:"cidr"`
			TTLMin        int    `json:"ttl_min"`
			Reason        string `json:"reason"`
			SessionID     string `json:"session_id,omitempty"`
			ActorID       string `json:"actor_id,omitempty"`
			AtomicRelease *bool  `json:"atomic_release,omitempty"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil || req.CIDR == "" {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "cidr_required"})
			return
		}
		ttl := time.Duration(req.TTLMin) * time.Minute
		if ttl <= 0 {
			ttl = 24 * time.Hour
		}
		if err := store.AllowIPTTL(req.CIDR, ttl, req.Reason, p.Username); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		atomicRelease := req.AtomicRelease == nil || *req.AtomicRelease
		releasedSessions := 0
		releasedIPMap := map[string]bool{}
		if atomicRelease {
			var pfx netip.Prefix
			hasPfx := false
			rawCIDR := strings.TrimSpace(req.CIDR)
			if parsedPfx, err := netip.ParsePrefix(rawCIDR); err == nil {
				pfx, hasPfx = parsedPfx, true
				if parsedPfx.IsSingleIP() {
					releasedIPMap[parsedPfx.Addr().String()] = true
				}
			} else if addr, err := netip.ParseAddr(rawCIDR); err == nil {
				bits := 128
				if addr.Is4() {
					bits = 32
				}
				pfx = netip.PrefixFrom(addr, bits)
				hasPfx = true
				releasedIPMap[addr.String()] = true
			}

			seenSID := map[string]bool{}
			releaseSID := func(sid string) {
				if sid == "" || seenSID[sid] {
					return
				}
				seenSID[sid] = true
				if ip, ok := store.ReleaseSession(sid, p.Username); ok {
					releasedSessions++
					if ip != "" {
						releasedIPMap[ip] = true
					}
				}
				_, ips := store.SetTacticalMode(sid, p.Username, core.TacticalNormal, 0)
				for _, ip := range ips {
					if ip != "" {
						releasedIPMap[ip] = true
					}
				}
			}

			if req.SessionID != "" {
				releaseSID(strings.TrimSpace(req.SessionID))
			}
			if req.ActorID != "" {
				aff, ips := store.SetTacticalMode(strings.TrimSpace(req.ActorID), p.Username, core.TacticalNormal, 0)
				if aff > releasedSessions {
					releasedSessions = aff
				}
				for _, ip := range ips {
					if ip != "" {
						releasedIPMap[ip] = true
					}
				}
			}
			for _, sv := range store.Sessions(500) {
				matchIP := false
				if hasPfx && sv.IP != "" {
					if addr, err := netip.ParseAddr(sv.IP); err == nil && pfx.Contains(addr) {
						matchIP = true
					}
				}
				matchActor := req.ActorID != "" && sv.ActorID == strings.TrimSpace(req.ActorID)
				if matchIP || matchActor {
					if sv.Level != "observe" || sv.Score > 0 || sv.TacticalMode != "" || sv.HasHardSignal {
						releaseSID(sv.ID)
					} else if sv.IP != "" {
						releasedIPMap[sv.IP] = true
					}
				}
			}
			for ip := range releasedIPMap {
				store.UnmarkIP(ip)
				_, _ = store.SetTacticalMode(ip, p.Username, core.TacticalNormal, 0)
				if d.hub != nil {
					d.hub.ReleaseGlobalIP(ip, p.Username)
				}
			}
		}
		releasedIPs := make([]string, 0, len(releasedIPMap))
		for ip := range releasedIPMap {
			releasedIPs = append(releasedIPs, ip)
		}
		sort.Strings(releasedIPs)
		d.recordAudit(p, "allowlist_add", req.CIDR, fmt.Sprintf("ttl=%s atomic_release=%v sessions=%d ips=%d reason=%s", ttl, atomicRelease, releasedSessions, len(releasedIPs), req.Reason))
		writeJSON(w, map[string]any{
			"status":            "added",
			"cidr":              req.CIDR,
			"atomic_release":    atomicRelease,
			"released_sessions": releasedSessions,
			"released_ips":      releasedIPs,
		})
	case http.MethodDelete:
		if !p.CanWrite() {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, map[string]string{"error": "forbidden_role"})
			return
		}
		cidr := r.URL.Query().Get("cidr")
		removed := store.RemoveAllowIP(cidr)
		d.recordAudit(p, "allowlist_remove", cidr, fmt.Sprintf("removed=%v", removed))
		writeJSON(w, map[string]any{"status": "removed", "cidr": cidr, "removed": removed})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (d *Dashboard) handlePolicyProfile(w http.ResponseWriter, r *http.Request, p Principal) {
	if !p.CanAdmin() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "admin_role_required"})
		return
	}
	var req struct {
		Profile string `json:"profile"`
		Enforce string `json:"enforce"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_json"})
		return
	}
	d.psMu.Lock()
	store, _, cur := d.pick(r)
	if cur == nil {
		cur = d.cfg
	}
	next := cloneConfig(cur)
	ov, _ := readPolicyOverrideFile(next.DataDir)
	if req.Profile != "" {
		if err := config.ApplyProfile(&next, req.Profile); err != nil {
			d.psMu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		// Preserve non-default stack/upstream posture constraints (e.g. nextjs-spa HTML bait disable).
		if next.StackProfile != "" && next.StackProfile != "generic" {
			if info, ok := config.GetStackProfileInfo(next.StackProfile); ok {
				if info.DisableHTMLBait {
					next.Traps.InjectLinks = false
					next.Traps.InjectComment = false
				}
				if info.DisableAssetCheck {
					next.Detection.AssetBehavior = false
				}
			}
		}
		if next.UpstreamProfile != "" && next.UpstreamProfile != "direct" {
			if info, ok := config.GetUpstreamProfileInfo(next.UpstreamProfile); ok && info.DisableAssetBehavior {
				next.Detection.AssetBehavior = false
			}
		}
		ov.Profile = next.Profile
	}
	if req.Enforce != "" {
		switch req.Enforce {
		case "full", "challenge_only", "log_only":
			next.Scoring.Enforce = req.Enforce
			ov.Enforce = req.Enforce
		default:
			d.psMu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_enforce"})
			return
		}
	}
	if err := savePolicyOverrideFile(next.DataDir, ov); err != nil {
		d.psMu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, map[string]string{"error": fmt.Errorf("%w: %v", errPolicyPersist, err).Error()})
		return
	}
	if store != nil {
		store.SetConfig(&next)
	}
	siteName := next.SiteName
	d.psMu.Unlock()
	d.notifyPolicyRefresh(siteName)
	d.recordAudit(p, "policy_update", siteName, fmt.Sprintf("profile=%s enforce=%s", next.Profile, next.Scoring.Enforce))
	writeJSON(w, map[string]any{"status": "updated", "profile": next.Profile, "enforce": next.Scoring.Enforce})
}

func (d *Dashboard) handleQuietMode(w http.ResponseWriter, r *http.Request, p Principal) {
	if r.Method == http.MethodGet {
		writeJSON(w, map[string]any{"quiet_mode": d.isQuietMode()})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !p.CanWrite() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "forbidden_role"})
		return
	}
	var req struct {
		QuietMode bool   `json:"quiet_mode"`
		Reason    string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_json"})
		return
	}
	d.psMu.Lock()
	if d.quietSet != nil {
		d.quietSet(req.QuietMode)
	}
	updatedStores := map[*core.Store]bool{}
	applyQuiet := func(st *core.Store) {
		if st == nil || updatedStores[st] {
			return
		}
		updatedStores[st] = true
		if cur := st.Config(); cur != nil {
			cp := cloneConfig(cur)
			cp.Deception.Escalation.QuietMode = req.QuietMode
			st.SetConfig(&cp)
		}
	}
	applyQuiet(d.store)
	if d.sites != nil {
		for _, s := range d.sites() {
			applyQuiet(s.Store)
		}
	}
	d.psMu.Unlock()
	d.recordAudit(p, "quiet_mode_toggle", "ring1_shield", fmt.Sprintf("quiet_mode=%v reason=%s", req.QuietMode, req.Reason))
	writeJSON(w, map[string]any{"quiet_mode": d.isQuietMode()})
}

func (d *Dashboard) handleConnectorInstall(w http.ResponseWriter, r *http.Request) {
	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "addon"
	}
	stack := r.URL.Query().Get("stack")
	if stack == "" {
		stack = "nginx"
	}
	profile := r.URL.Query().Get("profile")
	if _, ok := config.Profiles[profile]; !ok {
		profile = "monitor"
	}
	stackProfile := strings.TrimSpace(r.URL.Query().Get("stack_profile"))
	if _, ok := config.GetStackProfileInfo(stackProfile); !ok || stackProfile == "" {
		stackProfile = "generic"
	}
	upstreamProfile := strings.TrimSpace(r.URL.Query().Get("upstream_profile"))
	if _, ok := config.GetUpstreamProfileInfo(upstreamProfile); !ok || upstreamProfile == "" {
		upstreamProfile = "direct"
	}

	extraFlags := ""
	if stackProfile != "generic" {
		extraFlags += " -stack " + stackProfile
	}
	if upstreamProfile != "direct" {
		extraFlags += " -upstream-profile " + upstreamProfile
	}

	var cmd, note string
	if mode == "addon" {
		switch stack {
		case "iis":
			cmd = fmt.Sprintf(`mazetrix init -mode sidecar -profile %s%s -out C:\ProgramData\Mazetrix\sidecar.json && .\connectors\iis\Install-MazetrixIIS.ps1 -SiteName "Default Web Site" -SidecarUrl http://127.0.0.1:9081 -TimeoutMs 10`, profile, extraFlags)
			note = "Windows Server IIS (.NET 4.8+): Fail-Open <= 10ms, PassThrough custom errors, rollback via -Uninstall."
		case "apache":
			cmd = fmt.Sprintf(`sudo mazetrix init -mode sidecar -profile %s%s -out /etc/mazetrix/sidecar.json && sudo mazetrix attach -stack apache -target /etc/apache2/conf-available/mazetrix_addon.conf -sidecar 127.0.0.1:9081 -timeout-ms 10`, profile, extraFlags)
			note = "Apache mod_lua thin bouncer: SetEnv token parity, Fail-Open <= 10ms, instant rollback via `mazetrix detach`."
		case "envoy":
			cmd = fmt.Sprintf(`mazetrix init -mode sidecar -profile %s%s -out /etc/mazetrix/sidecar.json && kubectl apply -f connectors/envoy/envoy_ext_authz.yaml`, profile, extraFlags)
			note = "Envoy / Kubernetes ext_authz with failure_mode_allow: true, connector token on /__mt/ & WAF header forwarding."
		case "cloudflare":
			cmd = fmt.Sprintf(`mazetrix init -mode sidecar -profile %s%s -out /etc/mazetrix/sidecar.json && cd connectors/cloudflare && wrangler secret put MAZETRIX_SIDECAR_URL && wrangler secret put MAZETRIX_CONNECTOR_TOKEN && wrangler deploy`, profile, extraFlags)
			note = "Cloudflare Worker forwarding verified CF JA4 with 200ms Fail-Open timeout & direct /__mt/ pass-through."
		case "tomcat":
			cmd = fmt.Sprintf(`mazetrix init -mode sidecar -profile %s%s -out /etc/mazetrix/sidecar.json && mazetrix attach -stack tomcat -sidecar 127.0.0.1:9081 -dry-run`, profile, extraFlags)
			note = "Pure Java Servlet Filter (connectors/tomcat/MazetrixFilter.java) preserving ;jsessionid= with 15ms Fail-Open."
		case "traefik":
			cmd = fmt.Sprintf(`mazetrix init -mode sidecar -profile %s%s -out /etc/mazetrix/sidecar.json && mazetrix attach -stack traefik -sidecar 127.0.0.1:9081 -dry-run`, profile, extraFlags)
			note = "Traefik v2/v3 forwardAuth middleware + /__mt/ bypass (connectors/traefik/mazetrix_forwardauth.yaml)."
		default:
			cmd = fmt.Sprintf(`sudo mazetrix init -mode sidecar -profile %s%s -out /etc/mazetrix/sidecar.json && sudo mazetrix attach -stack nginx -target /etc/nginx/snippets/mazetrix_addon.conf -sidecar unix:/run/mazetrix/sidecar.sock -timeout-ms 10`, profile, extraFlags)
			if d.store != nil {
				if sl := d.store.Summary().SidecarLatency; sl.Count > 0 {
					note = fmt.Sprintf("Nginx / OpenResty Unix Socket connector (live p50=%.2fms RTT, Fail-Open <= 10ms, rollback via `mazetrix detach`).", sl.P50Ms)
					break
				}
			}
			note = "Nginx / OpenResty Unix Socket connector (Fail-Open <= 10ms, verify local RTT via `mazetrix doctor`, rollback via `mazetrix detach`)."
		}
	} else {
		cmd = fmt.Sprintf(`sudo mazetrix init -mode gateway -upstream http://10.0.0.5:8080 -profile %s%s -out /etc/mazetrix/gateway.json && sudo mazetrix doctor -config /etc/mazetrix/gateway.json && sudo mazetrix run -config /etc/mazetrix/gateway.json`, profile, extraFlags)
		note = "Standalone Edge Gateway: Native TLS SNI + full ClientHello JA4 + Ring 2/3 decoys + mTLS Hub."
	}
	writeJSON(w, map[string]any{
		"mode":             mode,
		"stack":            stack,
		"profile":          profile,
		"stack_profile":    stackProfile,
		"upstream_profile": upstreamProfile,
		"command":          cmd,
		"note":             note,
	})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}
