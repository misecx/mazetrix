// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

var rfc6265CookieNameRE = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+\-.^_` + "`" + `|~]{1,128}$`)

func hasControlByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return hasUnsafeControlOrBiDi(s)
}

// validateSafeRoutePrefix enforces a single leading '/', no '//', '\', '..',
// whitespace, '<'/'>', or control characters (preventing open redirects and header/HTML injection).
func validateSafeRoutePrefix(field, raw string) error {
	if raw == "" || !strings.HasPrefix(raw, "/") {
		return fmt.Errorf("%s: must start with a single / and have a name", field)
	}
	if strings.HasPrefix(raw, "//") || strings.Contains(raw, "//") {
		return fmt.Errorf("%s: must not contain '//' (open redirect risk)", field)
	}
	if strings.ContainsAny(raw, `\<>`) {
		return fmt.Errorf("%s: must not contain backslash or angle brackets", field)
	}
	if hasControlByte(raw) {
		return fmt.Errorf("%s: must not contain control characters", field)
	}
	for _, r := range raw {
		if unicode.IsSpace(r) {
			return fmt.Errorf("%s: must not contain whitespace", field)
		}
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return fmt.Errorf("%s: must not contain '..' path traversal", field)
		}
	}
	if len(strings.TrimRight(raw, "/")) < 2 {
		return fmt.Errorf("%s: must start with a single / and have a name", field)
	}
	return nil
}

// ValidatePersona validates Deception.Persona header, cookie, and form-field values
// against CRLF/control-char injection, HTML tag injection, and invalid RFC 6265 cookie names.
func ValidatePersona(p PersonaConfig) error {
	allFields := []struct {
		name string
		val  string
	}{
		{"deception.persona.server", p.Server},
		{"deception.persona.x_powered_by", p.XPoweredBy},
		{"deception.persona.session_cookie_name", p.SessionCookieName},
		{"deception.persona.login_user_field", p.LoginUserField},
		{"deception.persona.login_pass_field", p.LoginPassField},
		{"deception.persona.stack_name", p.StackName},
	}
	for _, f := range allFields {
		if f.val == "" {
			continue
		}
		if hasControlByte(f.val) {
			return fmt.Errorf("%s: must not contain CR/LF or control characters", f.name)
		}
	}
	for _, f := range []struct {
		name string
		val  string
	}{
		{"deception.persona.stack_name", p.StackName},
		{"deception.persona.login_user_field", p.LoginUserField},
		{"deception.persona.login_pass_field", p.LoginPassField},
	} {
		if strings.ContainsAny(f.val, "<>") {
			return fmt.Errorf("%s: must not contain HTML angle brackets (< or >)", f.name)
		}
	}
	if p.SessionCookieName != "" && !rfc6265CookieNameRE.MatchString(p.SessionCookieName) {
		return fmt.Errorf("deception.persona.session_cookie_name: %q is not a valid RFC 6265 cookie name token", p.SessionCookieName)
	}
	switch strings.ToLower(strings.TrimSpace(p.DBEngine)) {
	case "", "mysql", "postgres", "mssql", "oracle":
	default:
		return fmt.Errorf("deception.persona.db_engine: want mysql, postgres, mssql or oracle, got %q", p.DBEngine)
	}
	return nil
}

func deriveAutoInternalPrefix(secret string) string {
	sum := sha256.Sum256([]byte("mz-internal-prefix|" + secret))
	return "/_r" + hex.EncodeToString(sum[:3])
}

func deriveAutoAdminBase(secret string) string {
	sum := sha256.Sum256([]byte("mz-admin-base|" + secret))
	return "/_ops-" + hex.EncodeToString(sum[:3])
}

func deriveAutoEstatePrefix(secret string) string {
	sum := sha256.Sum256([]byte("mz-estate-prefix|" + secret))
	return "/_gw-" + hex.EncodeToString(sum[:3])
}

// Site is one protected website when a gateway or sidecar serves several.
type Site struct {
	Name            string          `json:"name"`
	Hosts           []string        `json:"hosts"`
	Upstream        string          `json:"upstream"`
	Profile         string          `json:"profile,omitempty"`
	StackProfile    string          `json:"stack_profile,omitempty"`
	UpstreamProfile string          `json:"upstream_profile,omitempty"`
	Overrides       json.RawMessage `json:"overrides,omitempty"`
}

// Detection switches the detectors on and off and tunes their points.
type Detection struct {
	TLSFingerprint            bool                  `json:"tls_fingerprint"`
	TLSFingerprintHeader      string                `json:"tls_fingerprint_header"`
	TrustConnectorJA4         bool                  `json:"trust_connector_ja4,omitempty"`
	HeaderConsistency         bool                  `json:"header_consistency"`
	IgnoreMissingHeaders      []string              `json:"ignore_missing_headers,omitempty"`
	ExtraPasswordFields       []string              `json:"extra_password_fields,omitempty"`
	VerifyGoodBots            bool                  `json:"verify_good_bots"`
	GoodBotDNSTimeoutMs       int                   `json:"good_bot_dns_timeout_ms"`
	GoodBotNoRDNS             []string              `json:"good_bot_no_rdns,omitempty"`
	AssetBehavior             bool                  `json:"asset_behavior"`
	AssetMinPages             int                   `json:"asset_min_pages"`
	SensorJS                  bool                  `json:"sensor_js"`
	UARotation                int                   `json:"ua_rotation"`
	IPRateMultiplier          int                   `json:"ip_rate_multiplier,omitempty"`
	AllowGraphQLIntrospection bool                  `json:"allow_graphql_introspection,omitempty"`
	SanctionedAudit           SanctionedAuditConfig `json:"sanctioned_audit,omitempty"`
	WebBotAuth                WebBotAuth            `json:"web_bot_auth"`
	Points                    map[string]int        `json:"points,omitempty"`
}

// WebBotAuth configures signed agent verification (RFC 9421).
type WebBotAuth struct {
	Enabled bool              `json:"enabled"`
	Keys    map[string]string `json:"keys,omitempty"`
	// Policy for verified agents: "allow", "observe", or "score".
	Policy string `json:"policy"`
}

// PolymorphicDeception controls anti-fingerprinting & anti-AI-filtering behaviors.
type PolymorphicDeception struct {
	RotateCanaryHeader bool  `json:"rotate_canary_header,omitempty"`
	RotatePeriodDays   int   `json:"rotate_period_days,omitempty"`
	EpochHours         int   `json:"epoch_hours,omitempty"`
	AutoRatchetSwarm   *bool `json:"auto_ratchet_swarm,omitempty"`
	TimingJitterPct    int   `json:"timing_jitter_pct,omitempty"`
	StealthSteering    bool  `json:"stealth_steering,omitempty"`
}

// EffectiveEpochHours returns the polymorphic world-seed rotation period in hours (default 12h).
func (p PolymorphicDeception) EffectiveEpochHours() int {
	if p.EpochHours > 0 {
		return p.EpochHours
	}
	return 12
}

// EffectiveAutoRatchetSwarm reports whether multi-IP swarm confirmation auto-ratchets the site epoch.
func (p PolymorphicDeception) EffectiveAutoRatchetSwarm() bool {
	return p.AutoRatchetSwarm == nil || *p.AutoRatchetSwarm
}

// EscalationPolicy controls per-attacker engagement budgets, natural cool-down,
// retaliation/swarm circuit breaking, distributed slow-probe detection, and EDL guards.
type EscalationPolicy struct {
	MaxEngageMin              int    `json:"max_engage_min,omitempty"`
	MaxDecoyMBPerIP           int    `json:"max_decoy_mb_per_ip,omitempty"`
	MaxMazePagesPerIP         int    `json:"max_maze_pages_per_ip,omitempty"`
	CoolDownAction            string `json:"cool_down_action,omitempty"` // 503_maint | 403_locked | 429_drop
	TarpitShedPct             int    `json:"tarpit_shed_pct,omitempty"`
	SwarmSubnetThreshold      int    `json:"swarm_subnet_threshold,omitempty"`
	RetaliationSpikeMult      int    `json:"retaliation_spike_mult,omitempty"`
	DistributedSprayWindowMin int    `json:"distributed_spray_window_min,omitempty"`
	DistributedSprayMinIPs    int    `json:"distributed_spray_min_ips,omitempty"`
	EDLMaxNewPerMin           int    `json:"edl_max_new_per_min,omitempty"`
	AutoEDLEscalate           bool   `json:"auto_edl_escalate,omitempty"`
	QuietMode                 bool   `json:"quiet_mode,omitempty"`
}

// HoneyVuln configures WS2 high-fidelity protocol canary and bounded deterministic SQLi decoy endpoints.
type HoneyVuln struct {
	Enabled        bool   `json:"enabled,omitempty"`
	ProtocolCanary bool   `json:"protocol_canary,omitempty"`
	MaxSleepSec    int    `json:"max_sleep_sec,omitempty"`
	Engine         string `json:"engine,omitempty"` // mysql | postgres | mssql | oracle
}

// EstateConfig configures the 16-Service Virtual Corporate Estate (65,536+ hosts,
// Dual-Topology Zero-DNS Path Multiplexing + Wildcard Subdomain Honeynet, 8 <5us
// Cognitive/Crypto Puzzle Chains, Stateful Causal Write-Back Ring, and Adaptive WAL).
type EstateConfig struct {
	Enabled         *bool  `json:"enabled,omitempty"`
	PathPrefix      string `json:"path_prefix,omitempty"`       // "" -> "/_gw", "auto" -> secret-derived
	WildcardDomain  string `json:"wildcard_domain,omitempty"`   // optional "*.domain" honeynet domain
	CompactGroup    *bool  `json:"compact_group,omitempty"`     // default true: multi-subsidiary corporate topology + 65,536+ host inventory
	Profile         string `json:"profile,omitempty"`           // "" auto-maps from VerticalPack; or banking|government|maritime|freight|payments|healthcare|ecommerce|ai-saas
	AdaptiveMode    string `json:"adaptive_mode,omitempty"`     // "auto" (default), "suggest" (monitor), "off"
	WriteBack       *bool  `json:"write_back,omitempty"`        // default true: per-Operator Stateful Causal Write-Back Ring
	CrossRingPivots *bool  `json:"cross_ring_pivots,omitempty"` // default true: embed Ring-2 TCP / Ring-3 DNS canary leads in EE
	EpochDate       string `json:"epoch_date,omitempty"`        // optional "YYYY-MM-DD" fixed anchor; "" uses rolling fresh <24h anchor
	ASNFile         string `json:"asn_file,omitempty"`          // optional offline ip2asn TSV / .tsv.gz path (0 outbound sockets)
}

// EffectiveEnabled reports whether the 16-service Virtual Corporate Estate is active (default true).
func (e EstateConfig) EffectiveEnabled() bool {
	return e.Enabled == nil || *e.Enabled
}

// EffectiveCompactGroup reports whether subsidiary corporate cluster hostnames are active alongside the 65,536+ host inventory (default true).
func (e EstateConfig) EffectiveCompactGroup() bool {
	return e.CompactGroup == nil || *e.CompactGroup
}

// EffectiveWriteBack reports whether per-Operator Stateful Causal Write-Back (POST/PUT/PATCH/DELETE -> GET) is active (default true).
func (e EstateConfig) EffectiveWriteBack() bool {
	return e.WriteBack == nil || *e.WriteBack
}

// EffectiveCrossRingPivots reports whether Ring-1 Estate artifacts weave Ring-2 TCP and Ring-3 DNS canary leads when supported (default true).
func (e EstateConfig) EffectiveCrossRingPivots() bool {
	return e.CrossRingPivots == nil || *e.CrossRingPivots
}

// EffectiveAdaptiveMode resolves AdaptiveMode ("auto" | "suggest" | "off").
func (e EstateConfig) EffectiveAdaptiveMode(postureProfile string) string {
	switch strings.ToLower(strings.TrimSpace(e.AdaptiveMode)) {
	case "auto":
		return "auto"
	case "suggest":
		return "suggest"
	case "off":
		return "off"
	}
	if strings.EqualFold(strings.TrimSpace(postureProfile), "monitor") {
		return "suggest"
	}
	return "auto"
}

// PersonaConfig defines stack-authentic headers, cookies, login fields, and DB engine for decoys.
type PersonaConfig struct {
	Server            string `json:"server,omitempty"`
	XPoweredBy        string `json:"x_powered_by,omitempty"`
	SessionCookieName string `json:"session_cookie_name,omitempty"`
	DBEngine          string `json:"db_engine,omitempty"` // mysql | postgres | mssql | oracle
	LoginUserField    string `json:"login_user_field,omitempty"`
	LoginPassField    string `json:"login_pass_field,omitempty"`
	StackName         string `json:"stack_name,omitempty"`
	CDNCacheControl   bool   `json:"cdn_cache_control,omitempty"`
}

// Deception configures mimicry, decoy personas, vertical packs, anti-filtering, and escalation control.
type Deception struct {
	MimicSite       bool   `json:"mimic_site"`
	MimicPath       string `json:"mimic_path"`
	AgentBait       bool   `json:"agent_bait"`
	RotateTraps     bool   `json:"rotate_traps"`
	AgentBackoff    bool   `json:"agent_backoff"`
	UnknownHost     string `json:"unknown_host"`
	ChallengeStatus string `json:"challenge_status"`
	// PoWChallengeStatus optionally overrides the HTTP status code used for PoW challenge pages
	// (0 defaults to 403; allowed values: 0, 403, 429, 202) to avoid upstream custom-403 interception.
	PoWChallengeStatus int `json:"pow_challenge_status,omitempty"`
	// WAFSafeDecoy avoids OWASP CRS 950-959 / F5 DataGuard / Imperva DLP trigger strings in decoy bodies
	// and avoids HTTP 500 decoy responses while retaining verifiable honeytokens.
	WAFSafeDecoy bool `json:"waf_safe_decoy,omitempty"`
	// AdminBase configures the root path of the fake admin console ("" -> "/admin-staging", "auto" -> secret-derived).
	AdminBase string `json:"admin_base,omitempty"`
	// Persona sets stack-authentic decoy headers, cookies, login form fields, and SQL dialect.
	Persona PersonaConfig `json:"persona,omitempty"`
	// Domain and ServiceAccount customize synthetic decoy identity (no hardcoded corp.example / svc-deploy).
	Domain         string `json:"domain,omitempty"`
	ServiceAccount string `json:"service_account,omitempty"`
	// BrandName appears on the white-label PoW verification card (never vendor name).
	BrandName string `json:"brand_name,omitempty"`
	// InternalPrefix allows randomizing ("auto") or changing "/__mt" per deployment.
	InternalPrefix string `json:"internal_prefix,omitempty"`
	// VerticalPack selects pre-generated domain vocabulary: default, banking, government, ecommerce, enterprise, maritime.
	VerticalPack string `json:"vertical_pack,omitempty"`
	// DecoyMode: "intercept" (default for classic traps) or "fallback_404" (only serve decoy on common CMS paths if upstream returns 404).
	DecoyMode string `json:"decoy_mode,omitempty"`
	// BaitIntensity calibrates lure conspicuousness per ring: "subtle" (Ring 1), "standard" (Ring 2), "high" (Ring 3).
	BaitIntensity string               `json:"bait_intensity,omitempty"`
	Polymorphic   PolymorphicDeception `json:"polymorphic,omitempty"`
	Escalation    EscalationPolicy     `json:"escalation,omitempty"`
	HoneyVuln     HoneyVuln            `json:"honey_vuln,omitempty"`
	Estate        EstateConfig         `json:"estate,omitempty"`
}

// Perf tunes the pass-through path.
type Perf struct {
	InjectCompressed string `json:"inject_compressed"`
	MaxIdlePerHost   int    `json:"max_idle_per_host"`
	EventQueue       int    `json:"event_queue"`
}

func defaultDetection() Detection {
	return Detection{
		TLSFingerprint: true, HeaderConsistency: true, VerifyGoodBots: true, GoodBotDNSTimeoutMs: 1500,
		AssetBehavior: true, AssetMinPages: 6, SensorJS: false, UARotation: 5,
		IPRateMultiplier: 2,
		WebBotAuth:       WebBotAuth{Enabled: true, Policy: "allow"},
	}
}

func defaultDeception() Deception {
	return Deception{
		MimicSite: true, MimicPath: "/", AgentBait: true, RotateTraps: true, AgentBackoff: true,
		UnknownHost: "first_site", ChallengeStatus: "forward",
		Domain: "internal.local", ServiceAccount: "svc-ops",
		InternalPrefix: "/__mt", VerticalPack: "default", DecoyMode: "intercept",
		BaitIntensity: "subtle",
		Polymorphic: PolymorphicDeception{
			RotateCanaryHeader: false,
			RotatePeriodDays:   7,
			EpochHours:         12,
			TimingJitterPct:    35,
			StealthSteering:    true,
		},
		Escalation: EscalationPolicy{
			MaxEngageMin:              20,
			MaxDecoyMBPerIP:           15,
			MaxMazePagesPerIP:         40,
			CoolDownAction:            "503_maint",
			TarpitShedPct:             70,
			SwarmSubnetThreshold:      8,
			RetaliationSpikeMult:      5,
			DistributedSprayWindowMin: 60,
			DistributedSprayMinIPs:    5,
			EDLMaxNewPerMin:           60,
			AutoEDLEscalate:           true,
			QuietMode:                 false,
		},
		HoneyVuln: HoneyVuln{
			Enabled:        true,
			ProtocolCanary: true,
			MaxSleepSec:    5,
			Engine:         "mysql",
		},
		Estate: EstateConfig{
			PathPrefix:   "/_gw",
			AdaptiveMode: "auto",
		},
	}
}

func defaultPerf() Perf {
	return Perf{InjectCompressed: "own", MaxIdlePerHost: 256, EventQueue: 65536}
}

// Profiles lists the built-in profiles with a one-line description.
var Profiles = map[string]string{
	"monitor":   "Score and log only. Every request (including real CMS/admin paths) reaches the real site without interception or delay. Recommended for initial rollout.",
	"balanced":  "Default. Challenge at 30, deceive at 60, tarpit on, declared AI crawlers observed.",
	"strict":    "Lower thresholds, JavaScript sensor on, declared AI crawlers must pass a proof of work, unknown Host goes to decoys.",
	"paranoid":  "Lowest thresholds, every automation signal weighs more, declared AI crawlers deceived, longer tarpit.",
	"api":       "For JSON APIs and mobile backends: no HTML bait, no proof of work (clients cannot solve it), challenge answers 429.",
	"ai-shield": "For publishers: declared and undeclared AI crawlers are led into the endless maze, steering asks them to stop.",
}

// ProfileNames returns the profile names in a stable order.
func ProfileNames() []string {
	out := make([]string, 0, len(Profiles))
	for k := range Profiles {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func clonePromptRules(in []PromptRule) []PromptRule {
	if len(in) == 0 {
		return nil
	}
	out := make([]PromptRule, len(in))
	for i, r := range in {
		if len(r.Targets) > 0 {
			tCopy := make([]string, len(r.Targets))
			copy(tCopy, r.Targets)
			r.Targets = tCopy
		}
		out[i] = r
	}
	return out
}

// ApplyProfile changes c to the named preset, resetting profile-owned fields from
// the Default() baseline while preserving user-owned settings (Secret, Upstream,
// Sites, DataDir, Admin, Control, PromptShield.Rules/Initialized, etc.) and
// deep-cloning mutable maps/slices so callers never alias live config state.
func ApplyProfile(c *Config, name string) error {
	if name == "" {
		name = "balanced"
	}
	if _, ok := Profiles[name]; !ok {
		return fmt.Errorf("profile %q: want one of %s", name, strings.Join(ProfileNames(), ", "))
	}
	def := Default()
	c.Profile = name

	// Reset profile-owned fields to Default() baseline so switching profiles never leaves sticky fields.
	c.Scoring.Enforce = def.Scoring.Enforce
	c.Scoring.ChallengeAt = def.Scoring.ChallengeAt
	c.Scoring.DeceiveAt = def.Scoring.DeceiveAt
	c.Scoring.HalfLifeMin = def.Scoring.HalfLifeMin
	c.Scoring.AICrawlerPolicy = def.Scoring.AICrawlerPolicy

	c.Traps.InjectLinks = def.Traps.InjectLinks
	c.Traps.InjectComment = def.Traps.InjectComment
	c.Traps.RobotsTrap = def.Traps.RobotsTrap

	c.Tarpit.Enabled = def.Tarpit.Enabled
	c.Tarpit.FirstByteMs = def.Tarpit.FirstByteMs
	c.Tarpit.MaxHoldSec = def.Tarpit.MaxHoldSec

	c.PoW.Enabled = def.PoW.Enabled

	c.Detection.SensorJS = def.Detection.SensorJS
	c.Detection.AssetBehavior = def.Detection.AssetBehavior
	c.Detection.AssetMinPages = def.Detection.AssetMinPages
	c.Detection.HeaderConsistency = def.Detection.HeaderConsistency
	c.Detection.UARotation = def.Detection.UARotation
	// Allocate a fresh map so live Detection.Points is never mutated in place or aliased.
	c.Detection.Points = map[string]int{}

	c.Deception.MimicSite = def.Deception.MimicSite
	c.Deception.AgentBackoff = def.Deception.AgentBackoff
	c.Deception.UnknownHost = def.Deception.UnknownHost
	c.Deception.ChallengeStatus = def.Deception.ChallengeStatus
	c.Deception.Polymorphic.StealthSteering = def.Deception.Polymorphic.StealthSteering
	c.Deception.Polymorphic.EpochHours = def.Deception.Polymorphic.EpochHours
	c.Deception.HoneyVuln.Enabled = def.Deception.HoneyVuln.Enabled
	c.Deception.HoneyVuln.ProtocolCanary = def.Deception.HoneyVuln.ProtocolCanary
	c.Deception.Estate.AdaptiveMode = def.Deception.Estate.AdaptiveMode

	c.Steering.Mode = def.Steering.Mode
	c.Steering.PromptShield.Enabled = def.Steering.PromptShield.Enabled
	c.Steering.PromptShield.Rules = clonePromptRules(c.Steering.PromptShield.Rules)

	pts := func(kv ...any) {
		if c.Detection.Points == nil {
			c.Detection.Points = map[string]int{}
		}
		for i := 0; i+1 < len(kv); i += 2 {
			c.Detection.Points[kv[i].(string)] = kv[i+1].(int)
		}
	}
	switch name {
	case "balanced":
	case "monitor":
		c.Scoring.Enforce = "log_only"
		c.Tarpit.Enabled = false
		c.PoW.Enabled = false
		c.Deception.AgentBackoff = false
		c.Deception.HoneyVuln.Enabled = false
		c.Deception.HoneyVuln.ProtocolCanary = false
		c.Deception.Estate.AdaptiveMode = "suggest"
	case "strict":
		c.Scoring.ChallengeAt, c.Scoring.DeceiveAt = 25, 50
		c.Scoring.AICrawlerPolicy = "challenge"
		c.Detection.SensorJS = true
		c.Detection.AssetMinPages = 4
		c.Deception.UnknownHost = "decoy"
		c.Deception.Polymorphic.EpochHours = 6
		pts("library_ua", 20, "header_mismatch", 30, "tls_ua_mismatch", 45, "fake_good_bot", 60)
	case "paranoid":
		c.Scoring.ChallengeAt, c.Scoring.DeceiveAt = 20, 40
		c.Scoring.AICrawlerPolicy = "deceive"
		c.Scoring.HalfLifeMin = 120
		c.Detection.SensorJS = true
		c.Detection.AssetMinPages = 3
		c.Detection.UARotation = 3
		c.Deception.UnknownHost = "decoy"
		c.Deception.Polymorphic.EpochHours = 6
		c.Tarpit.FirstByteMs, c.Tarpit.MaxHoldSec = 3000, 30
		pts("library_ua", 30, "header_mismatch", 40, "tls_ua_mismatch", 60, "fake_good_bot", 80, "no_assets", 30, "empty_ua", 40, "session_ip_fanout", 10)
	case "api":
		c.Traps.InjectLinks, c.Traps.InjectComment, c.Traps.RobotsTrap = false, false, false
		c.PoW.Enabled = false
		c.Detection.SensorJS = false
		c.Detection.AssetBehavior = false
		c.Detection.HeaderConsistency = false
		c.Deception.MimicSite = false
		c.Deception.ChallengeStatus = "429"
		pts("library_ua", 0, "no_accept_language", 0)
	case "ai-shield":
		c.Scoring.AICrawlerPolicy = "deceive"
		c.Steering.Mode = "stop"
		c.Steering.PromptShield.Enabled = true
		if !c.Steering.PromptShield.Initialized && len(c.Steering.PromptShield.Rules) == 0 {
			c.Steering.PromptShield.Rules = DefaultPromptRules()
			c.Steering.PromptShield.Initialized = true
		}
		c.Deception.Polymorphic.StealthSteering = false
		c.Deception.Polymorphic.EpochHours = 6
		c.Detection.SensorJS = true
		pts("library_ua", 25)
	}
	return nil
}

// EffectiveSiteID returns a stable site identifier for per-site world-seed isolation.
func (c *Config) EffectiveSiteID() string {
	if s := strings.TrimSpace(c.SiteName); s != "" {
		return s
	}
	if d := strings.TrimSpace(c.Deception.Domain); d != "" {
		return d
	}
	return "default"
}

// GlobalEpochAt computes the site-wide polymorphic epoch ID at time now plus any atomic ratchet bump.
// Infrastructure topology seeds depend strictly on (Secret, SiteID, GlobalEpochID) and never on client IP/Cohort,
// eliminating 2-IP differential mutation oracles while rotating surfaces continuously across time.
func (c *Config) GlobalEpochAt(now time.Time, manualBump uint32) uint32 {
	hours := c.Deception.Polymorphic.EffectiveEpochHours()
	periodSec := int64(hours) * 3600
	if periodSec <= 0 {
		periodSec = 12 * 3600
	}
	sum := sha256.Sum256([]byte("mz-epoch-phase|" + c.Secret + "|" + c.EffectiveSiteID()))
	phase := int64(uint32(sum[0])<<24|uint32(sum[1])<<16|uint32(sum[2])<<8|uint32(sum[3])) % periodSec
	if now.IsZero() {
		now = time.Now()
	}
	unix := now.UTC().Unix()
	if unix < 0 {
		unix = 0
	}
	base := uint32((unix + phase) / periodSec)
	return base + manualBump
}

// EffectiveAdminBase returns the normalized fake admin console base path (default "/admin-staging").
func (c *Config) EffectiveAdminBase() string {
	raw := strings.TrimSpace(c.Deception.AdminBase)
	if raw == "" {
		return "/admin-staging"
	}
	if strings.EqualFold(raw, "auto") {
		return deriveAutoAdminBase(c.Secret)
	}
	p := strings.TrimRight(raw, "/")
	if err := validateSafeRoutePrefix("deception.admin_base", p); err != nil {
		return "/admin-staging"
	}
	return p
}

// EffectiveEstatePathPrefix returns the normalized Zero-DNS Estate gateway prefix (default "/_gw") with 0 heap allocations.
func (c *Config) EffectiveEstatePathPrefix() string {
	if c == nil {
		return "/_gw"
	}
	raw := c.Deception.Estate.PathPrefix
	if raw == "" || raw == "/_gw" {
		return "/_gw"
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "/_gw" {
		return "/_gw"
	}
	if len(raw) == 4 && (raw == "auto" || strings.EqualFold(raw, "auto")) {
		return deriveAutoEstatePrefix(c.Secret)
	}
	p := strings.TrimRight(raw, "/")
	if len(p) >= 2 && p[0] == '/' && p[1] != '/' && !strings.Contains(p, "//") && !strings.Contains(p, "..") && !strings.ContainsAny(p, "\\<> \t\r\n") && !hasControlByte(p) {
		return p
	}
	return "/_gw"
}

// EffectiveEstateWildcardDomain returns the normalized lowercase wildcard honeynet base domain (without leading "*."), or "".
func (c *Config) EffectiveEstateWildcardDomain() string {
	if c == nil {
		return ""
	}
	d := strings.ToLower(strings.TrimSpace(c.Deception.Estate.WildcardDomain))
	d = strings.TrimPrefix(d, "*.")
	d = strings.Trim(d, ".")
	return d
}

// EffectiveEstateProfile resolves the active corporate industry persona for the 16-service Estate.
func (c *Config) EffectiveEstateProfile() string {
	if c != nil {
		switch strings.ToLower(strings.TrimSpace(c.Deception.Estate.Profile)) {
		case "banking":
			return "banking"
		case "government", "gov":
			return "government"
		case "maritime":
			return "maritime"
		case "freight", "freight-logistics":
			return "freight"
		case "payments", "fintech", "fintech-payments":
			return "payments"
		case "healthcare":
			return "healthcare"
		case "ecommerce", "retail":
			return "ecommerce"
		case "ai-saas", "saas":
			return "ai-saas"
		}
		switch strings.ToLower(strings.TrimSpace(c.Deception.VerticalPack)) {
		case "banking":
			return "banking"
		case "government":
			return "government"
		case "maritime":
			return "maritime"
		case "ecommerce":
			return "ecommerce"
		case "enterprise":
			return "freight"
		}
	}
	return "ai-saas"
}

// EffectivePoWChallengeStatus returns the HTTP status code for PoW challenges (default 403).
func (c *Config) EffectivePoWChallengeStatus() int {
	switch c.Deception.PoWChallengeStatus {
	case 403, 429, 202:
		return c.Deception.PoWChallengeStatus
	default:
		return 403
	}
}

// EffectiveDBEngine returns the effective SQL dialect for decoys and HoneySQLi (mysql|postgres|mssql|oracle).
func (c *Config) EffectiveDBEngine() string {
	for _, v := range []string{c.Deception.Persona.DBEngine, c.Deception.HoneyVuln.Engine} {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "mysql", "postgres", "mssql", "oracle":
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return "mysql"
}

// ApplyOverlays applies Traps.ExtraDecoyPaths, Traps.ExcludeDecoyPaths, and Traps.ExcludeBypassPrefixes
// onto the effective DecoyPaths, Fallback404Paths, and BypassPrefixes.
func (c *Config) ApplyOverlays() {
	ci := c.Network.CaseInsensitivePath
	if len(c.Traps.ExtraDecoyPaths) > 0 {
		if c.Traps.DecoyPaths == nil {
			c.Traps.DecoyPaths = map[string]int{}
		}
		for k, v := range c.Traps.ExtraDecoyPaths {
			if k == "" {
				continue
			}
			c.Traps.DecoyPaths[k] = v
		}
	}
	if len(c.Traps.ExcludeDecoyPaths) > 0 {
		excl := make(map[string]bool, len(c.Traps.ExcludeDecoyPaths))
		for _, p := range c.Traps.ExcludeDecoyPaths {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if ci {
				excl[strings.ToLower(p)] = true
			} else {
				excl[p] = true
			}
		}
		for k := range c.Traps.DecoyPaths {
			key := k
			if ci {
				key = strings.ToLower(k)
			}
			if excl[key] {
				delete(c.Traps.DecoyPaths, k)
			}
		}
		for k := range c.Traps.Fallback404Paths {
			key := k
			if ci {
				key = strings.ToLower(k)
			}
			if excl[key] {
				delete(c.Traps.Fallback404Paths, k)
			}
		}
	}
	if len(c.Traps.ExcludeBypassPrefixes) > 0 && len(c.BypassPrefixes) > 0 {
		excl := make(map[string]bool, len(c.Traps.ExcludeBypassPrefixes))
		for _, p := range c.Traps.ExcludeBypassPrefixes {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if ci {
				excl[strings.ToLower(p)] = true
			} else {
				excl[p] = true
			}
		}
		kept := make([]string, 0, len(c.BypassPrefixes))
		for _, p := range c.BypassPrefixes {
			key := p
			if ci {
				key = strings.ToLower(p)
			}
			if !excl[key] {
				kept = append(kept, p)
			}
		}
		c.BypassPrefixes = kept
	}
}

func (c *Config) decodeWithProfile(raw []byte) error {
	var probe struct {
		Profile         string `json:"profile"`
		StackProfile    string `json:"stack_profile"`
		UpstreamProfile string `json:"upstream_profile"`
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &probe); err != nil {
			return err
		}
	}
	if err := ApplyProfile(c, probe.Profile); err != nil {
		return err
	}
	if err := ApplyStackProfile(c, probe.StackProfile); err != nil {
		return err
	}
	if err := ApplyUpstreamProfile(c, probe.UpstreamProfile); err != nil {
		return err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		c.ApplyOverlays()
		return nil
	}
	c.raw = raw
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return err
	}
	c.ApplyOverlays()
	return nil
}

func stripNestedKeys(obj map[string]json.RawMessage, parent string, keys []string) {
	raw, ok := obj[parent]
	if !ok || len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	var sub map[string]json.RawMessage
	if err := json.Unmarshal(raw, &sub); err != nil {
		return
	}
	for _, k := range keys {
		delete(sub, k)
	}
	if len(sub) == 0 {
		delete(obj, parent)
		return
	}
	if b, err := json.Marshal(sub); err == nil {
		obj[parent] = b
	}
}

func siteBase(raw []byte, stripPosture, stripStack, stripUpstream bool) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	for _, k := range []string{"sites", "profile", "stack_profile", "upstream_profile", "upstream", "data_dir"} {
		delete(m, k)
	}
	if stripPosture {
		stripNestedKeys(m, "scoring", []string{"enforce", "challenge_at", "deceive_at", "half_life_min", "ai_crawler_policy"})
		stripNestedKeys(m, "traps", []string{"inject_links", "inject_comment", "robots_trap"})
		stripNestedKeys(m, "tarpit", []string{"enabled", "first_byte_ms", "max_hold_sec"})
		stripNestedKeys(m, "pow", []string{"enabled"})
		stripNestedKeys(m, "detection", []string{"sensor_js", "asset_behavior", "asset_min_pages", "header_consistency", "ua_rotation"})
		stripNestedKeys(m, "deception", []string{"mimic_site", "agent_backoff", "unknown_host", "challenge_status", "honey_vuln"})
		stripNestedKeys(m, "steering", []string{"mode"})
	}
	if stripStack {
		delete(m, "route_rules")
		stripNestedKeys(m, "traps", []string{"decoy_paths", "fallback_404_paths"})
		stripNestedKeys(m, "deception", []string{"persona", "admin_base", "decoy_mode"})
		stripNestedKeys(m, "network", []string{"case_insensitive_path"})
		stripNestedKeys(m, "detection", []string{"extra_password_fields"})
	}
	if stripUpstream {
		stripNestedKeys(m, "network", []string{
			"client_ip_header", "client_ip_headers", "proto_headers",
			"strip_client_ip_port", "support_forwarded_header", "trust_origin_pull_tls",
			"upstream_timeout_sec", "bypass_healthchecks", "healthcheck_user_agents",
			"host_header", "prefix_header", "case_insensitive_path",
		})
		stripNestedKeys(m, "detection", []string{"tls_fingerprint_header", "trust_connector_ja4", "ignore_missing_headers", "asset_behavior"})
		stripNestedKeys(m, "deception", []string{"waf_safe_decoy", "pow_challenge_status"})
	}
	return json.Marshal(m)
}

func (c *Config) validateExtras() error {
	if c.StackProfile != "" {
		if _, ok := GetStackProfileInfo(c.StackProfile); !ok {
			return fmt.Errorf("stack_profile %q: want one of %s", c.StackProfile, strings.Join(StackProfileNames(), ", "))
		}
	}
	if c.UpstreamProfile != "" {
		if _, ok := GetUpstreamProfileInfo(c.UpstreamProfile); !ok {
			return fmt.Errorf("upstream_profile %q: want one of %s", c.UpstreamProfile, strings.Join(UpstreamProfileNames(), ", "))
		}
	}
	if c.Network.UpstreamTimeoutSec < 0 {
		return fmt.Errorf("network.upstream_timeout_sec: must be >= 0")
	}
	switch c.Perf.InjectCompressed {
	case "own", "skip":
	default:
		return fmt.Errorf("perf.inject_compressed: want own or skip")
	}
	switch c.Deception.UnknownHost {
	case "first_site", "decoy", "reject_421":
	default:
		return fmt.Errorf("deception.unknown_host: want first_site, decoy or reject_421")
	}
	if err := c.validateSanctionedAudit(); err != nil {
		return err
	}
	switch c.Deception.ChallengeStatus {
	case "forward", "429":
	default:
		return fmt.Errorf("deception.challenge_status: want forward or 429")
	}
	switch c.Deception.PoWChallengeStatus {
	case 0, 403, 429, 202:
	default:
		return fmt.Errorf("deception.pow_challenge_status: want 0, 403, 429 or 202, got %d", c.Deception.PoWChallengeStatus)
	}
	if ab := c.Deception.AdminBase; ab != "" {
		if strings.EqualFold(strings.TrimSpace(ab), "auto") {
			c.Deception.AdminBase = deriveAutoAdminBase(c.Secret)
		} else {
			if err := validateSafeRoutePrefix("deception.admin_base", ab); err != nil {
				return err
			}
			c.Deception.AdminBase = strings.TrimRight(ab, "/")
		}
	}
	c.Deception.Persona.DBEngine = strings.ToLower(strings.TrimSpace(c.Deception.Persona.DBEngine))
	if err := ValidatePersona(c.Deception.Persona); err != nil {
		return err
	}
	switch c.Deception.VerticalPack {
	case "", "default", "banking", "government", "ecommerce", "enterprise", "maritime":
		if c.Deception.VerticalPack == "" {
			c.Deception.VerticalPack = "default"
		}
	default:
		return fmt.Errorf("deception.vertical_pack: want default, banking, government, ecommerce, enterprise or maritime")
	}
	switch c.Deception.DecoyMode {
	case "", "intercept", "fallback_404":
		if c.Deception.DecoyMode == "" {
			c.Deception.DecoyMode = "intercept"
		}
	default:
		return fmt.Errorf("deception.decoy_mode: want intercept or fallback_404")
	}
	if c.Deception.Domain == "" {
		c.Deception.Domain = "internal.local"
	}
	if c.Deception.ServiceAccount == "" {
		c.Deception.ServiceAccount = "svc-ops"
	}
	if c.Deception.InternalPrefix == "" {
		c.Deception.InternalPrefix = "/__mt"
	} else if c.Deception.InternalPrefix == "auto" {
		// Derive deterministic per-installation internal prefix from secret (F03 / WS3).
		c.Deception.InternalPrefix = deriveAutoInternalPrefix(c.Secret)
	}
	if err := validateSafeRoutePrefix("deception.internal_prefix", c.Deception.InternalPrefix); err != nil {
		return err
	}
	c.Deception.InternalPrefix = strings.TrimRight(c.Deception.InternalPrefix, "/")
	if c.Deception.HoneyVuln.MaxSleepSec <= 0 {
		c.Deception.HoneyVuln.MaxSleepSec = 5
	}
	if c.Deception.HoneyVuln.MaxSleepSec > 5 {
		c.Deception.HoneyVuln.MaxSleepSec = 5
	}
	switch strings.ToLower(strings.TrimSpace(c.Deception.HoneyVuln.Engine)) {
	case "":
		c.Deception.HoneyVuln.Engine = "mysql"
	case "mysql", "postgres", "mssql", "oracle":
		c.Deception.HoneyVuln.Engine = strings.ToLower(strings.TrimSpace(c.Deception.HoneyVuln.Engine))
	default:
		return fmt.Errorf("deception.honey_vuln.engine: want mysql, postgres, mssql or oracle, got %q", c.Deception.HoneyVuln.Engine)
	}
	switch c.Detection.WebBotAuth.Policy {
	case "allow", "observe", "score":
	default:
		return fmt.Errorf("detection.web_bot_auth.policy: want allow, observe or score")
	}
	for id, k := range c.Detection.WebBotAuth.Keys {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(k, "="))
		if err != nil || len(b) != 32 {
			return fmt.Errorf("detection.web_bot_auth.keys[%s]: want a base64url Ed25519 public key (32 bytes)", id)
		}
	}
	if c.Deception.MimicPath == "" || !strings.HasPrefix(c.Deception.MimicPath, "/") {
		c.Deception.MimicPath = "/"
	}
	if c.Detection.AssetMinPages < 1 {
		c.Detection.AssetMinPages = 6
	}
	if c.Detection.IPRateMultiplier <= 0 {
		c.Detection.IPRateMultiplier = 2
	}
	if c.Perf.EventQueue < 64 {
		c.Perf.EventQueue = 64
	}
	if c.Perf.MaxIdlePerHost < 1 {
		c.Perf.MaxIdlePerHost = 256
	}
	seen := map[string]bool{}
	for i, s := range c.Sites {
		if s.Name == "" {
			return fmt.Errorf("sites[%d]: name is required", i)
		}
		if seen[s.Name] {
			return fmt.Errorf("sites: name %q used twice", s.Name)
		}
		seen[s.Name] = true
		if len(s.Hosts) == 0 || s.Upstream == "" {
			return fmt.Errorf("sites[%s]: hosts and upstream are required", s.Name)
		}
		if s.StackProfile != "" {
			if _, ok := GetStackProfileInfo(s.StackProfile); !ok {
				return fmt.Errorf("sites[%s]: stack_profile %q: want one of %s", s.Name, s.StackProfile, strings.Join(StackProfileNames(), ", "))
			}
		}
		if s.UpstreamProfile != "" {
			if _, ok := GetUpstreamProfileInfo(s.UpstreamProfile); !ok {
				return fmt.Errorf("sites[%s]: upstream_profile %q: want one of %s", s.Name, s.UpstreamProfile, strings.Join(UpstreamProfileNames(), ", "))
			}
		}
	}
	return nil
}

func isValidHTTPHeaderToken(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (c *Config) validateSanctionedAudit() error {
	sa := &c.Detection.SanctionedAudit
	if strings.TrimSpace(sa.HeaderName) == "" {
		sa.HeaderName = "X-Mazetrix-Audit-Token"
	} else {
		sa.HeaderName = strings.TrimSpace(sa.HeaderName)
		if !isValidHTTPHeaderToken(sa.HeaderName) {
			return fmt.Errorf("detection.sanctioned_audit.header_name: invalid HTTP header name %q", sa.HeaderName)
		}
	}
	if sa.MaxValidityHours == 0 {
		sa.MaxValidityHours = 8
	}
	if sa.MaxValidityHours < 1 || sa.MaxValidityHours > 24 {
		return fmt.Errorf("detection.sanctioned_audit.max_validity_hours: want 1..24, got %d", sa.MaxValidityHours)
	}
	for _, rawCIDR := range sa.AllowedCIDRs {
		s := strings.TrimSpace(rawCIDR)
		_, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			return fmt.Errorf("detection.sanctioned_audit.allowed_cidrs: invalid CIDR %q: %w", rawCIDR, err)
		}
		ones, _ := ipnet.Mask.Size()
		if ones == 0 {
			return fmt.Errorf("detection.sanctioned_audit.allowed_cidrs: wildcard CIDR %q (0.0.0.0/0 or ::/0) is forbidden", rawCIDR)
		}
	}
	if !sa.Enabled {
		return nil
	}
	if len(strings.TrimSpace(sa.HMACSecret)) < 32 {
		return fmt.Errorf("detection.sanctioned_audit.hmac_secret: must be at least 32 characters when enabled")
	}
	if len(sa.AllowedCIDRs) == 0 && !sa.RequireWebBotAuth {
		return fmt.Errorf("detection.sanctioned_audit: must configure non-wildcard allowed_cidrs or require_web_bot_auth=true when enabled")
	}
	if sa.RequireWebBotAuth && (!c.Detection.WebBotAuth.Enabled || len(c.Detection.WebBotAuth.Keys) == 0) {
		return fmt.Errorf("detection.sanctioned_audit: require_web_bot_auth=true requires detection.web_bot_auth.enabled=true with at least one Ed25519 key")
	}
	return nil
}

// Points returns the configured points for a signal, or def.
func (c *Config) Points(name string, def int) int {
	if v, ok := c.Detection.Points[name]; ok {
		return v
	}
	return def
}

// PreviewConfig builds an effective merged Config for any (posture, stack, upstream) combination
// for CLI inspection and Dashboard preview.
func PreviewConfig(posture, stack, upstream string) (*Config, error) {
	c := Default()
	if err := ApplyProfile(c, posture); err != nil {
		return nil, err
	}
	if err := ApplyStackProfile(c, stack); err != nil {
		return nil, err
	}
	if err := ApplyUpstreamProfile(c, upstream); err != nil {
		return nil, err
	}
	c.ApplyOverlays()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// BuildSites returns one complete configuration per protected site using strict merge order:
// Default() -> ApplyProfile(posture) -> ApplyStackProfile(stack) -> ApplyUpstreamProfile(upstream)
// -> non-clobbering root config -> Site.Overrides -> overlay exclusions.
func BuildSites(c *Config) ([]*Config, error) {
	if len(c.Sites) == 0 {
		c.SiteName = "default"
		c.ApplyOverlays()
		return []*Config{c}, nil
	}
	var out []*Config
	for _, s := range c.Sites {
		sc := Default()
		prof := s.Profile
		if prof == "" {
			prof = c.Profile
		}
		stack := s.StackProfile
		if stack == "" {
			stack = c.StackProfile
		}
		upstream := s.UpstreamProfile
		if upstream == "" {
			upstream = c.UpstreamProfile
		}
		if err := ApplyProfile(sc, prof); err != nil {
			return nil, fmt.Errorf("sites[%s]: %w", s.Name, err)
		}
		if err := ApplyStackProfile(sc, stack); err != nil {
			return nil, fmt.Errorf("sites[%s]: %w", s.Name, err)
		}
		if err := ApplyUpstreamProfile(sc, upstream); err != nil {
			return nil, fmt.Errorf("sites[%s]: %w", s.Name, err)
		}

		stripPosture := s.Profile != "" && s.Profile != c.Profile
		stripStack := s.StackProfile != "" && s.StackProfile != c.StackProfile
		stripUpstream := s.UpstreamProfile != "" && s.UpstreamProfile != c.UpstreamProfile
		base, err := siteBase(c.raw, stripPosture, stripStack, stripUpstream)
		if err != nil {
			return nil, err
		}
		if len(base) > 0 {
			if err := json.Unmarshal(base, sc); err != nil {
				return nil, fmt.Errorf("sites[%s]: %w", s.Name, err)
			}
		}

		// Copy shared process-level settings without clobbering per-site stack/upstream Network or BypassPrefixes.
		sc.Listen, sc.Secret, sc.LogMaxMB, sc.TLS = c.Listen, c.Secret, c.LogMaxMB, c.TLS
		sc.TrustedProxies, sc.AllowCIDRs, sc.AnonymizeIP = c.TrustedProxies, c.AllowCIDRs, c.AnonymizeIP
		sc.SharedIPCIDRs = c.SharedIPCIDRs
		sc.Internal.DNSResolverCIDRs = c.Internal.DNSResolverCIDRs
		sc.Storage, sc.Sidecar, sc.Control = c.Storage, c.Sidecar, c.Control
		sc.Admin, sc.TCP, sc.Cost, sc.Perf = c.Admin, c.TCP, c.Cost, c.Perf
		sc.Content.LLM = c.Content.LLM

		// Merge shared listener/TLS parts of Network; inherit root network headers only when site did not select its own upstream_profile.
		sc.Network.ProxyProtocolV2 = c.Network.ProxyProtocolV2
		sc.Network.UpstreamTLS = c.Network.UpstreamTLS
		sc.Network.SNICerts = c.Network.SNICerts
		if len(sc.Network.EdgeProxyCIDRs) == 0 && len(c.Network.EdgeProxyCIDRs) > 0 {
			sc.Network.EdgeProxyCIDRs = append([]string(nil), c.Network.EdgeProxyCIDRs...)
		}
		if !stripUpstream {
			if sc.Network.ClientIPHeader == "" {
				sc.Network.ClientIPHeader = c.Network.ClientIPHeader
			}
			if len(sc.Network.ClientIPHeaders) == 0 && len(c.Network.ClientIPHeaders) > 0 {
				sc.Network.ClientIPHeaders = append([]string(nil), c.Network.ClientIPHeaders...)
			}
			if len(sc.Network.ProtoHeaders) == 0 && len(c.Network.ProtoHeaders) > 0 {
				sc.Network.ProtoHeaders = append([]string(nil), c.Network.ProtoHeaders...)
			}
		}
		sc.BypassPrefixes = appendUniqueStrings(c.BypassPrefixes, sc.BypassPrefixes...)

		if c.DataDir != "" {
			sc.DataDir = filepath.Join(c.DataDir, s.Name)
		}
		sc.Upstream = s.Upstream
		if len(bytes.TrimSpace(s.Overrides)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(s.Overrides))
			dec.DisallowUnknownFields()
			if err := dec.Decode(sc); err != nil {
				return nil, fmt.Errorf("sites[%s].overrides: %w", s.Name, err)
			}
		}
		sc.ApplyOverlays()
		sc.Sites = nil
		sc.SiteName = s.Name
		sc.Steering.PromptShield.Rules = clonePromptRules(sc.Steering.PromptShield.Rules)
		if err := sc.Validate(); err != nil {
			return nil, fmt.Errorf("sites[%s]: %w", s.Name, err)
		}
		out = append(out, sc)
	}
	return out, nil
}
