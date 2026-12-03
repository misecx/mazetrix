// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/gateway"
	"github.com/misecx/mazetrix/internal/tarpit"
)

const policyOverridesFilename = "policy_overrides.json"

var errPolicyPersist = errors.New("persist policy overrides")

// SitePolicyOverride persists per-site 3-axis profile and deception/routing customizations
// atomically in <siteDataDir>/policy_overrides.json (mode 0600).
type SitePolicyOverride struct {
	Profile             string                `json:"profile,omitempty"`
	Enforce             string                `json:"enforce,omitempty"`
	StackProfile        string                `json:"stack_profile,omitempty"`
	UpstreamProfile     string                `json:"upstream_profile,omitempty"`
	DecoyMode           string                `json:"decoy_mode,omitempty"`
	WAFSafeDecoy        *bool                 `json:"waf_safe_decoy,omitempty"`
	CaseInsensitivePath *bool                 `json:"case_insensitive_path,omitempty"`
	TrustOriginPullTLS  *bool                 `json:"trust_origin_pull_tls,omitempty"`
	BypassHealthchecks  *bool                 `json:"bypass_healthchecks,omitempty"`
	ExtraDecoyPaths     map[string]int        `json:"extra_decoy_paths,omitempty"`
	ExcludeDecoyPaths   []string              `json:"exclude_decoy_paths,omitempty"`
	SafeRoutes          []config.RouteRule    `json:"safe_routes,omitempty"`
	Persona             *config.PersonaConfig `json:"persona,omitempty"`
}

func cloneRouteRules(in []config.RouteRule) []config.RouteRule {
	if in == nil {
		return nil
	}
	out := make([]config.RouteRule, len(in))
	for i, r := range in {
		r.Methods = cloneStringSlice(r.Methods)
		r.SkipPayloadClasses = cloneStringSlice(r.SkipPayloadClasses)
		out[i] = r
	}
	return out
}

func clonePersona(in *config.PersonaConfig) *config.PersonaConfig {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

func cloneBoolPtr(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

func cloneSitePolicyOverride(in SitePolicyOverride) SitePolicyOverride {
	out := in
	out.WAFSafeDecoy = cloneBoolPtr(in.WAFSafeDecoy)
	out.CaseInsensitivePath = cloneBoolPtr(in.CaseInsensitivePath)
	out.TrustOriginPullTLS = cloneBoolPtr(in.TrustOriginPullTLS)
	out.BypassHealthchecks = cloneBoolPtr(in.BypassHealthchecks)
	out.ExtraDecoyPaths = cloneIntMap(in.ExtraDecoyPaths)
	out.ExcludeDecoyPaths = cloneStringSlice(in.ExcludeDecoyPaths)
	out.SafeRoutes = cloneRouteRules(in.SafeRoutes)
	out.Persona = clonePersona(in.Persona)
	return out
}

func (ov SitePolicyOverride) isProfileOnly() bool {
	return ov.StackProfile == "" &&
		ov.UpstreamProfile == "" &&
		ov.DecoyMode == "" &&
		ov.WAFSafeDecoy == nil &&
		ov.CaseInsensitivePath == nil &&
		ov.TrustOriginPullTLS == nil &&
		ov.BypassHealthchecks == nil &&
		len(ov.ExtraDecoyPaths) == 0 &&
		len(ov.ExcludeDecoyPaths) == 0 &&
		len(ov.SafeRoutes) == 0 &&
		ov.Persona == nil
}

func hasCtrlOrAngle(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '<' || c == '>' {
			return true
		}
	}
	return false
}

func isValidCookieName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
			return false
		}
	}
	return true
}

func isValidSiteNameParam(s string) bool {
	if s == "" {
		return true
	}
	if strings.Contains(s, "..") || strings.ContainsAny(s, "/\\") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func validateSitePolicyOverride(ov SitePolicyOverride) error {
	if ov.Profile != "" {
		if _, ok := config.Profiles[ov.Profile]; !ok {
			return fmt.Errorf("profile %q: want one of %s", ov.Profile, strings.Join(config.ProfileNames(), ", "))
		}
	}
	if ov.Enforce != "" {
		switch ov.Enforce {
		case "full", "challenge_only", "log_only":
		default:
			return fmt.Errorf("enforce %q: want full, challenge_only or log_only", ov.Enforce)
		}
	}
	if ov.StackProfile != "" {
		if _, ok := config.GetStackProfileInfo(ov.StackProfile); !ok {
			return fmt.Errorf("stack_profile %q: want one of %s", ov.StackProfile, strings.Join(config.StackProfileNames(), ", "))
		}
	}
	if ov.UpstreamProfile != "" {
		if _, ok := config.GetUpstreamProfileInfo(ov.UpstreamProfile); !ok {
			return fmt.Errorf("upstream_profile %q: want one of %s", ov.UpstreamProfile, strings.Join(config.UpstreamProfileNames(), ", "))
		}
	}
	if ov.DecoyMode != "" && ov.DecoyMode != "intercept" && ov.DecoyMode != "fallback_404" {
		return fmt.Errorf("decoy_mode %q: want intercept or fallback_404", ov.DecoyMode)
	}
	for p, score := range ov.ExtraDecoyPaths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("extra_decoy_paths[%q]: path must start with /", p)
		}
		if score < 0 || score > 200 {
			return fmt.Errorf("extra_decoy_paths[%q]: score %d out of range (0..200)", p, score)
		}
	}
	for _, p := range ov.ExcludeDecoyPaths {
		if strings.TrimSpace(p) != "" && !strings.HasPrefix(strings.TrimSpace(p), "/") {
			return fmt.Errorf("exclude_decoy_paths %q: path must start with /", p)
		}
	}
	for i, rr := range ov.SafeRoutes {
		if !strings.HasPrefix(strings.TrimSpace(rr.Prefix), "/") {
			return fmt.Errorf("safe_routes[%d]: prefix must start with /", i)
		}
		switch rr.Action {
		case "allow", "monitor", "strict":
		default:
			return fmt.Errorf("safe_routes[%d]: action %q must be allow, monitor or strict", i, rr.Action)
		}
	}
	if ov.Persona != nil {
		if ov.Persona.DBEngine != "" {
			switch strings.ToLower(strings.TrimSpace(ov.Persona.DBEngine)) {
			case "mysql", "postgres", "mssql", "oracle":
			default:
				return fmt.Errorf("persona.db_engine %q: want mysql, postgres, mssql or oracle", ov.Persona.DBEngine)
			}
		}
		if hasCtrlOrAngle(ov.Persona.Server) {
			return errors.New("persona.server: contains invalid control or angle-bracket characters")
		}
		if hasCtrlOrAngle(ov.Persona.XPoweredBy) {
			return errors.New("persona.x_powered_by: contains invalid control or angle-bracket characters")
		}
		if hasCtrlOrAngle(ov.Persona.StackName) {
			return errors.New("persona.stack_name: contains invalid control or angle-bracket characters")
		}
		if ov.Persona.SessionCookieName != "" && !isValidCookieName(ov.Persona.SessionCookieName) {
			return fmt.Errorf("persona.session_cookie_name %q: must be a valid RFC 6265 cookie name token", ov.Persona.SessionCookieName)
		}
		if hasCtrlOrAngle(ov.Persona.LoginUserField) || strings.ContainsAny(ov.Persona.LoginUserField, `"'`) {
			return errors.New("persona.login_user_field: contains invalid characters")
		}
		if hasCtrlOrAngle(ov.Persona.LoginPassField) || strings.ContainsAny(ov.Persona.LoginPassField, `"'`) {
			return errors.New("persona.login_pass_field: contains invalid characters")
		}
	}
	return nil
}

func resetStackAndUpstreamOwnedFields(dst *config.Config) {
	def := config.Default()
	dst.Traps.DecoyPaths = cloneIntMap(def.Traps.DecoyPaths)
	dst.Traps.Fallback404Paths = cloneIntMap(def.Traps.Fallback404Paths)
	dst.Traps.ExtraDecoyPaths = nil
	dst.Traps.ExcludeDecoyPaths = nil
	dst.RouteRules = nil
	dst.BypassPrefixes = cloneStringSlice(def.BypassPrefixes)
	dst.Detection.ExtraPasswordFields = nil
	dst.Detection.TLSFingerprintHeader = def.Detection.TLSFingerprintHeader
	dst.Detection.TrustConnectorJA4 = def.Detection.TrustConnectorJA4
	dst.Detection.IgnoreMissingHeaders = nil
	dst.Deception.DecoyMode = def.Deception.DecoyMode
	dst.Deception.AdminBase = def.Deception.AdminBase
	dst.Deception.Persona = def.Deception.Persona
	dst.Deception.HoneyVuln.Engine = def.Deception.HoneyVuln.Engine
	dst.Deception.WAFSafeDecoy = def.Deception.WAFSafeDecoy
	dst.Deception.PoWChallengeStatus = def.Deception.PoWChallengeStatus
	dst.Network.ClientIPHeader = def.Network.ClientIPHeader
	dst.Network.ClientIPHeaders = nil
	dst.Network.ProtoHeaders = nil
	dst.Network.StripClientIPPort = def.Network.StripClientIPPort
	dst.Network.SupportForwardedHeader = def.Network.SupportForwardedHeader
	dst.Network.TrustOriginPullTLS = def.Network.TrustOriginPullTLS
	dst.Network.UpstreamTimeoutSec = def.Network.UpstreamTimeoutSec
	dst.Network.BypassHealthchecks = def.Network.BypassHealthchecks
	dst.Network.HealthcheckUserAgents = nil
	dst.Network.CaseInsensitivePath = def.Network.CaseInsensitivePath
	dst.Network.HostHeader = def.Network.HostHeader
	dst.Network.PrefixHeader = def.Network.PrefixHeader
}

func mergeSafeRoutes(base []config.RouteRule, extra []config.RouteRule) []config.RouteRule {
	out := cloneRouteRules(base)
	for _, r := range extra {
		r.Prefix = strings.TrimSpace(r.Prefix)
		dup := false
		for i, ex := range out {
			if ex.Prefix == r.Prefix && strings.Join(ex.Methods, ",") == strings.Join(r.Methods, ",") {
				cp := r
				cp.Methods = cloneStringSlice(r.Methods)
				cp.SkipPayloadClasses = cloneStringSlice(r.SkipPayloadClasses)
				out[i] = cp
				dup = true
				break
			}
		}
		if !dup {
			cp := r
			cp.Methods = cloneStringSlice(r.Methods)
			cp.SkipPayloadClasses = cloneStringSlice(r.SkipPayloadClasses)
			out = append(out, cp)
		}
	}
	return out
}

// applySitePolicyOverride applies a validated SitePolicyOverride onto dst in place.
// When fullRebuild is true (PUT /api/v1/policy/site or preview), stack/upstream fields are cleanly
// rebuilt from Default() before applying the 3 axes and explicit overrides so switching stacks/WAFs
// never leaves sticky settings behind.
func applySitePolicyOverride(dst *config.Config, ov SitePolicyOverride, fullRebuild bool) error {
	if err := validateSitePolicyOverride(ov); err != nil {
		return err
	}
	prof := ov.Profile
	if prof == "" {
		prof = dst.Profile
	}
	if prof == "" {
		prof = "balanced"
	}
	stack := ov.StackProfile
	if stack == "" {
		stack = dst.StackProfile
	}
	if stack == "" {
		stack = "generic"
	}
	upstream := ov.UpstreamProfile
	if upstream == "" {
		upstream = dst.UpstreamProfile
	}
	if upstream == "" {
		upstream = "direct"
	}

	if fullRebuild || !ov.isProfileOnly() {
		resetStackAndUpstreamOwnedFields(dst)
		if err := config.ApplyProfile(dst, prof); err != nil {
			return err
		}
		if err := config.ApplyStackProfile(dst, stack); err != nil {
			return err
		}
		if err := config.ApplyUpstreamProfile(dst, upstream); err != nil {
			return err
		}
	} else {
		if ov.Profile != "" {
			if err := config.ApplyProfile(dst, prof); err != nil {
				return err
			}
			// Re-apply non-default stack/upstream posture flags (e.g. DisableHTMLBait / DisableAssetBehavior).
			if stack != "" && stack != "generic" {
				if info, ok := config.GetStackProfileInfo(stack); ok {
					if info.DisableHTMLBait {
						dst.Traps.InjectLinks = false
						dst.Traps.InjectComment = false
					}
					if info.DisableAssetCheck {
						dst.Detection.AssetBehavior = false
					}
				}
			}
			if upstream != "" && upstream != "direct" {
				if info, ok := config.GetUpstreamProfileInfo(upstream); ok {
					if info.DisableAssetBehavior {
						dst.Detection.AssetBehavior = false
					}
				}
			}
		}
	}

	if ov.Enforce != "" {
		dst.Scoring.Enforce = ov.Enforce
	}
	if ov.DecoyMode != "" {
		dst.Deception.DecoyMode = ov.DecoyMode
	}
	if ov.WAFSafeDecoy != nil {
		dst.Deception.WAFSafeDecoy = *ov.WAFSafeDecoy
	}
	if ov.CaseInsensitivePath != nil {
		dst.Network.CaseInsensitivePath = *ov.CaseInsensitivePath
	}
	if ov.TrustOriginPullTLS != nil {
		dst.Network.TrustOriginPullTLS = *ov.TrustOriginPullTLS
	}
	if ov.BypassHealthchecks != nil {
		dst.Network.BypassHealthchecks = *ov.BypassHealthchecks
	}
	if len(ov.ExtraDecoyPaths) > 0 {
		dst.Traps.ExtraDecoyPaths = cloneIntMap(ov.ExtraDecoyPaths)
	} else if fullRebuild {
		dst.Traps.ExtraDecoyPaths = nil
	}
	if len(ov.ExcludeDecoyPaths) > 0 {
		dst.Traps.ExcludeDecoyPaths = cloneStringSlice(ov.ExcludeDecoyPaths)
	} else if fullRebuild {
		dst.Traps.ExcludeDecoyPaths = nil
	}
	if len(ov.SafeRoutes) > 0 {
		dst.RouteRules = mergeSafeRoutes(dst.RouteRules, ov.SafeRoutes)
	}
	if ov.Persona != nil {
		p := *ov.Persona
		if p.Server != "" {
			dst.Deception.Persona.Server = p.Server
		}
		if p.XPoweredBy != "" {
			dst.Deception.Persona.XPoweredBy = p.XPoweredBy
		}
		if p.SessionCookieName != "" {
			dst.Deception.Persona.SessionCookieName = p.SessionCookieName
		}
		if p.DBEngine != "" {
			dst.Deception.Persona.DBEngine = strings.ToLower(strings.TrimSpace(p.DBEngine))
			dst.Deception.HoneyVuln.Engine = dst.Deception.Persona.DBEngine
		}
		if p.LoginUserField != "" {
			dst.Deception.Persona.LoginUserField = p.LoginUserField
		}
		if p.LoginPassField != "" {
			dst.Deception.Persona.LoginPassField = p.LoginPassField
		}
		if p.StackName != "" {
			dst.Deception.Persona.StackName = p.StackName
		}
		if p.CDNCacheControl {
			dst.Deception.Persona.CDNCacheControl = true
		}
	}
	dst.ApplyOverlays()
	return dst.Validate()
}

func readPolicyOverrideFile(dataDir string) (SitePolicyOverride, bool) {
	if dataDir == "" {
		return SitePolicyOverride{}, false
	}
	path := filepath.Join(dataDir, policyOverridesFilename)
	raw, err := os.ReadFile(path)
	if err != nil {
		return SitePolicyOverride{}, false
	}
	var ov SitePolicyOverride
	if err := json.Unmarshal(raw, &ov); err != nil {
		return SitePolicyOverride{}, false
	}
	if err := validateSitePolicyOverride(ov); err != nil {
		return SitePolicyOverride{}, false
	}
	return ov, true
}

func savePolicyOverrideFile(dataDir string, ov SitePolicyOverride) error {
	if dataDir == "" {
		return nil
	}
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(ov, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp, err := os.CreateTemp(dataDir, "policy_overrides.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, filepath.Join(dataDir, policyOverridesFilename))
}

func mergeJSONObjectField(parent map[string]json.RawMessage, section, key string, val any) error {
	var sub map[string]json.RawMessage
	if raw, ok := parent[section]; ok && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &sub); err != nil {
			return err
		}
	}
	if sub == nil {
		sub = map[string]json.RawMessage{}
	}
	enc, err := json.Marshal(val)
	if err != nil {
		return err
	}
	sub[key] = enc
	encSub, err := json.Marshal(sub)
	if err != nil {
		return err
	}
	parent[section] = encSub
	return nil
}

// HydratePolicyOverrides reads persisted <DataDir>/policy_overrides.json (and per-site
// <DataDir>/<site>/policy_overrides.json for multi-site configs) and hydrates cfg in place
// BEFORE gateways/sidecars are built so startup and SIGHUP reloads never expose an un-hydrated window.
func HydratePolicyOverrides(cfg *config.Config) {
	if cfg == nil {
		return
	}
	if len(cfg.Sites) == 0 {
		if ov, ok := readPolicyOverrideFile(cfg.DataDir); ok {
			cp := cloneConfig(cfg)
			if err := applySitePolicyOverride(&cp, ov, !ov.isProfileOnly()); err == nil {
				*cfg = cp
			}
		}
		return
	}
	for i := range cfg.Sites {
		s := &cfg.Sites[i]
		siteDir := ""
		if cfg.DataDir != "" && s.Name != "" {
			siteDir = filepath.Join(cfg.DataDir, s.Name)
		}
		var ovr map[string]json.RawMessage
		if len(bytes.TrimSpace(s.Overrides)) > 0 {
			if err := json.Unmarshal(s.Overrides, &ovr); err != nil {
				continue
			}
			if rawDir, ok := ovr["data_dir"]; ok {
				var customDir string
				if err := json.Unmarshal(rawDir, &customDir); err == nil && customDir != "" {
					siteDir = customDir
				}
			}
		}
		ov, ok := readPolicyOverrideFile(siteDir)
		if !ok {
			continue
		}
		if ov.Profile != "" {
			s.Profile = ov.Profile
		}
		if ov.StackProfile != "" {
			s.StackProfile = ov.StackProfile
		}
		if ov.UpstreamProfile != "" {
			s.UpstreamProfile = ov.UpstreamProfile
		}
		if ovr == nil {
			ovr = map[string]json.RawMessage{}
		}
		if ov.Enforce != "" {
			_ = mergeJSONObjectField(ovr, "scoring", "enforce", ov.Enforce)
		}
		if ov.DecoyMode != "" {
			_ = mergeJSONObjectField(ovr, "deception", "decoy_mode", ov.DecoyMode)
		}
		if ov.WAFSafeDecoy != nil {
			_ = mergeJSONObjectField(ovr, "deception", "waf_safe_decoy", *ov.WAFSafeDecoy)
		}
		if ov.CaseInsensitivePath != nil {
			_ = mergeJSONObjectField(ovr, "network", "case_insensitive_path", *ov.CaseInsensitivePath)
		}
		if ov.TrustOriginPullTLS != nil {
			_ = mergeJSONObjectField(ovr, "network", "trust_origin_pull_tls", *ov.TrustOriginPullTLS)
		}
		if ov.BypassHealthchecks != nil {
			_ = mergeJSONObjectField(ovr, "network", "bypass_healthchecks", *ov.BypassHealthchecks)
		}
		if len(ov.ExtraDecoyPaths) > 0 {
			_ = mergeJSONObjectField(ovr, "traps", "extra_decoy_paths", ov.ExtraDecoyPaths)
		}
		if len(ov.ExcludeDecoyPaths) > 0 {
			_ = mergeJSONObjectField(ovr, "traps", "exclude_decoy_paths", ov.ExcludeDecoyPaths)
		}
		if len(ov.SafeRoutes) > 0 {
			// Preserve stack built-in safe routes alongside custom safe routes.
			effectiveStack := s.StackProfile
			if effectiveStack == "" {
				effectiveStack = cfg.StackProfile
			}
			var baseRoutes []config.RouteRule
			if info, ok := config.GetStackProfileInfo(effectiveStack); ok {
				baseRoutes = info.SafeRoutes
			}
			mergedRoutes := mergeSafeRoutes(baseRoutes, ov.SafeRoutes)
			if rawRoutes, err := json.Marshal(mergedRoutes); err == nil {
				ovr["route_rules"] = rawRoutes
			}
		}
		if ov.Persona != nil {
			_ = mergeJSONObjectField(ovr, "deception", "persona", ov.Persona)
			if ov.Persona.DBEngine != "" {
				var dec map[string]json.RawMessage
				if rawDec, ok := ovr["deception"]; ok {
					_ = json.Unmarshal(rawDec, &dec)
				}
				if dec == nil {
					dec = map[string]json.RawMessage{}
				}
				_ = mergeJSONObjectField(dec, "honey_vuln", "engine", strings.ToLower(strings.TrimSpace(ov.Persona.DBEngine)))
				if encDec, err := json.Marshal(dec); err == nil {
					ovr["deception"] = encDec
				}
			}
		}
		if merged, err := json.Marshal(ovr); err == nil {
			s.Overrides = merged
		}
	}
}

// LoadPolicyOverridesForSite reads <cfg.DataDir>/policy_overrides.json (if present and valid)
// and applies it atomically to store.Config() (and cfg when store is nil).
func LoadPolicyOverridesForSite(store *core.Store, cfg *config.Config) {
	cur := liveConfig(store, cfg)
	if cur == nil || cur.DataDir == "" {
		return
	}
	ov, ok := readPolicyOverrideFile(cur.DataDir)
	if !ok {
		return
	}
	next := cloneConfig(cur)
	if err := applySitePolicyOverride(&next, ov, !ov.isProfileOnly()); err != nil {
		return
	}
	if store != nil {
		store.SetConfig(&next)
		return
	}
	if cfg != nil {
		*cfg = next
	}
}

// WithPolicyLock acquires the Dashboard's unified policy & Prompt Shield config mutex around fn
// so SIGHUP reloads cannot race with concurrent Dashboard policy mutations (zero lock-order inversion).
func (d *Dashboard) WithPolicyLock(fn func()) {
	d.WithPromptShieldLock(fn)
}

// SetPolicyRefreshCallback registers a hook invoked after live site policy updates so
// running gateways and sidecar engines immediately call RefreshRuntimeConfig().
func (d *Dashboard) SetPolicyRefreshCallback(fn func(siteName string)) {
	d.psMu.Lock()
	d.policyRefresh = fn
	d.psMu.Unlock()
}

func (d *Dashboard) notifyPolicyRefresh(siteName string) {
	d.psMu.Lock()
	fn := d.policyRefresh
	d.psMu.Unlock()
	if fn != nil {
		fn(siteName)
	}
}

func (d *Dashboard) loadPolicyOverridesFromDisk() {
	LoadPolicyOverridesForSite(d.store, d.cfg)
}

func (d *Dashboard) pickBySiteName(want string) (*core.Store, *tarpit.Tarpit, *config.Config, bool) {
	if d.sites != nil {
		list := d.sites()
		if want == "" {
			if len(list) > 0 {
				return list[0].Store, list[0].Tarpit, liveConfig(list[0].Store, list[0].Config), true
			}
			return d.store, d.tarpit, liveConfig(d.store, d.cfg), true
		}
		for _, s := range list {
			if s.Name == want {
				return s.Store, s.Tarpit, liveConfig(s.Store, s.Config), true
			}
		}
		return nil, nil, nil, false
	}
	cur := liveConfig(d.store, d.cfg)
	if want == "" {
		return d.store, d.tarpit, cur, true
	}
	if cur != nil && (want == cur.SiteName || (want == "default" && (cur.SiteName == "" || cur.SiteName == "default"))) {
		return d.store, d.tarpit, cur, true
	}
	return nil, nil, nil, false
}

func (d *Dashboard) handleProfilesCatalog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	type postureInfo struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	names := config.ProfileNames()
	postures := make([]postureInfo, 0, len(names))
	for _, n := range names {
		postures = append(postures, postureInfo{Name: n, Description: config.Profiles[n]})
	}
	writeJSON(w, map[string]any{
		"posture":     postures,
		"posture_map": config.Profiles,
		"stack":       config.StackProfileCatalog(),
		"upstream":    config.UpstreamProfileCatalog(),
	})
}

func sitePolicyResponse(cfg *config.Config, ov *SitePolicyOverride) map[string]any {
	if cfg == nil {
		cfg = config.Default()
	}
	stack := cfg.StackProfile
	if stack == "" {
		stack = "generic"
	}
	upstream := cfg.UpstreamProfile
	if upstream == "" {
		upstream = "direct"
	}
	resp := map[string]any{
		"site":                  cfg.SiteName,
		"profile":               cfg.Profile,
		"enforce":               cfg.Scoring.Enforce,
		"stack_profile":         stack,
		"upstream_profile":      upstream,
		"decoy_mode":            cfg.Deception.DecoyMode,
		"waf_safe_decoy":        cfg.Deception.WAFSafeDecoy,
		"case_insensitive_path": cfg.Network.CaseInsensitivePath,
		"trust_origin_pull_tls": cfg.Network.TrustOriginPullTLS,
		"bypass_healthchecks":   cfg.Network.BypassHealthchecks,
		"admin_base":            cfg.EffectiveAdminBase(),
		"extra_decoy_paths":     cfg.Traps.ExtraDecoyPaths,
		"exclude_decoy_paths":   cfg.Traps.ExcludeDecoyPaths,
		"decoy_paths":           cfg.Traps.DecoyPaths,
		"fallback_404_paths":    cfg.Traps.Fallback404Paths,
		"safe_routes":           cfg.RouteRules,
		"bypass_prefixes":       cfg.BypassPrefixes,
		"persona":               cfg.Deception.Persona,
	}
	if ov != nil {
		resp["override"] = ov
	}
	return resp
}

func (d *Dashboard) handleSitePolicy(w http.ResponseWriter, r *http.Request, p Principal) {
	switch r.Method {
	case http.MethodGet:
		wantSite := strings.TrimSpace(r.URL.Query().Get("site"))
		if !isValidSiteNameParam(wantSite) {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_site"})
			return
		}
		d.psMu.Lock()
		_, _, cur, found := d.pickBySiteName(wantSite)
		if !found {
			d.psMu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]string{"error": "site_not_found"})
			return
		}
		var ovPtr *SitePolicyOverride
		if cur != nil && cur.DataDir != "" {
			if ov, ok := readPolicyOverrideFile(cur.DataDir); ok {
				cp := cloneSitePolicyOverride(ov)
				ovPtr = &cp
			}
		}
		snap := cloneConfig(cur)
		d.psMu.Unlock()
		writeJSON(w, sitePolicyResponse(&snap, ovPtr))

	case http.MethodPut:
		if !p.CanAdmin() {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, map[string]string{"error": "admin_role_required"})
			return
		}
		var req struct {
			Site string `json:"site,omitempty"`
			SitePolicyOverride
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_json"})
			return
		}
		if err := validateSitePolicyOverride(req.SitePolicyOverride); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		wantSite := strings.TrimSpace(r.URL.Query().Get("site"))
		if wantSite == "" {
			wantSite = strings.TrimSpace(req.Site)
		}
		if !isValidSiteNameParam(wantSite) {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_site"})
			return
		}

		d.psMu.Lock()
		store, _, cur, found := d.pickBySiteName(wantSite)
		if !found {
			d.psMu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]string{"error": "site_not_found"})
			return
		}
		if cur == nil {
			cur = d.cfg
		}
		next := cloneConfig(cur)
		ov := cloneSitePolicyOverride(req.SitePolicyOverride)
		if ov.Profile == "" {
			ov.Profile = next.Profile
		}
		if ov.StackProfile == "" {
			if next.StackProfile != "" {
				ov.StackProfile = next.StackProfile
			} else {
				ov.StackProfile = "generic"
			}
		}
		if ov.UpstreamProfile == "" {
			if next.UpstreamProfile != "" {
				ov.UpstreamProfile = next.UpstreamProfile
			} else {
				ov.UpstreamProfile = "direct"
			}
		}
		if err := applySitePolicyOverride(&next, ov, true); err != nil {
			d.psMu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		if err := savePolicyOverrideFile(next.DataDir, ov); err != nil {
			d.psMu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]string{"error": fmt.Errorf("%w: %v", errPolicyPersist, err).Error()})
			return
		}
		if store != nil {
			store.SetConfig(&next)
		} else if d.cfg != nil {
			*d.cfg = next
		}
		siteName := next.SiteName
		resp := sitePolicyResponse(&next, &ov)
		d.psMu.Unlock()

		d.notifyPolicyRefresh(siteName)
		d.recordAudit(p, "policy_site_update", siteName, fmt.Sprintf("profile=%s stack=%s upstream=%s decoy_mode=%s waf_safe=%v",
			next.Profile, next.StackProfile, next.UpstreamProfile, next.Deception.DecoyMode, next.Deception.WAFSafeDecoy))
		writeJSON(w, resp)

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func buildDryRunRequest(method, rawPath string, headers map[string]string, body string) *http.Request {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		rawPath = "/"
	}
	if !strings.HasPrefix(rawPath, "/") {
		rawPath = "/" + rawPath
	}

	pathPart := rawPath
	queryPart := ""
	if i := strings.IndexByte(rawPath, '?'); i >= 0 {
		pathPart = rawPath[:i]
		queryPart = rawPath[i+1:]
	}
	u := &url.URL{
		Scheme:   "http",
		Host:     "preview.local",
		Path:     pathPart,
		RawPath:  pathPart,
		RawQuery: queryPart,
	}
	if parsed, err := url.Parse("http://preview.local" + rawPath); err == nil {
		u = parsed
		if u.RawPath == "" {
			u.RawPath = pathPart
		}
	}

	req := &http.Request{
		Method:        method,
		URL:           u,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Host:          "preview.local",
		RemoteAddr:    "198.51.100.10:54321",
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(strings.NewReader(body)),
	}
	hasUA := false
	hasAccept := false
	hasAcceptLang := false
	for k, v := range headers {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		if strings.EqualFold(k, "User-Agent") {
			hasUA = true
		}
		if strings.EqualFold(k, "Accept") {
			hasAccept = true
		}
		if strings.EqualFold(k, "Accept-Language") {
			hasAcceptLang = true
		}
		req.Header.Set(k, v)
	}
	if !hasUA {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	}
	if !hasAccept {
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	}
	if !hasAcceptLang {
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	}
	return req
}

func (d *Dashboard) handlePolicyPreview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Site    string            `json:"site"`
		Method  string            `json:"method"`
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
		SitePolicyOverride
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_json"})
		return
	}
	wantSite := strings.TrimSpace(req.Site)
	if wantSite == "" {
		wantSite = strings.TrimSpace(r.URL.Query().Get("site"))
	}
	if !isValidSiteNameParam(wantSite) {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_site"})
		return
	}

	d.psMu.Lock()
	_, _, cur, found := d.pickBySiteName(wantSite)
	if !found {
		d.psMu.Unlock()
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, map[string]string{"error": "site_not_found"})
		return
	}
	if cur == nil {
		cur = d.cfg
	}
	previewCfg := cloneConfig(cur)
	d.psMu.Unlock()

	hasOverride := req.Profile != "" || req.Enforce != "" || req.StackProfile != "" ||
		req.UpstreamProfile != "" || req.DecoyMode != "" || req.WAFSafeDecoy != nil ||
		req.CaseInsensitivePath != nil || req.TrustOriginPullTLS != nil || req.BypassHealthchecks != nil ||
		len(req.ExtraDecoyPaths) > 0 || len(req.ExcludeDecoyPaths) > 0 || len(req.SafeRoutes) > 0 || req.Persona != nil

	if hasOverride {
		if err := applySitePolicyOverride(&previewCfg, req.SitePolicyOverride, true); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
	}

	simReq := buildDryRunRequest(req.Method, req.Path, req.Headers, req.Body)
	res := gateway.EvaluateDryRun(&previewCfg, simReq, req.Body)
	writeJSON(w, res)
}
