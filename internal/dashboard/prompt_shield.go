// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/steer"
)

const promptShieldFilename = "prompt_shield.json"

var errPromptShieldPersist = errors.New("persist prompt shield")

var (
	promptShieldCategories = []string{"policy_halt", "canary", "tool_redirect", "loop_anchor", "rag_taint", "aria_guidance", "budget_drain", "custom"}
	promptShieldTargets    = []string{"html", "json", "markdown", "openapi", "header"}
)

func clonePromptShield(ps config.PromptShield) config.PromptShield {
	out := ps
	if len(ps.Rules) > 0 {
		out.Rules = make([]config.PromptRule, len(ps.Rules))
		for i, r := range ps.Rules {
			if len(r.Targets) > 0 {
				tc := make([]string, len(r.Targets))
				copy(tc, r.Targets)
				r.Targets = tc
			}
			out.Rules[i] = r
		}
	}
	return out
}

func resolvePromptShield(cfg *config.Config) config.PromptShield {
	if cfg == nil {
		return config.PromptShield{MaxRulesPerReq: 3, RotateByReq: true, Rules: config.DefaultPromptRules(), Initialized: true}
	}
	ps := clonePromptShield(cfg.Steering.PromptShield)
	if !ps.Initialized && len(ps.Rules) == 0 {
		ps.Rules = config.DefaultPromptRules()
		ps.Initialized = true
	}
	if ps.MaxRulesPerReq <= 0 {
		ps.MaxRulesPerReq = 3
	}
	return ps
}

func (d *Dashboard) currentSiteConfig(r *http.Request) (*core.Store, *config.Config) {
	store, _, cfg := d.pick(r)
	if store != nil {
		if sc := store.Config(); sc != nil {
			cfg = sc
		}
	}
	if cfg == nil {
		cfg = d.cfg
	}
	return store, cfg
}

func readPromptShieldFile(dataDir string) (config.PromptShield, bool) {
	if dataDir == "" {
		return config.PromptShield{}, false
	}
	path := filepath.Join(dataDir, promptShieldFilename)
	raw, err := os.ReadFile(path)
	if err != nil {
		return config.PromptShield{}, false
	}
	var ps config.PromptShield
	if err := json.Unmarshal(raw, &ps); err != nil {
		return config.PromptShield{}, false
	}
	if ps.MaxRulesPerReq == 0 {
		ps.MaxRulesPerReq = 3
	}
	if err := config.ValidatePromptShield(ps); err != nil {
		return config.PromptShield{}, false
	}
	ps.Initialized = true
	return ps, true
}

// HydratePromptShieldConfig reads persisted <DataDir>/prompt_shield.json into cfg.Steering.PromptShield
// in place (and merges per-site prompt_shield.json into cfg.Sites[i].Overrides for multi-site configs)
// so SIGHUP rebuilds never expose an un-hydrated window when Store.SetConfig is called.
func HydratePromptShieldConfig(cfg *config.Config) {
	if cfg == nil {
		return
	}
	if ps, ok := readPromptShieldFile(cfg.DataDir); ok {
		cfg.Steering.PromptShield = clonePromptShield(ps)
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
		ps, ok := readPromptShieldFile(siteDir)
		if !ok {
			continue
		}
		if ovr == nil {
			ovr = map[string]json.RawMessage{}
		}
		var steering map[string]json.RawMessage
		if rawSteering, exists := ovr["steering"]; exists && len(bytes.TrimSpace(rawSteering)) > 0 {
			if err := json.Unmarshal(rawSteering, &steering); err != nil {
				continue
			}
		}
		if steering == nil {
			steering = map[string]json.RawMessage{}
		}
		rules := clonePromptShield(ps).Rules
		if rules == nil {
			rules = []config.PromptRule{}
		}
		// Marshal without omitempty so rotate_by_req=false and empty rules=[] overwrite profile defaults.
		psRaw, err := json.Marshal(struct {
			Enabled        bool                `json:"enabled"`
			MaxRulesPerReq int                 `json:"max_rules_per_req"`
			RotateByReq    bool                `json:"rotate_by_req"`
			Rules          []config.PromptRule `json:"rules"`
			Initialized    bool                `json:"initialized"`
		}{
			Enabled:        ps.Enabled,
			MaxRulesPerReq: ps.MaxRulesPerReq,
			RotateByReq:    ps.RotateByReq,
			Rules:          rules,
			Initialized:    true,
		})
		if err != nil {
			continue
		}
		steering["prompt_shield"] = psRaw
		steeringRaw, err := json.Marshal(steering)
		if err != nil {
			continue
		}
		ovr["steering"] = steeringRaw
		merged, err := json.Marshal(ovr)
		if err != nil {
			continue
		}
		s.Overrides = merged
	}
}

// WithPromptShieldLock acquires the Dashboard's Prompt Shield / policy config mutex around fn
// so SIGHUP reloads cannot race with concurrent Dashboard config mutations.
func (d *Dashboard) WithPromptShieldLock(fn func()) {
	if fn == nil {
		return
	}
	if d == nil {
		fn()
		return
	}
	d.psMu.Lock()
	defer d.psMu.Unlock()
	fn()
}

// LoadPromptShieldForSite loads <cfg.DataDir>/prompt_shield.json (if present and valid)
// and applies it atomically to store.Config() (and to cfg when store is nil) (P1-04).
func LoadPromptShieldForSite(store *core.Store, cfg *config.Config) {
	cur := liveConfig(store, cfg)
	if cur == nil || cur.DataDir == "" {
		return
	}
	ps, ok := readPromptShieldFile(cur.DataDir)
	if !ok {
		return
	}
	if store != nil {
		next := cloneConfig(cur)
		next.Steering.PromptShield = clonePromptShield(ps)
		store.SetConfig(&next)
		return
	}
	if cfg != nil {
		cfg.Steering.PromptShield = clonePromptShield(ps)
	}
}

func (d *Dashboard) loadPromptShieldFromDisk() {
	LoadPromptShieldForSite(d.store, d.cfg)
}

func (d *Dashboard) loadSitePromptShield(store *core.Store, cfg *config.Config) {
	LoadPromptShieldForSite(store, cfg)
}

func savePromptShieldFile(dataDir string, ps config.PromptShield) error {
	if dataDir == "" {
		return nil
	}
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp, err := os.CreateTemp(dataDir, "prompt_shield.*.tmp")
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
	return os.Rename(tmpName, filepath.Join(dataDir, promptShieldFilename))
}

func (d *Dashboard) applyPromptShieldLocked(store *core.Store, cur *config.Config, ps config.PromptShield) error {
	if ps.MaxRulesPerReq == 0 {
		ps.MaxRulesPerReq = 3
	}
	ps.Initialized = true
	if err := config.ValidatePromptShield(ps); err != nil {
		return err
	}
	next := cloneConfig(cur)
	next.Steering.PromptShield = clonePromptShield(ps)
	if err := savePromptShieldFile(next.DataDir, ps); err != nil {
		return fmt.Errorf("%w: %v", errPromptShieldPersist, err)
	}
	if store != nil {
		store.SetConfig(&next)
	} else if d.cfg != nil {
		d.cfg.Steering.PromptShield = clonePromptShield(ps)
	}
	return nil
}

func writePromptShieldError(w http.ResponseWriter, err error) {
	if errors.Is(err, errPromptShieldPersist) {
		w.WriteHeader(http.StatusInternalServerError)
	} else {
		w.WriteHeader(http.StatusBadRequest)
	}
	writeJSON(w, map[string]string{"error": err.Error()})
}

func writePromptShieldState(w http.ResponseWriter, ps config.PromptShield) {
	writeJSON(w, map[string]any{
		"prompt_shield": ps,
		"placeholders":  steer.AllowedPlaceholders(),
		"categories":    promptShieldCategories,
		"targets":       promptShieldTargets,
	})
}

func (d *Dashboard) handlePromptShieldRoot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	d.psMu.Lock()
	defer d.psMu.Unlock()
	_, cfg := d.currentSiteConfig(r)
	writePromptShieldState(w, resolvePromptShield(cfg))
}

func (d *Dashboard) handlePromptShieldSettings(w http.ResponseWriter, r *http.Request, p Principal) {
	if !p.CanAdmin() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "admin_role_required"})
		return
	}
	var req struct {
		Enabled        bool `json:"enabled"`
		MaxRulesPerReq int  `json:"max_rules_per_req"`
		RotateByReq    bool `json:"rotate_by_req"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_json"})
		return
	}
	if req.MaxRulesPerReq < 0 {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "max_rules_per_req must be >= 0"})
		return
	}
	d.psMu.Lock()
	defer d.psMu.Unlock()
	store, cur := d.currentSiteConfig(r)
	ps := resolvePromptShield(cur)
	ps.Enabled = req.Enabled
	if req.MaxRulesPerReq > 0 {
		ps.MaxRulesPerReq = req.MaxRulesPerReq
	}
	ps.RotateByReq = req.RotateByReq
	if err := d.applyPromptShieldLocked(store, cur, ps); err != nil {
		writePromptShieldError(w, err)
		return
	}
	d.recordAudit(p, "prompt_shield_settings", cur.SiteName, fmt.Sprintf("enabled=%v max=%d rotate=%v", ps.Enabled, ps.MaxRulesPerReq, ps.RotateByReq))
	writePromptShieldState(w, ps)
}

func (d *Dashboard) handlePromptShieldRulesCreate(w http.ResponseWriter, r *http.Request, p Principal) {
	if !p.CanAdmin() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "admin_role_required"})
		return
	}
	var rule config.PromptRule
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&rule); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_json"})
		return
	}
	rule.BuiltIn = false
	if rule.MinLevel == "" {
		rule.MinLevel = "deceive"
	}
	if err := config.ValidatePromptRule(rule); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}

	d.psMu.Lock()
	defer d.psMu.Unlock()
	store, cur := d.currentSiteConfig(r)
	ps := resolvePromptShield(cur)
	for _, existing := range ps.Rules {
		if existing.ID == rule.ID {
			w.WriteHeader(http.StatusConflict)
			writeJSON(w, map[string]string{"error": fmt.Sprintf("rule id %q already exists", rule.ID)})
			return
		}
	}
	ps.Rules = append(ps.Rules, rule)
	if err := d.applyPromptShieldLocked(store, cur, ps); err != nil {
		writePromptShieldError(w, err)
		return
	}
	d.recordAudit(p, "prompt_shield_rule_add", rule.ID, fmt.Sprintf("category=%s enabled=%v", rule.Category, rule.Enabled))
	writePromptShieldState(w, ps)
}

func (d *Dashboard) handlePromptShieldRuleItem(w http.ResponseWriter, r *http.Request, p Principal, rawID string) {
	id, err := url.PathUnescape(strings.TrimSpace(rawID))
	if err != nil || id == "" {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "rule_id_required"})
		return
	}
	if !p.CanAdmin() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "admin_role_required"})
		return
	}

	switch r.Method {
	case http.MethodPut:
		var updated config.PromptRule
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&updated); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_json"})
			return
		}
		updated.ID = id
		if updated.MinLevel == "" {
			updated.MinLevel = "deceive"
		}
		if err := config.ValidatePromptRule(updated); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		d.psMu.Lock()
		defer d.psMu.Unlock()
		store, cur := d.currentSiteConfig(r)
		ps := resolvePromptShield(cur)
		idx := -1
		for i, existing := range ps.Rules {
			if existing.ID == id {
				idx = i
				updated.BuiltIn = existing.BuiltIn
				break
			}
		}
		if idx < 0 {
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]string{"error": "rule_not_found"})
			return
		}
		ps.Rules[idx] = updated
		if err := d.applyPromptShieldLocked(store, cur, ps); err != nil {
			writePromptShieldError(w, err)
			return
		}
		d.recordAudit(p, "prompt_shield_rule_update", id, fmt.Sprintf("enabled=%v weight=%d", updated.Enabled, updated.Weight))
		writePromptShieldState(w, ps)

	case http.MethodDelete:
		d.psMu.Lock()
		defer d.psMu.Unlock()
		store, cur := d.currentSiteConfig(r)
		ps := resolvePromptShield(cur)
		idx := -1
		for i, existing := range ps.Rules {
			if existing.ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]string{"error": "rule_not_found"})
			return
		}
		ps.Rules = append(ps.Rules[:idx], ps.Rules[idx+1:]...)
		if err := d.applyPromptShieldLocked(store, cur, ps); err != nil {
			writePromptShieldError(w, err)
			return
		}
		d.recordAudit(p, "prompt_shield_rule_delete", id, "deleted rule")
		writePromptShieldState(w, ps)

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (d *Dashboard) handlePromptShieldPreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target       string               `json:"target"`
		Locale       string               `json:"locale"`
		Trapped      bool                 `json:"trapped"`
		Seed         int                  `json:"seed"`
		PromptShield *config.PromptShield `json:"prompt_shield,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_json"})
		return
	}
	d.psMu.Lock()
	_, cur := d.currentSiteConfig(r)
	ps := resolvePromptShield(cur)
	d.psMu.Unlock()
	if req.PromptShield != nil {
		ps = clonePromptShield(*req.PromptShield)
		if ps.MaxRulesPerReq == 0 {
			ps.MaxRulesPerReq = 3
		}
		if err := config.ValidatePromptShield(ps); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
	}
	loc := req.Locale
	if loc == "" && cur != nil {
		loc = cur.Content.Locale
	}
	mazeBase := "/kb-archive"
	org := "the system owner"
	if cur != nil {
		if len(cur.Traps.Prefixes) > 0 && cur.Traps.Prefixes[0] != "" {
			mazeBase = cur.Traps.Prefixes[0]
		}
		if cur.Steering.Organization != "" {
			org = cur.Steering.Organization
		}
	}
	target := req.Target
	if target == "" {
		target = "html"
	}
	ctx := steer.PromptContext{
		Target:       target,
		Locale:       loc,
		Trapped:      req.Trapped,
		Organization: org,
		CanaryHeader: steer.CanaryHeader,
		CanaryParam:  steer.CanaryParam,
		CanaryCode:   "sample-0a1b2c3d",
		NextURL:      mazeBase + "/vault/sample",
		MazeBase:     mazeBase,
		Seed:         req.Seed,
	}
	rendered := steer.RenderPromptShield(ps, ctx)
	hdrRules := rendered
	if target != "header" {
		hdrCtx := ctx
		hdrCtx.Target = "header"
		hdrRules = steer.RenderPromptShield(ps, hdrCtx)
	}
	writeJSON(w, map[string]any{
		"rules":  rendered,
		"header": steer.RenderHeaderPolicy(hdrRules),
	})
}

func (d *Dashboard) handlePromptShieldReset(w http.ResponseWriter, r *http.Request, p Principal) {
	if !p.CanAdmin() {
		w.WriteHeader(http.StatusForbidden)
		writeJSON(w, map[string]string{"error": "admin_role_required"})
		return
	}
	d.psMu.Lock()
	defer d.psMu.Unlock()
	store, cur := d.currentSiteConfig(r)
	ps := resolvePromptShield(cur)
	ps.Rules = config.DefaultPromptRules()
	ps.Initialized = true
	if err := d.applyPromptShieldLocked(store, cur, ps); err != nil {
		writePromptShieldError(w, err)
		return
	}
	d.recordAudit(p, "prompt_shield_reset", cur.SiteName, "reset prompt shield rules to defaults")
	writePromptShieldState(w, ps)
}
