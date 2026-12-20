// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/siem"
)

func lookupMITREForForensics(sigOrKind string) (string, []string, bool) {
	if sigOrKind == "" {
		return "", nil, false
	}
	if m, ok := siem.LookupMITRE(sigOrKind); ok {
		return m.Tactic, m.ID, true
	}
	return "", nil, false
}

func (d *Dashboard) handleSystemCockpit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	store, tp, cfg := d.pick(r)
	if cfg == nil {
		cfg = config.Default()
	}
	sum := store.Summary()
	series60 := store.TrafficSeriesSnapshot(60)
	arenaUsed, arenaCap := store.ArenaOccupancy()
	epoch, epochHours, ratchets, lastRatchet := store.EpochStatus()

	tpActive := int64(0)
	tpOccPct := 0
	tpMax := cfg.Tarpit.MaxConcurrent
	if tpMax <= 0 {
		tpMax = 512
	}
	if tp != nil {
		tpActive = tp.Active()
		tpOccPct = tp.OccupancyPct()
	}

	roster := store.SnapshotForensicRoster(16)
	multiIPSwarms := 0
	aiCampaigns := 0
	pivotCount := 0
	for _, it := range roster {
		if it.IPCount >= 2 {
			multiIPSwarms++
		}
		if it.MaxAIConfidence >= 50 {
			aiCampaigns++
		}
		if (it.StageMask & (1 << (core.SwimlanePivot - 1))) != 0 {
			pivotCount++
		}
	}

	writeJSON(w, map[string]any{
		"generated_at": time.Now().UTC(),
		"site":         cfg.EffectiveSiteID(),
		"mode":         cfg.Mode,
		"profile":      cfg.Profile,
		"enforce":      cfg.Scoring.Enforce,
		"quiet_mode":   d.isQuietMode(),
		"summary":      sum,
		"time_series":  series60,
		"tarpit": map[string]any{
			"enabled":        cfg.Tarpit.Enabled,
			"active":         tpActive,
			"max_concurrent": tpMax,
			"occupancy_pct":  tpOccPct,
			"shed_pct":       cfg.Deception.Escalation.TarpitShedPct,
		},
		"arena": map[string]any{
			"used":        arenaUsed,
			"capacity":    arenaCap,
			"ceiling_mib": 13.6,
			"gc_pointers": 0,
		},
		"polymorphic": map[string]any{
			"global_epoch":         epoch,
			"epoch_hours":          epochHours,
			"ratchet_count":        ratchets,
			"last_ratchet_unix":    lastRatchet,
			"auto_ratchet_swarm":   cfg.Deception.Polymorphic.EffectiveAutoRatchetSwarm(),
			"rotate_canary_header": cfg.Deception.Polymorphic.RotateCanaryHeader,
		},
		"runtime": map[string]any{
			"goroutines":       sum.Goroutines,
			"heap_alloc_bytes": sum.HeapAllocBytes,
			"dropped_events":   sum.DroppedEvents,
			"uptime_sec":       sum.UptimeSec,
			"defender_cpu_sec": sum.DefenderCPUSec,
			"time_asymmetry":   sum.TimeAsymmetry,
			"inspect_latency":  sum.InspectLatency,
			"sidecar_latency":  sum.SidecarLatency,
		},
		"sankey": map[string]any{
			"ingress":         sum.Requests,
			"clean_proxied":   sum.Proxied,
			"challenged":      sum.Challenged,
			"deceived":        sum.DecoyRequests,
			"tarpit_held_sec": sum.HeldSec + sum.TCPHeldSec,
			"honeytoken_hits": sum.HoneytokenUses,
			"ai_agents":       sum.AIAgents,
			"trapped_total":   sum.Trapped,
		},
		"rings_status":    d.computeRingsStatus(cfg, sum),
		"multi_ip_swarms": multiIPSwarms,
		"ai_campaigns":    aiCampaigns,
		"pivot_campaigns": pivotCount,
		"top_threats":     roster,
	})
}

func (d *Dashboard) handleForensicActors(w http.ResponseWriter, r *http.Request, limit int) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	store, _, cfg := d.pick(r)
	if cfg == nil {
		cfg = config.Default()
	}
	roster := store.SnapshotForensicRoster(limit)
	epoch, epochHours, ratchets, lastRatchet := store.EpochStatus()
	multiIP, aiCount, pivots := 0, 0, 0
	for _, it := range roster {
		if it.IPCount >= 2 {
			multiIP++
		}
		if it.MaxAIConfidence >= 50 {
			aiCount++
		}
		if (it.StageMask & (1 << (core.SwimlanePivot - 1))) != 0 {
			pivots++
		}
	}
	writeJSON(w, map[string]any{
		"site":            cfg.EffectiveSiteID(),
		"mode":            cfg.Mode,
		"global_epoch":    epoch,
		"epoch_hours":     epochHours,
		"ratchet_count":   ratchets,
		"last_ratchet":    lastRatchet,
		"multi_ip_actors": multiIP,
		"ai_campaigns":    aiCount,
		"pivot_campaigns": pivots,
		"items":           roster,
	})
}

func (d *Dashboard) handleForensicGraph(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	store, _, _ := d.pick(r)
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		target = strings.TrimSpace(r.URL.Query().Get("actor"))
	}
	if target == "" {
		target = strings.TrimSpace(r.URL.Query().Get("session"))
	}
	g, ok := store.BuildForensicGraph(target, lookupMITREForForensics)
	if !ok {
		writeJSON(w, map[string]any{
			"empty":     true,
			"target_id": target,
			"nodes":     []any{},
			"edges":     []any{},
			"waterfall": []any{},
			"sessions":  []any{},
		})
		return
	}
	writeJSON(w, g)
}

func (d *Dashboard) handleForensicBundle(w http.ResponseWriter, r *http.Request, p Principal) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	store, _, cfg := d.pick(r)
	if cfg == nil {
		cfg = config.Default()
	}
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		target = strings.TrimSpace(r.URL.Query().Get("actor"))
	}
	if target == "" {
		target = strings.TrimSpace(r.URL.Query().Get("session"))
	}
	g, ok := store.BuildForensicGraph(target, lookupMITREForForensics)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, map[string]string{"error": "forensic_target_not_found"})
		return
	}
	sidSet := map[string]bool{}
	ipSet := map[string]bool{}
	for _, sv := range g.Sessions {
		sidSet[sv.ID] = true
		if sv.IP != "" {
			ipSet[sv.IP] = true
		}
	}
	allEvents := store.Events(500)
	var matchedEvents []core.Event
	for _, ev := range allEvents {
		if sidSet[ev.Session] || (ev.IP != "" && ipSet[ev.IP]) {
			matchedEvents = append(matchedEvents, ev)
		}
	}
	epoch, epochHours, ratchets, _ := store.EpochStatus()
	payload := map[string]any{
		"schema":        "forensic_incident_bundle.v1",
		"generated_at":  time.Now().UTC().Format(time.RFC3339),
		"exported_by":   p.Username,
		"site":          cfg.EffectiveSiteID(),
		"mode":          cfg.Mode,
		"global_epoch":  epoch,
		"epoch_hours":   epochHours,
		"ratchet_count": ratchets,
		"graph":         g,
		"events":        matchedEvents,
	}
	rawCore, _ := json.Marshal(payload)
	digest := sha256.Sum256(rawCore)
	payload["integrity_sha256"] = hex.EncodeToString(digest[:])

	safeName := strings.Map(func(c rune) rune {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			return c
		}
		return '-'
	}, g.TargetID)
	if safeName == "" {
		safeName = "incident"
	}
	d.recordAudit(p, "forensic_bundle_export", g.TargetID, "sha256="+payload["integrity_sha256"].(string)[:16])
	outBytes, _ := json.MarshalIndent(payload, "", "  ")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="incident-bundle-%s.json"`, safeName))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(outBytes, '\n'))
}

func (d *Dashboard) handleTacticalAction(w http.ResponseWriter, r *http.Request, p Principal) {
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
		Action      string `json:"action"` // quarantine_actor | deep_tarpit | release_actor | rotate_trap | whitelist_route
		Target      string `json:"target"`
		RoutePrefix string `json:"route_prefix"`
		TTLMin      int    `json:"ttl_min"`
		Site        string `json:"site"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "invalid_json"})
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	target := strings.TrimSpace(req.Target)
	ttl := time.Duration(req.TTLMin) * time.Minute
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}

	wantSite := strings.TrimSpace(r.URL.Query().Get("site"))
	if wantSite == "" {
		wantSite = strings.TrimSpace(req.Site)
	}
	store, _, cfg, found := d.pickBySiteName(wantSite)
	if !found || store == nil {
		store, _, cfg = d.pick(r)
	}
	if cfg == nil {
		cfg = config.Default()
	}

	switch action {
	case "quarantine_actor":
		if target == "" {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "target_required"})
			return
		}
		affected, ips := store.SetTacticalMode(target, p.Username, core.TacticalQuarantine, ttl)
		if d.hub != nil {
			for _, ip := range ips {
				d.hub.ForceDeceiveGlobalIP(ip, p.Username, ttl)
			}
		}
		d.recordAudit(p, "tactical_quarantine", target, fmt.Sprintf("sessions=%d ips=%d ttl=%s", affected, len(ips), ttl))
		writeJSON(w, map[string]any{
			"status":            "quarantined",
			"action":            action,
			"target":            target,
			"affected_sessions": affected,
			"affected_ips":      len(ips),
		})

	case "deep_tarpit":
		if target == "" {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "target_required"})
			return
		}
		affected, ips := store.SetTacticalMode(target, p.Username, core.TacticalDeepTarpit, ttl)
		if d.hub != nil {
			for _, ip := range ips {
				d.hub.ForceDeceiveGlobalIP(ip, p.Username, ttl)
			}
		}
		posture := "gateway_socket_drip_hold"
		if cfg.Mode == "sidecar" {
			posture = "sidecar_async_backoff_429"
		}
		d.recordAudit(p, "tactical_deep_tarpit", target, fmt.Sprintf("sessions=%d posture=%s ttl=%s", affected, posture, ttl))
		writeJSON(w, map[string]any{
			"status":            "deep_tarpit_active",
			"action":            action,
			"target":            target,
			"affected_sessions": affected,
			"effective_posture": posture,
		})

	case "release_actor":
		if target == "" {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "target_required"})
			return
		}
		affected, ips := store.SetTacticalMode(target, p.Username, core.TacticalNormal, 0)
		if d.hub != nil {
			for _, ip := range ips {
				d.hub.ReleaseGlobalIP(ip, p.Username)
			}
		}
		d.recordAudit(p, "tactical_release", target, fmt.Sprintf("sessions=%d ips=%d", affected, len(ips)))
		writeJSON(w, map[string]any{
			"status":            "released",
			"action":            action,
			"target":            target,
			"affected_sessions": affected,
		})

	case "rotate_trap":
		newEp, rotated := store.RatchetEpoch(true)
		ep, epHours, bumps, _ := store.EpochStatus()
		if newEp == 0 {
			newEp = ep
		}
		d.recordAudit(p, "tactical_rotate_epoch", cfg.EffectiveSiteID(), fmt.Sprintf("new_epoch=%d ratchets=%d", newEp, bumps))
		writeJSON(w, map[string]any{
			"status":        "epoch_rotated",
			"action":        action,
			"rotated":       rotated,
			"global_epoch":  newEp,
			"epoch_hours":   epHours,
			"ratchet_count": bumps,
		})

	case "whitelist_route":
		if !p.CanAdmin() {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, map[string]string{"error": "admin_role_required"})
			return
		}
		pfx := strings.TrimSpace(req.RoutePrefix)
		if !strings.HasPrefix(pfx, "/") || pfx == "/" || len(pfx) > 128 || hasCtrlOrAngle(pfx) || strings.Contains(pfx, "..") {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_route_prefix"})
			return
		}
		d.psMu.Lock()
		st, _, cur, ok := d.pickBySiteName(wantSite)
		if !ok || st == nil {
			st, cur = store, cfg
		}
		next := cloneConfig(cur)
		var ov SitePolicyOverride
		if next.DataDir != "" {
			if existing, ok := readPolicyOverrideFile(next.DataDir); ok {
				ov = cloneSitePolicyOverride(existing)
			}
		}
		if ov.Profile == "" {
			ov.Profile = next.Profile
		}
		if ov.StackProfile == "" {
			ov.StackProfile = firstNonEmpty(next.StackProfile, "generic")
		}
		if ov.UpstreamProfile == "" {
			ov.UpstreamProfile = firstNonEmpty(next.UpstreamProfile, "direct")
		}
		ov.SafeRoutes = mergeSafeRoutes(ov.SafeRoutes, []config.RouteRule{{Prefix: pfx, Action: "monitor"}})
		if err := applySitePolicyOverride(&next, ov, true); err != nil {
			d.psMu.Unlock()
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": err.Error()})
			return
		}
		if next.DataDir != "" {
			if err := savePolicyOverrideFile(next.DataDir, ov); err != nil {
				d.psMu.Unlock()
				w.WriteHeader(http.StatusInternalServerError)
				writeJSON(w, map[string]string{"error": err.Error()})
				return
			}
		}
		st.SetConfig(&next)
		siteName := next.SiteName
		d.psMu.Unlock()
		d.notifyPolicyRefresh(siteName)
		d.recordAudit(p, "tactical_whitelist_route", pfx, "action=monitor site="+siteName)
		writeJSON(w, map[string]any{
			"status":       "route_monitored",
			"action":       action,
			"route_prefix": pfx,
			"site":         siteName,
		})

	default:
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "unsupported_tactical_action"})
	}
}
