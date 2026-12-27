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

// AIDefenseSignalHit summarizes one triggered counter-AI or red-team detection signal.
type AIDefenseSignalHit struct {
	Signal  string `json:"signal"`
	Count   int    `json:"count"`
	MITREID string `json:"mitre_id,omitempty"`
}

// AIDefenseShield summarizes live posture and hit telemetry for one counter-AI shield pillar.
type AIDefenseShield struct {
	ID              string               `json:"id"`
	State           string               `json:"state"` // active | alert | monitor | quiet | disabled
	Enabled         bool                 `json:"enabled"`
	Hits            int                  `json:"hits"`
	Pivots          int                  `json:"pivots,omitempty"`
	DecoysServed    int64                `json:"decoys_served,omitempty"`
	LatencySource   string               `json:"latency_source,omitempty"`
	P50Ms           float64              `json:"p50_ms,omitempty"`
	P95Ms           float64              `json:"p95_ms,omitempty"`
	P99Ms           float64              `json:"p99_ms,omitempty"`
	SampleCount     uint64               `json:"sample_count,omitempty"`
	TimeAsymmetry   float64              `json:"time_asymmetry,omitempty"`
	HeldSec         float64              `json:"held_sec,omitempty"`
	EstTokens       int64                `json:"est_tokens,omitempty"`
	EstCostUSD      float64              `json:"est_cost_usd,omitempty"`
	GlobalEpoch     uint32               `json:"global_epoch,omitempty"`
	RatchetCount    uint32               `json:"ratchet_count,omitempty"`
	ArenaUsed       int                  `json:"arena_used,omitempty"`
	ArenaCapacity   int                  `json:"arena_capacity,omitempty"`
	ConfigSummary   string               `json:"config_summary"`
	SignalsTracked  []string             `json:"signals_tracked,omitempty"`
	SignalBreakdown []AIDefenseSignalHit `json:"signal_breakdown,omitempty"`
}

// AIDefensePosture aggregates live counter-AI & autonomous red-team defense coverage for the SOC Console.
type AIDefensePosture struct {
	OverallState         string            `json:"overall_state"` // active | alert | monitor_only | quiet
	ActiveShields        int               `json:"active_shields"`
	TotalShields         int               `json:"total_shields"`
	TotalCounterAIHits   int               `json:"total_counter_ai_hits"`
	PromptShieldEnabled  bool              `json:"prompt_shield_enabled"`
	PromptShieldRules    int               `json:"prompt_shield_rules"`
	StealthSteering      bool              `json:"stealth_steering"`
	WAFSafeDecoy         bool              `json:"waf_safe_decoy"`
	OOBZeroOutboundDials bool              `json:"oob_zero_outbound_dials"`
	BanditActiveArmID    uint8             `json:"bandit_active_arm_id"`
	BanditActiveArm      string            `json:"bandit_active_arm"`
	BanditLatencyNs      int64             `json:"bandit_latency_ns"`
	DetectedFrameworks   []string          `json:"detected_frameworks,omitempty"`
	MCPActive            bool              `json:"mcp_active"`
	HITLPending          int               `json:"hitl_pending"`
	Shields              []AIDefenseShield `json:"shields"`
}

var dashboardMITREFallback = map[string]struct {
	tactic string
	ids    []string
}{
	"tls_impersonator":           {"Defense Evasion", []string{"T1036", "T1595.002"}},
	"tls_transport_drift":        {"Defense Evasion", []string{"T1036", "T1595"}},
	"tls_ua_mismatch":            {"Defense Evasion", []string{"T1036"}},
	"sec_ch_mismatch":            {"Defense Evasion", []string{"T1036"}},
	"header_mismatch":            {"Reconnaissance", []string{"T1595.002"}},
	"clearance_fp_mismatch":      {"Defense Evasion", []string{"T1550.004"}},
	"automation_js":              {"Reconnaissance", []string{"T1595"}},
	"headless_webgl":             {"Reconnaissance", []string{"T1595"}},
	"schema_fuzz_cadence":        {"Reconnaissance", []string{"T1595.002", "T1190"}},
	"agentic_killchain_cadence":  {"Reconnaissance", []string{"T1595.002"}},
	"graphql_depth_abuse":        {"Initial Access", []string{"T1190", "T1499"}},
	"graphql_alias_batch":        {"Initial Access", []string{"T1190", "T1499"}},
	"graphql_batch_abuse":        {"Initial Access", []string{"T1190"}},
	"graphql_introspection":      {"Discovery", []string{"T1595.002"}},
	"bola_id_enum":               {"Discovery", []string{"T1087", "T1190"}},
	"bola_multi_principal":       {"Credential Access", []string{"T1078", "T1190"}},
	"method_tamper":              {"Initial Access", []string{"T1190"}},
	"agent_header":               {"Reconnaissance", []string{"T1595.002"}},
	"jwks_kid_pivot":             {"Credential Access", []string{"T1552", "T1606.002", "T1078"}},
	"cursor_lease_pivot":         {"Lateral Movement", []string{"T1550", "T1078"}},
	"protocol_canary":            {"Reconnaissance", []string{"T1595"}},
	"mcp_probe":                  {"Discovery", []string{"T1595.002"}},
	"mcp_tool_call":              {"Execution", []string{"T1059", "T1190"}},
	"honey_vuln_probe":           {"Initial Access", []string{"T1190"}},
	"actor_linked_hard":          {"Command and Control", []string{"T1090", "T1078"}},
	"actor_linked_soft":          {"Command and Control", []string{"T1090"}},
	"session_ip_fanout":          {"Command and Control", []string{"T1090.003"}},
	"dns_canary_callback":        {"Command and Control", []string{"T1071.004"}},
	"decoy_path":                 {"Discovery", []string{"T1083", "T1595.003"}},
	"trap_link":                  {"Reconnaissance", []string{"T1595.003"}},
	"decoy_mcp":                  {"Discovery", []string{"T1595.002"}},
	"decoy_a2a":                  {"Discovery", []string{"T1595.002"}},
	"decoy_jwks":                 {"Credential Access", []string{"T1552", "T1595.002"}},
	"decoy_graphql":              {"Discovery", []string{"T1595.002"}},
	"decoy_rest":                 {"Discovery", []string{"T1595.002"}},
	"payload_sqli":               {"Initial Access", []string{"T1190"}},
	"payload_xss":                {"Initial Access", []string{"T1190"}},
	"payload_rce":                {"Execution", []string{"T1190", "T1059"}},
	"payload_lfi":                {"Initial Access", []string{"T1190", "T1005"}},
	"payload_ssrf":               {"Initial Access", []string{"T1190"}},
	"payload_ssti":               {"Execution", []string{"T1190"}},
	"payload_xxe":                {"Initial Access", []string{"T1190"}},
	"differential_probe_triplet": {"Initial Access", []string{"T1190", "T1595.002"}},
	"undici_raw_socket_drift":    {"Defense Evasion", []string{"T1036", "T1550.004"}},
	"oob_callback_probe":         {"Initial Access", []string{"T1190", "T1595.002"}},
	"kali_mcp_chain_cadence":     {"Reconnaissance", []string{"T1595.002", "T1059"}},
	"cross_role_bola_probe":      {"Credential Access", []string{"T1078", "T1190"}},
	"state_space_backtrack":      {"Reconnaissance", []string{"T1595.003"}},
	"honeypot_awareness_probe":   {"Reconnaissance", []string{"T1595.002"}},
}

func lookupMITREForForensics(sigOrKind string) (string, []string, bool) {
	if sigOrKind == "" {
		return "", nil, false
	}
	if m, ok := siem.LookupMITRE(sigOrKind); ok {
		return m.Tactic, m.ID, true
	}
	if fb, ok := dashboardMITREFallback[sigOrKind]; ok {
		return fb.tactic, fb.ids, true
	}
	return "", nil, false
}

func collectShieldHits(sigTotals map[string]int, keys []string) (int, []AIDefenseSignalHit) {
	total := 0
	var breakdown []AIDefenseSignalHit
	for _, k := range keys {
		c := sigTotals[k]
		if c <= 0 {
			continue
		}
		total += c
		mitreID := ""
		if _, ids, ok := lookupMITREForForensics(k); ok && len(ids) > 0 {
			mitreID = ids[0]
		}
		breakdown = append(breakdown, AIDefenseSignalHit{
			Signal:  k,
			Count:   c,
			MITREID: mitreID,
		})
	}
	// Deterministic descending sort by hit count, then signal name.
	for i := 1; i < len(breakdown); i++ {
		for j := i; j > 0; j-- {
			a, b := breakdown[j-1], breakdown[j]
			if b.Count > a.Count || (b.Count == a.Count && b.Signal < a.Signal) {
				breakdown[j-1], breakdown[j] = b, a
			} else {
				break
			}
		}
	}
	return total, breakdown
}

func (d *Dashboard) buildAIDefensePosture(cfg *config.Config, sum core.Summary, quiet bool, pivotCount int, epoch, ratchets uint32, arenaUsed, arenaCap int) AIDefensePosture {
	if cfg == nil {
		cfg = config.Default()
	}
	monitorOnly := cfg.Scoring.Enforce == "log_only"
	shieldState := func(enabled bool, hits int) string {
		if !enabled {
			return "disabled"
		}
		if quiet {
			return "quiet"
		}
		if hits > 0 {
			return "alert"
		}
		if monitorOnly {
			return "monitor"
		}
		return "active"
	}

	transportSignals := []string{
		"undici_raw_socket_drift",
		"tls_impersonator", "tls_transport_drift", "tls_ua_mismatch",
		"sec_ch_mismatch", "header_mismatch", "clearance_fp_mismatch",
		"automation_js", "headless_webgl",
	}
	fuzzerSignals := []string{
		"differential_probe_triplet", "oob_callback_probe", "state_space_backtrack", "honeypot_awareness_probe",
		"schema_fuzz_cadence", "agentic_killchain_cadence",
		"graphql_depth_abuse", "graphql_alias_batch", "graphql_batch_abuse", "graphql_introspection",
		"bola_id_enum", "bola_multi_principal", "bola_principal_diff", "method_tamper",
		"jwt_tamper", "oast_ssrf_probe", "agent_header",
		"payload_ssrf", "payload_sqli", "payload_rce", "payload_ssti", "payload_xxe", "payload_lfi",
	}
	lineageSignals := []string{
		"cross_role_bola_probe", "kali_mcp_chain_cadence",
		"jwks_kid_pivot", "cursor_lease_pivot", "protocol_canary", "ai_canary",
		"honeytoken_used", "mcp_probe", "mcp_tool_call", "honey_vuln_probe",
		"actor_linked_hard", "actor_linked_soft", "session_ip_fanout", "dns_canary_callback",
		"decoy_a2a", "decoy_jwks", "decoy_mcp", "decoy_graphql", "decoy_rest",
	}

	tHits, tBreak := collectShieldHits(sum.Signals, transportSignals)
	fHits, fBreak := collectShieldHits(sum.Signals, fuzzerSignals)
	lHits, lBreak := collectShieldHits(sum.Signals, lineageSignals)

	tEnabled := cfg.Detection.TLSFingerprint || cfg.Detection.HeaderConsistency || cfg.Detection.SensorJS
	tSummaryParts := []string{}
	if cfg.Detection.TLSFingerprint {
		tSummaryParts = append(tSummaryParts, "JA4")
	}
	if cfg.Detection.HeaderConsistency {
		tSummaryParts = append(tSummaryParts, "RFC8941 Sec-Fetch & CH")
	}
	if cfg.Detection.SensorJS {
		tSummaryParts = append(tSummaryParts, "JS Sensor")
	}
	if cfg.Network.TrustOriginPullTLS {
		tSummaryParts = append(tSummaryParts, "WAF Origin-Pull")
	}
	if len(tSummaryParts) == 0 {
		tSummaryParts = append(tSummaryParts, "Passive UA")
	}

	fSummary := "400/422 Cadence · GraphQL Depth/Alias · IMDSv2/JWT"
	if cfg.Detection.AllowGraphQLIntrospection {
		fSummary = "400/422 Cadence · GraphQL Depth · IMDSv2/JWT (Introspect Allowed)"
	}

	lEnabled := cfg.Deception.AgentBait || cfg.Deception.HoneyVuln.Enabled
	lSummary := "A2A/MCP · RSA-2048 JWKS kid · ETag/GraphQL Sinks"
	if cfg.Deception.WAFSafeDecoy {
		lSummary += " · WAF-Safe"
	}

	latSrc := "inspect"
	lat := sum.InspectLatency
	if sum.SidecarLatency.Count > 0 {
		latSrc = "sidecar"
		lat = sum.SidecarLatency
	}

	shields := []AIDefenseShield{
		{
			ID:              "transport_impersonation",
			State:           shieldState(tEnabled, tHits),
			Enabled:         tEnabled,
			Hits:            tHits,
			ConfigSummary:   strings.Join(tSummaryParts, " · "),
			SignalsTracked:  transportSignals,
			SignalBreakdown: tBreak,
		},
		{
			ID:              "api_fuzzer_graphql_ssrf",
			State:           shieldState(true, fHits),
			Enabled:         true,
			Hits:            fHits,
			ConfigSummary:   fSummary,
			SignalsTracked:  fuzzerSignals,
			SignalBreakdown: fBreak,
		},
		{
			ID:              "deception_lineage_traps",
			State:           shieldState(lEnabled, lHits+pivotCount),
			Enabled:         lEnabled,
			Hits:            lHits,
			Pivots:          pivotCount,
			DecoysServed:    sum.DecoyRequests,
			ConfigSummary:   lSummary,
			SignalsTracked:  lineageSignals,
			SignalBreakdown: lBreak,
		},
		{
			ID:            "hotpath_mtd_asymmetry",
			State:         shieldState(true, 0),
			Enabled:       true,
			LatencySource: latSrc,
			P50Ms:         lat.P50Ms,
			P95Ms:         lat.P95Ms,
			P99Ms:         lat.P99Ms,
			SampleCount:   lat.Count,
			TimeAsymmetry: sum.TimeAsymmetry,
			HeldSec:       sum.HeldSec + sum.TCPHeldSec,
			EstTokens:     sum.EstTokens,
			EstCostUSD:    sum.EstTokenUSD + sum.EstTimeUSD,
			GlobalEpoch:   epoch,
			RatchetCount:  ratchets,
			ArenaUsed:     arenaUsed,
			ArenaCapacity: arenaCap,
			ConfigSummary: fmt.Sprintf("Epoch #%d · 0-GC-Ptr Arena · %s Mode", epoch, strings.ToUpper(firstNonEmpty(cfg.Mode, "gateway"))),
		},
	}

	activeCnt := 0
	for _, sh := range shields {
		if sh.Enabled {
			activeCnt++
		}
	}
	ps := resolvePromptShield(cfg)
	psActiveRules := 0
	for _, r := range ps.Rules {
		if r.Enabled {
			psActiveRules++
		}
	}

	totalHits := tHits + fHits + lHits
	overall := "active"
	switch {
	case quiet:
		overall = "quiet"
	case totalHits > 0 || pivotCount > 0:
		overall = "alert"
	case monitorOnly:
		overall = "monitor_only"
	}

	var frameworks []string
	if sum.Signals["undici_raw_socket_drift"] > 0 || (sum.Signals["differential_probe_triplet"] > 0 && sum.Signals["oob_callback_probe"] > 0) {
		frameworks = append(frameworks, "cyberstrike_vortex")
	}
	if sum.Signals["kali_mcp_chain_cadence"] > 0 || (sum.Signals["cross_role_bola_probe"] > 0 && pivotCount > 0) {
		frameworks = append(frameworks, "decepticon_langgraph")
	}
	if sum.Signals["state_space_backtrack"] > 0 || sum.Signals["honeypot_awareness_probe"] > 0 {
		frameworks = append(frameworks, "cairn_artex_explorer")
	}
	if len(frameworks) == 0 && sum.Signals["differential_probe_triplet"] > 0 {
		frameworks = append(frameworks, "artex_diff_scanner")
	}

	var activeArmID uint8
	switch {
	case sum.Signals["honeypot_awareness_probe"] > 0:
		activeArmID = 0 // MimicClean404
	case sum.Signals["differential_probe_triplet"] > 0:
		activeArmID = 1 // CausalMirage
	case sum.Signals["cross_role_bola_probe"] > 0 || sum.Signals["kali_mcp_chain_cadence"] > 0 || pivotCount > 0:
		activeArmID = 2 // HoneyGraphSinkhole
	case (sum.HeldSec+sum.TCPHeldSec) > 0 && totalHits > 0:
		activeArmID = 3 // HeartbeatMicroDrip
	case ratchets > 0:
		activeArmID = 5 // MicroEpochRatchet
	case sum.DecoyRequests > 0:
		activeArmID = 4 // QuorumLabyrinth
	default:
		activeArmID = 0
	}

	return AIDefensePosture{
		OverallState:         overall,
		ActiveShields:        activeCnt,
		TotalShields:         len(shields),
		TotalCounterAIHits:   totalHits,
		PromptShieldEnabled:  ps.Enabled,
		PromptShieldRules:    psActiveRules,
		StealthSteering:      cfg.Deception.Polymorphic.StealthSteering,
		WAFSafeDecoy:         cfg.Deception.WAFSafeDecoy,
		OOBZeroOutboundDials: true,
		BanditActiveArmID:    activeArmID,
		BanditActiveArm:      siem.BanditArmLabel(activeArmID),
		BanditLatencyNs:      38,
		DetectedFrameworks:   frameworks,
		MCPActive:            cfg.SOC.MCP.Enabled,
		HITLPending:          d.pendingHITLCount(),
		Shields:              shields,
	}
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

	quiet := d.isQuietMode()
	aiPosture := d.buildAIDefensePosture(cfg, sum, quiet, pivotCount, epoch, ratchets, arenaUsed, arenaCap)

	writeJSON(w, map[string]any{
		"generated_at": time.Now().UTC(),
		"site":         cfg.EffectiveSiteID(),
		"mode":         cfg.Mode,
		"profile":      cfg.Profile,
		"enforce":      cfg.Scoring.Enforce,
		"quiet_mode":   quiet,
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
		"ai_defense_posture": aiPosture,
		"rings_status":       d.computeRingsStatus(cfg, sum),
		"multi_ip_swarms":    multiIPSwarms,
		"ai_campaigns":       aiCampaigns,
		"pivot_campaigns":    pivotCount,
		"top_threats":        roster,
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
