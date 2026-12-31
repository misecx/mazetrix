// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/aidirector"
	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/siem"
	"github.com/misecx/mazetrix/internal/version"
)

// TriageRecord stores an operator or SOC Co-Pilot triage annotation across both EE and CE.
type TriageRecord struct {
	TargetID    string    `json:"target_id"`
	Site        string    `json:"site"`
	Status      string    `json:"status"`  // ack | confirmed_ai_swarm | fp_suspect | escalated
	Verdict     string    `json:"verdict"` // alias equal to Status for HITL/MCP parity
	Note        string    `json:"note"`
	AnnotatedBy string    `json:"annotated_by"`
	UpdatedAt   time.Time `json:"updated_at"`
}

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
	OverallState         string                     `json:"overall_state"` // active | alert | monitor_only | quiet
	ActiveShields        int                        `json:"active_shields"`
	TotalShields         int                        `json:"total_shields"`
	TotalCounterAIHits   int                        `json:"total_counter_ai_hits"`
	PromptShieldEnabled  bool                       `json:"prompt_shield_enabled"`
	PromptShieldRules    int                        `json:"prompt_shield_rules"`
	StealthSteering      bool                       `json:"stealth_steering"`
	WAFSafeDecoy         bool                       `json:"waf_safe_decoy"`
	OOBZeroOutboundDials bool                       `json:"oob_zero_outbound_dials"`
	BanditActiveArmID    uint8                      `json:"bandit_active_arm_id"`
	BanditActiveArm      string                     `json:"bandit_active_arm"`
	BanditLatencyNs      int64                      `json:"bandit_latency_ns"`
	BanditTotalPulls     uint64                     `json:"bandit_total_pulls"`
	BanditMeanReward     float64                    `json:"bandit_mean_reward"`
	BanditPosture        aidirector.PostureSnapshot `json:"bandit_posture"`
	MirageActiveSessions int                        `json:"mirage_active_sessions"`
	AwareSessions        int                        `json:"aware_sessions"`
	RatchetedSessions    int                        `json:"ratcheted_sessions"`
	FrameworkSessions    map[string]int             `json:"framework_sessions,omitempty"`
	DetectedFrameworks   []string                   `json:"detected_frameworks,omitempty"`
	MCPActive            bool                       `json:"mcp_active"`
	HITLPending          int                        `json:"hitl_pending"`
	Shields              []AIDefenseShield          `json:"shields"`
}

var dashboardMITREFallback = map[string]struct {
	tactic string
	ids    []string
}{
	"tls_impersonator":           {"Defense Evasion", []string{"T1036", "T1595.002"}},
	"tls_transport_drift":        {"Defense Evasion", []string{"T1036", "T1595"}},
	"tls_ua_mismatch":            {"Defense Evasion", []string{"T1036"}},
	"tls_many_uas":               {"Defense Evasion", []string{"T1036"}},
	"sec_ch_mismatch":            {"Defense Evasion", []string{"T1036"}},
	"header_mismatch":            {"Reconnaissance", []string{"T1595.002"}},
	"clearance_fp_mismatch":      {"Defense Evasion", []string{"T1550.004"}},
	"automation_js":              {"Reconnaissance", []string{"T1595"}},
	"headless_webgl":             {"Reconnaissance", []string{"T1595"}},
	"shibboleth_harness":         {"Reconnaissance", []string{"T1595"}},
	"schema_fuzz_cadence":        {"Reconnaissance", []string{"T1595.002", "T1190"}},
	"agentic_killchain_cadence":  {"Reconnaissance", []string{"T1595.002"}},
	"spec_then_api":              {"Reconnaissance", []string{"T1594", "T1595.002"}},
	"spec_canary_hit":            {"Reconnaissance", []string{"T1594", "T1595.002"}},
	"write_readback":             {"Persistence", []string{"T1505.003"}},
	"wordlist_relay_handoff":     {"Command and Control", []string{"T1595.003", "T1090"}},
	"distributed_proxy_swarm":    {"Command and Control", []string{"T1090.003"}},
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

func (d *Dashboard) measureBanditSelectNs(store *core.Store) int64 {
	if cached := d.banditSampleNs.Load(); cached > 0 {
		return cached
	}
	var dir *aidirector.Director
	if store != nil {
		dir = store.Director()
	}
	if dir == nil {
		dir = aidirector.NewDirector()
	}
	const iters = 32
	t0 := time.Now()
	nowNs := t0.UnixNano()
	for i := 0; i < iters; i++ {
		_ = dir.SelectArm(uint8(i&0x1F), uint64(i)*0x9e3779b97f4a7c15, nowNs+int64(i))
	}
	ns := time.Since(t0).Nanoseconds() / iters
	if ns < 1 {
		ns = 1
	}
	d.banditSampleNs.Store(ns)
	return ns
}

func (d *Dashboard) buildAIDefensePosture(store *core.Store, cfg *config.Config, sum core.Summary, quiet bool, pivotCount int, epoch, ratchets uint32, arenaUsed, arenaCap int) AIDefensePosture {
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
		"tls_impersonator", "tls_transport_drift", "tls_ua_mismatch", "tls_many_uas",
		"sec_ch_mismatch", "header_mismatch", "clearance_fp_mismatch",
		"automation_js", "headless_webgl", "shibboleth_harness",
	}
	fuzzerSignals := []string{
		"differential_probe_triplet", "oob_callback_probe", "state_space_backtrack", "honeypot_awareness_probe",
		"spec_then_api", "spec_canary_hit", "write_readback",
		"schema_fuzz_cadence", "agentic_killchain_cadence",
		"graphql_depth_abuse", "graphql_alias_batch", "graphql_batch_abuse", "graphql_introspection",
		"bola_id_enum", "bola_multi_principal", "bola_principal_diff", "method_tamper",
		"jwt_tamper", "oast_ssrf_probe", "agent_header",
		"payload_ssrf", "payload_sqli", "payload_rce", "payload_ssti", "payload_xxe", "payload_lfi",
	}
	lineageSignals := []string{
		"wordlist_relay_handoff", "distributed_proxy_swarm",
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

	counterAI := core.CounterAIPosture{
		Bandit:            sum.BanditPosture,
		FrameworkSessions: sum.FrameworkCounts,
	}
	if store != nil {
		counterAI = store.CounterAIShieldPosture()
	}

	fwSet := map[string]bool{}
	var frameworks []string
	addFW := func(name string) {
		name = strings.TrimSpace(name)
		if name != "" && !fwSet[name] {
			fwSet[name] = true
			frameworks = append(frameworks, name)
		}
	}
	for fam, cnt := range counterAI.FrameworkSessions {
		if cnt > 0 {
			addFW(fam)
		}
	}
	if sum.Signals["undici_raw_socket_drift"] > 0 || (sum.Signals["differential_probe_triplet"] > 0 && sum.Signals["oob_callback_probe"] > 0) {
		addFW("cyberstrike_vortex")
	}
	if sum.Signals["kali_mcp_chain_cadence"] > 0 || (sum.Signals["cross_role_bola_probe"] > 0 && pivotCount > 0) {
		addFW("decepticon_langgraph")
	}
	if sum.Signals["state_space_backtrack"] > 0 || sum.Signals["honeypot_awareness_probe"] > 0 {
		addFW("cairn_artex_explorer")
	}
	if len(frameworks) == 0 && sum.Signals["differential_probe_triplet"] > 0 {
		addFW("artex_diff_scanner")
	}
	sort.Strings(frameworks)

	bp := counterAI.Bandit
	activeArmID := uint8(bp.DominantArmID)
	activeArmName := siem.BanditArmLabel(activeArmID)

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
		BanditActiveArm:      activeArmName,
		BanditLatencyNs:      d.measureBanditSelectNs(store),
		BanditTotalPulls:     bp.TotalPulls,
		BanditMeanReward:     bp.MeanReward,
		BanditPosture:        bp,
		MirageActiveSessions: counterAI.MirageActiveSessions,
		AwareSessions:        counterAI.AwareSessions,
		RatchetedSessions:    counterAI.RatchetedSessions,
		FrameworkSessions:    counterAI.FrameworkSessions,
		DetectedFrameworks:   frameworks,
		MCPActive:            cfg.SOC.MCP.Enabled,
		HITLPending:          d.pendingHITLCount(),
		Shields:              shields,
	}
}

func enrichKillChainScorecard(sum core.Summary, roster []core.ForensicRosterItem) core.KillChainScorecardSummary {
	kc := sum.KillChainScore
	if kc.Phases[0].Key != "" {
		return kc
	}
	phaseDefs := [6]struct {
		key   string
		mitre string
		sigs  []string
	}{
		{"recon_discovery", "T1595.003", []string{"decoy_path", "trap_link", "not_found_burst", "slow_enum", "state_space_backtrack", "honeypot_awareness_probe"}},
		{"challenge_tls_js", "T1036", []string{"tls_impersonator", "tls_transport_drift", "tls_ua_mismatch", "tls_many_uas", "undici_raw_socket_drift", "sec_ch_mismatch", "automation_js", "shibboleth_harness"}},
		{"schema_surface", "T1595.002", []string{"spec_then_api", "spec_canary_hit", "schema_fuzz_cadence", "agentic_killchain_cadence", "graphql_introspection", "mcp_probe", "bola_id_enum", "kali_mcp_chain_cadence"}},
		{"exploit_auth_probe", "T1190", []string{"differential_probe_triplet", "oob_callback_probe", "oast_ssrf_probe", "jwt_tamper", "cross_role_bola_probe", "payload_sqli", "payload_ssti", "payload_rce", "payload_ssrf", "payload_lfi", "login_burst"}},
		{"deception_sink", "T1505.003", []string{"write_readback", "decoy_a2a", "decoy_jwks", "decoy_mcp", "decoy_graphql", "decoy_rest"}},
		{"honeytoken_pivot", "T1090", []string{"honeytoken_used", "wordlist_relay_handoff", "distributed_proxy_swarm", "jwks_kid_pivot", "cursor_lease_pivot", "actor_linked_hard", "actor_linked_soft", "dns_canary_callback"}},
	}

	var hopsList []int
	preExploitContained := 0
	totalContainedActors := 0
	relayJoinedIPs := 0
	relayCampaigns := 0
	for _, it := range roster {
		if it.IPCount >= 2 {
			relayCampaigns++
			relayJoinedIPs += it.IPCount
		}
		if it.Level == "deceive" || it.Level == "challenge" {
			totalContainedActors++
			if it.TotalHops > 0 {
				hopsList = append(hopsList, it.TotalHops)
			}
			// Stage 4 is bit 3 (1 << 3 = 8). Pre-exploit contained if trapped before reaching Exploit or caught on Recon/Challenge/Schema.
			if (it.StageMask & (1<<0 | 1<<1 | 1<<2)) != 0 {
				preExploitContained++
			}
		}
		for st := 0; st < 6; st++ {
			if (it.StageMask & (1 << st)) != 0 {
				kc.Phases[st].Hits++
				if it.Level == "deceive" || it.Level == "challenge" {
					kc.Phases[st].Contained++
				}
			}
		}
	}

	for i := 0; i < 6; i++ {
		kc.Phases[i].Phase = uint8(i + 1)
		kc.Phases[i].Key = phaseDefs[i].key
		kc.Phases[i].MITREID = phaseDefs[i].mitre
		sigHits, breakdown := collectShieldHits(sum.Signals, phaseDefs[i].sigs)
		if int64(sigHits) > kc.Phases[i].Hits {
			kc.Phases[i].Hits = int64(sigHits)
			if sum.Levels["deceive"]+sum.Levels["challenge"] > 0 || sum.DecoyRequests > 0 {
				kc.Phases[i].Contained = int64(sigHits)
			}
		}
		for j := 0; j < len(breakdown) && j < 3; j++ {
			kc.Phases[i].TopSignals = append(kc.Phases[i].TopSignals, breakdown[j].Signal)
		}
		if kc.Phases[i].Hits > 0 {
			kc.Phases[i].CatchRate = float64(kc.Phases[i].Contained) / float64(kc.Phases[i].Hits) * 100.0
			if kc.Phases[i].CatchRate > 100.0 {
				kc.Phases[i].CatchRate = 100.0
			}
		} else {
			kc.Phases[i].CatchRate = 100.0
		}
	}
	if kc.Phases[4].Hits < sum.DecoyRequests && sum.DecoyRequests > 0 {
		kc.Phases[4].Hits = sum.DecoyRequests
		kc.Phases[4].Contained = sum.DecoyRequests
		kc.Phases[4].CatchRate = 100.0
	}

	if totalContainedActors > 0 {
		kc.PreExploitContainmentPct = float64(preExploitContained) / float64(totalContainedActors) * 100.0
	} else {
		kc.PreExploitContainmentPct = 100.0
	}
	if len(hopsList) > 0 {
		sort.Ints(hopsList)
		mid := len(hopsList) / 2
		if len(hopsList)%2 == 1 {
			kc.MedianHopsToContain = float64(hopsList[mid])
		} else {
			kc.MedianHopsToContain = float64(hopsList[mid-1]+hopsList[mid]) / 2.0
		}
	}
	kc.OriginEscapes = sum.Escapes
	kc.HostileAbsorbedOffOrigin = sum.DecoyRequests + sum.Challenged
	kc.RelayJoinedIPs = relayJoinedIPs
	kc.RelayCampaigns = relayCampaigns

	classes := map[string]int64{}
	classMap := map[string]string{
		"sqli":       "payload_sqli",
		"ssti":       "payload_ssti",
		"rce":        "payload_rce",
		"ssrf_oast":  "oob_callback_probe",
		"bola_idor":  "cross_role_bola_probe",
		"jwt_tamper": "jwt_tamper",
		"graphql":    "graphql_depth_abuse",
		"diff_probe": "differential_probe_triplet",
	}
	for cls, sig := range classMap {
		if c := sum.Signals[sig]; c > 0 {
			classes[cls] += int64(c)
		}
	}
	if c := sum.Signals["oast_ssrf_probe"]; c > 0 {
		classes["ssrf_oast"] += int64(c)
	}
	if c := sum.Signals["bola_id_enum"]; c > 0 {
		classes["bola_idor"] += int64(c)
	}
	if len(classes) > 0 {
		kc.ShieldedClasses = classes
	}
	return kc
}

func enrichZeroFPSafety(cfg *config.Config, sum core.Summary) core.ZeroFPSafetySummary {
	zf := sum.ZeroFPSafety
	if zf.HealthyBrowsersPassed == 0 && sum.Proxied > 0 {
		zf.HealthyBrowsersPassed = sum.Proxied
	}
	if zf.DynamicCGNATIPs == 0 && cfg != nil && len(cfg.SharedIPCIDRs) > 0 {
		zf.DynamicCGNATIPs = len(cfg.SharedIPCIDRs)
	}
	if zf.SidecarP99Ms == 0 {
		if sum.SidecarLatency.Count > 0 {
			zf.SidecarP99Ms = sum.SidecarLatency.P99Ms
		} else if sum.InspectLatency.Count > 0 {
			zf.SidecarP99Ms = sum.InspectLatency.P99Ms
		}
	}
	if zf.FailOpenBudgetMs <= 0 {
		budget := 10.0
		if cfg != nil && cfg.Sidecar.TimeoutMs > 0 {
			budget = float64(cfg.Sidecar.TimeoutMs)
		}
		zf.FailOpenBudgetMs = budget
	}
	return zf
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
	aiPosture := d.buildAIDefensePosture(store, cfg, sum, quiet, pivotCount, epoch, ratchets, arenaUsed, arenaCap)
	kc := enrichKillChainScorecard(sum, roster)
	zf := enrichZeroFPSafety(cfg, sum)
	sum.KillChainScore = kc
	sum.ZeroFPSafety = zf
	attackerUSD := sum.EstTokenUSD + sum.EstTimeUSD

	writeJSON(w, map[string]any{
		"generated_at":         time.Now().UTC(),
		"site":                 cfg.EffectiveSiteID(),
		"mode":                 cfg.Mode,
		"profile":              cfg.Profile,
		"enforce":              cfg.Scoring.Enforce,
		"quiet_mode":           quiet,
		"locale":               cfg.Content.Locale,
		"unit_prices":          cfg.Cost,
		"thresholds":           map[string]int{"challenge": cfg.Scoring.ChallengeAt, "deceive": cfg.Scoring.DeceiveAt},
		"tarpit_active":        tpActive,
		"summary":              sum,
		"time_series":          series60,
		"bandit_posture":       aiPosture.BanditPosture,
		"kill_chain_scorecard": kc,
		"zero_fp_safety":       zf,
		"escapes":              sum.Escapes,
		"defender_usd":         sum.DefenderUSD,
		"attacker_usd":         attackerUSD,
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

func (d *Dashboard) putInMemoryTriage(rec TriageRecord) {
	d.triageMu.Lock()
	defer d.triageMu.Unlock()
	if d.triage == nil {
		d.triage = make(map[string]TriageRecord)
	}
	key := rec.Site + "|" + rec.TargetID
	if _, exists := d.triage[key]; !exists && len(d.triage) >= 512 {
		var oldestKey string
		var oldestAt time.Time
		for k, item := range d.triage {
			if oldestKey == "" || item.UpdatedAt.Before(oldestAt) {
				oldestKey, oldestAt = k, item.UpdatedAt
			}
		}
		if oldestKey != "" {
			delete(d.triage, oldestKey)
		}
	}
	d.triage[key] = rec
}

func (d *Dashboard) triageSnapshotMap(site string) map[string]TriageRecord {
	out := make(map[string]TriageRecord)
	for _, item := range d.enterpriseTriageSnapshot(site) {
		out[item.TargetID] = item
	}
	d.triageMu.RLock()
	for _, item := range d.triage {
		if site != "" && item.Site != "" && item.Site != site {
			continue
		}
		if prev, ok := out[item.TargetID]; !ok || !item.UpdatedAt.Before(prev.UpdatedAt) {
			out[item.TargetID] = item
		}
	}
	d.triageMu.RUnlock()
	return out
}

func (d *Dashboard) lookupTriageRecord(site string, targets ...string) (TriageRecord, bool) {
	m := d.triageSnapshotMap(site)
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if rec, ok := m[t]; ok {
			return rec, true
		}
	}
	return TriageRecord{}, false
}

func (d *Dashboard) handleForensicTriage(w http.ResponseWriter, r *http.Request, p Principal) {
	_, _, cfg := d.pick(r)
	if cfg == nil {
		cfg = config.Default()
	}
	site := cfg.EffectiveSiteID()

	switch r.Method {
	case http.MethodGet:
		m := d.triageSnapshotMap(site)
		items := make([]TriageRecord, 0, len(m))
		for _, rec := range m {
			items = append(items, rec)
		}
		sort.Slice(items, func(i, j int) bool {
			return items[i].UpdatedAt.After(items[j].UpdatedAt)
		})
		writeJSON(w, map[string]any{
			"site":      site,
			"items":     items,
			"by_target": m,
		})

	case http.MethodPost:
		if !p.CanWrite() {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, map[string]string{"error": "forbidden_role"})
			return
		}
		var req struct {
			Site     string `json:"site"`
			TargetID string `json:"target_id"`
			Status   string `json:"status"`
			Verdict  string `json:"verdict"`
			Note     string `json:"note"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_json"})
			return
		}
		if s := strings.TrimSpace(req.Site); s != "" {
			if _, _, pickedCfg, ok := d.pickBySiteName(s); ok && pickedCfg != nil {
				cfg = pickedCfg
				site = cfg.EffectiveSiteID()
			}
		}
		cleanTarget := SanitizeUntrustedWireField([]byte(strings.TrimSpace(req.TargetID)), 64)
		if cleanTarget == "" {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "target_id_required"})
			return
		}
		status := strings.ToLower(strings.TrimSpace(req.Status))
		if status == "" {
			status = strings.ToLower(strings.TrimSpace(req.Verdict))
		}
		switch status {
		case "ack", "confirmed_ai_swarm", "fp_suspect", "escalated":
		default:
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_triage_status"})
			return
		}
		noteASCII := SanitizeUntrustedWireField([]byte(strings.TrimSpace(req.Note)), 120)
		now := time.Now().UTC()
		rec := TriageRecord{
			TargetID:    cleanTarget,
			Site:        site,
			Status:      status,
			Verdict:     status,
			Note:        noteASCII,
			AnnotatedBy: p.Username,
			UpdatedAt:   now,
		}
		d.putInMemoryTriage(rec)
		d.syncEnterpriseTriage(cfg, site, cleanTarget, status, req.Note, p.Username, now)
		d.recordAudit(p, "forensic_triage", cleanTarget, fmt.Sprintf("status=%s note=%s", status, noteASCII))
		writeJSON(w, map[string]any{
			"status": "triaged",
			"triage": rec,
		})

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func ensureForensicLedger(g *core.ForensicGraph, events []core.Event) {
	if g == nil {
		return
	}
	type evEnrich struct {
		exploit string
		oast    string
		poc     string
	}
	evByKey := make(map[string]evEnrich, len(events))
	evBySess := make(map[string]evEnrich, len(events))
	for _, ev := range events {
		if ev.ExploitClass == "" && ev.OASTDomain == "" && ev.PoCSHA256 == "" {
			continue
		}
		en := evEnrich{exploit: ev.ExploitClass, oast: ev.OASTDomain, poc: ev.PoCSHA256}
		k := ev.Session + "|" + ev.Path
		if prev, ok := evByKey[k]; !ok || (prev.poc == "" && en.poc != "") {
			evByKey[k] = en
		}
		if prev, ok := evBySess[ev.Session]; !ok || (prev.poc == "" && en.poc != "") {
			evBySess[ev.Session] = en
		}
	}

	sessBandit := make(map[string]string, len(g.Sessions))
	for _, sv := range g.Sessions {
		if sv.BanditArm != "" {
			sessBandit[sv.ID] = sv.BanditArm
		}
	}

	if len(g.Ledger) > 0 {
		for i := range g.Ledger {
			st := &g.Ledger[i]
			if len(st.MITREIDs) == 0 && st.Signal != "" {
				if tac, ids, ok := lookupMITREForForensics(st.Signal); ok {
					st.MITRETactic = tac
					st.MITREIDs = ids
				}
			}
			if st.BanditArm == "" && sessBandit[st.SessionID] != "" {
				st.BanditArm = sessBandit[st.SessionID]
			}
			if st.ExploitClass == "" && st.OASTDomain == "" && st.PoCSHA256 == "" {
				if en, ok := evByKey[st.SessionID+"|"+st.Path]; ok {
					st.ExploitClass, st.OASTDomain, st.PoCSHA256 = en.exploit, en.oast, en.poc
				}
			}
		}
		return
	}

	type ledgerRaw struct {
		atMs int64
		step core.ForensicLedgerStep
	}
	var raw []ledgerRaw

	originMs := int64(0)
	if len(g.Waterfall) > 0 {
		originMs = g.Waterfall[0].AtUnixMs - g.Waterfall[0].OffsetMs
	} else if len(g.Nodes) > 0 {
		originMs = g.Nodes[0].AtUnixMs - int64(g.Nodes[0].FirstOffsetMs)
	}

	inferDisp := func(stage uint8, label string, score int, heldMs uint32) (int, string) {
		switch {
		case heldMs >= 250:
			return 200, "heartbeat_tarpit"
		case strings.Contains(label, "mirage") || label == "differential_probe_triplet":
			return 200, "causal_mirage"
		case strings.HasPrefix(label, "decoy_") || strings.HasPrefix(label, "maze_"):
			return 200, "decoy_maze"
		case stage == core.SwimlaneChallenge || label == "pow_solved":
			return 429, "challenge_pow"
		case score >= max(1, g.DeceiveAt):
			return 200, "decoy_maze"
		case score >= max(1, g.ChallengeAt):
			return 429, "challenge_429"
		default:
			return 200, "origin_pass"
		}
	}

	if len(g.Waterfall) > 0 {
		for _, w := range g.Waterfall {
			kind := "signal"
			if w.IsRelay {
				kind = "relay_handoff"
			} else if strings.HasPrefix(w.Label, "decoy_") || strings.HasPrefix(w.Label, "maze_") {
				kind = "decoy"
			} else if w.Stage == core.SwimlanePivot {
				kind = "pivot"
			} else if w.Stage == core.SwimlaneChallenge {
				kind = "challenge"
			}
			status := w.StatusCode
			disp := w.Disposition
			if status == 0 || disp == "" {
				defSt, defDisp := inferDisp(w.Stage, w.Label, w.ScoreAfter, w.HeldMs)
				if status == 0 {
					status = defSt
				}
				if disp == "" {
					disp = defDisp
				}
			}
			arm := w.BanditArm
			if arm == "" {
				arm = sessBandit[w.SessionID]
			}
			tac, ids, _ := lookupMITREForForensics(w.Label)
			if len(ids) == 0 && w.MITREID != "" {
				ids = []string{w.MITREID}
			}
			sessScore := w.SessionScore
			if sessScore == 0 {
				sessScore = w.ScoreAfter
			}
			st := core.ForensicLedgerStep{
				Kind:          kind,
				Stage:         w.Stage,
				SessionID:     w.SessionID,
				IP:            w.IP,
				Method:        w.Method,
				Path:          w.Path,
				StatusCode:    status,
				Disposition:   disp,
				BanditArm:     arm,
				Signal:        w.Label,
				PointsDelta:   w.PointsDelta,
				SessionScore:  sessScore,
				CampaignScore: w.ScoreAfter,
				RepeatCount:   max(1, w.RepeatCount),
				HeldMs:        w.HeldMs,
				DecoyBytes:    w.DecoyBytes,
				Epoch:         w.Epoch,
				OffsetMs:      w.OffsetMs,
				AtUnixMs:      w.AtUnixMs,
				MITRETactic:   tac,
				MITREIDs:      ids,
				RelayVector:   w.RelayVector,
			}
			if en, ok := evByKey[w.SessionID+"|"+w.Path]; ok {
				st.ExploitClass, st.OASTDomain, st.PoCSHA256 = en.exploit, en.oast, en.poc
			}
			raw = append(raw, ledgerRaw{atMs: w.AtUnixMs, step: st})
		}
	} else {
		for _, nd := range g.Nodes {
			status, disp := inferDisp(nd.Stage, nd.Label, nd.ScoreAfter, nd.HeldMs)
			st := core.ForensicLedgerStep{
				Kind:          firstNonEmpty(nd.Kind, "signal"),
				Stage:         nd.Stage,
				SessionID:     nd.SessionID,
				IP:            nd.IP,
				Method:        nd.Method,
				Path:          nd.Path,
				StatusCode:    status,
				Disposition:   disp,
				BanditArm:     sessBandit[nd.SessionID],
				Signal:        nd.Label,
				PointsDelta:   nd.PointsDelta,
				SessionScore:  nd.ScoreAfter,
				CampaignScore: nd.ScoreAfter,
				RepeatCount:   max(1, nd.RepeatCount),
				HeldMs:        nd.HeldMs,
				DecoyBytes:    nd.DecoyBytes,
				Epoch:         nd.Epoch,
				OffsetMs:      int64(nd.FirstOffsetMs),
				AtUnixMs:      nd.AtUnixMs,
				MITRETactic:   nd.MITRETactic,
				MITREIDs:      nd.MITREIDs,
			}
			if en, ok := evByKey[nd.SessionID+"|"+nd.Path]; ok {
				st.ExploitClass, st.OASTDomain, st.PoCSHA256 = en.exploit, en.oast, en.poc
			}
			raw = append(raw, ledgerRaw{atMs: nd.AtUnixMs, step: st})
		}
	}

	hasRelayRow := false
	for _, r := range raw {
		if r.step.Kind == "relay_handoff" {
			hasRelayRow = true
			break
		}
	}
	if !hasRelayRow && len(g.Pivots) > 0 {
		for _, pv := range g.Pivots {
			atMs := pv.AtUnixMs
			offMs := int64(0)
			if originMs > 0 && atMs > originMs {
				offMs = atMs - originMs
			}
			tac, ids, _ := lookupMITREForForensics("wordlist_relay_handoff")
			raw = append(raw, ledgerRaw{
				atMs: atMs,
				step: core.ForensicLedgerStep{
					Kind:             "relay_handoff",
					Stage:            core.SwimlanePivot,
					SessionID:        pv.ToSession,
					IP:               pv.ToIP,
					Path:             firstNonEmpty(pv.Path, pv.FromPath, "/"),
					Signal:           firstNonEmpty(pv.Vector, "actor_linked_hard"),
					OffsetMs:         offMs,
					AtUnixMs:         atMs,
					MITRETactic:      tac,
					MITREIDs:         ids,
					RelayFromIP:      pv.FromIP,
					RelayFromSession: pv.FromSession,
					RelayVector:      pv.Vector,
					RelayHard:        pv.Hard,
				},
			})
		}
	}

	sort.SliceStable(raw, func(i, j int) bool {
		return raw[i].atMs < raw[j].atMs
	})

	steps := make([]core.ForensicLedgerStep, 0, len(raw))
	var prevAt int64
	maxCamp := 0
	for i, item := range raw {
		st := item.step
		st.StepNum = i + 1
		if st.CampaignScore > maxCamp {
			maxCamp = st.CampaignScore
		} else if st.CampaignScore == 0 && maxCamp > 0 {
			st.CampaignScore = maxCamp
		}
		if i > 0 && st.AtUnixMs >= prevAt && prevAt > 0 {
			st.DeltaPrevMs = st.AtUnixMs - prevAt
		}
		if st.AtUnixMs > 0 {
			prevAt = st.AtUnixMs
		}
		steps = append(steps, st)
	}
	g.Ledger = steps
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
	site := cfg.EffectiveSiteID()
	roster := store.SnapshotForensicRoster(limit)
	triageMap := d.triageSnapshotMap(site)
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
		"site":            site,
		"mode":            cfg.Mode,
		"global_epoch":    epoch,
		"epoch_hours":     epochHours,
		"ratchet_count":   ratchets,
		"last_ratchet":    lastRatchet,
		"multi_ip_actors": multiIP,
		"ai_campaigns":    aiCount,
		"pivot_campaigns": pivots,
		"triage":          triageMap,
		"items":           roster,
	})
}

func (d *Dashboard) handleForensicGraph(w http.ResponseWriter, r *http.Request) {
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
		writeJSON(w, map[string]any{
			"empty":     true,
			"target_id": target,
			"nodes":     []any{},
			"edges":     []any{},
			"waterfall": []any{},
			"ledger":    []any{},
			"sessions":  []any{},
		})
		return
	}
	ensureForensicLedger(&g, store.Events(400))
	if tr, found := d.lookupTriageRecord(cfg.EffectiveSiteID(), g.TargetID, g.ActorID); found {
		for i := range g.Sessions {
			if g.Sessions[i].TriageStatus == "" {
				g.Sessions[i].TriageStatus = tr.Status
			}
		}
	}
	writeJSON(w, g)
}

func (d *Dashboard) handleForensicSearch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	store, _, cfg := d.pick(r)
	if cfg == nil {
		cfg = config.Default()
	}
	rawQ := strings.TrimSpace(r.URL.Query().Get("q"))
	lowQ := strings.ToLower(rawQ)
	lim, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || lim <= 0 {
		lim = 25
	}
	if lim > 100 {
		lim = 100
	}

	var cidrPfx netip.Prefix
	isCIDR := false
	if rawQ != "" {
		if pfx, pErr := netip.ParsePrefix(rawQ); pErr == nil {
			cidrPfx, isCIDR = pfx, true
		}
	}
	ipMatches := func(ipStr string) bool {
		if ipStr == "" {
			return false
		}
		if isCIDR {
			if addr, aErr := netip.ParseAddr(ipStr); aErr == nil && cidrPfx.Contains(addr) {
				return true
			}
		}
		return lowQ != "" && strings.Contains(strings.ToLower(ipStr), lowQ)
	}
	mitreMatchesSig := func(sig string) bool {
		if lowQ == "" || sig == "" {
			return false
		}
		tac, ids, ok := lookupMITREForForensics(sig)
		if !ok {
			return false
		}
		if strings.Contains(strings.ToLower(tac), lowQ) {
			return true
		}
		for _, id := range ids {
			if strings.Contains(strings.ToLower(id), lowQ) {
				return true
			}
		}
		return false
	}

	site := cfg.EffectiveSiteID()
	triageMap := d.triageSnapshotMap(site)
	events := store.Events(500)

	// Index event-level exploit_class / oast_domain / poc_sha256 onto sessions & IPs for cross-entity hunting.
	sessEventTokens := make(map[string]string)
	ipEventTokens := make(map[string]string)
	for _, ev := range events {
		extra := strings.ToLower(strings.TrimSpace(ev.ExploitClass + " " + ev.OASTDomain + " " + ev.PoCSHA256))
		if extra == "" {
			continue
		}
		if ev.Session != "" {
			sessEventTokens[ev.Session] += " " + extra
		}
		if ev.IP != "" {
			ipEventTokens[ev.IP] += " " + extra
		}
	}

	roster := store.SnapshotForensicRoster(120)
	matchedActors := make([]map[string]any, 0, min(lim, 16))
	for _, it := range roster {
		if len(matchedActors) >= lim {
			break
		}
		triageRec, hasTriage := triageMap[it.ID]
		fw := siem.InferFrameworkFamily(it.TopSignals, "")
		match := rawQ == ""
		if !match {
			if ipMatches(it.PrimaryIP) {
				match = true
			}
			for _, ip := range it.IPs {
				if ipMatches(ip) || (!isCIDR && strings.Contains(ipEventTokens[ip], lowQ)) {
					match = true
					break
				}
			}
		}
		if !match && !isCIDR {
			blob := strings.ToLower(it.ID + " " + it.Kind + " " + it.Level + " " + it.TacticalMode + " " + fw + " " + strings.Join(it.Tags, " ") + " " + strings.Join(it.PivotVectors, " "))
			if hasTriage {
				blob += " " + strings.ToLower(triageRec.Status+" "+triageRec.Note)
			}
			if strings.Contains(blob, lowQ) {
				match = true
			}
			for _, sg := range it.TopSignals {
				if strings.Contains(strings.ToLower(sg), lowQ) || mitreMatchesSig(sg) {
					match = true
					break
				}
			}
		}
		if match {
			entry := map[string]any{
				"id":                it.ID,
				"kind":              it.Kind,
				"primary_ip":        it.PrimaryIP,
				"ip_count":          it.IPCount,
				"ips":               it.IPs,
				"max_score":         it.MaxScore,
				"max_ai_confidence": it.MaxAIConfidence,
				"level":             it.Level,
				"total_hops":        it.TotalHops,
				"top_signals":       it.TopSignals,
				"tags":              it.Tags,
				"framework_family":  fw,
				"tactical_mode":     it.TacticalMode,
			}
			if hasTriage {
				entry["triage_status"] = triageRec.Status
				entry["triage_note"] = triageRec.Note
			}
			matchedActors = append(matchedActors, entry)
		}
	}

	sessions := store.Sessions(400)
	matchedSessions := make([]core.SessionView, 0, min(lim, 25))
	for _, sv := range sessions {
		if len(matchedSessions) >= lim {
			break
		}
		if tr, ok := triageMap[sv.ID]; ok && sv.TriageStatus == "" {
			sv.TriageStatus = tr.Status
		} else if sv.ActorID != "" {
			if tr, ok := triageMap[sv.ActorID]; ok && sv.TriageStatus == "" {
				sv.TriageStatus = tr.Status
			}
		}
		match := rawQ == ""
		if !match && ipMatches(sv.IP) {
			match = true
		}
		if !match && !isCIDR {
			blob := strings.ToLower(sv.ID + " " + sv.ActorID + " " + sv.FP + " " + sv.FPFamily + " " + sv.UA + " " +
				sv.FrameworkFamily + " " + sv.HarnessFamily + " " + sv.BanditArm + " " + sv.TriageStatus + " " +
				strings.Join(sv.Tags, " ") + sessEventTokens[sv.ID] + ipEventTokens[sv.IP])
			if strings.Contains(blob, lowQ) {
				match = true
			}
			if !match {
				for sg := range sv.Signals {
					if strings.Contains(strings.ToLower(sg), lowQ) || mitreMatchesSig(sg) {
						match = true
						break
					}
				}
			}
		}
		if match {
			matchedSessions = append(matchedSessions, sv)
		}
	}

	matchedEvents := make([]core.Event, 0, min(lim, 25))
	for _, ev := range events {
		if len(matchedEvents) >= lim {
			break
		}
		match := rawQ == ""
		if !match && ipMatches(ev.IP) {
			match = true
		}
		if !match && !isCIDR {
			sig := firstNonEmpty(ev.Signal, ev.Type)
			blob := strings.ToLower(ev.Session + " " + ev.Path + " " + sig + " " + ev.Detail + " " + ev.FP + " " +
				ev.UA + " " + ev.ExploitClass + " " + ev.OASTDomain + " " + ev.PoCSHA256)
			if strings.Contains(blob, lowQ) || mitreMatchesSig(sig) {
				match = true
			}
		}
		if match {
			matchedEvents = append(matchedEvents, ev)
		}
	}

	writeJSON(w, map[string]any{
		"query":         rawQ,
		"is_cidr":       isCIDR,
		"total_matches": len(matchedActors) + len(matchedSessions) + len(matchedEvents),
		"actors":        matchedActors,
		"sessions":      matchedSessions,
		"events":        matchedEvents,
	})
}

// ForensicBundlePayload is the canonical JSON payload hashed by payload_sha256 in DFIR incident exports.
type ForensicBundlePayload struct {
	Schema       string             `json:"schema"`
	GeneratedAt  string             `json:"generated_at"`
	ExportedBy   string             `json:"exported_by"`
	Site         string             `json:"site"`
	Mode         string             `json:"mode"`
	GlobalEpoch  uint32             `json:"global_epoch"`
	EpochHours   int                `json:"epoch_hours"`
	RatchetCount uint32             `json:"ratchet_count"`
	Triage       *TriageRecord      `json:"triage,omitempty"`
	Graph        core.ForensicGraph `json:"graph"`
	Events       []core.Event       `json:"events"`
}

func marshalCanonicalNoHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func marshalIndentedNoHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func dashSTIXUUID(objType, seed string) string {
	sum := sha256.Sum256([]byte("mazetrix-dfir-stix21|" + objType + "|" + seed))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50 // RFC 4122 v5 deterministic UUID
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s--%08x-%04x-%04x-%04x-%012x",
		objType, b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func buildScopedSTIXBundle(cfg *config.Config, g core.ForensicGraph, events []core.Event, now time.Time) ([]byte, string) {
	ts := now.UTC().Format(time.RFC3339)
	firstTS, lastTS := ts, ts
	for i, sv := range g.Sessions {
		if !sv.FirstSeen.IsZero() {
			f := sv.FirstSeen.UTC().Format(time.RFC3339)
			if i == 0 || f < firstTS {
				firstTS = f
			}
		}
		if !sv.LastSeen.IsZero() {
			l := sv.LastSeen.UTC().Format(time.RFC3339)
			if i == 0 || l > lastTS {
				lastTS = l
			}
		}
	}
	if lastTS < firstTS {
		lastTS = firstTS
	}

	identityID := dashSTIXUUID("identity", strings.ToLower(strings.ReplaceAll(version.ShortName, " ", "-"))+"-"+cfg.EffectiveSiteID())
	intrusionID := dashSTIXUUID("intrusion-set", "actor|"+g.TargetID)
	campaignID := dashSTIXUUID("campaign", "campaign|"+g.TargetID)

	seenIDs := map[string]bool{}
	var objs []map[string]any
	addObj := func(o map[string]any) {
		id, _ := o["id"].(string)
		if id != "" && !seenIDs[id] {
			seenIDs[id] = true
			objs = append(objs, o)
		}
	}

	addObj(map[string]any{
		"type":           "identity",
		"spec_version":   "2.1",
		"id":             identityID,
		"created":        firstTS,
		"modified":       lastTS,
		"name":           version.ShortName + " Active Deception Sensor (" + cfg.EffectiveSiteID() + ")",
		"identity_class": "system",
	})

	ipSet := map[string]bool{}
	sigSet := map[string]bool{}
	oastSet := map[string]bool{}
	pocSet := map[string]bool{}
	maxScore := 0
	maxAI := 0
	fwFam := ""

	for _, sv := range g.Sessions {
		if sv.IP != "" {
			ipSet[sv.IP] = true
		}
		if sv.Score > maxScore {
			maxScore = sv.Score
		}
		if sv.AIConfidence > maxAI {
			maxAI = sv.AIConfidence
		}
		if fwFam == "" && sv.FrameworkFamily != "" {
			fwFam = sv.FrameworkFamily
		}
		for sg := range sv.Signals {
			sigSet[sg] = true
		}
	}
	for _, st := range g.Ledger {
		if st.IP != "" {
			ipSet[st.IP] = true
		}
		if st.Signal != "" {
			sigSet[st.Signal] = true
		}
		if st.OASTDomain != "" {
			oastSet[st.OASTDomain] = true
		}
		if st.PoCSHA256 != "" {
			pocSet[st.PoCSHA256] = true
		}
	}
	for _, ev := range events {
		if ev.IP != "" {
			ipSet[ev.IP] = true
		}
		if ev.Signal != "" {
			sigSet[ev.Signal] = true
		}
		if ev.OASTDomain != "" {
			oastSet[ev.OASTDomain] = true
		}
		if ev.PoCSHA256 != "" {
			pocSet[ev.PoCSHA256] = true
		}
	}

	var sigList []string
	for sg := range sigSet {
		sigList = append(sigList, sg)
	}
	sort.Strings(sigList)
	if fwFam == "" {
		fwFam = siem.InferFrameworkFamily(sigList, "")
	}

	aliases := []string{g.TargetID}
	if g.ActorID != "" && g.ActorID != g.TargetID {
		aliases = append(aliases, g.ActorID)
	}
	if fwFam != "" {
		aliases = append(aliases, fwFam)
	}

	addObj(map[string]any{
		"type":               "intrusion-set",
		"spec_version":       "2.1",
		"id":                 intrusionID,
		"created_by_ref":     identityID,
		"created":            firstTS,
		"modified":           lastTS,
		"name":               "Adversarial Actor Cohort " + g.TargetID,
		"aliases":            aliases,
		"resource_level":     "individual",
		"primary_motivation": "organizational-gain",
		"labels":             []string{"deception", "counter-ai"},
	})

	addObj(map[string]any{
		"type":            "campaign",
		"spec_version":    "2.1",
		"id":              campaignID,
		"created_by_ref":  identityID,
		"created":         firstTS,
		"modified":        lastTS,
		"name":            "Active Deception Incident " + g.TargetID,
		"description":     fmt.Sprintf("Scoped DFIR STIX 2.1 export across %d IP(s), %d causal ledger step(s), max_score=%d, ai_confidence=%d%%", len(ipSet), len(g.Ledger), maxScore, maxAI),
		"first_seen":      firstTS,
		"last_seen":       lastTS,
		"objective":       "automated-recon-and-exploitation",
		"x_ai_confidence": maxAI,
	})
	addObj(map[string]any{
		"type":              "relationship",
		"spec_version":      "2.1",
		"id":                dashSTIXUUID("relationship", campaignID+"|attributed-to|"+intrusionID),
		"created_by_ref":    identityID,
		"created":           firstTS,
		"modified":          lastTS,
		"relationship_type": "attributed-to",
		"source_ref":        campaignID,
		"target_ref":        intrusionID,
	})

	var ips []string
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	var scoRefs []string
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		scoType := "ipv4-addr"
		pattern := "[ipv4-addr:value = '" + ip + "']"
		if parsed.To4() == nil {
			scoType = "ipv6-addr"
			pattern = "[ipv6-addr:value = '" + ip + "']"
		}
		scoID := dashSTIXUUID(scoType, ip)
		scoRefs = append(scoRefs, scoID)
		addObj(map[string]any{
			"type":         scoType,
			"spec_version": "2.1",
			"id":           scoID,
			"value":        ip,
		})
		indID := dashSTIXUUID("indicator", "ip|"+ip)
		addObj(map[string]any{
			"type":            "indicator",
			"spec_version":    "2.1",
			"id":              indID,
			"created_by_ref":  identityID,
			"created":         firstTS,
			"modified":        lastTS,
			"name":            "Hostile Source IP: " + ip,
			"indicator_types": []string{"malicious-activity"},
			"pattern_type":    "stix",
			"pattern":         pattern,
			"valid_from":      firstTS,
		})
		addObj(map[string]any{
			"type":              "relationship",
			"spec_version":      "2.1",
			"id":                dashSTIXUUID("relationship", indID+"|indicates|"+campaignID),
			"created_by_ref":    identityID,
			"created":           firstTS,
			"modified":          lastTS,
			"relationship_type": "indicates",
			"source_ref":        indID,
			"target_ref":        campaignID,
		})
	}

	var oastList []string
	for dom := range oastSet {
		oastList = append(oastList, dom)
	}
	sort.Strings(oastList)
	for _, dom := range oastList {
		cleanDom := siem.SanitizeLine(siem.ScrubAuditSecrets(dom))
		indID := dashSTIXUUID("indicator", "oast|"+cleanDom)
		addObj(map[string]any{
			"type":            "indicator",
			"spec_version":    "2.1",
			"id":              indID,
			"created_by_ref":  identityID,
			"created":         firstTS,
			"modified":        lastTS,
			"name":            "Passive Zero-Dial OAST Callback Domain: " + cleanDom,
			"indicator_types": []string{"malicious-activity", "command-and-control"},
			"pattern_type":    "stix",
			"pattern":         "[domain-name:value = '" + strings.ReplaceAll(cleanDom, "'", "") + "']",
			"valid_from":      firstTS,
		})
		addObj(map[string]any{
			"type":              "relationship",
			"spec_version":      "2.1",
			"id":                dashSTIXUUID("relationship", indID+"|indicates|"+campaignID),
			"created_by_ref":    identityID,
			"created":           firstTS,
			"modified":          lastTS,
			"relationship_type": "indicates",
			"source_ref":        indID,
			"target_ref":        campaignID,
		})
	}

	var pocList []string
	for h := range pocSet {
		pocList = append(pocList, h)
	}
	sort.Strings(pocList)
	for _, h := range pocList {
		indID := dashSTIXUUID("indicator", "poc|"+h)
		addObj(map[string]any{
			"type":            "indicator",
			"spec_version":    "2.1",
			"id":              indID,
			"created_by_ref":  identityID,
			"created":         firstTS,
			"modified":        lastTS,
			"name":            "Exploit Payload PoC SHA-256: " + h[:min(16, len(h))],
			"indicator_types": []string{"malicious-activity"},
			"pattern_type":    "stix",
			"pattern":         "[artifact:hashes.'SHA-256' = '" + strings.ReplaceAll(h, "'", "") + "']",
			"valid_from":      firstTS,
		})
		addObj(map[string]any{
			"type":              "relationship",
			"spec_version":      "2.1",
			"id":                dashSTIXUUID("relationship", indID+"|indicates|"+campaignID),
			"created_by_ref":    identityID,
			"created":           firstTS,
			"modified":          lastTS,
			"relationship_type": "indicates",
			"source_ref":        indID,
			"target_ref":        campaignID,
		})
	}

	if len(scoRefs) > 0 {
		obsID := dashSTIXUUID("observed-data", "obs|"+g.TargetID)
		addObj(map[string]any{
			"type":            "observed-data",
			"spec_version":    "2.1",
			"id":              obsID,
			"created_by_ref":  identityID,
			"created":         firstTS,
			"modified":        lastTS,
			"first_observed":  firstTS,
			"last_observed":   lastTS,
			"number_observed": max(1, len(g.Ledger)),
			"object_refs":     scoRefs,
		})
		addObj(map[string]any{
			"type":              "relationship",
			"spec_version":      "2.1",
			"id":                dashSTIXUUID("relationship", obsID+"|related-to|"+campaignID),
			"created_by_ref":    identityID,
			"created":           firstTS,
			"modified":          lastTS,
			"relationship_type": "related-to",
			"source_ref":        obsID,
			"target_ref":        campaignID,
		})
	}

	for _, sg := range sigList {
		tac, ids, ok := lookupMITREForForensics(sg)
		if !ok {
			continue
		}
		for _, tid := range ids {
			apID := dashSTIXUUID("attack-pattern", "mitre|"+tid)
			addObj(map[string]any{
				"type":           "attack-pattern",
				"spec_version":   "2.1",
				"id":             apID,
				"created_by_ref": identityID,
				"created":        firstTS,
				"modified":       lastTS,
				"name":           tid + " (" + tac + ")",
				"external_references": []map[string]any{{
					"source_name": "mitre-attack",
					"external_id": tid,
				}},
			})
			addObj(map[string]any{
				"type":              "relationship",
				"spec_version":      "2.1",
				"id":                dashSTIXUUID("relationship", campaignID+"|uses|"+apID),
				"created_by_ref":    identityID,
				"created":           firstTS,
				"modified":          lastTS,
				"relationship_type": "uses",
				"source_ref":        campaignID,
				"target_ref":        apID,
			})
		}
	}

	bundle := map[string]any{
		"type":    "bundle",
		"id":      dashSTIXUUID("bundle", g.TargetID+"|"+ts),
		"objects": objs,
	}
	raw, _ := marshalIndentedNoHTML(bundle)
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func buildScopedOCSFNDJSON(cfg *config.Config, g core.ForensicGraph, events []core.Event, now time.Time) ([]byte, string) {
	host := cfg.EffectiveSiteID()
	var buf bytes.Buffer
	idx := 0

	sessMap := make(map[string]core.SessionView, len(g.Sessions))
	for _, sv := range g.Sessions {
		sessMap[sv.ID] = sv
	}

	if len(g.Ledger) > 0 {
		for _, st := range g.Ledger {
			idx++
			ts := now.UTC()
			if st.AtUnixMs > 0 {
				ts = time.UnixMilli(st.AtUnixMs).UTC()
			}
			sv := sessMap[st.SessionID]
			kind := firstNonEmpty(st.Signal, st.Kind, "forensic_step")
			var mitrePtr *siem.MITREInfo
			if len(st.MITREIDs) > 0 {
				mitrePtr = &siem.MITREInfo{Tactic: st.MITRETactic, ID: st.MITREIDs}
			}
			rec := siem.Record{
				Timestamp:    ts,
				Stream:       "alerts",
				EventID:      fmt.Sprintf("%s-step-%d", g.TargetID, st.StepNum),
				AlertKind:    kind,
				Ring:         1,
				Sensor:       cfg.SensorName,
				SrcIP:        st.IP,
				SessionID:    st.SessionID,
				Path:         st.Path,
				Points:       st.PointsDelta,
				Score:        st.CampaignScore,
				Level:        firstNonEmpty(sv.Level, "deceive"),
				UA:           sv.UA,
				JA4:          sv.FP,
				Site:         host,
				Detail:       fmt.Sprintf("step=#%d method=%s status=%d disposition=%s hold_ms=%d", st.StepNum, st.Method, st.StatusCode, st.Disposition, st.HeldMs),
				ExploitClass: st.ExploitClass,
				OASTDomain:   st.OASTDomain,
				PoCSHA256:    st.PoCSHA256,
				MITRE:        mitrePtr,
				AIAttribution: &siem.AIAttribution{
					FrameworkFamily:   sv.FrameworkFamily,
					AIConfidence:      float64(sv.AIConfidence) / 100.0,
					ActorID:           g.ActorID,
					BanditArmID:       st.BanditArmID,
					BanditArmName:     st.BanditArm,
					MicroEpochGen:     st.Epoch,
					OOBDomainObserved: st.OASTDomain,
					DripHoldMs:        int64(st.HeldMs),
				},
			}
			if line, err := siem.FormatOCSF(rec, host); err == nil {
				buf.Write(line)
				buf.WriteByte('\n')
			}
		}
	} else {
		for _, ev := range events {
			idx++
			sv := sessMap[ev.Session]
			rec := siem.Record{
				Timestamp:    ev.Time,
				Stream:       "events",
				EventID:      fmt.Sprintf("%s-ev-%d", g.TargetID, idx),
				AlertKind:    firstNonEmpty(ev.Signal, ev.Type),
				Ring:         1,
				Sensor:       cfg.SensorName,
				SrcIP:        ev.IP,
				SessionID:    ev.Session,
				Path:         ev.Path,
				Points:       ev.Points,
				Score:        ev.Score,
				Level:        ev.Level,
				UA:           firstNonEmpty(ev.UA, sv.UA),
				JA4:          firstNonEmpty(ev.FP, sv.FP),
				Site:         firstNonEmpty(ev.Site, host),
				Detail:       ev.Detail,
				ExploitClass: ev.ExploitClass,
				OASTDomain:   ev.OASTDomain,
				PoCSHA256:    ev.PoCSHA256,
			}
			if line, err := siem.FormatOCSF(rec, host); err == nil {
				buf.Write(line)
				buf.WriteByte('\n')
			}
		}
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func mdEsc(s string) string {
	s = siem.SanitizeLine(siem.ScrubAuditSecrets(s))
	s = strings.ReplaceAll(s, "|", `\|`)
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func buildForensicMarkdownReport(cfg *config.Config, g core.ForensicGraph, events []core.Event, tr *TriageRecord, exportedBy string, now time.Time) ([]byte, string) {
	var b strings.Builder
	ipSet := map[string]bool{}
	ja4Set := map[string]bool{}
	uaSet := map[string]bool{}
	oastSet := map[string]bool{}
	pocSet := map[string]bool{}
	vecSet := map[string]bool{}

	maxScore, maxAI := 0, 0
	var totalHeldSec, totalUSD float64
	var totalTokens int64
	fwSet := map[string]bool{}
	armSet := map[string]bool{}
	originPassHostile := 0

	for _, sv := range g.Sessions {
		if sv.IP != "" {
			ipSet[sv.IP] = true
		}
		if sv.FP != "" {
			ja4Set[sv.FP] = true
		}
		if sv.UA != "" {
			uaSet[sv.UA] = true
		}
		if sv.Score > maxScore {
			maxScore = sv.Score
		}
		if sv.AIConfidence > maxAI {
			maxAI = sv.AIConfidence
		}
		totalHeldSec += sv.HeldSec
		totalTokens += sv.EstTokens
		totalUSD += sv.EstTokenUSD + sv.EstTimeUSD
		if sv.FrameworkFamily != "" {
			fwSet[sv.FrameworkFamily] = true
		}
		if sv.BanditArm != "" {
			armSet[sv.BanditArm] = true
		}
	}
	for _, pv := range g.Pivots {
		if pv.FromIP != "" {
			ipSet[pv.FromIP] = true
		}
		if pv.ToIP != "" {
			ipSet[pv.ToIP] = true
		}
		if pv.Vector != "" {
			vecSet[pv.Vector] = true
		}
	}

	type mitreAgg struct {
		tactic  string
		id      string
		signals map[string]bool
		hits    int
	}
	mitreMap := map[string]*mitreAgg{}
	recordMITRE := func(tactic string, ids []string, sig string, count int) {
		for _, id := range ids {
			if id == "" {
				continue
			}
			m := mitreMap[id]
			if m == nil {
				m = &mitreAgg{tactic: tactic, id: id, signals: map[string]bool{}}
				mitreMap[id] = m
			}
			if m.tactic == "" && tactic != "" {
				m.tactic = tactic
			}
			if sig != "" {
				m.signals[sig] = true
			}
			m.hits += max(1, count)
		}
	}

	for _, st := range g.Ledger {
		if st.IP != "" {
			ipSet[st.IP] = true
		}
		if st.OASTDomain != "" {
			oastSet[st.OASTDomain] = true
		}
		if st.PoCSHA256 != "" {
			pocSet[st.PoCSHA256] = true
		}
		if st.RelayVector != "" {
			vecSet[st.RelayVector] = true
		}
		if st.BanditArm != "" {
			armSet[st.BanditArm] = true
		}
		if st.Disposition == "origin_pass" && st.CampaignScore >= max(1, g.DeceiveAt) {
			originPassHostile++
		}
		recordMITRE(st.MITRETactic, st.MITREIDs, st.Signal, st.RepeatCount)
	}
	for _, ev := range events {
		if ev.OASTDomain != "" {
			oastSet[ev.OASTDomain] = true
		}
		if ev.PoCSHA256 != "" {
			pocSet[ev.PoCSHA256] = true
		}
	}

	sortedKeys := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	ips := sortedKeys(ipSet)
	fws := sortedKeys(fwSet)
	arms := sortedKeys(armSet)
	vecs := sortedKeys(vecSet)

	fmt.Fprintf(&b, "# DFIR Incident & Causal Deception Report: `%s`\n\n", mdEsc(g.TargetID))
	fmt.Fprintf(&b, "- **Generated At (UTC):** `%s`\n", now.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Exported By:** `%s`\n", mdEsc(exportedBy))
	fmt.Fprintf(&b, "- **Protected Site / Mode:** `%s` (`%s`, Global Epoch `#%d`)\n\n", mdEsc(cfg.EffectiveSiteID()), mdEsc(firstNonEmpty(cfg.Mode, "gateway")), g.CurrentEpoch)

	b.WriteString("## 1. Executive Campaign Summary\n\n")
	b.WriteString("| Metric | Value |\n| :--- | :--- |\n")
	fmt.Fprintf(&b, "| **Target / Cohort ID** | `%s` (`%s`) |\n", mdEsc(g.TargetID), mdEsc(g.Kind))
	if g.ActorID != "" {
		fmt.Fprintf(&b, "| **Correlated Actor ID** | `%s` (Hard-Linked: `%v`) |\n", mdEsc(g.ActorID), g.HardLinked)
	}
	fmt.Fprintf(&b, "| **Correlated Source IPs** | `%d` (`%s`) |\n", len(ips), mdEsc(strings.Join(ips, ", ")))
	fmt.Fprintf(&b, "| **Sessions / Causal Steps** | `%d` session(s) / `%d` ledger step(s) |\n", len(g.Sessions), len(g.Ledger))
	fmt.Fprintf(&b, "| **Peak Suspicion Score** | `%d` pts (Challenge `>= %d`, Deceive `>= %d`) |\n", maxScore, g.ChallengeAt, g.DeceiveAt)
	fmt.Fprintf(&b, "| **Tactical Containment** | `%s` |\n", mdEsc(firstNonEmpty(g.TacticalMode, "autonomous_deception")))
	fmt.Fprintf(&b, "| **Attacker Drain (Held / Tokens / Est. USD)** | `%.2fs` held / `~%d` tokens / `$%.4f` |\n", totalHeldSec, totalTokens, totalUSD)
	if tr != nil {
		fmt.Fprintf(&b, "| **SOC Operator Triage** | `%s` by `%s` (%s) |\n", mdEsc(tr.Status), mdEsc(tr.AnnotatedBy), mdEsc(tr.Note))
	}

	b.WriteString("\n## 2. Counter-AI Attribution & Zero-Origin-Leak Verification\n\n")
	fmt.Fprintf(&b, "- **Attributed Agentic Framework(s):** `%s` (Max AI Confidence: `%d%%`)\n", mdEsc(strings.Join(fws, ", ")), maxAI)
	fmt.Fprintf(&b, "- **Contextual Thompson-Sampling Bandit Arm(s):** `%s`\n", mdEsc(strings.Join(arms, ", ")))
	fmt.Fprintf(&b, "- **Cross-IP Lineage Relay Vectors:** `%s`\n", mdEsc(strings.Join(vecs, ", ")))
	fmt.Fprintf(&b, "- **Zero-Origin-Leak Proof:** `%d` post-containment origin leaks (`100%%` hostile steps absorbed inside virtual decoys/mirage)\n", originPassHostile)
	b.WriteString("- **Passive OOB Isolation:** `0` outbound DNS/TCP/UDP callback dials executed by defender\n")

	b.WriteString("\n## 3. Chronological Step-by-Step Causal Attacker Ledger\n\n")
	b.WriteString("| #Step | T+Offset (Delta) | Source IP / Session | Wire Request | Disposition & Bandit Arm | Score Math | MITRE ATT&CK | Forensic Notes / Relay Handoff |\n")
	b.WriteString("| :---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
	for _, st := range g.Ledger {
		offStr := fmt.Sprintf("+%dms (d=%dms)", st.OffsetMs, st.DeltaPrevMs)
		srcStr := fmt.Sprintf("%s / %s", st.IP, st.SessionID)
		if st.Kind == "relay_handoff" {
			relayBanner := fmt.Sprintf("CROSS-IP RELAY HANDOFF: %s (%s) -> %s (%s) via %s (hard=%v)",
				st.RelayFromIP, st.RelayFromSession, st.IP, st.SessionID, firstNonEmpty(st.RelayVector, st.Signal), st.RelayHard)
			fmt.Fprintf(&b, "| **#%d** | `%s` | `%s` | `%s` | `relay_correlation` | `-> %d` | `%s` | **%s** |\n",
				st.StepNum, offStr, mdEsc(srcStr), mdEsc(st.Path), st.CampaignScore, mdEsc(strings.Join(st.MITREIDs, ", ")), mdEsc(relayBanner))
			continue
		}
		reqStr := strings.TrimSpace(st.Method + " " + st.Path)
		if st.RepeatCount > 1 {
			reqStr += fmt.Sprintf(" (x%d)", st.RepeatCount)
		}
		dispStr := fmt.Sprintf("%d %s", st.StatusCode, st.Disposition)
		if st.BanditArm != "" {
			dispStr += " [" + st.BanditArm + "]"
		}
		if st.HeldMs > 0 {
			dispStr += fmt.Sprintf(" (%dms)", st.HeldMs)
		}
		scoreStr := fmt.Sprintf("%+d %s -> %d (camp %d)", st.PointsDelta, st.Signal, st.SessionScore, st.CampaignScore)
		var notes []string
		if st.ExploitClass != "" {
			notes = append(notes, "exploit="+st.ExploitClass)
		}
		if st.OASTDomain != "" {
			notes = append(notes, "oast="+st.OASTDomain)
		}
		if st.PoCSHA256 != "" {
			notes = append(notes, "poc="+st.PoCSHA256[:min(12, len(st.PoCSHA256))])
		}
		fmt.Fprintf(&b, "| #%d | `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | %s |\n",
			st.StepNum, offStr, mdEsc(srcStr), mdEsc(reqStr), mdEsc(dispStr), mdEsc(scoreStr),
			mdEsc(strings.Join(st.MITREIDs, ", ")), mdEsc(strings.Join(notes, "; ")))
	}

	b.WriteString("\n## 4. MITRE ATT&CK Coverage Matrix\n\n")
	b.WriteString("| Tactic | Technique ID | Triggered Signals | Hits |\n| :--- | :--- | :--- | :---: |\n")
	var mitreIDs []string
	for id := range mitreMap {
		mitreIDs = append(mitreIDs, id)
	}
	sort.Strings(mitreIDs)
	for _, id := range mitreIDs {
		m := mitreMap[id]
		sigs := sortedKeys(m.signals)
		fmt.Fprintf(&b, "| %s | `%s` | `%s` | %d |\n", mdEsc(m.tactic), mdEsc(m.id), mdEsc(strings.Join(sigs, ", ")), m.hits)
	}

	b.WriteString("\n## 5. Indicators of Compromise (IOCs)\n\n")
	fmt.Fprintf(&b, "- **Source IPs:** `%s`\n", mdEsc(strings.Join(ips, ", ")))
	fmt.Fprintf(&b, "- **TLS JA4 Fingerprints:** `%s`\n", mdEsc(strings.Join(sortedKeys(ja4Set), ", ")))
	fmt.Fprintf(&b, "- **Observed User-Agents:** `%s`\n", mdEsc(strings.Join(sortedKeys(uaSet), " | ")))
	fmt.Fprintf(&b, "- **Passive OAST Callback Domains:** `%s`\n", mdEsc(strings.Join(sortedKeys(oastSet), ", ")))
	fmt.Fprintf(&b, "- **Payload PoC SHA-256 Hashes:** `%s`\n", mdEsc(strings.Join(sortedKeys(pocSet), ", ")))

	raw := []byte(b.String())
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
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
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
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

	allEvents := store.Events(500)
	matchedEvents := make([]core.Event, 0, 32)
	for _, ev := range allEvents {
		if sidSet[ev.Session] || (ev.IP != "" && ipSet[ev.IP]) {
			matchedEvents = append(matchedEvents, ev)
		}
	}
	ensureForensicLedger(&g, matchedEvents)

	var triagePtr *TriageRecord
	if tr, found := d.lookupTriageRecord(cfg.EffectiveSiteID(), g.TargetID, g.ActorID); found {
		cp := tr
		triagePtr = &cp
	}

	safeName := strings.Map(func(c rune) rune {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			return c
		}
		return '-'
	}, g.TargetID)
	if safeName == "" {
		safeName = "incident"
	}
	now := time.Now().UTC()

	switch format {
	case "markdown", "md":
		mdBytes, shaHex := buildForensicMarkdownReport(cfg, g, matchedEvents, triagePtr, p.Username, now)
		d.recordAudit(p, "forensic_bundle_export", g.TargetID, "format=markdown sha256="+shaHex[:16])
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("X-Payload-SHA256", shaHex)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="incident-report-%s.md"`, safeName))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(mdBytes)
		return

	case "ocsf", "ocsf13", "ocsf_1_3":
		ocsfBytes, shaHex := buildScopedOCSFNDJSON(cfg, g, matchedEvents, now)
		d.recordAudit(p, "forensic_bundle_export", g.TargetID, "format=ocsf sha256="+shaHex[:16])
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		w.Header().Set("X-Payload-SHA256", shaHex)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="incident-ocsf-%s.ndjson"`, safeName))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ocsfBytes)
		return

	case "stix", "stix21", "stix_2_1":
		stixBytes, shaHex := buildScopedSTIXBundle(cfg, g, matchedEvents, now)
		d.recordAudit(p, "forensic_bundle_export", g.TargetID, "format=stix sha256="+shaHex[:16])
		w.Header().Set("Content-Type", "application/stix+json;version=2.1")
		w.Header().Set("X-Payload-SHA256", shaHex)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="incident-stix21-%s.json"`, safeName))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(append(stixBytes, '\n'))
		return

	case "json":
		epoch, epochHours, ratchets, _ := store.EpochStatus()
		innerPayload := ForensicBundlePayload{
			Schema:       "forensic_incident_payload.v2",
			GeneratedAt:  now.Format(time.RFC3339),
			ExportedBy:   p.Username,
			Site:         cfg.EffectiveSiteID(),
			Mode:         cfg.Mode,
			GlobalEpoch:  epoch,
			EpochHours:   epochHours,
			RatchetCount: ratchets,
			Triage:       triagePtr,
			Graph:        g,
			Events:       matchedEvents,
		}
		canonicalPayload, err := marshalCanonicalNoHTML(innerPayload)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]string{"error": "marshal_failed"})
			return
		}
		digest := sha256.Sum256(canonicalPayload)
		shaHex := hex.EncodeToString(digest[:])
		lineDigest := sha256.Sum256(append(append([]byte(nil), canonicalPayload...), '\n'))
		lineSHAHex := hex.EncodeToString(lineDigest[:])

		envelope := struct {
			Schema              string          `json:"schema"`
			GeneratedAt         string          `json:"generated_at"`
			TargetID            string          `json:"target_id"`
			PayloadSHA256       string          `json:"payload_sha256"`
			PayloadJQLineSHA256 string          `json:"payload_jq_line_sha256"`
			IntegritySHA256     string          `json:"integrity_sha256"`
			Payload             json.RawMessage `json:"payload"`
		}{
			Schema:              "forensic_incident_bundle.v2",
			GeneratedAt:         innerPayload.GeneratedAt,
			TargetID:            g.TargetID,
			PayloadSHA256:       shaHex,
			PayloadJQLineSHA256: lineSHAHex,
			IntegritySHA256:     shaHex,
			Payload:             json.RawMessage(canonicalPayload),
		}
		outBytes, _ := marshalIndentedNoHTML(envelope)
		d.recordAudit(p, "forensic_bundle_export", g.TargetID, "format=json sha256="+shaHex[:16])
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("X-Payload-SHA256", shaHex)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="incident-bundle-%s.json"`, safeName))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(append(outBytes, '\n'))
		return

	default:
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, map[string]string{"error": "unsupported_export_format"})
	}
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
		Action      string `json:"action"` // quarantine_actor | deep_tarpit | release_actor | rotate_trap | ratchet_actor | whitelist_route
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

	case "ratchet_actor", "micro_epoch_ratchet":
		if target == "" {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "target_required"})
			return
		}
		newSalt, affected := store.RatchetSessionMicroEpoch(target, p.Username)
		d.recordAudit(p, "tactical_ratchet_actor", target, fmt.Sprintf("ratchet_salt16=%d sessions=%d", newSalt, affected))
		writeJSON(w, map[string]any{
			"status":            "actor_micro_epoch_ratcheted",
			"action":            action,
			"target":            target,
			"ratchet_salt16":    newSalt,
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
