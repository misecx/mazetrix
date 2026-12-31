// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package core

// Wire disposition codes packed into the upper 5 bits of JourneyStep.MetaBits (bits 3..7).
// The lower 3 bits (bits 0..2) hold BanditArm (0..7).
const (
	DispositionUnknown         uint8 = 0
	DispositionOriginPass      uint8 = 1
	DispositionChallengePoW    uint8 = 2
	DispositionChallenge429    uint8 = 3
	DispositionDecoyMaze       uint8 = 4
	DispositionCausalMirage    uint8 = 5
	DispositionHeartbeatTarpit uint8 = 6
	DispositionCoolDown503     uint8 = 7
	DispositionRing23Trap      uint8 = 8
	DispositionClean404Mimic   uint8 = 9
	DispositionShibbolethTrap  uint8 = 10
	DispositionBreadcrumb403   uint8 = 11
)

// PackJourneyMetaBits packs BanditArm (0..7) and Disposition (0..31) into one byte.
func PackJourneyMetaBits(disposition, banditArm uint8) uint8 {
	return ((disposition & 0x1F) << 3) | (banditArm & 0x07)
}

// UnpackJourneyMetaBits extracts Disposition and BanditArm from JourneyStep.MetaBits.
func UnpackJourneyMetaBits(meta uint8) (disposition, banditArm uint8) {
	return (meta >> 3) & 0x1F, meta & 0x07
}

// DispositionName returns the stable API/UI slug for a packed JourneyDisposition code.
func DispositionName(d uint8) string {
	switch d {
	case DispositionOriginPass:
		return "origin_pass"
	case DispositionChallengePoW:
		return "challenge_pow"
	case DispositionChallenge429:
		return "challenge_429"
	case DispositionDecoyMaze:
		return "decoy_maze"
	case DispositionCausalMirage:
		return "causal_mirage"
	case DispositionHeartbeatTarpit:
		return "heartbeat_tarpit"
	case DispositionCoolDown503:
		return "cooldown_503"
	case DispositionRing23Trap:
		return "ring23_trap"
	case DispositionClean404Mimic:
		return "clean_404_mimic"
	case DispositionShibbolethTrap:
		return "shibboleth_trap"
	case DispositionBreadcrumb403:
		return "breadcrumb_403"
	default:
		return ""
	}
}

// EncodeHTTPMethod maps an HTTP method string onto JourneyStep.MethodCode (1..7).
func EncodeHTTPMethod(m string) uint8 {
	return encodeJourneyMethod(m)
}

// ForensicLedgerStep is one chronological, numbered causal row in View 5's Step-by-Step Attacker Ledger.
type ForensicLedgerStep struct {
	StepNum          int      `json:"step_num"`
	Kind             string   `json:"kind"` // "signal" | "decoy" | "challenge" | "pivot" | "tactical" | "relay_handoff"
	Stage            uint8    `json:"stage"`
	SessionID        string   `json:"session_id"`
	IP               string   `json:"ip"`
	Method           string   `json:"method,omitempty"`
	Path             string   `json:"path,omitempty"`
	StatusCode       int      `json:"status_code,omitempty"`
	Disposition      string   `json:"disposition,omitempty"`
	BanditArmID      uint8    `json:"bandit_arm_id,omitempty"`
	BanditArm        string   `json:"bandit_arm,omitempty"`
	Signal           string   `json:"signal,omitempty"`
	PointsDelta      int      `json:"points_delta"`
	SessionScore     int      `json:"session_score"`
	CampaignScore    int      `json:"campaign_score"`
	RepeatCount      int      `json:"repeat_count"`
	HeldMs           uint32   `json:"held_ms"`
	DecoyBytes       uint32   `json:"decoy_bytes"`
	Epoch            uint32   `json:"epoch"`
	OffsetMs         int64    `json:"offset_ms"`
	DeltaPrevMs      int64    `json:"delta_prev_ms"`
	AtUnixMs         int64    `json:"at_unix_ms"`
	MITRETactic      string   `json:"mitre_tactic,omitempty"`
	MITREIDs         []string `json:"mitre_ids,omitempty"`
	ExploitClass     string   `json:"exploit_class,omitempty"`
	OASTDomain       string   `json:"oast_domain,omitempty"`
	PoCSHA256        string   `json:"poc_sha256,omitempty"`
	RelayFromIP      string   `json:"relay_from_ip,omitempty"`
	RelayFromSession string   `json:"relay_from_session,omitempty"`
	RelayVector      string   `json:"relay_vector,omitempty"`
	RelayHard        bool     `json:"relay_hard,omitempty"`
}

// KillChainPhaseMetric summarizes detection/interception coverage for one of the 6 kill-chain phases.
type KillChainPhaseMetric struct {
	Phase      uint8    `json:"phase"`
	Key        string   `json:"key"`
	MITREID    string   `json:"mitre_id"`
	Hits       int64    `json:"hits"`
	Contained  int64    `json:"contained"`
	CatchRate  float64  `json:"catch_rate"`
	TopSignals []string `json:"top_signals,omitempty"`
}

// KillChainScorecardSummary powers Screen #1's 6-Phase Kill-Chain Containment Funnel & Origin Shield proof.
type KillChainScorecardSummary struct {
	Phases                   [6]KillChainPhaseMetric `json:"phases"`
	PreExploitContainmentPct float64                 `json:"pre_exploit_containment_pct"`
	MedianHopsToContain      float64                 `json:"median_hops_to_contain"`
	OriginEscapes            int64                   `json:"origin_escapes"`
	HostileAbsorbedOffOrigin int64                   `json:"hostile_absorbed_off_origin"`
	RelayJoinedIPs           int                     `json:"relay_joined_ips"`
	RelayCampaigns           int                     `json:"relay_campaigns"`
	ShieldedClasses          map[string]int64        `json:"shielded_classes,omitempty"`
}

// ZeroFPSafetySummary powers Screen #1's Zero-FPR, Dynamic CGNAT & Anti-Abuse Safety Guard Monitor.
type ZeroFPSafetySummary struct {
	HealthyBrowsersPassed  int64   `json:"healthy_browsers_passed"`
	DynamicCGNATIPs        int     `json:"dynamic_cgnat_ips"`
	CGNATProtectedSessions int64   `json:"cgnat_protected_sessions"`
	VerifiedBotsPassed     int64   `json:"verified_bots_passed"`
	SignedWebhooksPassed   int64   `json:"signed_webhooks_passed"`
	SafeRouteMatches       int64   `json:"safe_route_matches"`
	FramingAttemptsBlocked int64   `json:"framing_attempts_blocked"`
	EDLCircuitOpen         bool    `json:"edl_circuit_open"`
	SidecarP99Ms           float64 `json:"sidecar_p99_ms"`
	FailOpenBudgetMs       float64 `json:"fail_open_budget_ms"`
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
