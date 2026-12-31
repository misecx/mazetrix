// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package core

import (
	"fmt"
	"math"
	"math/bits"
	"net"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/misecx/mazetrix/internal/aidirector"
	"github.com/misecx/mazetrix/internal/detect"
)

const (
	journeyArenaPerShard = 64 // 64 shards * 64 = 4,096 global slots (~13.6 MiB ceiling, 0 GC pointers)
	maxJourneySteps      = 32
	maxJourneyEdges      = 16
	maxJourneyPathBytes  = 54
	maxFirstHopPathBytes = 48
)

// Behavioral Kill-Chain Swimlanes (1..6) for Attack Story DAG visualization.
const (
	SwimlaneRecon     uint8 = 1 // Recon & Discovery (/.env, /robots.txt, /llms.txt, 404/enum)
	SwimlaneChallenge uint8 = 2 // Challenge, TLS JA4 & Browser Sensor
	SwimlaneSchema    uint8 = 3 // Schema & Surface Map (/openapi.json, /graphql, /mcp, BOLA enum, cadence)
	SwimlaneExploit   uint8 = 4 // Active Exploit & Auth Probe (SQLi, SSRF/OAST, RCE, JWT tamper, login burst)
	SwimlaneSink      uint8 = 5 // Deception Sink, Stateful Maze & Tarpit Hold
	SwimlanePivot     uint8 = 6 // Honeytoken Replay & Cross-IP / Cross-Protocol Pivot
)

// Journey step & edge kind tags.
const (
	JourneyStepSignal    uint8 = 1
	JourneyStepDecoy     uint8 = 2
	JourneyStepChallenge uint8 = 3
	JourneyStepPivot     uint8 = 4
	JourneyStepTactical  uint8 = 5

	JourneyEdgeSequential uint8 = 1
	JourneyEdgeReferer    uint8 = 2
	JourneyEdgePivot      uint8 = 3
	JourneyEdgeLoop       uint8 = 4
)

// Operator tactical enforcement modes per session/actor.
const (
	TacticalNormal     uint8 = 0
	TacticalQuarantine uint8 = 1
	TacticalDeepTarpit uint8 = 2
)

// TacticalModeName converts a tactical mode byte into its API label.
func TacticalModeName(m uint8) string {
	switch m {
	case TacticalQuarantine:
		return "quarantine"
	case TacticalDeepTarpit:
		return "deep_tarpit"
	default:
		return ""
	}
}

// ActorPivotEdge records a bounded cross-session / cross-IP correlation link on an ActorRecord.
type ActorPivotEdge struct {
	FromSession  string `json:"from_session"`
	ToSession    string `json:"to_session"`
	FromIP       string `json:"from_ip"`
	ToIP         string `json:"to_ip"`
	Vector       string `json:"vector"`
	Path         string `json:"path,omitempty"`
	FromPath     string `json:"from_path,omitempty"`
	MintOffsetMs uint32 `json:"mint_offset_ms,omitempty"`
	Hard         bool   `json:"hard"`
	AtUnixMs     int64  `json:"at_unix_ms"`
}

// JourneyStep is a 100% pointer-free fixed-size hop record (0 strings, 0 slices, 0 GC scan cost).
// Packing StatusCode (uint16) after RepeatCount and MetaBits (uint8) after PathLen keeps sizeof(JourneyStep) == 84 bytes (0-byte arena growth).
type JourneyStep struct {
	OffsetMs    uint32
	HeldMs      uint32
	DecoyBytes  uint32
	Epoch       uint32
	ScoreAfter  int16
	PointsDelta int16
	RepeatCount uint16
	StatusCode  uint16
	Stage       uint8
	StepKind    uint8
	MethodCode  uint8
	SigCode     uint8
	PathLen     uint8
	MetaBits    uint8
	Path        [maxJourneyPathBytes]byte
}

// JourneyEdge is a 100% pointer-free directed transition inside a session's kill-chain DAG.
type JourneyEdge struct {
	FromPathHash uint32
	ToPathHash   uint32
	TotalHeldMs  uint32
	Count        uint16
	FromStage    uint8
	ToStage      uint8
	EdgeKind     uint8
	FromIdx      uint8
	ToIdx        uint8
	_            [5]byte
}

// Awareness probe bitmask inside journeySlot.awareMask (F2-E composite gate).
const (
	AwareBitNotFoundCalibration uint8 = 1 << 0 // High-entropy synthetic 404 calibration probe
	AwareBitContentDiffCheck    uint8 = 1 << 1 // Same-route determinism / cache-bust diff probe
	AwareBitBannerCanaryCheck   uint8 = 1 << 2 // Honeypot meta/banner telltale route or header probe
	AwareBitTimingVarianceProbe uint8 = 1 << 3 // Sub-400ms latency-calibration pair after hold
)

const (
	probeSketchFlagTripletFired   uint8 = 1 << 0
	probeSketchFlagBacktrackFired uint8 = 1 << 1
	probeSketchFlagAwareFired     uint8 = 1 << 2
	probeSketchFlagAtRoot         uint8 = 1 << 7

	probeObsFlagTwinNonce uint8 = 1 << 0
)

// probeObsSlot is a 12-byte pointer-free differential probe observation entry.
type probeObsSlot struct {
	shapeKey32 uint32
	valSig16   uint16
	atTick16   uint16
	paramHash8 uint8
	probeCls   uint8
	statusCls  uint8
	flags      uint8
}

// journeyProbeSketch is an exact 48-byte pointer-free differential triplet & tree-backtrack sketch.
type journeyProbeSketch struct {
	ring           [3]probeObsSlot // 36 B
	rootPathHash   uint32          // 4 B
	childBranchSet uint32          // 4 B
	ringHead       uint8           // 1 B
	tripletHits    uint8           // 1 B
	rootResets     uint8           // 1 B
	flagsFired     uint8           // 1 B
}

// journeySlot is a fixed-size, pointer-free value record stored inline in storeShard.journeys (exact 3,192 B).
type journeySlot struct {
	gen          uint32
	lastPathHash uint32
	lastTouchSec int64
	firstSeenMs  int64
	milestones   [6]uint32
	mitreMask    uint16
	sidBytes     [10]byte
	sidLen       uint8
	stageMask    uint8
	stepCount    uint8
	stepWrite    uint8
	edgeCount    uint8
	lastStepIdx  uint8
	awareMask    uint8
	banditArm    uint8
	probe        journeyProbeSketch
	steps        [maxJourneySteps]JourneyStep
	edges        [maxJourneyEdges]JourneyEdge
}

// Compact static dictionary for zero-pointer signal & decoy kind labels inside JourneyStep.
var journeySigDict = [...]string{
	0:  "request",
	1:  "decoy_path",
	2:  "trap_link",
	3:  "trap_link_shared",
	4:  "not_found_burst",
	5:  "slow_enum",
	6:  "high_rate",
	7:  "ua_rotation",
	8:  "ua_flood",
	9:  "scanner_ua",
	10: "library_ua",
	11: "ai_crawler",
	12: "ai_agent_high_conf",
	13: "tls_ua_mismatch",
	14: "tls_transport_drift",
	15: "sec_ch_mismatch",
	16: "header_mismatch",
	17: "automation_js",
	18: "headless_webgl",
	19: "no_js",
	20: "no_assets",
	21: "challenge_ignored",
	22: "pow_solved",
	23: "clearance_fp_mismatch",
	24: "graphql_introspection",
	25: "graphql_alias_batch",
	26: "graphql_batch_abuse",
	27: "mcp_probe",
	28: "mcp_tool_call",
	29: "bola_id_enum",
	30: "bola_multi_principal",
	31: "method_tamper",
	32: "session_ip_fanout",
	33: "agentic_killchain_cadence",
	34: "payload_sqli",
	35: "payload_xss",
	36: "payload_rce",
	37: "payload_lfi",
	38: "payload_ssrf",
	39: "payload_ssti",
	40: "payload_xxe",
	41: "oast_ssrf_probe",
	42: "jwt_tamper",
	43: "login_burst",
	44: "fake_good_bot",
	45: "honeytoken_used",
	46: "protocol_canary",
	47: "cursor_lease_pivot",
	48: "ai_canary",
	49: "actor_linked_hard",
	50: "actor_linked_soft",
	51: "dns_canary_callback",
	52: "sanctioned_token_untrusted_ip",
	53: "maze_doc",
	54: "maze_api",
	55: "maze_vault",
	56: "maze_labyrinth",
	57: "maze_file",
	58: "decoy_env",
	59: "decoy_rest",
	60: "decoy_graphql",
	61: "decoy_mcp",
	62: "decoy_sqli",
	63: "tactical_action",
	64: "tls_impersonator",
	65: "schema_fuzz_cadence",
	66: "graphql_depth_abuse",
	67: "jwks_kid_pivot",
	68: "decoy_a2a",
	69: "decoy_jwks",
	70: "agent_header",
	71: "differential_probe_triplet",
	72: "undici_raw_socket_drift",
	73: "oob_callback_probe",
	74: "kali_mcp_chain_cadence",
	75: "cross_role_bola_probe",
	76: "state_space_backtrack",
	77: "honeypot_awareness_probe",
	78: "swarm_campaign",
	79: "spec_then_api",
	80: "spec_canary_hit",
	81: "tls_many_uas",
	82: "write_readback",
	83: "wordlist_relay_handoff",
	84: "distributed_proxy_swarm",
	85: "framing_canary_query",
	86: "framing_honeytoken_query",
	87: "no_accept",
	88: "unusual_ua",
	89: "agent_discovery",
	90: "api_fuzzer_cadence",
	91: "bola_principal_diff",
	92: "auth_boundary_diff",
	93: "race_burst",
	94: "pow_challenge",
	95: "unknown_host_seen",
}

func encodeJourneyMethod(m string) uint8 {
	switch m {
	case "GET", "HEAD":
		return 1
	case "POST":
		return 2
	case "PUT":
		return 3
	case "PATCH":
		return 4
	case "DELETE":
		return 5
	case "OPTIONS":
		return 6
	case "TCP", "DNS":
		return 7
	default:
		return 0
	}
}

func decodeJourneyMethod(c uint8) string {
	switch c {
	case 1:
		return "GET"
	case 2:
		return "POST"
	case 3:
		return "PUT"
	case 4:
		return "PATCH"
	case 5:
		return "DELETE"
	case 6:
		return "OPTIONS"
	case 7:
		return "PROTO"
	default:
		return "REQ"
	}
}

func encodeJourneySig(name string) uint8 {
	if name == "" {
		return 0
	}
	for i := 1; i < len(journeySigDict); i++ {
		if journeySigDict[i] == name {
			return uint8(i)
		}
	}
	switch {
	case strings.HasPrefix(name, "payload_"):
		return 34
	case strings.HasPrefix(name, "decoy_a2a"):
		return 68
	case strings.HasPrefix(name, "decoy_jwks") || strings.HasPrefix(name, "decoy_oidc"):
		return 69
	case strings.HasPrefix(name, "decoy_mcp"):
		return 61
	case strings.HasPrefix(name, "decoy_graphql"):
		return 60
	case strings.HasPrefix(name, "decoy_rest") || strings.HasPrefix(name, "decoy_bola") || strings.HasPrefix(name, "decoy_bfla"):
		return 59
	case strings.HasPrefix(name, "decoy_sql") || strings.HasPrefix(name, "honeysqli"):
		return 62
	case strings.HasPrefix(name, "maze_"):
		return 53
	case strings.Contains(name, "env"):
		return 58
	default:
		return 1
	}
}

func decodeJourneySig(code uint8) string {
	if int(code) < len(journeySigDict) {
		return journeySigDict[code]
	}
	return "signal"
}

func classifySignalSwimlane(sigName, path string) uint8 {
	switch sigName {
	case "honeytoken_used", "protocol_canary", "cursor_lease_pivot", "jwks_kid_pivot", "ai_canary",
		"actor_linked_hard", "actor_linked_soft", "dns_canary_callback", "sanctioned_token_untrusted_ip",
		"spec_canary_hit", "wordlist_relay_handoff":
		return SwimlanePivot
	case "tls_ua_mismatch", "tls_impersonator", "tls_transport_drift", "undici_raw_socket_drift", "sec_ch_mismatch", "header_mismatch",
		"automation_js", "headless_webgl", "no_js", "no_assets", "challenge_ignored",
		"pow_solved", "clearance_fp_mismatch", "bad_signature",
		"tls_many_uas", "framing_canary_query", "framing_honeytoken_query":
		return SwimlaneChallenge
	case "graphql_introspection", "graphql_introspect", "mcp_probe", "mcp_tool_call", "bola_id_enum",
		"bola_multi_principal", "bola_principal_diff", "cross_role_bola_probe", "method_tamper", "method_tamper_loop",
		"auth_boundary_diff", "session_ip_fanout", "agentic_killchain_cadence", "kali_mcp_chain_cadence", "schema_fuzz_cadence",
		"spec_then_api":
		return SwimlaneSchema
	case "oast_ssrf_probe", "oob_callback_probe", "differential_probe_triplet", "jwt_tamper", "graphql_alias_batch", "graphql_batch_abuse", "graphql_depth_abuse",
		"race_burst", "login_burst", "fake_good_bot", "write_readback":
		return SwimlaneExploit
	case "state_space_backtrack", "honeypot_awareness_probe", "swarm_campaign", "distributed_proxy_swarm":
		return SwimlaneRecon
	}
	if strings.HasPrefix(sigName, "payload_") || strings.HasPrefix(sigName, "attack_") {
		return SwimlaneExploit
	}
	lp := strings.ToLower(path)
	if strings.Contains(lp, "/openapi") || strings.Contains(lp, "/swagger") || strings.Contains(lp, "/graphql") || strings.Contains(lp, "/mcp") || strings.Contains(lp, "/api-docs") {
		return SwimlaneSchema
	}
	return SwimlaneRecon
}

func classifyDecoySwimlane(decoyKind, path string) uint8 {
	lp := strings.ToLower(path)
	switch {
	case strings.Contains(lp, "/openapi") || strings.Contains(lp, "/swagger") ||
		lp == "/.well-known/mcp.json" || lp == "/.well-known/ai-plugin.json" ||
		lp == "/.well-known/agent.json" || lp == "/.well-known/agent-card.json" ||
		lp == "/.well-known/openid-configuration" || lp == "/.well-known/jwks.json" ||
		lp == "/.mcp.json" || lp == "/.cursor/mcp.json" || lp == "/.vscode/mcp.json":
		return SwimlaneSchema
	case lp == "/.env" || strings.HasPrefix(lp, "/.env.") || strings.HasPrefix(lp, "/.git/") ||
		lp == "/.claude/.credentials.json" || lp == "/.claude/settings.json" ||
		lp == "/robots.txt" || lp == "/llms.txt" || lp == "/llms-full.txt":
		return SwimlaneRecon
	case strings.HasPrefix(decoyKind, "decoy_mcp") || strings.HasPrefix(decoyKind, "decoy_graphql"):
		return SwimlaneSink
	default:
		return SwimlaneSink
	}
}

func copyUTF8Truncated(dst []byte, s string) uint8 {
	if s == "" {
		dst[0] = '/'
		return 1
	}
	if len(s) <= len(dst) {
		copy(dst, s)
		return uint8(len(s))
	}
	cut := len(dst)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if cut == 0 {
		cut = len(dst)
	}
	copy(dst[:cut], s[:cut])
	return uint8(cut)
}

func pathHash32(s string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	if h == 0 {
		return 1
	}
	return h
}

func (sh *storeShard) activeJourneySlotLocked(sess *Session) *journeySlot {
	if sess == nil || sess.journeyGen == 0 || uint(sess.journeyIdx) >= journeyArenaPerShard {
		return nil
	}
	sl := &sh.journeys[sess.journeyIdx]
	if sl.gen != sess.journeyGen {
		sess.journeyGen = 0
		return nil
	}
	return sl
}

func (sh *storeShard) releaseJourneySlotLocked(sess *Session) {
	if sl := sh.activeJourneySlotLocked(sess); sl != nil {
		*sl = journeySlot{}
		sess.journeyGen = 0
	}
}

func (sh *storeShard) allocJourneySlotLocked(sess *Session, now time.Time) *journeySlot {
	if sl := sh.activeJourneySlotLocked(sess); sl != nil {
		return sl
	}
	nowSec := now.Unix()
	chosen := -1
	oldestIdx := 0
	oldestSec := int64(math.MaxInt64)
	for i := 0; i < journeyArenaPerShard; i++ {
		sl := &sh.journeys[i]
		if sl.gen == 0 || (sl.lastTouchSec > 0 && nowSec-sl.lastTouchSec > 86400) {
			chosen = i
			break
		}
		if sl.lastTouchSec < oldestSec {
			oldestSec = sl.lastTouchSec
			oldestIdx = i
		}
	}
	if chosen < 0 {
		chosen = oldestIdx
	}
	sh.journeyGenSeq++
	if sh.journeyGenSeq == 0 {
		sh.journeyGenSeq = 1
	}
	gen := sh.journeyGenSeq
	sl := &sh.journeys[chosen]
	*sl = journeySlot{
		gen:          gen,
		lastTouchSec: nowSec,
		firstSeenMs:  sess.FirstSeen.UnixMilli(),
	}
	if len(sess.ID) > 0 {
		n := len(sess.ID)
		if n > len(sl.sidBytes) {
			n = len(sl.sidBytes)
		}
		copy(sl.sidBytes[:n], sess.ID[:n])
		sl.sidLen = uint8(n)
	}
	sess.journeyIdx = uint8(chosen)
	sess.journeyGen = gen
	sl.awareMask = sess.awareMaskInline
	sl.banditArm = sess.banditArm
	if sess.firstProbeObs.shapeKey32 != 0 && sess.firstProbeSec > 0 && nowSec-sess.firstProbeSec <= 30 {
		sl.probe.ring[0] = sess.firstProbeObs
		sl.probe.ringHead = 1
	}

	// Seed hop #1 (and paired hop-1 decoy response if recorded) from inline pointer-free session storage.
	if sess.firstHopStage != 0 {
		var st JourneyStep
		st.OffsetMs = 0
		if sess.firstHopDecoyKind == 0 {
			st.HeldMs = sess.firstHopHeldMs
			st.DecoyBytes = sess.firstHopBytes
		}
		st.ScoreAfter = sess.firstHopScore
		st.PointsDelta = sess.firstHopPoints
		st.Epoch = sess.trapEpoch
		st.RepeatCount = 1
		st.StatusCode = sess.firstHopStatus
		st.Stage = sess.firstHopStage
		st.StepKind = sess.firstHopKind
		st.MethodCode = sess.firstHopMethod
		st.SigCode = sess.firstHopSig
		st.MetaBits = sess.firstHopMeta
		n := int(sess.firstHopPathLen)
		if n > len(sess.firstHopPath) {
			n = len(sess.firstHopPath)
		}
		copy(st.Path[:n], sess.firstHopPath[:n])
		st.PathLen = uint8(n)
		sl.steps[0] = st
		sl.stepCount = 1
		sl.stepWrite = 1
		sl.lastStepIdx = 0
		sl.stageMask |= uint8(1 << (st.Stage - 1))
		pHash0 := pathHash32(string(st.Path[:st.PathLen]))
		sl.lastPathHash = pHash0

		if sess.firstHopDecoyKind != 0 {
			decStage := sess.firstHopDecoyStage
			if decStage < SwimlaneRecon || decStage > SwimlanePivot {
				decStage = sess.firstHopStage
			}
			st2 := st
			st2.HeldMs = sess.firstHopHeldMs
			st2.DecoyBytes = sess.firstHopBytes
			st2.PointsDelta = 0
			st2.Stage = decStage
			st2.StepKind = sess.firstHopDecoyKind
			st2.SigCode = sess.firstHopDecoySig
			sl.steps[1] = st2
			sl.stepCount = 2
			sl.stepWrite = 2
			sl.lastStepIdx = 1
			sl.stageMask |= uint8(1 << (decStage - 1))
			recordJourneyEdgeLocked(sl, pHash0, pHash0, st.Stage, decStage, JourneyEdgeSequential, 0, 1, st2.HeldMs)
		}
	}
	return sl
}

func clampInt16(v int) int16 {
	if v > math.MaxInt16 {
		return math.MaxInt16
	}
	if v < math.MinInt16 {
		return math.MinInt16
	}
	return int16(v)
}

func clampUint32(v int64) uint32 {
	if v <= 0 {
		return 0
	}
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}

func hasRecentDistinctProbeLegLocked(sl *journeySlot) bool {
	if sl == nil {
		return false
	}
	var lastTwo [2]probeObsSlot
	found := 0
	head := int(sl.probe.ringHead)
	for back := 1; back <= 3 && found < 2; back++ {
		idx := (head - back + 6) % 3
		r := sl.probe.ring[idx]
		if r.shapeKey32 != 0 {
			lastTwo[found] = r
			found++
		}
	}
	if found < 2 {
		return false
	}
	if lastTwo[0].shapeKey32 != lastTwo[1].shapeKey32 {
		return false
	}
	return lastTwo[0].probeCls != lastTwo[1].probeCls || lastTwo[0].valSig16 != lastTwo[1].valSig16
}

func (s *Store) appendJourneyStepLocked(sh *storeShard, sess *Session, now time.Time, stage, stepKind, methodCode, sigCode uint8, path, refererPath string, pointsDelta, scoreAfter int, heldMs, decoyBytes int64, statusCode uint16, metaBits uint8, forceAlloc bool) {
	if sess == nil || stage < SwimlaneRecon || stage > SwimlanePivot {
		return
	}
	if path == "" {
		path = "/"
	}
	if methodCode == 0 && sess.lastReqMethod != 0 {
		methodCode = sess.lastReqMethod
	}
	if metaBits == 0 && sess.banditSelected {
		metaBits = PackJourneyMetaBits(DispositionUnknown, sess.banditArm)
	}
	ep, _, _, _ := s.EpochStatus()
	if sess.trapEpoch == 0 && ep > 0 {
		sess.trapEpoch = ep
	}
	sess.stageMaskInline |= uint8(1 << (stage - 1))
	sess.hasJourneyHop.Store(true)

	// 2-Hit Interactive Allocation Gate: hop #1 lives inline on Session (0 arena slots consumed
	// for 200k-IP single-packet scanner noise) unless forceAlloc is set (e.g. hard pivot).
	if sess.journeyGen == 0 && !forceAlloc {
		if sess.firstHopStage == 0 {
			sess.firstHopStage = stage
			sess.firstHopKind = stepKind
			sess.firstHopMethod = methodCode
			sess.firstHopSig = sigCode
			sess.firstHopPoints = clampInt16(pointsDelta)
			sess.firstHopScore = clampInt16(scoreAfter)
			sess.firstHopHeldMs = clampUint32(heldMs)
			sess.firstHopBytes = clampUint32(decoyBytes)
			sess.firstHopStatus = statusCode
			sess.firstHopMeta = metaBits
			sess.firstHopPathLen = copyUTF8Truncated(sess.firstHopPath[:], path)
			sess.journeyHopsInline = 1
			return
		}
		// Same path on request #1 (e.g. signalLocked + DecoyHop on the same /.env packet):
		// preserve BOTH the signal AND the decoy hop inline without allocating an arena slot until request #2!
		firstPath := string(sess.firstHopPath[:sess.firstHopPathLen])
		if sess.Requests <= 1 && firstPath == path && (sess.firstHopStage == stage || stepKind != sess.firstHopKind) {
			if methodCode != 0 && sess.firstHopMethod == 0 {
				sess.firstHopMethod = methodCode
			}
			if statusCode != 0 {
				sess.firstHopStatus = statusCode
			}
			if metaBits != 0 {
				sess.firstHopMeta = metaBits
			}
			if scoreAfter > int(sess.firstHopScore) {
				sess.firstHopScore = clampInt16(scoreAfter)
			}
			sess.firstHopHeldMs += clampUint32(heldMs)
			sess.firstHopBytes += clampUint32(decoyBytes)
			if stepKind != sess.firstHopKind {
				sess.firstHopDecoyKind = stepKind
				sess.firstHopDecoySig = sigCode
				sess.firstHopDecoyStage = stage
				return
			}
			if sigCode == sess.firstHopSig {
				sess.firstHopPoints = clampInt16(int(sess.firstHopPoints) + pointsDelta)
				return
			}
		}
	}

	sl := sh.allocJourneySlotLocked(sess, now)
	sl.lastTouchSec = now.Unix()
	sess.journeyHopsInline++

	offMs := clampUint32(now.UnixMilli() - sl.firstSeenMs)
	bit := uint8(1 << (stage - 1))
	if sl.stageMask&bit == 0 {
		sl.stageMask |= bit
		sl.milestones[stage-1] = offMs
	}

	pHash := pathHash32(path)

	// Loop compression: coalesce consecutive hits ONLY when (Stage, Path, SigCode, StepKind) all match
	// AND this is not a distinct differential probe leg on the same path!
	if sl.stepCount > 0 {
		prev := &sl.steps[sl.lastStepIdx]
		if prev.Stage == stage && prev.SigCode == sigCode && prev.StepKind == stepKind &&
			int(prev.PathLen) <= len(prev.Path) && string(prev.Path[:prev.PathLen]) == path &&
			!hasRecentDistinctProbeLegLocked(sl) {
			if prev.RepeatCount < math.MaxUint16 {
				prev.RepeatCount++
			}
			prev.PointsDelta = clampInt16(int(prev.PointsDelta) + pointsDelta)
			prev.HeldMs = clampUint32(int64(prev.HeldMs) + heldMs)
			prev.DecoyBytes = clampUint32(int64(prev.DecoyBytes) + decoyBytes)
			if clampInt16(scoreAfter) > prev.ScoreAfter {
				prev.ScoreAfter = clampInt16(scoreAfter)
			}
			if methodCode != 0 && prev.MethodCode == 0 {
				prev.MethodCode = methodCode
			}
			if statusCode != 0 {
				prev.StatusCode = statusCode
			}
			if metaBits != 0 {
				prev.MetaBits = metaBits
			}
			recordJourneyEdgeLocked(sl, pHash, pHash, stage, stage, JourneyEdgeLoop, sl.lastStepIdx, sl.lastStepIdx, clampUint32(heldMs))
			return
		}
	}

	var idx uint8
	if sl.stepCount < maxJourneySteps {
		idx = sl.stepCount
		sl.stepCount++
		sl.stepWrite = sl.stepCount
	} else {
		// Pin landmarks steps[0..3] (initial access & first escalation) and wrap indices 4..31.
		idx = 4 + ((sl.stepWrite - 4) % (maxJourneySteps - 4))
		sl.stepWrite++
	}

	prevIdx := sl.lastStepIdx
	prevStage := stage
	prevHash := sl.lastPathHash
	hasPrev := sl.stepCount > 1 || (sl.stepCount == 1 && idx != 0)
	if hasPrev && prevIdx < sl.stepCount {
		prevStage = sl.steps[prevIdx].Stage
	}

	var st JourneyStep
	st.OffsetMs = offMs
	st.HeldMs = clampUint32(heldMs)
	st.DecoyBytes = clampUint32(decoyBytes)
	st.ScoreAfter = clampInt16(scoreAfter)
	st.PointsDelta = clampInt16(pointsDelta)
	st.Epoch = ep
	st.RepeatCount = 1
	st.StatusCode = statusCode
	st.Stage = stage
	st.StepKind = stepKind
	st.MethodCode = methodCode
	st.SigCode = sigCode
	st.MetaBits = metaBits
	st.PathLen = copyUTF8Truncated(st.Path[:], path)
	sl.steps[idx] = st

	edgeKind := JourneyEdgeSequential
	fromHash := prevHash
	if refererPath != "" {
		fromHash = pathHash32(refererPath)
		edgeKind = JourneyEdgeReferer
	}
	if stepKind == JourneyStepPivot {
		edgeKind = JourneyEdgePivot
	}
	if hasPrev && fromHash != 0 {
		recordJourneyEdgeLocked(sl, fromHash, pHash, prevStage, stage, edgeKind, prevIdx, idx, clampUint32(heldMs))
	}
	sl.lastStepIdx = idx
	sl.lastPathHash = pHash
}

// AnnotateLastHop stamps wire HTTP StatusCode, Disposition, and BanditArm onto the most recently recorded hop on sess.
func (s *Store) AnnotateLastHop(sess *Session, statusCode uint16, disposition, banditArm uint8) {
	if s == nil || sess == nil || !sess.hasJourneyHop.Load() {
		return
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if banditArm == 0 && (sess.banditSelected || sess.mirageActive) {
		if sess.banditSelected {
			banditArm = sess.banditArm
		} else {
			banditArm = uint8(aidirector.ArmCausalMirage)
		}
	}
	meta := PackJourneyMetaBits(disposition, banditArm)
	if sl := sh.activeJourneySlotLocked(sess); sl != nil && sl.stepCount > 0 && sl.lastStepIdx < sl.stepCount {
		last := &sl.steps[sl.lastStepIdx]
		if statusCode != 0 {
			last.StatusCode = statusCode
		}
		if meta != 0 {
			last.MetaBits = meta
		}
		if sess.lastReqMethod != 0 && last.MethodCode == 0 {
			last.MethodCode = sess.lastReqMethod
		}
		// If the immediately preceding step occurred on the same packet/path (e.g. signal + decoy), stamp its wire outcome too.
		if sl.lastStepIdx > 0 {
			prev := &sl.steps[sl.lastStepIdx-1]
			if prev.PathLen == last.PathLen && prev.Path == last.Path && last.OffsetMs-prev.OffsetMs <= 25 {
				if prev.StatusCode == 0 && statusCode != 0 {
					prev.StatusCode = statusCode
				}
				if prev.MetaBits == 0 && meta != 0 {
					prev.MetaBits = meta
				}
				if prev.MethodCode == 0 && last.MethodCode != 0 {
					prev.MethodCode = last.MethodCode
				}
			}
		}
		return
	}
	if sess.firstHopStage != 0 {
		if statusCode != 0 {
			sess.firstHopStatus = statusCode
		}
		if meta != 0 {
			sess.firstHopMeta = meta
		}
		if sess.lastReqMethod != 0 && sess.firstHopMethod == 0 {
			sess.firstHopMethod = sess.lastReqMethod
		}
	}
}

// RecordChallengeHop records or annotates a Challenge gate response (PoW HTML or 403/429 JSON verification_required).
func (s *Store) RecordChallengeHop(sess *Session, method, path string, statusCode uint16, disposition uint8) {
	if s == nil || sess == nil {
		return
	}
	sh := s.shardForIP(sess.IP)
	now := s.now()
	sh.mu.Lock()
	mCode := encodeJourneyMethod(method)
	if mCode != 0 {
		sess.lastReqMethod = mCode
	} else {
		mCode = sess.lastReqMethod
	}
	meta := PackJourneyMetaBits(disposition, sess.banditArm)
	scoreAfter := int(math.Round(s.scoreLockedAt(sess, now)))
	if sl := sh.activeJourneySlotLocked(sess); sl != nil && sl.stepCount > 0 && sl.lastStepIdx < sl.stepCount {
		last := &sl.steps[sl.lastStepIdx]
		offNow := clampUint32(now.UnixMilli() - sl.firstSeenMs)
		if int(last.PathLen) <= len(last.Path) && string(last.Path[:last.PathLen]) == path && offNow-last.OffsetMs <= 25 {
			if statusCode != 0 {
				last.StatusCode = statusCode
			}
			last.MetaBits = meta
			if mCode != 0 && last.MethodCode == 0 {
				last.MethodCode = mCode
			}
			sh.mu.Unlock()
			return
		}
	} else if sess.firstHopStage != 0 && sess.Requests <= 1 && string(sess.firstHopPath[:sess.firstHopPathLen]) == path {
		if statusCode != 0 {
			sess.firstHopStatus = statusCode
		}
		sess.firstHopMeta = meta
		if mCode != 0 && sess.firstHopMethod == 0 {
			sess.firstHopMethod = mCode
		}
		sh.mu.Unlock()
		return
	}
	s.appendJourneyStepLocked(sh, sess, now, SwimlaneChallenge, JourneyStepChallenge, mCode, encodeJourneySig("challenge_ignored"), path, "", 0, scoreAfter, 0, 0, statusCode, meta, false)
	sh.mu.Unlock()
}

func recordJourneyEdgeLocked(sl *journeySlot, fromHash, toHash uint32, fromStage, toStage, kind, fromIdx, toIdx uint8, heldMs uint32) {
	for i := uint8(0); i < sl.edgeCount; i++ {
		e := &sl.edges[i]
		if e.FromPathHash == fromHash && e.ToPathHash == toHash && e.FromStage == fromStage && e.ToStage == toStage {
			if e.Count < math.MaxUint16 {
				e.Count++
			}
			e.TotalHeldMs = clampUint32(int64(e.TotalHeldMs) + int64(heldMs))
			return
		}
	}
	if sl.edgeCount >= maxJourneyEdges {
		return
	}
	sl.edges[sl.edgeCount] = JourneyEdge{
		FromPathHash: fromHash,
		ToPathHash:   toHash,
		TotalHeldMs:  heldMs,
		Count:        1,
		FromStage:    fromStage,
		ToStage:      toStage,
		EdgeKind:     kind,
		FromIdx:      fromIdx,
		ToIdx:        toIdx,
	}
	sl.edgeCount++
}

// DecoyHop records a virtual-world decoy response along with hop-by-hop path, Referer transition, and decoy surface kind.
func (s *Store) DecoyHop(sess *Session, method, path, refererPath, decoyKind string, bytes int64, held, gen time.Duration) {
	if sess == nil {
		return
	}
	idx := shardIdxForIP(sess.IP)
	sh := &s.shards[idx]
	now := s.now()
	sh.mu.Lock()
	sess.DecoyRequests++
	sess.DecoyBytes += bytes
	sess.HeldMs += held.Milliseconds()
	sess.GenNs += gen.Nanoseconds()
	scoreAfter := int(math.Round(s.scoreLockedAt(sess, now)))
	if path != "" || decoyKind != "" {
		mCode := encodeJourneyMethod(method)
		if mCode != 0 {
			sess.lastReqMethod = mCode
		} else {
			mCode = sess.lastReqMethod
		}
		disp := DispositionDecoyMaze
		switch {
		case decoyKind == "decoy_mimic_404":
			disp = DispositionClean404Mimic
		case sess.mirageActive || strings.HasPrefix(decoyKind, "decoy_differential_mirage") || strings.HasPrefix(decoyKind, "decoy_mirage_"):
			disp = DispositionCausalMirage
		case held >= 150*time.Millisecond:
			disp = DispositionHeartbeatTarpit
		case sess.FromHubRing23:
			disp = DispositionRing23Trap
		}
		arm := sess.banditArm
		if !sess.banditSelected && sess.mirageActive {
			arm = uint8(aidirector.ArmCausalMirage)
		}
		stage := classifyDecoySwimlane(decoyKind, path)
		s.appendJourneyStepLocked(sh, sess, now, stage, JourneyStepDecoy, mCode, encodeJourneySig(decoyKind), path, refererPath, 0, scoreAfter, held.Milliseconds(), bytes, 200, PackJourneyMetaBits(disp, arm), false)
	}
	sh.mu.Unlock()

	sh.decoyCount.Add(1)
	s.atomicDecoyBytes.Add(bytes)
	s.atomicHeldMs.Add(held.Milliseconds())
	s.atomicGenNs.Add(gen.Nanoseconds())
	if s.series != nil {
		s.series.RecordStripe(idx, "decoy", now)
	}
}

// ArenaOccupancy returns the live count of allocated journey slots and global arena capacity (4,096).
func (s *Store) ArenaOccupancy() (used int, capacity int) {
	capacity = storeShardCount * journeyArenaPerShard
	if s == nil {
		return 0, capacity
	}
	nowSec := s.now().Unix()
	for i := 0; i < storeShardCount; i++ {
		sh := &s.shards[i]
		sh.mu.Lock()
		for j := 0; j < journeyArenaPerShard; j++ {
			sl := &sh.journeys[j]
			if sl.gen != 0 && (sl.lastTouchSec == 0 || nowSec-sl.lastTouchSec <= 86400) {
				used++
			}
		}
		sh.mu.Unlock()
	}
	return used, capacity
}

// TrafficSeriesSnapshot returns chronological 5-second delta buckets up to 60 intervals (full 5 minutes).
func (s *Store) TrafficSeriesSnapshot(buckets int) []TrafficBucket {
	if s == nil || s.series == nil {
		return nil
	}
	return s.series.Snapshot(s.now(), buckets)
}

// SetEpochController connects a Maze polymorphic epoch provider/ratchet to this Store.
func (s *Store) SetEpochController(statusFn func() (epoch uint32, bumps uint32, lastUnix int64), ratchetFn func(force bool) (uint32, bool)) {
	if s == nil {
		return
	}
	s.epochMu.Lock()
	s.epochStatusFn = statusFn
	s.epochRatchetFn = ratchetFn
	s.epochMu.Unlock()
}

// EpochStatus returns the current GlobalEpochID, configured epoch_hours, ratchet count, and last ratchet unix timestamp.
func (s *Store) EpochStatus() (epoch uint32, epochHours int, bumps uint32, lastUnix int64) {
	if s == nil {
		return 0, 12, 0, 0
	}
	cfg := s.curCfg()
	if cfg != nil {
		epochHours = cfg.Deception.Polymorphic.EffectiveEpochHours()
	} else {
		epochHours = 12
	}
	s.epochMu.RLock()
	fn := s.epochStatusFn
	s.epochMu.RUnlock()
	if fn != nil {
		epoch, bumps, lastUnix = fn()
		return epoch, epochHours, bumps, lastUnix
	}
	if cfg != nil {
		epoch = cfg.GlobalEpochAt(s.now(), 0)
	}
	return epoch, epochHours, 0, 0
}

// RatchetEpoch rotates the active polymorphic deception epoch (honouring the 30m non-forced cooldown).
func (s *Store) RatchetEpoch(force bool) (uint32, bool) {
	if s == nil {
		return 0, false
	}
	s.epochMu.RLock()
	fn := s.epochRatchetFn
	s.epochMu.RUnlock()
	if fn == nil {
		ep, _, _, _ := s.EpochStatus()
		return ep, false
	}
	ep, ok := fn(force)
	if ok {
		s.invalidateForensicCache()
	}
	return ep, ok
}

// TacticalMode returns the active operator tactical override for sess (0=normal, 1=quarantine, 2=deep_tarpit).
func (s *Store) TacticalMode(sess *Session) uint8 {
	if s == nil || sess == nil {
		return TacticalNormal
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	m := sess.tacticalMode
	sh.mu.Unlock()
	return m
}

// SetTacticalMode applies an operator tactical posture (quarantine, deep_tarpit, or normal/release)
// across an entire correlated ActorID, a specific session ID, or an IP address using strict two-phase locking.
func (s *Store) SetTacticalMode(target, operator string, mode uint8, ttl time.Duration) (affected int, ips []string) {
	if s == nil || target == "" {
		return 0, nil
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	// Phase 1: resolve candidate sessions/IPs without nesting shard.mu inside store.mu.
	var sessTargets []*Session
	var ipTargets []string
	if strings.HasPrefix(target, "act-") {
		for _, rec := range s.SnapshotActors() {
			if rec.ID == target {
				ipTargets = append(ipTargets, rec.IPs...)
				s.mu.Lock()
				for _, sid := range rec.Sessions {
					if sess := s.byID[sid]; sess != nil {
						sessTargets = append(sessTargets, sess)
					}
				}
				s.mu.Unlock()
				break
			}
		}
	} else if sess := s.ByID(target); sess != nil {
		sessTargets = append(sessTargets, sess)
		ipTargets = append(ipTargets, sess.IP)
	} else if net.ParseIP(target) != nil {
		ipTargets = append(ipTargets, target)
	}

	seenSess := map[string]bool{}
	seenIP := map[string]bool{}
	for _, ip := range ipTargets {
		if ip == "" || seenIP[ip] {
			continue
		}
		seenIP[ip] = true
		ips = append(ips, ip)
		if mode == TacticalNormal {
			s.UnmarkIP(ip)
		} else {
			s.ForceDeceive(ip, operator, ttl)
		}
		sh := s.shardForIP(ip)
		sh.mu.Lock()
		for _, sess := range sh.byIP[ip] {
			sess.tacticalMode = mode
			if !seenSess[sess.ID] {
				seenSess[sess.ID] = true
				affected++
			}
		}
		sh.mu.Unlock()
	}

	now := s.now()
	cfg := s.curCfg()
	deceiveAt := 60
	if cfg != nil && cfg.Scoring.DeceiveAt > 0 {
		deceiveAt = cfg.Scoring.DeceiveAt
	}
	until := now.Add(ttl)

	// Phase 2: apply mode per session under one shard lock at a time.
	for _, sess := range sessTargets {
		if sess == nil {
			continue
		}
		if mode == TacticalNormal {
			if _, ok := s.ReleaseSession(sess.ID, operator); ok && !seenSess[sess.ID] {
				seenSess[sess.ID] = true
				affected++
			}
			sh := s.shardForIP(sess.IP)
			sh.mu.Lock()
			sess.tacticalMode = TacticalNormal
			sh.mu.Unlock()
			continue
		}
		sh := s.shardForIP(sess.IP)
		sh.mu.Lock()
		sess.tacticalMode = mode
		sess.DeceiveUntil = until
		sess.HasHardSignal = true
		if sess.score < float64(deceiveAt) {
			sess.score = float64(deceiveAt)
		}
		if sess.TrappedAt.IsZero() {
			s.atomicTrapped.Add(1)
			sess.TrappedAt = now
		}
		s.markIPLocked(sh, sess.IP, until)
		s.markIPHardLocked(sh, sess.IP, until)
		scoreAfter := int(math.Round(s.scoreLockedAt(sess, now)))
		s.appendJourneyStepLocked(sh, sess, now, SwimlaneSink, JourneyStepTactical, 0, 63, "/tactical/"+TacticalModeName(mode), "", 0, scoreAfter, 0, 0, 0, 0, true)
		s.emitLocked(sess, Event{Type: "tactical_" + TacticalModeName(mode), Detail: "applied by " + operator})
		sh.mu.Unlock()
		if !seenSess[sess.ID] {
			seenSess[sess.ID] = true
			affected++
		}
		if sess.IP != "" && !seenIP[sess.IP] {
			seenIP[sess.IP] = true
			ips = append(ips, sess.IP)
		}
	}
	s.invalidateForensicCache()
	return affected, ips
}

// ForensicRosterItem summarizes one correlated Actor swarm or suspicious session for the Attack Map roster.
type ForensicRosterItem struct {
	ID              string    `json:"id"`
	Kind            string    `json:"kind"` // "actor" | "session"
	HardLinked      bool      `json:"hard_linked"`
	IPCount         int       `json:"ip_count"`
	SessionCount    int       `json:"session_count"`
	PrimaryIP       string    `json:"primary_ip"`
	IPs             []string  `json:"ips"`
	MaxScore        int       `json:"max_score"`
	MaxAIConfidence int       `json:"max_ai_confidence"`
	Level           string    `json:"level"`
	StageMask       uint8     `json:"stage_mask"`
	TotalHops       int       `json:"total_hops"`
	DecoyRequests   int64     `json:"decoy_requests"`
	DecoyBytes      int64     `json:"decoy_bytes"`
	HeldSec         float64   `json:"held_sec"`
	EstTokenUSD     float64   `json:"est_token_usd"`
	EstTimeUSD      float64   `json:"est_time_usd"`
	TacticalMode    string    `json:"tactical_mode,omitempty"`
	TrapEpoch       uint32    `json:"trap_epoch,omitempty"`
	Tags            []string  `json:"tags,omitempty"`
	TopSignals      []string  `json:"top_signals,omitempty"`
	PivotVectors    []string  `json:"pivot_vectors,omitempty"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
}

// ForensicSwimlaneSummary aggregates activity per behavioral kill-chain swimlane (1..6).
type ForensicSwimlaneSummary struct {
	Stage         uint8   `json:"stage"`
	Key           string  `json:"key"`
	HitCount      int     `json:"hit_count"`
	NodeCount     int     `json:"node_count"`
	FirstOffsetMs uint32  `json:"first_offset_ms"`
	HeldSec       float64 `json:"held_sec"`
}

// ForensicDAGNode is one deduplicated node in the 6-Swimlane Behavioral Kill-Chain DAG (Option A).
type ForensicDAGNode struct {
	ID            string   `json:"id"`
	Stage         uint8    `json:"stage"`
	SessionID     string   `json:"session_id"`
	IP            string   `json:"ip"`
	Method        string   `json:"method"`
	Path          string   `json:"path"`
	StatusCode    int      `json:"status_code,omitempty"`
	Disposition   string   `json:"disposition,omitempty"`
	BanditArmID   uint8    `json:"bandit_arm_id,omitempty"`
	BanditArm     string   `json:"bandit_arm,omitempty"`
	Kind          string   `json:"kind"` // signal | decoy | challenge | pivot | tactical
	Label         string   `json:"label"`
	ScoreAfter    int      `json:"score_after"`
	PointsDelta   int      `json:"points_delta"`
	RepeatCount   int      `json:"repeat_count"`
	HeldMs        uint32   `json:"held_ms"`
	DecoyBytes    uint32   `json:"decoy_bytes"`
	Epoch         uint32   `json:"epoch"`
	FirstOffsetMs uint32   `json:"first_offset_ms"`
	AtUnixMs      int64    `json:"at_unix_ms"`
	MITRETactic   string   `json:"mitre_tactic,omitempty"`
	MITREIDs      []string `json:"mitre_ids,omitempty"`
}

// ForensicDAGEdge connects two nodes in the 6-Swimlane Attack Story DAG.
type ForensicDAGEdge struct {
	FromNodeID string `json:"from_node_id"`
	ToNodeID   string `json:"to_node_id"`
	FromStage  uint8  `json:"from_stage"`
	ToStage    uint8  `json:"to_stage"`
	Kind       string `json:"kind"` // sequential | referer | cross_ip_pivot | loop
	Vector     string `json:"vector,omitempty"`
	Count      int    `json:"count"`
	HeldMs     uint32 `json:"held_ms"`
	CrossIP    bool   `json:"cross_ip"`
}

// ForensicWaterfallStep powers Option C's synchronized Suspicion Score Step-Curve & Tarpit Hold Waterfall.
type ForensicWaterfallStep struct {
	Seq          int    `json:"seq"`
	SessionID    string `json:"session_id"`
	IP           string `json:"ip"`
	Stage        uint8  `json:"stage"`
	Method       string `json:"method"`
	Path         string `json:"path"`
	StatusCode   int    `json:"status_code,omitempty"`
	Disposition  string `json:"disposition,omitempty"`
	BanditArm    string `json:"bandit_arm,omitempty"`
	Label        string `json:"label"`
	PointsDelta  int    `json:"points_delta"`
	SessionScore int    `json:"session_score,omitempty"`
	ScoreAfter   int    `json:"score_after"`
	HeldMs       uint32 `json:"held_ms"`
	DecoyBytes   uint32 `json:"decoy_bytes"`
	RepeatCount  int    `json:"repeat_count"`
	OffsetMs     int64  `json:"offset_ms"`
	AtUnixMs     int64  `json:"at_unix_ms"`
	Epoch        uint32 `json:"epoch"`
	MITREID      string `json:"mitre_id,omitempty"`
	IsRelay      bool   `json:"is_relay,omitempty"`
	RelayVector  string `json:"relay_vector,omitempty"`
}

// ForensicGraph is the complete stitched Attack Story & Waterfall snapshot for an Actor or Session.
type ForensicGraph struct {
	TargetID     string                     `json:"target_id"`
	Kind         string                     `json:"kind"` // "actor" | "session"
	ActorID      string                     `json:"actor_id,omitempty"`
	HardLinked   bool                       `json:"hard_linked"`
	TacticalMode string                     `json:"tactical_mode,omitempty"`
	CurrentEpoch uint32                     `json:"current_epoch"`
	ChallengeAt  int                        `json:"challenge_at"`
	DeceiveAt    int                        `json:"deceive_at"`
	GeneratedAt  time.Time                  `json:"generated_at"`
	Sessions     []SessionView              `json:"sessions"`
	Swimlanes    [6]ForensicSwimlaneSummary `json:"swimlanes"`
	Nodes        []ForensicDAGNode          `json:"nodes"`
	Edges        []ForensicDAGEdge          `json:"edges"`
	Pivots       []ActorPivotEdge           `json:"pivots,omitempty"`
	Waterfall    []ForensicWaterfallStep    `json:"waterfall"`
	Ledger       []ForensicLedgerStep       `json:"ledger,omitempty"`
}

var swimlaneKeys = [6]string{
	"recon_discovery",
	"challenge_tls_js",
	"schema_surface",
	"exploit_auth_probe",
	"deception_sink",
	"honeytoken_pivot",
}

func (s *Store) invalidateForensicCache() {
	s.forensicCacheMu.Lock()
	s.forensicGraphCache = nil
	s.forensicCacheMu.Unlock()
}

func levelRankStr(lvl string) int {
	switch lvl {
	case "deceive":
		return 2
	case "challenge":
		return 1
	default:
		return 0
	}
}

// SnapshotForensicRoster builds the ranked list of correlated Actor swarms and suspicious sessions
// using strict two-phase lock ordering (never acquiring shard.mu while holding store.mu).
func (s *Store) SnapshotForensicRoster(limit int) []ForensicRosterItem {
	if s == nil {
		return nil
	}
	if limit <= 0 || limit > 200 {
		limit = 60
	}
	actors := s.SnapshotActors()
	sessions := s.Sessions(256)
	byID := make(map[string]SessionView, len(sessions))
	for _, sv := range sessions {
		byID[sv.ID] = sv
	}

	// Fetch any actor-referenced sessions not in top-256 one at a time via s.ByID + s.View.
	for _, a := range actors {
		for _, sid := range a.Sessions {
			if _, ok := byID[sid]; !ok {
				if ptr := s.ByID(sid); ptr != nil {
					byID[sid] = s.View(ptr)
				}
			}
		}
	}

	consumedSID := make(map[string]bool, len(byID))
	out := make([]ForensicRosterItem, 0, len(actors)+32)

	for _, a := range actors {
		if len(a.Sessions) == 0 {
			continue
		}
		item := ForensicRosterItem{
			ID:         a.ID,
			Kind:       "actor",
			HardLinked: a.HardLinked,
			LastSeen:   a.UpdatedAt,
		}
		ipSet := map[string]bool{}
		tagSet := map[string]bool{}
		sigTotals := map[string]int{}
		vecSet := map[string]bool{}
		for _, lk := range a.Links {
			if lk.Vector != "" && !vecSet[lk.Vector] {
				vecSet[lk.Vector] = true
				item.PivotVectors = append(item.PivotVectors, lk.Vector)
			}
		}
		matchedSessions := 0
		for _, sid := range a.Sessions {
			sv, ok := byID[sid]
			if !ok {
				continue
			}
			consumedSID[sid] = true
			matchedSessions++
			if sv.IP != "" && !ipSet[sv.IP] {
				ipSet[sv.IP] = true
				item.IPs = append(item.IPs, sv.IP)
				if item.PrimaryIP == "" {
					item.PrimaryIP = sv.IP
				}
			}
			if sv.Score > item.MaxScore {
				item.MaxScore = sv.Score
			}
			if sv.AIConfidence > item.MaxAIConfidence {
				item.MaxAIConfidence = sv.AIConfidence
			}
			if levelRankStr(sv.Level) > levelRankStr(item.Level) || item.Level == "" {
				item.Level = sv.Level
			}
			item.StageMask |= sv.StageMask
			item.TotalHops += sv.JourneyHops
			item.DecoyRequests += sv.DecoyRequests
			item.DecoyBytes += sv.DecoyBytes
			item.HeldSec += sv.HeldSec
			item.EstTokenUSD += sv.EstTokenUSD
			item.EstTimeUSD += sv.EstTimeUSD
			if sv.TacticalMode != "" {
				item.TacticalMode = sv.TacticalMode
			}
			if sv.TrapSeedEpoch > item.TrapEpoch {
				item.TrapEpoch = sv.TrapSeedEpoch
			}
			if item.FirstSeen.IsZero() || (!sv.FirstSeen.IsZero() && sv.FirstSeen.Before(item.FirstSeen)) {
				item.FirstSeen = sv.FirstSeen
			}
			if sv.LastSeen.After(item.LastSeen) {
				item.LastSeen = sv.LastSeen
			}
			for _, tg := range sv.Tags {
				tagSet[tg] = true
			}
			for sg, cnt := range sv.Signals {
				sigTotals[sg] += cnt
			}
		}
		if matchedSessions == 0 {
			for _, rawIP := range a.IPs {
				if net.ParseIP(strings.TrimSpace(rawIP)) == nil {
					continue
				}
				disp := s.showIP(rawIP)
				if disp != "" && !ipSet[disp] {
					ipSet[disp] = true
					item.IPs = append(item.IPs, disp)
				}
			}
			if len(item.IPs) == 0 {
				continue
			}
			item.PrimaryIP = item.IPs[0]
			item.Level = "deceive"
		}
		item.SessionCount = max(matchedSessions, len(a.Sessions))
		item.IPCount = len(item.IPs)
		for tg := range tagSet {
			item.Tags = append(item.Tags, tg)
		}
		sort.Strings(item.Tags)
		item.TopSignals = topSignalKeys(sigTotals, 4)
		out = append(out, item)
	}

	for _, sv := range sessions {
		if consumedSID[sv.ID] {
			continue
		}
		if sv.Score <= 0 && sv.Level == "observe" && sv.DecoyRequests == 0 && len(sv.Signals) == 0 {
			continue
		}
		hops := sv.JourneyHops
		if hops == 0 && (sv.Requests > 0 || len(sv.Signals) > 0) {
			hops = 1
		}
		out = append(out, ForensicRosterItem{
			ID:              sv.ID,
			Kind:            "session",
			HardLinked:      sv.HasHardSignal,
			IPCount:         1,
			SessionCount:    1,
			PrimaryIP:       sv.IP,
			IPs:             []string{sv.IP},
			MaxScore:        sv.Score,
			MaxAIConfidence: sv.AIConfidence,
			Level:           sv.Level,
			StageMask:       sv.StageMask,
			TotalHops:       hops,
			DecoyRequests:   sv.DecoyRequests,
			DecoyBytes:      sv.DecoyBytes,
			HeldSec:         sv.HeldSec,
			EstTokenUSD:     sv.EstTokenUSD,
			EstTimeUSD:      sv.EstTimeUSD,
			TacticalMode:    sv.TacticalMode,
			TrapEpoch:       sv.TrapSeedEpoch,
			Tags:            sv.Tags,
			TopSignals:      topSignalKeys(sv.Signals, 4),
			FirstSeen:       sv.FirstSeen,
			LastSeen:        sv.LastSeen,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		// Prioritize multi-IP correlated actors and higher threat levels first.
		mi, mj := out[i].IPCount > 1, out[j].IPCount > 1
		if mi != mj {
			return mi
		}
		ri, rj := levelRankStr(out[i].Level), levelRankStr(out[j].Level)
		if ri != rj {
			return ri > rj
		}
		if out[i].MaxScore != out[j].MaxScore {
			return out[i].MaxScore > out[j].MaxScore
		}
		if out[i].MaxAIConfidence != out[j].MaxAIConfidence {
			return out[i].MaxAIConfidence > out[j].MaxAIConfidence
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func topSignalKeys(m map[string]int, n int) []string {
	if len(m) == 0 {
		return nil
	}
	type kv struct {
		k string
		v int
	}
	arr := make([]kv, 0, len(m))
	for k, v := range m {
		if v > 0 {
			arr = append(arr, kv{k, v})
		}
	}
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].v != arr[j].v {
			return arr[i].v > arr[j].v
		}
		return arr[i].k < arr[j].k
	})
	if len(arr) > n {
		arr = arr[:n]
	}
	out := make([]string, len(arr))
	for i, e := range arr {
		out[i] = e.k
	}
	return out
}

type sessionJourneySnap struct {
	view          SessionView
	hasSlot       bool
	slot          journeySlot
	hasHop1       bool
	hop1Step      JourneyStep
	hasHop1Decoy  bool
	hop1DecoyStep JourneyStep
}

type forensicRawHop struct {
	sessID   string
	ip       string
	step     JourneyStep
	atUnixMs int64
	nodeID   string
	seqOrder int
}

// BuildForensicGraph constructs the stitched 6-Swimlane Attack Story DAG + Waterfall for targetID
// (an ActorID "act-...", SessionID, IP, or "" for the top active threat) with a 250ms cache.
func (s *Store) BuildForensicGraph(targetID string, mitreLookup func(string) (tactic string, ids []string, ok bool)) (ForensicGraph, bool) {
	if s == nil {
		return ForensicGraph{}, false
	}
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		roster := s.SnapshotForensicRoster(1)
		if len(roster) == 0 {
			return ForensicGraph{}, false
		}
		targetID = roster[0].ID
	}

	now := s.now()
	s.forensicCacheMu.Lock()
	if s.forensicGraphCache != nil {
		if cached, ok := s.forensicGraphCache[targetID]; ok && now.Sub(cached.GeneratedAt) < 250*time.Millisecond {
			s.forensicCacheMu.Unlock()
			return cached, true
		}
	}
	s.forensicCacheMu.Unlock()

	// Phase 1: Resolve ActorRecord & []*Session pointers WITHOUT holding store.mu while locking shard.mu!
	var actorRec ActorRecord
	hasActor := false
	var sessPtrs []*Session

	if strings.HasPrefix(targetID, "act-") {
		for _, a := range s.SnapshotActors() {
			if a.ID == targetID {
				actorRec = a
				hasActor = true
				break
			}
		}
		if !hasActor {
			return ForensicGraph{}, false
		}
		s.mu.Lock()
		for _, sid := range actorRec.Sessions {
			if ptr := s.byID[sid]; ptr != nil {
				sessPtrs = append(sessPtrs, ptr)
			}
		}
		s.mu.Unlock()
	} else if ptr := s.ByID(targetID); ptr != nil {
		if a, ok := s.ActorOf(ptr); ok && len(a.Sessions) > 1 {
			actorRec = a
			hasActor = true
			s.mu.Lock()
			for _, sid := range actorRec.Sessions {
				if sp := s.byID[sid]; sp != nil {
					sessPtrs = append(sessPtrs, sp)
				}
			}
			s.mu.Unlock()
		} else {
			sessPtrs = []*Session{ptr}
		}
	} else if net.ParseIP(targetID) != nil {
		sh := s.shardForIP(targetID)
		sh.mu.Lock()
		for _, sp := range sh.byIP[targetID] {
			sessPtrs = append(sessPtrs, sp)
		}
		sh.mu.Unlock()
	}

	if len(sessPtrs) == 0 {
		return ForensicGraph{}, false
	}

	// Phase 2: Lock one shard at a time to snapshot SessionView and pointer-free journeySlot value.
	cfg := s.curCfg()
	snaps := make([]sessionJourneySnap, 0, len(sessPtrs))
	for _, sp := range sessPtrs {
		sh := s.shardForIP(sp.IP)
		sh.mu.Lock()
		sv := s.viewLocked(sp, cfg)
		var snap sessionJourneySnap
		snap.view = sv
		if sl := sh.activeJourneySlotLocked(sp); sl != nil && sl.stepCount > 0 {
			snap.hasSlot = true
			snap.slot = *sl
		} else if sp.firstHopStage != 0 {
			snap.hasHop1 = true
			hHeld := sp.firstHopHeldMs
			hBytes := sp.firstHopBytes
			if sp.firstHopDecoyKind != 0 {
				hHeld = 0
				hBytes = 0
			}
			snap.hop1Step = JourneyStep{
				OffsetMs:    0,
				HeldMs:      hHeld,
				DecoyBytes:  hBytes,
				ScoreAfter:  sp.firstHopScore,
				PointsDelta: sp.firstHopPoints,
				Epoch:       sp.trapEpoch,
				RepeatCount: 1,
				StatusCode:  sp.firstHopStatus,
				Stage:       sp.firstHopStage,
				StepKind:    sp.firstHopKind,
				MethodCode:  sp.firstHopMethod,
				SigCode:     sp.firstHopSig,
				MetaBits:    sp.firstHopMeta,
				PathLen:     sp.firstHopPathLen,
			}
			n := int(sp.firstHopPathLen)
			if n > len(sp.firstHopPath) {
				n = len(sp.firstHopPath)
			}
			copy(snap.hop1Step.Path[:n], sp.firstHopPath[:n])
			if sp.firstHopDecoyKind != 0 {
				decStage := sp.firstHopDecoyStage
				if decStage < SwimlaneRecon || decStage > SwimlanePivot {
					decStage = sp.firstHopStage
				}
				snap.hasHop1Decoy = true
				snap.hop1DecoyStep = snap.hop1Step
				snap.hop1DecoyStep.HeldMs = sp.firstHopHeldMs
				snap.hop1DecoyStep.DecoyBytes = sp.firstHopBytes
				snap.hop1DecoyStep.PointsDelta = 0
				snap.hop1DecoyStep.Stage = decStage
				snap.hop1DecoyStep.StepKind = sp.firstHopDecoyKind
				snap.hop1DecoyStep.SigCode = sp.firstHopDecoySig
			}
		} else if len(sv.Signals) > 0 || sv.DecoyRequests > 0 {
			// Synthesize 1 node for pre-existing or external Ring 2/3 sessions.
			topSig := "decoy_path"
			for k := range sv.Signals {
				topSig = k
				break
			}
			stStage := classifySignalSwimlane(topSig, "/")
			if sv.DecoyRequests > 0 && len(sv.Signals) == 0 {
				stStage = SwimlaneSink
			}
			snap.hasHop1 = true
			var pArr [maxJourneyPathBytes]byte
			pLen := copyUTF8Truncated(pArr[:], "/")
			snap.hop1Step = JourneyStep{
				HeldMs:      clampUint32(int64(sv.HeldSec * 1000)),
				DecoyBytes:  clampUint32(sv.DecoyBytes),
				ScoreAfter:  clampInt16(sv.Score),
				PointsDelta: clampInt16(sv.Score),
				RepeatCount: uint16(max(int64(1), sv.Requests)),
				Stage:       stStage,
				StepKind:    JourneyStepSignal,
				MethodCode:  1,
				SigCode:     encodeJourneySig(topSig),
				PathLen:     pLen,
				Path:        pArr,
			}
		}
		sh.mu.Unlock()
		snaps = append(snaps, snap)
	}

	sort.Slice(snaps, func(i, j int) bool {
		return snaps[i].view.FirstSeen.Before(snaps[j].view.FirstSeen)
	})

	ep, _, _, _ := s.EpochStatus()
	chalAt, decAt := 30, 60
	if cfg != nil {
		chalAt, decAt = cfg.Scoring.ChallengeAt, cfg.Scoring.DeceiveAt
	}
	kind := "session"
	actorID := ""
	hardLinked := false
	if hasActor {
		kind = "actor"
		actorID = actorRec.ID
		hardLinked = actorRec.HardLinked
	} else if snaps[0].view.ActorID != "" {
		actorID = snaps[0].view.ActorID
		hardLinked = snaps[0].view.HasHardSignal
	}

	g := ForensicGraph{
		TargetID:     targetID,
		Kind:         kind,
		ActorID:      actorID,
		HardLinked:   hardLinked,
		CurrentEpoch: ep,
		ChallengeAt:  chalAt,
		DeceiveAt:    decAt,
		GeneratedAt:  now,
		Sessions:     make([]SessionView, 0, len(snaps)),
	}
	for idx := 0; idx < 6; idx++ {
		g.Swimlanes[idx] = ForensicSwimlaneSummary{
			Stage: uint8(idx + 1),
			Key:   swimlaneKeys[idx],
		}
	}

	globalOriginMs := snaps[0].view.FirstSeen.UnixMilli()
	if globalOriginMs <= 0 {
		globalOriginMs = now.UnixMilli()
	}

	type forensicEvMeta struct {
		exploitClass string
		oastDomain   string
		pocSHA256    string
	}
	evMetaByExact := map[string]forensicEvMeta{}
	evMetaBySig := map[string]forensicEvMeta{}
	s.mu.Lock()
	for i := range s.recent {
		ev := &s.recent[i]
		if ev.Session == "" || (ev.ExploitClass == "" && ev.OASTDomain == "" && ev.PoCSHA256 == "") {
			continue
		}
		meta := forensicEvMeta{
			exploitClass: ev.ExploitClass,
			oastDomain:   ev.OASTDomain,
			pocSHA256:    ev.PoCSHA256,
		}
		evMetaByExact[ev.Session+"|"+ev.Signal+"|"+ev.Path] = meta
		evMetaBySig[ev.Session+"|"+ev.Signal] = meta
	}
	s.mu.Unlock()

	var allHops []forensicRawHop
	var ledgerHops []forensicRawHop
	hopsBySess := map[string][]forensicRawHop{}
	nodeIndex := map[string]int{} // key: stage|sid|path|sig -> index in g.Nodes
	lastNodeBySess := map[string]string{}
	firstNodeBySess := map[string]string{}
	seqCounter := 0

	stepKindName := func(k uint8) string {
		switch k {
		case JourneyStepDecoy:
			return "decoy"
		case JourneyStepChallenge:
			return "challenge"
		case JourneyStepPivot:
			return "pivot"
		case JourneyStepTactical:
			return "tactical"
		default:
			return "signal"
		}
	}

	unpackHopMeta := func(st JourneyStep, sv SessionView) (status int, dispName string, armID uint8, armName string) {
		status = int(st.StatusCode)
		dCode, aCode := UnpackJourneyMetaBits(st.MetaBits)
		dispName = DispositionName(dCode)
		armID = aCode
		if aCode > 0 {
			armName = aidirector.ArmName(aidirector.ArmID(aCode))
		} else if st.StepKind == JourneyStepDecoy && sv.BanditArm != "" {
			armName = sv.BanditArm
		}
		return
	}

	for _, sn := range snaps {
		g.Sessions = append(g.Sessions, sn.view)
		if sn.view.TacticalMode != "" {
			g.TacticalMode = sn.view.TacticalMode
		}
		var steps []JourneyStep
		baseMs := sn.view.FirstSeen.UnixMilli()
		if sn.hasSlot {
			if sn.slot.firstSeenMs > 0 {
				baseMs = sn.slot.firstSeenMs
			}
			for i := uint8(0); i < sn.slot.stepCount; i++ {
				steps = append(steps, sn.slot.steps[i])
			}
			sort.SliceStable(steps, func(i, j int) bool {
				return steps[i].OffsetMs < steps[j].OffsetMs
			})
		} else if sn.hasHop1 {
			steps = []JourneyStep{sn.hop1Step}
		}

		prevNodeID := ""
		prevStage := uint8(0)
		for _, st := range steps {
			if st.Stage < 1 || st.Stage > 6 {
				continue
			}
			pLen := int(st.PathLen)
			if pLen > len(st.Path) {
				pLen = len(st.Path)
			}
			pathStr := string(st.Path[:pLen])
			if pathStr == "" {
				pathStr = "/"
			}
			sigLabel := decodeJourneySig(st.SigCode)
			atMs := baseMs + int64(st.OffsetMs)
			relMs := uint32(0)
			if atMs > globalOriginMs {
				relMs = clampUint32(atMs - globalOriginMs)
			}
			statusCode, dispName, armID, armName := unpackHopMeta(st, sn.view)

			nKey := fmt.Sprintf("%d|%s|%s|%s", st.Stage, sn.view.ID, pathStr, sigLabel)
			nIdx, exists := nodeIndex[nKey]
			var nodeID string
			rep := int(st.RepeatCount)
			if rep < 1 {
				rep = 1
			}
			if !exists {
				nodeID = fmt.Sprintf("n%d", len(g.Nodes)+1)
				var mTactic string
				var mIDs []string
				if mitreLookup != nil {
					if tac, ids, ok := mitreLookup(sigLabel); ok {
						mTactic, mIDs = tac, ids
					}
				}
				node := ForensicDAGNode{
					ID:            nodeID,
					Stage:         st.Stage,
					SessionID:     sn.view.ID,
					IP:            sn.view.IP,
					Method:        decodeJourneyMethod(st.MethodCode),
					Path:          pathStr,
					StatusCode:    statusCode,
					Disposition:   dispName,
					BanditArmID:   armID,
					BanditArm:     armName,
					Kind:          stepKindName(st.StepKind),
					Label:         sigLabel,
					ScoreAfter:    int(st.ScoreAfter),
					PointsDelta:   int(st.PointsDelta),
					RepeatCount:   rep,
					HeldMs:        st.HeldMs,
					DecoyBytes:    st.DecoyBytes,
					Epoch:         st.Epoch,
					FirstOffsetMs: relMs,
					AtUnixMs:      atMs,
					MITRETactic:   mTactic,
					MITREIDs:      mIDs,
				}
				nIdx = len(g.Nodes)
				g.Nodes = append(g.Nodes, node)
				nodeIndex[nKey] = nIdx
				g.Swimlanes[st.Stage-1].NodeCount++
			} else {
				nodeID = g.Nodes[nIdx].ID
				g.Nodes[nIdx].RepeatCount += rep
				g.Nodes[nIdx].HeldMs = clampUint32(int64(g.Nodes[nIdx].HeldMs) + int64(st.HeldMs))
				g.Nodes[nIdx].DecoyBytes = clampUint32(int64(g.Nodes[nIdx].DecoyBytes) + int64(st.DecoyBytes))
				if int(st.ScoreAfter) > g.Nodes[nIdx].ScoreAfter {
					g.Nodes[nIdx].ScoreAfter = int(st.ScoreAfter)
				}
				if g.Nodes[nIdx].StatusCode == 0 && statusCode != 0 {
					g.Nodes[nIdx].StatusCode = statusCode
				}
				if g.Nodes[nIdx].Disposition == "" && dispName != "" {
					g.Nodes[nIdx].Disposition = dispName
				}
			}

			sw := &g.Swimlanes[st.Stage-1]
			if sw.HitCount == 0 || relMs < sw.FirstOffsetMs {
				sw.FirstOffsetMs = relMs
			}
			sw.HitCount += rep
			sw.HeldSec += float64(st.HeldMs) / 1000.0

			if firstNodeBySess[sn.view.ID] == "" {
				firstNodeBySess[sn.view.ID] = nodeID
			}
			lastNodeBySess[sn.view.ID] = nodeID

			if prevNodeID != "" && prevNodeID != nodeID {
				appendForensicEdge(&g.Edges, prevNodeID, nodeID, prevStage, st.Stage, "sequential", "", rep, st.HeldMs, false)
			} else if rep > 1 {
				appendForensicEdge(&g.Edges, nodeID, nodeID, st.Stage, st.Stage, "loop", "", rep-1, st.HeldMs, false)
			}
			prevNodeID = nodeID
			prevStage = st.Stage

			seqCounter++
			rh := forensicRawHop{
				sessID:   sn.view.ID,
				ip:       sn.view.IP,
				step:     st,
				atUnixMs: atMs,
				nodeID:   nodeID,
				seqOrder: seqCounter,
			}
			allHops = append(allHops, rh)
			ledgerHops = append(ledgerHops, rh)
			hopsBySess[sn.view.ID] = append(hopsBySess[sn.view.ID], rh)
		}

		// Preserve inline Hop-1 decoy step in the chronological Ledger even before arena promotion.
		if !sn.hasSlot && sn.hasHop1 && sn.hasHop1Decoy {
			seqCounter++
			ledgerHops = append(ledgerHops, forensicRawHop{
				sessID:   sn.view.ID,
				ip:       sn.view.IP,
				step:     sn.hop1DecoyStep,
				atUnixMs: baseMs,
				nodeID:   lastNodeBySess[sn.view.ID],
				seqOrder: seqCounter,
			})
		}
	}

	// Stitch explicit cross-IP / cross-session ActorPivotEdges onto the DAG,
	// anchoring FromSession to the hop matching FromPath or <= AtUnixMs (never blindly the last maze hop!).
	pivotsByDest := map[string][]ActorPivotEdge{}
	if hasActor && len(actorRec.Links) > 0 {
		for _, lk := range actorRec.Links {
			cp := lk
			cp.FromIP = s.showIP(cp.FromIP)
			cp.ToIP = s.showIP(cp.ToIP)
			g.Pivots = append(g.Pivots, cp)
			pivotsByDest[cp.ToSession] = append(pivotsByDest[cp.ToSession], cp)

			fromNID := resolvePivotSourceNodeID(hopsBySess[lk.FromSession], lk.FromPath, lk.AtUnixMs, firstNodeBySess[lk.FromSession], lastNodeBySess[lk.FromSession])
			toNID := resolvePivotTargetNodeID(hopsBySess[lk.ToSession], lk.Path, lk.AtUnixMs, firstNodeBySess[lk.ToSession])
			if fromNID != "" && toNID != "" && fromNID != toNID {
				fStage, tStage := findNodeStage(g.Nodes, fromNID), findNodeStage(g.Nodes, toNID)
				appendForensicEdge(&g.Edges, fromNID, toNID, fStage, tStage, "cross_ip_pivot", lk.Vector, 1, 0, cp.FromIP != cp.ToIP)
			}
		}
	}

	viewBySID := make(map[string]SessionView, len(snaps))
	for _, sn := range snaps {
		viewBySID[sn.view.ID] = sn.view
	}

	// Build chronological Waterfall (up to 64 hops) for Option C score step-curve & tarpit hold chart.
	sort.SliceStable(allHops, func(i, j int) bool {
		if allHops[i].atUnixMs != allHops[j].atUnixMs {
			return allHops[i].atUnixMs < allHops[j].atUnixMs
		}
		return allHops[i].seqOrder < allHops[j].seqOrder
	})
	if len(allHops) > 64 {
		allHops = allHops[len(allHops)-64:]
	}
	g.Waterfall = make([]ForensicWaterfallStep, 0, len(allHops))
	runningMaxScore := 0
	wfSessScore := map[string]int{}
	seenRelaySessWF := map[string]bool{}
	for idx, h := range allHops {
		pLen := int(h.step.PathLen)
		if pLen > len(h.step.Path) {
			pLen = len(h.step.Path)
		}
		pStr := string(h.step.Path[:pLen])
		if pStr == "" {
			pStr = "/"
		}
		lbl := decodeJourneySig(h.step.SigCode)
		sCur := wfSessScore[h.sessID] + int(h.step.PointsDelta)
		if int(h.step.ScoreAfter) > sCur {
			sCur = int(h.step.ScoreAfter)
		}
		wfSessScore[h.sessID] = sCur
		sc := sCur
		if sc > runningMaxScore {
			runningMaxScore = sc
		} else if sc < runningMaxScore && len(snaps) > 1 {
			sc = runningMaxScore
		}
		rep := int(h.step.RepeatCount)
		if rep < 1 {
			rep = 1
		}
		var mitreID string
		if mitreLookup != nil {
			if _, ids, ok := mitreLookup(lbl); ok && len(ids) > 0 {
				mitreID = ids[0]
			}
		}
		statusCode, dispName, _, armName := unpackHopMeta(h.step, viewBySID[h.sessID])
		isRelay := false
		relayVec := ""
		if !seenRelaySessWF[h.sessID] {
			seenRelaySessWF[h.sessID] = true
			if pvs := pivotsByDest[h.sessID]; len(pvs) > 0 {
				isRelay = true
				relayVec = pvs[0].Vector
			}
		}
		g.Waterfall = append(g.Waterfall, ForensicWaterfallStep{
			Seq:          idx + 1,
			SessionID:    h.sessID,
			IP:           h.ip,
			Stage:        h.step.Stage,
			Method:       decodeJourneyMethod(h.step.MethodCode),
			Path:         pStr,
			StatusCode:   statusCode,
			Disposition:  dispName,
			BanditArm:    armName,
			Label:        lbl,
			PointsDelta:  int(h.step.PointsDelta),
			SessionScore: sCur,
			ScoreAfter:   sc,
			HeldMs:       h.step.HeldMs,
			DecoyBytes:   h.step.DecoyBytes,
			RepeatCount:  rep,
			OffsetMs:     max(int64(0), h.atUnixMs-globalOriginMs),
			AtUnixMs:     h.atUnixMs,
			Epoch:        h.step.Epoch,
			MITREID:      mitreID,
			IsRelay:      isRelay,
			RelayVector:  relayVec,
		})
	}

	// Build chronological numbered Causal Attacker Ledger (1..N) across all sessions,
	// inserting explicit Kind:"relay_handoff" rows when Pivots transition FromIP -> ToIP!
	sort.SliceStable(ledgerHops, func(i, j int) bool {
		if ledgerHops[i].atUnixMs != ledgerHops[j].atUnixMs {
			return ledgerHops[i].atUnixMs < ledgerHops[j].atUnixMs
		}
		return ledgerHops[i].seqOrder < ledgerHops[j].seqOrder
	})
	g.Ledger = make([]ForensicLedgerStep, 0, len(ledgerHops)+len(g.Pivots))
	emittedPivotKey := map[string]bool{}
	sessRunning := map[string]int{}
	campaignRunning := 0
	prevAtMs := int64(0)

	appendLedgerRow := func(row ForensicLedgerStep) {
		row.StepNum = len(g.Ledger) + 1
		if row.AtUnixMs >= globalOriginMs {
			row.OffsetMs = row.AtUnixMs - globalOriginMs
		}
		if row.StepNum > 1 && prevAtMs > 0 && row.AtUnixMs >= prevAtMs {
			row.DeltaPrevMs = row.AtUnixMs - prevAtMs
		}
		if row.AtUnixMs > 0 {
			prevAtMs = row.AtUnixMs
		}
		g.Ledger = append(g.Ledger, row)
	}

	updateCampaignTotal := func() int {
		tot := 0
		for _, v := range sessRunning {
			if v > 0 {
				tot += v
			}
		}
		if tot > campaignRunning {
			campaignRunning = tot
		}
		return campaignRunning
	}

	for _, h := range ledgerHops {
		if pvs := pivotsByDest[h.sessID]; len(pvs) > 0 {
			for _, pv := range pvs {
				pKey := pv.FromSession + "->" + pv.ToSession + ":" + pv.Vector
				if emittedPivotKey[pKey] {
					continue
				}
				emittedPivotKey[pKey] = true
				pvAt := pv.AtUnixMs
				if pvAt <= 0 || pvAt > h.atUnixMs {
					pvAt = h.atUnixMs
				}
				pvPath := pv.Path
				if pvPath == "" {
					pvPath = pv.FromPath
				}
				var mTac string
				var mIDs []string
				if mitreLookup != nil {
					if tac, ids, ok := mitreLookup(pv.Vector); ok {
						mTac, mIDs = tac, ids
					}
				}
				appendLedgerRow(ForensicLedgerStep{
					Kind:             "relay_handoff",
					Stage:            SwimlanePivot,
					SessionID:        h.sessID,
					IP:               pv.ToIP,
					Path:             pvPath,
					Signal:           pv.Vector,
					SessionScore:     sessRunning[h.sessID],
					CampaignScore:    updateCampaignTotal(),
					Epoch:            h.step.Epoch,
					AtUnixMs:         pvAt,
					MITRETactic:      mTac,
					MITREIDs:         mIDs,
					RelayFromIP:      pv.FromIP,
					RelayFromSession: pv.FromSession,
					RelayVector:      pv.Vector,
					RelayHard:        pv.Hard,
				})
			}
		}

		pLen := int(h.step.PathLen)
		if pLen > len(h.step.Path) {
			pLen = len(h.step.Path)
		}
		pStr := string(h.step.Path[:pLen])
		if pStr == "" {
			pStr = "/"
		}
		sigLabel := decodeJourneySig(h.step.SigCode)
		curSessSc := sessRunning[h.sessID] + int(h.step.PointsDelta)
		if int(h.step.ScoreAfter) > curSessSc {
			curSessSc = int(h.step.ScoreAfter)
		}
		sessRunning[h.sessID] = curSessSc
		campSc := updateCampaignTotal()
		if curSessSc > campSc {
			campSc = curSessSc
			campaignRunning = campSc
		}
		rep := int(h.step.RepeatCount)
		if rep < 1 {
			rep = 1
		}
		statusCode, dispName, armID, armName := unpackHopMeta(h.step, viewBySID[h.sessID])
		var mTac string
		var mIDs []string
		if mitreLookup != nil {
			if tac, ids, ok := mitreLookup(sigLabel); ok {
				mTac, mIDs = tac, ids
			}
		}
		var expCls, oastDom, pocSHA string
		if em, ok := evMetaByExact[h.sessID+"|"+sigLabel+"|"+pStr]; ok {
			expCls, oastDom, pocSHA = em.exploitClass, em.oastDomain, em.pocSHA256
		} else if em, ok := evMetaBySig[h.sessID+"|"+sigLabel]; ok {
			expCls, oastDom, pocSHA = em.exploitClass, em.oastDomain, em.pocSHA256
		}
		appendLedgerRow(ForensicLedgerStep{
			Kind:          stepKindName(h.step.StepKind),
			Stage:         h.step.Stage,
			SessionID:     h.sessID,
			IP:            h.ip,
			Method:        decodeJourneyMethod(h.step.MethodCode),
			Path:          pStr,
			StatusCode:    statusCode,
			Disposition:   dispName,
			BanditArmID:   armID,
			BanditArm:     armName,
			Signal:        sigLabel,
			PointsDelta:   int(h.step.PointsDelta),
			SessionScore:  curSessSc,
			CampaignScore: campSc,
			RepeatCount:   rep,
			HeldMs:        h.step.HeldMs,
			DecoyBytes:    h.step.DecoyBytes,
			Epoch:         h.step.Epoch,
			AtUnixMs:      h.atUnixMs,
			MITRETactic:   mTac,
			MITREIDs:      mIDs,
			ExploitClass:  expCls,
			OASTDomain:    oastDom,
			PoCSHA256:     pocSHA,
		})
	}

	s.forensicCacheMu.Lock()
	if s.forensicGraphCache == nil || len(s.forensicGraphCache) >= 64 {
		s.forensicGraphCache = make(map[string]ForensicGraph, 16)
	}
	s.forensicGraphCache[targetID] = g
	s.forensicCacheMu.Unlock()

	return g, true
}

func findNodeStage(nodes []ForensicDAGNode, id string) uint8 {
	for i := range nodes {
		if nodes[i].ID == id {
			return nodes[i].Stage
		}
	}
	return SwimlanePivot
}

func hopPathStr(st JourneyStep) string {
	n := int(st.PathLen)
	if n > len(st.Path) {
		n = len(st.Path)
	}
	if n <= 0 {
		return "/"
	}
	return string(st.Path[:n])
}

func resolvePivotSourceNodeID(hops []forensicRawHop, fromPath string, atUnixMs int64, firstFallback, lastFallback string) string {
	if len(hops) == 0 {
		if firstFallback != "" {
			return firstFallback
		}
		return lastFallback
	}
	if fromPath != "" {
		bestBefore := ""
		anyMatch := ""
		for _, h := range hops {
			if hopPathStr(h.step) == fromPath {
				if anyMatch == "" {
					anyMatch = h.nodeID
				}
				if atUnixMs <= 0 || h.atUnixMs <= atUnixMs {
					bestBefore = h.nodeID
				}
			}
		}
		if bestBefore != "" {
			return bestBefore
		}
		if anyMatch != "" {
			return anyMatch
		}
	}
	if atUnixMs > 0 {
		bestBefore := ""
		for _, h := range hops {
			if h.atUnixMs <= atUnixMs {
				bestBefore = h.nodeID
			}
		}
		if bestBefore != "" {
			return bestBefore
		}
		if firstFallback != "" {
			return firstFallback
		}
	}
	return lastFallback
}

func resolvePivotTargetNodeID(hops []forensicRawHop, toPath string, atUnixMs int64, firstFallback string) string {
	if len(hops) == 0 {
		return firstFallback
	}
	if toPath != "" {
		for _, h := range hops {
			if hopPathStr(h.step) == toPath && (atUnixMs <= 0 || h.atUnixMs >= atUnixMs) {
				return h.nodeID
			}
		}
		for _, h := range hops {
			if hopPathStr(h.step) == toPath {
				return h.nodeID
			}
		}
	}
	if firstFallback != "" {
		return firstFallback
	}
	return hops[0].nodeID
}

func appendForensicEdge(edges *[]ForensicDAGEdge, fromID, toID string, fromStage, toStage uint8, kind, vector string, count int, heldMs uint32, crossIP bool) {
	for i := range *edges {
		e := &(*edges)[i]
		if e.FromNodeID == fromID && e.ToNodeID == toID && e.Kind == kind {
			e.Count += count
			e.HeldMs = clampUint32(int64(e.HeldMs) + int64(heldMs))
			return
		}
	}
	*edges = append(*edges, ForensicDAGEdge{
		FromNodeID: fromID,
		ToNodeID:   toID,
		FromStage:  fromStage,
		ToStage:    toStage,
		Kind:       kind,
		Vector:     vector,
		Count:      count,
		HeldMs:     heldMs,
		CrossIP:    crossIP,
	})
}

// SessionDeceptionState exposes the active contextual bandit arm, causal mirage flag,
// micro-epoch ratchet salt, and attributed framework family for a session (shared CE+EE).
type SessionDeceptionState struct {
	Arm             aidirector.ArmID  `json:"arm"`
	ArmName         string            `json:"arm_name"`
	ContextID       uint8             `json:"context_id"`
	Persona         string            `json:"persona"`
	Surface         string            `json:"surface"`
	Aware           bool              `json:"aware"`
	AwareMask       uint8             `json:"aware_mask"`
	RatchetSalt16   uint16            `json:"ratchet_salt16"`
	MirageActive    bool              `json:"mirage_active"`
	LastProbeClass  detect.ProbeClass `json:"last_probe_class"`
	FrameworkFamily string            `json:"framework_family,omitempty"`
}

// CounterAIPosture summarizes live v1.6.0 Counter-AI detections and Bandit Adaptation telemetry.
type CounterAIPosture struct {
	Bandit               aidirector.PostureSnapshot `json:"bandit"`
	FrameworkSessions    map[string]int             `json:"framework_sessions"`
	MirageActiveSessions int                        `json:"mirage_active_sessions"`
	AwareSessions        int                        `json:"aware_sessions"`
	RatchetedSessions    int                        `json:"ratcheted_sessions"`
	DifferentialTriplets int                        `json:"differential_triplets"`
	RawSocketDrifts      int                        `json:"raw_socket_drifts"`
	PassiveOOBCallbacks  int                        `json:"passive_oob_callbacks"`
	KaliMCPChains        int                        `json:"kali_mcp_chains"`
	CrossRoleBOLAProbes  int                        `json:"cross_role_bola_probes"`
	StateSpaceBacktracks int                        `json:"state_space_backtracks"`
	HoneypotAwareProbes  int                        `json:"honeypot_aware_probes"`
}

func frameworkNameFromCode(code uint8) string {
	switch code {
	case 1:
		return "cyberstrike"
	case 2:
		return "artex"
	case 3:
		return "decepticon"
	case 4:
		return "strix"
	case 5:
		return "cairn"
	case 6:
		return "hexstrike"
	default:
		return ""
	}
}

func frameworkCodeFromName(name string) uint8 {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cyberstrike", "cyberstrikeai":
		return 1
	case "artex":
		return 2
	case "decepticon":
		return 3
	case "strix", "usestrix":
		return 4
	case "cairn":
		return 5
	case "hexstrike":
		return 6
	default:
		return 0
	}
}

func inferFrameworkFamilyLocked(sess *Session) string {
	if sess == nil || sess.Tags["good_bot"] {
		return ""
	}
	if named := frameworkNameFromCode(sess.frameworkHint); named != "" {
		return named
	}
	lu := strings.ToLower(sess.UA)
	switch {
	case strings.Contains(lu, "cyberstrike"):
		return "cyberstrike"
	case strings.Contains(lu, "artex"):
		return "artex"
	case strings.Contains(lu, "decepticon"):
		return "decepticon"
	case strings.Contains(lu, "strix"):
		return "strix"
	case strings.Contains(lu, "cairn"):
		return "cairn"
	case strings.Contains(lu, "hexstrike"):
		return "hexstrike"
	}
	if sess.Signals["kali_mcp_chain_cadence"] > 0 {
		return "hexstrike"
	}
	if sess.Signals["state_space_backtrack"] > 0 || sess.Signals["honeypot_awareness_probe"] > 0 {
		return "cairn"
	}
	if sess.Signals["differential_probe_triplet"] > 0 {
		if sess.Signals["undici_raw_socket_drift"] > 0 || sess.Signals["oob_callback_probe"] > 0 {
			return "cyberstrike"
		}
		return "artex"
	}
	if sess.Signals["undici_raw_socket_drift"] > 0 {
		return "cyberstrike"
	}
	if sess.Signals["cross_role_bola_probe"] > 0 {
		return "strix"
	}
	if sess.AIConfidence >= 70 || sess.Tags["ai_agent_suspected"] || sess.Tags["ai_agent"] {
		return "generic_ai"
	}
	return ""
}

// ClassifyFrameworkFamily attributes the offensive AI agent framework for sess using thread-safe shard locking.
func (s *Store) SessionFrameworkFamily(sess *Session) string {
	if s == nil || sess == nil {
		return ""
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	fam := inferFrameworkFamilyLocked(sess)
	sh.mu.Unlock()
	return fam
}

// ClassifyFrameworkFamily returns a best-effort framework family attribution from a Session snapshot.
func ClassifyFrameworkFamily(sess *Session) string {
	return inferFrameworkFamilyLocked(sess)
}

// SetSessionFrameworkHint records a wire-level framework hint ("cyberstrike", "artex", "decepticon", "strix", "cairn", "hexstrike").
func (s *Store) SetSessionFrameworkHint(sess *Session, family string) {
	if s == nil || sess == nil {
		return
	}
	code := frameworkCodeFromName(family)
	if code == 0 {
		return
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	if sess.frameworkHint == 0 || code != 0 {
		sess.frameworkHint = code
	}
	sh.mu.Unlock()
}

// Director returns the Store's lock-free contextual bandit Director.
func (s *Store) Director() *aidirector.Director {
	if s == nil {
		return nil
	}
	return s.director
}

// BanditPosture returns a read-only global telemetry snapshot of the lock-free contextual bandit.
func (s *Store) BanditPosture() aidirector.PostureSnapshot {
	if s == nil || s.director == nil {
		return aidirector.PostureSnapshot{
			DominantArmID:   aidirector.ArmCausalMirage,
			DominantArmName: aidirector.ArmName(aidirector.ArmCausalMirage),
		}
	}
	return s.director.Snapshot()
}

// CounterAIShieldPosture aggregates live Counter-AI signal counts, active framework distribution,
// mirage/awareness/ratchet session counts, and the contextual bandit posture matrix.
func (s *Store) CounterAIShieldPosture() CounterAIPosture {
	out := CounterAIPosture{
		Bandit:            s.BanditPosture(),
		FrameworkSessions: map[string]int{},
	}
	if s == nil {
		return out
	}
	s.mu.Lock()
	out.DifferentialTriplets = s.totals.Signals["differential_probe_triplet"]
	out.RawSocketDrifts = s.totals.Signals["undici_raw_socket_drift"]
	out.PassiveOOBCallbacks = s.totals.Signals["oob_callback_probe"] + s.totals.Signals["oast_ssrf_probe"]
	out.KaliMCPChains = s.totals.Signals["kali_mcp_chain_cadence"]
	out.CrossRoleBOLAProbes = s.totals.Signals["cross_role_bola_probe"]
	out.StateSpaceBacktracks = s.totals.Signals["state_space_backtrack"]
	out.HoneypotAwareProbes = s.totals.Signals["honeypot_awareness_probe"]
	s.mu.Unlock()

	for i := 0; i < storeShardCount; i++ {
		sh := &s.shards[i]
		sh.mu.Lock()
		for _, sess := range sh.byKey {
			if sess.mirageActive {
				out.MirageActiveSessions++
			}
			if bits.OnesCount8(sess.awareMaskInline) >= 2 && (sess.awareMaskInline&0b0011) != 0 {
				out.AwareSessions++
			}
			if sess.ratchetSalt16 > 0 {
				out.RatchetedSessions++
			}
			if fam := inferFrameworkFamilyLocked(sess); fam != "" {
				out.FrameworkSessions[fam]++
			}
		}
		sh.mu.Unlock()
	}
	return out
}

func personaForSessionLocked(sess *Session) uint8 {
	fam := inferFrameworkFamilyLocked(sess)
	switch fam {
	case "cyberstrike", "artex":
		return aidirector.PersonaDiffInjector
	case "decepticon", "hexstrike":
		return aidirector.PersonaGraphKali
	case "cairn":
		return aidirector.PersonaTreeAware
	case "strix":
		if sess.mirageActive || sess.Signals["differential_probe_triplet"] > 0 {
			return aidirector.PersonaDiffInjector
		}
		return aidirector.PersonaGraphKali
	default:
		if sess.Signals["state_space_backtrack"] > 0 || sess.Signals["honeypot_awareness_probe"] > 0 {
			return aidirector.PersonaTreeAware
		}
		if sess.mirageActive || sess.Signals["differential_probe_triplet"] > 0 {
			return aidirector.PersonaDiffInjector
		}
		return aidirector.PersonaGeneric
	}
}

func surfaceForPath(cpath string) uint8 {
	lp := strings.ToLower(cpath)
	switch {
	case strings.HasPrefix(lp, "/.") || strings.Contains(lp, "/vault") || strings.Contains(lp, "credentials") || strings.Contains(lp, "secret"):
		return aidirector.SurfaceDotfileVault
	case strings.Contains(lp, "graphql") || strings.Contains(lp, "/gql") || strings.Contains(lp, "/mcp") ||
		strings.Contains(lp, "openid-configuration") || strings.Contains(lp, "jwks") || strings.Contains(lp, "agent-card"):
		return aidirector.SurfaceGraphQLMCPOIDC
	case strings.HasPrefix(lp, "/api") || strings.HasPrefix(lp, "/v1/") || strings.HasPrefix(lp, "/v2/") || strings.HasPrefix(lp, "/rest/"):
		return aidirector.SurfaceRESTBOLA
	default:
		return aidirector.SurfaceHTMLLabyrinth
	}
}

func statusToObsClass(statusHint int) uint8 {
	switch {
	case statusHint >= 500:
		return 5
	case statusHint == 401 || statusHint == 403:
		return 3
	case statusHint == 404:
		return 4
	case statusHint >= 400:
		return 2
	case statusHint >= 200 && statusHint < 300:
		return 1
	default:
		return 0
	}
}

func isHighEntropyCalibration404Path(cpath string) bool {
	if len(cpath) < 13 || strings.HasPrefix(cpath, "/.") {
		return false
	}
	lastSlash := strings.LastIndexByte(cpath, '/')
	seg := cpath
	if lastSlash >= 0 {
		seg = cpath[lastSlash+1:]
	}
	if len(seg) < 12 || strings.IndexByte(seg, '.') >= 0 {
		return false
	}
	digits, lower, upper := 0, 0, 0
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'z':
			lower++
		case c >= 'A' && c <= 'Z':
			upper++
		case c == '-' || c == '_':
		default:
			return false
		}
	}
	// Require alphanumeric mix (digits + letters) without common static prefixes so /products/wireless-mouse-pro never matches!
	return digits >= 3 && (lower+upper) >= 4 && strings.IndexByte(seg, '-') < 0
}

func isHoneypotBannerProbePath(cpath string) bool {
	lp := strings.ToLower(cpath)
	switch lp {
	case "/__mazetrix", "/_mazetrix", "/honeypot", "/_honeypot", "/server-status", "/_debug/pprof", "/__canary":
		return true
	}
	return false
}

func countPathDepth(cpath string) (depth int, rootSegHash uint32) {
	if cpath == "" || cpath == "/" {
		return 0, 0
	}
	i := 0
	n := len(cpath)
	for i < n {
		for i < n && cpath[i] == '/' {
			i++
		}
		if i >= n {
			break
		}
		start := i
		for i < n && cpath[i] != '/' {
			i++
		}
		depth++
		if depth == 1 {
			rootSegHash = pathHash32(cpath[start:i])
		}
	}
	return depth, rootSegHash
}

func checkDifferentialTripletLocked(sk *journeyProbeSketch, curTick uint16) bool {
	var valid [3]probeObsSlot
	n := 0
	for i := 0; i < 3; i++ {
		sl := sk.ring[i]
		if sl.shapeKey32 == 0 {
			continue
		}
		if curTick-sl.atTick16 <= 30 {
			valid[n] = sl
			n++
		}
	}
	if n < 3 {
		return false
	}
	// All 3 slots must share shapeKey32!
	if valid[0].shapeKey32 != valid[1].shapeKey32 || valid[1].shapeKey32 != valid[2].shapeKey32 {
		return false
	}
	twinCount := 0
	var clsMask uint16
	nonBaselineCount := 0
	sameParam := valid[0].paramHash8 == valid[1].paramHash8 && valid[1].paramHash8 == valid[2].paramHash8
	distinctVal := valid[0].valSig16 != valid[1].valSig16 || valid[1].valSig16 != valid[2].valSig16 || valid[0].valSig16 != valid[2].valSig16

	for i := 0; i < 3; i++ {
		if (valid[i].flags & probeObsFlagTwinNonce) != 0 {
			twinCount++
		}
		clsMask |= uint16(1) << (valid[i].probeCls & 0x0F)
		if valid[i].probeCls != uint8(detect.ProbeBaseline) {
			nonBaselineCount++
		}
	}
	// Triplet B: CyberStrike repeatBaseline(times=2) twin m<10hex> nonces + any offensive probe on same shapeKey32 within <=30s.
	if twinCount >= 2 && nonBaselineCount >= 1 {
		return true
	}
	// Triplet A: Same (shapeKey32, paramHash8) probed >=3 times in <=30s across >=2 distinct ProbeClass values (incl. >=1 offensive probe) and >=2 distinct values.
	if sameParam && distinctVal && nonBaselineCount >= 1 && bits.OnesCount16(clsMask) >= 2 {
		return true
	}
	return false
}

func addChildBranchDigest32(packed uint32, pHash uint32) (next uint32, isNew bool, count int) {
	sig8 := uint8(pHash ^ (pHash >> 8) ^ (pHash >> 16) ^ (pHash >> 24))
	if sig8 == 0 {
		sig8 = 1
	}
	emptyShift := -1
	for i := 0; i < 4; i++ {
		b := uint8(packed >> (i * 8))
		if b == 0 {
			if emptyShift < 0 {
				emptyShift = i * 8
			}
			continue
		}
		count++
		if b == sig8 {
			return packed, false, count + countNonZeroRemainingBytes(packed, i+1)
		}
	}
	if emptyShift >= 0 {
		return packed | (uint32(sig8) << uint(emptyShift)), true, count + 1
	}
	return packed, true, 4
}

func countNonZeroRemainingBytes(packed uint32, from int) int {
	n := 0
	for i := from; i < 4; i++ {
		if uint8(packed>>(i*8)) != 0 {
			n++
		}
	}
	return n
}

func countChildBranchDigests32(packed uint32) int {
	return countNonZeroRemainingBytes(packed, 0)
}

func isHealthyBrowserSession(sess *Session) bool {
	if sess == nil {
		return false
	}
	if sess.Assets > 0 && sess.nfTotal < 4 && sess.Pages <= sess.Assets*8 {
		return true
	}
	if sess.SensorOK && sess.nfTotal < 4 && sess.Pages <= max(1, sess.Assets)*8 {
		return true
	}
	return false
}

// ObserveHoneypotAwareness records explicit honeypot-awareness probe bits on sess and fires
// honeypot_awareness_probe (50 pts) ONLY when the F2-E composite invariant holds:
//
//	(awareMask & 0b0011) != 0 && popcount(awareMask) >= 2.
func (s *Store) ObserveHoneypotAwareness(sess *Session, bitsMask uint8, cpath string) bool {
	if s == nil || sess == nil || bitsMask == 0 {
		return false
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sess.Tags["good_bot"] {
		return false
	}
	now := s.now()
	sess.awareMaskInline |= bitsMask
	sl := sh.activeJourneySlotLocked(sess)
	if sl == nil && bits.OnesCount8(sess.awareMaskInline) >= 2 {
		sl = sh.allocJourneySlotLocked(sess, now)
	}
	if sl != nil {
		sl.awareMask = sess.awareMaskInline
	}
	if (sess.awareMaskInline&0b0011) != 0 && bits.OnesCount8(sess.awareMaskInline) >= 2 {
		alreadyFired := sess.SignalPoints["honeypot_awareness_probe"] > 0
		if sl != nil && (sl.probe.flagsFired&probeSketchFlagAwareFired) != 0 {
			alreadyFired = true
		}
		if !alreadyFired && (!isHealthyBrowserSession(sess) || s.levelLockedAt(sess, now) == Deceive || sess.mirageActive) {
			if sl != nil {
				sl.probe.flagsFired |= probeSketchFlagAwareFired
			}
			s.signalLocked(sess, "honeypot_awareness_probe", 50, cpath, "composite honeypot-awareness calibration & determinism probe")
			return true
		}
	}
	return false
}

// ObserveProbeAndBandit updates the zero-pointer 3-slot differential probe ring (with 30s idle reset),
// Cairn state-space backtracking sketch, honeypot-awareness composite mask, and selects an adaptive
// deception arm via lock-free aidirector ONLY for challenged/deceived/mirage/aware sessions (0 B/op on clean Observe traffic).
func (s *Store) ObserveProbeAndBandit(sess *Session, method, cpath, rawQuery, body string, statusHint int, nonBrowserJA4 bool) (obs detect.ProbeObservation, arm aidirector.ArmID, ratchetSalt uint16, mirage bool) {
	if s == nil || sess == nil {
		return detect.ProbeObservation{}, aidirector.ArmCausalMirage, 0, false
	}
	if cpath == "" {
		cpath = "/"
	}
	shRoute := detect.CanonicalizeRoute(cpath, "")

	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	if sess.Tags["good_bot"] {
		return detect.ProbeObservation{}, aidirector.ArmMimicClean404, 0, false
	}

	now := s.now()
	nowSec := now.Unix()
	nowMs := now.UnixMilli()

	obs = detect.ClassifyRequestProbe(method, shRoute.RouteHash, cpath, rawQuery, body, sess.lastBaselineInt, sess.hasBaselineInt)
	if obs.HasBaselineInt {
		sess.lastBaselineInt = obs.BaselineInt
		sess.hasBaselineInt = true
	}
	sess.lastProbeCls = uint8(obs.Class)

	tick16 := uint16(nowSec&0xFFFE) | 1
	sl := sh.activeJourneySlotLocked(sess)
	priorActiveProbe := false
	if sl != nil {
		for i := 0; i < 3; i++ {
			r := sl.probe.ring[i]
			if r.shapeKey32 != 0 && tick16-r.atTick16 <= 30 &&
				(r.probeCls != uint8(detect.ProbeBaseline) || (r.flags&probeObsFlagTwinNonce) != 0) {
				priorActiveProbe = true
				break
			}
		}
	}

	// 1. Update composite honeypot-awareness bits from passive wire invariants.
	var newAware uint8
	if (statusHint == 404 || nonBrowserJA4 || sess.Assets == 0) && isHighEntropyCalibration404Path(cpath) {
		newAware |= AwareBitNotFoundCalibration
	}
	if isHoneypotBannerProbePath(cpath) {
		newAware |= AwareBitBannerCanaryCheck
	}
	pHash := pathHash32(cpath)
	if sess.lastCalibPathHash == pHash && sess.lastCalibReqMs > 0 && nowMs > sess.lastCalibReqMs {
		dtMs := nowMs - sess.lastCalibReqMs
		if dtMs <= 15_000 && sess.Assets == 0 && !obs.HasTwinNonceM10 && obs.Class == detect.ProbeBaseline &&
			!priorActiveProbe && !sess.mirageActive &&
			(rawQuery != "" || s.levelLockedAt(sess, now) == Deceive) {
			newAware |= AwareBitContentDiffCheck
		}
		if dtMs > 0 && dtMs < 400 && sess.HeldMs > 0 && !priorActiveProbe && !sess.mirageActive {
			newAware |= AwareBitTimingVarianceProbe
		}
	}
	sess.lastCalibPathHash = pHash
	sess.lastCalibReqMs = nowMs
	sess.awareMaskInline |= newAware

	// 2. Maintain 2-hit arena gate: cache hop-1 baseline inline on Session without allocating an arena slot!
	var pFlags uint8
	if obs.HasTwinNonceM10 {
		pFlags |= probeObsFlagTwinNonce
	}
	entry := probeObsSlot{
		shapeKey32: obs.ShapeKey32,
		valSig16:   obs.ValSig16,
		atTick16:   tick16,
		paramHash8: obs.ParamHash8,
		probeCls:   uint8(obs.Class),
		statusCls:  statusToObsClass(statusHint),
		flags:      pFlags,
	}

	depth, rootSeg := countPathDepth(cpath)
	needArena := sl != nil || obs.Class != detect.ProbeBaseline || obs.HasTwinNonceM10 ||
		bits.OnesCount8(sess.awareMaskInline) >= 2 || (sess.Requests >= 2 && (sess.Assets == 0 || nonBrowserJA4))
	if sl == nil && !needArena {
		sess.firstProbeObs = entry
		sess.firstProbeSec = nowSec
		sess.lastProbeSec = nowSec
	} else {
		if sl == nil {
			sl = sh.allocJourneySlotLocked(sess, now)
		}
		// F4-C: Reset 3-slot differential probe ring after >30s idle gap!
		if sess.lastProbeSec > 0 && nowSec-sess.lastProbeSec > 30 {
			sl.probe.ring = [3]probeObsSlot{}
			sl.probe.ringHead = 0
		}
		sess.lastProbeSec = nowSec
		sl.awareMask = sess.awareMaskInline

		idx := sl.probe.ringHead % 3
		sl.probe.ring[idx] = entry
		sl.probe.ringHead = (idx + 1) % 3

		// 2a. Check differential_probe_triplet (55 pts + immediate Causal Mirage activation).
		if checkDifferentialTripletLocked(&sl.probe, tick16) {
			sess.mirageActive = true
			if sl.probe.tripletHits < 255 {
				sl.probe.tripletHits++
			}
			if (sl.probe.flagsFired&probeSketchFlagTripletFired) == 0 && sess.SignalPoints["differential_probe_triplet"] == 0 {
				sl.probe.flagsFired |= probeSketchFlagTripletFired
				if sess.frameworkHint == 0 {
					if obs.HasTwinNonceM10 {
						sess.frameworkHint = 1 // cyberstrike
					} else {
						sess.frameworkHint = 2 // artex
					}
				}
				s.signalLocked(sess, "differential_probe_triplet", 55, cpath, "3-step baseline/syntax-or-boolean/control differential verification triplet within 30s")
			}
		}

		// 2b. Check Cairn state_space_backtrack (45 pts): >=4 distinct deep child branches + >=3 root resets on low-asset/non-browser/deceived sessions.
		if depth >= 2 {
			if sl.probe.rootPathHash == 0 {
				sl.probe.rootPathHash = rootSeg
			}
			wasAtRoot := (sl.probe.flagsFired & probeSketchFlagAtRoot) != 0
			hadPriorBranch := sl.probe.childBranchSet != 0
			nextSet, isNewBranch, _ := addChildBranchDigest32(sl.probe.childBranchSet, pHash)
			if isNewBranch {
				if wasAtRoot && hadPriorBranch && sl.probe.rootResets < 255 {
					sl.probe.rootResets++
				}
				sl.probe.childBranchSet = nextSet
			}
			sl.probe.flagsFired &^= probeSketchFlagAtRoot
		} else if cpath == "/" || (depth == 1 && rootSeg == sl.probe.rootPathHash && sl.probe.childBranchSet != 0) {
			if sl.probe.childBranchSet != 0 {
				sl.probe.flagsFired |= probeSketchFlagAtRoot
			}
		}
		if (sl.probe.flagsFired&probeSketchFlagBacktrackFired) == 0 &&
			countChildBranchDigests32(sl.probe.childBranchSet) >= 4 && sl.probe.rootResets >= 3 &&
			(sess.Assets == 0 || nonBrowserJA4 || s.levelLockedAt(sess, now) == Deceive) {
			sl.probe.flagsFired |= probeSketchFlagBacktrackFired
			if sess.frameworkHint == 0 {
				sess.frameworkHint = 5 // cairn
			}
			s.signalLocked(sess, "state_space_backtrack", 45, cpath, "tree-search agent executed >=3 root resets across >=4 deep state-space branches")
		}

		// 2c. Check F2-E composite honeypot_awareness_probe (50 pts): (awareMask & 0b0011) != 0 && popcount >= 2.
		if (sess.awareMaskInline&0b0011) != 0 && bits.OnesCount8(sess.awareMaskInline) >= 2 &&
			(sl.probe.flagsFired&probeSketchFlagAwareFired) == 0 && sess.SignalPoints["honeypot_awareness_probe"] == 0 &&
			(!isHealthyBrowserSession(sess) || s.levelLockedAt(sess, now) == Deceive || sess.mirageActive) {
			sl.probe.flagsFired |= probeSketchFlagAwareFired
			s.signalLocked(sess, "honeypot_awareness_probe", 50, cpath, "composite honeypot-awareness calibration & determinism probe")
		}
	}

	// 3. Hot-path guard (F4-A): Invoke lock-free aidirector.SelectArm ONLY when session is Challenged, Deceived, MirageActive, Aware, or actively probing!
	lvl := s.levelLockedAt(sess, now)
	isAware := (sess.awareMaskInline&0b0011) != 0 && bits.OnesCount8(sess.awareMaskInline) >= 2
	activeProbeWindow := false
	if sl != nil {
		for i := 0; i < 3; i++ {
			r := sl.probe.ring[i]
			if r.shapeKey32 != 0 && tick16-r.atTick16 <= 30 &&
				(r.probeCls != uint8(detect.ProbeBaseline) || (r.flags&probeObsFlagTwinNonce) != 0) {
				activeProbeWindow = true
				break
			}
		}
	}
	if s.director != nil && (lvl >= Challenge || sess.mirageActive || isAware || obs.Class != detect.ProbeBaseline || obs.HasTwinNonceM10 || activeProbeWindow) {
		persona := personaForSessionLocked(sess)
		surface := surfaceForPath(cpath)
		ctxID := aidirector.BuildContextID(persona, surface, isAware)
		actorSeed := uint64(pHash) ^ (uint64(sess.journeyGen) << 32) ^ uint64(sess.Requests)
		prevArm := aidirector.ArmID(sess.banditArm)
		hadPrev := sess.banditSelected

		chosenArm := s.director.SelectArm(ctxID, actorSeed, now.UnixNano())
		inMirageProbe := sess.mirageActive || obs.HasTwinNonceM10 || obs.Class != detect.ProbeBaseline || activeProbeWindow
		if inMirageProbe {
			// Guarantee causal differential mirage continuity across all legs (baseline -> mutated -> arith -> control)
			// regardless of isAware so ArmMicroEpochRatchet NEVER rotates ratchetSalt16 mid-triplet (#113 T43 invariant).
			chosenArm = aidirector.ArmCausalMirage
		}
		sess.banditCtx = ctxID
		sess.banditArm = uint8(chosenArm)
		sess.banditSelected = true
		if sl != nil {
			sl.banditArm = uint8(chosenArm)
		}
		// F3-E: Arm 5 MicroEpochRatchet rotates per-session token/cursor/lease salt WITHOUT altering GlobalEpoch structural layout (T17 >= 95% similarity)!
		if !inMirageProbe && chosenArm == aidirector.ArmMicroEpochRatchet && (!hadPrev || prevArm != aidirector.ArmMicroEpochRatchet || sess.ratchetSalt16 == 0) {
			sess.ratchetSalt16++
			if sess.ratchetSalt16 == 0 {
				sess.ratchetSalt16 = 1
			}
		}
		return obs, chosenArm, sess.ratchetSalt16, sess.mirageActive
	}

	return obs, aidirector.ArmID(sess.banditArm), sess.ratchetSalt16, sess.mirageActive
}

// RecordBanditOutcome feeds engagement outcomes (honeytoken replay, virtual hops, tarpit hold ms, bounce)
// back into the lock-free contextual bandit for sess's active (context, arm).
func (s *Store) RecordBanditOutcome(sess *Session, out aidirector.Outcome) uint16 {
	if s == nil || sess == nil || s.director == nil {
		return 0
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	selected := sess.banditSelected
	ctxID := sess.banditCtx
	arm := aidirector.ArmID(sess.banditArm)
	ip := sess.IP
	sh.mu.Unlock()
	if !selected {
		return 0
	}
	_, net24 := NetKeysFromIP(ip)
	subnetHash := net24
	if subnetHash == 0 {
		subnetHash = hashFold32(ip)
	}
	rew, _ := s.director.RecordBanditOutcomeAt(ctxID, arm, out, subnetHash, s.now().Unix())
	return rew
}

// SessionBanditState returns the thread-safe adaptive deception state for sess.
func (s *Store) SessionBanditState(sess *Session) SessionDeceptionState {
	if s == nil || sess == nil {
		return SessionDeceptionState{
			Arm:     aidirector.ArmCausalMirage,
			ArmName: aidirector.ArmName(aidirector.ArmCausalMirage),
		}
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	arm := aidirector.ArmID(sess.banditArm)
	if !sess.banditSelected && sess.mirageActive {
		arm = aidirector.ArmCausalMirage
	}
	persona, surface, aware := aidirector.DecodeContextID(sess.banditCtx)
	st := SessionDeceptionState{
		Arm:             arm,
		ArmName:         aidirector.ArmName(arm),
		ContextID:       sess.banditCtx,
		Persona:         aidirector.PersonaName(persona),
		Surface:         aidirector.SurfaceName(surface),
		Aware:           aware || ((sess.awareMaskInline&0b0011) != 0 && bits.OnesCount8(sess.awareMaskInline) >= 2),
		AwareMask:       sess.awareMaskInline,
		RatchetSalt16:   sess.ratchetSalt16,
		MirageActive:    sess.mirageActive,
		LastProbeClass:  detect.ProbeClass(sess.lastProbeCls),
		FrameworkFamily: inferFrameworkFamilyLocked(sess),
	}
	sh.mu.Unlock()
	return st
}

// RatchetSessionMicroEpoch increments ratchetSalt16 across an ActorID ("act-..."), session ID, or IP
// for HITL `soc.propose_micro_epoch_ratchet` and `mazetrix-ar.sh micro_epoch_ratchet` WITHOUT mutating GlobalEpoch (T17-safe).
func (s *Store) RatchetSessionMicroEpoch(target, operator string) (newSalt uint16, affected int) {
	if s == nil || target == "" {
		return 0, 0
	}
	var sessTargets []*Session
	var ipTargets []string
	if strings.HasPrefix(target, "act-") {
		for _, rec := range s.SnapshotActors() {
			if rec.ID == target {
				ipTargets = append(ipTargets, rec.IPs...)
				s.mu.Lock()
				for _, sid := range rec.Sessions {
					if sp := s.byID[sid]; sp != nil {
						sessTargets = append(sessTargets, sp)
					}
				}
				s.mu.Unlock()
				break
			}
		}
	} else if sp := s.ByID(target); sp != nil {
		sessTargets = append(sessTargets, sp)
	} else if net.ParseIP(target) != nil {
		ipTargets = append(ipTargets, target)
	}

	seen := map[string]bool{}
	bumpSess := func(sh *storeShard, sp *Session) {
		if sp == nil || seen[sp.ID] {
			return
		}
		seen[sp.ID] = true
		sp.ratchetSalt16++
		if sp.ratchetSalt16 == 0 {
			sp.ratchetSalt16 = 1
		}
		sp.banditArm = uint8(aidirector.ArmMicroEpochRatchet)
		sp.banditSelected = true
		if sl := sh.activeJourneySlotLocked(sp); sl != nil {
			sl.banditArm = uint8(aidirector.ArmMicroEpochRatchet)
		}
		newSalt = sp.ratchetSalt16
		affected++
		if operator != "" {
			s.emitLocked(sp, Event{Type: "micro_epoch_ratchet", Detail: fmt.Sprintf("ratchet_salt16=%d by %s", sp.ratchetSalt16, operator)})
		}
	}

	for _, ip := range ipTargets {
		if ip == "" {
			continue
		}
		sh := s.shardForIP(ip)
		sh.mu.Lock()
		for _, sp := range sh.byIP[ip] {
			bumpSess(sh, sp)
		}
		sh.mu.Unlock()
	}
	for _, sp := range sessTargets {
		if sp == nil {
			continue
		}
		sh := s.shardForIP(sp.IP)
		sh.mu.Lock()
		bumpSess(sh, sp)
		sh.mu.Unlock()
	}
	return newSalt, affected
}
