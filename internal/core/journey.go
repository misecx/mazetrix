// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package core

import (
	"fmt"
	"math"
	"net"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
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
	FromSession string `json:"from_session"`
	ToSession   string `json:"to_session"`
	FromIP      string `json:"from_ip"`
	ToIP        string `json:"to_ip"`
	Vector      string `json:"vector"`
	Path        string `json:"path,omitempty"`
	Hard        bool   `json:"hard"`
	AtUnixMs    int64  `json:"at_unix_ms"`
}

// JourneyStep is a 100% pointer-free fixed-size hop record (0 strings, 0 slices, 0 GC scan cost).
// Packing Epoch (uint32) alongside the 32-bit fields keeps sizeof(JourneyStep) == 84 bytes (0-byte arena growth).
type JourneyStep struct {
	OffsetMs    uint32
	HeldMs      uint32
	DecoyBytes  uint32
	Epoch       uint32
	ScoreAfter  int16
	PointsDelta int16
	RepeatCount uint16
	Stage       uint8
	StepKind    uint8
	MethodCode  uint8
	SigCode     uint8
	PathLen     uint8
	Path        [maxJourneyPathBytes]byte
	_           [3]byte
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

// journeySlot is a fixed-size, pointer-free value record stored inline in storeShard.journeys.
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
	_            [2]byte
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
		"actor_linked_hard", "actor_linked_soft", "dns_canary_callback", "sanctioned_token_untrusted_ip":
		return SwimlanePivot
	case "tls_ua_mismatch", "tls_impersonator", "tls_transport_drift", "sec_ch_mismatch", "header_mismatch",
		"automation_js", "headless_webgl", "no_js", "no_assets", "challenge_ignored",
		"pow_solved", "clearance_fp_mismatch", "bad_signature":
		return SwimlaneChallenge
	case "graphql_introspection", "graphql_introspect", "mcp_probe", "mcp_tool_call", "bola_id_enum",
		"bola_multi_principal", "bola_principal_diff", "method_tamper", "method_tamper_loop",
		"auth_boundary_diff", "session_ip_fanout", "agentic_killchain_cadence", "schema_fuzz_cadence":
		return SwimlaneSchema
	case "oast_ssrf_probe", "jwt_tamper", "graphql_alias_batch", "graphql_batch_abuse", "graphql_depth_abuse",
		"race_burst", "login_burst", "fake_good_bot":
		return SwimlaneExploit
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
		lp == "/.well-known/openid-configuration" || lp == "/.well-known/jwks.json":
		return SwimlaneSchema
	case lp == "/.env" || strings.HasPrefix(lp, "/.env.") || strings.HasPrefix(lp, "/.git/") || lp == "/robots.txt" || lp == "/llms.txt" || lp == "/llms-full.txt":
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

	// Seed hop #1 from inline pointer-free session storage if present.
	if sess.firstHopStage != 0 {
		var st JourneyStep
		st.OffsetMs = 0
		st.HeldMs = sess.firstHopHeldMs
		st.DecoyBytes = sess.firstHopBytes
		st.ScoreAfter = sess.firstHopScore
		st.PointsDelta = sess.firstHopPoints
		st.Epoch = sess.trapEpoch
		st.RepeatCount = 1
		st.Stage = sess.firstHopStage
		st.StepKind = sess.firstHopKind
		st.MethodCode = sess.firstHopMethod
		st.SigCode = sess.firstHopSig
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
		sl.lastPathHash = pathHash32(string(st.Path[:st.PathLen]))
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

func (s *Store) appendJourneyStepLocked(sh *storeShard, sess *Session, now time.Time, stage, stepKind, methodCode, sigCode uint8, path, refererPath string, pointsDelta, scoreAfter int, heldMs, decoyBytes int64, forceAlloc bool) {
	if sess == nil || stage < SwimlaneRecon || stage > SwimlanePivot {
		return
	}
	if path == "" {
		path = "/"
	}
	ep, _, _, _ := s.EpochStatus()
	if sess.trapEpoch == 0 && ep > 0 {
		sess.trapEpoch = ep
	}
	sess.stageMaskInline |= uint8(1 << (stage - 1))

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
			sess.firstHopPathLen = copyUTF8Truncated(sess.firstHopPath[:], path)
			sess.journeyHopsInline = 1
			return
		}
		// Same exact (stage, path) repeated on request #1 (e.g. signalLocked + DecoyHop on the same /.env packet):
		// enrich hop #1 in-place without allocating an arena slot until request #2!
		firstPath := string(sess.firstHopPath[:sess.firstHopPathLen])
		if sess.Requests <= 1 && firstPath == path && sess.firstHopStage == stage {
			if scoreAfter > int(sess.firstHopScore) {
				sess.firstHopScore = clampInt16(scoreAfter)
			}
			sess.firstHopHeldMs += clampUint32(heldMs)
			sess.firstHopBytes += clampUint32(decoyBytes)
			return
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

	// Loop compression: coalesce consecutive hits on the exact same (Stage, Path) in place.
	if sl.stepCount > 0 {
		prev := &sl.steps[sl.lastStepIdx]
		if prev.Stage == stage && int(prev.PathLen) <= len(prev.Path) && string(prev.Path[:prev.PathLen]) == path {
			if prev.RepeatCount < math.MaxUint16 {
				prev.RepeatCount++
			}
			prev.HeldMs = clampUint32(int64(prev.HeldMs) + heldMs)
			prev.DecoyBytes = clampUint32(int64(prev.DecoyBytes) + decoyBytes)
			if clampInt16(scoreAfter) > prev.ScoreAfter {
				prev.ScoreAfter = clampInt16(scoreAfter)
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
	st.Stage = stage
	st.StepKind = stepKind
	st.MethodCode = methodCode
	st.SigCode = sigCode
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
		stage := classifyDecoySwimlane(decoyKind, path)
		s.appendJourneyStepLocked(sh, sess, now, stage, JourneyStepDecoy, encodeJourneyMethod(method), encodeJourneySig(decoyKind), path, refererPath, 0, scoreAfter, held.Milliseconds(), bytes, false)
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
		s.appendJourneyStepLocked(sh, sess, now, SwimlaneSink, JourneyStepTactical, 0, 63, "/tactical/"+TacticalModeName(mode), "", 0, scoreAfter, 0, 0, true)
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
	Seq         int    `json:"seq"`
	SessionID   string `json:"session_id"`
	IP          string `json:"ip"`
	Stage       uint8  `json:"stage"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Label       string `json:"label"`
	PointsDelta int    `json:"points_delta"`
	ScoreAfter  int    `json:"score_after"`
	HeldMs      uint32 `json:"held_ms"`
	DecoyBytes  uint32 `json:"decoy_bytes"`
	RepeatCount int    `json:"repeat_count"`
	OffsetMs    int64  `json:"offset_ms"`
	AtUnixMs    int64  `json:"at_unix_ms"`
	Epoch       uint32 `json:"epoch"`
	MITREID     string `json:"mitre_id,omitempty"`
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
	view     SessionView
	hasSlot  bool
	slot     journeySlot
	hasHop1  bool
	hop1Step JourneyStep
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
			snap.hop1Step = JourneyStep{
				OffsetMs:    0,
				HeldMs:      sp.firstHopHeldMs,
				DecoyBytes:  sp.firstHopBytes,
				ScoreAfter:  sp.firstHopScore,
				PointsDelta: sp.firstHopPoints,
				Epoch:       sp.trapEpoch,
				RepeatCount: 1,
				Stage:       sp.firstHopStage,
				StepKind:    sp.firstHopKind,
				MethodCode:  sp.firstHopMethod,
				SigCode:     sp.firstHopSig,
				PathLen:     sp.firstHopPathLen,
			}
			n := int(sp.firstHopPathLen)
			if n > len(sp.firstHopPath) {
				n = len(sp.firstHopPath)
			}
			copy(snap.hop1Step.Path[:n], sp.firstHopPath[:n])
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

	type rawHop struct {
		sessID   string
		ip       string
		step     JourneyStep
		atUnixMs int64
		nodeID   string
	}
	var allHops []rawHop
	nodeIndex := map[string]int{} // key: stage|ip|path|sig -> index in g.Nodes
	lastNodeBySess := map[string]string{}
	firstNodeBySess := map[string]string{}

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

			allHops = append(allHops, rawHop{
				sessID:   sn.view.ID,
				ip:       sn.view.IP,
				step:     st,
				atUnixMs: atMs,
				nodeID:   nodeID,
			})
		}
	}

	// Stitch explicit cross-IP / cross-session ActorPivotEdges onto the DAG!
	if hasActor && len(actorRec.Links) > 0 {
		for _, lk := range actorRec.Links {
			cp := lk
			cp.FromIP = s.showIP(cp.FromIP)
			cp.ToIP = s.showIP(cp.ToIP)
			g.Pivots = append(g.Pivots, cp)

			fromNID := lastNodeBySess[lk.FromSession]
			toNID := firstNodeBySess[lk.ToSession]
			if fromNID != "" && toNID != "" && fromNID != toNID {
				fStage, tStage := findNodeStage(g.Nodes, fromNID), findNodeStage(g.Nodes, toNID)
				appendForensicEdge(&g.Edges, fromNID, toNID, fStage, tStage, "cross_ip_pivot", lk.Vector, 1, 0, cp.FromIP != cp.ToIP)
			}
		}
	}

	// Build chronological Waterfall (up to 64 hops) for Option C score step-curve & tarpit hold chart.
	sort.SliceStable(allHops, func(i, j int) bool {
		return allHops[i].atUnixMs < allHops[j].atUnixMs
	})
	if len(allHops) > 64 {
		allHops = allHops[len(allHops)-64:]
	}
	g.Waterfall = make([]ForensicWaterfallStep, 0, len(allHops))
	runningMaxScore := 0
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
		sc := int(h.step.ScoreAfter)
		if sc > runningMaxScore {
			runningMaxScore = sc
		} else if sc == 0 && runningMaxScore > 0 {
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
		g.Waterfall = append(g.Waterfall, ForensicWaterfallStep{
			Seq:         idx + 1,
			SessionID:   h.sessID,
			IP:          h.ip,
			Stage:       h.step.Stage,
			Method:      decodeJourneyMethod(h.step.MethodCode),
			Path:        pStr,
			Label:       lbl,
			PointsDelta: int(h.step.PointsDelta),
			ScoreAfter:  sc,
			HeldMs:      h.step.HeldMs,
			DecoyBytes:  h.step.DecoyBytes,
			RepeatCount: rep,
			OffsetMs:    max(int64(0), h.atUnixMs-globalOriginMs),
			AtUnixMs:    h.atUnixMs,
			Epoch:       h.step.Epoch,
			MITREID:     mitreID,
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
