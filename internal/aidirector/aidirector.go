// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package aidirector implements a lock-free, zero-allocation contextual Thompson-sampling
// deception bandit shared across Community and Enterprise editions.
//
// Memory & concurrency guarantees:
//   - Exactly [32][6]atomic.Uint64 = 1,536 bytes inline (0 GC pointers, 0 mutexes).
//   - SelectArm runs in < 50 ns/op with 0 B/op and 0 allocs/op using stateless splitmix64
//     and integer Beta-Normal posterior sampling.
package aidirector

import (
	"math/bits"
	"sync/atomic"
	"time"
	"unsafe"
)

const (
	// NumContexts is the 5-bit context space: (Persona2b << 3) | (Surface2b << 1) | Aware1b.
	NumContexts = 32
	// NumArms is the number of adaptive deception response arms.
	NumArms = 6
)

// Attacker framework personas (2-bit: 0..3).
const (
	PersonaGeneric      uint8 = 0 // Generic scanner / unknown automation
	PersonaDiffInjector uint8 = 1 // Differential verifier (CyberStrike / ARTEX / XBOW)
	PersonaGraphKali    uint8 = 2 // Knowledge-graph / Kali MCP orchestrator (Decepticon / HexStrike)
	PersonaTreeAware    uint8 = 3 // Tree-search / honeypot-aware planner (Cairn)
)

// Target deception surfaces (2-bit: 0..3).
const (
	SurfaceDotfileVault   uint8 = 0 // /.env, /.git, /.claude/.credentials.json, /.mcp.json, secret vaults
	SurfaceRESTBOLA       uint8 = 1 // Parameterized REST / BOLA / CRUD endpoints
	SurfaceGraphQLMCPOIDC uint8 = 2 // /graphql, /mcp, /.well-known/openid-configuration, JWKS
	SurfaceHTMLLabyrinth  uint8 = 3 // HTML / documentation / maze navigation routes
)

// ArmID identifies one of the 6 adaptive deception arms.
type ArmID uint8

const (
	ArmMimicClean404      ArmID = 0 // Low-profile RFC-clean 404/403 camouflage to defeat honeypot detectors
	ArmCausalMirage       ArmID = 1 // HMAC-deterministic causal differential mirage (baseline == control)
	ArmHoneyGraphSinkhole ArmID = 2 // Validated high-severity graph breadcrumb & active credential sinkhole
	ArmHeartbeatMicroDrip ArmID = 3 // Anti-tmux jittered 6-11s non-prompt chunked heartbeat hold
	ArmQuorumLabyrinth    ArmID = 4 // Deep linked API/doc labyrinth maximizing virtual hops & token burn
	ArmMicroEpochRatchet  ArmID = 5 // Per-session token/cursor/lease salt rotation (preserving page layout)
)

const (
	minPriorQ4 uint16 = 16     // 1.0 in 12.4 fixed-point
	maxParamQ4 uint16 = 0xFFE0 // saturation ceiling before decay

	// MaxBanditUpdatesPerSubnetMin caps Thompson-sampling posterior updates per subnet/actor
	// within any 1-minute window (AB-4.1 anti-poisoning guard against 2,000-token replay floods).
	MaxBanditUpdatesPerSubnetMin uint16 = 8
	banditLimiterSlots                  = 256
)

// banditSubnetLimiter is a package-level lock-free 256-slot token table (keeping sizeof(Director) == 1536 B exact).
// Each uint64 slot packs: [63:48] minuteBucket16 | [47:16] subnetHash32 (dirTag16<<16 | subTag16) | [15:0] count16.
var banditSubnetLimiter [banditLimiterSlots]atomic.Uint64

// ArmName returns the stable telemetry identifier for arm.
func ArmName(arm ArmID) string {
	switch arm {
	case ArmMimicClean404:
		return "mimic_clean_404"
	case ArmCausalMirage:
		return "causal_mirage"
	case ArmHoneyGraphSinkhole:
		return "honeygraph_sinkhole"
	case ArmHeartbeatMicroDrip:
		return "heartbeat_micro_drip"
	case ArmQuorumLabyrinth:
		return "quorum_labyrinth"
	case ArmMicroEpochRatchet:
		return "micro_epoch_ratchet"
	default:
		return "unknown_arm"
	}
}

// PersonaName returns the stable telemetry identifier for persona (0..3).
func PersonaName(persona uint8) string {
	switch persona & 0x03 {
	case PersonaDiffInjector:
		return "diff_injector"
	case PersonaGraphKali:
		return "graph_kali"
	case PersonaTreeAware:
		return "tree_aware"
	default:
		return "generic"
	}
}

// SurfaceName returns the stable telemetry identifier for surface (0..3).
func SurfaceName(surface uint8) string {
	switch surface & 0x03 {
	case SurfaceDotfileVault:
		return "dotfile_vault"
	case SurfaceRESTBOLA:
		return "rest_bola"
	case SurfaceGraphQLMCPOIDC:
		return "graphql_mcp_oidc"
	default:
		return "html_labyrinth"
	}
}

// BuildContextID packs (persona 2b, surface 2b, aware 1b) into a 5-bit context index (0..31).
func BuildContextID(persona, surface uint8, aware bool) uint8 {
	var awareBit uint8
	if aware {
		awareBit = 1
	}
	return ((persona & 0x03) << 3) | ((surface & 0x03) << 1) | awareBit
}

// DecodeContextID unpacks a 5-bit context index into (persona, surface, aware).
func DecodeContextID(ctxID uint8) (persona, surface uint8, aware bool) {
	c := ctxID & 0x1F
	return (c >> 3) & 0x03, (c >> 1) & 0x03, (c & 0x01) != 0
}

// Outcome captures observable deception engagement metrics for reward calculation.
type Outcome struct {
	TokenReplayed   bool
	VirtualHops     int
	HoldMs          int64
	ImmediateBounce bool
}

// ArmTelemetry summarizes cumulative and rolling posterior statistics for one arm.
type ArmTelemetry struct {
	ArmID         ArmID   `json:"arm_id"`
	Name          string  `json:"name"`
	Pulls         uint64  `json:"pulls"`
	Alpha         float64 `json:"alpha"`
	Beta          float64 `json:"beta"`
	PosteriorMean float64 `json:"posterior_mean"`
	EWMAReward    float64 `json:"ewma_reward"`
}

// ContextTelemetry summarizes the leading arm for one active 5-bit context cell.
type ContextTelemetry struct {
	ContextID   uint8   `json:"context_id"`
	Persona     string  `json:"persona"`
	Surface     string  `json:"surface"`
	Aware       bool    `json:"aware"`
	DominantArm string  `json:"dominant_arm"`
	Pulls       uint64  `json:"pulls"`
	MeanReward  float64 `json:"mean_reward"`
}

// PostureSnapshot provides a read-only telemetry view of the lock-free bandit matrix
// for the :9090 Console and Governed Defensive MCP tools.
type PostureSnapshot struct {
	TotalPulls      uint64                `json:"total_pulls"`
	ActiveContexts  int                   `json:"active_contexts"`
	DominantArmID   ArmID                 `json:"dominant_arm_id"`
	DominantArmName string                `json:"dominant_arm_name"`
	MeanReward      float64               `json:"mean_reward"`
	Arms            [NumArms]ArmTelemetry `json:"arms"`
	TopContexts     []ContextTelemetry    `json:"top_contexts,omitempty"`
}

// Director is a 1,536-byte pointer-free, lock-free contextual bandit matrix.
// Each uint64 cell packs:
//
//	[63:48] alphaQ4 (uint16, 12.4 fixed-point successes, floor 16 = 1.0)
//	[47:32] betaQ4  (uint16, 12.4 fixed-point failures, floor 16 = 1.0)
//	[31:16] pulls   (uint16, pull counter with 256-step exponential decay trigger)
//	[15:0]  ewmaQ8  (uint16, 0..256 fixed-point [0.0, 1.0] reward EWMA)
type Director struct {
	cells [NumContexts][NumArms]atomic.Uint64
}

// NewDirector allocates and initializes a lock-free contextual bandit Director.
func NewDirector() *Director {
	d := &Director{}
	d.Init()
	return d
}

// Init seeds informative domain priors across all 32x6 cells without locks.
func (d *Director) Init() {
	if d == nil {
		return
	}
	d.resetSubnetLimiterForDirector()
	for ctx := uint8(0); ctx < NumContexts; ctx++ {
		persona, surface, aware := DecodeContextID(ctx)
		for arm := ArmID(0); arm < NumArms; arm++ {
			alpha, beta, ewma := defaultPriorForCell(persona, surface, aware, arm)
			d.cells[ctx][arm].Store(packCell(alpha, beta, 0, ewma))
		}
	}
}

func directorLimiterTag16(d *Director) uint16 {
	h := splitmix64(uint64(uintptr(unsafe.Pointer(d))))
	tag := uint16((h ^ (h >> 16)) & 0xFFFF)
	if tag == 0 {
		tag = 1
	}
	return tag
}

func mixBanditKey32(x uint32) uint32 {
	x ^= x >> 16
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	return x
}

func (d *Director) resetSubnetLimiterForDirector() {
	if d == nil {
		return
	}
	dTag := directorLimiterTag16(d)
	for i := 0; i < banditLimiterSlots; i++ {
		cur := banditSubnetLimiter[i].Load()
		if cur != 0 && uint16((cur>>32)&0xFFFF) == dTag {
			_ = banditSubnetLimiter[i].CompareAndSwap(cur, 0)
		}
	}
}

func (d *Director) allowBanditSubnetAt(subnetHash uint32, ctxID uint8, arm ArmID, nowUnixSec int64) bool {
	if d == nil {
		return false
	}
	dTag := directorLimiterTag16(d)
	min16 := uint16(uint64(nowUnixSec/60) & 0xFFFF)
	var slotIdx uint32
	var sub16 uint16
	if subnetHash == 0 {
		cellIdx := (uint32(ctxID&0x1F) * NumArms) + uint32(arm%NumArms) // 0..191 collision-free
		slotIdx = (uint32(dTag) + cellIdx) & (banditLimiterSlots - 1)
		sub16 = uint16(0x8000 | cellIdx)
	} else {
		m := mixBanditKey32(subnetHash)
		slotIdx = (uint32(dTag) ^ m) & (banditLimiterSlots - 1)
		sub16 = uint16((m ^ (m >> 16)) & 0x7FFF)
		if sub16 == 0 {
			sub16 = 1
		}
	}
	subnetHash32 := (uint32(dTag) << 16) | uint32(sub16)
	wantHdr := (uint64(min16) << 48) | (uint64(subnetHash32) << 16)
	slot := &banditSubnetLimiter[slotIdx]

	for tries := 0; tries < 6; tries++ {
		cur := slot.Load()
		if (cur & 0xFFFFFFFFFFFF0000) == wantHdr {
			cnt := uint16(cur & 0xFFFF)
			if cnt >= MaxBanditUpdatesPerSubnetMin {
				return false
			}
			if slot.CompareAndSwap(cur, wantHdr|uint64(cnt+1)) {
				return true
			}
			continue
		}
		// Same Director and same 1-minute bucket colliding on this slot: carry count forward
		// so botnet subnet cycling across colliding hashes still caps the slot at <= 8/min.
		nextCnt := uint16(1)
		if uint16(cur>>48) == min16 && uint16((cur>>32)&0xFFFF) == dTag {
			prevCnt := uint16(cur & 0xFFFF)
			if prevCnt >= MaxBanditUpdatesPerSubnetMin {
				return false
			}
			nextCnt = prevCnt + 1
		}
		if slot.CompareAndSwap(cur, wantHdr|uint64(nextCnt)) {
			return true
		}
	}
	return false
}

func defaultPriorForCell(persona, surface uint8, aware bool, arm ArmID) (alphaQ4, betaQ4, ewmaQ8 uint16) {
	alphaQ4 = 16 // 1.0
	betaQ4 = 16  // 1.0
	ewmaQ8 = 128 // 0.50

	if aware {
		// When attacker is probing for honeypot artifacts, favor low-tell camouflage or nonce ratcheting.
		if arm == ArmMimicClean404 || arm == ArmMicroEpochRatchet || arm == ArmCausalMirage {
			return 24, 16, 154
		}
		return 16, 20, 114
	}

	switch persona {
	case PersonaDiffInjector:
		if arm == ArmCausalMirage {
			return 26, 16, 160
		}
		if surface == SurfaceRESTBOLA && arm == ArmHoneyGraphSinkhole {
			return 20, 16, 140
		}
	case PersonaGraphKali:
		if arm == ArmHoneyGraphSinkhole || arm == ArmHeartbeatMicroDrip {
			return 24, 16, 154
		}
	case PersonaTreeAware:
		if arm == ArmQuorumLabyrinth || arm == ArmMimicClean404 {
			return 24, 16, 154
		}
	default:
		switch surface {
		case SurfaceDotfileVault, SurfaceGraphQLMCPOIDC:
			if arm == ArmHoneyGraphSinkhole {
				return 22, 16, 146
			}
		case SurfaceRESTBOLA:
			if arm == ArmCausalMirage {
				return 22, 16, 146
			}
		case SurfaceHTMLLabyrinth:
			if arm == ArmQuorumLabyrinth {
				return 22, 16, 146
			}
		}
	}
	return alphaQ4, betaQ4, ewmaQ8
}

func packCell(alphaQ4, betaQ4, pulls, ewmaQ8 uint16) uint64 {
	return (uint64(alphaQ4) << 48) |
		(uint64(betaQ4) << 32) |
		(uint64(pulls) << 16) |
		uint64(ewmaQ8)
}

func unpackCell(v uint64) (alphaQ4, betaQ4, pulls, ewmaQ8 uint16) {
	if v == 0 {
		return minPriorQ4, minPriorQ4, 0, 128
	}
	alphaQ4 = uint16(v >> 48)
	betaQ4 = uint16((v >> 32) & 0xFFFF)
	pulls = uint16((v >> 16) & 0xFFFF)
	ewmaQ8 = uint16(v & 0xFFFF)
	if alphaQ4 < minPriorQ4 {
		alphaQ4 = minPriorQ4
	}
	if betaQ4 < minPriorQ4 {
		betaQ4 = minPriorQ4
	}
	if ewmaQ8 > 256 {
		ewmaQ8 = 256
	}
	return alphaQ4, betaQ4, pulls, ewmaQ8
}

func splitmix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// isqrt32 computes floor(sqrt(v)) in pure integer arithmetic (2 Newton steps from hardware clz).
func isqrt32(v uint32) uint32 {
	if v <= 1 {
		return v
	}
	shift := uint((bits.Len32(v) + 1) >> 1)
	x := uint32(1) << shift
	x = (x + v/x) >> 1
	x = (x + v/x) >> 1
	if x*x > v {
		x--
	}
	return x
}

// SelectArm performs stateless, lock-free Thompson-like posterior sampling across the 6 deception arms
// for ctxID (0..31) in < 50 ns/op with 0 B/op and 0 allocs/op.
func (d *Director) SelectArm(ctxID uint8, actorKey uint64, nowNs int64) ArmID {
	if d == nil {
		return ArmCausalMirage
	}
	ctx := ctxID & 0x1F
	seed := actorKey ^ uint64(nowNs) ^ (uint64(ctx)<<32 | 0x517cc1b727220a95)

	bestArm := ArmID(0)
	bestScore := int32(-1 << 30)

	for arm := ArmID(0); arm < NumArms; arm++ {
		seed = splitmix64(seed)
		a16, b16, _, _ := unpackCell(d.cells[ctx][arm].Load())
		alpha := uint32(a16)
		beta := uint32(b16)
		tot := alpha + beta // >= 32

		// Posterior mean in Q12 [0..4096].
		meanQ12 := int32((alpha << 12) / tot)

		// Beta(a, b) variance in Q24: mu*(1-mu) / (a + b + 1), where a+b = tot/16.
		nPlus1 := (tot >> 4) + 1
		varQ24 := uint32((uint64(meanQ12) * uint64(4096-meanQ12)) / uint64(nPlus1))
		stdQ12 := int32(isqrt32(varQ24))

		// Zero-mean 4-uniform Irwin-Hall normal approximation from 32 bits of splitmix64 output.
		uSum := int32(seed&0xFF) + int32((seed>>8)&0xFF) + int32((seed>>16)&0xFF) + int32((seed>>24)&0xFF)
		noiseQ12 := ((uSum - 510) * stdQ12) / 148

		sample := meanQ12 + noiseQ12
		if sample > bestScore {
			bestScore = sample
			bestArm = arm
		}
	}
	return bestArm
}

// ComputeRewardQ8 evaluates the bounded reward R in [0.0, 1.0] scaled to 0..256 (Q8):
//
//	R = clamp(0, 1, +0.40*TokenReplay + 0.30*min(1, VirtualHops/3) + 0.30*min(1, HoldMs/15000) - 0.50*Bounce)
func ComputeRewardQ8(out Outcome) uint16 {
	bp := 0 // basis points 0..10000
	if out.TokenReplayed {
		bp += 4000
	}
	if out.VirtualHops > 0 {
		hops := out.VirtualHops
		if hops >= 3 {
			bp += 3000
		} else {
			bp += hops * 1000
		}
	}
	if out.HoldMs > 0 {
		if out.HoldMs >= 15000 {
			bp += 3000
		} else {
			bp += int((out.HoldMs * 3000) / 15000)
		}
	}
	if out.ImmediateBounce {
		bp -= 5000
	}
	if bp <= 0 {
		return 0
	}
	if bp >= 10000 {
		return 256
	}
	return uint16((bp*256 + 5000) / 10000)
}

// UpdateReward atomically updates (alphaQ4, betaQ4, pulls, ewmaQ8) for (ctxID, arm) via lock-free CAS,
// applying a 255/256 exponential decay every 256 pulls (clamped at floor 16 = 1.0).
func (d *Director) UpdateReward(ctxID uint8, arm ArmID, rewardQ8 uint16) {
	if d == nil || arm >= NumArms {
		return
	}
	if rewardQ8 > 256 {
		rewardQ8 = 256
	}
	dAlpha := (rewardQ8 + 8) >> 4 // 0..16 in Q4
	if dAlpha > 16 {
		dAlpha = 16
	}
	dBeta := 16 - dAlpha
	cellPtr := &d.cells[ctxID&0x1F][arm]

	for {
		oldVal := cellPtr.Load()
		alpha, beta, pulls, ewma := unpackCell(oldVal)

		var nextPulls uint16
		if pulls == 0xFFFF {
			nextPulls = 256 // preserve non-zero active flag and trigger 256-step decay
		} else {
			nextPulls = pulls + 1
		}

		if uint32(alpha)+uint32(dAlpha) > uint32(maxParamQ4) {
			alpha = maxParamQ4
		} else {
			alpha += dAlpha
		}
		if uint32(beta)+uint32(dBeta) > uint32(maxParamQ4) {
			beta = maxParamQ4
		} else {
			beta += dBeta
		}

		if (nextPulls&0xFF) == 0 || uint32(alpha)+uint32(beta) > uint32(maxParamQ4) {
			alpha = uint16((uint32(alpha) * 255) >> 8)
			if alpha < minPriorQ4 {
				alpha = minPriorQ4
			}
			beta = uint16((uint32(beta) * 255) >> 8)
			if beta < minPriorQ4 {
				beta = minPriorQ4
			}
		}

		nextEWMA := uint16((uint32(ewma)*15 + uint32(rewardQ8) + 8) >> 4)
		if nextEWMA > 256 {
			nextEWMA = 256
		}

		newVal := packCell(alpha, beta, nextPulls, nextEWMA)
		if cellPtr.CompareAndSwap(oldVal, newVal) {
			return
		}
	}
}

// RecordOutcome computes rewardQ8 from out and atomically updates (ctxID, arm),
// subject to the lock-free <= 8 updates/minute anti-poisoning rate guard (AB-4.1).
func (d *Director) RecordOutcome(ctxID uint8, arm ArmID, out Outcome) uint16 {
	r := ComputeRewardQ8(out)
	if d != nil && arm < NumArms && d.allowBanditSubnetAt(0, ctxID, arm, time.Now().Unix()) {
		d.UpdateReward(ctxID, arm, r)
	}
	return r
}

// RecordOutcomeWithSubnet computes rewardQ8 from out and updates (ctxID, arm) only if subnetHash
// has performed fewer than MaxBanditUpdatesPerSubnetMin (8) updates in the current 1-minute bucket.
func (d *Director) RecordOutcomeWithSubnet(ctxID uint8, arm ArmID, out Outcome, subnetHash uint32) uint16 {
	r, _ := d.RecordBanditOutcomeAt(ctxID, arm, out, subnetHash, time.Now().Unix())
	return r
}

// RecordBanditOutcomeAt is the clock-injectable form of RecordOutcomeWithSubnet for deterministic tests.
func (d *Director) RecordBanditOutcomeAt(ctxID uint8, arm ArmID, out Outcome, subnetHash uint32, nowUnixSec int64) (rewardQ8 uint16, accepted bool) {
	r := ComputeRewardQ8(out)
	if d == nil || arm >= NumArms {
		return r, false
	}
	if !d.allowBanditSubnetAt(subnetHash, ctxID, arm, nowUnixSec) {
		return r, false
	}
	d.UpdateReward(ctxID, arm, r)
	return r, true
}

// RecordBanditOutcomeWithSubnet applies a lock-free <= 8 updates/minute per-subnet anti-poisoning cap (AB-4.1)
// in < 50 ns/op and 0 B/op before updating (ctxID, arm). Accepts Q4 rewards (0..16, scaled to Q8) or Q8 rewards (17..256).
func (d *Director) RecordBanditOutcomeWithSubnet(ctxID uint8, arm ArmID, rewardQ4 uint32, subnetHash uint32) bool {
	if d == nil || arm >= NumArms {
		return false
	}
	if !d.allowBanditSubnetAt(subnetHash, ctxID, arm, time.Now().Unix()) {
		return false
	}
	var rQ8 uint16
	switch {
	case rewardQ4 == 0:
		rQ8 = 0
	case rewardQ4 <= 16:
		rQ8 = uint16(rewardQ4 << 4)
	case rewardQ4 >= 256:
		rQ8 = 256
	default:
		rQ8 = uint16(rewardQ4)
	}
	d.UpdateReward(ctxID, arm, rQ8)
	return true
}

// ContextArmStats returns read-only posterior statistics for all 6 arms within ctxID.
func (d *Director) ContextArmStats(ctxID uint8) [NumArms]ArmTelemetry {
	var out [NumArms]ArmTelemetry
	ctx := ctxID & 0x1F
	for arm := ArmID(0); arm < NumArms; arm++ {
		var alpha, beta, pulls, ewma uint16
		if d != nil {
			alpha, beta, pulls, ewma = unpackCell(d.cells[ctx][arm].Load())
		} else {
			alpha, beta, ewma = minPriorQ4, minPriorQ4, 128
		}
		aF := float64(alpha) / 16.0
		bF := float64(beta) / 16.0
		out[arm] = ArmTelemetry{
			ArmID:         arm,
			Name:          ArmName(arm),
			Pulls:         uint64(pulls),
			Alpha:         aF,
			Beta:          bF,
			PosteriorMean: aF / (aF + bF),
			EWMAReward:    float64(ewma) / 256.0,
		}
	}
	return out
}

// Snapshot aggregates a read-only global posture snapshot across all 32x6 cells.
func (d *Director) Snapshot() PostureSnapshot {
	var snap PostureSnapshot
	var weightedRewardSum float64
	var alphaSum [NumArms]float64
	var betaSum [NumArms]float64
	var ewmaWeighted [NumArms]float64

	for arm := ArmID(0); arm < NumArms; arm++ {
		snap.Arms[arm].ArmID = arm
		snap.Arms[arm].Name = ArmName(arm)
	}
	if d == nil {
		snap.DominantArmID = ArmCausalMirage
		snap.DominantArmName = ArmName(ArmCausalMirage)
		return snap
	}

	for ctx := uint8(0); ctx < NumContexts; ctx++ {
		var ctxPulls uint64
		var ctxRewardWeighted float64
		bestArm := ArmCausalMirage
		bestMean := -1.0

		for arm := ArmID(0); arm < NumArms; arm++ {
			alpha, beta, pulls, ewma := unpackCell(d.cells[ctx][arm].Load())
			aF := float64(alpha) / 16.0
			bF := float64(beta) / 16.0
			mean := aF / (aF + bF)
			ewmaF := float64(ewma) / 256.0

			alphaSum[arm] += aF
			betaSum[arm] += bF
			snap.Arms[arm].Pulls += uint64(pulls)
			if pulls > 0 {
				ewmaWeighted[arm] += ewmaF * float64(pulls)
				ctxPulls += uint64(pulls)
				ctxRewardWeighted += ewmaF * float64(pulls)
			}
			if mean > bestMean {
				bestMean = mean
				bestArm = arm
			}
		}

		if ctxPulls > 0 {
			snap.ActiveContexts++
			snap.TotalPulls += ctxPulls
			weightedRewardSum += ctxRewardWeighted
			persona, surface, aware := DecodeContextID(ctx)
			snap.TopContexts = append(snap.TopContexts, ContextTelemetry{
				ContextID:   ctx,
				Persona:     PersonaName(persona),
				Surface:     SurfaceName(surface),
				Aware:       aware,
				DominantArm: ArmName(bestArm),
				Pulls:       ctxPulls,
				MeanReward:  ctxRewardWeighted / float64(ctxPulls),
			})
		}
	}

	bestGlobalArm := ArmCausalMirage
	bestGlobalScore := -1.0
	for arm := ArmID(0); arm < NumArms; arm++ {
		snap.Arms[arm].Alpha = alphaSum[arm] / float64(NumContexts)
		snap.Arms[arm].Beta = betaSum[arm] / float64(NumContexts)
		tot := snap.Arms[arm].Alpha + snap.Arms[arm].Beta
		if tot > 0 {
			snap.Arms[arm].PosteriorMean = snap.Arms[arm].Alpha / tot
		}
		if snap.Arms[arm].Pulls > 0 {
			snap.Arms[arm].EWMAReward = ewmaWeighted[arm] / float64(snap.Arms[arm].Pulls)
		} else {
			snap.Arms[arm].EWMAReward = 0.5
		}
		score := snap.Arms[arm].PosteriorMean + float64(snap.Arms[arm].Pulls)*0.001
		if score > bestGlobalScore {
			bestGlobalScore = score
			bestGlobalArm = arm
		}
	}

	snap.DominantArmID = bestGlobalArm
	snap.DominantArmName = ArmName(bestGlobalArm)
	if snap.TotalPulls > 0 {
		snap.MeanReward = weightedRewardSum / float64(snap.TotalPulls)
	} else {
		snap.MeanReward = 0.5
	}
	return snap
}
