// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package core

import (
	"net/http"
	"time"
)

const (
	AuthKindNone   uint8 = 0
	AuthKindCookie uint8 = 1
	AuthKindHeader uint8 = 2

	TransportTierUnknown    uint8 = 0
	TransportTierBrowser    uint8 = 1
	TransportTierNonBrowser uint8 = 2

	StageOther      uint8 = 0
	StageDiscovery  uint8 = 1
	StageIntrospect uint8 = 2
	StageAuthProbe  uint8 = 3
	StageIDEnum     uint8 = 4
	StageMutation   uint8 = 5

	HypStackUnknown     uint8 = 0
	HypStackBrowserJA4  uint8 = 1
	HypStackNodeUndici  uint8 = 2
	HypStackGoPythonCLI uint8 = 3
	HypStackKaliScanner uint8 = 4
	HypStackRawSocket   uint8 = 5

	HypFlagCyberStrikeFetch uint8 = 1 << 0
	HypFlagArtexMITM        uint8 = 1 << 1
	HypFlagDecepticonCFFI   uint8 = 1 << 2
)

type enterpriseCoreState struct{}

type shardEnterpriseState struct{}

type swarmProbeInput struct{}

func (sh *storeShard) pruneEnterpriseLocked(time.Time) {}

// ActorRecord represents linked attacker campaign state (Enterprise Edition).
type ActorRecord struct {
	ID         string           `json:"id"`
	Tenant     string           `json:"tenant"`
	HardLinked bool             `json:"hard_linked"`
	Sessions   []string         `json:"sessions"`
	IPs        []string         `json:"ips"`
	Links      []ActorPivotEdge `json:"links,omitempty"`
	UpdatedAt  time.Time        `json:"updated_at"`
}

// HypothesisFinding represents a stack-allocated behavioral signal (Enterprise Edition).
type HypothesisFinding struct {
	Name   string
	Points int
	Once   bool
	Detail string
}

// HypothesisResult holds behavioral findings (Enterprise Edition).
type HypothesisResult struct {
	Findings [4]HypothesisFinding
	Count    int
}

// HypothesisInput supplies pre-extracted request primitives.
type HypothesisInput struct {
	NowNs            int64
	Method           string
	RouteHash        uint64
	IDHash           uint64
	IntID            int64
	HasIntID         bool
	IsAPI            bool
	IsAsset          bool
	IsSafeRoute      bool
	SkipRateLimit    bool
	IsSharedIP       bool
	Assets           int
	BodyHash         uint64
	AuthHash         uint64
	AuthKind         uint8
	CookieAuthHash   uint64
	MzSIDHash        uint64
	Net32Or64        uint64
	Net24Or48        uint32
	UAHash           uint64
	TransportTier    uint8
	StageHint        uint8
	TransportStack   uint8
	RawAnomMask      uint8
	FrameworkFlags   uint8
	ChromeMajor      uint8
	HostHash32       uint32
	ExactPathHash    uint64
	KaliScopeKey     uint64
	IsTrustedSSR     bool
	IsHighEntropyObj bool
	IsDecoyOrTrap    bool
	Requests         int64
}

// HypothesisEngine is an Enterprise Edition cross-IP correlator; in Community Edition it is a zero-cost no-op.
type HypothesisEngine struct{}

func NewHypothesisEngine(string) *HypothesisEngine { return nil }
func (e *HypothesisEngine) Seed() uint64           { return 0 }
func (e *HypothesisEngine) ObserveRequest(HypothesisInput) HypothesisResult {
	return HypothesisResult{}
}
func (e *HypothesisEngine) ObserveOutcome(HypothesisInput, int) HypothesisResult {
	return HypothesisResult{}
}

func (s *Store) initEnterpriseCore(string)     {}
func (s *Store) Hypothesis() *HypothesisEngine { return nil }
func (s *Store) prepareEnterpriseEnumLocked(*Session, *ipAgg, string, time.Time) (bool, *swarmProbeInput) {
	return false, nil
}
func (s *Store) applySwarmProbe(swarmProbeInput)      {}
func (s *Store) pruneEnterpriseStateLocked(time.Time) {}

func (s *Store) LinkActorHard(string, string, *Session, *Session, string, string) ActorRecord {
	return ActorRecord{}
}
func (s *Store) CorrelateCrossRoleBOLA(string, string, *Session, *Session) ActorRecord {
	return ActorRecord{}
}
func (s *Store) LinkActorSoft(string, string, *Session, *Session, string, string) ActorRecord {
	return ActorRecord{}
}
func (s *Store) SeedActorToken(string, string, *Session, bool) {}
func (s *Store) linkActorRelayInternal(string, *Session, *Session, string, string, string, string) ActorRecord {
	return ActorRecord{}
}
func (s *Store) ActorOf(*Session) (ActorRecord, bool) { return ActorRecord{}, false }
func (s *Store) HardActorID(*Session) (string, bool)  { return "", false }
func (s *Store) SnapshotActors() []ActorRecord        { return nil }
func (s *Store) ObserveBehavior(*Session, string, string, string, bool, bool, bool) (bool, int) {
	return false, 0
}
func (s *Store) observeBehaviorLocked(*Session, string, string, string, bool, bool, bool, bool, int, time.Time) (bool, int) {
	return false, 0
}
func (s *Store) RecordReconProbe(*Session, string)             {}
func (s *Store) SessionAIConfidence(*Session) int              { return 0 }
func (s *Store) syncSignalAIConfidenceLocked(*Session, string) {}

func HashBody64(string) uint64 { return 0 }
func HashUA64(string) uint64   { return 0 }
func MzSIDSeed(string) uint64  { return 0 }
func IssueSignedMzSID(string, string) string {
	return ""
}
func VerifySignedMzSID(string, string) bool         { return false }
func VerifySignedMzSIDWithSeed(uint64, string) bool { return false }
func NetKeysFromIP(string) (uint64, uint32) {
	return 0, 0
}
func ExtractAuthAndNetKeysEx(*http.Request, string, string, uint64) (uint64, uint8, uint64, uint64, uint64, uint32) {
	return 0, 0, 0, 0, 0, 0
}
func ExtractAuthAndNetKeys(*http.Request, string, string, uint64) (uint64, uint8, uint64, uint64, uint32) {
	return 0, 0, 0, 0, 0
}
func KaliScopeAndHostKeys(string, string, string) (uint64, uint32, uint64, bool) {
	return 0, 0, 0, false
}

func mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	if x == 0 {
		return 1
	}
	return x
}

func fnv64Str(h uint64, s string) uint64 {
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}
