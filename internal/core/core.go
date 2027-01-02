// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package core holds bounded LRU sessions, suspicion scoring, IP-level
// aggregated counters, active-response controls, and asynchronous event logs.
package core

import (
	"bufio"
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/misecx/mazetrix/internal/aidirector"
	"github.com/misecx/mazetrix/internal/config"
)

// Level is how the gateway/sidecar treats a session.
type Level int

const (
	Observe   Level = iota // pass through, watch
	Challenge              // must pass verification / backoff
	Deceive                // routed into the virtual world
)

func (l Level) String() string {
	switch l {
	case Challenge:
		return "challenge"
	case Deceive:
		return "deceive"
	}
	return "observe"
}

const (
	maxUALen        = 512
	recentMax       = 400
	maxEscapesPerIP = 3
	storeShardCount = 64
)

type storeShard struct {
	mu              sync.Mutex
	byKey           map[string]*Session
	byIP            map[string]map[string]*Session
	ipTrapped       map[string]time.Time
	ipTrappedHard   map[string]time.Time
	ipAggs          map[string]*ipAgg
	lru             *list.List
	reqCount        atomic.Int64
	proxiedCount    atomic.Int64
	challengedCount atomic.Int64
	decoyCount      atomic.Int64
	journeyGenSeq   uint32
	journeys        [journeyArenaPerShard]journeySlot
	shardEnterpriseState
	_ [96]byte // cache-line padding to eliminate false sharing across cores (128B Apple Silicon + x86)
}

func (sh *storeShard) ensureInitLocked() {
	if sh.byKey == nil {
		sh.byKey = make(map[string]*Session)
	}
	if sh.byIP == nil {
		sh.byIP = make(map[string]map[string]*Session)
	}
	if sh.ipTrapped == nil {
		sh.ipTrapped = make(map[string]time.Time)
	}
	if sh.ipTrappedHard == nil {
		sh.ipTrappedHard = make(map[string]time.Time)
	}
	if sh.ipAggs == nil {
		sh.ipAggs = make(map[string]*ipAgg)
	}
	if sh.lru == nil {
		sh.lru = list.New()
	}
}

// Session is one client: an IP plus a normalized user agent.
type Session struct {
	ID        string
	key       string
	lruElem   *list.Element
	accessSeq uint64
	IP        string
	UA        string
	FirstSeen time.Time
	LastSeen  time.Time

	score        float64
	scoreAt      time.Time
	DeceiveUntil time.Time
	TrappedAt    time.Time

	Tags         map[string]bool
	Signals      map[string]int
	SignalPoints map[string]int

	Requests        int64
	reqsAtomic      atomic.Int64
	DecoyRequests   int64
	uaCounted       bool
	uaCountedAtomic atomic.Bool
	DecoyBytes      int64
	HeldMs          int64
	GenNs           int64

	rateStart         time.Time
	rateCount         int
	rateFlagged       time.Time
	nfStart           time.Time
	nfCount           int
	guessStart        time.Time
	guesses           map[string]struct{}
	LoginTries        int
	LoggedIn          bool
	AcceptedPassHash  string
	Escaped           bool
	HasHardSignal     bool
	FromHubRing23     bool
	BackoffUntil      time.Time
	DecoySinceBackoff int
	LastPageTime      time.Time
	ThinkPauses       int
	DeepDirectHits    int
	ChallengeSeen     int
	PoWSolved         int

	nfTotal         int
	ActorID         string
	AIConfidence    int
	aiCounted       bool
	aiTimes         []time.Time
	aiReturnHome    int
	aiReverseProbes int
	aiSameURLSwitch int
	sawBait         bool

	FP            string // JA4 TLS fingerprint, when known
	FPFamily      string // client family derived from handshake or JA4 DB
	fpSnap        atomic.Pointer[[2]string]
	Pages         int // HTML pages read from the real site
	pagesAtomic   atomic.Int32
	Assets        int // styles, scripts, images, fonts fetched
	assetsAtomic  atomic.Int32
	hasJourneyHop atomic.Bool
	SensorOK      bool   // browser sensor reported back
	BotStatus     string // good bot verification: verified, spoofed, ""
	Agent         string // verified signed agent (Web Bot Auth), if any

	// Zero-pointer inline journey & tactical fields (2-hit interactive arena gate).
	journeyGen         uint32
	trapEpoch          uint32
	firstHopHeldMs     uint32
	firstHopBytes      uint32
	journeyHopsInline  int
	firstHopScore      int16
	firstHopPoints     int16
	firstHopStatus     uint16
	journeyIdx         uint8
	tacticalMode       uint8
	stageMaskInline    uint8
	lastReqMethod      uint8
	firstHopStage      uint8
	firstHopKind       uint8
	firstHopMethod     uint8
	firstHopSig        uint8
	firstHopPathLen    uint8
	firstHopMeta       uint8
	firstHopDecoyKind  uint8
	firstHopDecoySig   uint8
	firstHopDecoyStage uint8
	firstHopPath       [maxFirstHopPathBytes]byte

	browserVerifiedCounted bool
	cgnatProtectedCounted  bool
	lastSpecFetchSec       int64
	harnessFamily          string

	// Zero-pointer v1.6.0 causal mirage, micro-epoch ratchet, and contextual bandit fields.
	ratchetSalt16     uint16
	mirageActive      bool
	banditSelected    bool
	lastProbeCls      uint8
	banditCtx         uint8
	banditArm         uint8
	awareMaskInline   uint8
	frameworkHint     uint8
	firstChromeMajor  uint8
	hasBaselineInt    bool
	lastBaselineInt   int64
	lastProbeSec      int64
	firstProbeSec     int64
	firstProbeObs     probeObsSlot
	lastCalibPathHash uint32
	lastCalibReqMs    int64
}

type ipAgg struct {
	rateStart        time.Time
	rateCount        int
	rateFlagged      time.Time
	nfStart          time.Time
	nfCount          int
	nfFlagged        time.Time
	guessStart       time.Time
	guesses          map[string]struct{}
	escapes          int
	escapeStart      time.Time
	penalty          float64
	penaltyUntil     time.Time
	uaRotFlagged     time.Time
	sessionCount     int
	uaFloodFlagged   bool
	slowStart        time.Time
	slowPaths        map[string]struct{}
	slowFlagged      time.Time
	lastSeen         time.Time
	verifiedBrowsers int
	dynamicShared    bool
}

// AllowEntry is a dynamic temporary allowlist entry added by SOC responders.
type AllowEntry struct {
	CIDR    string    `json:"cidr"`
	Reason  string    `json:"reason,omitempty"`
	AddedBy string    `json:"added_by,omitempty"`
	Until   time.Time `json:"until"`
	net     *net.IPNet
}

// Event is one line of the event log.
type Event struct {
	Time         time.Time `json:"time"`
	Type         string    `json:"type"`
	Session      string    `json:"session"`
	IP           string    `json:"ip"`
	Path         string    `json:"path,omitempty"`
	Signal       string    `json:"signal,omitempty"`
	Points       int       `json:"points,omitempty"`
	Score        int       `json:"score"`
	Level        string    `json:"level"`
	Detail       string    `json:"detail,omitempty"`
	UA           string    `json:"ua,omitempty"`
	Site         string    `json:"site,omitempty"`
	FP           string    `json:"fp,omitempty"`
	ExploitClass string    `json:"exploit_class,omitempty"`
	OASTDomain   string    `json:"oast_domain,omitempty"`
	PoCSHA256    string    `json:"poc_sha256,omitempty"`
}

// StateSync optionally replicates trapped/released IP state across HA replicas (e.g. Redis/Valkey).
type StateSync interface {
	MarkIP(ip string, until time.Time)
	UnmarkIP(ip string)
	CheckIP(ip string) (time.Time, bool)
}

// Store keeps bounded LRU sessions across 64 IP-partitioned shards and appends events to a rotating JSONL file.
type Store struct {
	cfg       *config.Config
	cfgAtomic atomic.Pointer[config.Config]

	shards [storeShardCount]storeShard

	// mu protects cold/global metadata only (byID, dynAllow, recent, totals.Signals, ipUAs, unknownHosts, actors/swarm).
	// Lock ordering invariant: shard.mu -> store.mu ONLY. Never acquire shard.mu while holding store.mu.
	mu          sync.Mutex
	muAcqs      atomic.Uint64
	byID        map[string]*Session
	dynAllow    map[string]*AllowEntry
	hasDynAllow atomic.Bool
	recent      []Event
	totals      Totals

	// Lock-free atomic headline counters (never require store.mu or shard.mu reads).
	atomicStartedUnixNano atomic.Int64
	atomicRequests        atomic.Int64
	atomicProxied         atomic.Int64
	atomicChallenged      atomic.Int64
	atomicDecoyRequests   atomic.Int64
	atomicDecoyBytes      atomic.Int64
	atomicHeldMs          atomic.Int64
	atomicGenNs           atomic.Int64
	atomicSessions        atomic.Int64
	atomicCurSessions     atomic.Int64
	atomicTrapped         atomic.Int64
	atomicAIAgents        atomic.Int64
	atomicHoneytokenUses  atomic.Int64
	atomicEscapes         atomic.Int64
	atomicTCPConns        atomic.Int64
	atomicTCPHeldMs       atomic.Int64
	_                     [128]byte
	atomicInspectNs       atomic.Int64
	_                     [128]byte
	seqGen                atomic.Uint64
	_                     [128]byte

	// Fast read-mostly cache for O(1) lock-free-contended trapped-IP checks under high concurrency (F02).
	fastMu       sync.RWMutex
	fastTrapped  map[string]time.Time
	hasDynShared atomic.Bool
	dynSharedMu  sync.RWMutex
	dynShared    map[string]time.Time
	maxIPs       atomic.Int64
	maxSess      atomic.Int64
	maxSessIP    atomic.Int64

	// Zero-FPR & Anti-Abuse Safety Guard atomic telemetry counters.
	atomicHealthyBrowsersPassed  atomic.Int64
	atomicCGNATProtectedSessions atomic.Int64
	atomicVerifiedBotsPassed     atomic.Int64
	atomicSignedWebhooksPassed   atomic.Int64
	atomicSafeRouteMatches       atomic.Int64
	atomicFramingAttemptsBlocked atomic.Int64
	edlCircuitPtr                atomic.Pointer[func() bool]
	relay                        relayCursorState

	logMu   sync.Mutex
	logF    *os.File
	logW    *bufio.Writer
	logDir  string
	logSize int64

	logCh     chan logReq
	logGate   sync.RWMutex
	logClosed bool
	logDone   chan struct{}
	logMax    atomic.Int64
	dropped   atomic.Int64

	repPtr      atomic.Pointer[Reputation]
	syncPtr     atomic.Pointer[StateSync]
	sharedIPPtr atomic.Pointer[func(string) bool]
	ipUAs       map[string]*uaWindow

	sinkMu sync.RWMutex
	sinks  []EventSink

	subMu sync.RWMutex
	subs  map[chan Event]struct{}

	unknownHosts   [256]uint64
	unknownHostIdx uint8

	InspectLatency *LatencyHistogram
	SidecarLatency *LatencyHistogram
	series         *TrafficSeries
	director       *aidirector.Director

	epochMu            sync.RWMutex
	epochStatusFn      func() (uint32, uint32, int64)
	epochRatchetFn     func(bool) (uint32, bool)
	forensicCacheMu    sync.Mutex
	forensicGraphCache map[string]ForensicGraph
	estatePtr          atomic.Pointer[any]

	enterpriseCoreState

	now func() time.Time
}

type logReq struct {
	ev    Event
	flush chan struct{}
}

// SetEstateEngine attaches the per-site Virtual Corporate Estate engine to Store without circular imports.
func (s *Store) SetEstateEngine(eng any) {
	if s == nil {
		return
	}
	s.estatePtr.Store(&eng)
}

// EstateEngine returns the attached Virtual Corporate Estate engine, or nil.
func (s *Store) EstateEngine() any {
	if s == nil {
		return nil
	}
	if p := s.estatePtr.Load(); p != nil {
		return *p
	}
	return nil
}

// Totals are the headline counters shown on the console.
type Totals struct {
	Started        time.Time      `json:"started"`
	Requests       int64          `json:"requests"`
	Proxied        int64          `json:"proxied"`
	Challenged     int64          `json:"challenged"`
	DecoyRequests  int64          `json:"decoy_requests"`
	DecoyBytes     int64          `json:"decoy_bytes"`
	HeldMs         int64          `json:"held_ms"`
	GenNs          int64          `json:"gen_ns"`
	Sessions       int64          `json:"sessions"`
	Trapped        int64          `json:"trapped_sessions"`
	AIAgents       int64          `json:"ai_agents"`
	HoneytokenUses int64          `json:"honeytoken_uses"`
	Escapes        int64          `json:"escapes"`
	TCPConns       int64          `json:"tcp_conns"`
	TCPHeldMs      int64          `json:"tcp_held_ms"`
	Signals        map[string]int `json:"signals"`
}

// shardIdxForIP returns the 0..63 shard index for ip (zero allocs).
func shardIdxForIP(ip string) int {
	var h uint32 = 2166136261
	for i := 0; i < len(ip); i++ {
		h ^= uint32(ip[i])
		h *= 16777619
	}
	return int(h & (storeShardCount - 1))
}

// shardForIP returns the IP-partitioned shard (zero allocs).
func (s *Store) shardForIP(ip string) *storeShard {
	return &s.shards[shardIdxForIP(ip)]
}

func (s *Store) curCfg() *config.Config {
	if c := s.cfgAtomic.Load(); c != nil {
		return c
	}
	s.mu.Lock()
	c := s.cfg
	s.mu.Unlock()
	return c
}

func (s *Store) getRep() *Reputation {
	return s.repPtr.Load()
}

// NewStore opens the event log under cfg.DataDir.
func NewStore(cfg *config.Config) (*Store, error) {
	s := &Store{
		cfg:            cfg,
		logDir:         cfg.DataDir,
		byID:           map[string]*Session{},
		fastTrapped:    map[string]time.Time{},
		dynShared:      map[string]time.Time{},
		dynAllow:       map[string]*AllowEntry{},
		ipUAs:          map[string]*uaWindow{},
		subs:           map[chan Event]struct{}{},
		InspectLatency: NewLatencyHistogram(),
		SidecarLatency: NewLatencyHistogram(),
		series:         NewTrafficSeries(),
		director:       aidirector.NewDirector(),
		now:            time.Now,
	}
	for i := range s.shards {
		s.shards[i].ensureInitLocked()
	}
	s.initEnterpriseCore(cfg.Secret)
	s.cfgAtomic.Store(cfg)
	s.maxIPs.Store(int64(s.maxIPsLocked()))
	s.maxSess.Store(int64(s.maxSessionsLocked()))
	s.maxSessIP.Store(int64(s.maxSessionsPerIPLocked()))
	if len(cfg.SharedIPCIDRs) > 0 {
		var nets []*net.IPNet
		for _, raw := range cfg.SharedIPCIDRs {
			if _, n, err := net.ParseCIDR(strings.TrimSpace(raw)); err == nil && n != nil {
				nets = append(nets, n)
			}
		}
		if len(nets) > 0 {
			fn := func(ip string) bool {
				parsed := net.ParseIP(ip)
				if parsed == nil {
					return false
				}
				for _, n := range nets {
					if n.Contains(parsed) {
						return true
					}
				}
				return false
			}
			s.sharedIPPtr.Store(&fn)
		}
	}
	started := time.Now()
	s.totals.Started = started
	s.atomicStartedUnixNano.Store(started.UnixNano())
	s.totals.Signals = map[string]int{}
	s.logMax.Store(int64(cfg.LogMaxMB) << 20)
	if cfg.DataDir != "" {
		if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
			return nil, err
		}
		if err := s.openLog(); err != nil {
			return nil, err
		}
		q := cfg.Perf.EventQueue
		if q < 64 {
			q = 64
		}
		s.logCh = make(chan logReq, q)
		s.logDone = make(chan struct{})
		go s.logLoop()
	}
	return s, nil
}

// SetStateSync connects an optional cluster state backend (e.g., Redis/Valkey).
func (s *Store) SetStateSync(syncBackend StateSync) {
	if syncBackend == nil {
		s.syncPtr.Store(nil)
		return
	}
	s.syncPtr.Store(&syncBackend)
}

func (s *Store) getStateSync() StateSync {
	if p := s.syncPtr.Load(); p != nil {
		return *p
	}
	return nil
}

// SetSharedIPChecker attaches a predicate identifying shared CGNAT/NAT IPs (AP-05).
func (s *Store) SetSharedIPChecker(fn func(string) bool) {
	if fn == nil {
		s.sharedIPPtr.Store(nil)
		return
	}
	s.sharedIPPtr.Store(&fn)
}

func (s *Store) isSharedIPLocked(ip string) bool {
	if ip == "" {
		return false
	}
	if p := s.sharedIPPtr.Load(); p != nil && *p != nil {
		return (*p)(ip)
	}
	return false
}

// MarkSawBait records that sess observed injected bait or discovery lures (C1 reverse-trap telemetry).
func (s *Store) MarkSawBait(sess *Session) {
	if sess == nil {
		return
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	sess.sawBait = true
	sh.mu.Unlock()
}

// SawBait reports whether sess previously observed bait.
func (s *Store) SawBait(sess *Session) bool {
	if sess == nil {
		return false
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sess.sawBait
}

// Subscribe registers a live SSE event subscriber channel (non-blocking).
func (s *Store) Subscribe() chan Event {
	ch := make(chan Event, 64)
	s.subMu.Lock()
	s.subs[ch] = struct{}{}
	s.subMu.Unlock()
	return ch
}

// Unsubscribe removes a live SSE subscriber channel.
func (s *Store) Unsubscribe(ch chan Event) {
	s.subMu.Lock()
	delete(s.subs, ch)
	s.subMu.Unlock()
}

func (s *Store) broadcast(ev Event) {
	s.subMu.RLock()
	for ch := range s.subs {
		select {
		case ch <- ev:
		default:
		}
	}
	s.subMu.RUnlock()
}

func (s *Store) logPath() string { return filepath.Join(s.logDir, "events.jsonl") }

func (s *Store) openLog() error {
	f, err := os.OpenFile(s.logPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	if st, err := f.Stat(); err == nil {
		s.logSize = st.Size()
	}
	s.logF = f
	s.logW = bufio.NewWriter(f)
	return nil
}

func (s *Store) rotateLocked() {
	if s.logW != nil {
		s.logW.Flush()
	}
	if s.logF != nil {
		s.logF.Close()
	}
	s.logW, s.logSize = nil, 0
	// Archive previous .1 into timestamped history so retention GC can prune it,
	// while keeping events.jsonl.1 as the latest rotated file for compatibility.
	prev := s.logPath() + ".1"
	if _, err := os.Stat(prev); err == nil {
		ts := s.now().UTC().Format("20060102-150405")
		_ = os.Rename(prev, s.logPath()+"."+ts)
	}
	_ = os.Rename(s.logPath(), prev)
	_ = s.openLog()
}

// PruneOldLogs enforces Law 91/2025/QH15 data retention (storage.retain_days).
func (s *Store) PruneOldLogs() int {
	if s.logDir == "" {
		return 0
	}
	c := s.Config()
	days := 90
	if c != nil && c.Storage.RetainDays > 0 {
		days = c.Storage.RetainDays
	}
	cutoff := s.now().Add(-time.Duration(days) * 24 * time.Hour)
	entries, err := os.ReadDir(s.logDir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "events.jsonl.") && !strings.HasPrefix(name, "hub-events.jsonl.") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			if os.Remove(filepath.Join(s.logDir, name)) == nil {
				removed++
			}
		}
	}
	return removed
}

// SetClock replaces the clock (tests).
func (s *Store) SetClock(f func() time.Time) { s.now = f }

// Close writes every queued event and closes the event log.
func (s *Store) Close() {
	s.logGate.Lock()
	if s.logCh != nil && !s.logClosed {
		s.logClosed = true
		close(s.logCh)
		s.logGate.Unlock()
		<-s.logDone
	} else {
		s.logGate.Unlock()
	}
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if s.logW != nil {
		s.logW.Flush()
		s.logF.Close()
		s.logW = nil
	}
}

// Flush waits until every event queued so far is on disk.
func (s *Store) Flush() {
	s.logGate.RLock()
	if s.logCh == nil || s.logClosed {
		s.logGate.RUnlock()
		return
	}
	done := make(chan struct{})
	s.logCh <- logReq{flush: done}
	s.logGate.RUnlock()
	<-done
}

// Dropped is the number of events not logged because the queue was full.
func (s *Store) Dropped() int64 { return s.dropped.Load() }

func (s *Store) logLoop() {
	defer close(s.logDone)
	for req := range s.logCh {
		s.logMu.Lock()
		if req.flush != nil {
			if s.logW != nil {
				s.logW.Flush()
			}
			s.logMu.Unlock()
			close(req.flush)
			continue
		}
		if s.logW != nil {
			if b, err := json.Marshal(req.ev); err == nil {
				s.logW.Write(b)
				s.logW.WriteByte('\n')
				s.logSize += int64(len(b)) + 1
				if max := s.logMax.Load(); max > 0 && s.logSize >= max {
					s.rotateLocked()
				}
			}
		}
		s.logMu.Unlock()
	}
}

func newRandomID() string {
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// deterministicID derives a 10-hex-char session ID using HMAC-SHA256(secret, key)
// so Active-Active HA replicas produce the exact same ID without sticky sessions.
func (s *Store) deterministicID(key string) string {
	cfg := s.curCfg()
	if cfg == nil || cfg.Secret == "" {
		return newRandomID()
	}
	mac := hmac.New(sha256.New, []byte(cfg.Secret))
	mac.Write([]byte("sid|"))
	mac.Write([]byte(key))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:5])
}

func uaHash(ua string) string {
	sum := sha256.Sum256([]byte(ua))
	return hex.EncodeToString(sum[:6])
}

// truncateUTF8 safely truncates s to at most maxBytes without splitting multi-byte runes.
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	b := s[:maxBytes]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[:len(b)-1]
	}
	return b
}

func (s *Store) maxSessionsLocked() int {
	if cfg := s.curCfg(); cfg != nil && cfg.Storage.MaxSessions > 0 {
		return cfg.Storage.MaxSessions
	}
	return 200000
}

func (s *Store) maxIPsLocked() int {
	if cfg := s.curCfg(); cfg != nil && cfg.Storage.MaxIPs > 0 {
		return cfg.Storage.MaxIPs
	}
	return 200000
}

func (s *Store) maxSessionsPerIPLocked() int {
	if cfg := s.curCfg(); cfg != nil && cfg.Storage.MaxSessionsPerIP > 0 {
		return cfg.Storage.MaxSessionsPerIP
	}
	return 16
}

// SetHarnessFamily records the fingerprinted AI agent harness ("hermes_agent", "openclaw_agent", "claude_code_or_opencode") on sess.
func (s *Store) SetHarnessFamily(sess *Session, harness string) {
	if s == nil || sess == nil || harness == "" {
		return
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	sess.harnessFamily = harness
	sh.mu.Unlock()
}

// IsHardSignal reports whether signal name is a high-confidence attack/deception signal
// that disqualifies self-service PoW escape (F03) and unifies the IP's virtual world (F17).
func IsHardSignal(name string) bool {
	if strings.HasPrefix(name, "payload_") || strings.HasPrefix(name, "tcp_") {
		return true
	}
	switch name {
	case "honeytoken_used", "bait_opened", "fake_login", "canary_header", "protocol_canary",
		"decoy_path", "trap_link", "sensitive_path_family", "honey_vuln_probe",
		"dns_canary", "admin_deceive", "decoy_account", "actor_linked_hard",
		"oast_ssrf_probe", "differential_probe_triplet", "kali_mcp_chain_cadence",
		"jwt_tamper", "sanctioned_token_untrusted_ip",
		"cursor_lease_pivot", "jwks_kid_pivot", "ai_canary",
		"spec_canary_hit", "wordlist_relay_handoff":
		return true
	}
	return false
}

func isBrowserFPFamily(fam string) bool {
	return fam == "grease-browser" || fam == "firefox" || fam == "browser"
}

func (s *Store) isDynamicSharedIPLocked(sh *storeShard, ip string) bool {
	if sh == nil || ip == "" {
		return false
	}
	if agg := sh.ipAggs[ip]; agg != nil && agg.dynamicShared {
		return true
	}
	return false
}

func (s *Store) isEffectiveSharedIPLocked(sh *storeShard, ip string) bool {
	return s.isSharedIPLocked(ip) || s.isDynamicSharedIPLocked(sh, ip)
}

func (s *Store) isIPHardLocked(sh *storeShard, ip string, now time.Time) bool {
	if sh == nil || ip == "" || s.isEffectiveSharedIPLocked(sh, ip) {
		return false
	}
	until, ok := sh.ipTrappedHard[ip]
	return ok && now.Before(until)
}

// IsDynamicSharedIP reports in O(1) (0 locks when false) whether ip has been automatically
// promoted to DynamicSharedIP (>= 5 verified independent browser sessions behind CGNAT / corporate NAT — FP-3).
func (s *Store) IsDynamicSharedIP(ip string) bool {
	if s == nil || ip == "" || !s.hasDynShared.Load() {
		return false
	}
	s.dynSharedMu.RLock()
	_, ok := s.dynShared[ip]
	s.dynSharedMu.RUnlock()
	return ok
}

func (s *Store) setDynamicSharedFast(ip string, now time.Time) {
	if ip == "" {
		return
	}
	s.dynSharedMu.Lock()
	if s.dynShared == nil {
		s.dynShared = map[string]time.Time{}
	}
	limit := int(s.maxIPs.Load())
	if limit <= 0 {
		limit = 200000
	}
	if _, exists := s.dynShared[ip]; !exists && len(s.dynShared) >= limit {
		evictTimeMapBatch(s.dynShared, limit, now.Add(-24*time.Hour))
	}
	s.dynShared[ip] = now
	s.dynSharedMu.Unlock()
	s.hasDynShared.Store(true)
}

func (s *Store) checkPromoteDynamicSharedLocked(sh *storeShard, sess *Session, now time.Time) {
	if sess == nil || sess.IP == "" || sess.browserVerifiedCounted || sess.HasHardSignal {
		return
	}
	verifiedBrowser := (isBrowserFPFamily(sess.FPFamily) && (sess.Assets >= 2 || sess.PoWSolved > 0 || sess.SensorOK)) ||
		(sess.FPFamily == "" && (sess.PoWSolved > 0 || (sess.SensorOK && sess.Assets >= 2)))
	if !verifiedBrowser {
		return
	}
	sess.browserVerifiedCounted = true
	agg := s.getIPAggLocked(sh, sess.IP, now)
	agg.verifiedBrowsers++
	if agg.verifiedBrowsers >= 5 && !agg.dynamicShared {
		agg.dynamicShared = true
		agg.penalty = 0
		agg.penaltyUntil = time.Time{}
		delete(sh.ipTrapped, sess.IP)
		delete(sh.ipTrappedHard, sess.IP)
		s.clearFastTrapped(sess.IP)
		s.setDynamicSharedFast(sess.IP, now)
		for _, peer := range sh.byIP[sess.IP] {
			if !peer.cgnatProtectedCounted && !now.Before(peer.DeceiveUntil) {
				peer.cgnatProtectedCounted = true
				s.atomicCGNATProtectedSessions.Add(1)
			}
		}
	} else if agg.dynamicShared && !sess.cgnatProtectedCounted && !now.Before(sess.DeceiveUntil) {
		sess.cgnatProtectedCounted = true
		s.atomicCGNATProtectedSessions.Add(1)
	}
}

// CountSafety increments a lock-free Zero-FPR & Anti-Abuse Safety Guard telemetry counter.
func (s *Store) CountSafety(kind string) {
	if s == nil {
		return
	}
	switch kind {
	case "healthy_browser":
		s.atomicHealthyBrowsersPassed.Add(1)
	case "cgnat_protected":
		s.atomicCGNATProtectedSessions.Add(1)
	case "verified_bot":
		s.atomicVerifiedBotsPassed.Add(1)
	case "signed_webhook":
		s.atomicSignedWebhooksPassed.Add(1)
	case "safe_route":
		s.atomicSafeRouteMatches.Add(1)
	case "framing_blocked":
		s.atomicFramingAttemptsBlocked.Add(1)
	}
}

// SetEDLCircuitChecker wires an optional Hub EscalationTracker mass-surge circuit-breaker predicate.
func (s *Store) SetEDLCircuitChecker(fn func() bool) {
	if s == nil {
		return
	}
	if fn == nil {
		s.edlCircuitPtr.Store(nil)
		return
	}
	s.edlCircuitPtr.Store(&fn)
}

// IsEDLCircuitOpen reports whether the Hub EDL mass-surge circuit-breaker is currently open.
func (s *Store) IsEDLCircuitOpen() bool {
	if s == nil {
		return false
	}
	if p := s.edlCircuitPtr.Load(); p != nil && *p != nil {
		return (*p)()
	}
	return false
}

// RecordSpecFetch records that sess fetched a .js.map sourcemap or OpenAPI/Swagger specification (FP-6 / W11).
func (s *Store) RecordSpecFetch(sess *Session) {
	if s == nil || sess == nil {
		return
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	sess.lastSpecFetchSec = s.now().Unix()
	sh.mu.Unlock()
}

func isAPIGraphQLOrVersionedPath(p string) bool {
	if len(p) < 4 || p[0] != '/' {
		return false
	}
	lp := strings.ToLower(p)
	if lp == "/api" || strings.HasPrefix(lp, "/api/") || lp == "/graphql" || strings.HasPrefix(lp, "/graphql/") {
		return true
	}
	if lp[1] == 'v' && lp[2] >= '1' && lp[2] <= '9' && lp[3] == '/' {
		return true
	}
	return false
}

// IsIPTrappedFast performs an RLock fast-path check for known hard-trapped IPs (F02).
func (s *Store) IsIPTrappedFast(ip string) bool {
	if ip == "" {
		return false
	}
	now := s.now()
	s.fastMu.RLock()
	until, ok := s.fastTrapped[ip]
	s.fastMu.RUnlock()
	return ok && now.Before(until)
}

func evictTimeMapBatch(m map[string]time.Time, limit int, now time.Time) {
	if limit <= 0 || len(m) < limit {
		return
	}
	for k, u := range m {
		if !now.Before(u) {
			delete(m, k)
		}
	}
	if len(m) < limit {
		return
	}
	target := limit / 16
	if target < 1 {
		target = 1
	}
	if target > 256 {
		target = 256
	}
	if over := len(m) - limit + 1; over > target {
		target = over
	}
	evicted := 0
	for k := range m {
		delete(m, k)
		evicted++
		if evicted >= target {
			break
		}
	}
}

func (s *Store) setFastTrapped(ip string, until time.Time) {
	if ip == "" {
		return
	}
	s.fastMu.RLock()
	cur, ok := s.fastTrapped[ip]
	s.fastMu.RUnlock()
	if ok && !until.After(cur) {
		return
	}
	s.fastMu.Lock()
	if cur, ok := s.fastTrapped[ip]; ok && !until.After(cur) {
		s.fastMu.Unlock()
		return
	}
	limit := int(s.maxIPs.Load())
	if limit <= 0 {
		limit = 200000
	}
	if _, exists := s.fastTrapped[ip]; !exists && len(s.fastTrapped) >= limit {
		evictTimeMapBatch(s.fastTrapped, limit, s.now())
	}
	s.fastTrapped[ip] = until
	s.fastMu.Unlock()
}

func (s *Store) clearFastTrapped(ip string) {
	if ip == "" {
		return
	}
	s.fastMu.Lock()
	delete(s.fastTrapped, ip)
	s.fastMu.Unlock()
}

func (s *Store) addSessionLocked(sh *storeShard, sess *Session) {
	sh.ensureInitLocked()
	sess.accessSeq = s.seqGen.Add(1)
	sess.lruElem = sh.lru.PushFront(sess)
	sh.byKey[sess.key] = sess
	m := sh.byIP[sess.IP]
	if m == nil {
		m = map[string]*Session{}
		sh.byIP[sess.IP] = m
	}
	m[sess.ID] = sess
	s.atomicCurSessions.Add(1)
	s.mu.Lock()
	if s.byID == nil {
		s.byID = map[string]*Session{}
	}
	s.byID[sess.ID] = sess
	s.mu.Unlock()
}

func (s *Store) removeSessionLocked(sh *storeShard, sess *Session) {
	if sess.lruElem != nil && sh.lru != nil {
		sh.lru.Remove(sess.lruElem)
		sess.lruElem = nil
	}
	sh.releaseJourneySlotLocked(sess)
	delete(sh.byKey, sess.key)
	if m := sh.byIP[sess.IP]; m != nil {
		delete(m, sess.ID)
		if len(m) == 0 {
			delete(sh.byIP, sess.IP)
		}
	}
	if agg := sh.ipAggs[sess.IP]; agg != nil && agg.sessionCount > 0 {
		agg.sessionCount--
	}
	s.atomicCurSessions.Add(-1)
	s.mu.Lock()
	delete(s.byID, sess.ID)
	s.mu.Unlock()
}

func (s *Store) evictShardOldestLocked(sh *storeShard, shardCap int) {
	if shardCap <= 0 {
		shardCap = 1
	}
	for len(sh.byKey) >= shardCap {
		back := sh.lru.Back()
		if back == nil {
			break
		}
		old := back.Value.(*Session)
		s.removeSessionLocked(sh, old)
	}
}

func (s *Store) evictGlobalOneSession() bool {
	minShard := -1
	var minSeq uint64
	for i := 0; i < storeShardCount; i++ {
		sh := &s.shards[i]
		sh.mu.Lock()
		if sh.lru != nil {
			if back := sh.lru.Back(); back != nil {
				cand := back.Value.(*Session)
				if minShard < 0 || cand.accessSeq < minSeq {
					minSeq = cand.accessSeq
					minShard = i
				}
			}
		}
		sh.mu.Unlock()
	}
	if minShard < 0 {
		return false
	}
	sh := &s.shards[minShard]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.lru != nil {
		if back := sh.lru.Back(); back != nil {
			s.removeSessionLocked(sh, back.Value.(*Session))
			return true
		}
	}
	return false
}

func (s *Store) shardMaxIPs(limit int) int {
	if limit <= 0 {
		limit = 200000
	}
	if limit < storeShardCount*2 {
		return 1
	}
	return (limit + storeShardCount - 1) / storeShardCount
}

func (s *Store) getIPAggLocked(sh *storeShard, ip string, now time.Time) *ipAgg {
	sh.ensureInitLocked()
	agg := sh.ipAggs[ip]
	if agg != nil {
		agg.lastSeen = now
		return agg
	}
	maxIPs := s.shardMaxIPs(s.maxIPsLocked())
	if len(sh.ipAggs) >= maxIPs {
		// Evict expired or stale entries in a bounded batch.
		evicted := 0
		for k, v := range sh.ipAggs {
			if now.Sub(v.lastSeen) > 5*time.Minute || evicted < 4 {
				delete(sh.ipAggs, k)
				evicted++
				if evicted >= 64 {
					break
				}
			}
		}
	}
	agg = &ipAgg{lastSeen: now, escapeStart: now}
	sh.ipAggs[ip] = agg
	return agg
}

// Get returns the bounded LRU session for this client, creating it on first sight.
// F15 fix: caps distinct sessions per IP (max_sessions_per_ip, default 16) and coalesces
// UA floods into one IP-level session so RSS stays bounded even under 230k+ random-UA attacks.
func (s *Store) Get(ip, ua string) *Session {
	cleanUA := truncateUTF8(ua, maxUALen)
	now := s.now()
	maxS := s.maxSessionsLocked()
	smallGlobalCap := maxS > 0 && maxS < storeShardCount*2

	if smallGlobalCap && s.atomicCurSessions.Load() >= int64(maxS) {
		for s.atomicCurSessions.Load() >= int64(maxS) {
			if !s.evictGlobalOneSession() {
				break
			}
		}
	}

	sh := s.shardForIP(ip)
	sh.mu.Lock()
	s.muAcqs.Add(1)
	sh.ensureInitLocked()

	// Zero-alloc hit fast-path: match existing session under this IP directly in sh.byIP[ip].
	var sess *Session
	if ipMap := sh.byIP[ip]; len(ipMap) > 0 {
		for _, cand := range ipMap {
			if cand.UA == cleanUA && cand.key != ip+"|*" {
				sess = cand
				break
			}
		}
	}
	shared := s.isEffectiveSharedIPLocked(sh, ip)
	if sess == nil && !shared {
		if agg := sh.ipAggs[ip]; agg != nil && agg.sessionCount >= s.maxSessionsPerIPLocked() {
			if existing := sh.byKey[ip+"|*"]; existing != nil {
				sess = existing
			}
		}
	}
	if sess != nil {
		sess.accessSeq = s.seqGen.Add(1)
		if sess.lruElem != nil {
			sh.lru.MoveToFront(sess.lruElem)
		}
		sess.LastSeen = now
		sess.Requests++
		sess.reqsAtomic.Store(sess.Requests)
		sh.reqCount.Add(1)
		sh.mu.Unlock()
		return sess
	}

	agg := s.getIPAggLocked(sh, ip, now)
	if agg.dynamicShared {
		shared = true
	}
	coalesced := false
	key := ip + "|" + uaHash(cleanUA)
	if !shared && agg.sessionCount >= s.maxSessionsPerIPLocked() {
		key = ip + "|*"
		if existing := sh.byKey[key]; existing != nil {
			existing.accessSeq = s.seqGen.Add(1)
			if existing.lruElem != nil {
				sh.lru.MoveToFront(existing.lruElem)
			}
			existing.LastSeen = now
			existing.Requests++
			existing.reqsAtomic.Store(existing.Requests)
			sh.reqCount.Add(1)
			sh.mu.Unlock()
			return existing
		}
		coalesced = true
	}
	if !smallGlobalCap && maxS > 0 {
		shardCap := (maxS + storeShardCount - 1) / storeShardCount
		if len(sh.byKey) >= shardCap {
			s.evictShardOldestLocked(sh, shardCap)
		}
	}

	id := s.deterministicID(key)
	s.mu.Lock()
	for existing := s.byID[id]; existing != nil && existing.key != key; existing = s.byID[id] {
		id = newRandomID()
	}
	s.mu.Unlock()

	sess = &Session{
		ID: id, key: key, IP: ip, UA: cleanUA, FirstSeen: now, scoreAt: now,
		Tags: map[string]bool{}, Signals: map[string]int{}, SignalPoints: map[string]int{},
	}
	s.addSessionLocked(sh, sess)
	agg.sessionCount++
	s.atomicSessions.Add(1)

	if coalesced && !agg.uaFloodFlagged {
		agg.uaFloodFlagged = true
		s.signalLocked(sess, "ua_flood", 45, "", "exceeded per-IP distinct User-Agent session cap")
	}

	// F17 fix + AP-05 Shared-IP Guard: when an IP is locally hard-trapped on a dedicated IP,
	// place every new UA from that IP into the same virtual world. Shared CGNAT/NAT IPs never
	// inherit IP-level traps across sessions so co-located benign users stay safe.
	if !shared {
		cfg := s.curCfg()
		hardUntil, hardOK := sh.ipTrappedHard[ip]
		if hardOK && now.Before(hardUntil) && (cfg == nil || cfg.Scoring.UnifiedIPDeceive()) {
			sess.DeceiveUntil = hardUntil
			sess.HasHardSignal = true
			if sess.TrappedAt.IsZero() {
				s.atomicTrapped.Add(1)
				sess.TrappedAt = now
			}
			if cfg != nil && cfg.Scoring.IPInheritScore > 0 {
				sess.score = float64(cfg.Scoring.DeceiveAt)
				sess.Signals["ip_reputation"]++
				sess.SignalPoints["ip_reputation"] += cfg.Scoring.IPInheritScore
				s.bumpSignalLocked("ip_reputation")
			}
		} else {
			until, ok := sh.ipTrapped[ip]
			fromExternal := ok && !hardOK
			if !ok || !now.Before(until) {
				if rep := s.getRep(); rep != nil {
					if u, rok := rep.Until(ip); rok && now.Before(u) {
						until, ok, fromExternal = u, true, true
					}
				}
			}
			if !ok || !now.Before(until) {
				if ss := s.getStateSync(); ss != nil {
					if u, sok := ss.CheckIP(ip); sok && now.Before(u) {
						until, ok, fromExternal = u, true, true
					}
				}
			}
			if ok && now.Before(until) {
				if fromExternal {
					sess.FromHubRing23 = true
				}
				if cfg != nil && cfg.Scoring.IPInheritScore > 0 {
					sess.score = float64(cfg.Scoring.IPInheritScore)
					sess.Signals["ip_reputation"]++
					sess.SignalPoints["ip_reputation"] += cfg.Scoring.IPInheritScore
					s.bumpSignalLocked("ip_reputation")
					s.emitLocked(sess, Event{Type: "signal", Signal: "ip_reputation", Points: cfg.Scoring.IPInheritScore,
						Detail: "another session from this address is in the virtual world"})
				}
			}
		}
	}
	if shared && !sess.cgnatProtectedCounted {
		sess.cgnatProtectedCounted = true
		s.atomicCGNATProtectedSessions.Add(1)
	}
	sess.LastSeen = now
	sess.Requests++
	sess.reqsAtomic.Store(sess.Requests)
	sh.reqCount.Add(1)
	sh.mu.Unlock()
	return sess
}

func (s *Store) bumpSignalLocked(name string) {
	if name == "" {
		return
	}
	s.mu.Lock()
	if s.totals.Signals == nil {
		s.totals.Signals = map[string]int{}
	}
	s.totals.Signals[name]++
	s.mu.Unlock()
}

// ByID finds a session by id (used for honeytoken attribution).
func (s *Store) ByID(id string) *Session {
	s.mu.Lock()
	sess := s.byID[id]
	s.mu.Unlock()
	return sess
}

func (s *Store) scoreLockedAt(sess *Session, now time.Time) float64 {
	cfg := s.curCfg()
	if cfg != nil {
		hl := float64(cfg.Scoring.HalfLifeMin)
		if hl > 0 && sess.score > 0 {
			dt := now.Sub(sess.scoreAt).Minutes()
			if dt > 0 {
				sess.score *= math.Pow(0.5, dt/hl)
			}
		}
	}
	sess.scoreAt = now
	total := sess.score
	sh := s.shardForIP(sess.IP)
	if !sess.Escaped && !s.isEffectiveSharedIPLocked(sh, sess.IP) {
		if agg := sh.ipAggs[sess.IP]; agg != nil && agg.penalty > 0 && now.Before(agg.penaltyUntil) {
			total += agg.penalty
		}
	}
	return total
}

func (s *Store) scoreLocked(sess *Session) float64 {
	return s.scoreLockedAt(sess, s.now())
}

func (s *Store) levelLockedAt(sess *Session, now time.Time) Level {
	if now.Before(sess.DeceiveUntil) {
		return Deceive
	}
	sc := s.scoreLockedAt(sess, now)
	cfg := s.curCfg()
	deceiveAt, challengeAt := 60, 30
	if cfg != nil {
		deceiveAt, challengeAt = cfg.Scoring.DeceiveAt, cfg.Scoring.ChallengeAt
	}
	switch {
	case sc >= float64(deceiveAt):
		return Deceive
	case sc >= float64(challengeAt):
		return Challenge
	}
	return Observe
}

func (s *Store) levelLocked(sess *Session) Level {
	return s.levelLockedAt(sess, s.now())
}

// Level returns the current escalation level of the session.
func (s *Store) Level(sess *Session) Level {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return s.levelLocked(sess)
}

// Score returns the current (decayed) score.
func (s *Store) Score(sess *Session) int {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return int(math.Round(s.scoreLocked(sess)))
}

// SignalIP applies an IP-level abuse penalty shared across all rotating-UA
// sessions from sess.IP in O(1) time (defeats multi-UA evasion while keeping
// single-session and NAT false positives at zero).
func (s *Store) SignalIP(sess *Session, name string, points int, path, detail string) Level {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	now := s.now()
	if s.isEffectiveSharedIPLocked(sh, sess.IP) {
		return s.levelLockedAt(sess, now)
	}
	agg := s.getIPAggLocked(sh, sess.IP, now)
	if name == "ua_rotation" {
		// FP-3 CGNAT Onboarding Guard: When >= 2 prior independent sessions on this IP have already
		// proven themselves as real asset-loading browsers (Browser TLS JA4 + >= 2 assets / PoW / Sensor),
		// do not fire IP-wide ua_rotation on an incoming clean Browser-TLS session before it can load
		// its own CSS/JS assets and promote the IP to DynamicSharedIP at 5 verified browsers.
		// Asset-less scrapers (agg.verifiedBrowsers < 2) and non-browser TLS stacks still fire ua_rotation.
		if agg.verifiedBrowsers >= 2 && isBrowserFPFamily(sess.FPFamily) && !sess.HasHardSignal {
			return s.levelLockedAt(sess, now)
		}
		if !agg.uaRotFlagged.IsZero() && now.Sub(agg.uaRotFlagged) < 2*time.Minute {
			return s.levelLockedAt(sess, now)
		}
		agg.uaRotFlagged = now
	}
	cfg := s.curCfg()
	deceiveAt, deceiveTTL := 60, 60
	if cfg != nil {
		deceiveAt = cfg.Scoring.DeceiveAt
		deceiveTTL = cfg.Scoring.DeceiveTTLMin
	}
	before := s.levelLockedAt(sess, now)
	if now.After(agg.penaltyUntil) {
		agg.penalty = 0
	}
	agg.penalty += float64(points)
	capPen := float64(deceiveAt + 20)
	if agg.penalty > capPen {
		agg.penalty = capPen
	}
	agg.penaltyUntil = now.Add(5 * time.Minute)
	sess.Signals[name]++
	if sess.SignalPoints == nil {
		sess.SignalPoints = map[string]int{}
	}
	sess.SignalPoints[name] += points
	s.bumpSignalLocked(name)
	after := s.levelLockedAt(sess, now)
	if after == Deceive && !now.Before(sess.DeceiveUntil) {
		ttl := time.Duration(deceiveTTL) * time.Minute
		sess.DeceiveUntil = now.Add(ttl)
		s.markIPLocked(sh, sess.IP, sess.DeceiveUntil)
	}
	s.emitLocked(sess, Event{Type: "signal", Signal: name, Points: points, Path: path, Detail: detail})
	if after > before {
		s.emitLocked(sess, Event{Type: "escalate", Path: path, Detail: before.String() + " -> " + after.String()})
	}
	return after
}

// Signal adds points for one observation and returns the level afterwards.
func (s *Store) Signal(sess *Session, name string, points int, path, detail string) Level {
	maxIPs := s.maxIPsLocked()
	if maxIPs < storeShardCount*2 && IsHardSignal(name) {
		s.trimSmallCapTrapped(ipOfSess(sess), maxIPs, s.now())
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return s.signalLocked(sess, name, points, path, detail)
}

func ipOfSess(sess *Session) string {
	if sess == nil {
		return ""
	}
	return sess.IP
}

// EmitForensicSignal adds points (or Once) and attaches sanitized PoC/OAST forensic digests to Event.
func (s *Store) EmitForensicSignal(sess *Session, name string, points int, once bool, path, detail, exploitClass, oastDomain, pocSHA256 string) Level {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	s.muAcqs.Add(1)
	defer sh.mu.Unlock()
	if once {
		if (points > 0 && sess.SignalPoints[name] > 0) || (points <= 0 && sess.Signals[name] > 0) {
			return s.levelLocked(sess)
		}
	}
	return s.signalLockedForensic(sess, name, points, path, detail, exploitClass, oastDomain, pocSHA256)
}

// RecordMonitorSignal records a 0-point monitor_signal without adding score points (TELL-B6 / A1-P1-3).
func (s *Store) RecordMonitorSignal(sess *Session, name, path, detail string, once bool) {
	if sess == nil || name == "" {
		return
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	s.muAcqs.Add(1)
	defer sh.mu.Unlock()
	if once && sess.Signals[name] > 0 {
		return
	}
	sess.Signals[name]++
	s.bumpSignalLocked(name)
	s.emitLocked(sess, Event{
		Type:   "monitor_signal",
		Signal: name,
		Points: 0,
		Path:   path,
		Detail: detail,
	})
}

// ClockNow returns the Store's current time (honouring SetClock in tests).
func (s *Store) ClockNow() time.Time {
	return s.now()
}

// RecordUnknownHost records a 0-point observability signal (Once per normalized host in a 256-slot ring)
// when UnknownHost=="first_site" routes an unlisted Host or IP literal.
func (s *Store) RecordUnknownHost(sess *Session, normHost, path string) bool {
	if normHost == "" {
		return false
	}
	h := mix64(fnv64Str(0xcbf29ce484222325, normHost))
	if sess == nil {
		s.mu.Lock()
		for i := 0; i < len(s.unknownHosts); i++ {
			if s.unknownHosts[i] == h {
				s.mu.Unlock()
				return false
			}
		}
		s.unknownHosts[s.unknownHostIdx] = h
		s.unknownHostIdx++
		if s.totals.Signals == nil {
			s.totals.Signals = map[string]int{}
		}
		s.totals.Signals["unknown_host_seen"]++
		s.mu.Unlock()
		return true
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	s.mu.Lock()
	for i := 0; i < len(s.unknownHosts); i++ {
		if s.unknownHosts[i] == h {
			s.mu.Unlock()
			return false
		}
	}
	s.unknownHosts[s.unknownHostIdx] = h
	s.unknownHostIdx++
	if s.totals.Signals == nil {
		s.totals.Signals = map[string]int{}
	}
	s.totals.Signals["unknown_host_seen"]++
	s.mu.Unlock()
	sess.Signals["unknown_host_seen"]++
	s.emitLocked(sess, Event{
		Type:   "signal",
		Signal: "unknown_host_seen",
		Points: 0,
		Path:   path,
		Detail: "unconfigured Host routed via first_site: " + truncateUTF8(normHost, 128),
	})
	return true
}

func (s *Store) trimSmallCapTrapped(keepIP string, maxIPs int, now time.Time) {
	if maxIPs <= 0 || maxIPs >= storeShardCount*2 {
		return
	}
	countTrapped := 0
	countHard := 0
	for i := 0; i < storeShardCount; i++ {
		sh := &s.shards[i]
		sh.mu.Lock()
		for k, u := range sh.ipTrapped {
			if !now.Before(u) {
				delete(sh.ipTrapped, k)
			}
		}
		for k, u := range sh.ipTrappedHard {
			if !now.Before(u) {
				delete(sh.ipTrappedHard, k)
			}
		}
		countTrapped += len(sh.ipTrapped)
		countHard += len(sh.ipTrappedHard)
		sh.mu.Unlock()
	}
	for countTrapped >= maxIPs {
		removed := false
		for i := 0; i < storeShardCount && countTrapped >= maxIPs; i++ {
			sh := &s.shards[i]
			sh.mu.Lock()
			for k := range sh.ipTrapped {
				if k == keepIP {
					continue
				}
				delete(sh.ipTrapped, k)
				countTrapped--
				removed = true
				break
			}
			sh.mu.Unlock()
		}
		if !removed {
			break
		}
	}
	for countHard >= maxIPs {
		removed := false
		for i := 0; i < storeShardCount && countHard >= maxIPs; i++ {
			sh := &s.shards[i]
			sh.mu.Lock()
			for k := range sh.ipTrappedHard {
				if k == keepIP {
					continue
				}
				delete(sh.ipTrappedHard, k)
				countHard--
				removed = true
				break
			}
			sh.mu.Unlock()
		}
		if !removed {
			break
		}
	}
}

func (s *Store) signalLocked(sess *Session, name string, points int, path, detail string) Level {
	return s.signalLockedForensic(sess, name, points, path, detail, "", "", "")
}

func (s *Store) signalLockedForensic(sess *Session, name string, points int, path, detail, exploitClass, oastDomain, pocSHA256 string) Level {
	cfg := s.curCfg()
	if name == "swarm_campaign" && points > 30 {
		points = 30
	}
	if name == "swarm_campaign" && cfg != nil && cfg.Scoring.DeceiveAt > 1 && points >= cfg.Scoring.DeceiveAt {
		points = cfg.Scoring.DeceiveAt - 1
	}
	now := s.now()
	sh := s.shardForIP(sess.IP)
	before := s.levelLockedAt(sess, now)
	sess.score += float64(points)
	if sess.score < 0 {
		sess.score = 0
	}
	sess.Signals[name]++
	if sess.SignalPoints == nil {
		sess.SignalPoints = map[string]int{}
	}
	sess.SignalPoints[name] += points
	s.bumpSignalLocked(name)
	s.syncSignalAIConfidenceLocked(sess, name)
	if IsHardSignal(name) || (name == "oob_callback_probe" && points >= 60) {
		sess.HasHardSignal = true
	}
	ttlMin := 60
	if cfg != nil && cfg.Scoring.DeceiveTTLMin > 0 {
		ttlMin = cfg.Scoring.DeceiveTTLMin
	}
	after := s.levelLockedAt(sess, now)
	if after == Deceive && !now.Before(sess.DeceiveUntil) {
		sess.DeceiveUntil = now.Add(time.Duration(ttlMin) * time.Minute)
	}
	if after == Deceive && sess.HasHardSignal {
		s.markIPHardLocked(sh, sess.IP, sess.DeceiveUntil)
	}
	if points != 0 || IsHardSignal(name) {
		stage := classifySignalSwimlane(name, path)
		stepKind := JourneyStepSignal
		forceAlloc := false
		if stage == SwimlanePivot {
			stepKind = JourneyStepPivot
			forceAlloc = true
		} else if stage == SwimlaneChallenge {
			stepKind = JourneyStepChallenge
		}
		s.appendJourneyStepLocked(sh, sess, now, stage, stepKind, sess.lastReqMethod, encodeJourneySig(name), path, "", points, int(math.Round(sess.score)), 0, 0, 0, 0, forceAlloc)
	}
	s.emitLocked(sess, Event{
		Type:         "signal",
		Signal:       name,
		Points:       points,
		Path:         path,
		Detail:       detail,
		ExploitClass: exploitClass,
		OASTDomain:   oastDomain,
		PoCSHA256:    pocSHA256,
	})
	if after != before {
		if after == Deceive {
			if sess.TrappedAt.IsZero() {
				s.atomicTrapped.Add(1)
			}
			sess.TrappedAt = now
			s.markIPLocked(sh, sess.IP, sess.DeceiveUntil)
		}
		s.emitLocked(sess, Event{Type: "level", Path: path, Detail: before.String() + " -> " + after.String()})
	}
	return after
}

func (s *Store) markIPHardLocked(sh *storeShard, ip string, until time.Time) {
	if ip == "" || s.isEffectiveSharedIPLocked(sh, ip) {
		return
	}
	sh.ensureInitLocked()
	now := s.now()
	cur, ok := sh.ipTrappedHard[ip]
	advanced := !ok || until.After(cur)
	shardCap := s.shardMaxIPs(s.maxIPsLocked())
	if !ok && len(sh.ipTrappedHard) >= shardCap {
		evictTimeMapBatch(sh.ipTrappedHard, shardCap, now)
	}
	if advanced {
		sh.ipTrappedHard[ip] = until
		s.setFastTrapped(ip, until)
	}
	// F17: immediately unify any other active session from the same IP into Deceive (O(sessions_for_IP)).
	cfg := s.curCfg()
	if cfg == nil || cfg.Scoring.UnifiedIPDeceive() {
		for _, other := range sh.byIP[ip] {
			if until.After(other.DeceiveUntil) {
				other.DeceiveUntil = until
				other.HasHardSignal = true
				if other.TrappedAt.IsZero() {
					s.atomicTrapped.Add(1)
					other.TrappedAt = now
				}
			}
		}
	}
}

func (s *Store) markIPLocked(sh *storeShard, ip string, until time.Time) {
	if ip == "" || s.isEffectiveSharedIPLocked(sh, ip) {
		return
	}
	sh.ensureInitLocked()
	now := s.now()
	shardCap := s.shardMaxIPs(s.maxIPsLocked())
	if _, exists := sh.ipTrapped[ip]; !exists && len(sh.ipTrapped) >= shardCap {
		evictTimeMapBatch(sh.ipTrapped, shardCap, now)
	}
	if cur, ok := sh.ipTrapped[ip]; !ok || until.After(cur) {
		sh.ipTrapped[ip] = until
	}
	if rep := s.getRep(); rep != nil {
		rep.Mark(ip, until)
	}
	if ss := s.getStateSync(); ss != nil {
		ss.MarkIP(ip, until)
	}
}

// Once is Signal, but only the first time positive points are scored for this signal on a session (A1-P0-3).
func (s *Store) Once(sess *Session, name string, points int, path, detail string) Level {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	s.muAcqs.Add(1)
	defer sh.mu.Unlock()
	if (points > 0 && sess.SignalPoints[name] > 0) || (points <= 0 && sess.Signals[name] > 0) {
		return s.levelLocked(sess)
	}
	return s.signalLocked(sess, name, points, path, detail)
}

// Tag marks a session (ai_agent, scanner, ai_crawler ...). It reports whether the tag is new.
func (s *Store) Tag(sess *Session, tag string) bool {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return s.tagLocked(sess, tag)
}

func (s *Store) tagLocked(sess *Session, tag string) bool {
	if tag == "" || sess.Tags[tag] {
		return false
	}
	sess.Tags[tag] = true
	switch tag {
	case "ai_agent":
		if !sess.aiCounted {
			sess.aiCounted = true
			s.atomicAIAgents.Add(1)
		}
	}
	return true
}

// HasTag reports whether the session carries the tag.
func (s *Store) HasTag(sess *Session, tag string) bool {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sess.Tags[tag]
}

// Rate counts one request (both per-session and aggregated per-IP to defeat UA rotation)
// and reports whether the rate threshold was just crossed.
func (s *Store) Rate(sess *Session) bool {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return s.rateLocked(sess, s.now())
}

func (s *Store) rateLocked(sess *Session, now time.Time) bool {
	cfg := s.curCfg()
	if cfg == nil {
		return false
	}
	win := time.Duration(cfg.Scoring.RateWindowSec) * time.Second
	if win <= 0 || cfg.Scoring.RateLimit <= 0 {
		return false
	}
	triggered := false
	if now.Sub(sess.rateStart) > win {
		sess.rateStart, sess.rateCount = now, 0
	}
	sess.rateCount++
	if sess.rateCount > cfg.Scoring.RateLimit && now.Sub(sess.rateFlagged) > win {
		sess.rateFlagged = now
		triggered = true
	}

	// P0-15 fix + AP-05 Shared-IP Guard: IP-level aggregate rate counter defeats 8-UA rotation
	// from one dedicated IP without penalizing co-located benign users behind SharedIPCIDRs or DynamicSharedIP.
	sh := s.shardForIP(sess.IP)
	if !s.isEffectiveSharedIPLocked(sh, sess.IP) {
		mult := cfg.Detection.IPRateMultiplier
		if mult < 1 {
			mult = 2
		}
		ipLimit := cfg.Scoring.RateLimit * mult
		agg := s.getIPAggLocked(sh, sess.IP, now)
		if now.Sub(agg.rateStart) > win {
			agg.rateStart, agg.rateCount = now, 0
		}
		agg.rateCount++
		if !triggered && agg.rateCount > ipLimit && now.Sub(agg.rateFlagged) > win && now.Sub(sess.rateFlagged) > win {
			agg.rateFlagged = now
			sess.rateFlagged = now
			// Rotating-UA burst from one IP: elevate shared IP penalty for 5m.
			if now.After(agg.penaltyUntil) {
				agg.penalty = 0
			}
			agg.penalty += 25
			agg.penaltyUntil = now.Add(5 * time.Minute)
			triggered = true
		}
	}
	return triggered
}

// CollectSignal describes one signal queued for fused application in CollectBatch.
type CollectSignal struct {
	Name         string
	Points       int
	Once         bool
	MonitorOnly  bool
	Path         string
	Detail       string
	ExploitClass string
	OASTDomain   string
	PoCSHA256    string
}

// CollectBatchParams bundles request-side session updates into a single Store.mu acquisition
// so clean pass-through requests acquire Store.mu only twice (Get + CollectBatch).
type CollectBatchParams struct {
	Method             string
	Path               string
	Accept             string
	UA                 string
	StatusCode         uint16
	MetaBits           uint8
	RecordAsset        bool
	IsAsset            bool
	IsTrap             bool
	GoodBot            bool
	SkipDetect         bool
	SkipRate           bool
	MonitorOnly        bool
	AICrawlerPolicy    string
	ChallengeAt        int
	DeceiveAt          int
	AIAgentHighConfPts int
	HighRatePts        int
	RateLimit          int
	RateWindowSec      int
	Tags               [6]string
	TagCount           int
	Signals            [16]CollectSignal
	SignalCount        int
}

// CollectBatchResult returns the post-collection session state snapshot without extra Store.mu locks.
type CollectBatchResult struct {
	Level         Level
	Assets        int
	Pages         int
	FPFamily      string
	IsSharedIP    bool
	HasAIAgentTag bool
}

func (p *CollectBatchParams) AddTag(tag string) {
	if tag == "" || p.TagCount >= len(p.Tags) {
		return
	}
	for i := 0; i < p.TagCount; i++ {
		if p.Tags[i] == tag {
			return
		}
	}
	p.Tags[p.TagCount] = tag
	p.TagCount++
}

func (p *CollectBatchParams) AddSignal(sig CollectSignal) {
	if sig.Name == "" || p.SignalCount >= len(p.Signals) {
		return
	}
	p.Signals[p.SignalCount] = sig
	p.SignalCount++
}

// CollectBatch executes tag updates, signal scoring, AI crawler policy, behavioral AI classification,
// rate limiting, and escalation level evaluation under a single per-IP shard lock.
func (s *Store) CollectBatch(sess *Session, p CollectBatchParams) CollectBatchResult {
	if sess == nil {
		return CollectBatchResult{Level: Observe}
	}
	maxIPs := s.maxIPsLocked()
	if maxIPs < storeShardCount*2 && p.SignalCount > 0 {
		hasHard := false
		for i := 0; i < p.SignalCount; i++ {
			if IsHardSignal(p.Signals[i].Name) {
				hasHard = true
				break
			}
		}
		if hasHard {
			s.trimSmallCapTrapped(sess.IP, maxIPs, s.now())
		}
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	s.muAcqs.Add(1)
	defer sh.mu.Unlock()
	now := s.now()

	if p.Method != "" {
		if mCode := encodeJourneyMethod(p.Method); mCode != 0 {
			sess.lastReqMethod = mCode
		}
	}
	if p.RecordAsset {
		sess.Assets++
		sess.assetsAtomic.Store(int32(sess.Assets))
		s.checkPromoteDynamicSharedLocked(sh, sess, now)
	}
	if p.GoodBot {
		s.tagLocked(sess, "good_bot")
	}
	for i := 0; i < p.TagCount; i++ {
		s.tagLocked(sess, p.Tags[i])
	}

	if !p.SkipDetect {
		// FP-6 / W11: spec_then_api (+25 pts) when .js.map (200 OK) or OpenAPI/Swagger fetch is followed within 120s
		// by /api/, /graphql, or /v1..v9/ calls with low asset ratio (assets*12 < reqs).
		if !p.GoodBot && !p.IsAsset && !p.MonitorOnly && sess.lastSpecFetchSec > 0 &&
			now.Unix() >= sess.lastSpecFetchSec && now.Unix()-sess.lastSpecFetchSec <= 120 &&
			isAPIGraphQLOrVersionedPath(p.Path) &&
			(sess.Assets == 0 || int64(sess.Assets)*12 < sess.Requests) &&
			sess.SignalPoints["spec_then_api"] == 0 {
			pts := 25
			if cfg := s.curCfg(); cfg != nil {
				pts = cfg.Points("spec_then_api", 25)
			}
			if pts > 0 {
				s.signalLocked(sess, "spec_then_api", pts, p.Path, "sourcemap or OpenAPI spec recon followed within 120s by low-asset API probing")
			}
		}
		for i := 0; i < p.SignalCount; i++ {
			sig := p.Signals[i]
			sigHard := IsHardSignal(sig.Name) || (sig.Name == "oob_callback_probe" && sig.Points >= 60)
			if sig.MonitorOnly && !sigHard {
				if !sig.Once || sess.Signals[sig.Name] == 0 {
					sess.Signals[sig.Name]++
					s.bumpSignalLocked(sig.Name)
					s.emitLocked(sess, Event{
						Type:   "monitor_signal",
						Signal: sig.Name,
						Points: 0,
						Path:   sig.Path,
						Detail: sig.Detail,
					})
				}
				continue
			}
			if sig.MonitorOnly && sigHard {
				// Hard exploit payloads (e.g. SQLi/RCE/OAST/JWT tamper not in SkipPayloadClasses) record in Signals
				// with 0 score bleed onto CMS editor sessions unless oast_ssrf_probe or hard 75-pt oob_callback_probe.
				if sig.Name != "oast_ssrf_probe" && !(sig.Name == "oob_callback_probe" && sig.Points >= 60) {
					if !sig.Once || sess.Signals[sig.Name] == 0 {
						sess.Signals[sig.Name]++
						s.bumpSignalLocked(sig.Name)
						s.emitLocked(sess, Event{
							Type:         "signal",
							Signal:       sig.Name,
							Points:       0,
							Path:         sig.Path,
							Detail:       sig.Detail,
							ExploitClass: sig.ExploitClass,
							OASTDomain:   sig.OASTDomain,
							PoCSHA256:    sig.PoCSHA256,
						})
					}
					continue
				}
			}
			if sig.Points == 0 {
				continue
			}
			// A1-P0-3: Deduplicate positive-point Once signals strictly against SignalPoints > 0
			// so 0-point hits on Action:"monitor" SafeRoutes never grant lifetime immunity!
			if sig.Once && sess.SignalPoints[sig.Name] > 0 {
				continue
			}
			s.signalLockedForensic(sess, sig.Name, sig.Points, sig.Path, sig.Detail, sig.ExploitClass, sig.OASTDomain, sig.PoCSHA256)
		}

		if sess.Tags["ai_crawler"] && !p.MonitorOnly {
			switch p.AICrawlerPolicy {
			case "challenge":
				if sess.SignalPoints["ai_crawler_policy"] == 0 {
					s.signalLocked(sess, "ai_crawler_policy", p.ChallengeAt, p.Path, "declared AI crawler; policy is challenge")
				}
			case "deceive":
				if sess.SignalPoints["ai_crawler_policy"] == 0 {
					s.signalLocked(sess, "ai_crawler_policy", p.DeceiveAt, p.Path, "declared AI crawler; policy is deceive")
				}
			}
		}

		if !p.GoodBot && !p.IsAsset {
			afterDeceive := s.levelLockedAt(sess, now) == Deceive
			_, _ = s.observeBehaviorLocked(sess, p.Path, p.Accept, p.UA, afterDeceive, sess.sawBait, p.IsTrap, !p.MonitorOnly, p.AIAgentHighConfPts, now)
		}

		if !p.GoodBot && !p.IsAsset && !p.SkipRate && !p.MonitorOnly && s.rateLocked(sess, now) {
			if p.HighRatePts != 0 {
				s.signalLocked(sess, "high_rate", p.HighRatePts, p.Path, fmt.Sprintf("more than %d requests in %ds", p.RateLimit, p.RateWindowSec))
			}
		}
	}

	return CollectBatchResult{
		Level:         s.levelLockedAt(sess, now),
		Assets:        sess.Assets,
		Pages:         sess.Pages,
		FPFamily:      sess.FPFamily,
		IsSharedIP:    s.isEffectiveSharedIPLocked(sh, sess.IP),
		HasAIAgentTag: sess.Tags["ai_agent"],
	}
}

// LoginGuess records one password attempt (keyed hash only; raw password is never stored)
// across both session and IP aggregate windows.
func (s *Store) LoginGuess(sess *Session, hash string) bool {
	cfg := s.curCfg()
	if cfg == nil || cfg.Scoring.LoginBurst <= 0 {
		return false
	}
	limit := cfg.Scoring.LoginBurst
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	now := s.now()
	triggered := false
	if sess.guesses == nil || now.Sub(sess.guessStart) > 5*time.Minute {
		sess.guessStart, sess.guesses = now, map[string]struct{}{}
	}
	if _, seen := sess.guesses[hash]; !seen && len(sess.guesses) < 64 {
		sess.guesses[hash] = struct{}{}
		if len(sess.guesses)%limit == 0 {
			triggered = true
		}
	}

	// IP-level password-spray detection across rotating UAs (skipped on SharedIPCIDRs / DynamicSharedIP).
	if !s.isEffectiveSharedIPLocked(sh, sess.IP) {
		agg := s.getIPAggLocked(sh, sess.IP, now)
		if agg.guesses == nil || now.Sub(agg.guessStart) > 5*time.Minute {
			agg.guessStart, agg.guesses = now, map[string]struct{}{}
		}
		if _, seen := agg.guesses[hash]; !seen && len(agg.guesses) < 128 {
			agg.guesses[hash] = struct{}{}
			ipLimit := limit * 2
			if len(agg.guesses)%ipLimit == 0 {
				triggered = true
			}
		}
	}
	return triggered
}

// NotFound counts an upstream 404 (session + IP aggregate) and reports whether burst limit was hit.
func (s *Store) NotFound(sess *Session) bool {
	burst, _ := s.NotFoundPath(sess, "")
	return burst
}

// NotFoundPath counts an upstream 404 along with its canonical path, evaluating 60s burst,
// 10-minute slow enumeration (F13), and 90-second multi-IP sharded swarm correlation (F09).
func (s *Store) NotFoundPath(sess *Session, path string) (burst bool, slowEnum bool) {
	cfg := s.curCfg()
	nfBurst := 0
	if cfg != nil {
		nfBurst = cfg.Scoring.NotFoundBurst
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	now := s.now()
	triggered := false
	if now.Sub(sess.nfStart) > time.Minute {
		sess.nfStart, sess.nfCount = now, 0
	}
	sess.nfCount++
	sess.nfTotal++
	if nfBurst > 0 && sess.nfCount == nfBurst {
		triggered = true
	}

	var slow bool
	var probe *swarmProbeInput
	if !s.isEffectiveSharedIPLocked(sh, sess.IP) {
		agg := s.getIPAggLocked(sh, sess.IP, now)
		if nfBurst > 0 {
			if now.Sub(agg.nfStart) > time.Minute {
				agg.nfStart, agg.nfCount = now, 0
			}
			agg.nfCount++
			if agg.nfCount >= nfBurst*2 && now.Sub(agg.nfFlagged) > time.Minute {
				agg.nfFlagged = now
				// Rotating-UA 404 scan from one IP: elevate shared IP penalty for 5m.
				if sess.nfCount < nfBurst {
					if now.After(agg.penaltyUntil) {
						agg.penalty = 0
					}
					agg.penalty += 30
					agg.penaltyUntil = now.Add(5 * time.Minute)
				}
				triggered = true
			}
		}
		slow, probe = s.prepareEnterpriseEnumLocked(sess, agg, path, now)
	}
	sh.mu.Unlock()
	if probe != nil {
		s.applySwarmProbe(*probe)
	}
	return triggered, slow
}

// ObserveInspectLatency records one InspectRequest duration sample and adds its CPU work.
func (s *Store) ObserveInspectLatency(d time.Duration) {
	if s == nil {
		return
	}
	s.atomicInspectNs.Add(d.Nanoseconds())
	if s.InspectLatency != nil {
		s.InspectLatency.Observe(d)
	}
}

// ObserveSidecarLatency records one Sidecar HTTP decision handler duration sample.
func (s *Store) ObserveSidecarLatency(d time.Duration) {
	if s == nil {
		return
	}
	if s.SidecarLatency != nil {
		s.SidecarLatency.Observe(d)
	}
}

// Decoy records one answer served from the virtual world.
func (s *Store) Decoy(sess *Session, bytes int64, held, gen time.Duration) {
	s.DecoyHop(sess, "", "", "", "", bytes, held, gen)
}

// Count bumps a named total (lock-free atomic).
func (s *Store) Count(what string) {
	switch what {
	case "proxied":
		s.atomicProxied.Add(1)
		if s.series != nil {
			s.series.Record("proxied", s.now())
		}
	case "challenged":
		s.atomicChallenged.Add(1)
		if s.series != nil {
			s.series.Record("challenged", s.now())
		}
	case "honeytoken":
		s.atomicHoneytokenUses.Add(1)
	}
}

// CountIP bumps a named total in the IP's cache-line-isolated shard stripe to avoid cross-core contention.
func (s *Store) CountIP(what, ip string) {
	idx := shardIdxForIP(ip)
	sh := &s.shards[idx]
	switch what {
	case "proxied":
		sh.proxiedCount.Add(1)
		if s.series != nil {
			s.series.RecordStripe(idx, "proxied", s.now())
		}
	case "challenged":
		sh.challengedCount.Add(1)
		if s.series != nil {
			s.series.RecordStripe(idx, "challenged", s.now())
		}
	case "honeytoken":
		s.atomicHoneytokenUses.Add(1)
	}
}

// TCP records a finished TCP decoy connection.
func (s *Store) TCP(kind, ip string, held time.Duration, detail string) {
	s.atomicTCPConns.Add(1)
	s.atomicTCPHeldMs.Add(held.Milliseconds())
	site := ""
	if cfg := s.curCfg(); cfg != nil {
		site = cfg.SiteName
	}
	ev := Event{Time: s.now(), Type: "tcp", Signal: kind, IP: s.showIP(ip), Detail: detail, Level: "deceive", Site: site}
	s.mu.Lock()
	s.muAcqs.Add(1)
	s.totals.Signals["tcp_"+kind]++
	s.pushLocked(ev)
	s.mu.Unlock()
	s.write(ev)
}

// LoginTry counts a fake login attempt and returns the new count.
func (s *Store) LoginTry(sess *Session) int {
	if sess == nil {
		return 0
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	sess.LoginTries++
	n := sess.LoginTries
	sh.mu.Unlock()
	return n
}

// SetLoggedIn marks the session as inside the fake admin area.
func (s *Store) SetLoggedIn(sess *Session) {
	if sess == nil {
		return
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	sess.LoggedIn = true
	sh.mu.Unlock()
}

// IsLoggedIn reports whether the fake login already succeeded.
func (s *Store) IsLoggedIn(sess *Session) bool {
	if sess == nil {
		return false
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	v := sess.LoggedIn
	sh.mu.Unlock()
	return v
}

// SetAcceptedPassHash records the accepted password hash for consistent fake-login replay (T22).
func (s *Store) SetAcceptedPassHash(sess *Session, h string) {
	if sess == nil || h == "" {
		return
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	sess.AcceptedPassHash = h
	sh.mu.Unlock()
}

// CheckAcceptedPassHash reports whether sess already accepted a password and if h matches it (T22).
func (s *Store) CheckAcceptedPassHash(sess *Session, h string) (has, match bool) {
	if sess == nil {
		return false, false
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sess.AcceptedPassHash == "" {
		return false, false
	}
	return true, sess.AcceptedPassHash == h
}

// ChallengeShown counts a proof of work page and returns the count.
func (s *Store) ChallengeShown(sess *Session) int {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	sess.ChallengeSeen++
	n := sess.ChallengeSeen
	sh.mu.Unlock()
	return n
}

// PoWSolved records a solved challenge.
func (s *Store) PoWSolved(sess *Session, path string) {
	sh := s.shardForIP(sess.IP)
	now := s.now()
	sh.mu.Lock()
	sess.PoWSolved++
	s.checkPromoteDynamicSharedLocked(sh, sess, now)
	s.appendJourneyStepLocked(sh, sess, now, SwimlaneChallenge, JourneyStepChallenge, 2, encodeJourneySig("pow_solved"), path, "", 0, int(math.Round(sess.score)), 0, 0, http.StatusFound, PackJourneyMetaBits(DispositionChallengePoW, sess.banditArm), false)
	s.emitLocked(sess, Event{Type: "pow_solved", Path: path})
	sh.mu.Unlock()
}

// Escape lets a soft-signal trapped session out once, subject to a per-IP 24h cap.
// F03 fix: strictly denied when the session has any hard attack/deception signal or Ring 2/3 Hub mark,
// and ONLY clears this single session (NEVER clears shared IP / Hub global reputation).
func (s *Store) Escape(sess *Session) bool {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sess.Escaped || sess.HasHardSignal || sess.FromHubRing23 {
		return false
	}
	now := s.now()
	agg := s.getIPAggLocked(sh, sess.IP, now)
	if now.Sub(agg.escapeStart) > 24*time.Hour {
		agg.escapeStart = now
		agg.escapes = 0
	}
	if agg.escapes >= maxEscapesPerIP {
		return false
	}
	agg.escapes++
	sess.Escaped = true
	sess.DeceiveUntil = time.Time{}
	challengeAt := 30
	if cfg := s.curCfg(); cfg != nil {
		challengeAt = cfg.Scoring.ChallengeAt
	}
	sess.score = float64(challengeAt - 1)
	sess.scoreAt = now
	s.atomicEscapes.Add(1)
	s.emitLocked(sess, Event{Type: "escape", Detail: "solved human-verified escape proof of work (session-only)"})
	return true
}

// CanEscape reports whether the session is eligible for self-service escape (soft signals only, F03).
func (s *Store) CanEscape(sess *Session) bool {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sess.Escaped || sess.HasHardSignal || sess.FromHubRing23 {
		return false
	}
	now := s.now()
	if agg := sh.ipAggs[sess.IP]; agg != nil && now.Sub(agg.escapeStart) <= 24*time.Hour && agg.escapes >= maxEscapesPerIP {
		return false
	}
	return true
}

// NextSidecarBackoff implements realistic counting-down HTTP 429 Retry-After windows (F18):
// serves 2 decoy responses, enforces a genuinely decreasing Retry-After window, then serves decoy again.
func (s *Store) NextSidecarBackoff(sess *Session, cooldownSec int) (retryAfter int, serveDecoy bool) {
	if cooldownSec < 5 {
		cooldownSec = 15
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	now := s.now()
	if !sess.BackoffUntil.IsZero() {
		if now.Before(sess.BackoffUntil) {
			rem := int(math.Ceil(sess.BackoffUntil.Sub(now).Seconds()))
			if rem < 1 {
				rem = 1
			}
			return rem, false
		}
		// Cooldown window expired cleanly -> serve real decoy again!
		sess.BackoffUntil = time.Time{}
		sess.DecoySinceBackoff = 0
	}
	if sess.DecoySinceBackoff >= 2 {
		sess.BackoffUntil = now.Add(time.Duration(cooldownSec) * time.Second)
		return cooldownSec, false
	}
	sess.DecoySinceBackoff++
	return 0, true
}

// ReleaseSession releases a session (and clears its IP from local + shared reputation) via Active Response.
func (s *Store) ReleaseSession(id, actor string) (string, bool) {
	sess := s.ByID(id)
	if sess == nil {
		return "", false
	}
	ss := s.getStateSync()
	ip := sess.IP
	sh := s.shardForIP(ip)
	sh.mu.Lock()
	sess.DeceiveUntil = time.Time{}
	sess.HasHardSignal = false
	sess.FromHubRing23 = false
	sess.BackoffUntil = time.Time{}
	sess.DecoySinceBackoff = 0
	sess.score = 0
	sess.scoreAt = s.now()
	delete(sh.ipTrapped, ip)
	delete(sh.ipTrappedHard, ip)
	s.clearFastTrapped(ip)
	if rep := s.getRep(); rep != nil {
		rep.Unmark(ip)
	}
	if ss != nil {
		ss.UnmarkIP(ip)
	}
	s.emitLocked(sess, Event{Type: "admin_release", Detail: "released by " + actor})
	sh.mu.Unlock()
	return ip, true
}

// ForceDeceive immediately moves a session or IP into deception via Active Response.
func (s *Store) ForceDeceive(idOrIP, actor string, ttl time.Duration) bool {
	cfg := s.curCfg()
	if ttl <= 0 {
		if cfg != nil {
			ttl = time.Duration(cfg.Scoring.DeceiveTTLMin) * time.Minute
		}
		if ttl <= 0 {
			ttl = 24 * time.Hour
		}
	}
	deceiveAt := 60
	if cfg != nil {
		deceiveAt = cfg.Scoring.DeceiveAt
	}
	now := s.now()
	until := now.Add(ttl)
	if sess := s.ByID(idOrIP); sess != nil {
		sh := s.shardForIP(sess.IP)
		sh.mu.Lock()
		sess.DeceiveUntil = until
		sess.HasHardSignal = true
		if sess.score < float64(deceiveAt) {
			sess.score = float64(deceiveAt)
		}
		if sess.TrappedAt.IsZero() {
			s.atomicTrapped.Add(1)
		}
		sess.TrappedAt = now
		s.markIPLocked(sh, sess.IP, until)
		s.markIPHardLocked(sh, sess.IP, until)
		s.emitLocked(sess, Event{Type: "admin_deceive", Detail: "trapped manually by " + actor})
		sh.mu.Unlock()
		return true
	}
	if net.ParseIP(idOrIP) != nil {
		sh := s.shardForIP(idOrIP)
		sh.mu.Lock()
		s.markIPLocked(sh, idOrIP, until)
		s.markIPHardLocked(sh, idOrIP, until)
		for _, sess := range sh.byIP[idOrIP] {
			sess.DeceiveUntil = until
			sess.HasHardSignal = true
			if sess.score < float64(deceiveAt) {
				sess.score = float64(deceiveAt)
			}
			if sess.TrappedAt.IsZero() {
				s.atomicTrapped.Add(1)
			}
			sess.TrappedAt = now
			s.emitLocked(sess, Event{Type: "admin_deceive", Detail: "trapped manually by " + actor})
		}
		sh.mu.Unlock()
		return true
	}
	return false
}

// AllowIPTTL adds a dynamic temporary allowlist IP/CIDR entry.
func (s *Store) AllowIPTTL(cidrOrIP string, ttl time.Duration, reason, actor string) error {
	cidr := strings.TrimSpace(cidrOrIP)
	if !strings.Contains(cidr, "/") {
		ip := net.ParseIP(cidr)
		if ip == nil {
			return &net.ParseError{Type: "IP/CIDR", Text: cidrOrIP}
		}
		if ip.To4() != nil {
			cidr += "/32"
		} else {
			cidr += "/128"
		}
	}
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := s.now()
	s.mu.Lock()
	s.muAcqs.Add(1)
	s.dynAllow[cidr] = &AllowEntry{
		CIDR:    cidr,
		Reason:  reason,
		AddedBy: actor,
		Until:   now.Add(ttl),
		net:     ipnet,
	}
	s.hasDynAllow.Store(true)
	rep := s.getRep()
	ss := s.getStateSync()
	s.mu.Unlock()

	// Clear any active traps and deceived session state for IPs inside this CIDR across all shards
	// so dynamically allowlisted IPs immediately disappear from standalone EDL/STIX.
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		for ip := range sh.ipTrapped {
			if parsed := net.ParseIP(ip); parsed != nil && ipnet.Contains(parsed) {
				delete(sh.ipTrapped, ip)
				delete(sh.ipTrappedHard, ip)
				s.clearFastTrapped(ip)
				if rep != nil {
					rep.Unmark(ip)
				}
				if ss != nil {
					ss.UnmarkIP(ip)
				}
			}
		}
		for ip := range sh.ipTrappedHard {
			if parsed := net.ParseIP(ip); parsed != nil && ipnet.Contains(parsed) {
				delete(sh.ipTrappedHard, ip)
				s.clearFastTrapped(ip)
				if rep != nil {
					rep.Unmark(ip)
				}
				if ss != nil {
					ss.UnmarkIP(ip)
				}
			}
		}
		for ip, sessMap := range sh.byIP {
			if parsed := net.ParseIP(ip); parsed != nil && ipnet.Contains(parsed) {
				delete(sh.ipTrapped, ip)
				delete(sh.ipTrappedHard, ip)
				s.clearFastTrapped(ip)
				if rep != nil {
					rep.Unmark(ip)
				}
				if ss != nil {
					ss.UnmarkIP(ip)
				}
				for _, sess := range sessMap {
					sess.DeceiveUntil = time.Time{}
					sess.HasHardSignal = false
					sess.FromHubRing23 = false
					sess.BackoffUntil = time.Time{}
					sess.DecoySinceBackoff = 0
					sess.score = 0
					sess.scoreAt = now
				}
			}
		}
		sh.mu.Unlock()
	}
	return nil
}

// RemoveAllowIP removes a dynamic allowlist entry.
func (s *Store) RemoveAllowIP(cidr string) bool {
	s.mu.Lock()
	s.muAcqs.Add(1)
	defer s.mu.Unlock()
	if _, ok := s.dynAllow[cidr]; !ok {
		return false
	}
	delete(s.dynAllow, cidr)
	s.hasDynAllow.Store(len(s.dynAllow) > 0)
	return true
}

// IsDynamicAllowed reports whether ip matches a non-expired dynamic allowlist entry.
func (s *Store) IsDynamicAllowed(ip string) bool {
	if !s.hasDynAllow.Load() {
		return false
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	now := s.now()
	s.mu.Lock()
	s.muAcqs.Add(1)
	defer s.mu.Unlock()
	for k, e := range s.dynAllow {
		if now.After(e.Until) {
			delete(s.dynAllow, k)
			continue
		}
		if e.net != nil && e.net.Contains(parsed) {
			return true
		}
	}
	s.hasDynAllow.Store(len(s.dynAllow) > 0)
	return false
}

// DynamicAllowlist lists all active dynamic allowlist entries.
func (s *Store) DynamicAllowlist() []AllowEntry {
	now := s.now()
	s.mu.Lock()
	s.muAcqs.Add(1)
	defer s.mu.Unlock()
	out := make([]AllowEntry, 0, len(s.dynAllow))
	for k, e := range s.dynAllow {
		if now.After(e.Until) {
			delete(s.dynAllow, k)
			continue
		}
		out = append(out, AllowEntry{CIDR: e.CIDR, Reason: e.Reason, AddedBy: e.AddedBy, Until: e.Until})
	}
	s.hasDynAllow.Store(len(s.dynAllow) > 0)
	sort.Slice(out, func(i, j int) bool { return out[i].CIDR < out[j].CIDR })
	return out
}

// Note logs an event that carries no points.
func (s *Store) Note(sess *Session, typ, path, detail string) {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	s.emitLocked(sess, Event{Type: typ, Path: path, Detail: detail})
	sh.mu.Unlock()
}

func (s *Store) showIP(ip string) string {
	cfg := s.curCfg()
	if cfg == nil {
		return ip
	}
	switch cfg.EffectiveAnonymizeMode() {
	case "mask":
		return Anonymize(ip)
	case "pseudonymize":
		return s.pseudonymizeIPLocked(ip)
	default:
		return ip
	}
}

// PseudonymizeIP returns a rotating daily keyed HMAC token (preserving correlation
// without persisting raw personal IP addresses under Law 91/2025/QH15).
func (s *Store) PseudonymizeIP(ip string) string {
	return s.pseudonymizeIPLocked(ip)
}

func (s *Store) pseudonymizeIPLocked(ip string) string {
	day := s.now().UTC().Format("2006-01-02")
	secret := ""
	if cfg := s.curCfg(); cfg != nil {
		secret = cfg.Secret
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("pseudo|"))
	mac.Write([]byte(day))
	mac.Write([]byte("|"))
	mac.Write([]byte(ip))
	return "ip_" + hex.EncodeToString(mac.Sum(nil)[:8])
}

// Anonymize returns the network of an address: its /24 (IPv4) or /48 (IPv6).
func Anonymize(ip string) string {
	p := net.ParseIP(ip)
	if p == nil {
		return ip
	}
	if v4 := p.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String() + "/24"
	}
	return p.Mask(net.CIDRMask(48, 128)).String() + "/48"
}

func (s *Store) pushLocked(ev Event) {
	s.recent = append(s.recent, ev)
	if len(s.recent) > recentMax {
		s.recent = s.recent[len(s.recent)-recentMax:]
	}
}

func isCoreRFC9421B64(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' || c == '_' || c == '-'
}

func coreASCIIIndexFold(s, lowerNeedle string) int {
	n := len(lowerNeedle)
	if n == 0 {
		return 0
	}
	if len(s) < n {
		return -1
	}
	c0 := lowerNeedle[0]
	for i := 0; i <= len(s)-n; i++ {
		b := s[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != c0 {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			a := s[i+j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if a != lowerNeedle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func indexCoreAuditPfx(s string) (int, int) {
	p1 := coreASCIIIndexFold(s, "mzaudit1.")
	p2 := -1
	if strings.IndexByte(s, '%') >= 0 {
		p2 = coreASCIIIndexFold(s, "mzaudit1%2e")
	}
	switch {
	case p1 >= 0 && (p2 < 0 || p1 <= p2):
		return p1, len("mzaudit1.")
	case p2 >= 0:
		return p2, len("mzaudit1%2e")
	default:
		return -1, 0
	}
}

func scrubAuditTokenString(s string) string {
	if s == "" {
		return s
	}
	out := s
	if coreASCIIIndexFold(out, "mzaudit1") >= 0 {
		var b strings.Builder
		b.Grow(len(out))
		rem := out
		for {
			pos, pfxLen := indexCoreAuditPfx(rem)
			if pos < 0 {
				b.WriteString(rem)
				break
			}
			b.WriteString(rem[:pos])
			b.WriteString("[REDACTED]")
			after := rem[pos+pfxLen:]
			end := 0
			for end < len(after) {
				c := after[end]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == '%' {
					end++
				} else {
					break
				}
			}
			rem = after[end:]
		}
		out = b.String()
	}
	if strings.Count(out, ":") >= 2 {
		var sb strings.Builder
		changed := false
		for i := 0; i < len(out); {
			if out[i] == ':' && i+33 < len(out) {
				j := i + 1
				for j < len(out) && isCoreRFC9421B64(out[j]) {
					j++
				}
				if j-i-1 >= 32 && j < len(out) && out[j] == ':' {
					if !changed {
						sb.Grow(len(out))
						sb.WriteString(out[:i])
						changed = true
					}
					sb.WriteString("[REDACTED]")
					i = j + 1
					continue
				}
			}
			if changed {
				sb.WriteByte(out[i])
			}
			i++
		}
		if changed {
			out = sb.String()
		}
	}
	return out
}

func (s *Store) emitLocked(sess *Session, ev Event) {
	cfg := s.curCfg()
	ev.Time = s.now()
	ev.Session = sess.ID
	ev.IP = s.showIP(sess.IP)
	ev.Score = int(math.Round(sess.score))
	ev.Level = s.levelNoDecay(sess).String()
	ev.Detail = scrubAuditTokenString(ev.Detail)
	ev.Path = scrubAuditTokenString(ev.Path)
	if ev.FP == "" {
		ev.FP = sess.FP
	}
	if cfg != nil {
		ev.Site = cfg.SiteName
	}
	if ev.Type == "level" || ev.Signal == "honeytoken_used" {
		ev.UA = sess.UA
	}
	s.mu.Lock()
	s.pushLocked(ev)
	s.mu.Unlock()
	s.write(ev)
}

func (s *Store) levelNoDecay(sess *Session) Level {
	deceiveAt, challengeAt := 60, 30
	if cfg := s.curCfg(); cfg != nil {
		deceiveAt, challengeAt = cfg.Scoring.DeceiveAt, cfg.Scoring.ChallengeAt
	}
	if s.now().Before(sess.DeceiveUntil) || sess.score >= float64(deceiveAt) {
		return Deceive
	}
	if sess.score >= float64(challengeAt) {
		return Challenge
	}
	return Observe
}

func (s *Store) write(ev Event) {
	s.fanout(ev)
	s.broadcast(ev)
	s.logGate.RLock()
	defer s.logGate.RUnlock()
	if s.logCh == nil || s.logClosed {
		return
	}
	select {
	case s.logCh <- logReq{ev: ev}:
	default:
		s.dropped.Add(1)
	}
}

// SessionView is the full forensic view of a session exposed to the Command Console.
type SessionView struct {
	ID               string         `json:"id"`
	IP               string         `json:"ip"`
	UA               string         `json:"ua"`
	FirstSeen        time.Time      `json:"first_seen"`
	LastSeen         time.Time      `json:"last_seen"`
	Score            int            `json:"score"`
	Level            string         `json:"level"`
	Tags             []string       `json:"tags"`
	Signals          map[string]int `json:"signals"`
	SignalPoints     map[string]int `json:"signal_points,omitempty"`
	Requests         int64          `json:"requests"`
	DecoyRequests    int64          `json:"decoy_requests"`
	DecoyBytes       int64          `json:"decoy_bytes"`
	HeldSec          float64        `json:"held_sec"`
	EstTokens        int64          `json:"est_tokens"`
	EstTokenUSD      float64        `json:"est_token_usd"`
	EstTimeUSD       float64        `json:"est_time_usd"`
	LoginTries       int            `json:"login_tries"`
	LoggedIn         bool           `json:"fake_admin"`
	Escaped          bool           `json:"escaped"`
	Site             string         `json:"site,omitempty"`
	FP               string         `json:"fp,omitempty"`
	FPFamily         string         `json:"fp_family,omitempty"`
	Pages            int            `json:"pages"`
	Assets           int            `json:"assets"`
	BotStatus        string         `json:"bot_status,omitempty"`
	Agent            string         `json:"signed_agent,omitempty"`
	ActorID          string         `json:"actor_id,omitempty"`
	AIConfidence     int            `json:"ai_confidence"`
	ThinkPauses      int            `json:"think_pauses,omitempty"`
	TrapSeedEpoch    uint32         `json:"trap_seed_epoch,omitempty"`
	TacticalMode     string         `json:"tactical_mode,omitempty"`
	PoWSolved        int            `json:"pow_solved,omitempty"`
	ChallengeSeen    int            `json:"challenge_seen,omitempty"`
	HasHardSignal    bool           `json:"has_hard_signal,omitempty"`
	FromHubRing23    bool           `json:"from_hub_ring23,omitempty"`
	JourneyHops      int            `json:"journey_hops,omitempty"`
	StageMask        uint8          `json:"stage_mask,omitempty"`
	FrameworkFamily  string         `json:"framework_family,omitempty"`
	BanditArm        string         `json:"bandit_arm,omitempty"`
	BanditContextID  uint8          `json:"bandit_context_id,omitempty"`
	RatchetSalt16    uint16         `json:"ratchet_salt16,omitempty"`
	MirageActive     bool           `json:"mirage_active,omitempty"`
	AwareMask        uint8          `json:"aware_mask,omitempty"`
	RawPointsSum     int            `json:"raw_points_sum,omitempty"`
	DeceiveRemainSec int64          `json:"deceive_remain_sec,omitempty"`
	IsSharedIP       bool           `json:"is_shared_ip,omitempty"`
	DynamicSharedIP  bool           `json:"dynamic_shared_ip,omitempty"`
	HardIPLocked     bool           `json:"hard_ip_locked,omitempty"`
	HarnessFamily    string         `json:"harness_family,omitempty"`
	TriageStatus     string         `json:"triage_status,omitempty"`
}

func (s *Store) viewLocked(sess *Session, cfg *config.Config) SessionView {
	siteName := ""
	usdMTok, usdAgentHr := 0.0, 0.0
	if cfg != nil {
		siteName = cfg.SiteName
		usdMTok = cfg.Cost.USDPerMTok
		usdAgentHr = cfg.Cost.USDPerAgentHour
	}
	now := s.now()
	sh := s.shardForIP(sess.IP)
	dynShared := s.isDynamicSharedIPLocked(sh, sess.IP)
	isShared := s.isSharedIPLocked(sess.IP) || dynShared
	var remainSec int64
	if sess.DeceiveUntil.After(now) {
		remainSec = max(int64(0), int64(sess.DeceiveUntil.Sub(now).Seconds()))
	}
	fwFam := inferFrameworkFamilyLocked(sess)
	v := SessionView{
		ID: sess.ID, IP: s.showIP(sess.IP), UA: sess.UA, FirstSeen: sess.FirstSeen, LastSeen: sess.LastSeen,
		Score: int(math.Round(s.scoreLockedAt(sess, now))), Level: s.levelLockedAt(sess, now).String(),
		Signals: map[string]int{}, SignalPoints: map[string]int{},
		Requests: sess.Requests, DecoyRequests: sess.DecoyRequests,
		DecoyBytes: sess.DecoyBytes, HeldSec: float64(sess.HeldMs) / 1000,
		LoginTries: sess.LoginTries, LoggedIn: sess.LoggedIn, Escaped: sess.Escaped,
		Site: siteName, FP: sess.FP, FPFamily: sess.FPFamily, Pages: sess.Pages, Assets: sess.Assets,
		BotStatus: sess.BotStatus, Agent: sess.Agent,
		ActorID: sess.ActorID, AIConfidence: sess.AIConfidence, ThinkPauses: sess.ThinkPauses,
		TrapSeedEpoch: sess.trapEpoch, TacticalMode: TacticalModeName(sess.tacticalMode),
		PoWSolved: sess.PoWSolved, ChallengeSeen: sess.ChallengeSeen,
		HasHardSignal: sess.HasHardSignal, FromHubRing23: sess.FromHubRing23,
		JourneyHops: sess.journeyHopsInline, StageMask: sess.stageMaskInline,
		FrameworkFamily:  fwFam,
		HarnessFamily:    firstNonEmpty(sess.harnessFamily, fwFam),
		BanditContextID:  sess.banditCtx,
		RatchetSalt16:    sess.ratchetSalt16,
		MirageActive:     sess.mirageActive,
		AwareMask:        sess.awareMaskInline,
		DeceiveRemainSec: remainSec,
		IsSharedIP:       isShared,
		DynamicSharedIP:  dynShared,
		HardIPLocked:     s.isIPHardLocked(sh, sess.IP, now),
	}
	if sess.banditSelected {
		v.BanditArm = aidirector.ArmName(aidirector.ArmID(sess.banditArm))
	} else if sess.mirageActive {
		v.BanditArm = aidirector.ArmName(aidirector.ArmCausalMirage)
	}
	for k, n := range sess.Signals {
		v.Signals[k] = n
	}
	rawSum := 0
	for k, pts := range sess.SignalPoints {
		v.SignalPoints[k] = pts
		if pts > 0 {
			rawSum += pts
		}
	}
	v.RawPointsSum = rawSum
	for t := range sess.Tags {
		v.Tags = append(v.Tags, t)
	}
	sort.Strings(v.Tags)
	v.EstTokens = sess.DecoyBytes / 4
	v.EstTokenUSD = float64(v.EstTokens) / 1e6 * usdMTok
	v.EstTimeUSD = v.HeldSec / 3600 * usdAgentHr
	return v
}

func sortSessionViews(out []SessionView) {
	rank := func(lvl string) int {
		switch lvl {
		case "deceive":
			return 2
		case "challenge":
			return 1
		default:
			return 0
		}
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := rank(out[i].Level), rank(out[j].Level)
		if ri != rj {
			return ri > rj
		}
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].DecoyBytes != out[j].DecoyBytes {
			return out[i].DecoyBytes > out[j].DecoyBytes
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
}

// ThreatSessions lists only Deceive (and optionally Challenge) sessions across all 64 shards,
// sorted by highest threat priority without being evicted by Observe sessions (AB-3 EDL safe scan).
func (s *Store) ThreatSessions(includeChallenge bool, limit int) []SessionView {
	if s == nil {
		return nil
	}
	cfg := s.curCfg()
	now := s.now()
	var out []SessionView
	for i := 0; i < storeShardCount; i++ {
		sh := &s.shards[i]
		sh.mu.Lock()
		if len(sh.byKey) == 0 {
			sh.mu.Unlock()
			continue
		}
		var local []SessionView
		for _, sess := range sh.byKey {
			lv := s.levelLockedAt(sess, now)
			if lv == Deceive || (includeChallenge && lv == Challenge) {
				local = append(local, s.viewLocked(sess, cfg))
			}
		}
		sh.mu.Unlock()
		if limit > 0 && len(local) > limit {
			sortSessionViews(local)
			local = local[:limit]
		}
		out = append(out, local...)
	}
	sortSessionViews(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// Sessions lists sessions, most suspicious first, locking one shard at a time (never stalling all traffic).
func (s *Store) Sessions(limit int) []SessionView {
	cfg := s.curCfg()
	var out []SessionView
	if limit > 0 {
		out = make([]SessionView, 0, min(limit*4, 512))
	}
	for i := 0; i < storeShardCount; i++ {
		sh := &s.shards[i]
		sh.mu.Lock()
		n := len(sh.byKey)
		if n == 0 {
			sh.mu.Unlock()
			continue
		}
		local := make([]SessionView, 0, n)
		for _, sess := range sh.byKey {
			local = append(local, s.viewLocked(sess, cfg))
		}
		sh.mu.Unlock()
		if limit > 0 && len(local) > limit {
			sortSessionViews(local)
			local = local[:limit]
		}
		out = append(out, local...)
	}
	sortSessionViews(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// View returns one session for the dashboard.
func (s *Store) View(sess *Session) SessionView {
	if sess == nil {
		return SessionView{}
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return s.viewLocked(sess, s.curCfg())
}

// Events returns the most recent events, newest first.
func (s *Store) Events(limit int) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.recent)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]Event, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, s.recent[i])
	}
	return out
}

// Summary is the top-level overview exposed to the console and Prometheus exporter.
type Summary struct {
	Totals
	UptimeSec       float64                    `json:"uptime_sec"`
	Levels          map[string]int             `json:"levels"`
	EstTokens       int64                      `json:"est_tokens"`
	EstTokenUSD     float64                    `json:"est_token_usd"`
	EstTimeUSD      float64                    `json:"est_time_usd"`
	DefenderCPUSec  float64                    `json:"defender_cpu_sec"`
	DecoyGenCPUSec  float64                    `json:"decoy_gen_cpu_sec"`
	ProcessCPUSec   float64                    `json:"process_cpu_sec"`
	Goroutines      int                        `json:"goroutines"`
	HeapAllocBytes  uint64                     `json:"heap_alloc_bytes"`
	InspectLatency  LatencyStats               `json:"inspect_latency"`
	SidecarLatency  LatencyStats               `json:"sidecar_latency"`
	TimeSeries      []TrafficBucket            `json:"time_series"`
	DefenderUSD     float64                    `json:"defender_usd"`
	TimeAsymmetry   float64                    `json:"time_asymmetry"`
	HeldSec         float64                    `json:"held_sec"`
	TCPHeldSec      float64                    `json:"tcp_held_sec"`
	ActiveSessions  int                        `json:"active_sessions"`
	DroppedEvents   int64                      `json:"dropped_events"`
	Site            string                     `json:"site,omitempty"`
	Profile         string                     `json:"profile,omitempty"`
	Mode            string                     `json:"mode,omitempty"`
	Enforce         string                     `json:"enforce,omitempty"`
	BanditPosture   aidirector.PostureSnapshot `json:"bandit_posture"`
	FrameworkCounts map[string]int             `json:"framework_counts,omitempty"`
	KillChainScore  KillChainScorecardSummary  `json:"kill_chain_scorecard"`
	ZeroFPSafety    ZeroFPSafetySummary        `json:"zero_fp_safety"`
	AssumptionsNote string                     `json:"assumptions"`
}

// Summary computes the console headline metrics using lock-free atomic counters + per-shard scans.
func (s *Store) Summary() Summary {
	cfg := s.curCfg()
	now := s.now()
	startedNano := s.atomicStartedUnixNano.Load()
	started := s.totals.Started
	if startedNano > 0 {
		started = time.Unix(0, startedNano)
	}
	t := Totals{
		Started:        started,
		Requests:       s.atomicRequests.Load(),
		Proxied:        s.atomicProxied.Load(),
		Challenged:     s.atomicChallenged.Load(),
		DecoyRequests:  s.atomicDecoyRequests.Load(),
		DecoyBytes:     s.atomicDecoyBytes.Load(),
		HeldMs:         s.atomicHeldMs.Load(),
		GenNs:          s.atomicGenNs.Load(),
		Sessions:       s.atomicSessions.Load(),
		Trapped:        s.atomicTrapped.Load(),
		AIAgents:       s.atomicAIAgents.Load(),
		HoneytokenUses: s.atomicHoneytokenUses.Load(),
		Escapes:        s.atomicEscapes.Load(),
		TCPConns:       s.atomicTCPConns.Load(),
		TCPHeldMs:      s.atomicTCPHeldMs.Load(),
		Signals:        map[string]int{},
	}
	s.mu.Lock()
	for k, v := range s.totals.Signals {
		t.Signals[k] = v
	}
	s.mu.Unlock()

	var reqSum, proxiedSum, challengedSum, decoySum int64
	reqSum = s.atomicRequests.Load()
	proxiedSum = s.atomicProxied.Load()
	challengedSum = s.atomicChallenged.Load()
	decoySum = s.atomicDecoyRequests.Load()
	sum := Summary{
		Levels:          map[string]int{"observe": 0, "challenge": 0, "deceive": 0},
		BanditPosture:   s.BanditPosture(),
		FrameworkCounts: map[string]int{},
	}
	sum.UptimeSec = now.Sub(started).Seconds()
	var phaseHits [6]int64
	var phaseContained [6]int64
	var containedHops []int
	var totalContained, preExploitContained int64
	var dynCGNATIPs int
	var verifiedBrowserSessReqs int64
	var verifiedBotSessReqs int64
	var cgnatSessProtectedScan int64

	for i := 0; i < storeShardCount; i++ {
		sh := &s.shards[i]
		reqSum += sh.reqCount.Load()
		proxiedSum += sh.proxiedCount.Load()
		challengedSum += sh.challengedCount.Load()
		decoySum += sh.decoyCount.Load()
		sh.mu.Lock()
		for _, agg := range sh.ipAggs {
			if agg != nil && agg.dynamicShared {
				dynCGNATIPs++
			}
		}
		for _, sess := range sh.byKey {
			lv := s.levelLockedAt(sess, now)
			sum.Levels[lv.String()]++
			if now.Sub(sess.LastSeen) < 5*time.Minute {
				sum.ActiveSessions++
			}
			if fam := inferFrameworkFamilyLocked(sess); fam != "" {
				sum.FrameworkCounts[fam]++
			}
			if lv == Observe {
				if sess.Tags["good_bot"] || sess.Tags["signed_agent"] {
					verifiedBotSessReqs += sess.Requests
				} else if sess.browserVerifiedCounted || isHealthyBrowserSession(sess) {
					verifiedBrowserSessReqs += sess.Requests
				}
				if s.isEffectiveSharedIPLocked(sh, sess.IP) {
					cgnatSessProtectedScan++
				}
			}
			mask := sess.stageMaskInline
			if sess.DecoyRequests > 0 {
				mask |= 1 << (SwimlaneSink - 1)
			}
			isCont := lv >= Challenge || sess.DecoyRequests > 0
			if isCont {
				totalContained++
				if (mask&(1<<(SwimlaneExploit-1))) == 0 || (mask&0b000111) != 0 {
					preExploitContained++
				}
				hops := sess.journeyHopsInline
				if hops <= 0 {
					hops = 1
				}
				if len(containedHops) < 2048 {
					containedHops = append(containedHops, hops)
				}
			}
			for p := 0; p < 6; p++ {
				if (mask & (1 << uint(p))) != 0 {
					phaseHits[p]++
					if isCont {
						phaseContained[p]++
					}
				}
			}
		}
		sh.mu.Unlock()
	}
	t.Requests = reqSum
	t.Proxied = proxiedSum
	t.Challenged = challengedSum
	t.DecoyRequests = decoySum
	sum.Totals = t

	sum.HeldSec = float64(t.HeldMs) / 1000
	sum.TCPHeldSec = float64(t.TCPHeldMs) / 1000
	sum.EstTokens = t.DecoyBytes / 4
	if cfg != nil {
		sum.EstTokenUSD = float64(sum.EstTokens) / 1e6 * cfg.Cost.USDPerMTok
		sum.EstTimeUSD = (sum.HeldSec + sum.TCPHeldSec) / 3600 * cfg.Cost.USDPerAgentHour
		sum.Site, sum.Profile = cfg.SiteName, cfg.Profile
		sum.Mode, sum.Enforce = cfg.Mode, cfg.Scoring.Enforce
	}
	sum.DecoyGenCPUSec = float64(t.GenNs) / 1e9
	inspectNs := s.atomicInspectNs.Load()
	sum.DefenderCPUSec = float64(t.GenNs+inspectNs) / 1e9
	sum.ProcessCPUSec = processCPUSeconds()
	sum.Goroutines, sum.HeapAllocBytes = readRuntimeHealth()
	if s.InspectLatency != nil {
		sum.InspectLatency = s.InspectLatency.WindowSnapshot(now)
	}
	if s.SidecarLatency != nil {
		sum.SidecarLatency = s.SidecarLatency.WindowSnapshot(now)
	}
	sum.TimeSeries = s.series.Snapshot(now, 20)
	if cfg != nil {
		sum.DefenderUSD = sum.DefenderCPUSec / 3600 * cfg.Cost.USDPerCPUHour
	}
	totalHeld := sum.HeldSec + sum.TCPHeldSec
	if totalHeld > 0 && sum.DefenderCPUSec > 0 {
		denom := sum.DefenderCPUSec
		if denom < 0.001 {
			denom = 0.001
		}
		sum.TimeAsymmetry = totalHeld / denom
	}
	sum.KillChainScore = s.buildKillChainScorecard(t, phaseHits, phaseContained, totalContained, preExploitContained, containedHops)
	failOpenBudget := 10.0
	if cfg != nil && cfg.Sidecar.TimeoutMs > 0 {
		failOpenBudget = float64(cfg.Sidecar.TimeoutMs)
	}
	healthyPassed := max(s.atomicHealthyBrowsersPassed.Load(), verifiedBrowserSessReqs)
	botsPassed := max(s.atomicVerifiedBotsPassed.Load(), verifiedBotSessReqs)
	cgnatProtected := max(s.atomicCGNATProtectedSessions.Load(), cgnatSessProtectedScan)
	sum.ZeroFPSafety = ZeroFPSafetySummary{
		HealthyBrowsersPassed:  healthyPassed,
		DynamicCGNATIPs:        dynCGNATIPs,
		CGNATProtectedSessions: cgnatProtected,
		VerifiedBotsPassed:     botsPassed,
		SignedWebhooksPassed:   s.atomicSignedWebhooksPassed.Load(),
		SafeRouteMatches:       s.atomicSafeRouteMatches.Load(),
		FramingAttemptsBlocked: s.atomicFramingAttemptsBlocked.Load(),
		EDLCircuitOpen:         s.IsEDLCircuitOpen(),
		SidecarP99Ms:           sum.SidecarLatency.P99Ms,
		FailOpenBudgetMs:       failOpenBudget,
	}
	sum.DroppedEvents = s.dropped.Load()
	sum.AssumptionsNote = "Token and time costs are estimates from configured unit prices, not the attacker's real bill."
	return sum
}

var phaseMITREIDs = [6]string{"T1595", "T1592.004", "T1592", "T1190", "T1565", "T1078"}

func (s *Store) buildKillChainScorecard(t Totals, phaseHits, phaseContained [6]int64, totalContained, preExploitContained int64, containedHops []int) KillChainScorecardSummary {
	var kc KillChainScorecardSummary
	var phaseSigs [6]map[string]int
	for i := 0; i < 6; i++ {
		phaseSigs[i] = map[string]int{}
	}
	shielded := map[string]int64{}
	for sig, cnt := range t.Signals {
		if cnt <= 0 {
			continue
		}
		st := classifySignalSwimlane(sig, "")
		if st >= 1 && st <= 6 {
			phaseSigs[st-1][sig] += cnt
			if int64(cnt) > phaseHits[st-1] && phaseHits[st-1] == 0 {
				phaseHits[st-1] = int64(cnt)
			}
		}
		switch {
		case sig == "payload_sqli" || sig == "differential_probe_triplet":
			shielded["sqli"] += int64(cnt)
		case sig == "payload_xss":
			shielded["xss"] += int64(cnt)
		case sig == "payload_ssrf" || sig == "oast_ssrf_probe" || sig == "oob_callback_probe":
			shielded["ssrf_oast"] += int64(cnt)
		case sig == "payload_cmd_injection" || sig == "payload_rce" || sig == "payload_stack_cve" || sig == "payload_php_exploit" || sig == "payload_log4shell":
			shielded["rce_cve"] += int64(cnt)
		case sig == "payload_traversal" || sig == "payload_lfi":
			shielded["traversal_lfi"] += int64(cnt)
		case sig == "payload_ssti" || sig == "payload_xxe":
			shielded["ssti_xxe"] += int64(cnt)
		case sig == "jwt_tamper" || sig == "jwks_kid_pivot" || sig == "login_burst":
			shielded["auth_jwt"] += int64(cnt)
		case sig == "bola_id_enum" || sig == "bola_principal_diff" || sig == "cross_role_bola_probe":
			shielded["bola_idor"] += int64(cnt)
		case strings.HasPrefix(sig, "graphql_") || strings.HasPrefix(sig, "mcp_") || sig == "schema_fuzz_cadence":
			shielded["graphql_mcp"] += int64(cnt)
		case sig == "honeytoken_used" || sig == "protocol_canary" || sig == "cursor_lease_pivot" || sig == "ai_canary" || sig == "spec_canary_hit":
			shielded["canary_honeytoken"] += int64(cnt)
		}
	}
	if t.DecoyRequests > phaseHits[SwimlaneSink-1] {
		phaseHits[SwimlaneSink-1] = t.DecoyRequests
		phaseContained[SwimlaneSink-1] = t.DecoyRequests
	}
	for i := 0; i < 6; i++ {
		hits := phaseHits[i]
		cont := min(hits, phaseContained[i])
		rate := 0.0
		if hits > 0 {
			rate = math.Round((float64(cont)/float64(hits))*1000) / 1000
		}
		kc.Phases[i] = KillChainPhaseMetric{
			Phase:      uint8(i + 1),
			Key:        swimlaneKeys[i],
			MITREID:    phaseMITREIDs[i],
			Hits:       hits,
			Contained:  cont,
			CatchRate:  rate,
			TopSignals: topSignalKeys(phaseSigs[i], 3),
		}
	}
	if totalContained > 0 {
		kc.PreExploitContainmentPct = math.Round((float64(preExploitContained)*1000)/float64(totalContained)) / 10
	}
	if len(containedHops) > 0 {
		sort.Ints(containedHops)
		mid := len(containedHops) / 2
		if len(containedHops)%2 == 1 {
			kc.MedianHopsToContain = float64(containedHops[mid])
		} else {
			kc.MedianHopsToContain = float64(containedHops[mid-1]+containedHops[mid]) / 2.0
		}
	}
	kc.OriginEscapes = t.Escapes
	kc.HostileAbsorbedOffOrigin = t.DecoyRequests + t.Challenged
	for _, a := range s.SnapshotActors() {
		if len(a.IPs) >= 2 {
			kc.RelayCampaigns++
			kc.RelayJoinedIPs += len(a.IPs)
		}
	}
	if len(shielded) > 0 {
		kc.ShieldedClasses = shielded
	}
	return kc
}

// GC drops expired sessions, IP aggregates, trap caches, stale behavior/actors, dynamic allowlists, and aged rotated logs.
func (s *Store) GC() int {
	now := s.now()
	n := 0
	for i := 0; i < storeShardCount; i++ {
		sh := &s.shards[i]
		sh.mu.Lock()
		for _, sess := range sh.byKey {
			idle := now.Sub(sess.LastSeen)
			clean := idle > 30*time.Minute && len(sess.Signals) == 0 && len(sess.Tags) == 0
			if (clean || idle > 24*time.Hour) && now.After(sess.DeceiveUntil) {
				s.removeSessionLocked(sh, sess)
				n++
			}
		}
		for ip, until := range sh.ipTrapped {
			if now.After(until) {
				delete(sh.ipTrapped, ip)
			}
		}
		for ip, until := range sh.ipTrappedHard {
			if now.After(until) {
				delete(sh.ipTrappedHard, ip)
			}
		}
		sh.pruneEnterpriseLocked(now)
		for ip, agg := range sh.ipAggs {
			if now.Sub(agg.lastSeen) > 24*time.Hour {
				delete(sh.ipAggs, ip)
			}
		}
		sh.mu.Unlock()
	}

	s.fastMu.Lock()
	for ip, until := range s.fastTrapped {
		if !now.Before(until) {
			delete(s.fastTrapped, ip)
		}
	}
	s.fastMu.Unlock()

	if s.hasDynShared.Load() {
		s.dynSharedMu.Lock()
		for ip, seenAt := range s.dynShared {
			if now.Sub(seenAt) > 24*time.Hour {
				delete(s.dynShared, ip)
			}
		}
		stillHas := len(s.dynShared) > 0
		s.dynSharedMu.Unlock()
		s.hasDynShared.Store(stillHas)
	}

	s.mu.Lock()
	for k, w := range s.ipUAs {
		if now.Sub(w.start) > uaWindowDur {
			delete(s.ipUAs, k)
		}
	}
	s.pruneEnterpriseStateLocked(now)
	for k, e := range s.dynAllow {
		if now.After(e.Until) {
			delete(s.dynAllow, k)
		}
	}
	s.hasDynAllow.Store(len(s.dynAllow) > 0)
	s.mu.Unlock()

	if rep := s.getRep(); rep != nil {
		rep.Prune(now)
	}
	s.PruneOldLogs()
	return n
}
