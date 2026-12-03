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
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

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
)

// Session is one client: an IP plus a normalized user agent.
type Session struct {
	ID        string
	key       string
	lruElem   *list.Element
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
	DecoyRequests   int64
	uaCounted       bool
	uaCountedAtomic atomic.Bool
	DecoyBytes      int64
	HeldMs        int64
	GenNs         int64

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
	aiTimes         []time.Time
	aiReturnHome    int
	aiReverseProbes int
	aiSameURLSwitch int
	sawBait         bool

	FP           string // JA4 TLS fingerprint, when known
	FPFamily     string // client family derived from handshake or JA4 DB
	fpSnap       atomic.Pointer[[2]string]
	Pages        int    // HTML pages read from the real site
	Assets       int    // styles, scripts, images, fonts fetched
	assetsAtomic atomic.Int32
	SensorOK     bool   // browser sensor reported back
	BotStatus    string // good bot verification: verified, spoofed, ""
	Agent        string // verified signed agent (Web Bot Auth), if any
}

type ipAgg struct {
	rateStart      time.Time
	rateCount      int
	rateFlagged    time.Time
	nfStart        time.Time
	nfCount        int
	nfFlagged      time.Time
	guessStart     time.Time
	guesses        map[string]struct{}
	escapes        int
	escapeStart    time.Time
	penalty        float64
	penaltyUntil   time.Time
	uaRotFlagged   time.Time
	sessionCount   int
	uaFloodFlagged bool
	slowStart      time.Time
	slowPaths      map[string]struct{}
	slowFlagged    time.Time
	lastSeen       time.Time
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

// Store keeps bounded LRU sessions in memory and appends events to a rotating JSONL file.
type Store struct {
	cfg       *config.Config
	cfgAtomic atomic.Pointer[config.Config]

	mu            sync.Mutex
	muAcqs        atomic.Uint64
	byKey         map[string]*Session
	byID          map[string]*Session
	byIP          map[string]map[string]*Session
	lru           *list.List
	ipTrapped     map[string]time.Time
	ipTrappedHard map[string]time.Time
	ipAggs        map[string]*ipAgg
	dynAllow      map[string]*AllowEntry
	hasDynAllow   atomic.Bool
	recent        []Event
	totals        Totals

	// Fast read-mostly cache for O(1) lock-free-contended trapped-IP checks under high concurrency (F02).
	fastMu      sync.RWMutex
	fastTrapped map[string]time.Time
	maxIPs      atomic.Int64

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

	rep        *Reputation
	stateSync  StateSync
	sharedIPFn func(string) bool
	ipUAs      map[string]*uaWindow

	sinkMu sync.RWMutex
	sinks  []EventSink

	subMu sync.RWMutex
	subs  map[chan Event]struct{}

	unknownHosts   [256]uint64
	unknownHostIdx uint8

	enterpriseCoreState

	now func() time.Time
}

type logReq struct {
	ev    Event
	flush chan struct{}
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

// NewStore opens the event log under cfg.DataDir.
func NewStore(cfg *config.Config) (*Store, error) {
	s := &Store{
		cfg:           cfg,
		logDir:        cfg.DataDir,
		byKey:         map[string]*Session{},
		byID:          map[string]*Session{},
		byIP:          map[string]map[string]*Session{},
		lru:           list.New(),
		ipTrapped:     map[string]time.Time{},
		ipTrappedHard: map[string]time.Time{},
		fastTrapped:   map[string]time.Time{},
		ipAggs:        map[string]*ipAgg{},
		dynAllow:      map[string]*AllowEntry{},
		ipUAs:         map[string]*uaWindow{},
		subs:          map[chan Event]struct{}{},
		now:           time.Now,
	}
	s.initEnterpriseCore(cfg.Secret)
	s.cfgAtomic.Store(cfg)
	s.maxIPs.Store(int64(s.maxIPsLocked()))
	if len(cfg.SharedIPCIDRs) > 0 {
		var nets []*net.IPNet
		for _, raw := range cfg.SharedIPCIDRs {
			if _, n, err := net.ParseCIDR(strings.TrimSpace(raw)); err == nil && n != nil {
				nets = append(nets, n)
			}
		}
		if len(nets) > 0 {
			s.sharedIPFn = func(ip string) bool {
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
		}
	}
	s.totals.Started = time.Now()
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
	s.mu.Lock()
	s.stateSync = syncBackend
	s.mu.Unlock()
}

// SetSharedIPChecker attaches a predicate identifying shared CGNAT/NAT IPs (AP-05).
func (s *Store) SetSharedIPChecker(fn func(string) bool) {
	s.mu.Lock()
	s.sharedIPFn = fn
	s.mu.Unlock()
}

func (s *Store) isSharedIPLocked(ip string) bool {
	return s.sharedIPFn != nil && ip != "" && s.sharedIPFn(ip)
}

// MarkSawBait records that sess observed injected bait or discovery lures (C1 reverse-trap telemetry).
func (s *Store) MarkSawBait(sess *Session) {
	if sess == nil {
		return
	}
	s.mu.Lock()
	sess.sawBait = true
	s.mu.Unlock()
}

// SawBait reports whether sess previously observed bait.
func (s *Store) SawBait(sess *Session) bool {
	if sess == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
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
	if s.cfg == nil || s.cfg.Secret == "" {
		return newRandomID()
	}
	mac := hmac.New(sha256.New, []byte(s.cfg.Secret))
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
	if s.cfg != nil && s.cfg.Storage.MaxSessions > 0 {
		return s.cfg.Storage.MaxSessions
	}
	return 200000
}

func (s *Store) maxIPsLocked() int {
	if s.cfg != nil && s.cfg.Storage.MaxIPs > 0 {
		return s.cfg.Storage.MaxIPs
	}
	return 200000
}

func (s *Store) maxSessionsPerIPLocked() int {
	if s.cfg != nil && s.cfg.Storage.MaxSessionsPerIP > 0 {
		return s.cfg.Storage.MaxSessionsPerIP
	}
	return 16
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
		"oast_ssrf_probe", "jwt_tamper", "sanctioned_token_untrusted_ip":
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

func (s *Store) addSessionLocked(sess *Session) {
	sess.lruElem = s.lru.PushFront(sess)
	s.byKey[sess.key] = sess
	s.byID[sess.ID] = sess
	if s.byIP == nil {
		s.byIP = map[string]map[string]*Session{}
	}
	m := s.byIP[sess.IP]
	if m == nil {
		m = map[string]*Session{}
		s.byIP[sess.IP] = m
	}
	m[sess.ID] = sess
}

func (s *Store) removeSessionLocked(sess *Session) {
	if sess.lruElem != nil {
		s.lru.Remove(sess.lruElem)
		sess.lruElem = nil
	}
	delete(s.byKey, sess.key)
	delete(s.byID, sess.ID)
	if m := s.byIP[sess.IP]; m != nil {
		delete(m, sess.ID)
		if len(m) == 0 {
			delete(s.byIP, sess.IP)
		}
	}
	if agg := s.ipAggs[sess.IP]; agg != nil && agg.sessionCount > 0 {
		agg.sessionCount--
	}
}

func (s *Store) evictOldestLocked() {
	maxS := s.maxSessionsLocked()
	for len(s.byKey) >= maxS {
		back := s.lru.Back()
		if back == nil {
			break
		}
		old := back.Value.(*Session)
		s.removeSessionLocked(old)
	}
}

func (s *Store) getIPAggLocked(ip string, now time.Time) *ipAgg {
	agg := s.ipAggs[ip]
	if agg != nil {
		agg.lastSeen = now
		return agg
	}
	maxIPs := s.maxIPsLocked()
	if len(s.ipAggs) >= maxIPs {
		// Evict expired or stale entries in a bounded batch.
		evicted := 0
		for k, v := range s.ipAggs {
			if now.Sub(v.lastSeen) > 5*time.Minute || evicted < 64 {
				delete(s.ipAggs, k)
				evicted++
				if evicted >= 256 {
					break
				}
			}
		}
	}
	agg = &ipAgg{lastSeen: now, escapeStart: now}
	s.ipAggs[ip] = agg
	return agg
}

// Get returns the bounded LRU session for this client, creating it on first sight.
// F15 fix: caps distinct sessions per IP (max_sessions_per_ip, default 16) and coalesces
// UA floods into one IP-level session so RSS stays bounded even under 230k+ random-UA attacks.
func (s *Store) Get(ip, ua string) *Session {
	cleanUA := truncateUTF8(ua, maxUALen)
	key := ip + "|" + uaHash(cleanUA)
	now := s.now()
	s.mu.Lock()
	s.muAcqs.Add(1)
	defer s.mu.Unlock()
	sess := s.byKey[key]
	if sess == nil {
		agg := s.getIPAggLocked(ip, now)
		shared := s.isSharedIPLocked(ip)
		coalesced := false
		if !shared && agg.sessionCount >= s.maxSessionsPerIPLocked() {
			key = ip + "|*"
			if existing := s.byKey[key]; existing != nil {
				sess = existing
				if sess.lruElem != nil {
					s.lru.MoveToFront(sess.lruElem)
				}
				sess.LastSeen = now
				sess.Requests++
				s.totals.Requests++
				return sess
			}
			coalesced = true
		}
		s.evictOldestLocked()
		id := s.deterministicID(key)
		for existing := s.byID[id]; existing != nil && existing.key != key; existing = s.byID[id] {
			id = newRandomID()
		}
		sess = &Session{
			ID: id, key: key, IP: ip, UA: cleanUA, FirstSeen: now, scoreAt: now,
			Tags: map[string]bool{}, Signals: map[string]int{}, SignalPoints: map[string]int{},
		}
		s.addSessionLocked(sess)
		agg.sessionCount++
		s.totals.Sessions++

		if coalesced && !agg.uaFloodFlagged {
			agg.uaFloodFlagged = true
			s.signalLocked(sess, "ua_flood", 45, "", "exceeded per-IP distinct User-Agent session cap")
		}

		// F17 fix + AP-05 Shared-IP Guard: when an IP is locally hard-trapped on a dedicated IP,
		// place every new UA from that IP into the same virtual world. Shared CGNAT/NAT IPs never
		// inherit IP-level traps across sessions so co-located benign users stay safe.
		if !s.isSharedIPLocked(ip) {
			hardUntil, hardOK := s.ipTrappedHard[ip]
			if hardOK && now.Before(hardUntil) && (s.cfg == nil || s.cfg.Scoring.UnifiedIPDeceive()) {
				sess.DeceiveUntil = hardUntil
				sess.HasHardSignal = true
				if sess.TrappedAt.IsZero() {
					s.totals.Trapped++
					sess.TrappedAt = now
				}
				if s.cfg != nil && s.cfg.Scoring.IPInheritScore > 0 {
					sess.score = float64(s.cfg.Scoring.DeceiveAt)
					sess.Signals["ip_reputation"]++
					sess.SignalPoints["ip_reputation"] += s.cfg.Scoring.IPInheritScore
					s.totals.Signals["ip_reputation"]++
				}
			} else {
				until, ok := s.ipTrapped[ip]
				fromExternal := ok && !hardOK
				if (!ok || !now.Before(until)) && s.rep != nil {
					if u, rok := s.rep.Until(ip); rok && now.Before(u) {
						until, ok, fromExternal = u, true, true
					}
				}
				if (!ok || !now.Before(until)) && s.stateSync != nil {
					if u, sok := s.stateSync.CheckIP(ip); sok && now.Before(u) {
						until, ok, fromExternal = u, true, true
					}
				}
				if ok && now.Before(until) {
					if fromExternal {
						sess.FromHubRing23 = true
					}
					if s.cfg != nil && s.cfg.Scoring.IPInheritScore > 0 {
						sess.score = float64(s.cfg.Scoring.IPInheritScore)
						sess.Signals["ip_reputation"]++
						sess.SignalPoints["ip_reputation"] += s.cfg.Scoring.IPInheritScore
						s.totals.Signals["ip_reputation"]++
						s.emitLocked(sess, Event{Type: "signal", Signal: "ip_reputation", Points: s.cfg.Scoring.IPInheritScore,
							Detail: "another session from this address is in the virtual world"})
					}
				}
			}
		}
	} else if sess.lruElem != nil {
		s.lru.MoveToFront(sess.lruElem)
	}
	sess.LastSeen = now
	sess.Requests++
	s.totals.Requests++
	return sess
}

// ByID finds a session by id (used for honeytoken attribution).
func (s *Store) ByID(id string) *Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byID[id]
}

func (s *Store) scoreLockedAt(sess *Session, now time.Time) float64 {
	hl := float64(s.cfg.Scoring.HalfLifeMin)
	if hl > 0 && sess.score > 0 {
		dt := now.Sub(sess.scoreAt).Minutes()
		if dt > 0 {
			sess.score *= math.Pow(0.5, dt/hl)
		}
	}
	sess.scoreAt = now
	total := sess.score
	if !sess.Escaped && !s.isSharedIPLocked(sess.IP) {
		if agg := s.ipAggs[sess.IP]; agg != nil && agg.penalty > 0 && now.Before(agg.penaltyUntil) {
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
	switch {
	case sc >= float64(s.cfg.Scoring.DeceiveAt):
		return Deceive
	case sc >= float64(s.cfg.Scoring.ChallengeAt):
		return Challenge
	}
	return Observe
}

func (s *Store) levelLocked(sess *Session) Level {
	return s.levelLockedAt(sess, s.now())
}

// Level returns the current escalation level of the session.
func (s *Store) Level(sess *Session) Level {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.levelLocked(sess)
}

// Score returns the current (decayed) score.
func (s *Store) Score(sess *Session) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return int(math.Round(s.scoreLocked(sess)))
}

// SignalIP applies an IP-level abuse penalty shared across all rotating-UA
// sessions from sess.IP in O(1) time (defeats multi-UA evasion while keeping
// single-session and NAT false positives at zero).
func (s *Store) SignalIP(sess *Session, name string, points int, path, detail string) Level {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.isSharedIPLocked(sess.IP) {
		return s.levelLockedAt(sess, now)
	}
	agg := s.getIPAggLocked(sess.IP, now)
	if name == "ua_rotation" {
		if !agg.uaRotFlagged.IsZero() && now.Sub(agg.uaRotFlagged) < 2*time.Minute {
			return s.levelLockedAt(sess, now)
		}
		agg.uaRotFlagged = now
	}
	before := s.levelLockedAt(sess, now)
	if now.After(agg.penaltyUntil) {
		agg.penalty = 0
	}
	agg.penalty += float64(points)
	capPen := float64(s.cfg.Scoring.DeceiveAt + 20)
	if agg.penalty > capPen {
		agg.penalty = capPen
	}
	agg.penaltyUntil = now.Add(5 * time.Minute)
	sess.Signals[name]++
	if sess.SignalPoints == nil {
		sess.SignalPoints = map[string]int{}
	}
	sess.SignalPoints[name] += points
	s.totals.Signals[name]++
	after := s.levelLockedAt(sess, now)
	if after == Deceive && !now.Before(sess.DeceiveUntil) {
		ttl := time.Duration(s.cfg.Scoring.DeceiveTTLMin) * time.Minute
		sess.DeceiveUntil = now.Add(ttl)
		s.markIPLocked(sess.IP, sess.DeceiveUntil)
	}
	s.emitLocked(sess, Event{Type: "signal", Signal: name, Points: points, Path: path, Detail: detail})
	if after > before {
		s.emitLocked(sess, Event{Type: "escalate", Path: path, Detail: before.String() + " -> " + after.String()})
	}
	return after
}

// Signal adds points for one observation and returns the level afterwards.
func (s *Store) Signal(sess *Session, name string, points int, path, detail string) Level {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.signalLocked(sess, name, points, path, detail)
}

// EmitForensicSignal adds points (or Once) and attaches sanitized PoC/OAST forensic digests to Event.
func (s *Store) EmitForensicSignal(sess *Session, name string, points int, once bool, path, detail, exploitClass, oastDomain, pocSHA256 string) Level {
	s.mu.Lock()
	s.muAcqs.Add(1)
	defer s.mu.Unlock()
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
	s.mu.Lock()
	s.muAcqs.Add(1)
	defer s.mu.Unlock()
	if once && sess.Signals[name] > 0 {
		return
	}
	sess.Signals[name]++
	s.totals.Signals[name]++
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
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; i < len(s.unknownHosts); i++ {
		if s.unknownHosts[i] == h {
			return false
		}
	}
	s.unknownHosts[s.unknownHostIdx] = h
	s.unknownHostIdx++
	s.totals.Signals["unknown_host_seen"]++
	if sess != nil {
		sess.Signals["unknown_host_seen"]++
		s.emitLocked(sess, Event{
			Type:   "signal",
			Signal: "unknown_host_seen",
			Points: 0,
			Path:   path,
			Detail: "unconfigured Host routed via first_site: " + truncateUTF8(normHost, 128),
		})
	}
	return true
}

func (s *Store) signalLocked(sess *Session, name string, points int, path, detail string) Level {
	return s.signalLockedForensic(sess, name, points, path, detail, "", "", "")
}

func (s *Store) signalLockedForensic(sess *Session, name string, points int, path, detail, exploitClass, oastDomain, pocSHA256 string) Level {
	if name == "swarm_campaign" && points > 30 {
		points = 30
	}
	if name == "swarm_campaign" && s.cfg != nil && s.cfg.Scoring.DeceiveAt > 1 && points >= s.cfg.Scoring.DeceiveAt {
		points = s.cfg.Scoring.DeceiveAt - 1
	}
	now := s.now()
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
	s.totals.Signals[name]++
	if IsHardSignal(name) {
		sess.HasHardSignal = true
	}
	after := s.levelLockedAt(sess, now)
	if after == Deceive && !now.Before(sess.DeceiveUntil) {
		sess.DeceiveUntil = now.Add(time.Duration(s.cfg.Scoring.DeceiveTTLMin) * time.Minute)
	}
	if after == Deceive && sess.HasHardSignal {
		s.markIPHardLocked(sess.IP, sess.DeceiveUntil)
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
				s.totals.Trapped++
			}
			sess.TrappedAt = now
			s.markIPLocked(sess.IP, sess.DeceiveUntil)
		}
		s.emitLocked(sess, Event{Type: "level", Path: path, Detail: before.String() + " -> " + after.String()})
	}
	return after
}

func (s *Store) markIPHardLocked(ip string, until time.Time) {
	if ip == "" || s.isSharedIPLocked(ip) {
		return
	}
	now := s.now()
	cur, ok := s.ipTrappedHard[ip]
	advanced := !ok || until.After(cur)
	if !ok && len(s.ipTrappedHard) >= s.maxIPsLocked() {
		evictTimeMapBatch(s.ipTrappedHard, s.maxIPsLocked(), now)
	}
	if advanced {
		s.ipTrappedHard[ip] = until
		s.setFastTrapped(ip, until)
	}
	// F17: immediately unify any other active session from the same IP into Deceive (O(sessions_for_IP)).
	if s.cfg == nil || s.cfg.Scoring.UnifiedIPDeceive() {
		for _, other := range s.byIP[ip] {
			if until.After(other.DeceiveUntil) {
				other.DeceiveUntil = until
				other.HasHardSignal = true
				if other.TrappedAt.IsZero() {
					s.totals.Trapped++
					other.TrappedAt = now
				}
			}
		}
	}
}

func (s *Store) markIPLocked(ip string, until time.Time) {
	if ip == "" || s.isSharedIPLocked(ip) {
		return
	}
	now := s.now()
	if _, exists := s.ipTrapped[ip]; !exists && len(s.ipTrapped) >= s.maxIPsLocked() {
		evictTimeMapBatch(s.ipTrapped, s.maxIPsLocked(), now)
	}
	if cur, ok := s.ipTrapped[ip]; !ok || until.After(cur) {
		s.ipTrapped[ip] = until
	}
	if s.rep != nil {
		s.rep.Mark(ip, until)
	}
	if s.stateSync != nil {
		s.stateSync.MarkIP(ip, until)
	}
}

// Once is Signal, but only the first time positive points are scored for this signal on a session (A1-P0-3).
func (s *Store) Once(sess *Session, name string, points int, path, detail string) Level {
	s.mu.Lock()
	s.muAcqs.Add(1)
	defer s.mu.Unlock()
	if (points > 0 && sess.SignalPoints[name] > 0) || (points <= 0 && sess.Signals[name] > 0) {
		return s.levelLocked(sess)
	}
	return s.signalLocked(sess, name, points, path, detail)
}

// Tag marks a session (ai_agent, scanner, ai_crawler ...). It reports whether the tag is new.
func (s *Store) Tag(sess *Session, tag string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tagLocked(sess, tag)
}

func (s *Store) tagLocked(sess *Session, tag string) bool {
	if tag == "" || sess.Tags[tag] {
		return false
	}
	sess.Tags[tag] = true
	switch tag {
	case "ai_agent":
		s.totals.AIAgents++
	}
	return true
}

// HasTag reports whether the session carries the tag.
func (s *Store) HasTag(sess *Session, tag string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sess.Tags[tag]
}

// Rate counts one request (both per-session and aggregated per-IP to defeat UA rotation)
// and reports whether the rate threshold was just crossed.
func (s *Store) Rate(sess *Session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rateLocked(sess, s.now())
}

func (s *Store) rateLocked(sess *Session, now time.Time) bool {
	win := time.Duration(s.cfg.Scoring.RateWindowSec) * time.Second
	if win <= 0 || s.cfg.Scoring.RateLimit <= 0 {
		return false
	}
	triggered := false
	if now.Sub(sess.rateStart) > win {
		sess.rateStart, sess.rateCount = now, 0
	}
	sess.rateCount++
	if sess.rateCount > s.cfg.Scoring.RateLimit && now.Sub(sess.rateFlagged) > win {
		sess.rateFlagged = now
		triggered = true
	}

	// P0-15 fix + AP-05 Shared-IP Guard: IP-level aggregate rate counter defeats 8-UA rotation
	// from one dedicated IP without penalizing co-located benign users behind SharedIPCIDRs.
	if !s.isSharedIPLocked(sess.IP) {
		mult := s.cfg.Detection.IPRateMultiplier
		if mult < 1 {
			mult = 2
		}
		ipLimit := s.cfg.Scoring.RateLimit * mult
		agg := s.getIPAggLocked(sess.IP, now)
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
	Path               string
	Accept             string
	UA                 string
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
// rate limiting, and escalation level evaluation under a single Store.mu lock.
func (s *Store) CollectBatch(sess *Session, p CollectBatchParams) CollectBatchResult {
	if sess == nil {
		return CollectBatchResult{Level: Observe}
	}
	s.mu.Lock()
	s.muAcqs.Add(1)
	defer s.mu.Unlock()
	now := s.now()

	if p.RecordAsset {
		sess.Assets++
		sess.assetsAtomic.Store(int32(sess.Assets))
	}
	if p.GoodBot {
		s.tagLocked(sess, "good_bot")
	}
	for i := 0; i < p.TagCount; i++ {
		s.tagLocked(sess, p.Tags[i])
	}

	if !p.SkipDetect {
		for i := 0; i < p.SignalCount; i++ {
			sig := p.Signals[i]
			if sig.MonitorOnly && !IsHardSignal(sig.Name) {
				if !sig.Once || sess.Signals[sig.Name] == 0 {
					sess.Signals[sig.Name]++
					s.totals.Signals[sig.Name]++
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
			if sig.MonitorOnly && IsHardSignal(sig.Name) {
				// Hard exploit payloads (e.g. SQLi/RCE/OAST/JWT tamper not in SkipPayloadClasses) record in Signals
				// with 0 score bleed onto CMS editor sessions unless oast_ssrf_probe.
				if sig.Name != "oast_ssrf_probe" {
					if !sig.Once || sess.Signals[sig.Name] == 0 {
						sess.Signals[sig.Name]++
						s.totals.Signals[sig.Name]++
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
		IsSharedIP:    s.isSharedIPLocked(sess.IP),
		HasAIAgentTag: sess.Tags["ai_agent"],
	}
}

// LoginGuess records one password attempt (keyed hash only; raw password is never stored)
// across both session and IP aggregate windows.
func (s *Store) LoginGuess(sess *Session, hash string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	limit := s.cfg.Scoring.LoginBurst
	if limit <= 0 {
		return false
	}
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

	// IP-level password-spray detection across rotating UAs (skipped on SharedIPCIDRs).
	if !s.isSharedIPLocked(sess.IP) {
		agg := s.getIPAggLocked(sess.IP, now)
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
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	triggered := false
	if now.Sub(sess.nfStart) > time.Minute {
		sess.nfStart, sess.nfCount = now, 0
	}
	sess.nfCount++
	sess.nfTotal++
	if s.cfg.Scoring.NotFoundBurst > 0 && sess.nfCount == s.cfg.Scoring.NotFoundBurst {
		triggered = true
	}

	var slow bool
	if !s.isSharedIPLocked(sess.IP) {
		agg := s.getIPAggLocked(sess.IP, now)
		if s.cfg.Scoring.NotFoundBurst > 0 {
			if now.Sub(agg.nfStart) > time.Minute {
				agg.nfStart, agg.nfCount = now, 0
			}
			agg.nfCount++
			if agg.nfCount >= s.cfg.Scoring.NotFoundBurst*2 && now.Sub(agg.nfFlagged) > time.Minute {
				agg.nfFlagged = now
				// Rotating-UA 404 scan from one IP: elevate shared IP penalty for 5m.
				if sess.nfCount < s.cfg.Scoring.NotFoundBurst {
					if now.After(agg.penaltyUntil) {
						agg.penalty = 0
					}
					agg.penalty += 30
					agg.penaltyUntil = now.Add(5 * time.Minute)
				}
				triggered = true
			}
		}
		if s.observeEnterpriseEnum(sess, agg, path, now) {
			slow = true
		}
	}
	return triggered, slow
}

// Decoy records one answer served from the virtual world.
func (s *Store) Decoy(sess *Session, bytes int64, held, gen time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess.DecoyRequests++
	sess.DecoyBytes += bytes
	sess.HeldMs += held.Milliseconds()
	sess.GenNs += gen.Nanoseconds()
	s.totals.DecoyRequests++
	s.totals.DecoyBytes += bytes
	s.totals.HeldMs += held.Milliseconds()
	s.totals.GenNs += gen.Nanoseconds()
}

// Count bumps a named total.
func (s *Store) Count(what string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch what {
	case "proxied":
		s.totals.Proxied++
	case "challenged":
		s.totals.Challenged++
	case "honeytoken":
		s.totals.HoneytokenUses++
	}
}

// TCP records a finished TCP decoy connection.
func (s *Store) TCP(kind, ip string, held time.Duration, detail string) {
	s.mu.Lock()
	s.totals.TCPConns++
	s.totals.TCPHeldMs += held.Milliseconds()
	s.totals.Signals["tcp_"+kind]++
	ev := Event{Time: s.now(), Type: "tcp", Signal: kind, IP: s.showIP(ip), Detail: detail, Level: "deceive", Site: s.cfg.SiteName}
	s.pushLocked(ev)
	s.mu.Unlock()
	s.write(ev)
}

// LoginTry counts a fake login attempt and returns the new count.
func (s *Store) LoginTry(sess *Session) int {
	if sess == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess.LoginTries++
	return sess.LoginTries
}

// SetLoggedIn marks the session as inside the fake admin area.
func (s *Store) SetLoggedIn(sess *Session) {
	if sess == nil {
		return
	}
	s.mu.Lock()
	sess.LoggedIn = true
	s.mu.Unlock()
}

// IsLoggedIn reports whether the fake login already succeeded.
func (s *Store) IsLoggedIn(sess *Session) bool {
	if sess == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return sess.LoggedIn
}

// SetAcceptedPassHash records the accepted password hash for consistent fake-login replay (T22).
func (s *Store) SetAcceptedPassHash(sess *Session, h string) {
	if sess == nil || h == "" {
		return
	}
	s.mu.Lock()
	sess.AcceptedPassHash = h
	s.mu.Unlock()
}

// CheckAcceptedPassHash reports whether sess already accepted a password and if h matches it (T22).
func (s *Store) CheckAcceptedPassHash(sess *Session, h string) (has, match bool) {
	if sess == nil {
		return false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess.AcceptedPassHash == "" {
		return false, false
	}
	return true, sess.AcceptedPassHash == h
}

// ChallengeShown counts a proof of work page and returns the count.
func (s *Store) ChallengeShown(sess *Session) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess.ChallengeSeen++
	return sess.ChallengeSeen
}

// PoWSolved records a solved challenge.
func (s *Store) PoWSolved(sess *Session, path string) {
	s.mu.Lock()
	sess.PoWSolved++
	s.emitLocked(sess, Event{Type: "pow_solved", Path: path})
	s.mu.Unlock()
}

// Escape lets a soft-signal trapped session out once, subject to a per-IP 24h cap.
// F03 fix: strictly denied when the session has any hard attack/deception signal or Ring 2/3 Hub mark,
// and ONLY clears this single session (NEVER clears shared IP / Hub global reputation).
func (s *Store) Escape(sess *Session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess.Escaped || sess.HasHardSignal || sess.FromHubRing23 {
		return false
	}
	now := s.now()
	agg := s.getIPAggLocked(sess.IP, now)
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
	sess.score = float64(s.cfg.Scoring.ChallengeAt - 1)
	sess.scoreAt = now
	s.totals.Escapes++
	s.emitLocked(sess, Event{Type: "escape", Detail: "solved human-verified escape proof of work (session-only)"})
	return true
}

// CanEscape reports whether the session is eligible for self-service escape (soft signals only, F03).
func (s *Store) CanEscape(sess *Session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess.Escaped || sess.HasHardSignal || sess.FromHubRing23 {
		return false
	}
	now := s.now()
	if agg := s.ipAggs[sess.IP]; agg != nil && now.Sub(agg.escapeStart) <= 24*time.Hour && agg.escapes >= maxEscapesPerIP {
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
	s.mu.Lock()
	defer s.mu.Unlock()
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
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.byID[id]
	if sess == nil {
		return "", false
	}
	ip := sess.IP
	sess.DeceiveUntil = time.Time{}
	sess.HasHardSignal = false
	sess.FromHubRing23 = false
	sess.BackoffUntil = time.Time{}
	sess.DecoySinceBackoff = 0
	sess.score = 0
	sess.scoreAt = s.now()
	delete(s.ipTrapped, ip)
	delete(s.ipTrappedHard, ip)
	s.clearFastTrapped(ip)
	if s.rep != nil {
		s.rep.Unmark(ip)
	}
	if s.stateSync != nil {
		s.stateSync.UnmarkIP(ip)
	}
	s.emitLocked(sess, Event{Type: "admin_release", Detail: "released by " + actor})
	return ip, true
}

// ForceDeceive immediately moves a session or IP into deception via Active Response.
func (s *Store) ForceDeceive(idOrIP, actor string, ttl time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ttl <= 0 {
		if s.cfg != nil {
			ttl = time.Duration(s.cfg.Scoring.DeceiveTTLMin) * time.Minute
		}
		if ttl <= 0 {
			ttl = 24 * time.Hour
		}
	}
	now := s.now()
	until := now.Add(ttl)
	if sess := s.byID[idOrIP]; sess != nil {
		sess.DeceiveUntil = until
		sess.HasHardSignal = true
		if sess.score < float64(s.cfg.Scoring.DeceiveAt) {
			sess.score = float64(s.cfg.Scoring.DeceiveAt)
		}
		if sess.TrappedAt.IsZero() {
			s.totals.Trapped++
		}
		sess.TrappedAt = now
		s.markIPLocked(sess.IP, until)
		s.markIPHardLocked(sess.IP, until)
		s.emitLocked(sess, Event{Type: "admin_deceive", Detail: "trapped manually by " + actor})
		return true
	}
	if net.ParseIP(idOrIP) != nil {
		s.markIPLocked(idOrIP, until)
		s.markIPHardLocked(idOrIP, until)
		for _, sess := range s.byIP[idOrIP] {
			sess.DeceiveUntil = until
			sess.HasHardSignal = true
			if sess.score < float64(s.cfg.Scoring.DeceiveAt) {
				sess.score = float64(s.cfg.Scoring.DeceiveAt)
			}
			if sess.TrappedAt.IsZero() {
				s.totals.Trapped++
			}
			sess.TrappedAt = now
			s.emitLocked(sess, Event{Type: "admin_deceive", Detail: "trapped manually by " + actor})
		}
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
	// Also clear any active traps and deceived session state for IPs inside this CIDR
	// so dynamically allowlisted IPs immediately disappear from standalone EDL/STIX.
	for ip := range s.ipTrapped {
		if parsed := net.ParseIP(ip); parsed != nil && ipnet.Contains(parsed) {
			delete(s.ipTrapped, ip)
			delete(s.ipTrappedHard, ip)
			s.clearFastTrapped(ip)
			if s.rep != nil {
				s.rep.Unmark(ip)
			}
			if s.stateSync != nil {
				s.stateSync.UnmarkIP(ip)
			}
		}
	}
	for ip := range s.ipTrappedHard {
		if parsed := net.ParseIP(ip); parsed != nil && ipnet.Contains(parsed) {
			delete(s.ipTrappedHard, ip)
			s.clearFastTrapped(ip)
			if s.rep != nil {
				s.rep.Unmark(ip)
			}
			if s.stateSync != nil {
				s.stateSync.UnmarkIP(ip)
			}
		}
	}
	for ip, sessMap := range s.byIP {
		if parsed := net.ParseIP(ip); parsed != nil && ipnet.Contains(parsed) {
			delete(s.ipTrapped, ip)
			delete(s.ipTrappedHard, ip)
			s.clearFastTrapped(ip)
			if s.rep != nil {
				s.rep.Unmark(ip)
			}
			if s.stateSync != nil {
				s.stateSync.UnmarkIP(ip)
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
	s.mu.Unlock()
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
	s.mu.Lock()
	s.emitLocked(sess, Event{Type: typ, Path: path, Detail: detail})
	s.mu.Unlock()
}

func (s *Store) showIP(ip string) string {
	switch s.cfg.EffectiveAnonymizeMode() {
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
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pseudonymizeIPLocked(ip)
}

func (s *Store) pseudonymizeIPLocked(ip string) string {
	day := s.now().UTC().Format("2006-01-02")
	secret := ""
	if s.cfg != nil {
		secret = s.cfg.Secret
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

func indexCoreAuditPfx(s string) (int, int) {
	p1 := strings.Index(s, "mzaudit1.")
	p2 := -1
	if strings.IndexByte(s, '%') >= 0 {
		p2 = strings.Index(strings.ToLower(s), "mzaudit1%2e")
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
	if strings.Contains(out, "mzaudit1") || strings.Contains(out, "MZAUDIT1") {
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
	ev.Site = s.cfg.SiteName
	if ev.Type == "level" || ev.Signal == "honeytoken_used" {
		ev.UA = sess.UA
	}
	s.pushLocked(ev)
	s.write(ev)
}

func (s *Store) levelNoDecay(sess *Session) Level {
	if s.now().Before(sess.DeceiveUntil) || sess.score >= float64(s.cfg.Scoring.DeceiveAt) {
		return Deceive
	}
	if sess.score >= float64(s.cfg.Scoring.ChallengeAt) {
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
	ID            string         `json:"id"`
	IP            string         `json:"ip"`
	UA            string         `json:"ua"`
	FirstSeen     time.Time      `json:"first_seen"`
	LastSeen      time.Time      `json:"last_seen"`
	Score         int            `json:"score"`
	Level         string         `json:"level"`
	Tags          []string       `json:"tags"`
	Signals       map[string]int `json:"signals"`
	SignalPoints  map[string]int `json:"signal_points,omitempty"`
	Requests      int64          `json:"requests"`
	DecoyRequests int64          `json:"decoy_requests"`
	DecoyBytes    int64          `json:"decoy_bytes"`
	HeldSec       float64        `json:"held_sec"`
	EstTokens     int64          `json:"est_tokens"`
	EstTokenUSD   float64        `json:"est_token_usd"`
	EstTimeUSD    float64        `json:"est_time_usd"`
	LoginTries    int            `json:"login_tries"`
	LoggedIn      bool           `json:"fake_admin"`
	Escaped       bool           `json:"escaped"`
	Site          string         `json:"site,omitempty"`
	FP            string         `json:"fp,omitempty"`
	FPFamily      string         `json:"fp_family,omitempty"`
	Pages         int            `json:"pages"`
	Assets        int            `json:"assets"`
	BotStatus     string         `json:"bot_status,omitempty"`
	Agent         string         `json:"signed_agent,omitempty"`
}

func (s *Store) viewLocked(sess *Session) SessionView {
	v := SessionView{
		ID: sess.ID, IP: s.showIP(sess.IP), UA: sess.UA, FirstSeen: sess.FirstSeen, LastSeen: sess.LastSeen,
		Score: int(math.Round(s.scoreLocked(sess))), Level: s.levelLocked(sess).String(),
		Signals: map[string]int{}, SignalPoints: map[string]int{},
		Requests: sess.Requests, DecoyRequests: sess.DecoyRequests,
		DecoyBytes: sess.DecoyBytes, HeldSec: float64(sess.HeldMs) / 1000,
		LoginTries: sess.LoginTries, LoggedIn: sess.LoggedIn, Escaped: sess.Escaped,
		Site: s.cfg.SiteName, FP: sess.FP, FPFamily: sess.FPFamily, Pages: sess.Pages, Assets: sess.Assets,
		BotStatus: sess.BotStatus, Agent: sess.Agent,
	}
	for k, n := range sess.Signals {
		v.Signals[k] = n
	}
	for k, pts := range sess.SignalPoints {
		v.SignalPoints[k] = pts
	}
	for t := range sess.Tags {
		v.Tags = append(v.Tags, t)
	}
	sort.Strings(v.Tags)
	v.EstTokens = sess.DecoyBytes / 4
	v.EstTokenUSD = float64(v.EstTokens) / 1e6 * s.cfg.Cost.USDPerMTok
	v.EstTimeUSD = v.HeldSec / 3600 * s.cfg.Cost.USDPerAgentHour
	return v
}

// Sessions lists sessions, most suspicious first.
func (s *Store) Sessions(limit int) []SessionView {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SessionView, 0, len(s.byID))
	for _, sess := range s.byID {
		out = append(out, s.viewLocked(sess))
	}
	rank := map[string]int{"deceive": 2, "challenge": 1, "observe": 0}
	sort.Slice(out, func(i, j int) bool {
		if rank[out[i].Level] != rank[out[j].Level] {
			return rank[out[i].Level] > rank[out[j].Level]
		}
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].DecoyBytes != out[j].DecoyBytes {
			return out[i].DecoyBytes > out[j].DecoyBytes
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// View returns one session for the dashboard.
func (s *Store) View(sess *Session) SessionView {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.viewLocked(sess)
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
	UptimeSec       float64        `json:"uptime_sec"`
	Levels          map[string]int `json:"levels"`
	EstTokens       int64          `json:"est_tokens"`
	EstTokenUSD     float64        `json:"est_token_usd"`
	EstTimeUSD      float64        `json:"est_time_usd"`
	DefenderCPUSec  float64        `json:"defender_cpu_sec"`
	DefenderUSD     float64        `json:"defender_usd"`
	TimeAsymmetry   float64        `json:"time_asymmetry"`
	HeldSec         float64        `json:"held_sec"`
	TCPHeldSec      float64        `json:"tcp_held_sec"`
	ActiveSessions  int            `json:"active_sessions"`
	DroppedEvents   int64          `json:"dropped_events"`
	Site            string         `json:"site,omitempty"`
	Profile         string         `json:"profile,omitempty"`
	Mode            string         `json:"mode,omitempty"`
	Enforce         string         `json:"enforce,omitempty"`
	AssumptionsNote string         `json:"assumptions"`
}

// Summary computes the console headline metrics.
func (s *Store) Summary() Summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.totals
	t.Signals = map[string]int{}
	for k, v := range s.totals.Signals {
		t.Signals[k] = v
	}
	sum := Summary{Totals: t, Levels: map[string]int{"observe": 0, "challenge": 0, "deceive": 0}}
	now := s.now()
	sum.UptimeSec = now.Sub(t.Started).Seconds()
	for _, sess := range s.byID {
		sum.Levels[s.levelLocked(sess).String()]++
		if now.Sub(sess.LastSeen) < 5*time.Minute {
			sum.ActiveSessions++
		}
	}
	sum.HeldSec = float64(t.HeldMs) / 1000
	sum.TCPHeldSec = float64(t.TCPHeldMs) / 1000
	sum.EstTokens = t.DecoyBytes / 4
	sum.EstTokenUSD = float64(sum.EstTokens) / 1e6 * s.cfg.Cost.USDPerMTok
	sum.EstTimeUSD = (sum.HeldSec + sum.TCPHeldSec) / 3600 * s.cfg.Cost.USDPerAgentHour
	sum.DefenderCPUSec = float64(t.GenNs) / 1e9
	sum.DefenderUSD = sum.DefenderCPUSec / 3600 * s.cfg.Cost.USDPerCPUHour
	if sum.DefenderCPUSec > 0 {
		sum.TimeAsymmetry = (sum.HeldSec + sum.TCPHeldSec) / sum.DefenderCPUSec
	}
	sum.DroppedEvents = s.dropped.Load()
	sum.Site, sum.Profile = s.cfg.SiteName, s.cfg.Profile
	sum.Mode, sum.Enforce = s.cfg.Mode, s.cfg.Scoring.Enforce
	sum.AssumptionsNote = "Token and time costs are estimates from configured unit prices, not the attacker's real bill."
	return sum
}

// GC drops expired sessions, IP aggregates, trap caches, stale behavior/actors, dynamic allowlists, and aged rotated logs.
func (s *Store) GC() int {
	s.mu.Lock()
	now := s.now()
	n := 0
	for _, sess := range s.byKey {
		idle := now.Sub(sess.LastSeen)
		clean := idle > 30*time.Minute && len(sess.Signals) == 0 && len(sess.Tags) == 0
		if (clean || idle > 24*time.Hour) && now.After(sess.DeceiveUntil) {
			s.removeSessionLocked(sess)
			n++
		}
	}
	for ip, until := range s.ipTrapped {
		if now.After(until) {
			delete(s.ipTrapped, ip)
		}
	}
	for ip, until := range s.ipTrappedHard {
		if now.After(until) {
			delete(s.ipTrappedHard, ip)
		}
	}
	s.fastMu.Lock()
	for ip, until := range s.fastTrapped {
		if !now.Before(until) {
			delete(s.fastTrapped, ip)
		}
	}
	s.fastMu.Unlock()
	for k, w := range s.ipUAs {
		if now.Sub(w.start) > uaWindowDur {
			delete(s.ipUAs, k)
		}
	}
	s.pruneEnterpriseStateLocked(now)
	for ip, agg := range s.ipAggs {
		if now.Sub(agg.lastSeen) > 24*time.Hour {
			delete(s.ipAggs, ip)
		}
	}
	for k, e := range s.dynAllow {
		if now.After(e.Until) {
			delete(s.dynAllow, k)
		}
	}
	rep := s.rep
	s.mu.Unlock()
	if rep != nil {
		rep.Prune(now)
	}
	s.PruneOldLogs()
	return n
}
