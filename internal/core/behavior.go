// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package core

import (
	"sync"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

const maxReputationIPs = 200000

// Reputation is shared by the stores of several sites and synced with Hub/Cluster.
type Reputation struct {
	mu         sync.Mutex
	m          map[string]time.Time
	maxEntries int
}

// NewReputation returns an empty shared reputation.
func NewReputation() *Reputation {
	return &Reputation{m: map[string]time.Time{}, maxEntries: maxReputationIPs}
}

// Mark records that ip is in the virtual world until the given time.
func (r *Reputation) Mark(ip string, until time.Time) {
	if ip == "" {
		return
	}
	r.mu.Lock()
	limit := r.maxEntries
	if limit <= 0 {
		limit = maxReputationIPs
	}
	if _, exists := r.m[ip]; !exists && len(r.m) >= limit {
		evictTimeMapBatch(r.m, limit, time.Now())
	}
	if until.After(r.m[ip]) {
		r.m[ip] = until
	}
	r.mu.Unlock()
}

// Unmark removes ip from shared reputation (used on Release / human Escape / bidirectional Hub sync).
func (r *Reputation) Unmark(ip string) {
	r.mu.Lock()
	delete(r.m, ip)
	r.mu.Unlock()
}

// Until returns until when ip is marked.
func (r *Reputation) Until(ip string) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.m[ip]
	return t, ok
}

// All returns a snapshot copy of all active entries.
func (r *Reputation) All(now time.Time) map[string]time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]time.Time, len(r.m))
	for ip, t := range r.m {
		if t.After(now) {
			out[ip] = t
		}
	}
	return out
}

// Prune drops expired entries.
func (r *Reputation) Prune(now time.Time) {
	r.mu.Lock()
	for ip, t := range r.m {
		if now.After(t) {
			delete(r.m, ip)
		}
	}
	r.mu.Unlock()
}

// ShareReputation connects the store to a reputation shared with other sites.
func (s *Store) ShareReputation(r *Reputation) {
	s.repPtr.Store(r)
}

// SetConfig replaces the configuration (hot reload). Sessions are kept.
func (s *Store) SetConfig(c *config.Config) {
	s.mu.Lock()
	s.muAcqs.Add(1)
	s.cfg = c
	s.cfgAtomic.Store(c)
	maxIPs := s.maxIPsLocked()
	maxSess := s.maxSessionsLocked()
	maxSessIP := s.maxSessionsPerIPLocked()
	s.mu.Unlock()
	s.maxIPs.Store(int64(maxIPs))
	s.maxSess.Store(int64(maxSess))
	s.maxSessIP.Store(int64(maxSessIP))
	s.logMax.Store(int64(c.LogMaxMB) << 20)
}

// Config returns the configuration in use with zero lock acquisitions.
func (s *Store) Config() *config.Config {
	if c := s.cfgAtomic.Load(); c != nil {
		return c
	}
	s.mu.Lock()
	s.muAcqs.Add(1)
	defer s.mu.Unlock()
	return s.cfg
}

// LockAcquisitions returns total hot-path Store.mu acquisitions observed (for lock-budget tests).
func (s *Store) LockAcquisitions() uint64 {
	return s.muAcqs.Load()
}

// AssetsFast returns sess.Assets via an atomic shadow without acquiring Store.mu.
func (s *Store) AssetsFast(sess *Session) int {
	if sess == nil {
		return 0
	}
	return int(sess.assetsAtomic.Load())
}

// PagesFast returns sess.Pages via an atomic shadow without acquiring shard.mu.
func (s *Store) PagesFast(sess *Session) int {
	if sess == nil {
		return 0
	}
	return int(sess.pagesAtomic.Load())
}

// RequestsFast returns sess.Requests via an atomic shadow without acquiring shard.mu.
func (s *Store) RequestsFast(sess *Session) int64 {
	if sess == nil {
		return 0
	}
	return sess.reqsAtomic.Load()
}

// SetRequestMethod records the active HTTP request method code onto sess for accurate JourneyStep attribution.
func (s *Store) SetRequestMethod(sess *Session, method string) {
	if s == nil || sess == nil || method == "" {
		return
	}
	code := encodeJourneyMethod(method)
	if code == 0 {
		return
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	sess.lastReqMethod = code
	sh.mu.Unlock()
}

// FPFamily returns sess.FPFamily safely via atomic snapshot (falling back to shard.mu if unset).
func (s *Store) FPFamily(sess *Session) string {
	if sess == nil {
		return ""
	}
	if snap := sess.fpSnap.Load(); snap != nil {
		return snap[1]
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sess.FPFamily
}

// SetFingerprint records the TLS fingerprint and the client family it looks like.
func (s *Store) SetFingerprint(sess *Session, fp, family string) bool {
	if sess == nil {
		return false
	}
	if snap := sess.fpSnap.Load(); snap != nil && snap[0] == fp && snap[1] == family {
		return false
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sess.FP == fp && sess.FPFamily == family {
		sess.fpSnap.Store(&[2]string{fp, family})
		return false
	}
	sess.FP, sess.FPFamily = fp, family
	sess.fpSnap.Store(&[2]string{fp, family})
	s.checkPromoteDynamicSharedLocked(sh, sess, s.now())
	return true
}

// Behavior counts one real page or one asset and returns the totals.
func (s *Store) Behavior(sess *Session, page, asset bool) (pages, assets int) {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if page {
		sess.Pages++
		sess.pagesAtomic.Store(int32(sess.Pages))
	}
	if asset {
		sess.Assets++
		sess.assetsAtomic.Store(int32(sess.Assets))
		s.checkPromoteDynamicSharedLocked(sh, sess, s.now())
	}
	return sess.Pages, sess.Assets
}

// SensorReport marks that the browser sensor reported back.
func (s *Store) SensorReport(sess *Session) bool {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sess.SensorOK {
		return false
	}
	sess.SensorOK = true
	s.checkPromoteDynamicSharedLocked(sh, sess, s.now())
	return true
}

// SetBotStatus records the good bot verification result.
func (s *Store) SetBotStatus(sess *Session, status string) {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	sess.BotStatus = status
	sh.mu.Unlock()
}

// BotStatus returns the good bot verification result.
func (s *Store) BotStatus(sess *Session) string {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sess.BotStatus
}

// SetAgent records a verified signed agent.
func (s *Store) SetAgent(sess *Session, agent string) {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	sess.Agent = agent
	sh.mu.Unlock()
}

// uaWindowDur matches docs and balances rapid scanner rotation against office NATs.
const uaWindowDur = 2 * time.Minute

type uaWindow struct {
	start time.Time
	uas   map[string]struct{}
}

// UASeen records, once per session, that ip used this User-Agent with the
// session's TLS fingerprint (possibly empty).
func (s *Store) UASeen(sess *Session, ip, ua string) (n int, fp string) {
	if sess == nil || sess.uaCountedAtomic.Load() {
		return 0, ""
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	if sess.uaCounted {
		sess.uaCountedAtomic.Store(true)
		fp = sess.FP
		sh.mu.Unlock()
		return 0, fp
	}
	sess.uaCounted = true
	sess.uaCountedAtomic.Store(true)
	fp = sess.FP
	sh.mu.Unlock()

	s.mu.Lock()
	s.muAcqs.Add(1)
	defer s.mu.Unlock()
	key := ip + "|" + fp
	now := s.now()
	maxIPs := s.maxIPsLocked()
	if _, exists := s.ipUAs[key]; !exists && len(s.ipUAs) >= maxIPs {
		for k, w := range s.ipUAs {
			if now.Sub(w.start) > uaWindowDur {
				delete(s.ipUAs, k)
			}
		}
		if len(s.ipUAs) >= maxIPs {
			target := maxIPs / 16
			if target < 1 {
				target = 1
			}
			if target > 256 {
				target = 256
			}
			if over := len(s.ipUAs) - maxIPs + 1; over > target {
				target = over
			}
			evicted := 0
			for k := range s.ipUAs {
				delete(s.ipUAs, k)
				evicted++
				if evicted >= target {
					break
				}
			}
		}
	}
	w := s.ipUAs[key]
	if w == nil || now.Sub(w.start) > uaWindowDur {
		w = &uaWindow{start: now, uas: map[string]struct{}{}}
		s.ipUAs[key] = w
	}
	if len(w.uas) < 256 {
		w.uas[uaHash(ua)] = struct{}{}
	}
	return len(w.uas), fp
}

// Fingerprint returns the session's TLS fingerprint.
func (s *Store) Fingerprint(sess *Session) string {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sess.FP
}

// DecoyCount is the number of decoy answers the session has received.
func (s *Store) DecoyCount(sess *Session) int64 {
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sess.DecoyRequests
}

// EngagementStats returns per-session engagement counters used by the Adaptive Escalation
// Engine to enforce MaxEngageMin, MaxDecoyMBPerIP, and MaxMazePagesPerIP budgets cleanly.
func (s *Store) EngagementStats(sess *Session) (trappedAt time.Time, decoyReqs int64, decoyBytes int64) {
	if sess == nil {
		return time.Time{}, 0, 0
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sess.TrappedAt, sess.DecoyRequests, sess.DecoyBytes
}
