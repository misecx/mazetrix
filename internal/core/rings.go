// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package core

import "time"

// EventSink receives every event the store writes. OnEvent must return quickly
// and must not call back into the store.
type EventSink interface{ OnEvent(Event) }

// AddSink registers a sink (hub forwarder, alerter, metrics...), deduplicating
// identical sink references across SIGHUP hot reloads.
func (s *Store) AddSink(k EventSink) {
	if k == nil {
		return
	}
	s.sinkMu.Lock()
	defer s.sinkMu.Unlock()
	for _, cur := range s.sinks {
		if cur == k {
			return
		}
	}
	s.sinks = append(s.sinks, k)
}

func (s *Store) fanout(ev Event) {
	s.sinkMu.RLock()
	for _, k := range s.sinks {
		k.OnEvent(ev)
	}
	s.sinkMu.RUnlock()
}

// MarkIP records that another sensor or the Hub caught this address.
// P0-14 fix: updates BOTH local ipTrapped AND Shared.Reputation so all sites
// in a multi-site gateway see Ring 2/3 alerts immediately.
func (s *Store) MarkIP(ip string, until time.Time) {
	if ip == "" || !until.After(s.now()) {
		return
	}
	s.mu.Lock()
	if !s.isSharedIPLocked(ip) {
		s.markIPLocked(ip, until)
		for _, sess := range s.byIP[ip] {
			sess.FromHubRing23 = true
		}
	}
	s.mu.Unlock()
}

// UnmarkIP removes an IP from local and shared reputation (bidirectional Hub release sync).
func (s *Store) UnmarkIP(ip string) {
	if ip == "" {
		return
	}
	s.mu.Lock()
	delete(s.ipTrapped, ip)
	delete(s.ipTrappedHard, ip)
	s.clearFastTrapped(ip)
	if agg := s.ipAggs[ip]; agg != nil {
		agg.penalty = 0
		agg.penaltyUntil = time.Time{}
	}
	if s.rep != nil {
		s.rep.Unmark(ip)
	}
	if s.stateSync != nil {
		s.stateSync.UnmarkIP(ip)
	}
	for _, sess := range s.byIP[ip] {
		sess.DeceiveUntil = time.Time{}
		sess.HasHardSignal = false
		sess.FromHubRing23 = false
		if s.cfg != nil && sess.score >= float64(s.cfg.Scoring.ChallengeAt) {
			sess.score = 0
		}
	}
	s.mu.Unlock()
}

// TrappedIPs lists the addresses in the virtual world (merging local + shared reputation).
func (s *Store) TrappedIPs() map[string]time.Time {
	now := s.now()
	out := map[string]time.Time{}
	s.mu.Lock()
	for ip, until := range s.ipTrapped {
		if until.After(now) {
			out[ip] = until
		}
	}
	rep := s.rep
	s.mu.Unlock()
	if rep != nil {
		for ip, until := range rep.All(now) {
			if cur, ok := out[ip]; !ok || until.After(cur) {
				out[ip] = until
			}
		}
	}
	return out
}
