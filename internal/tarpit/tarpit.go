// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package tarpit sends answers slowly. Holding a connection open costs the
// defender one goroutine; it costs the client wall clock time, and an AI
// agent pays for the time it waits.
package tarpit

import (
	"context"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

// DefaultMaxPerIP caps concurrent tarpitted connections from a single client IP
// so one attacker cannot starve global tarpit capacity.
const DefaultMaxPerIP = 32

// Tarpit drips HTTP responses slowly within strict global and per-IP bounds.
type Tarpit struct {
	cfgMu              sync.RWMutex
	cfg                config.Tarpit
	upstreamTimeoutSec int
	cfgFn              func() *config.Config
	active             atomic.Int64
	jitterPct          atomic.Int32

	ipMu      sync.Mutex
	perIP     map[string]int64
	perCohort map[string]int64

	writeTimeoutNs atomic.Int64
	hbBaseInterval atomic.Int64

	shutMu      sync.RWMutex
	shutdownCtx context.Context
}

// New builds a Tarpit with the given configuration.
func New(cfg config.Tarpit) *Tarpit {
	t := &Tarpit{
		cfg:       cfg,
		perIP:     map[string]int64{},
		perCohort: map[string]int64{},
	}
	t.jitterPct.Store(35) // default ±35% natural timing jitter (E6 anti-timing-fingerprint)
	t.writeTimeoutNs.Store(int64(5 * time.Second))
	t.hbBaseInterval.Store(int64(8500 * time.Millisecond))
	return t
}

// SetConfig replaces the static tarpit configuration thread-safely.
func (t *Tarpit) SetConfig(cfg config.Tarpit) {
	if t == nil {
		return
	}
	t.cfgMu.Lock()
	t.cfg = cfg
	t.cfgMu.Unlock()
}

// SetConfigProvider attaches a dynamic config reader (e.g. store.Config) so live
// profile changes or hot reloads take effect without restarting.
func (t *Tarpit) SetConfigProvider(fn func() *config.Config) {
	if t == nil {
		return
	}
	t.cfgMu.Lock()
	t.cfgFn = fn
	t.cfgMu.Unlock()
}

// SetUpstreamTimeoutSec configures the upstream proxy/CDN timeout ceiling (in seconds)
// when no dynamic config provider is attached.
func (t *Tarpit) SetUpstreamTimeoutSec(sec int) {
	if t == nil {
		return
	}
	t.cfgMu.Lock()
	t.upstreamTimeoutSec = sec
	t.cfgMu.Unlock()
}

func (t *Tarpit) curConfig() (config.Tarpit, int) {
	t.cfgMu.RLock()
	fn := t.cfgFn
	cfg := t.cfg
	upSec := t.upstreamTimeoutSec
	t.cfgMu.RUnlock()
	if fn != nil {
		if c := fn(); c != nil {
			return c.Tarpit, c.Network.UpstreamTimeoutSec
		}
	}
	return cfg, upSec
}

func effectiveMaxHold(configured time.Duration, upstreamTimeoutSec int) time.Duration {
	if upstreamTimeoutSec <= 0 {
		return configured
	}
	capSec := upstreamTimeoutSec - 5
	if capSec < 5 {
		capSec = 5
	}
	capDur := time.Duration(capSec) * time.Second
	if configured <= 0 || configured > capDur {
		return capDur
	}
	return configured
}

func setNoBuffering(w http.ResponseWriter) {
	if w == nil {
		return
	}
	if w.Header().Get("X-Accel-Buffering") == "" {
		w.Header().Set("X-Accel-Buffering", "no")
	}
}

// SetTimingJitter configures ±pct% randomized timing jitter on FirstByteMs and ChunkMs.
func (t *Tarpit) SetTimingJitter(pct int) {
	if pct < 0 {
		pct = 0
	}
	if pct > 80 {
		pct = 80
	}
	t.jitterPct.Store(int32(pct))
}

// OccupancyPct returns current global tarpit slot utilization as an integer percentage (0..100).
func (t *Tarpit) OccupancyPct() int {
	if t == nil {
		return 0
	}
	cfg, _ := t.curConfig()
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		return 0
	}
	pct := int((t.active.Load() * 100) / int64(maxConc))
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

func (t *Tarpit) jitterDuration(base time.Duration, floorBase bool) time.Duration {
	if base <= 0 {
		return 0
	}
	pct := int64(t.jitterPct.Load())
	if pct <= 0 {
		return base
	}
	span := (int64(base) * pct) / 100
	if span <= 0 {
		return base
	}
	if floorBase {
		return time.Duration(int64(base) + rand.Int64N(span+1))
	}
	delta := rand.Int64N(2*span+1) - span
	out := int64(base) + delta
	if out < int64(time.Millisecond) {
		out = int64(time.Millisecond)
	}
	return time.Duration(out)
}

// SetShutdownContext attaches an optional process-wide shutdown context so all
// active drip sleeps unblock immediately during graceful shutdown.
func (t *Tarpit) SetShutdownContext(ctx context.Context) {
	t.shutMu.Lock()
	t.shutdownCtx = ctx
	t.shutMu.Unlock()
}

func (t *Tarpit) getShutdownCtx() context.Context {
	t.shutMu.RLock()
	ctx := t.shutdownCtx
	t.shutMu.RUnlock()
	return ctx
}

// Active is the number of connections being held right now across all IPs.
func (t *Tarpit) Active() int64 { return t.active.Load() }

// ActiveForIP returns the number of connections currently held for ip.
func (t *Tarpit) ActiveForIP(ip string) int64 {
	if ip == "" {
		return 0
	}
	t.ipMu.Lock()
	n := t.perIP[ip]
	t.ipMu.Unlock()
	return n
}

// ActiveForCohort returns the number of connections currently held for cohortKey (e.g. HardActorID or /24 prefix).
func (t *Tarpit) ActiveForCohort(cohortKey string) int64 {
	if cohortKey == "" {
		return 0
	}
	t.ipMu.Lock()
	n := t.perCohort[cohortKey]
	t.ipMu.Unlock()
	return n
}

// DeriveCohortKey returns explicitCohort when non-empty (e.g. HardActorID "act-..."),
// otherwise derives the IPv4 /24 or IPv6 /48 subnet key from ip so multi-container swarms
// cannot bypass per-IP tarpit caps.
func DeriveCohortKey(ip, explicitCohort string) string {
	if c := strings.TrimSpace(explicitCohort); c != "" {
		return "actor:" + c
	}
	s := strings.TrimSpace(ip)
	if s == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		u := addr.Unmap()
		if u.Is4() {
			if p, err := u.Prefix(24); err == nil {
				return "net:" + p.Masked().String()
			}
		} else if u.Is6() {
			if p, err := u.Prefix(48); err == nil {
				return "net:" + p.Masked().String()
			}
		}
	}
	return "ip:" + s
}

// SetWriteTimeout overrides the per-chunk socket write deadline (defaults to 5s; F4-B zero-window stall guard).
func (t *Tarpit) SetWriteTimeout(d time.Duration) {
	if t == nil {
		return
	}
	if d <= 0 {
		d = 5 * time.Second
	}
	t.writeTimeoutNs.Store(int64(d))
}

func (t *Tarpit) writeTimeout() time.Duration {
	if t == nil {
		return 5 * time.Second
	}
	if ns := t.writeTimeoutNs.Load(); ns > 0 {
		return time.Duration(ns)
	}
	return 5 * time.Second
}

func (t *Tarpit) applyChunkWriteDeadline(w http.ResponseWriter) {
	if w == nil {
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(t.writeTimeout()))
}

func (t *Tarpit) maxPerIP() int64 {
	cfg, _ := t.curConfig()
	if m := cfg.MaxPerIP; m > 0 {
		return int64(m)
	}
	return DefaultMaxPerIP
}

func (t *Tarpit) tryAcquireGlobal(maxConc int) bool {
	max := int64(maxConc)
	if max <= 0 {
		return false
	}
	for {
		cur := t.active.Load()
		if cur >= max {
			return false
		}
		if t.active.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (t *Tarpit) tryAcquire(ip string, cfg config.Tarpit) bool {
	return t.tryAcquireCohort(ip, DeriveCohortKey(ip, ""), cfg)
}

func (t *Tarpit) tryAcquireCohort(ip, cohortKey string, cfg config.Tarpit) bool {
	limit := int64(cfg.MaxPerIP)
	if limit <= 0 {
		limit = DefaultMaxPerIP
	}
	cohortCap := int64(DefaultMaxPerIP)
	if limit > cohortCap {
		cohortCap = limit
	}
	if strings.HasPrefix(cohortKey, "actor:") && limit > 0 && limit < cohortCap {
		cohortCap = limit
	}
	if ip != "" || cohortKey != "" {
		t.ipMu.Lock()
		if t.perIP == nil {
			t.perIP = map[string]int64{}
		}
		if t.perCohort == nil {
			t.perCohort = map[string]int64{}
		}
		if ip != "" && t.perIP[ip] >= limit {
			t.ipMu.Unlock()
			return false
		}
		if cohortKey != "" && t.perCohort[cohortKey] >= cohortCap {
			t.ipMu.Unlock()
			return false
		}
		if ip != "" {
			t.perIP[ip]++
		}
		if cohortKey != "" {
			t.perCohort[cohortKey]++
		}
		t.ipMu.Unlock()
	}
	if !t.tryAcquireGlobal(cfg.MaxConcurrent) {
		if ip != "" || cohortKey != "" {
			t.ipMu.Lock()
			if ip != "" {
				t.perIP[ip]--
				if t.perIP[ip] <= 0 {
					delete(t.perIP, ip)
				}
			}
			if cohortKey != "" {
				t.perCohort[cohortKey]--
				if t.perCohort[cohortKey] <= 0 {
					delete(t.perCohort, cohortKey)
				}
			}
			t.ipMu.Unlock()
		}
		return false
	}
	return true
}

func (t *Tarpit) release(ip string) {
	t.releaseCohort(ip, DeriveCohortKey(ip, ""))
}

func (t *Tarpit) releaseCohort(ip, cohortKey string) {
	t.active.Add(-1)
	if ip != "" || cohortKey != "" {
		t.ipMu.Lock()
		if ip != "" {
			t.perIP[ip]--
			if t.perIP[ip] <= 0 {
				delete(t.perIP, ip)
			}
		}
		if cohortKey != "" {
			t.perCohort[cohortKey]--
			if t.perCohort[cohortKey] <= 0 {
				delete(t.perCohort, cohortKey)
			}
		}
		t.ipMu.Unlock()
	}
}

func canceled(ctx, shutdownCtx context.Context) bool {
	if ctx != nil && ctx.Err() != nil {
		return true
	}
	if shutdownCtx != nil && shutdownCtx.Err() != nil {
		return true
	}
	return false
}

func sleep(ctx, shutdownCtx context.Context, d time.Duration) bool {
	if canceled(ctx, shutdownCtx) {
		return false
	}
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	switch {
	case ctx == nil && shutdownCtx == nil:
		<-timer.C
		return true
	case shutdownCtx == nil:
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		}
	case ctx == nil:
		select {
		case <-shutdownCtx.Done():
			return false
		case <-timer.C:
			return true
		}
	default:
		select {
		case <-ctx.Done():
			return false
		case <-shutdownCtx.Done():
			return false
		case <-timer.C:
			return true
		}
	}
}

// Write sends body, slowly when the tarpit is on and has capacity. It
// returns how long the client was held and how many bytes went out.
func (t *Tarpit) Write(ctx context.Context, w http.ResponseWriter, body []byte) (time.Duration, int64) {
	return t.WriteForIP(ctx, w, "", body)
}

// WriteForIP sends body slowly while enforcing both MaxConcurrent (via atomic
// CAS) and MaxPerIP for the given client IP.
func (t *Tarpit) WriteForIP(ctx context.Context, w http.ResponseWriter, ip string, body []byte) (time.Duration, int64) {
	start := time.Now()
	if len(body) == 0 {
		return time.Since(start), 0
	}
	shut := t.getShutdownCtx()
	if canceled(ctx, shut) {
		return time.Since(start), 0
	}
	cfg, upSec := t.curConfig()
	if !cfg.Enabled || !t.tryAcquire(ip, cfg) {
		n, _ := w.Write(body)
		return time.Since(start), int64(n)
	}
	defer t.release(ip)

	setNoBuffering(w)
	fl, _ := w.(http.Flusher)
	chunk := cfg.ChunkBytes
	if chunk < 1 {
		chunk = 256
	}
	every := time.Duration(cfg.ChunkMs) * time.Millisecond
	maxHold := effectiveMaxHold(time.Duration(cfg.MaxHoldSec)*time.Second, upSec)
	first := time.Duration(cfg.FirstByteMs) * time.Millisecond
	if maxHold > 0 && first >= maxHold {
		first = maxHold / 4
	}
	// A long body must still finish inside maxHold, or the client gives up
	// and the time is not spent. Grow the chunk instead of the delay.
	if maxHold > first && every > 0 {
		steps := int((maxHold - first) / every)
		if steps < 1 {
			steps = 1
		}
		if need := (len(body) + steps - 1) / steps; need > chunk {
			chunk = need
		}
	}
	// Natural timing jitter breaks differential timing probes (E6) while honoring FirstByteMs floor.
	if first > 0 {
		first = t.jitterDuration(first, true)
	}
	if !sleep(ctx, shut, first) {
		return time.Since(start), 0
	}
	var sent int64
	for off := 0; off < len(body); off += chunk {
		if canceled(ctx, shut) {
			break
		}
		end := off + chunk
		if end > len(body) {
			end = len(body)
		}
		t.applyChunkWriteDeadline(w)
		n, err := w.Write(body[off:end])
		sent += int64(n)
		if err != nil {
			break
		}
		if fl != nil {
			t.applyChunkWriteDeadline(w)
			fl.Flush()
		}
		if end < len(body) {
			if maxHold > 0 && time.Since(start) >= maxHold {
				// Flush remaining body immediately rather than exceeding upstream timeout ceiling.
				t.applyChunkWriteDeadline(w)
				rem, _ := w.Write(body[end:])
				sent += int64(rem)
				if fl != nil {
					t.applyChunkWriteDeadline(w)
					fl.Flush()
				}
				break
			}
			if !sleep(ctx, shut, t.jitterDuration(every, false)) {
				break
			}
		}
	}
	return time.Since(start), sent
}

// Stream sends an endless looking download made by gen, a few kilobytes
// per second, until the size limit, the time limit, or the client leaves.
func (t *Tarpit) Stream(ctx context.Context, w http.ResponseWriter, gen func(n int) []byte) (time.Duration, int64) {
	return t.StreamForIP(ctx, w, "", gen)
}

// StreamForIP streams gen slowly while enforcing both global MaxConcurrent and
// per-IP MaxPerIP limits.
func (t *Tarpit) StreamForIP(ctx context.Context, w http.ResponseWriter, ip string, gen func(n int) []byte) (time.Duration, int64) {
	start := time.Now()
	shut := t.getShutdownCtx()
	if canceled(ctx, shut) {
		return time.Since(start), 0
	}
	cfg, upSec := t.curConfig()
	limit := int64(cfg.BigFileMB) << 20
	if limit <= 0 {
		limit = 1 << 20
	}
	if !cfg.Enabled || !t.tryAcquire(ip, cfg) {
		n, _ := w.Write(gen(64 << 10))
		return time.Since(start), int64(n)
	}
	defer t.release(ip)

	setNoBuffering(w)
	fl, _ := w.(http.Flusher)
	every := time.Duration(cfg.ChunkMs) * time.Millisecond
	maxHold := time.Duration(cfg.MaxHoldSec) * time.Second * 30
	if maxHold <= 0 {
		maxHold = 600 * time.Second
	}
	maxHold = effectiveMaxHold(maxHold, upSec)
	chunk := cfg.ChunkBytes * 8
	if chunk < 1 {
		chunk = 2048
	}
	var sent int64
	for sent < limit && time.Since(start) < maxHold {
		if canceled(ctx, shut) {
			break
		}
		t.applyChunkWriteDeadline(w)
		n, err := w.Write(gen(chunk))
		sent += int64(n)
		if err != nil {
			break
		}
		if fl != nil {
			t.applyChunkWriteDeadline(w)
			fl.Flush()
		}
		if !sleep(ctx, shut, every) {
			break
		}
	}
	return time.Since(start), sent
}
