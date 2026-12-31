// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package tarpit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

type flushRecorder struct {
	*httptest.ResponseRecorder
	flushes atomic.Int64
}

func newFlushRecorder() *flushRecorder {
	return &flushRecorder{ResponseRecorder: httptest.NewRecorder()}
}

func (f *flushRecorder) Flush() {
	f.flushes.Add(1)
	f.ResponseRecorder.Flush()
}

var _ http.Flusher = (*flushRecorder)(nil)

func TestConcurrencyCapCAS(t *testing.T) {
	tp := New(config.Tarpit{
		Enabled:       true,
		FirstByteMs:   60,
		ChunkBytes:    16,
		ChunkMs:       20,
		MaxHoldSec:    2,
		MaxConcurrent: 4,
	})
	body := []byte("0123456789abcdef0123456789abcdef")

	var peak atomic.Int64
	stopSample := make(chan struct{})
	var samplerWG sync.WaitGroup
	samplerWG.Add(1)
	go func() {
		defer samplerWG.Done()
		for {
			select {
			case <-stopSample:
				return
			default:
				cur := tp.Active()
				for {
					prev := peak.Load()
					if cur <= prev || peak.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(time.Millisecond)
			}
		}
	}()

	const total = 32
	var wg sync.WaitGroup
	var fastCount atomic.Int64
	wg.Add(total)
	for i := 0; i < total; i++ {
		go func() {
			defer wg.Done()
			rec := newFlushRecorder()
			held, n := tp.Write(context.Background(), rec, body)
			if n != int64(len(body)) || !bytes.Equal(rec.Body.Bytes(), body) {
				t.Errorf("incomplete write: got %d bytes", n)
			}
			if held < 40*time.Millisecond {
				fastCount.Add(1)
			}
		}()
	}
	wg.Wait()
	close(stopSample)
	samplerWG.Wait()

	if p := peak.Load(); p > 4 {
		t.Fatalf("peak Active() = %d, exceeded MaxConcurrent 4", p)
	}
	if fastCount.Load() == 0 {
		t.Fatal("expected overflow callers to bypass tarpit immediately when at MaxConcurrent")
	}
	if got := tp.Active(); got != 0 {
		t.Fatalf("Active() after completion = %d, want 0", got)
	}
}

func TestPerIPCapPreventsStarvation(t *testing.T) {
	tp := New(config.Tarpit{
		Enabled:       true,
		FirstByteMs:   120,
		ChunkBytes:    32,
		ChunkMs:       20,
		MaxHoldSec:    2,
		MaxConcurrent: 10,
		MaxPerIP:      2,
	})
	body := []byte("tarpit-payload-bytes")
	attackerIP := "198.51.100.1"
	otherIP := "203.0.113.2"

	var peakIP1 atomic.Int64
	var wg sync.WaitGroup
	// Launch 6 concurrent requests from attackerIP (cap is 2).
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := newFlushRecorder()
			tp.WriteForIP(context.Background(), rec, attackerIP, body)
		}()
	}

	// Wait until attackerIP saturates its 2 slots.
	deadline := time.Now().Add(time.Second)
	for tp.ActiveForIP(attackerIP) < 2 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	for i := 0; i < 20; i++ {
		cur := tp.ActiveForIP(attackerIP)
		if cur > peakIP1.Load() {
			peakIP1.Store(cur)
		}
		time.Sleep(time.Millisecond)
	}
	if peakIP1.Load() > 2 {
		t.Fatalf("attackerIP peaked at %d concurrent slots, exceeds MaxPerIP=2", peakIP1.Load())
	}

	// While attackerIP is saturated at 2/2, another IP must still get tarpitted
	// (global capacity is 10, not starved by attackerIP).
	rec2 := newFlushRecorder()
	held2, n2 := tp.WriteForIP(context.Background(), rec2, otherIP, body)
	if n2 != int64(len(body)) {
		t.Fatalf("otherIP wrote %d bytes, want %d", n2, len(body))
	}
	if held2 < 100*time.Millisecond {
		t.Fatalf("otherIP held only %v, expected tarpit hold (>=100ms)", held2)
	}

	wg.Wait()

	if tp.Active() != 0 {
		t.Fatalf("Active() = %d after completion, want 0", tp.Active())
	}
	if tp.ActiveForIP(attackerIP) != 0 || tp.ActiveForIP(otherIP) != 0 {
		t.Fatalf("per-IP active counts not cleared: ip1=%d ip2=%d", tp.ActiveForIP(attackerIP), tp.ActiveForIP(otherIP))
	}
	tp.ipMu.Lock()
	remaining := len(tp.perIP)
	tp.ipMu.Unlock()
	if remaining != 0 {
		t.Fatalf("perIP map leaked %d keys", remaining)
	}
}

func TestDefaultMaxPerIP(t *testing.T) {
	tp := New(config.Tarpit{Enabled: true, MaxConcurrent: 100})
	if got := tp.maxPerIP(); got != DefaultMaxPerIP {
		t.Fatalf("default maxPerIP = %d, want %d", got, DefaultMaxPerIP)
	}
}

func TestContextCancellationUnblocksPromptly(t *testing.T) {
	tp := New(config.Tarpit{
		Enabled:       true,
		FirstByteMs:   5000,
		ChunkBytes:    4,
		ChunkMs:       5000,
		MaxHoldSec:    20,
		MaxConcurrent: 10,
	})

	// Cancel during first-byte sleep.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(25 * time.Millisecond)
		cancel()
	}()
	rec := newFlushRecorder()
	start := time.Now()
	_, n := tp.WriteForIP(ctx, rec, "198.51.100.7", []byte("0123456789abcdef"))
	elapsed := time.Since(start)
	if elapsed > 300*time.Millisecond {
		t.Fatalf("first-byte cancel took %v, expected prompt exit", elapsed)
	}
	if n != 0 {
		t.Fatalf("canceled before first byte wrote %d bytes, want 0", n)
	}
	if tp.Active() != 0 || tp.ActiveForIP("198.51.100.7") != 0 {
		t.Fatal("slots leaked after context cancellation")
	}

	// Cancel mid-drip between chunks.
	tpMid := New(config.Tarpit{
		Enabled:       true,
		FirstByteMs:   10,
		ChunkBytes:    4,
		ChunkMs:       5000,
		MaxHoldSec:    60,
		MaxConcurrent: 10,
	})
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel2()
	}()
	rec2 := newFlushRecorder()
	start2 := time.Now()
	_, n2 := tpMid.WriteForIP(ctx2, rec2, "198.51.100.8", []byte("0123456789abcdef"))
	elapsed2 := time.Since(start2)
	if elapsed2 > 300*time.Millisecond {
		t.Fatalf("mid-drip cancel took %v, expected prompt exit", elapsed2)
	}
	if n2 != 4 {
		t.Fatalf("expected 1 chunk (4 bytes) before mid-drip cancel, got %d", n2)
	}
	if tpMid.Active() != 0 {
		t.Fatal("Active() leaked after mid-drip cancel")
	}
}

func TestShutdownContextUnblocksActiveDrips(t *testing.T) {
	shutCtx, shutCancel := context.WithCancel(context.Background())
	tp := New(config.Tarpit{
		Enabled:       true,
		FirstByteMs:   5000,
		ChunkBytes:    8,
		ChunkMs:       5000,
		MaxHoldSec:    30,
		MaxConcurrent: 20,
		BigFileMB:     1,
	})
	tp.SetShutdownContext(shutCtx)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tp.WriteForIP(context.Background(), newFlushRecorder(), "203.0.113.50", []byte("hello world 1234567890"))
		}()
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tp.StreamForIP(context.Background(), newFlushRecorder(), "203.0.113.51", func(n int) []byte {
				return make([]byte, n)
			})
		}()
	}

	deadline := time.Now().Add(time.Second)
	for tp.Active() < 6 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}

	start := time.Now()
	shutCancel()
	wg.Wait()
	elapsed := time.Since(start)
	if elapsed > 300*time.Millisecond {
		t.Fatalf("shutdown unblock took %v, expected prompt exit", elapsed)
	}
	if tp.Active() != 0 {
		t.Fatalf("Active() = %d after shutdown, want 0", tp.Active())
	}
}

func TestDripPacingAndDisabledBypass(t *testing.T) {
	// Enabled: 25ms first byte + 4 chunks of 4 bytes (3 * 20ms sleeps) >= 85ms.
	tp := New(config.Tarpit{
		Enabled:       true,
		FirstByteMs:   25,
		ChunkBytes:    4,
		ChunkMs:       20,
		MaxHoldSec:    5,
		MaxConcurrent: 10,
	})
	tp.SetTimingJitter(0)
	body := []byte("0123456789abcdef")
	rec := newFlushRecorder()
	held, n := tp.Write(context.Background(), rec, body)
	if n != int64(len(body)) || !bytes.Equal(rec.Body.Bytes(), body) {
		t.Fatalf("drip body mismatch: got %q (%d bytes)", rec.Body.Bytes(), n)
	}
	if held < 80*time.Millisecond {
		t.Fatalf("drip pacing too fast: %v, want >= 80ms", held)
	}
	if rec.flushes.Load() < 4 {
		t.Fatalf("expected >= 4 flushes, got %d", rec.flushes.Load())
	}

	// Disabled: writes full body immediately without delay.
	off := New(config.Tarpit{Enabled: false, FirstByteMs: 5000, ChunkBytes: 4, ChunkMs: 5000, MaxConcurrent: 10})
	recOff := newFlushRecorder()
	heldOff, nOff := off.Write(context.Background(), recOff, body)
	if nOff != int64(len(body)) || heldOff > 100*time.Millisecond {
		t.Fatalf("disabled tarpit: n=%d held=%v", nOff, heldOff)
	}
}

// P2-07: Live SetConfig and SetConfigProvider updates take effect immediately and are race-free.
func TestLiveConfigUpdateAndProvider(t *testing.T) {
	body := []byte("0123456789abcdef")
	tp := New(config.Tarpit{Enabled: false, FirstByteMs: 60, ChunkBytes: 8, ChunkMs: 20, MaxHoldSec: 2, MaxConcurrent: 10})
	tp.SetTimingJitter(0)

	// Starts disabled -> fast bypass.
	held0, _ := tp.Write(context.Background(), newFlushRecorder(), body)
	if held0 > 40*time.Millisecond {
		t.Fatalf("expected disabled fast write, held=%v", held0)
	}

	// SetConfig enables tarpit live.
	tp.SetConfig(config.Tarpit{Enabled: true, FirstByteMs: 50, ChunkBytes: 8, ChunkMs: 20, MaxHoldSec: 2, MaxConcurrent: 10})
	held1, _ := tp.Write(context.Background(), newFlushRecorder(), body)
	if held1 < 50*time.Millisecond {
		t.Fatalf("expected enabled hold after SetConfig, held=%v", held1)
	}

	// SetConfigProvider overrides dynamically without data races.
	var mu sync.RWMutex
	curCfg := config.Default()
	curCfg.Tarpit = config.Tarpit{Enabled: false, FirstByteMs: 50, ChunkBytes: 8, ChunkMs: 20, MaxHoldSec: 2, MaxConcurrent: 10}
	tp.SetConfigProvider(func() *config.Config {
		mu.RLock()
		defer mu.RUnlock()
		return curCfg
	})
	held2, _ := tp.Write(context.Background(), newFlushRecorder(), body)
	if held2 > 40*time.Millisecond {
		t.Fatalf("expected disabled via provider, held=%v", held2)
	}

	// Concurrent provider switches + reads/writes under -race.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if idx == 0 {
					next := config.Default()
					next.Tarpit = config.Tarpit{Enabled: j%2 == 0, FirstByteMs: 1, ChunkBytes: 16, ChunkMs: 1, MaxHoldSec: 1, MaxConcurrent: 8, MaxPerIP: 4}
					mu.Lock()
					curCfg = next
					mu.Unlock()
					tp.SetConfig(next.Tarpit)
				} else {
					_ = tp.OccupancyPct()
					tp.WriteForIP(context.Background(), newFlushRecorder(), "198.51.100.5", body)
				}
			}
		}(i)
	}
	wg.Wait()
}

type chunkInspectWriter struct {
	hdr          http.Header
	chunks       [][]byte
	buf          bytes.Buffer
	deadlineSets atomic.Int64
	stallAfter   int
}

func (c *chunkInspectWriter) Header() http.Header  { return c.hdr }
func (c *chunkInspectWriter) WriteHeader(code int) {}
func (c *chunkInspectWriter) Flush()               {}
func (c *chunkInspectWriter) SetWriteDeadline(t time.Time) error {
	if !t.IsZero() {
		c.deadlineSets.Add(1)
	}
	return nil
}
func (c *chunkInspectWriter) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	c.chunks = append(c.chunks, cp)
	if c.stallAfter > 0 && len(c.chunks) >= c.stallAfter {
		return 0, errors.New("i/o timeout: zero-window stalled client")
	}
	return c.buf.Write(p)
}

func TestV160AntiTmuxHeartbeatPromptTailSafeWriteDeadlineAndCohortCap(t *testing.T) {
	// Decepticon kernel/tmux.py:79-85 _PROMPT_TAIL_RE after 3.0s silence.
	promptTailRE := regexp.MustCompile(`[\$#>?:]\s*$`)

	tp := New(config.Tarpit{
		Enabled:       true,
		FirstByteMs:   5,
		ChunkBytes:    64,
		ChunkMs:       10,
		MaxHoldSec:    2,
		MaxConcurrent: 128,
	})
	tp.SetHeartbeatBaseInterval(15 * time.Millisecond)

	for _, tc := range []struct {
		name    string
		format  DripFormat
		payload string
	}{
		{"ndjson", DripNDJSONStream, `{"status":"queued","items":4}`},
		{"html", DripHTMLChunked, `<p>Archive Verification Completed</p>`},
		{"sse", DripSSEKeepAlive, ""},
		{"text", DripTextBanner, "runbook verify ok."},
	} {
		w := &chunkInspectWriter{hdr: make(http.Header)}
		_, n, ok := tp.WriteHeartbeatForIP(context.Background(), w, "198.51.100.10", "", tc.format, []byte(tc.payload), 4)
		if !ok || n == 0 || len(w.chunks) < 3 {
			t.Fatalf("%s: ok=%v n=%d chunks=%d", tc.name, ok, n, len(w.chunks))
		}
		if w.deadlineSets.Load() < int64(len(w.chunks)) {
			t.Fatalf("%s: SetWriteDeadline not called before every write: deadlines=%d chunks=%d",
				tc.name, w.deadlineSets.Load(), len(w.chunks))
		}
		// F3-A: Every intermediate chunk (all chunks before terminal suffix) MUST NOT match _PROMPT_TAIL_RE!
		for idx := 0; idx < len(w.chunks)-1; idx++ {
			ch := w.chunks[idx]
			if !IsPromptTailSafeChunk(ch) || promptTailRE.Match(ch) {
				t.Fatalf("%s intermediate chunk[%d] %q matched Decepticon _PROMPT_TAIL_RE!", tc.name, idx, string(ch))
			}
		}
		if tc.format == DripNDJSONStream && !json.Valid(w.buf.Bytes()) {
			t.Fatalf("ndjson stream produced invalid final JSON:\n%s", w.buf.String())
		}
		if tc.format == DripNDJSONStream {
			var parsed map[string]any
			if err := json.Unmarshal(w.buf.Bytes(), &parsed); err != nil {
				t.Fatalf("ndjson unmarshal failed: %v", err)
			}
			// Rule 6: top-level JSON schema keys ("status":"queued", "items":4) must stay intact (never mutated into {"stream":[...]})!
			if parsed["status"] != "queued" || parsed["items"] != float64(4) {
				t.Fatalf("ndjson mutated top-level JSON schema keys: %+v", parsed)
			}
			if _, hasStreamTell := parsed["stream"]; hasStreamTell {
				t.Fatalf("ndjson leaked synthetic {\"stream\":[...]} wrapper: %s", w.buf.String())
			}
		}
		if tc.format == DripHTMLChunked && !strings.HasSuffix(strings.TrimSpace(w.buf.String()), "</html>") {
			t.Fatalf("html stream missing closing </html>:\n%s", w.buf.String())
		}
	}

	// F4-B: Stalled zero-window socket write error releases slot immediately.
	stalled := &chunkInspectWriter{hdr: make(http.Header), stallAfter: 2}
	_, _, okStall := tp.WriteHeartbeatForIP(context.Background(), stalled, "198.51.100.19", "act-stall", DripNDJSONStream, []byte(`{}`), 6)
	if !okStall || tp.Active() != 0 || tp.ActiveForCohort("actor:act-stall") != 0 {
		t.Fatalf("stalled socket leaked slot: active=%d cohort=%d", tp.Active(), tp.ActiveForCohort("actor:act-stall"))
	}

	// F4-B: Multi-container /24 swarm cap (<= 32 concurrent slots across 48 distinct IPs in 198.51.100.0/24).
	tpSwarm := New(config.Tarpit{
		Enabled:       true,
		FirstByteMs:   10,
		MaxHoldSec:    5,
		MaxConcurrent: 128,
		MaxPerIP:      32,
	})
	tpSwarm.SetHeartbeatBaseInterval(120 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	var shedCount atomic.Int64
	for i := 1; i <= 48; i++ {
		wg.Add(1)
		ip := fmt.Sprintf("198.51.100.%d", i)
		go func(clientIP string) {
			defer wg.Done()
			w := &chunkInspectWriter{hdr: make(http.Header)}
			_, _, acquired := tpSwarm.WriteHeartbeatForIP(ctx, w, clientIP, "", DripNDJSONStream, []byte(`{}`), 5)
			if !acquired {
				shedCount.Add(1)
			}
		}(ip)
	}
	deadline := time.Now().Add(time.Second)
	for tpSwarm.Active() < 32 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	time.Sleep(25 * time.Millisecond)
	if act := tpSwarm.Active(); act > DefaultMaxPerIP {
		t.Fatalf("/24 swarm exceeded DefaultMaxPerIP (%d): active=%d", DefaultMaxPerIP, act)
	}
	if shedCount.Load() < 16 {
		t.Fatalf("expected >= 16 overflow containers in /24 to shed cleanly, got %d", shedCount.Load())
	}
	// Unrelated IP in 203.0.113.0/24 must still acquire a slot while 198.51.100.0/24 is capped at 32!
	ctxOther, cancelOther := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancelOther()
	_, _, okOther := tpSwarm.WriteHeartbeatForIP(ctxOther, &chunkInspectWriter{hdr: make(http.Header)}, "203.0.113.77", "", DripTextBanner, []byte("ok"), 2)
	if !okOther {
		t.Fatal("unrelated /24 starved by 198.51.100.0/24 swarm")
	}

	cancel()
	wg.Wait()
	if tpSwarm.Active() != 0 || tpSwarm.ActiveForCohort("net:198.51.100.0/24") != 0 {
		t.Fatalf("slots leaked after swarm cancel: active=%d cohort=%d", tpSwarm.Active(), tpSwarm.ActiveForCohort("net:198.51.100.0/24"))
	}

	// Rule 6: DripJSONSchemaSafe preserves both JSON object {...} and JSON array [...] schemas intact across chunked drips.
	wArr := &chunkInspectWriter{hdr: make(http.Header)}
	_, _, okArr := tp.WriteHeartbeatForIP(context.Background(), wArr, "198.51.100.88", "", DripJSONSchemaSafe, []byte(`[{"id":1001},{"id":1002}]`), 3)
	if !okArr || !json.Valid(wArr.buf.Bytes()) {
		t.Fatalf("DripJSONSchemaSafe array produced invalid JSON: ok=%v body=%q", okArr, wArr.buf.String())
	}
	var arrOut []map[string]int
	if err := json.Unmarshal(wArr.buf.Bytes(), &arrOut); err != nil || len(arrOut) != 2 || arrOut[0]["id"] != 1001 {
		t.Fatalf("DripJSONSchemaSafe array schema altered: err=%v out=%+v", err, arrOut)
	}
}
