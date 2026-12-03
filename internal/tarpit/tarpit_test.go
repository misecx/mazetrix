// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package tarpit

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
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
