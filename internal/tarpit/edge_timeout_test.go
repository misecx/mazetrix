// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package tarpit

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

func TestEffectiveMaxHoldUpstreamTimeoutCap(t *testing.T) {
	if got := effectiveMaxHold(20*time.Second, 0); got != 20*time.Second {
		t.Fatalf("upstreamTimeout=0 changed hold: %v", got)
	}
	if got := effectiveMaxHold(600*time.Second, 25); got != 20*time.Second {
		t.Fatalf("upstreamTimeout=25 want 20s cap, got %v", got)
	}
	if got := effectiveMaxHold(600*time.Second, 8); got != 5*time.Second {
		t.Fatalf("upstreamTimeout=8 want min 5s cap, got %v", got)
	}
	if got := effectiveMaxHold(10*time.Second, 85); got != 10*time.Second {
		t.Fatalf("configured < cap should stay 10s, got %v", got)
	}
}

func TestTarpitEmitsNoBufferingHeader(t *testing.T) {
	cfg := config.Default()
	cfg.Tarpit = config.Tarpit{
		Enabled:       true,
		FirstByteMs:   1,
		ChunkBytes:    16,
		ChunkMs:       1,
		MaxHoldSec:    2,
		MaxConcurrent: 10,
		MaxPerIP:      4,
		BigFileMB:     1,
	}
	cfg.Network.UpstreamTimeoutSec = 10

	tp := New(cfg.Tarpit)
	tp.SetTimingJitter(0)
	tp.SetConfigProvider(func() *config.Config { return cfg })

	w1 := httptest.NewRecorder()
	_, sent := tp.WriteForIP(context.Background(), w1, "198.51.100.1", []byte("hello-tarpit-world"))
	if sent == 0 {
		t.Fatal("WriteForIP sent 0 bytes")
	}
	if got := w1.Header().Get("X-Accel-Buffering"); got != "no" {
		t.Fatalf("WriteForIP missing X-Accel-Buffering: no, got %q", got)
	}

	w2 := httptest.NewRecorder()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, streamed := tp.StreamForIP(ctx, w2, "198.51.100.2", func(n int) []byte { return make([]byte, n) })
	if streamed == 0 {
		t.Fatal("StreamForIP sent 0 bytes")
	}
	if got := w2.Header().Get("X-Accel-Buffering"); got != "no" {
		t.Fatalf("StreamForIP missing X-Accel-Buffering: no, got %q", got)
	}
}
