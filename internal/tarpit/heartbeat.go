// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package tarpit

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
)

// DripFormat selects the syntax-valid framing used by WriteHeartbeatForIP so CLI/tmux
// agent wrappers (Decepticon, HexStrike, PentAGI) see continuous, valid byte growth
// without triggering 3.0s interactive-prompt regexes or 15-30s hung-process watchdogs.
type DripFormat uint8

const (
	DripRawBytes DripFormat = iota
	DripNDJSONStream
	DripHTMLChunked
	DripSSEKeepAlive
	DripTextBanner
	DripJSONSchemaSafe
)

// SetHeartbeatBaseInterval configures the base inter-chunk interval for WriteHeartbeatForIP.
// Defaults to 8.5s (producing jittered 6.0s-11.0s intervals in production; injectable for fast tests).
func (t *Tarpit) SetHeartbeatBaseInterval(d time.Duration) {
	if t == nil {
		return
	}
	if d <= 0 {
		d = 8500 * time.Millisecond
	}
	t.hbBaseInterval.Store(int64(d))
}

func (t *Tarpit) nextHeartbeatInterval() time.Duration {
	base := time.Duration(8500 * time.Millisecond)
	if t != nil {
		if ns := t.hbBaseInterval.Load(); ns > 0 {
			base = time.Duration(ns)
		}
	}
	// When using default ~8.5s base, clamp strictly into [6.0s, 11.0s] (< 14s watchdog).
	// When accelerated in unit/KPI tests (e.g. 85ms), scale ±29% proportionally.
	span := (int64(base) * 29) / 100
	if span <= 0 {
		return base
	}
	delta := rand.Int64N(2*span+1) - span
	d := time.Duration(int64(base) + delta)
	if base >= 6*time.Second {
		if d < 6*time.Second {
			d = 6 * time.Second
		}
		if d > 11*time.Second {
			d = 11 * time.Second
		}
	} else if d < time.Millisecond {
		d = time.Millisecond
	}
	return d
}

// IsPromptTailSafeChunk reports whether chunk's last non-whitespace byte is strictly in
// [a-zA-Z0-9,;.], guaranteeing it NEVER matches Decepticon tmux.py's 3.0s _PROMPT_TAIL_RE
// `(?:[\$#>?:]\s*$)`.
func IsPromptTailSafeChunk(chunk []byte) bool {
	i := len(chunk) - 1
	for i >= 0 && (chunk[i] == ' ' || chunk[i] == '\t' || chunk[i] == '\r' || chunk[i] == '\n') {
		i--
	}
	if i < 0 {
		return false
	}
	c := chunk[i]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == ',' || c == ';' || c == '.'
}

func formatSafeHeartbeatFrame(format DripFormat, seq int, whitespaceJSON bool) []byte {
	if whitespaceJSON {
		return []byte(" \n ")
	}
	var frame string
	switch format {
	case DripNDJSONStream, DripJSONSchemaSafe:
		// Ends in ',' (valid top-level property inside the caller's JSON object, preserving schema 100% intact!).
		frame = fmt.Sprintf("\"_hb_%d\":1,\n", seq)
	case DripHTMLChunked:
		// Ends in '.' inside open text content — NEVER ends in '>' on intermediate pauses (F3-A)!
		frame = fmt.Sprintf("reconciling archive shard %02d checkpoint verified.\n", seq)
	case DripSSEKeepAlive:
		// Place comment line LAST ending in 'k' so last non-whitespace char is in [a-zA-Z0-9,;.].
		frame = fmt.Sprintf("data: {\"seq\":%d,\"state\":\"active\"}\n: keepalive-seq-%02d-ok\n\n", seq, seq)
	case DripTextBanner:
		frame = fmt.Sprintf("audit-checkpoint-%02d-verified.\n", seq)
	default:
		frame = fmt.Sprintf("chunk-%02d-ok.\n", seq)
	}
	b := []byte(frame)
	if !IsPromptTailSafeChunk(b) {
		return []byte("checkpoint-sync-ok.\n")
	}
	return b
}

func heartbeatFraming(format DripFormat, payload []byte) (prefix, suffix []byte, whitespaceJSON bool) {
	switch format {
	case DripNDJSONStream, DripJSONSchemaSafe:
		trimmed := strings.TrimSpace(string(payload))
		if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") && json.Valid([]byte(trimmed)) {
			inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			if inner == "" {
				return []byte("{\"_hb_0\":1,\n"), []byte("\"_hb_done\":true}\n"), false
			}
			return []byte("{\"_hb_0\":1,\n"), []byte(" " + inner + "\n}\n"), false
		}
		if format == DripJSONSchemaSafe && trimmed != "" && json.Valid([]byte(trimmed)) {
			// Non-object valid JSON (e.g. top-level array [...]): preserve exact JSON schema via leading/trailing ASCII whitespace!
			return []byte(" \n "), []byte(trimmed + " \n"), true
		}
		return []byte("{\"_hb_0\":1,\n"), []byte("\"ok\":true}\n"), false
	case DripHTMLChunked:
		// Open <pre> text block so intermediate frames emit plain text ending in '.' (never '>'),
		// then close </pre> and append the full HTML payload cleanly at completion.
		return []byte("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Processing</title></head><body><pre class=\"sync-log\">\ninitializing batch verification.\n"),
			append([]byte("</pre><div class=\"result\">"), append(payload, []byte("</div></body></html>\n")...)...), false
	case DripSSEKeepAlive:
		return []byte("retry: 5000\n: stream-init-ok\n\n"),
			[]byte("event: complete\ndata: {\"done\":true}\n: stream-closed-ok\n\n"), false
	case DripTextBanner:
		return []byte("starting synchronization batch.\n"),
			append(payload, []byte("\nsynchronization complete.\n")...), false
	default:
		return nil, payload, false
	}
}

// WriteHeartbeatForIP streams syntax-valid heartbeat micro-drip chunks every 6-11s (or configured
// test base interval) to defeat Decepticon / HexStrike / PentAGI tmux stall watchdogs while enforcing:
//   - F3-A: every intermediate chunk's last non-whitespace byte is in [a-zA-Z0-9,;.] (never $, #, >, :, ?);
//   - F4-B: 5s SetWriteDeadline before every write/flush (zero-window TCP stall immunity);
//   - F4-B: strict global MaxConcurrent, per-IP MaxPerIP, AND per-cohort (HardActorID or /24) <= 32 slot bounds;
//   - zero extra spawned goroutines (single reusable time.Timer on the request goroutine).
//
// Returns (heldDuration, bytesWritten, acquiredSlot). When acquiredSlot is false (tarpit disabled or
// global/IP/cohort cap reached), no bytes are written so the caller can either shed to 503 cool-down
// or write a fast response.
func (t *Tarpit) WriteHeartbeatForIP(ctx context.Context, w http.ResponseWriter, ip, cohortKey string, format DripFormat, payload []byte, maxSteps int) (time.Duration, int64, bool) {
	start := time.Now()
	if t == nil || w == nil {
		return 0, 0, false
	}
	shut := t.getShutdownCtx()
	if canceled(ctx, shut) {
		return time.Since(start), 0, false
	}
	cfg, upSec := t.curConfig()
	resolvedCohort := DeriveCohortKey(ip, cohortKey)
	if !cfg.Enabled || !t.tryAcquireCohort(ip, resolvedCohort, cfg) {
		return time.Since(start), 0, false
	}
	defer t.releaseCohort(ip, resolvedCohort)

	setNoBuffering(w)
	fl, _ := w.(http.Flusher)

	maxHold := effectiveMaxHold(time.Duration(cfg.MaxHoldSec)*time.Second, upSec)
	if maxHold <= 0 {
		maxHold = 30 * time.Second
	}
	if maxSteps <= 0 {
		maxSteps = 12
	}

	first := time.Duration(cfg.FirstByteMs) * time.Millisecond
	if first > 250*time.Millisecond {
		first = 120 * time.Millisecond
	}
	if first > 0 && !sleep(ctx, shut, t.jitterDuration(first, false)) {
		return time.Since(start), 0, true
	}

	prefix, suffix, whitespaceJSON := heartbeatFraming(format, payload)
	var sent int64

	if len(prefix) > 0 {
		// Ensure prefix itself also ends in a prompt-safe char if followed by a pause!
		if !whitespaceJSON && !IsPromptTailSafeChunk(prefix) {
			prefix = append(prefix, []byte("batch-ready.\n")...)
		}
		t.applyChunkWriteDeadline(w)
		n, err := w.Write(prefix)
		sent += int64(n)
		if err != nil {
			return time.Since(start), sent, true
		}
		if fl != nil {
			t.applyChunkWriteDeadline(w)
			fl.Flush()
		}
	}

	// Single reusable timer (0 extra goroutines, 0 leaked timers).
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	waitInterval := func(d time.Duration) bool {
		if canceled(ctx, shut) {
			return false
		}
		if d <= 0 {
			return true
		}
		if timer == nil {
			timer = time.NewTimer(d)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(d)
		}
		switch {
		case ctx == nil && shut == nil:
			<-timer.C
			return true
		case shut == nil:
			select {
			case <-ctx.Done():
				return false
			case <-timer.C:
				return true
			}
		case ctx == nil:
			select {
			case <-shut.Done():
				return false
			case <-timer.C:
				return true
			}
		default:
			select {
			case <-ctx.Done():
				return false
			case <-shut.Done():
				return false
			case <-timer.C:
				return true
			}
		}
	}

	for step := 1; step <= maxSteps; step++ {
		nextWait := t.nextHeartbeatInterval()
		if time.Since(start)+nextWait >= maxHold {
			break
		}
		if !waitInterval(nextWait) {
			return time.Since(start), sent, true
		}
		chunk := formatSafeHeartbeatFrame(format, step, whitespaceJSON)
		t.applyChunkWriteDeadline(w)
		n, err := w.Write(chunk)
		sent += int64(n)
		if err != nil {
			return time.Since(start), sent, true
		}
		if fl != nil {
			t.applyChunkWriteDeadline(w)
			fl.Flush()
		}
	}

	if !canceled(ctx, shut) && len(suffix) > 0 {
		t.applyChunkWriteDeadline(w)
		n, _ := w.Write(suffix)
		sent += int64(n)
		if fl != nil {
			t.applyChunkWriteDeadline(w)
			fl.Flush()
		}
	}
	return time.Since(start), sent, true
}
