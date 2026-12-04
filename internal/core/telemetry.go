// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package core

import (
	"runtime"
	"runtime/metrics"
	"sync/atomic"
	"time"
)

const (
	// 0..990us (10us step) -> 100 buckets
	// 1ms..9.9ms (100us step) -> 90 buckets
	// 10ms..99ms (1ms step) -> 90 buckets
	// >=100ms overflow -> 1 bucket
	histBuckets   = 281
	winSlotSec    = 5
	winSlots      = 12 // 12 * 5s = 60s sliding window
	seriesSlotSec = 5
	seriesSlots   = 60 // 60 * 5s = 5 minutes
	seriesStripes = 16
)

// LatencyStats summarizes measured request latency percentiles and bounds in milliseconds.
type LatencyStats struct {
	Count     uint64  `json:"count"`
	P50Ms     float64 `json:"p50_ms"`
	P95Ms     float64 `json:"p95_ms"`
	P99Ms     float64 `json:"p99_ms"`
	MaxMs     float64 `json:"max_ms"`
	MeanMs    float64 `json:"mean_ms"`
	WindowSec int     `json:"window_sec"`
}

type latSlot struct {
	epoch   atomic.Int64 // unixSec / winSlotSec
	buckets [histBuckets]atomic.Uint64
	count   atomic.Uint64
	sumUs   atomic.Uint64
	maxUs   atomic.Uint64
}

// LatencyHistogram tracks lock-free request latency distributions for both
// a rolling 60-second window and cumulative totals.
type LatencyHistogram struct {
	slots  [winSlots]latSlot
	totB   [histBuckets]atomic.Uint64
	totN   atomic.Uint64
	totSum atomic.Uint64
	totMax atomic.Uint64
}

// NewLatencyHistogram allocates a lock-free atomic latency histogram.
func NewLatencyHistogram() *LatencyHistogram {
	return &LatencyHistogram{}
}

func bucketForUs(us uint64) int {
	switch {
	case us < 1000:
		return int(us / 10)
	case us < 10000:
		return 100 + int((us-1000)/100)
	case us < 100000:
		return 190 + int((us-10000)/1000)
	default:
		return 280
	}
}

func bucketUpperUs(idx int) uint64 {
	switch {
	case idx < 100:
		return uint64(idx*10 + 10)
	case idx < 190:
		return 1000 + uint64((idx-100)*100+100)
	case idx < 280:
		return 10000 + uint64((idx-190)*1000+1000)
	default:
		return 100000
	}
}

func updateAtomicMax(dst *atomic.Uint64, val uint64) {
	for {
		cur := dst.Load()
		if val <= cur {
			return
		}
		if dst.CompareAndSwap(cur, val) {
			return
		}
	}
}

// Observe records a duration sample into cumulative and 60s rolling slots with 0 heap allocations.
func (h *LatencyHistogram) Observe(d time.Duration) {
	if h == nil {
		return
	}
	us := uint64(d.Microseconds())
	if d > 0 && us == 0 {
		us = 1
	}
	bIdx := bucketForUs(us)
	h.totB[bIdx].Add(1)
	h.totN.Add(1)
	h.totSum.Add(us)
	updateAtomicMax(&h.totMax, us)

	epoch := time.Now().Unix() / winSlotSec
	slot := &h.slots[uint64(epoch)%winSlots]
	if oldEp := slot.epoch.Load(); oldEp != epoch {
		// Reset stale slot atomically on epoch rollover.
		if slot.epoch.CompareAndSwap(oldEp, epoch) {
			slot.count.Store(0)
			slot.sumUs.Store(0)
			slot.maxUs.Store(0)
			for i := range slot.buckets {
				slot.buckets[i].Store(0)
			}
		}
	}
	slot.buckets[bIdx].Add(1)
	slot.count.Add(1)
	slot.sumUs.Add(us)
	updateAtomicMax(&slot.maxUs, us)
}

// WindowSnapshot returns the rolling 60-second latency statistics.
func (h *LatencyHistogram) WindowSnapshot(now time.Time) LatencyStats {
	out := LatencyStats{WindowSec: winSlots * winSlotSec}
	if h == nil {
		return out
	}
	curEpoch := now.Unix() / winSlotSec
	minEpoch := curEpoch - winSlots + 1

	var agg [histBuckets]uint64
	var totalN, totalSum, maxU uint64
	for i := range h.slots {
		slot := &h.slots[i]
		ep := slot.epoch.Load()
		if ep < minEpoch || ep > curEpoch {
			continue
		}
		c := slot.count.Load()
		if c == 0 {
			continue
		}
		totalN += c
		totalSum += slot.sumUs.Load()
		if m := slot.maxUs.Load(); m > maxU {
			maxU = m
		}
		for b := 0; b < histBuckets; b++ {
			agg[b] += slot.buckets[b].Load()
		}
	}
	return computeLatencyStats(agg[:], totalN, totalSum, maxU, out.WindowSec)
}

// TotalSnapshot returns lifetime cumulative latency statistics.
func (h *LatencyHistogram) TotalSnapshot() LatencyStats {
	if h == nil {
		return LatencyStats{}
	}
	var agg [histBuckets]uint64
	for b := 0; b < histBuckets; b++ {
		agg[b] = h.totB[b].Load()
	}
	return computeLatencyStats(agg[:], h.totN.Load(), h.totSum.Load(), h.totMax.Load(), 0)
}

func computeLatencyStats(buckets []uint64, n, sumUs, maxUs uint64, windowSec int) LatencyStats {
	out := LatencyStats{Count: n, WindowSec: windowSec}
	if n == 0 {
		return out
	}
	q := func(p float64) float64 {
		target := uint64(p * float64(n))
		if target == 0 {
			target = 1
		}
		var acc uint64
		for b := 0; b < len(buckets); b++ {
			acc += buckets[b]
			if acc >= target {
				upper := bucketUpperUs(b)
				if b == len(buckets)-1 && maxUs > upper {
					upper = maxUs
				}
				return float64(upper) / 1000.0
			}
		}
		return float64(maxUs) / 1000.0
	}
	out.P50Ms = q(0.50)
	out.P95Ms = q(0.95)
	out.P99Ms = q(0.99)
	out.MaxMs = float64(maxUs) / 1000.0
	out.MeanMs = (float64(sumUs) / float64(n)) / 1000.0
	return out
}

// TrafficBucket represents one 5-second delta interval for Console charts.
type TrafficBucket struct {
	UnixSec    int64  `json:"unix_sec"`
	Label      string `json:"label"`
	Proxied    int64  `json:"proxied"`
	Challenged int64  `json:"challenged"`
	Decoy      int64  `json:"decoy"`
}

type seriesSlot struct {
	epoch      atomic.Int64 // unixSec / seriesSlotSec
	proxied    atomic.Int64
	challenged atomic.Int64
	decoy      atomic.Int64
	_          [96]byte // isolate 128-byte cache lines across cores/epochs
}

type seriesStripe struct {
	slots [seriesSlots]seriesSlot
	_     [128]byte
}

// TrafficSeries maintains a 5-minute lock-free striped ring buffer of 5-second delta counts.
type TrafficSeries struct {
	stripes [seriesStripes]seriesStripe
}

// NewTrafficSeries allocates a 5-minute delta ring buffer.
func NewTrafficSeries() *TrafficSeries {
	return &TrafficSeries{}
}

// Record increments one delta bucket (proxied, challenged, or decoy) without locks.
func (ts *TrafficSeries) Record(kind string, now time.Time) {
	ts.RecordStripe(0, kind, now)
}

// RecordStripe increments one delta bucket in a contention-free shard stripe.
func (ts *TrafficSeries) RecordStripe(stripe int, kind string, now time.Time) {
	if ts == nil {
		return
	}
	st := &ts.stripes[uint(stripe)%seriesStripes]
	ep := now.Unix() / seriesSlotSec
	slot := &st.slots[uint64(ep)%seriesSlots]
	if oldEp := slot.epoch.Load(); oldEp != ep {
		if slot.epoch.CompareAndSwap(oldEp, ep) {
			slot.proxied.Store(0)
			slot.challenged.Store(0)
			slot.decoy.Store(0)
		}
	}
	switch kind {
	case "proxied":
		slot.proxied.Add(1)
	case "challenged":
		slot.challenged.Add(1)
	case "decoy":
		slot.decoy.Add(1)
	}
}

// Snapshot returns chronological 5-second delta buckets for the last 20 intervals (100s)
// so idle windows cleanly fall to zero.
func (ts *TrafficSeries) Snapshot(now time.Time, count int) []TrafficBucket {
	if count <= 0 || count > seriesSlots {
		count = 20
	}
	curEpoch := now.Unix() / seriesSlotSec
	out := make([]TrafficBucket, count)
	for i := 0; i < count; i++ {
		ep := curEpoch - int64(count-1-i)
		sec := ep * seriesSlotSec
		t := time.Unix(sec, 0).In(time.Local)
		b := TrafficBucket{
			UnixSec: sec,
			Label:   t.Format("15:04:05"),
		}
		if ts != nil {
			for sIdx := range ts.stripes {
				slot := &ts.stripes[sIdx].slots[uint64(ep)%seriesSlots]
				if slot.epoch.Load() == ep {
					b.Proxied += slot.proxied.Load()
					b.Challenged += slot.challenged.Load()
					b.Decoy += slot.decoy.Load()
				}
			}
		}
		out[i] = b
	}
	return out
}

func readRuntimeHealth() (goroutines int, heapAlloc uint64) {
	samples := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindUint64 {
		heapAlloc = samples[0].Value.Uint64()
	}
	return runtime.NumGoroutine(), heapAlloc
}
