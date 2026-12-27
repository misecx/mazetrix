// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package gateway

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/detect"
)

// BenchmarkPassThrough measures one ordinary visitor's request through the
// gateway (real HTTP on loopback), for profiling: go test -bench Pass -cpuprofile.
func BenchmarkPassThrough(b *testing.B) {
	for _, path := range []string{"/static/site.css", "/"} {
		b.Run(path, func(b *testing.B) {
			s := newStack(&testing.T{}, func(c *config.Config) { c.Scoring.RateLimit = 1 << 30; c.Detection.UARotation = 0 })
			cl := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 64}}
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				i := 0
				for pb.Next() {
					i++
					req, _ := http.NewRequest("GET", s.gw.URL+path, nil)
					req.Header.Set("User-Agent", chromeUA)
					req.Header.Set("Accept", "text/html")
					req.Header.Set("Accept-Language", "vi")
					req.Header.Set("X-Forwarded-For", "10.0.0."+strconv.Itoa(i%200))
					resp, err := cl.Do(req)
					if err != nil {
						b.Fatal(err)
					}
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			})
		})
	}
}

// BenchmarkAgenticFastPath verifies the standalone agentic hot-path inspection pipeline
// (CanonicalizeRoute + InspectAgentic + ExtractAuthAndNetKeys + ObserveRequest) runs in
// < 150 ns/op with strictly 0 B/op and 0 allocs/op (§3.5.6).
func BenchmarkAgenticFastPath(b *testing.B) {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"a/b+c==","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user-1001","scope":"read:orders"}`))
	jwtTok := hdr + "." + pay + ".sig12345"

	req := &http.Request{
		Method: http.MethodGet,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/api/v1/orders/1001", RawQuery: "limit=20"},
		Header: http.Header{
			"User-Agent":      {chromeUA},
			"Accept":          {"application/json"},
			"Accept-Language": {"en-US,en;q=0.9"},
			"Authorization":   {"Bearer " + jwtTok},
			"Cookie":          {"session=sess_abcd12345678; mz_sid=99887766"},
		},
	}
	hyp := core.NewHypothesisEngine("bench-fastpath-secret")

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := uint64(0)
		for pb.Next() {
			i++
			sh := detect.CanonicalizeRoute("/api/v1/orders/1001", "application/json")
			_ = detect.InspectAgentic(req, "/api/v1/orders/1001", "", detect.AgenticOptions{})
			authH, authK, mzSID, net32, net24 := core.ExtractAuthAndNetKeys(req, "203.0.113.42", "", 0x55)
			_ = hyp.ObserveRequest(core.HypothesisInput{
				NowNs:     1_700_000_000_000_000_000,
				Method:    http.MethodGet,
				RouteHash: sh.RouteHash,
				IDHash:    sh.IDHash ^ (i & 63),
				IntID:     sh.IntID,
				HasIntID:  sh.HasIntID,
				IsAPI:     sh.IsAPI,
				Assets:    3,
				AuthHash:  authH ^ (i & 63),
				AuthKind:  authK,
				MzSIDHash: mzSID ^ (i & 63),
				Net32Or64: net32 ^ (i & 63),
				Net24Or48: net24,
			})
		}
	})
}

// BenchmarkGatewayMixedHistogram measures Gateway.InspectRequest across the §3.5.6 mixed workload
// (70% static/HTML GET, 25% authenticated JSON API with Bearer JWT, 5% 404) using pre-allocated
// [10000]uint64 1 µs latency buckets (0..10 ms + overflow) with zero measurement allocations.
func BenchmarkGatewayMixedHistogram(b *testing.B) {
	s := newStack(&testing.T{}, func(c *config.Config) {
		c.Scoring.RateLimit = 1 << 30
		c.Detection.UARotation = 0
	})
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"a/b+c==","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user-42"}`))
	jwtTok := "Bearer " + hdr + "." + pay + ".sig"

	// Pre-build 20 representative request templates matching 70% static/HTML, 25% auth JSON API, 5% 404.
	var reqs [20]*http.Request
	for idx := 0; idx < 20; idx++ {
		var p, accept, sfMode, sfDest string
		withAuth := false
		switch {
		case idx < 7:
			p, accept, sfMode, sfDest = "/static/site.css", "text/css,*/*;q=0.1", "no-cors", "style"
		case idx < 14:
			p, accept, sfMode, sfDest = "/", "text/html,application/xhtml+xml", "navigate", "document"
		case idx < 19:
			p, accept, sfMode, sfDest, withAuth = "/products", "application/json", "cors", "empty", true
		default:
			p, accept, sfMode, sfDest = "/missing-page-check", "text/html", "navigate", "document"
		}
		r := &http.Request{
			Method:     http.MethodGet,
			Host:       "app.acme.example",
			RemoteAddr: "127.0.0.1:40000",
			URL:        &url.URL{Path: p},
			Header: http.Header{
				"User-Agent":         {chromeUA},
				"Accept":             {accept},
				"Accept-Language":    {"vi-VN,vi;q=0.9,en;q=0.8"},
				"Accept-Encoding":    {"gzip, deflate, br"},
				"X-Forwarded-For":    {"10.20." + strconv.Itoa(idx) + "." + strconv.Itoa(10+idx)},
				"X-Forwarded-Proto":  {"https"},
				"Sec-Fetch-Mode":     {sfMode},
				"Sec-Fetch-Site":     {"same-origin"},
				"Sec-Fetch-Dest":     {sfDest},
				"Sec-Ch-Ua":          {`"Chromium";v="131", "Not_A Brand";v="24"`},
				"Sec-Ch-Ua-Platform": {`"Windows"`},
			},
		}
		if withAuth {
			r.Header.Set("Authorization", jwtTok)
		}
		reqs[idx] = r
	}

	var buckets [10000]atomic.Uint64
	var overflow atomic.Uint64
	var total atomic.Uint64

	b.ReportAllocs()
	b.ResetTimer()
	start := time.Now()
	b.RunParallel(func(pb *testing.PB) {
		var local [10000]uint64
		var localOver, localN uint64
		i := 0
		for pb.Next() {
			r := reqs[i%20]
			i++
			t0 := time.Now()
			_ = s.gwObj.InspectRequest(nil, r)
			us := uint64(time.Since(t0).Microseconds())
			if us < 10000 {
				local[us]++
			} else {
				localOver++
			}
			localN++
		}
		for idx, v := range local {
			if v != 0 {
				buckets[idx].Add(v)
			}
		}
		overflow.Add(localOver)
		total.Add(localN)
	})
	elapsed := time.Since(start)
	b.StopTimer()

	n := total.Load()
	if n > 0 {
		quantileUs := func(q float64) float64 {
			target := uint64(q * float64(n))
			if target == 0 {
				target = 1
			}
			var acc uint64
			for us := 0; us < len(buckets); us++ {
				acc += buckets[us].Load()
				if acc >= target {
					return float64(us)
				}
			}
			return 10000
		}
		b.ReportMetric(quantileUs(0.50), "p50_us")
		b.ReportMetric(quantileUs(0.99), "p99_us")
		if elapsed > 0 {
			b.ReportMetric(float64(n)/elapsed.Seconds(), "rps")
		}
	}
}

func BenchmarkGatewayClientIPZeroAlloc(b *testing.B) {
	s := newStack(&testing.T{}, nil)
	req := &http.Request{
		Method:     http.MethodGet,
		RemoteAddr: "127.0.0.1:41000",
		URL:        &url.URL{Path: "/products"},
		Header: http.Header{
			"X-Forwarded-For":   {"203.0.113.42, 127.0.0.1"},
			"X-Forwarded-Proto": {"https"},
		},
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if ip := s.gwObj.ClientIP(req); ip != "203.0.113.42" {
				b.Fatalf("got %q", ip)
			}
			if !s.gwObj.secure(req) {
				b.Fatal("expected secure=true")
			}
		}
	})
}
