// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Command mazetrix-bench measures request latency through a URL with a fixed
// number of concurrent clients using pre-allocated [10000]uint64 1 µs latency
// histogram buckets (0..10 ms + overflow) and optional mixed keep-alive workloads.
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const histBuckets = 10000 // 1 µs buckets covering 0..9.999 ms + overflow

type result struct {
	URL        string  `json:"url"`
	Mix        bool    `json:"mixed_workload,omitempty"`
	Conc       int     `json:"concurrency"`
	Requests   uint64  `json:"requests"`
	Errors     int64   `json:"errors"`
	Overflow10 uint64  `json:"overflow_10ms,omitempty"`
	RPS        float64 `json:"rps"`
	P50        float64 `json:"p50_ms"`
	P90        float64 `json:"p90_ms"`
	P95        float64 `json:"p95_ms"`
	P99        float64 `json:"p99_ms"`
	P999       float64 `json:"p999_ms"`
	Max        float64 `json:"max_ms"`
	Mean       float64 `json:"mean_ms"`
	Bytes      int64   `json:"bytes"`
}

func main() {
	urlFlag := flag.String("url", "http://127.0.0.1:8080/", "target URL")
	conc := flag.Int("c", 16, "concurrent clients")
	dur := flag.Duration("d", 10*time.Second, "duration")
	warm := flag.Duration("warm", time.Second, "warm-up (not measured)")
	ua := flag.String("ua", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "User-Agent")
	ipHdr := flag.Bool("spread-ip", true, "send a distinct X-Forwarded-For per client (needs trusted_proxies)")
	gz := flag.Bool("gzip", true, "send Accept-Encoding: gzip like a browser")
	mix := flag.Bool("mix", false, "run mixed keep-alive workload (70% static/HTML GET, 25% auth JSON API with Bearer JWT, 5% 404)")
	asJSON := flag.Bool("json", false, "print JSON")
	flag.Parse()

	baseURL := strings.TrimRight(*urlFlag, "/")
	jwtHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"a/b+c==","typ":"JWT"}`))
	jwtPay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"bench-user-1001"}`))
	bearerTok := "Bearer " + jwtHdr + "." + jwtPay + ".sig"

	tr := &http.Transport{MaxIdleConns: *conc * 2, MaxIdleConnsPerHost: *conc * 2, DisableCompression: true}
	cl := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	var (
		buckets   [histBuckets]atomic.Uint64
		overflow  atomic.Uint64
		totalReqs atomic.Uint64
		sumUs     atomic.Uint64
		maxUs     atomic.Uint64
		errs      atomic.Int64
		bytes     atomic.Int64
	)

	measureFrom := time.Now().Add(*warm)
	stop := measureFrom.Add(*dur)
	var wg sync.WaitGroup
	for i := 0; i < *conc; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			var local [histBuckets]uint64
			var localOver, localN, localSum, localMax uint64
			ip := fmt.Sprintf("10.%d.%d.%d", 1+workerID/65536%200, workerID/256%256, 1+workerID%254)
			step := 0
			for time.Now().Before(stop) {
				targetURL := *urlFlag
				accept := "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
				expect404 := false
				withJWT := false
				if *mix {
					slot := step % 20
					step++
					switch {
					case slot < 7:
						targetURL = baseURL + "/static/site.css"
						accept = "text/css,*/*;q=0.1"
					case slot < 14:
						targetURL = baseURL + "/"
					case slot < 19:
						targetURL = baseURL + "/products"
						accept = "application/json"
						withJWT = true
					default:
						targetURL = baseURL + "/nonexistent-bench-404"
						expect404 = true
					}
				}
				req, _ := http.NewRequest(http.MethodGet, targetURL, nil)
				req.Header.Set("User-Agent", *ua)
				req.Header.Set("Accept", accept)
				req.Header.Set("Accept-Language", "vi-VN,vi;q=0.9,en;q=0.8")
				if withJWT {
					req.Header.Set("Authorization", bearerTok)
					req.Header.Set("Sec-Fetch-Mode", "cors")
					req.Header.Set("Sec-Fetch-Dest", "empty")
					req.Header.Set("Sec-Fetch-Site", "same-origin")
				} else if strings.HasSuffix(targetURL, ".css") {
					req.Header.Set("Sec-Fetch-Mode", "no-cors")
					req.Header.Set("Sec-Fetch-Dest", "style")
					req.Header.Set("Sec-Fetch-Site", "same-origin")
				} else {
					req.Header.Set("Sec-Fetch-Mode", "navigate")
					req.Header.Set("Sec-Fetch-Dest", "document")
					req.Header.Set("Sec-Fetch-Site", "none")
				}
				req.Header.Set("Sec-Ch-Ua", `"Chromium";v="131", "Not_A Brand";v="24"`)
				req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
				req.Header.Set("Sec-Ch-Ua-Platform", `"Linux"`)
				if *gz {
					req.Header.Set("Accept-Encoding", "gzip")
				}
				if *ipHdr {
					req.Header.Set("X-Forwarded-For", ip)
				}
				t0 := time.Now()
				resp, err := cl.Do(req)
				if err != nil {
					errs.Add(1)
					continue
				}
				n, _ := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				d := time.Since(t0)
				if resp.StatusCode >= 400 && !(expect404 && resp.StatusCode == http.StatusNotFound) {
					errs.Add(1)
				}
				if t0.After(measureFrom) {
					us := uint64(d.Microseconds())
					if us < histBuckets {
						local[us]++
					} else {
						localOver++
					}
					localN++
					localSum += us
					if us > localMax {
						localMax = us
					}
					bytes.Add(n)
				}
			}
			for bIdx, cnt := range local {
				if cnt != 0 {
					buckets[bIdx].Add(cnt)
				}
			}
			overflow.Add(localOver)
			totalReqs.Add(localN)
			sumUs.Add(localSum)
			for {
				cur := maxUs.Load()
				if localMax <= cur || maxUs.CompareAndSwap(cur, localMax) {
					break
				}
			}
		}(i)
	}
	wg.Wait()

	n := totalReqs.Load()
	q := func(p float64) float64 {
		if n == 0 {
			return 0
		}
		target := uint64(p * float64(n))
		if target == 0 {
			target = 1
		}
		var acc uint64
		for us := 0; us < histBuckets; us++ {
			acc += buckets[us].Load()
			if acc >= target {
				return float64(us) / 1000.0
			}
		}
		return float64(maxUs.Load()) / 1000.0
	}

	r := result{
		URL:        *urlFlag,
		Mix:        *mix,
		Conc:       *conc,
		Requests:   n,
		Errors:     errs.Load(),
		Overflow10: overflow.Load(),
		RPS:        float64(n) / dur.Seconds(),
		P50:        q(0.50),
		P90:        q(0.90),
		P95:        q(0.95),
		P99:        q(0.99),
		P999:       q(0.999),
		Max:        float64(maxUs.Load()) / 1000.0,
		Bytes:      bytes.Load(),
	}
	if n > 0 {
		r.Mean = (float64(sumUs.Load()) / float64(n)) / 1000.0
	}
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(r)
		return
	}
	fmt.Printf("%s c=%d n=%d err=%d rps=%.0f p50=%.3fms p90=%.3fms p95=%.3fms p99=%.3fms p99.9=%.3fms max=%.1fms\n",
		r.URL, r.Conc, r.Requests, r.Errors, r.RPS, r.P50, r.P90, r.P95, r.P99, r.P999, r.Max)
}
