// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package sidecar

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/engine"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
)

type discardResponseWriter struct {
	hdr  http.Header
	code int
}

func (d *discardResponseWriter) Header() http.Header         { return d.hdr }
func (d *discardResponseWriter) WriteHeader(code int)        { d.code = code }
func (d *discardResponseWriter) Write(b []byte) (int, error) { return len(b), nil }

func newSidecarBenchStack(b *testing.B) (*Server, *core.Store) {
	b.Helper()
	cfg := config.Default()
	cfg.Mode = "sidecar"
	cfg.Upstream = "http://127.0.0.1:8081"
	cfg.DataDir = ""
	cfg.Secret = "sidecar-bench-master-secret-2026-key"
	cfg.TrustedProxies = []string{"127.0.0.0/8"}
	cfg.Scoring.RateLimit = 1 << 30
	cfg.Detection.UARotation = 0
	cfg.Detection.VerifyGoodBots = false
	cfg.Sidecar.ConnectorToken = "bench-sidecar-token"
	if err := cfg.Validate(); err != nil {
		b.Fatal(err)
	}
	st, err := core.NewStore(cfg)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { st.Close() })
	tok := token.New(cfg.Secret)
	mz := maze.New(cfg, tok, nil)
	eng, err := engine.New(cfg, st, tok, mz, decoy.New(cfg, tok, mz, st), tarpit.New(cfg.Tarpit))
	if err != nil {
		b.Fatal(err)
	}
	return New(cfg, eng), st
}

func BenchmarkSidecarAuthRequestClean(b *testing.B) {
	sc, _ := newSidecarBenchStack(b)
	const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	var reqs [16]*http.Request
	for i := 0; i < 16; i++ {
		uri := "/products"
		accept := "text/html,application/xhtml+xml"
		sfMode := "navigate"
		sfDest := "document"
		if i%2 == 0 {
			uri = "/static/site.css"
			accept = "text/css,*/*;q=0.1"
			sfMode = "no-cors"
			sfDest = "style"
		}
		reqs[i] = &http.Request{
			Method:     http.MethodGet,
			Host:       "127.0.0.1:9081",
			RemoteAddr: "127.0.0.1:51000",
			URL:        &url.URL{Path: "/v1/auth_request"},
			Header: http.Header{
				"X-Mazetrix-Connector-Token": {"bench-sidecar-token"},
				"X-Mazetrix-Client-IP":       {"203.0.113." + strconv.Itoa(10+i)},
				"X-Mazetrix-Orig-Method":     {"GET"},
				"X-Mazetrix-Orig-URI":        {uri},
				"X-Mazetrix-Orig-Host":       {"app.acme.example"},
				"X-Mazetrix-Scheme":          {"https"},
				"X-Mazetrix-User-Agent":      {browserUA},
				"X-Mazetrix-Accept":          {accept},
				"X-Mazetrix-Accept-Lang":     {"en-US,en;q=0.9"},
				"Accept-Encoding":            {"gzip, deflate, br"},
				"Sec-Fetch-Mode":             {sfMode},
				"Sec-Fetch-Site":             {"same-origin"},
				"Sec-Fetch-Dest":             {sfDest},
				"Sec-Ch-Ua":                  {`"Chromium";v="131", "Not_A Brand";v="24"`},
				"Sec-Ch-Ua-Platform":         {`"Windows"`},
			},
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		rw := &discardResponseWriter{hdr: make(http.Header, 4)}
		i := 0
		for pb.Next() {
			clear(rw.hdr)
			rw.code = 0
			sc.ServeHTTP(rw, reqs[i&15])
			if rw.code != http.StatusOK {
				b.Fatalf("unexpected status %d", rw.code)
			}
			i++
		}
	})
}

func BenchmarkSidecarAuthRequestTrappedFastPath(b *testing.B) {
	sc, st := newSidecarBenchStack(b)
	trappedSess := st.Get("198.51.100.77", "sqlmap/1.8")
	st.Signal(trappedSess, "decoy_path", 100, "/.env", "trapped")

	req := &http.Request{
		Method:     http.MethodGet,
		Host:       "127.0.0.1:9081",
		RemoteAddr: "127.0.0.1:51001",
		URL:        &url.URL{Path: "/v1/auth_request"},
		Header: http.Header{
			"X-Mazetrix-Connector-Token": {"bench-sidecar-token"},
			"X-Mazetrix-Client-IP":       {"198.51.100.77"},
			"X-Mazetrix-Orig-Method":     {"GET"},
			"X-Mazetrix-Orig-URI":        {"/api/v1/orders"},
			"X-Mazetrix-Orig-Host":       {"app.acme.example"},
			"X-Mazetrix-User-Agent":      {"sqlmap/1.8"},
		},
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		rw := &discardResponseWriter{hdr: make(http.Header, 4)}
		for pb.Next() {
			clear(rw.hdr)
			rw.code = 0
			sc.ServeHTTP(rw, req)
			if rw.code != http.StatusTeapot {
				b.Fatalf("unexpected status %d", rw.code)
			}
		}
	})
}
