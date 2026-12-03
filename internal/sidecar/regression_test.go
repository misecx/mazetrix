// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package sidecar

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/engine"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/token"
)

func TestSidecarLiveLogOnlyAndDefaultJA4HeaderP111(t *testing.T) {
	cfg := config.Default()
	cfg.Secret = "sidecar-p111-secret-0123456789"
	cfg.Mode = "sidecar"
	cfg.Detection.TLSFingerprintHeader = "" // leave empty to verify default propagation
	cfg.Detection.TrustConnectorJA4 = true
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	tok := token.New(cfg.Secret)
	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mz := maze.New(cfg, tok, nil)
	mz.SetConfigProvider(store.Config)
	dc := decoy.New(cfg, tok, mz, store)
	eng, err := engine.New(cfg, store, tok, mz, dc, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, eng)

	// 1. Default TLSFingerprintHeader must be propagated to store.Config() so Gateway.hello reads it.
	if got := eng.Store().Config().Detection.TLSFingerprintHeader; got != "X-JA4-Fingerprint" {
		t.Fatalf("store.Config().Detection.TLSFingerprintHeader = %q, want X-JA4-Fingerprint", got)
	}

	// Send Chrome UA with non-browser (curl/Go) JA4 via X-Mazetrix-JA4 -> must trigger tls_ua_mismatch score.
	reqJA4 := httptest.NewRequest(http.MethodGet, "/v1/auth_request", nil)
	reqJA4.Header.Set("X-Mazetrix-Orig-Method", http.MethodGet)
	reqJA4.Header.Set("X-Mazetrix-Orig-URI", "/")
	reqJA4.Header.Set("X-Mazetrix-Orig-Host", "app.example")
	reqJA4.Header.Set("X-Mazetrix-Client-IP", "198.51.100.61")
	reqJA4.Header.Set("X-Mazetrix-User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	reqJA4.Header.Set("X-Mazetrix-Accept", "text/html")
	reqJA4.Header.Set("X-Mazetrix-Accept-Lang", "en-US")
	reqJA4.Header.Set("X-Mazetrix-JA4", "t13d190900_9dc949149365_97f8aa674fd9") // Go/library JA4 (no h2 ALPN)
	rrJA4 := httptest.NewRecorder()
	srv.ServeHTTP(rrJA4, reqJA4)
	sessJA4 := store.Get("198.51.100.61", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	if store.Score(sessJA4) == 0 {
		t.Fatal("expected forwarded X-Mazetrix-JA4 to score tls_ua_mismatch after default header propagation")
	}

	// 2. Trap an IP hard via /.env -> F02 fast-path returns 418.
	trapReq := func(uri string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/v1/auth_request", nil)
		r.Header.Set("X-Mazetrix-Orig-Method", http.MethodGet)
		r.Header.Set("X-Mazetrix-Orig-URI", uri)
		r.Header.Set("X-Mazetrix-Orig-Host", "app.example")
		r.Header.Set("X-Mazetrix-Client-IP", "198.51.100.62")
		r.Header.Set("X-Mazetrix-User-Agent", "curl/8.5")
		rr := httptest.NewRecorder()
		srv.ServeHTTP(rr, r)
		return rr
	}
	if rr := trapReq("/.env"); rr.Code != http.StatusTeapot {
		t.Fatalf("initial /.env got %d, want 418", rr.Code)
	}
	if !store.IsIPTrappedFast("198.51.100.62") {
		t.Fatal("expected IP to be in fastTrapped cache")
	}
	if rr := trapReq("/"); rr.Code != http.StatusTeapot {
		t.Fatalf("trapped IP fast-path got %d, want 418", rr.Code)
	}

	// Switch live to monitor (log_only): F02 fast-path MUST immediately allow (200 OK).
	mon := *eng.Store().Config()
	if err := config.ApplyProfile(&mon, "monitor"); err != nil {
		t.Fatal(err)
	}
	eng.Store().SetConfig(&mon)
	if rr := trapReq("/"); rr.Code != http.StatusOK {
		t.Fatalf("after live switch to log_only, /v1/auth_request got %d, want 200", rr.Code)
	}

	// 3. P2-03: CONNECT through /v1/decoy must return 405, not 200.
	rej := httptest.NewRequest(http.MethodGet, "/v1/decoy/", nil)
	rej.Header.Set("X-Mazetrix-Orig-Method", http.MethodConnect)
	rej.Header.Set("X-Mazetrix-Orig-URI", "/")
	rej.Header.Set("X-Mazetrix-Orig-Host", "app.example")
	rej.Header.Set("X-Mazetrix-Client-IP", "198.51.100.63")
	rejRR := httptest.NewRecorder()
	srv.ServeHTTP(rejRR, rej)
	if rejRR.Code != http.StatusMethodNotAllowed {
		t.Fatalf("sidecar /v1/decoy CONNECT got %d, want 405", rejRR.Code)
	}
}

func TestSidecarQuietModeSuppressesCacheTrapAndBackoffP207(t *testing.T) {
	cfg := config.Default()
	cfg.Secret = "sidecar-p207-secret-0123456789"
	cfg.Mode = "sidecar"
	cfg.Sidecar.BackoffMode = "capped_tarpit"
	cfg.Sidecar.MaxCappedHoldSec = 5
	cfg.Deception.Escalation.CoolDownAction = "503_maint"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	tok := token.New(cfg.Secret)
	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	mz := maze.New(cfg, tok, nil)
	mz.SetConfigProvider(store.Config)
	dc := decoy.New(cfg, tok, mz, store)
	eng, err := engine.New(cfg, store, tok, mz, dc, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, eng)
	eng.SetQuietMode(true)

	// 1. /v1/auth_request on /.env while QuietMode=true must NOT emit X-Mazetrix-Cache-Trap: 1.
	authReq := httptest.NewRequest(http.MethodGet, "/v1/auth_request", nil)
	authReq.Header.Set("X-Mazetrix-Orig-Method", http.MethodGet)
	authReq.Header.Set("X-Mazetrix-Orig-URI", "/.env")
	authReq.Header.Set("X-Mazetrix-Orig-Host", "app.example")
	authReq.Header.Set("X-Mazetrix-Client-IP", "198.51.100.91")
	authReq.Header.Set("X-Mazetrix-User-Agent", "curl/8.5")
	authRR := httptest.NewRecorder()
	srv.ServeHTTP(authRR, authReq)
	if authRR.Code != http.StatusTeapot {
		t.Fatalf("QuietMode /v1/auth_request /.env got %d, want 418", authRR.Code)
	}
	if got := authRR.Header().Get("X-Mazetrix-Cache-Trap"); got != "" {
		t.Fatalf("QuietMode leaked X-Mazetrix-Cache-Trap=%q, want empty", got)
	}

	// 2. Follow-up /v1/decoy/.env must immediately return 503 cool-down without 5s capped_tarpit sleep.
	decoyReq := httptest.NewRequest(http.MethodGet, "/v1/decoy/.env", nil)
	decoyReq.Header.Set("X-Mazetrix-Orig-Method", http.MethodGet)
	decoyReq.Header.Set("X-Mazetrix-Orig-URI", "/.env")
	decoyReq.Header.Set("X-Mazetrix-Orig-Host", "app.example")
	decoyReq.Header.Set("X-Mazetrix-Client-IP", "198.51.100.91")
	decoyReq.Header.Set("X-Mazetrix-User-Agent", "curl/8.5")
	decoyRR := httptest.NewRecorder()
	srv.ServeHTTP(decoyRR, decoyReq)
	if decoyRR.Code != http.StatusServiceUnavailable {
		t.Fatalf("QuietMode /v1/decoy/.env got %d, want 503 cool-down", decoyRR.Code)
	}
}
