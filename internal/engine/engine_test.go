// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package engine

import (
	"net/http/httptest"
	"testing"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
)

func TestUnifiedEngineInspectAndServeAction(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = "sidecar"
	cfg.Secret = "engine-test-secret-01234567"
	cfg.DataDir = ""
	cfg.Deception.MimicSite = false
	cfg.Detection.VerifyGoodBots = false
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tok := token.New(cfg.Secret)
	mz := maze.New(cfg, tok, nil)
	eng, err := New(cfg, store, tok, mz, decoy.New(cfg, tok, mz, store), tarpit.New(cfg.Tarpit))
	if err != nil {
		t.Fatal(err)
	}

	// Normal request -> allow.
	r1 := httptest.NewRequest("GET", "/products", nil)
	r1.RemoteAddr = "203.0.113.10:1234"
	r1.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36")
	r1.Header.Set("Accept", "text/html")
	r1.Header.Set("Accept-Language", "vi-VN")
	if dec := eng.Inspect(nil, r1); dec.Action != "allow" {
		t.Fatalf("normal user expected allow, got %+v", dec)
	}

	// Decoy path -> deceive + sidecar fast serve works cleanly.
	r2 := httptest.NewRequest("GET", "/.env", nil)
	r2.RemoteAddr = "198.51.100.77:1234"
	r2.Header.Set("User-Agent", "curl/8.5")
	dec := eng.Inspect(nil, r2)
	if dec.Action != "deceive" {
		t.Fatalf("attacker on /.env expected deceive, got %+v", dec)
	}
	rec := httptest.NewRecorder()
	eng.ServeAction(rec, r2, dec, true)
	if rec.Code != 200 || rec.Body.Len() == 0 {
		t.Fatalf("sidecar fast decoy failed: code=%d len=%d", rec.Code, rec.Body.Len())
	}
}
