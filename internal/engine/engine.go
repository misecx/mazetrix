// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package engine exposes the unified Misoft Mazetrix core decision and deception
// engine shared identically by Model 1 (Customer Server Add-on / mode: sidecar)
// and Model 2 (Standalone Edge Gateway / mode: gateway).
package engine

import (
	"net/http"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/gateway"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
)

// Decision aliases gateway.DecisionResult so callers depend only on engine.
type Decision = gateway.DecisionResult

// Engine wraps the transport-independent inspection, scoring, PoW, and deception core.
type Engine struct {
	gw *gateway.Gateway
}

// New creates a unified Mazetrix engine instance. For sidecar mode where no upstream
// proxying is required, a placeholder loopback upstream is accepted cleanly and loopback
// thin connectors are trusted for forwarded client IP / JA4 / scheme metadata.
func New(cfg *config.Config, store *core.Store, tok *token.Maker, mz *maze.Maze, dc *decoy.Decoys, tp *tarpit.Tarpit) (*Engine, error) {
	c := *cfg
	if c.Upstream == "" {
		c.Upstream = "http://127.0.0.1:1"
	}
	if c.Mode == "sidecar" {
		// Always trust loopback connector hops (clone.RemoteAddr = 127.0.0.1:0) in addition
		// to any customer-configured upstream WAF/CDN CIDRs (e.g. Cloudrity, Cloudflare, F5).
		tpCopy := append([]string(nil), c.TrustedProxies...)
		hasV4, hasV6 := false, false
		for _, cidr := range tpCopy {
			if cidr == "127.0.0.0/8" || cidr == "127.0.0.1/32" {
				hasV4 = true
			}
			if cidr == "::1/128" {
				hasV6 = true
			}
		}
		if !hasV4 {
			tpCopy = append(tpCopy, "127.0.0.0/8")
		}
		if !hasV6 {
			tpCopy = append(tpCopy, "::1/128")
		}
		c.TrustedProxies = tpCopy
		if c.Detection.TLSFingerprintHeader == "" {
			c.Detection.TLSFingerprintHeader = "X-JA4-Fingerprint"
		}
		if store != nil {
			store.SetConfig(&c)
		}
	}
	gw, err := gateway.New(&c, store, tok, mz, dc, tp)
	if err != nil {
		return nil, err
	}
	return &Engine{gw: gw}, nil
}

// FromGateway wraps an existing Gateway as a unified Engine.
func FromGateway(gw *gateway.Gateway) *Engine { return &Engine{gw: gw} }

// Gateway returns the underlying Gateway implementation.
func (e *Engine) Gateway() *gateway.Gateway { return e.gw }

// Store returns the bounded LRU session store.
func (e *Engine) Store() *core.Store { return e.gw.Store() }

// SetQuietMode toggles Ring 1 Quiet Shield live on the unified engine.
func (e *Engine) SetQuietMode(on bool) { e.gw.SetQuietMode(on) }

// QuietMode reports whether Ring 1 Quiet Shield is active.
func (e *Engine) QuietMode() bool { return e.gw.QuietMode() }

// RefreshRuntimeConfig recompiles live CIDR tables and syncs tarpit timeouts on the engine gateway.
func (e *Engine) RefreshRuntimeConfig() {
	if e != nil && e.gw != nil {
		e.gw.RefreshRuntimeConfig()
	}
}

// Inspect evaluates a normalized request and returns the Mazetrix action decision.
func (e *Engine) Inspect(w http.ResponseWriter, r *http.Request) gateway.DecisionResult {
	return e.gw.InspectRequest(w, r)
}

// ServeAction renders an internal, challenge, or deception response.
// When sidecarMode is true, anti-worker-drain protections (async backoff / fast decoy) apply.
func (e *Engine) ServeAction(w http.ResponseWriter, r *http.Request, dec gateway.DecisionResult, sidecarMode bool) {
	e.gw.ServeAction(w, r, dec, sidecarMode)
}
