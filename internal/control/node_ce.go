// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package control

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/runtimegate"
	"github.com/misecx/mazetrix/internal/siem"
	"github.com/misecx/mazetrix/internal/token"
)

// Node is the standalone control plane for Community Edition: it watches local
// events, dispatches alerts, writes local SIEM logs, and serves /metrics.
type Node struct {
	cfg               *config.Config
	store             *core.Store
	Alerter           *Alerter
	SIEM              *siem.Manager
	QuietModeFn       func() bool
	events            chan core.Event
	lost              atomic.Int64
	adminPrefix       atomic.Pointer[string]
	sessionAuth       func(*http.Request) (actor, role string, ok bool)
	tenantSessionAuth func(*http.Request) (actor, role, tenant string, ok bool)
}

func (n *Node) SetAdminPathPrefix(raw string) {
	norm, err := config.NormalizeAdminPathPrefix(raw)
	if err != nil {
		norm = ""
	}
	n.adminPrefix.Store(&norm)
}

func (n *Node) currentAdminPrefix() string {
	if p := n.adminPrefix.Load(); p != nil {
		return *p
	}
	if n.cfg != nil {
		return n.cfg.EffectiveAdminPathPrefix()
	}
	return ""
}

func (n *Node) SetSessionValidator(fn func(*http.Request) (actor, role string, ok bool)) {
	n.sessionAuth = fn
}

func (n *Node) SetTenantSessionValidator(fn func(*http.Request) (actor, role, tenant string, ok bool)) {
	n.tenantSessionAuth = fn
}

// Start wires the single-node control plane into store.
func Start(ctx context.Context, cfg *config.Config, store *core.Store, _ *token.Maker, baits runtimegate.BeaconRegistry) (*Node, error) {
	n := &Node{
		cfg:     cfg,
		store:   store,
		Alerter: NewAlerter(cfg.Control, baits),
		events:  make(chan core.Event, 8192),
	}
	if cfg != nil {
		n.SetAdminPathPrefix(cfg.EffectiveAdminPathPrefix())
	}
	mgr, err := siem.NewManager(ctx, cfg.DataDir, cfg.SIEM)
	if err != nil {
		return nil, err
	}
	n.SIEM = mgr
	n.Alerter.SetOnAlert(func(a Alert) {
		mgr.Emit(siem.Record{
			Timestamp: a.Time,
			Stream:    "alerts",
			EventID:   a.ID,
			AlertKind: a.Kind,
			Severity:  a.Severity,
			Ring:      a.Ring,
			Sensor:    a.Sensor,
			SrcIP:     a.IP,
			SessionID: a.Session,
			Detail:    a.Detail,
			Message:   a.Text,
			Status:    a.Status,
		})
	})
	store.AddSink(n)
	go n.loop(ctx)
	return n, nil
}

func (n *Node) OnEvent(ev core.Event) {
	select {
	case n.events <- ev:
	default:
		n.lost.Add(1)
	}
}

func (n *Node) Lost() int64 { return n.lost.Load() }

func (n *Node) MetricsHandler() http.Handler {
	return NewMetricsHandler(MetricsConfig{Store: n.store, Node: n})
}

func (n *Node) loop(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	pruneTick := time.NewTicker(1 * time.Hour)
	defer pruneTick.Stop()
	for {
		select {
		case <-ctx.Done():
			if n.SIEM != nil {
				n.SIEM.Close()
			}
			return
		case <-tick.C:
			if n.SIEM != nil && n.SIEM.Logs() != nil {
				n.SIEM.Logs().Flush()
			}
		case <-pruneTick.C:
			if n.SIEM != nil {
				n.SIEM.Maintain()
			}
		case ev := <-n.events:
			w := Wire{Event: ev, Sensor: n.cfg.SensorName, Ring: n.cfg.Ring}
			if n.SIEM != nil {
				n.SIEM.Emit(siem.Record{
					Timestamp: w.Time,
					Stream:    "events",
					AlertKind: w.Type,
					Severity:  "info",
					Ring:      w.Ring,
					Sensor:    w.Sensor,
					SrcIP:     w.IP,
					SessionID: w.Session,
					Detail:    w.Detail,
				})
			}
			n.Alerter.Offer(w)
		}
	}
}

func (n *Node) RecordAudit(actor, role, action, target, detail string) {
	if n.SIEM == nil {
		return
	}
	sensor := ""
	if n.cfg != nil {
		sensor = n.cfg.SensorName
	}
	n.SIEM.Emit(siem.Record{
		Timestamp: time.Now().UTC(),
		Stream:    "audit",
		AlertKind: action,
		Severity:  "info",
		Sensor:    sensor,
		Detail:    actor + " (" + role + ") -> " + target + ": " + detail,
	})
}

func (n *Node) adminAuthed(r *http.Request) bool {
	if n.tenantSessionAuth != nil {
		if _, _, _, valid := n.tenantSessionAuth(r); valid {
			return true
		}
	}
	if n.sessionAuth != nil {
		if _, _, valid := n.sessionAuth(r); valid {
			return true
		}
	}
	if n.cfg == nil || n.cfg.Admin.Token == "" {
		return false
	}
	want := []byte(n.cfg.Admin.Token)
	a := r.Header.Get("Authorization")
	return strings.HasPrefix(a, "Bearer ") && subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(a, "Bearer ")), want) == 1
}

func hasWrapTraversal(r *http.Request) bool {
	for _, s := range []string{r.URL.Path, r.URL.RawPath} {
		if s == "" {
			continue
		}
		if strings.Contains(s, "..") || strings.Contains(s, `\`) || strings.Contains(s, "//") || strings.ContainsRune(s, 0) {
			return true
		}
		low := strings.ToLower(s)
		if strings.Contains(low, "%2e") || strings.Contains(low, "%2f") || strings.Contains(low, "%5c") || strings.Contains(low, "%00") {
			return true
		}
	}
	return false
}

// Wrap protects /metrics under AdminPrefix and delegates all UI/API traffic to dashboard.
func (n *Node) Wrap(dashboard http.Handler) http.Handler {
	metrics := n.MetricsHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasWrapTraversal(r) {
			http.NotFound(w, r)
			return
		}
		prefix := n.currentAdminPrefix()
		req := r
		if prefix != "" {
			if !strings.HasPrefix(r.URL.Path, prefix+"/") {
				dashboard.ServeHTTP(w, r)
				return
			}
			stripped := strings.TrimPrefix(r.URL.Path, prefix)
			if stripped == "/metrics" {
				req = r.Clone(r.Context())
				req.URL.Path = stripped
				req.URL.RawPath = ""
			}
		}
		if req.URL.Path == "/metrics" {
			if !n.adminAuthed(req) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="restricted"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			metrics.ServeHTTP(w, req)
			return
		}
		dashboard.ServeHTTP(w, r)
	})
}
