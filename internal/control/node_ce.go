// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package control

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/runtimegate"
	"github.com/misecx/mazetrix/internal/siem"
	"github.com/misecx/mazetrix/internal/token"
	"github.com/misecx/mazetrix/internal/version"
)

// Node is the standalone control plane for Community Edition: it watches local
// events, dispatches alerts, writes local SIEM logs, exports STIX/EDL/evidence,
// and serves /metrics.
type Node struct {
	cfg               *config.Config
	store             *core.Store
	Alerter           *Alerter
	SIEM              *siem.Manager
	QuietModeFn       func() bool
	allowed           []*net.IPNet
	sharedIPs         []*net.IPNet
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
		cfg:       cfg,
		store:     store,
		Alerter:   NewAlerter(cfg.Control, baits),
		allowed:   parseCIDRs(cfg.AllowCIDRs),
		sharedIPs: parseCIDRs(cfg.SharedIPCIDRs),
		events:    make(chan core.Event, 8192),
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
		mgr.Emit(alertToSIEMRecord(a))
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
				n.SIEM.Emit(wireToSIEMRecord(w))
			}
			n.Alerter.Offer(w)
		}
	}
}

// RecordAudit writes an administrative audit record into the SIEM audit stream.
func (n *Node) RecordAudit(actor, role, action, target, detail string) {
	if n.SIEM == nil {
		return
	}
	sensor := ""
	if n.cfg != nil {
		sensor = n.cfg.SensorName
	}
	n.SIEM.Emit(siem.Record{
		Timestamp:   time.Now().UTC(),
		Stream:      "audit",
		AlertKind:   "admin_audit",
		Severity:    "low",
		Sensor:      sensor,
		Actor:       actor,
		Role:        role,
		AuditAction: action,
		AuditTarget: target,
		Detail:      detail,
	})
}

func (n *Node) effectiveExclusionCIDRs() (allowNets, sharedNets []*net.IPNet) {
	allowNets = n.allowed
	sharedNets = n.sharedIPs
	if n.store != nil {
		if c := n.store.Config(); c != nil {
			if len(c.AllowCIDRs) > 0 {
				allowNets = parseCIDRs(c.AllowCIDRs)
			}
			if len(c.SharedIPCIDRs) > 0 {
				sharedNets = parseCIDRs(c.SharedIPCIDRs)
			}
		}
	}
	return allowNets, sharedNets
}

func (n *Node) effectiveCfg() *config.Config {
	if n.store != nil {
		if c := n.store.Config(); c != nil {
			return c
		}
	}
	return n.cfg
}

func (n *Node) isExcludedFromExport(ip string, allowNets, sharedNets []*net.IPNet) bool {
	if inAnyCIDR(ip, allowNets) || inAnyCIDR(ip, sharedNets) {
		return true
	}
	if !IsSafeExternalBlockIP(ip, n.effectiveCfg(), n.store) {
		return true
	}
	return false
}

func (n *Node) authRequest(r *http.Request) (actor, role string, isAdmin, ok bool) {
	if n.tenantSessionAuth != nil {
		if a, rl, _, valid := n.tenantSessionAuth(r); valid {
			return a, rl, rl == "super_admin", true
		}
	}
	if n.sessionAuth != nil {
		if a, rl, valid := n.sessionAuth(r); valid {
			return a, rl, rl == "super_admin", true
		}
	}
	if n.cfg == nil || n.cfg.Admin.Token == "" {
		return "", "", false, false
	}
	want := []byte(n.cfg.Admin.Token)
	a := r.Header.Get("Authorization")
	if strings.HasPrefix(a, "Bearer ") && subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(a, "Bearer ")), want) == 1 {
		return "admin", "super_admin", true, true
	}
	return "", "", false, false
}

func (n *Node) adminAuthed(r *http.Request) bool {
	_, _, _, ok := n.authRequest(r)
	return ok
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

// Wrap protects /metrics and standalone SIEM/STIX/EDL/Evidence routes under AdminPrefix
// and delegates all UI/API traffic to dashboard.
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
			if stripped == "/metrics" || strings.HasPrefix(stripped, "/api/hub/") {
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
		if n.SIEM != nil {
			switch req.URL.Path {
			case "/api/hub/siem/status", "/api/hub/siem/sinks", "/api/hub/siem/test", "/api/hub/siem/replay",
				"/api/hub/logs/export", "/api/hub/alert-test", "/api/hub/stix", "/api/hub/edl", "/api/hub/evidence":
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.Header().Set("X-Frame-Options", "DENY")
				actor, role, isAdmin, ok := n.authRequest(req)
				if !ok {
					w.Header().Set("WWW-Authenticate", `Bearer realm="restricted"`)
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				auditFn := func(action, target, detail string) {
					n.RecordAudit(actor, role, action, target, detail)
				}
				switch req.URL.Path {
				case "/api/hub/siem/status":
					serveSIEMStatus(w, req, n.SIEM)
				case "/api/hub/siem/sinks":
					serveSIEMSinks(w, req, n.SIEM, nil, isAdmin, auditFn)
				case "/api/hub/siem/test":
					if !isAdmin {
						http.Error(w, "forbidden: siem test requires admin role", http.StatusForbidden)
						return
					}
					serveSIEMTest(w, req, n.SIEM, auditFn)
				case "/api/hub/siem/replay":
					if !isAdmin {
						http.Error(w, "forbidden: siem replay requires admin role", http.StatusForbidden)
						return
					}
					serveSIEMReplay(w, req, n.SIEM, auditFn)
				case "/api/hub/logs/export":
					sensor := ""
					if n.cfg != nil {
						sensor = n.cfg.SensorName
					}
					serveLogsExport(w, req, n.SIEM, sensor, auditFn)
				case "/api/hub/alert-test":
					if !isAdmin {
						http.Error(w, "forbidden: alert test requires admin role", http.StatusForbidden)
						return
					}
					res := n.Alerter.TestAlert(req.Context())
					auditFn("alert_test", "node_receivers", "standalone alerter connectivity test")
					writeJSON(w, res)
				case "/api/hub/edl":
					w.Header().Set("Content-Type", "text/plain; charset=utf-8")
					family := strings.ToLower(strings.TrimSpace(req.URL.Query().Get("family")))
					tier := strings.ToLower(strings.TrimSpace(req.URL.Query().Get("tier")))
					isChallengeTier := tier == "challenge"
					allowNets, sharedNets := n.effectiveExclusionCIDRs()
					seen := map[string]bool{}
					var ips []string
					for _, s := range n.store.ThreatSessions(isChallengeTier, 0) {
						if len(ips) >= maxEDLExportIPs {
							break
						}
						if s.IP == "" || seen[s.IP] || n.isExcludedFromExport(s.IP, allowNets, sharedNets) {
							continue
						}
						if isChallengeTier {
							if s.Level != "deceive" && s.Level != "challenge" {
								continue
							}
						} else {
							if s.Level != "deceive" {
								continue
							}
							interactive := n.store.IsIPTrappedFast(s.IP)
							if !interactive {
								for sig := range s.Signals {
									if isInteractiveSignal(sig) {
										interactive = true
										break
									}
								}
							}
							if !interactive {
								continue
							}
						}
						parsed := net.ParseIP(s.IP)
						if parsed == nil {
							continue
						}
						switch family {
						case "ipv4", "v4", "4":
							if parsed.To4() == nil {
								continue
							}
						case "ipv6", "v6", "6":
							if parsed.To4() != nil {
								continue
							}
						}
						seen[s.IP] = true
						ips = append(ips, s.IP)
					}
					sort.Strings(ips)
					if len(ips) > 0 {
						_, _ = w.Write([]byte(strings.Join(ips, "\n") + "\n"))
					}
				case "/api/hub/stix":
					now := time.Now().UTC().Format(time.RFC3339)
					idRef := stixUUID("identity", strings.ToLower(strings.ReplaceAll(version.Product, " ", "-"))+"-node")
					seenIDs := map[string]bool{idRef: true}
					objs := []map[string]any{{
						"type": "identity", "spec_version": "2.1", "id": idRef,
						"created": now, "modified": now, "name": version.Product + " Node", "identity_class": "system",
					}}
					allowNets, sharedNets := n.effectiveExclusionCIDRs()
					filterActor := strings.TrimSpace(req.URL.Query().Get("actor_id"))
					seen := map[string]bool{}
					if filterActor == "" {
						for _, s := range n.store.ThreatSessions(false, 0) {
							if len(seen) >= maxEDLExportIPs {
								break
							}
							if s.Level != "deceive" || s.IP == "" || seen[s.IP] || n.isExcludedFromExport(s.IP, allowNets, sharedNets) {
								continue
							}
							parsed := net.ParseIP(s.IP)
							if parsed == nil {
								continue
							}
							pattern := "[ipv4-addr:value = '" + s.IP + "']"
							if parsed.To4() == nil {
								pattern = "[ipv6-addr:value = '" + s.IP + "']"
							}
							seen[s.IP] = true
							indID := stixUUID("indicator", "ip|"+s.IP)
							seenIDs[indID] = true
							objs = append(objs, map[string]any{
								"type": "indicator", "spec_version": "2.1",
								"id": indID, "created_by_ref": idRef,
								"created": now, "modified": now, "name": "Trapped Attacker IP: " + s.IP,
								"indicator_types": []string{"malicious-activity"}, "pattern_type": "stix",
								"pattern": pattern, "valid_from": now,
								"labels": []string{"mazetrix", "trapped"},
							})
						}
					}
					for _, obj := range BuildStoreCampaignSTIXObjects(n.store, idRef, filterActor, now, seenIDs, func(ip string) bool {
						return n.isExcludedFromExport(ip, allowNets, sharedNets)
					}) {
						objs = append(objs, obj)
					}
					writeSTIXJSON(w, map[string]any{"type": "bundle", "id": stixUUID("bundle", now), "objects": objs})
				case "/api/hub/evidence":
					auditFn("evidence_export", "node", "exported standalone forensic bundle")
					recentAlerts, _, _, _ := n.Alerter.Recent(100)
					writeJSON(w, map[string]any{
						"generated_at": time.Now().UTC(),
						"sensor":       n.cfg.SensorName,
						"mode":         n.cfg.Mode,
						"summary":      n.store.Summary(),
						"sessions":     n.store.Sessions(200),
						"events":       n.store.Events(200),
						"alerts":       recentAlerts,
					})
				}
				return
			}
		}
		dashboard.ServeHTTP(w, r)
	})
}
