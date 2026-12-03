// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package control

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/siem"
)

var globalSidecarFailOpen atomic.Int64

func IncSidecarFailOpen() { globalSidecarFailOpen.Add(1) }
func SidecarFailOpenTotal() int64 { return globalSidecarFailOpen.Load() }

type MetricsConfig struct {
	Store           *core.Store
	Node            *Node
	SidecarFailOpen func() int64
}

func NewMetricsHandler(mc MetricsConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		var (
			requestsTotal    int64
			decoyRequests    int64
			trappedSessions  int
			honeytokenUses   int64
			heldSecondsTotal float64
			droppedEvents    int64
			hubAlertsTotal   int64
			sidecarFailOpen  int64
			siemSentTotal    int64
			siemFailedTotal  int64
			siemSpoolBytes   int64
			storageDiskBytes int64
			quietModeActive  = 0
		)
		if mc.Store != nil {
			sum := mc.Store.Summary()
			requestsTotal = sum.Requests
			decoyRequests = sum.DecoyRequests
			trappedSessions = sum.Levels["deceive"]
			honeytokenUses = sum.HoneytokenUses
			heldSecondsTotal = sum.HeldSec + sum.TCPHeldSec
			droppedEvents = sum.DroppedEvents
		}
		var siemMgr *siem.Manager
		if mc.Node != nil {
			droppedEvents += mc.Node.Lost()
			if mc.Node.Alerter != nil {
				hubAlertsTotal = mc.Node.Alerter.TotalAlerts()
			}
			siemMgr = mc.Node.SIEM
			if mc.Node.QuietModeFn != nil && mc.Node.QuietModeFn() {
				quietModeActive = 1
			}
		}
		if siemMgr != nil {
			siemSentTotal, siemFailedTotal, siemSpoolBytes, storageDiskBytes = siemMgr.Totals()
		}
		if mc.SidecarFailOpen != nil {
			sidecarFailOpen = mc.SidecarFailOpen()
		} else {
			sidecarFailOpen = globalSidecarFailOpen.Load()
		}

		var b strings.Builder
		b.Grow(1536)
		writeMetric(&b, "mazetrix_requests_total", "counter", "Total HTTP requests observed.", fmt.Sprintf("%d", requestsTotal))
		writeMetric(&b, "mazetrix_decoy_requests_total", "counter", "Total requests served from isolated deception handlers.", fmt.Sprintf("%d", decoyRequests))
		writeMetric(&b, "mazetrix_trapped_sessions", "gauge", "Current active sessions in deception state.", fmt.Sprintf("%d", trappedSessions))
		writeMetric(&b, "mazetrix_honeytoken_uses_total", "counter", "Total verified honeytoken presentations detected.", fmt.Sprintf("%d", honeytokenUses))
		writeMetric(&b, "mazetrix_attacker_held_seconds_total", "counter", "Cumulative attacker seconds held by tarpits.", fmt.Sprintf("%.3f", heldSecondsTotal))
		writeMetric(&b, "mazetrix_dropped_events_total", "counter", "Total telemetry events dropped.", fmt.Sprintf("%d", droppedEvents))
		writeMetric(&b, "mazetrix_hub_alerts_total", "counter", "Total deduplicated alerts generated.", fmt.Sprintf("%d", hubAlertsTotal))
		writeMetric(&b, "mazetrix_sidecar_failopen_total", "counter", "Total sidecar inspections that failed open.", fmt.Sprintf("%d", sidecarFailOpen))
		writeMetric(&b, "mazetrix_siem_sent_total", "counter", "Total telemetry records delivered to SIEM sinks.", fmt.Sprintf("%d", siemSentTotal))
		writeMetric(&b, "mazetrix_siem_failed_total", "counter", "Total telemetry records sent to DLQ.", fmt.Sprintf("%d", siemFailedTotal))
		writeMetric(&b, "mazetrix_siem_spool_bytes", "gauge", "Current queued bytes in SIEM sink spools.", fmt.Sprintf("%d", siemSpoolBytes))
		writeMetric(&b, "mazetrix_storage_disk_bytes", "gauge", "Current disk bytes used across local SIEM logs.", fmt.Sprintf("%d", storageDiskBytes))
		writeMetric(&b, "mazetrix_quiet_mode_active", "gauge", "Whether Quiet Shield kill-switch is active.", fmt.Sprintf("%d", quietModeActive))

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(b.String()))
		}
	})
}

func writeMetric(b *strings.Builder, name, typ, help, val string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n%s %s\n", name, help, name, typ, name, val)
}
