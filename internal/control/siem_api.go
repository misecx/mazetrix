// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package control

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/siem"
)

func alertToSIEMRecord(a Alert) siem.Record {
	return siem.Record{
		Timestamp: a.Time,
		Stream:    "alerts",
		EventID:   a.ID,
		AlertKind: a.Kind,
		Severity:  a.Severity,
		Ring:      a.Ring,
		Sensor:    a.Sensor,
		SrcIP:     a.IP,
		SessionID: a.Session,
		Placement: a.Placement,
		Account:   a.Account,
		Status:    a.Status,
		Detail:    a.Detail,
		Message:   a.Text,
	}
}

func wireToSIEMRecord(w Wire) siem.Record {
	kind := w.Signal
	if kind == "" {
		kind = w.Type
	}
	sev := "info"
	if w.Level == "deceive" || w.Points >= 50 {
		sev = "medium"
	} else if w.Level == "challenge" || w.Points >= 20 {
		sev = "low"
	}
	return siem.Record{
		Timestamp: w.Time,
		Stream:    "events",
		AlertKind: kind,
		Severity:  sev,
		Ring:      w.Ring,
		Sensor:    w.Sensor,
		SrcIP:     w.IP,
		SessionID: w.Session,
		Path:      w.Path,
		Points:    w.Points,
		Score:     w.Score,
		Level:     w.Level,
		UA:        w.UA,
		JA4:       w.FP,
		Site:      w.Site,
		Detail:    w.Detail,
	}
}

func serveSIEMStatus(w http.ResponseWriter, r *http.Request, mgr *siem.Manager) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	if mgr == nil {
		writeJSON(w, siem.ManagerStatus{Sinks: []siem.SinkStatus{}})
		return
	}
	writeJSON(w, mgr.Status())
}

// serveSIEMSinks handles live SIEM destination CRUD (GET list, POST upsert, PATCH enable/disable, DELETE remove).
func serveSIEMSinks(w http.ResponseWriter, r *http.Request, mgr *siem.Manager, checkEntitled func() error, isAdmin bool, audit func(action, target, detail string)) {
	if mgr == nil {
		http.Error(w, "siem manager not initialized", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"sinks": mgr.Status().Sinks})
	case http.MethodPost:
		if !isAdmin {
			http.Error(w, "forbidden: modifying SIEM sinks requires admin role", http.StatusForbidden)
			return
		}
		if checkEntitled != nil {
			if err := checkEntitled(); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
		}
		var sc config.SIEMSink
		if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&sc); err != nil {
			http.Error(w, "invalid sink JSON: "+err.Error(), http.StatusBadRequest)
			return
		}
		st, err := mgr.UpsertSink(sc)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if audit != nil {
			dest := st.Endpoint
			if dest == "" {
				dest = st.Path
			}
			audit("siem_sink_upsert", st.ID, fmt.Sprintf("type=%s format=%s dest=%s streams=%s enabled=%v",
				st.Type, st.Format, dest, strings.Join(st.Streams, ","), st.Enabled))
		}
		writeJSON(w, map[string]any{"status": "saved", "sink": st})
	case http.MethodPatch:
		if !isAdmin {
			http.Error(w, "forbidden: toggling SIEM sinks requires admin role", http.StatusForbidden)
			return
		}
		var req struct {
			ID      string `json:"id"`
			Enabled bool   `json:"enabled"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil || strings.TrimSpace(req.ID) == "" {
			http.Error(w, "id and enabled are required", http.StatusBadRequest)
			return
		}
		st, err := mgr.SetSinkEnabled(req.ID, req.Enabled)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		if audit != nil {
			audit("siem_sink_toggle", st.ID, fmt.Sprintf("enabled=%v", st.Enabled))
		}
		writeJSON(w, map[string]any{"status": "updated", "sink": st})
	case http.MethodDelete:
		if !isAdmin {
			http.Error(w, "forbidden: removing SIEM sinks requires admin role", http.StatusForbidden)
			return
		}
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			http.Error(w, "id query parameter is required", http.StatusBadRequest)
			return
		}
		if err := mgr.RemoveSink(id); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		if audit != nil {
			audit("siem_sink_delete", id, "removed runtime SIEM sink")
		}
		writeJSON(w, map[string]any{"status": "removed", "id": id})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func serveSIEMTest(w http.ResponseWriter, r *http.Request, mgr *siem.Manager, audit func(action, target, detail string)) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if mgr == nil {
		http.Error(w, "siem manager not initialized", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		SinkID string `json:"sink_id"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
	}
	sinkID := strings.TrimSpace(req.SinkID)
	results := mgr.TestSink(r.Context(), sinkID)
	okCount := 0
	for _, res := range results {
		if res.OK {
			okCount++
		}
	}
	target := sinkID
	if target == "" {
		target = "all_sinks"
	}
	if audit != nil {
		audit("siem_test", target, fmt.Sprintf("tested=%d ok=%d", len(results), okCount))
	}
	writeJSON(w, map[string]any{
		"tested":  len(results),
		"ok":      okCount,
		"results": results,
	})
}

func serveSIEMReplay(w http.ResponseWriter, r *http.Request, mgr *siem.Manager, audit func(action, target, detail string)) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if mgr == nil {
		http.Error(w, "siem manager not initialized", http.StatusServiceUnavailable)
		return
	}
	var req struct {
		SinkID string `json:"sink_id"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req)
	}
	sinkID := strings.TrimSpace(req.SinkID)
	n, err := mgr.ReplayDLQ(sinkID)
	if err != nil {
		http.Error(w, "dlq replay failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	target := sinkID
	if target == "" {
		target = "all_sinks"
	}
	if audit != nil {
		audit("siem_replay", target, fmt.Sprintf("replayed=%d", n))
	}
	writeJSON(w, map[string]any{
		"replayed": n,
		"sink_id":  sinkID,
	})
}

func serveLogsExport(w http.ResponseWriter, r *http.Request, mgr *siem.Manager, sensor string, audit func(action, target, detail string)) {
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	if mgr == nil || mgr.Logs() == nil {
		http.Error(w, "log store not initialized", http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	stream := strings.ToLower(strings.TrimSpace(q.Get("stream")))
	if stream == "" {
		stream = "alerts"
	}
	switch stream {
	case "alerts", "events", "audit", "health", "all":
	default:
		http.Error(w, "invalid stream (want alerts, events, audit, health, or all)", http.StatusBadRequest)
		return
	}

	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "wazuh_json"
	}
	switch format {
	case "wazuh_json", "json", "ecs", "ocsf", "cef", "leef", "rfc5424", "splunk_hec":
	default:
		http.Error(w, "invalid format (want wazuh_json, ecs, ocsf, cef, leef, rfc5424, or splunk_hec)", http.StatusBadRequest)
		return
	}

	var since, until time.Time
	if s := strings.TrimSpace(q.Get("since")); s != "" {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			http.Error(w, "bad since timestamp (want RFC3339)", http.StatusBadRequest)
			return
		}
		since = t
	}
	if u := strings.TrimSpace(q.Get("until")); u != "" {
		t, err := time.Parse(time.RFC3339, u)
		if err != nil {
			http.Error(w, "bad until timestamp (want RFC3339)", http.StatusBadRequest)
			return
		}
		until = t
	}

	limit := 5000
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 50000 {
			limit = n
		}
	}

	recs, err := mgr.Logs().Query(stream, since, until, limit)
	if err != nil {
		http.Error(w, "log query failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	host := sensor
	if host == "" {
		host, _ = os.Hostname()
	}
	if host == "" {
		host = "mazetrix"
	}

	ext := "jsonl"
	contentType := "application/x-ndjson; charset=utf-8"
	if format == "cef" || format == "leef" || format == "rfc5424" {
		ext = "log"
		contentType = "text/plain; charset=utf-8"
	}
	filename := fmt.Sprintf("mazetrix-%s-%s.%s", stream, format, ext)
	if audit != nil {
		audit("logs_export", stream, fmt.Sprintf("format=%s count=%d", format, len(recs)))
	}

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("X-Mazetrix-Record-Count", strconv.Itoa(len(recs)))
	w.WriteHeader(http.StatusOK)

	for _, rec := range recs {
		var line []byte
		var ferr error
		switch format {
		case "splunk_hec":
			line, ferr = siem.FormatSplunkHEC(rec, host, "mazetrix", "mazetrix:json")
		default:
			line, ferr = siem.FormatRecord(rec, format, host)
		}
		if ferr != nil || len(line) == 0 {
			continue
		}
		_, _ = w.Write(line)
		_, _ = w.Write([]byte{'\n'})
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func stixUUID(objType, seed string) string {
	sum := sha256.Sum256([]byte(objType + "|" + seed))
	sum[6] = (sum[6] & 0x0f) | 0x40 // version 4 layout
	sum[8] = (sum[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%s--%08x-%04x-%04x-%04x-%012x",
		objType, sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func isInteractiveSignal(sig string) bool {
	if strings.HasPrefix(sig, "payload_") || strings.HasPrefix(sig, "tcp_") {
		return true
	}
	switch sig {
	case "honeytoken_used", "bait_opened", "fake_login", "ai_canary", "canary_header", "protocol_canary",
		"honey_vuln_probe", "decoy_path", "trap_link", "decoy_account", "actor_linked_hard", "dns_canary", "mcp_tool_call":
		return true
	}
	return false
}

func parseCIDRs(list []string) []*net.IPNet {
	var out []*net.IPNet
	for _, s := range list {
		if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func inAnyCIDR(ip string, nets []*net.IPNet) bool {
	if len(nets) == 0 {
		return false
	}
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}
