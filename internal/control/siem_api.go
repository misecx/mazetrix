// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package control

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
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
	case "wazuh_json", "json", "ecs", "ocsf", "ocsf_1_3", "cef", "leef", "rfc5424", "splunk_hec":
	default:
		http.Error(w, "invalid format (want wazuh_json, ecs, ocsf, ocsf_1_3, cef, leef, rfc5424, or splunk_hec)", http.StatusBadRequest)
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

func writeSTIXJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/stix+json;version=2.1")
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

var nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

func parseCanonicalPrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("empty IP/CIDR target")
	}
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		if pfx.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("IPv6 zone identifiers are not permitted in %q", raw)
		}
		if pfx.Addr().Is4In6() {
			if pfx.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("IPv4-mapped IPv6 prefix %q must have prefix >= /120", raw)
			}
			v4 := pfx.Addr().Unmap()
			return netip.PrefixFrom(v4, pfx.Bits()-96).Masked(), nil
		}
		return pfx.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP address %q: %w", raw, err)
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("IPv6 zone identifiers are not permitted in %q", raw)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

const maxEDLExportIPs = 10000

var wellKnownPublicDNSAddrs = []netip.Addr{
	netip.MustParseAddr("8.8.8.8"),
	netip.MustParseAddr("8.8.4.4"),
	netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("1.0.0.1"),
	netip.MustParseAddr("9.9.9.9"),
	netip.MustParseAddr("149.112.112.112"),
	netip.MustParseAddr("2001:4860:4860::8888"),
	netip.MustParseAddr("2001:4860:4860::8844"),
	netip.MustParseAddr("2606:4700:4700::1111"),
	netip.MustParseAddr("2606:4700:4700::1001"),
	netip.MustParseAddr("2620:fe::fe"),
	netip.MustParseAddr("2620:fe::9"),
}

func isWellKnownPublicDNSAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, dnsAddr := range wellKnownPublicDNSAddrs {
		if addr == dnsAddr {
			return true
		}
	}
	return false
}

func addrInCIDRStrings(addr netip.Addr, entries []string) bool {
	if len(entries) == 0 {
		return false
	}
	addr = addr.Unmap()
	for _, entry := range entries {
		pfx, err := parseCanonicalPrefix(entry)
		if err != nil {
			continue
		}
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func extractUpstreamLiteralAddr(rawUpstream string) (netip.Addr, bool) {
	s := strings.TrimSpace(rawUpstream)
	if s == "" {
		return netip.Addr{}, false
	}
	host := s
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			host = u.Hostname()
		}
	} else if h, _, err := net.SplitHostPort(s); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if idx := strings.IndexByte(host, '%'); idx >= 0 {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsValid() {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// IsSafeExternalBlockIP enforces the AB-3 anti-weaponization guard for every external firewall EDL,
// STIX indicator export, and SOAR quarantine target. It rejects non-global-unicast, RFC1918, loopback,
// link-local/IMDS, multicast, RFC 6598 CGNAT 100.64.0.0/10, IPv6 ULA fc00::/7, NAT64, well-known public
// DNS resolvers (8.8.8.8, 1.1.1.1, 9.9.9.9, etc.), configured Allow/Shared/TrustedProxy/EdgeProxy/DNSResolver
// CIDRs, literal upstream origin IPs, and runtime dynamic allow/CGNAT sets.
func IsSafeExternalBlockIP(rawIP string, cfg *config.Config, store *core.Store) bool {
	s := strings.TrimSpace(rawIP)
	if s == "" {
		return false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if nat64WellKnownPrefix.Contains(addr) {
		return false
	}
	addr = addr.Unmap()
	stdIP := net.IP(addr.AsSlice())
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() ||
		addr.IsUnspecified() || config.IsBlockedCloudLLMIP(stdIP) {
		return false
	}
	if isWellKnownPublicDNSAddr(addr) {
		return false
	}
	if cfg == nil && store != nil {
		cfg = store.Config()
	}
	if cfg != nil {
		if addrInCIDRStrings(addr, cfg.AllowCIDRs) ||
			addrInCIDRStrings(addr, cfg.SharedIPCIDRs) ||
			addrInCIDRStrings(addr, cfg.TrustedProxies) ||
			addrInCIDRStrings(addr, cfg.Network.EdgeProxyCIDRs) ||
			addrInCIDRStrings(addr, cfg.Internal.DNSResolverCIDRs) ||
			addrInCIDRStrings(addr, cfg.Detection.SanctionedAudit.AllowedCIDRs) {
			return false
		}
		if upAddr, ok := extractUpstreamLiteralAddr(cfg.Upstream); ok && upAddr == addr {
			return false
		}
		for i := range cfg.Sites {
			if upAddr, ok := extractUpstreamLiteralAddr(cfg.Sites[i].Upstream); ok && upAddr == addr {
				return false
			}
		}
	}
	if store != nil {
		canon := addr.String()
		if store.IsDynamicAllowed(canon) || (canon != s && store.IsDynamicAllowed(s)) {
			return false
		}
		if store.IsDynamicSharedIP(canon) || (canon != s && store.IsDynamicSharedIP(s)) {
			return false
		}
	}
	return true
}

// ValidateQuarantineTarget strictly validates an IP or CIDR proposed for quarantine/release/EDL push (F1-B / T48 / AB-3).
// It rejects 0.0.0.0/0, ::/0, IPv4 prefixes < /24, IPv6 prefixes < /48, non-global-unicast addresses,
// RFC1918, loopback, link-local/IMDS, CGNAT 100.64.0.0/10, IPv6 ULA fc00::/7, NAT64, well-known public
// DNS resolvers, and any overlap with configured AllowCIDRs or TrustedProxies.
func ValidateQuarantineTarget(rawTarget string, allowCIDRs, trustedProxies []string) (netip.Prefix, error) {
	pfx, err := parseCanonicalPrefix(rawTarget)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr := pfx.Addr()
	if !addr.IsValid() || pfx.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("default/zero-length route %q is forbidden", rawTarget)
	}
	if nat64WellKnownPrefix.Contains(addr) {
		return netip.Prefix{}, fmt.Errorf("NAT64 prefix %q is not eligible for quarantine", rawTarget)
	}
	if !IsSafeExternalBlockIP(addr.String(), nil, nil) {
		return netip.Prefix{}, fmt.Errorf("target %q is not a safe public external block address", rawTarget)
	}
	if addr.Is4() {
		if pfx.Bits() < 24 {
			return netip.Prefix{}, fmt.Errorf("IPv4 prefix %q is broader than /24 blast-radius floor", rawTarget)
		}
	} else {
		if pfx.Bits() < 48 {
			return netip.Prefix{}, fmt.Errorf("IPv6 prefix %q is broader than /48 blast-radius floor", rawTarget)
		}
	}
	for _, dnsAddr := range wellKnownPublicDNSAddrs {
		if pfx.Contains(dnsAddr) {
			return netip.Prefix{}, fmt.Errorf("target %q overlaps protected public DNS resolver %s", rawTarget, dnsAddr)
		}
	}
	for _, listName := range []struct {
		label string
		cidrs []string
	}{
		{"allow_cidrs", allowCIDRs},
		{"trusted_proxies", trustedProxies},
	} {
		for _, entry := range listName.cidrs {
			prot, perr := parseCanonicalPrefix(entry)
			if perr != nil {
				continue
			}
			if pfx.Overlaps(prot) {
				return netip.Prefix{}, fmt.Errorf("target %q overlaps protected %s entry %q", rawTarget, listName.label, entry)
			}
		}
	}
	return pfx, nil
}

func appendUniqueSTIXObject(dst []map[string]any, seen map[string]bool, obj map[string]any) []map[string]any {
	id, _ := obj["id"].(string)
	if id == "" || seen[id] {
		return dst
	}
	seen[id] = true
	return append(dst, obj)
}

// BuildStoreCampaignSTIXObjects constructs connected STIX 2.1 campaign graph objects
// (intrusion-set, campaign, indicator, attack-pattern, ipv4-addr/ipv6-addr, observed-data, relationship)
// from live forensic actor/session campaigns while filtering excluded IPs.
func BuildStoreCampaignSTIXObjects(store *core.Store, identityID, filterActorID, ts string, seenIDs map[string]bool, isExcluded func(ip string) bool) []map[string]any {
	if store == nil {
		return nil
	}
	if seenIDs == nil {
		seenIDs = map[string]bool{}
	}
	filterActorID = strings.TrimSpace(filterActorID)
	roster := store.SnapshotForensicRoster(64)
	var out []map[string]any

	for _, item := range roster {
		if filterActorID != "" && item.ID != filterActorID {
			continue
		}
		if item.Level != "deceive" && item.MaxAIConfidence < 50 && !item.HardLinked {
			continue
		}
		rawIPs := make([]string, 0, len(item.IPs)+1)
		if item.PrimaryIP != "" {
			rawIPs = append(rawIPs, item.PrimaryIP)
		}
		rawIPs = append(rawIPs, item.IPs...)
		ipSeen := map[string]bool{}
		var cleanIPs []string
		for _, ip := range rawIPs {
			ip = strings.TrimSpace(ip)
			if ip == "" || ipSeen[ip] || net.ParseIP(ip) == nil {
				continue
			}
			if isExcluded != nil && isExcluded(ip) {
				continue
			}
			ipSeen[ip] = true
			cleanIPs = append(cleanIPs, ip)
		}
		if len(cleanIPs) == 0 {
			continue
		}
		sort.Strings(cleanIPs)

		firstTS := ts
		if !item.FirstSeen.IsZero() {
			firstTS = item.FirstSeen.UTC().Format(time.RFC3339)
		}
		lastTS := ts
		if !item.LastSeen.IsZero() {
			lastTS = item.LastSeen.UTC().Format(time.RFC3339)
		}
		if lastTS < firstTS {
			lastTS = firstTS
		}

		fwFam := siem.InferFrameworkFamily(item.TopSignals, "")
		if fwFam == "" && item.MaxAIConfidence >= 50 {
			fwFam = "autonomous_ai_agent"
		}
		intrusionID := stixUUID("intrusion-set", "actor|"+item.ID)
		campaignID := stixUUID("campaign", "campaign|"+item.ID)

		aliases := []string{item.ID}
		if fwFam != "" {
			aliases = append(aliases, fwFam)
		}
		out = appendUniqueSTIXObject(out, seenIDs, map[string]any{
			"type":               "intrusion-set",
			"spec_version":       "2.1",
			"id":                 intrusionID,
			"created_by_ref":     identityID,
			"created":            firstTS,
			"modified":           lastTS,
			"name":               "Adversarial Actor Cohort " + item.ID,
			"aliases":            aliases,
			"resource_level":     "individual",
			"primary_motivation": "organizational-gain",
			"labels":             []string{"mazetrix", "counter-ai"},
		})

		campDesc := fmt.Sprintf("Correlated %s campaign across %d IP(s), %d hop(s), max_score=%d, ai_confidence=%d%%",
			item.Kind, len(cleanIPs), item.TotalHops, item.MaxScore, item.MaxAIConfidence)
		campObj := map[string]any{
			"type":                     "campaign",
			"spec_version":             "2.1",
			"id":                       campaignID,
			"created_by_ref":           identityID,
			"created":                  firstTS,
			"modified":                 lastTS,
			"name":                     "Mazetrix Active Deception Campaign " + item.ID,
			"description":              campDesc,
			"first_seen":               firstTS,
			"last_seen":                lastTS,
			"objective":                "automated-recon-and-exploitation",
			"x_mazetrix_ai_confidence": item.MaxAIConfidence,
		}
		if fwFam != "" {
			campObj["x_mazetrix_framework_family"] = fwFam
		}
		out = appendUniqueSTIXObject(out, seenIDs, campObj)

		out = appendUniqueSTIXObject(out, seenIDs, map[string]any{
			"type":              "relationship",
			"spec_version":      "2.1",
			"id":                stixUUID("relationship", campaignID+"|attributed-to|"+intrusionID),
			"created_by_ref":    identityID,
			"created":           firstTS,
			"modified":          lastTS,
			"relationship_type": "attributed-to",
			"source_ref":        campaignID,
			"target_ref":        intrusionID,
		})

		var scoRefs []string
		for _, ip := range cleanIPs {
			parsed := net.ParseIP(ip)
			scoType := "ipv4-addr"
			pattern := "[ipv4-addr:value = '" + ip + "']"
			if parsed.To4() == nil {
				scoType = "ipv6-addr"
				pattern = "[ipv6-addr:value = '" + ip + "']"
			}
			scoID := stixUUID(scoType, ip)
			scoRefs = append(scoRefs, scoID)
			out = appendUniqueSTIXObject(out, seenIDs, map[string]any{
				"type":         scoType,
				"spec_version": "2.1",
				"id":           scoID,
				"value":        ip,
			})

			indID := stixUUID("indicator", "ip|"+ip)
			out = appendUniqueSTIXObject(out, seenIDs, map[string]any{
				"type":            "indicator",
				"spec_version":    "2.1",
				"id":              indID,
				"created_by_ref":  identityID,
				"created":         firstTS,
				"modified":        lastTS,
				"name":            "Trapped Attacker IP: " + ip,
				"indicator_types": []string{"malicious-activity"},
				"pattern_type":    "stix",
				"pattern":         pattern,
				"valid_from":      firstTS,
				"labels":          []string{"mazetrix", "trapped"},
			})
			out = appendUniqueSTIXObject(out, seenIDs, map[string]any{
				"type":              "relationship",
				"spec_version":      "2.1",
				"id":                stixUUID("relationship", indID+"|indicates|"+campaignID),
				"created_by_ref":    identityID,
				"created":           firstTS,
				"modified":          lastTS,
				"relationship_type": "indicates",
				"source_ref":        indID,
				"target_ref":        campaignID,
			})
		}

		if len(item.PivotVectors) > 0 || item.HardLinked {
			pivLabel := strings.Join(item.PivotVectors, ",")
			if pivLabel == "" {
				pivLabel = "zero_seam_token_lineage"
			}
			linIndID := stixUUID("indicator", "lineage|"+item.ID)
			out = appendUniqueSTIXObject(out, seenIDs, map[string]any{
				"type":            "indicator",
				"spec_version":    "2.1",
				"id":              linIndID,
				"created_by_ref":  identityID,
				"created":         firstTS,
				"modified":        lastTS,
				"name":            "Cross-IP Zero-Seam Lineage (" + item.ID + ")",
				"description":     "Cryptographic decoy lineage vectors: " + pivLabel,
				"indicator_types": []string{"malicious-activity", "compromised"},
				"pattern_type":    "stix",
				"pattern":         "[x-mazetrix-lineage:actor_id = '" + item.ID + "']",
				"valid_from":      firstTS,
				"labels":          []string{"mazetrix", "lineage", "slot-vortex-honeygraph"},
			})
			out = appendUniqueSTIXObject(out, seenIDs, map[string]any{
				"type":              "relationship",
				"spec_version":      "2.1",
				"id":                stixUUID("relationship", linIndID+"|indicates|"+intrusionID),
				"created_by_ref":    identityID,
				"created":           firstTS,
				"modified":          lastTS,
				"relationship_type": "indicates",
				"source_ref":        linIndID,
				"target_ref":        intrusionID,
			})
		}

		numObs := item.TotalHops
		if numObs < 1 {
			numObs = 1
		}
		obsID := stixUUID("observed-data", "obs|"+item.ID)
		out = appendUniqueSTIXObject(out, seenIDs, map[string]any{
			"type":            "observed-data",
			"spec_version":    "2.1",
			"id":              obsID,
			"created_by_ref":  identityID,
			"created":         firstTS,
			"modified":        lastTS,
			"first_observed":  firstTS,
			"last_observed":   lastTS,
			"number_observed": numObs,
			"object_refs":     scoRefs,
		})
		out = appendUniqueSTIXObject(out, seenIDs, map[string]any{
			"type":              "relationship",
			"spec_version":      "2.1",
			"id":                stixUUID("relationship", obsID+"|related-to|"+campaignID),
			"created_by_ref":    identityID,
			"created":           firstTS,
			"modified":          lastTS,
			"relationship_type": "related-to",
			"source_ref":        obsID,
			"target_ref":        campaignID,
		})

		for _, sig := range item.TopSignals {
			m, ok := siem.LookupMITRE(sig)
			if !ok || len(m.ID) == 0 {
				continue
			}
			for idx, tid := range m.ID {
				tname := tid
				if idx < len(m.Names) && m.Names[idx] != "" {
					tname = m.Names[idx]
				}
				apID := stixUUID("attack-pattern", "mitre|"+tid)
				out = appendUniqueSTIXObject(out, seenIDs, map[string]any{
					"type":           "attack-pattern",
					"spec_version":   "2.1",
					"id":             apID,
					"created_by_ref": identityID,
					"created":        firstTS,
					"modified":       lastTS,
					"name":           tname,
					"external_references": []map[string]any{{
						"source_name": "mitre-attack",
						"external_id": tid,
					}},
				})
				out = appendUniqueSTIXObject(out, seenIDs, map[string]any{
					"type":              "relationship",
					"spec_version":      "2.1",
					"id":                stixUUID("relationship", campaignID+"|uses|"+apID),
					"created_by_ref":    identityID,
					"created":           firstTS,
					"modified":          lastTS,
					"relationship_type": "uses",
					"source_ref":        campaignID,
					"target_ref":        apID,
				})
			}
		}
	}
	return out
}
