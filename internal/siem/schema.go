// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package siem provides 3-tier structured log storage (Hot/Warm/Cold),
// MITRE ATT&CK telemetry enrichment, multi-standard SIEM formatters
// (Wazuh JSON, Elastic ECS 8.x, OCSF v1.1, CEF, QRadar LEEF 2.0, RFC 5424, Splunk HEC),
// and a disk-backed durable multi-sink shipper with persistent connection pooling.
// Built 100% on the Go 1.27 standard library (zero external dependencies).
package siem

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/version"
)

func marshalCleanJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

const (
	IntegrationName = "mazetrix"
	SchemaVersion   = "1.3"
)

// MITREInfo maps a Mazetrix detection or audit action to MITRE ATT&CK.
type MITREInfo struct {
	Tactic string   `json:"tactic"`
	ID     []string `json:"id"`
	Names  []string `json:"names,omitempty"`
}

// AIAttribution carries v1.6.0 counter-framework attribution, lock-free Bandit arm selection,
// zero-dial passive OOB domain telemetry, and lineage metadata for OCSF v1.3, ECS 8.11, HEC, and Wazuh.
type AIAttribution struct {
	FrameworkFamily   string   `json:"framework_family,omitempty"`
	AIConfidence      float64  `json:"ai_confidence,omitempty"`
	ActorID           string   `json:"actor_id,omitempty"`
	TransportStackSeq []string `json:"transport_stack_seq,omitempty"`
	SignalsFired      []string `json:"signals_fired,omitempty"`
	BanditArmID       uint8    `json:"bandit_arm_id"`
	BanditArmName     string   `json:"bandit_arm_name,omitempty"`
	MicroEpochGen     uint32   `json:"micro_epoch_gen,omitempty"`
	LineageSlot       string   `json:"lineage_slot,omitempty"`
	OOBDomainObserved string   `json:"oob_domain_observed,omitempty"`
	DripHoldMs        int64    `json:"drip_hold_ms,omitempty"`
	EstTokenBurn      uint32   `json:"est_token_burn,omitempty"`
	WALChainSHA256    string   `json:"wal_chain_sha256,omitempty"`
}

// InferFrameworkFamily classifies an agentic red-team framework family from fired v1.6.0 signals and OOB hostnames.
func InferFrameworkFamily(signals []string, oastDomain string) string {
	lowDom := strings.ToLower(strings.TrimSpace(oastDomain))
	if strings.Contains(lowDom, "cyberstrike") {
		return "cyberstrike_vortex"
	}
	hasTriplet, hasUndici, hasOOB, hasKaliMCP, hasBOLA, hasBacktrack, hasAware := false, false, false, false, false, false, false
	for _, s := range signals {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "differential_probe_triplet":
			hasTriplet = true
		case "undici_raw_socket_drift":
			hasUndici = true
		case "oob_callback_probe", "oast_ssrf_probe":
			hasOOB = true
		case "kali_mcp_chain_cadence":
			hasKaliMCP = true
		case "cross_role_bola_probe", "bola_multi_principal":
			hasBOLA = true
		case "state_space_backtrack":
			hasBacktrack = true
		case "honeypot_awareness_probe":
			hasAware = true
		}
	}
	switch {
	case hasUndici || (hasTriplet && (hasOOB || hasBOLA)):
		return "cyberstrike_vortex"
	case hasKaliMCP:
		return "decepticon_langgraph"
	case hasBacktrack || hasAware:
		return "cairn_artex_explorer"
	case hasTriplet:
		return "artex_diff_scanner"
	case hasOOB || hasBOLA:
		return "unknown_agentic"
	default:
		return ""
	}
}

// BanditArmLabel maps an aidirector Thompson-Sampling arm ID (0..5) to its canonical name.
func BanditArmLabel(armID uint8) string {
	switch armID {
	case 0:
		return "MimicClean404"
	case 1:
		return "CausalMirage"
	case 2:
		return "HoneyGraphSinkhole"
	case 3:
		return "HeartbeatMicroDrip"
	case 4:
		return "QuorumLabyrinth"
	case 5:
		return "MicroEpochRatchet"
	default:
		return "MimicClean404"
	}
}

// Record is the canonical telemetry envelope emitted across alerts, events, audit, and health streams.
type Record struct {
	Timestamp     time.Time      `json:"timestamp"`
	Integration   string         `json:"integration"`
	SchemaVersion string         `json:"schema_version"`
	Stream        string         `json:"stream"` // alerts | events | audit | health
	Product       string         `json:"product"`
	Version       string         `json:"version"`
	EventID       string         `json:"event_id,omitempty"`
	AlertKind     string         `json:"alert_kind,omitempty"`
	Severity      string         `json:"severity"` // info | low | medium | high | critical
	Ring          int            `json:"ring,omitempty"`
	Sensor        string         `json:"sensor,omitempty"`
	SrcIP         string         `json:"srcip,omitempty"`
	SessionID     string         `json:"session_id,omitempty"`
	Path          string         `json:"path,omitempty"`
	Placement     string         `json:"placement,omitempty"`
	Account       string         `json:"account,omitempty"`
	Actor         string         `json:"actor,omitempty"`
	Role          string         `json:"role,omitempty"`
	AuditAction   string         `json:"audit_action,omitempty"`
	AuditTarget   string         `json:"audit_target,omitempty"`
	AuditSeq      int64          `json:"audit_seq,omitempty"`
	AuditHash     string         `json:"audit_hash,omitempty"`
	Points        int            `json:"points,omitempty"`
	Score         int            `json:"score,omitempty"`
	Level         string         `json:"level,omitempty"`
	UA            string         `json:"ua,omitempty"`
	JA4           string         `json:"ja4,omitempty"`
	Site          string         `json:"site,omitempty"`
	Status        string         `json:"status,omitempty"`
	Detail        string         `json:"detail,omitempty"`
	Message       string         `json:"message,omitempty"`
	ExploitClass  string         `json:"exploit_class,omitempty"`
	OASTDomain    string         `json:"oast_domain,omitempty"`
	PoCSHA256     string         `json:"poc_sha256,omitempty"`
	MITRE         *MITREInfo     `json:"mitre,omitempty"`
	AIAttribution *AIAttribution `json:"ai_attribution,omitempty"`
}

// Normalize fills default integration/schema/timestamp/MITRE fields cleanly.
func (r Record) Normalize() Record {
	if r.Timestamp.IsZero() {
		r.Timestamp = time.Now().UTC()
	} else {
		r.Timestamp = r.Timestamp.UTC()
	}
	if r.Integration == "" {
		r.Integration = IntegrationName
	}
	if r.SchemaVersion == "" {
		r.SchemaVersion = SchemaVersion
	}
	if r.Product == "" {
		r.Product = version.Product
	}
	if r.Version == "" {
		r.Version = version.Version
	}
	if r.Stream == "" {
		r.Stream = "alerts"
	}
	r.Severity = NormalizeSeverity(r.Severity, r.AlertKind, r.Ring)
	if r.MITRE == nil && r.AlertKind != "" {
		if m, ok := LookupMITRE(r.AlertKind); ok {
			cp := m
			r.MITRE = &cp
		}
	}
	if r.Message == "" {
		r.Message = r.Detail
	}
	r.Detail = ScrubAuditSecrets(r.Detail)
	r.Message = ScrubAuditSecrets(r.Message)
	r.Path = ScrubAuditSecrets(r.Path)
	r.UA = ScrubAuditSecrets(r.UA)
	r.OASTDomain = ScrubAuditSecrets(r.OASTDomain)
	if r.AIAttribution == nil {
		if fam := InferFrameworkFamily([]string{r.AlertKind}, r.OASTDomain); fam != "" && (isV160CounterAISignal(r.AlertKind) || r.OASTDomain != "") {
			sigs := []string{}
			if r.AlertKind != "" {
				sigs = []string{r.AlertKind}
			}
			r.AIAttribution = &AIAttribution{
				FrameworkFamily:   fam,
				SignalsFired:      sigs,
				OOBDomainObserved: r.OASTDomain,
			}
		}
	}
	if r.AIAttribution != nil {
		cp := *r.AIAttribution
		cp.FrameworkFamily = SanitizeLine(ScrubAuditSecrets(cp.FrameworkFamily))
		cp.ActorID = SanitizeLine(ScrubAuditSecrets(cp.ActorID))
		if cp.BanditArmName == "" && (cp.BanditArmID > 0 || cp.FrameworkFamily != "") {
			cp.BanditArmName = BanditArmLabel(cp.BanditArmID)
		} else {
			cp.BanditArmName = SanitizeLine(ScrubAuditSecrets(cp.BanditArmName))
		}
		cp.LineageSlot = SanitizeLine(ScrubAuditSecrets(cp.LineageSlot))
		if cp.OOBDomainObserved == "" && r.OASTDomain != "" {
			cp.OOBDomainObserved = r.OASTDomain
		}
		cp.OOBDomainObserved = SanitizeLine(ScrubAuditSecrets(cp.OOBDomainObserved))
		cp.WALChainSHA256 = SanitizeLine(ScrubAuditSecrets(cp.WALChainSHA256))
		if len(cp.TransportStackSeq) > 0 {
			seq := make([]string, len(cp.TransportStackSeq))
			for i, v := range cp.TransportStackSeq {
				seq[i] = SanitizeLine(ScrubAuditSecrets(v))
			}
			cp.TransportStackSeq = seq
		}
		if len(cp.SignalsFired) > 0 {
			sigs := make([]string, len(cp.SignalsFired))
			for i, v := range cp.SignalsFired {
				sigs[i] = SanitizeLine(ScrubAuditSecrets(v))
			}
			cp.SignalsFired = sigs
		}
		r.AIAttribution = &cp
	}
	return r
}

func isV160CounterAISignal(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "differential_probe_triplet", "undici_raw_socket_drift", "oob_callback_probe",
		"kali_mcp_chain_cadence", "cross_role_bola_probe", "state_space_backtrack", "honeypot_awareness_probe":
		return true
	default:
		return false
	}
}

func isRFC9421B64Char(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' || c == '_' || c == '-'
}

func indexMZAuditPrefix(s string) (pos int, pfxLen int) {
	p1 := strings.Index(s, "mzaudit1.")
	low := ""
	p2 := -1
	if strings.Contains(s, "%") {
		low = strings.ToLower(s)
		p2 = strings.Index(low, "mzaudit1%2e")
	}
	switch {
	case p1 >= 0 && (p2 < 0 || p1 <= p2):
		return p1, len("mzaudit1.")
	case p2 >= 0:
		return p2, len("mzaudit1%2e")
	default:
		return -1, 0
	}
}

// ScrubAuditSecrets replaces any raw/URL-encoded mzaudit1.<...> token or RFC 9421 :base64: Signature value with [REDACTED] (P2-P2-2 / A1-P1-4).
func ScrubAuditSecrets(s string) string {
	if s == "" {
		return s
	}
	out := s
	if strings.Contains(out, "mzaudit1") || strings.Contains(out, "MZAUDIT1") {
		var b strings.Builder
		b.Grow(len(out))
		rem := out
		for {
			pos, pfxLen := indexMZAuditPrefix(rem)
			if pos < 0 {
				b.WriteString(rem)
				break
			}
			b.WriteString(rem[:pos])
			b.WriteString("[REDACTED]")
			after := rem[pos+pfxLen:]
			end := 0
			for end < len(after) {
				c := after[end]
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == '%' {
					end++
				} else {
					break
				}
			}
			rem = after[end:]
		}
		out = b.String()
	}
	// Scrub RFC 9421 structured byte-sequence signatures (e.g. sig1=:<32+ base64 chars>:).
	if strings.Count(out, ":") >= 2 {
		var sb strings.Builder
		changed := false
		i := 0
		for i < len(out) {
			if out[i] == ':' && i+33 < len(out) {
				j := i + 1
				for j < len(out) && isRFC9421B64Char(out[j]) {
					j++
				}
				if j-i-1 >= 32 && j < len(out) && out[j] == ':' {
					if !changed {
						sb.Grow(len(out))
						sb.WriteString(out[:i])
						changed = true
					}
					sb.WriteString("[REDACTED]")
					i = j + 1
					continue
				}
			}
			if changed {
				sb.WriteByte(out[i])
			}
			i++
		}
		if changed {
			out = sb.String()
		}
	}
	return out
}

// NormalizeSeverity canonicalizes severity into info|low|medium|high|critical.
func NormalizeSeverity(sev, kind string, ring int) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "crit":
		return "critical"
	case "high":
		if ring == 3 || kind == "honeytoken_used" || kind == "decoy_account" || kind == "dns_canary" || kind == "bait_opened" {
			return "critical"
		}
		return "high"
	case "medium", "med", "warn", "warning":
		return "medium"
	case "low":
		return "low"
	case "info", "informational":
		return "info"
	}
	switch kind {
	case "honeytoken_used", "decoy_account", "dns_canary", "bait_opened":
		return "critical"
	case "lateral_hop", "exploit_attempt", "ai_agent_revealed", "oast_ssrf_probe", "oob_callback_probe",
		"differential_probe_triplet", "undici_raw_socket_drift", "kali_mcp_chain_cadence", "cross_role_bola_probe",
		"jwt_tamper", "sanctioned_token_untrusted_ip":
		return "high"
	case "decoy_host", "decoy_login", "moved_to_virtual_world", "state_space_backtrack", "honeypot_awareness_probe":
		return "medium"
	default:
		return "info"
	}
}

// SeverityRank orders severities from 0 (info) to 4 (critical).
func SeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical", "crit":
		return 4
	case "high":
		return 3
	case "medium", "med":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

var mitreCatalog = map[string]MITREInfo{
	"honeytoken_used": {
		Tactic: "Credential Access",
		ID:     []string{"T1078", "T1552"},
		Names:  []string{"Valid Accounts", "Unsecured Credentials"},
	},
	"decoy_account": {
		Tactic: "Credential Access",
		ID:     []string{"T1110", "T1558.003"},
		Names:  []string{"Brute Force", "Kerberoasting"},
	},
	"dns_canary": {
		Tactic: "Command and Control",
		ID:     []string{"T1071.004"},
		Names:  []string{"Application Layer Protocol: DNS"},
	},
	"bait_opened": {
		Tactic: "Discovery",
		ID:     []string{"T1083", "T1005"},
		Names:  []string{"File and Directory Discovery", "Data from Local System"},
	},
	"lateral_hop": {
		Tactic: "Lateral Movement",
		ID:     []string{"T1021.004"},
		Names:  []string{"Remote Services: SSH"},
	},
	"exploit_attempt": {
		Tactic: "Initial Access",
		ID:     []string{"T1190"},
		Names:  []string{"Exploit Public-Facing Application"},
	},
	"ai_agent_revealed": {
		Tactic: "Reconnaissance",
		ID:     []string{"T1595"},
		Names:  []string{"Active Scanning"},
	},
	"ai_canary": {
		Tactic: "Reconnaissance",
		ID:     []string{"T1595"},
		Names:  []string{"Active Scanning"},
	},
	"decoy_host": {
		Tactic: "Reconnaissance",
		ID:     []string{"T1595.002"},
		Names:  []string{"Vulnerability Scanning"},
	},
	"decoy_login": {
		Tactic: "Credential Access",
		ID:     []string{"T1110"},
		Names:  []string{"Brute Force"},
	},
	"moved_to_virtual_world": {
		Tactic: "Reconnaissance",
		ID:     []string{"T1595"},
		Names:  []string{"Active Scanning"},
	},
	"login_failed": {
		Tactic: "Credential Access",
		ID:     []string{"T1110"},
		Names:  []string{"Brute Force"},
	},
	"coordinated_escalation": {
		Tactic: "Impact",
		ID:     []string{"T1595", "T1498"},
		Names:  []string{"Active Scanning", "Network Denial of Service"},
	},
	"distributed_slow_probe": {
		Tactic: "Credential Access",
		ID:     []string{"T1110.003", "T1595"},
		Names:  []string{"Password Spraying", "Active Scanning"},
	},
	"oast_ssrf_probe": {
		Tactic: "Initial Access",
		ID:     []string{"T1190", "T1595.002"},
		Names:  []string{"Exploit Public-Facing Application", "Vulnerability Scanning"},
	},
	"jwt_tamper": {
		Tactic: "Initial Access",
		ID:     []string{"T1190", "T1078"},
		Names:  []string{"Exploit Public-Facing Application", "Valid Accounts"},
	},
	"sanctioned_token_untrusted_ip": {
		Tactic: "Credential Access",
		ID:     []string{"T1552", "T1078"},
		Names:  []string{"Unsecured Credentials", "Valid Accounts"},
	},
	"bola_principal_diff": {
		Tactic: "Initial Access",
		ID:     []string{"T1190"},
		Names:  []string{"Exploit Public-Facing Application"},
	},
	"bola_id_enum": {
		Tactic: "Reconnaissance",
		ID:     []string{"T1595.002", "T1190"},
		Names:  []string{"Vulnerability Scanning", "Exploit Public-Facing Application"},
	},
	"graphql_alias_batch": {
		Tactic: "Initial Access",
		ID:     []string{"T1190", "T1595.002"},
		Names:  []string{"Exploit Public-Facing Application", "Vulnerability Scanning"},
	},
	"graphql_introspect": {
		Tactic: "Reconnaissance",
		ID:     []string{"T1595.002"},
		Names:  []string{"Vulnerability Scanning"},
	},
	"race_burst": {
		Tactic: "Initial Access",
		ID:     []string{"T1190"},
		Names:  []string{"Exploit Public-Facing Application"},
	},
	"differential_probe_triplet": {
		Tactic: "Initial Access",
		ID:     []string{"T1190", "T1595.002"},
		Names:  []string{"Exploit Public-Facing Application", "Vulnerability Scanning"},
	},
	"undici_raw_socket_drift": {
		Tactic: "Defense Evasion",
		ID:     []string{"T1036", "T1550.004"},
		Names:  []string{"Masquerading", "Web Session Cookie"},
	},
	"oob_callback_probe": {
		Tactic: "Initial Access",
		ID:     []string{"T1190", "T1595.002"},
		Names:  []string{"Exploit Public-Facing Application", "Vulnerability Scanning"},
	},
	"kali_mcp_chain_cadence": {
		Tactic: "Reconnaissance",
		ID:     []string{"T1595.002", "T1059"},
		Names:  []string{"Vulnerability Scanning", "Command and Scripting Interpreter"},
	},
	"cross_role_bola_probe": {
		Tactic: "Credential Access",
		ID:     []string{"T1078", "T1190"},
		Names:  []string{"Valid Accounts", "Exploit Public-Facing Application"},
	},
	"state_space_backtrack": {
		Tactic: "Reconnaissance",
		ID:     []string{"T1595.003"},
		Names:  []string{"Wordlist Scanning"},
	},
	"honeypot_awareness_probe": {
		Tactic: "Reconnaissance",
		ID:     []string{"T1595.002"},
		Names:  []string{"Vulnerability Scanning"},
	},
}

// LookupMITRE returns the MITRE ATT&CK mapping for an alert kind or signal.
func LookupMITRE(kind string) (MITREInfo, bool) {
	m, ok := mitreCatalog[strings.ToLower(strings.TrimSpace(kind))]
	return m, ok
}

// SanitizeLine strips NUL and replaces control characters (CR/LF/TAB) with spaces
// to prevent log injection across RFC 5424, CEF, LEEF, and NDJSON outputs.
func SanitizeLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r == 0 {
			return -1
		}
		if r == '\r' || r == '\n' || r == '\t' || r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
}

func sanitizeToken(s string) string {
	s = strings.TrimSpace(SanitizeLine(s))
	s = strings.ReplaceAll(s, " ", "_")
	if s == "" {
		return "-"
	}
	return s
}

func syslogPri(sev string) int {
	switch SeverityRank(sev) {
	case 4:
		return 4*8 + 1 // auth.alert
	case 3:
		return 4*8 + 2 // auth.crit
	case 2:
		return 4*8 + 4 // auth.warning
	default:
		return 4*8 + 6 // auth.info
	}
}

// FormatRecord encodes rec into the target SIEM format as single-line UTF-8 bytes.
func FormatRecord(rec Record, format, host string) ([]byte, error) {
	rec = rec.Normalize()
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "wazuh_json", "json":
		return marshalCleanJSON(rec)
	case "ecs":
		return FormatECS(rec, host)
	case "ocsf", "ocsf_1_3":
		return FormatOCSF(rec, host)
	case "cef":
		return []byte(FormatCEF(rec, host)), nil
	case "leef":
		return []byte(FormatLEEF(rec, host)), nil
	case "rfc5424":
		return []byte(FormatRFC5424(rec, host)), nil
	default:
		return nil, fmt.Errorf("siem: unsupported format %q", format)
	}
}

// FormatECS encodes rec into Elastic Common Schema (ECS 8.11) JSON.
func FormatECS(rec Record, host string) ([]byte, error) {
	rec = rec.Normalize()
	kind := "alert"
	cat := []string{"intrusion_detection"}
	if rec.Stream == "audit" {
		kind = "event"
		cat = []string{"configuration", "authentication"}
	} else if rec.Stream == "events" {
		kind = "event"
		cat = []string{"network", "web"}
	}
	doc := map[string]any{
		"@timestamp": rec.Timestamp.Format(time.RFC3339Nano),
		"ecs":        map[string]any{"version": "8.11.0"},
		"message":    SanitizeLine(rec.Message),
		"event": map[string]any{
			"id":       rec.EventID,
			"kind":     kind,
			"category": cat,
			"action":   firstNonEmpty(rec.AlertKind, rec.AuditAction, rec.Stream),
			"severity": SeverityRank(rec.Severity)*25 + 10,
			"module":   "mazetrix",
			"dataset":  "mazetrix." + rec.Stream,
		},
		"observer": map[string]any{
			"vendor":   version.Vendor,
			"product":  version.ShortName,
			"version":  version.Version,
			"hostname": firstNonEmpty(rec.Sensor, host),
			"type":     "deception",
		},
		"mazetrix": map[string]any{
			"integration": IntegrationName,
			"stream":      rec.Stream,
			"ring":        rec.Ring,
			"session_id":  rec.SessionID,
			"placement":   rec.Placement,
			"status":      rec.Status,
			"score":       rec.Score,
			"level":       rec.Level,
			"ja4":         rec.JA4,
			"audit_hash":  rec.AuditHash,
		},
	}
	if rec.ExploitClass != "" {
		doc["mazetrix"].(map[string]any)["exploit_class"] = rec.ExploitClass
	}
	if rec.OASTDomain != "" {
		doc["mazetrix"].(map[string]any)["oast_domain"] = rec.OASTDomain
	}
	if rec.PoCSHA256 != "" {
		doc["mazetrix"].(map[string]any)["poc_sha256"] = rec.PoCSHA256
	}
	if rec.AIAttribution != nil {
		doc["mazetrix"].(map[string]any)["ai_attribution"] = rec.AIAttribution
	}
	if rec.SrcIP != "" {
		doc["source"] = map[string]any{"ip": rec.SrcIP}
	}
	if rec.Path != "" {
		doc["url"] = map[string]any{"path": rec.Path}
	}
	if u := firstNonEmpty(rec.Account, rec.Actor); u != "" {
		doc["user"] = map[string]any{"name": u, "roles": nonEmptySlice(rec.Role)}
	}
	if rec.UA != "" {
		doc["user_agent"] = map[string]any{"original": rec.UA}
	}
	if rec.MITRE != nil && len(rec.MITRE.ID) > 0 {
		doc["threat"] = map[string]any{
			"framework": "MITRE ATT&CK",
			"tactic":    map[string]any{"name": rec.MITRE.Tactic},
			"technique": map[string]any{"id": rec.MITRE.ID, "name": rec.MITRE.Names},
		}
	}
	return marshalCleanJSON(doc)
}

// FormatOCSF encodes rec into OCSF v1.3 Detection Finding (class_uid 2004, type_uid 200401)
// with Agentic AI Attribution extension and passive_zero_dial OOB observable tagging.
func FormatOCSF(rec Record, host string) ([]byte, error) {
	rec = rec.Normalize()
	sevID := SeverityRank(rec.Severity) + 1 // 1=Info .. 5=Critical
	unmapped := map[string]any{
		"integration": IntegrationName,
		"stream":      rec.Stream,
		"hub_host":    SanitizeLine(host),
		"ring":        rec.Ring,
		"session_id":  SanitizeLine(rec.SessionID),
		"placement":   SanitizeLine(rec.Placement),
		"account":     SanitizeLine(firstNonEmpty(rec.Account, rec.Actor)),
		"audit_hash":  SanitizeLine(rec.AuditHash),
	}
	if rec.ExploitClass != "" {
		unmapped["exploit_class"] = SanitizeLine(rec.ExploitClass)
	}
	if rec.OASTDomain != "" {
		unmapped["oast_domain"] = SanitizeLine(rec.OASTDomain)
	}
	if rec.PoCSHA256 != "" {
		unmapped["poc_sha256"] = SanitizeLine(rec.PoCSHA256)
	}
	if rec.AIAttribution != nil {
		unmapped["ai_attribution"] = rec.AIAttribution
	}

	var observables []map[string]any
	if rec.SrcIP != "" {
		observables = append(observables, map[string]any{
			"name":    "src_endpoint.ip",
			"type_id": 2,
			"type":    "IP Address",
			"value":   SanitizeLine(rec.SrcIP),
		})
	}
	if rec.JA4 != "" {
		observables = append(observables, map[string]any{
			"name":    "ja4",
			"type_id": 99,
			"type":    "Other",
			"value":   SanitizeLine(rec.JA4),
		})
	}
	oobDom := rec.OASTDomain
	if rec.AIAttribution != nil && rec.AIAttribution.OOBDomainObserved != "" {
		oobDom = rec.AIAttribution.OOBDomainObserved
	}
	if oobDom != "" {
		observables = append(observables, map[string]any{
			"name":    "oob_domain_observed",
			"type_id": 1,
			"type":    "Hostname",
			"value":   SanitizeLine(oobDom),
			"reputation": map[string]any{
				"provider": "passive_zero_dial",
				"score_id": 5,
			},
		})
	}
	if rec.AIAttribution != nil {
		if rec.AIAttribution.ActorID != "" {
			observables = append(observables, map[string]any{
				"name":    "ai_attribution.actor_id",
				"type_id": 99,
				"type":    "Other",
				"value":   rec.AIAttribution.ActorID,
			})
		}
		if rec.AIAttribution.LineageSlot != "" {
			observables = append(observables, map[string]any{
				"name":    "ai_attribution.lineage_slot",
				"type_id": 99,
				"type":    "Other",
				"value":   rec.AIAttribution.LineageSlot,
			})
		}
	}

	doc := map[string]any{
		"class_uid":     2004,
		"class_name":    "Detection Finding",
		"category_uid":  2,
		"category_name": "Findings",
		"activity_id":   1,
		"activity_name": "Create",
		"type_uid":      200401,
		"severity_id":   sevID,
		"severity":      strings.Title(rec.Severity), //nolint:staticcheck
		"status_id":     1,
		"status":        firstNonEmpty(rec.Status, "New"),
		"time":          rec.Timestamp.UnixMilli(),
		"message":       SanitizeLine(rec.Message),
		"metadata": map[string]any{
			"version": "1.3.0",
			"product": map[string]any{
				"name":        version.ShortName,
				"vendor_name": version.Vendor,
				"version":     version.Version,
			},
			"logged_time": time.Now().UTC().UnixMilli(),
		},
		"finding_info": map[string]any{
			"uid":   SanitizeLine(rec.EventID),
			"title": SanitizeLine(firstNonEmpty(rec.AlertKind, rec.AuditAction, rec.Stream)),
			"desc":  SanitizeLine(rec.Detail),
			"analytic": map[string]any{
				"name":    version.ShortName + " Behavioral & Deception Engine",
				"type_id": 4,
				"type":    "Behavioral",
			},
		},
		"src_endpoint": map[string]any{
			"ip": SanitizeLine(rec.SrcIP),
		},
		"device": map[string]any{
			"hostname": SanitizeLine(firstNonEmpty(rec.Sensor, host)),
		},
		"unmapped": unmapped,
	}
	if rec.AIAttribution != nil {
		doc["ai_attribution"] = rec.AIAttribution
	}
	if len(observables) > 0 {
		doc["observables"] = observables
	}
	if rec.MITRE != nil && len(rec.MITRE.ID) > 0 {
		attacks := make([]map[string]any, 0, len(rec.MITRE.ID))
		for i, tid := range rec.MITRE.ID {
			tname := tid
			if i < len(rec.MITRE.Names) {
				tname = rec.MITRE.Names[i]
			}
			attacks = append(attacks, map[string]any{
				"tactic":    map[string]any{"name": rec.MITRE.Tactic},
				"technique": map[string]any{"uid": tid, "name": tname},
			})
		}
		doc["attacks"] = attacks
	}
	return marshalCleanJSON(doc)
}

// FormatCEF formats rec as ArcSight Common Event Format (CEF:0) wrapped in RFC 5424 syslog.
func FormatCEF(rec Record, host string) string {
	rec = rec.Normalize()
	pri := syslogPri(rec.Severity)
	cefSev := 3
	switch SeverityRank(rec.Severity) {
	case 4:
		cefSev = 10
	case 3:
		cefSev = 8
	case 2:
		cefSev = 5
	}
	escHdr := func(s string) string {
		return strings.NewReplacer(`\`, `\\`, `|`, `\|`).Replace(SanitizeLine(s))
	}
	escExt := func(s string) string {
		return strings.NewReplacer(`\`, `\\`, `=`, `\=`).Replace(SanitizeLine(s))
	}
	kind := firstNonEmpty(rec.AlertKind, rec.AuditAction, rec.Stream)
	ext := fmt.Sprintf("src=%s dhost=%s cn1=%d cn1Label=Ring cs2=%s cs2Label=Stream",
		escExt(rec.SrcIP), escExt(firstNonEmpty(rec.Sensor, host)), rec.Ring, escExt(rec.Stream))
	if rec.SessionID != "" {
		ext += " cs3=" + escExt(rec.SessionID) + " cs3Label=Session"
	}
	if rec.Placement != "" {
		ext += " cs1=" + escExt(rec.Placement) + " cs1Label=Placement"
	}
	if u := firstNonEmpty(rec.Account, rec.Actor); u != "" {
		ext += " suser=" + escExt(u)
	}
	if rec.MITRE != nil && len(rec.MITRE.ID) > 0 {
		ext += " cs4=" + escExt(strings.Join(rec.MITRE.ID, ",")) + " cs4Label=MITRE"
	}
	if rec.ExploitClass != "" {
		ext += " cs5=" + escExt(rec.ExploitClass) + " cs5Label=ExploitClass"
	}
	if rec.OASTDomain != "" {
		ext += " cs6=" + escExt(rec.OASTDomain) + " cs6Label=OASTDomain"
	}
	if rec.PoCSHA256 != "" {
		ext += " fileHash=" + escExt(rec.PoCSHA256)
	}
	ext += " msg=" + escExt(rec.Message)

	return fmt.Sprintf("<%d>1 %s %s mazetrix - - - CEF:0|%s|%s|%s|%s|%s|%d|%s",
		pri, rec.Timestamp.Format(time.RFC3339), sanitizeToken(host),
		version.Vendor, version.ShortName, version.Version,
		escHdr(kind), escHdr(kind), cefSev, ext)
}

// FormatLEEF formats rec as IBM QRadar LEEF 2.0 wrapped in RFC 5424 syslog.
func FormatLEEF(rec Record, host string) string {
	rec = rec.Normalize()
	pri := syslogPri(rec.Severity)
	esc := func(s string) string {
		return strings.NewReplacer("\t", " ", "|", "\\|").Replace(SanitizeLine(s))
	}
	kind := firstNonEmpty(rec.AlertKind, rec.AuditAction, rec.Stream)
	kvs := []string{
		"devTime=" + rec.Timestamp.Format(time.RFC3339),
		"cat=" + esc(rec.Stream),
		"sev=" + fmt.Sprintf("%d", SeverityRank(rec.Severity)*2+1),
		"src=" + esc(rec.SrcIP),
		"identHostName=" + esc(firstNonEmpty(rec.Sensor, host)),
		"ring=" + fmt.Sprintf("%d", rec.Ring),
	}
	if u := firstNonEmpty(rec.Account, rec.Actor); u != "" {
		kvs = append(kvs, "usrName="+esc(u))
	}
	if rec.SessionID != "" {
		kvs = append(kvs, "sessionId="+esc(rec.SessionID))
	}
	if rec.Placement != "" {
		kvs = append(kvs, "placement="+esc(rec.Placement))
	}
	if rec.MITRE != nil && len(rec.MITRE.ID) > 0 {
		kvs = append(kvs, "mitreId="+esc(strings.Join(rec.MITRE.ID, ",")))
	}
	if rec.ExploitClass != "" {
		kvs = append(kvs, "exploitClass="+esc(rec.ExploitClass))
	}
	if rec.OASTDomain != "" {
		kvs = append(kvs, "oastDomain="+esc(rec.OASTDomain))
	}
	if rec.PoCSHA256 != "" {
		kvs = append(kvs, "pocSha256="+esc(rec.PoCSHA256))
	}
	kvs = append(kvs, "msg="+esc(rec.Message))

	return fmt.Sprintf("<%d>1 %s %s mazetrix - - - LEEF:2.0|%s|%s|%s|%s|0x09|%s",
		pri, rec.Timestamp.Format(time.RFC3339), sanitizeToken(host),
		version.Vendor, version.ShortName, version.Version,
		esc(kind), strings.Join(kvs, "\t"))
}

// FormatRFC5424 formats rec as an RFC 5424 syslog message with APP-NAME=mazetrix.
func FormatRFC5424(rec Record, host string) string {
	rec = rec.Normalize()
	pri := syslogPri(rec.Severity)
	escSD := func(s string) string {
		return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(SanitizeLine(s))
	}
	kind := firstNonEmpty(rec.AlertKind, rec.AuditAction, rec.Stream)
	sd := fmt.Sprintf(`[mazetrix@32473 stream="%s" ring="%d" sensor="%s" kind="%s" severity="%s" src="%s" session="%s"`,
		escSD(rec.Stream), rec.Ring, escSD(firstNonEmpty(rec.Sensor, host)), escSD(kind), escSD(rec.Severity), escSD(rec.SrcIP), escSD(rec.SessionID))
	if rec.Placement != "" {
		sd += fmt.Sprintf(` placement="%s"`, escSD(rec.Placement))
	}
	if u := firstNonEmpty(rec.Account, rec.Actor); u != "" {
		sd += fmt.Sprintf(` account="%s"`, escSD(u))
	}
	if rec.MITRE != nil && len(rec.MITRE.ID) > 0 {
		sd += fmt.Sprintf(` mitre="%s"`, escSD(strings.Join(rec.MITRE.ID, ",")))
	}
	if rec.ExploitClass != "" {
		sd += fmt.Sprintf(` exploit_class="%s"`, escSD(rec.ExploitClass))
	}
	if rec.OASTDomain != "" {
		sd += fmt.Sprintf(` oast_domain="%s"`, escSD(rec.OASTDomain))
	}
	if rec.PoCSHA256 != "" {
		sd += fmt.Sprintf(` poc_sha256="%s"`, escSD(rec.PoCSHA256))
	}
	sd += `]`
	return fmt.Sprintf("<%d>1 %s %s mazetrix - %s %s %s",
		pri, rec.Timestamp.Format(time.RFC3339), sanitizeToken(host), sanitizeToken(kind), sd, SanitizeLine(rec.Message))
}

// FormatSyslogWrapped wraps a JSON payload (wazuh_json/ecs/ocsf) inside an RFC 5424 header
// with APP-NAME=mazetrix so Wazuh hybrid decoders (<program_name>mazetrix</program_name> + JSON_Decoder)
// parse every field cleanly without regex fragility.
func FormatSyslogWrapped(rec Record, format, host string) (string, error) {
	rec = rec.Normalize()
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "cef":
		return FormatCEF(rec, host), nil
	case "leef":
		return FormatLEEF(rec, host), nil
	case "rfc5424":
		return FormatRFC5424(rec, host), nil
	default:
		payload, err := FormatRecord(rec, format, host)
		if err != nil {
			return "", err
		}
		kind := firstNonEmpty(rec.AlertKind, rec.AuditAction, rec.Stream)
		return fmt.Sprintf("<%d>1 %s %s mazetrix - %s - %s",
			syslogPri(rec.Severity), rec.Timestamp.Format(time.RFC3339), sanitizeToken(host),
			sanitizeToken(kind), SanitizeLine(string(payload))), nil
	}
}

// FormatSplunkHEC wraps rec in the Splunk HTTP Event Collector JSON envelope.
func FormatSplunkHEC(rec Record, host, index, sourcetype string) ([]byte, error) {
	rec = rec.Normalize()
	if sourcetype == "" {
		sourcetype = "misecx:mazetrix:" + rec.Stream
	}
	env := map[string]any{
		"time":       float64(rec.Timestamp.UnixMilli()) / 1000.0,
		"host":       firstNonEmpty(rec.Sensor, host),
		"source":     "mazetrix:" + rec.Stream,
		"sourcetype": sourcetype,
		"event":      rec,
	}
	if index != "" {
		env["index"] = index
	}
	return marshalCleanJSON(env)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func nonEmptySlice(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return []string{s}
}
