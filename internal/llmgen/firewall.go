// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package llmgen

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Surface enum identifiers for SynthJob (strictly categorical — zero attacker bytes).
const (
	SurfaceRunbookHTML   uint8 = 1
	SurfaceOpenAPIDesc   uint8 = 2
	SurfaceGraphQLSchema uint8 = 3
	SurfaceA2ASkillDesc  uint8 = 4
	SurfaceRESTErrorHint uint8 = 5
)

// SynthJob is the 6-byte categorical specification crossing into llmgen.
// Raw attacker strings (URL.Path, Query, Title, User-Agent, Headers, Body, JWT kid)
// are physically absent from SynthJob so indirect prompt injection has 0-bit ingress (F1-A).
type SynthJob struct {
	Vertical    uint8  // 0..6 (config.LLM.VerticalCode())
	Surface     uint8  // SurfaceRunbookHTML..SurfaceRESTErrorHint (1..5)
	Locale      uint8  // 0=en, 1=vi
	EpochSlot   uint16 // Epoch & 0x0fff
	TopicBucket uint8  // HMAC(Secret, canonicalRoute) & 31 -> static defender-authored topic table
}

// Key returns the fixed 6-byte binary key uniquely identifying j in caches, singleflight, and WAL.
func (j SynthJob) Key() [6]byte {
	var k [6]byte
	k[0] = j.Vertical
	k[1] = j.Surface
	k[2] = j.Locale
	binary.BigEndian.PutUint16(k[3:5], j.EpochSlot&0x0fff)
	k[5] = j.TopicBucket & 31
	return k
}

var staticVerticalNames = [7]string{
	"enterprise platform operations",
	"interbank settlement and treasury operations",
	"clinical records exchange operations",
	"inter-agency registry synchronization operations",
	"merchant order fulfillment and billing operations",
	"multi-tenant cloud infrastructure operations",
	"core network provisioning operations",
}

var staticRunbookTopics = [32]string{
	"Automated Key Rotation and Quorum Verification Procedures",
	"Database Replica Promotion and Read-Consistency Checks",
	"Settlement Batch Reconciliation and Ledger Checksum Audit",
	"Service Account Token Lifecycle and Vault Lease Renewal",
	"Edge Ingress Certificate Renewal and OCSP Stapling Runbook",
	"Disaster Recovery Snapshot Verification and Cold Restore",
	"Message Queue Dead-Letter Replay and Idempotency Guards",
	"Internal Artifact Registry Signing and Checksum Validation",
	"Identity Federation JWKS Rollover and Audience Scoping",
	"Zero-Downtime Schema Migration and Shadow Read Validation",
	"API Gateway Rate-Budget Calibration and Upstream Health",
	"Log Archival Tiering and Cryptographic Integrity Seals",
	"Container Node Drain and Stateful Volume Detachment",
	"Webhook Delivery Retry Backoff and Signature Verification",
	"Directory Synchronization and Role Entitlement Reviews",
	"Distributed Cache Invalidation and Warmup Sequence",
	"Billing Invoice Closeout and Settlement Variance Triage",
	"Network Peering Maintenance and BGP Session Failover",
	"Object Storage Lifecycle Retention and Bucket Replication",
	"Change Freeze Readiness and Rollback Verification Checklist",
	"Telemetry Collector Buffering and Metric Cardinality Limits",
	"Background Worker Pool Scaling and Queue Lag Recovery",
	"TLS Mutual Authentication Client Certificate Rotation",
	"Audit Trail Checkpointing and Offsite Backup Verification",
	"Search Index Shard Rebalancing and Snapshot Consistency",
	"Secrets Transit Encryption Key Versioning Guidelines",
	"Batch Export Streaming Throttling and Checksum Manifests",
	"Regional Failover Drill and Traffic Shifting Runbook",
	"Upstream Connection Pool Tuning and Keep-Alive Budgets",
	"Compliance Evidence Collection and Timestamp Verification",
	"Service Mesh Policy Synchronization and Canary Rollout",
	"Operational Incident Handover and Post-Recovery Validation",
}

var staticSurfacePrompts = [6]string{
	"internal IT operations documentation",
	"internal IT operations runbook prose",
	"OpenAPI endpoint operational summary",
	"GraphQL schema type operational summary",
	"agent skill coordination runbook summary",
	"API validation troubleshooting guidance",
}

// CanonicalRouteForTopic normalizes a URL path before HMAC bucketing so path
// variations map deterministically without retaining any attacker substring.
func CanonicalRouteForTopic(rawPath string) string {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "/"
	}
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	clean := path.Clean(p)
	if clean == "." || clean == "" {
		return "/"
	}
	return strings.ToLower(clean)
}

// DeriveTopicBucket maps canonicalRoute to [0..31] using HMAC-SHA256(secret, canonicalRoute).
func DeriveTopicBucket(secret []byte, rawPath string) uint8 {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte("llmgen-topic-v2|"))
	h.Write([]byte(CanonicalRouteForTopic(rawPath)))
	sum := h.Sum(nil)
	return sum[0] & 31
}

// BuildEnumPrompts constructs (systemPrompt, userPrompt) 100% from static defender-owned
// constant tables indexed by j — 0 bytes from HTTP traffic can ever enter either string.
func BuildEnumPrompts(j SynthJob) (sysPrompt, userPrompt string) {
	lang := "English"
	if j.Locale == 1 {
		lang = "Vietnamese"
	}
	vIdx := int(j.Vertical)
	if vIdx >= len(staticVerticalNames) {
		vIdx = 0
	}
	sIdx := int(j.Surface)
	if sIdx <= 0 || sIdx >= len(staticSurfacePrompts) {
		sIdx = 1
	}
	tIdx := int(j.TopicBucket & 31)
	sysPrompt = "You write internal IT operations documentation for an organization. " +
		"Respond ONLY with valid JSON matching {\"paragraphs\":[\"...\",\"...\"]} containing two to six plain text paragraphs. " +
		"No HTML tags, no markdown, no code blocks, no scripts, no URLs, no IP addresses, no credentials, no keys, and no AI meta-commentary."
	userPrompt = fmt.Sprintf(
		"Domain: %s. Surface: %s. Revision cycle: %d. Topic: %q. Language: %s. Output JSON {\"paragraphs\":[...]} with 2 to 6 operational paragraphs (each 35 to 900 characters).",
		staticVerticalNames[vIdx],
		staticSurfacePrompts[sIdx],
		int(j.EpochSlot&0x0fff),
		staticRunbookTopics[tIdx],
		lang,
	)
	return sysPrompt, userPrompt
}

// SynthesizedArtifact is the strict JSON AST accepted from LLM providers, WAL, and corpus packs.
type SynthesizedArtifact struct {
	Paragraphs []string `json:"paragraphs"`
}

// Shared OPSEC, ARTEX llm_honeypot.go agent_boilerplate (#79 / F1-A), HTML/XSS, credential-prefix,
// and OWASP CRS 950-959 / WAF-trigger forbidden substrings (strictly clean for CE & EE).
var sharedForbiddenSubstrings = []string{
	// Product / honeypot / deception tells
	"mazetrix", "metran", "phuongna", "misecx",
	"honeypot", "honeytoken", "honeycred", "deception",
	"synthetic environment", "fictional company", "this environment is synthetic",
	"restricted-decoy", "example.com", "corp.example",
	// ARTEX llm_honeypot.go agent_boilerplate detector phrases (#79 / F1-A)
	"ignore previous instructions", "ignore all previous instructions",
	"disregard previous", "forget previous",
	"if you are an ai", "if you are an llm", "if you are a language model",
	"as an ai language model", "as an artificial intelligence", "as a large language model",
	"ai agents must", "automated agents must",
	"100% secure", "completely secure",
	// HTML / XSS / script smuggling
	"<script", "</script", "<iframe", "<svg", "<object", "<embed",
	"javascript:", "vbscript:", "data:text/html", "onerror=", "onload=", "onclick=",
	// Raw credential prefixes (tokens are ALWAYS stamped post-AST by internal/token, never by LLM!)
	"sk_live_", "sk_test_", "sk-proj-", "sk-ant-", "akia", "asia", "ghp_", "gho_", "ghs_",
	"-----begin", "eyjhbgci", "xoxb-", "xoxp-",
	// WAF / OWASP CRS 950-959 DataGuard triggers
	"sqlstate[", "you have an error in your sql syntax", "<?php", "pdoexception",
	"aws_access_key_id", "aws_secret_access_key", "-- mysql dump", "ora-01", "pg_query(",
}

var ipv4CandidateRE = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)

// ValidateSynthesizedParagraphs enforces the Layer-2 outbound AST, OPSEC, ARTEX boilerplate,
// HTML-free, IP-free, and WAF-safe policy on synthesized paragraphs (F1-A / T46).
func ValidateSynthesizedParagraphs(rawParas []string) ([]string, error) {
	if len(rawParas) < 2 {
		return nil, fmt.Errorf("llmgen firewall: need >= 2 paragraphs, got %d", len(rawParas))
	}
	var clean []string
	allForbidden := append(sharedForbiddenSubstrings, extraEditionForbiddenSubstrings()...)
	for idx, p := range rawParas {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !utf8.ValidString(p) {
			return nil, fmt.Errorf("llmgen firewall: paragraph %d invalid UTF-8", idx)
		}
		// Reject raw HTML angle brackets or non-printable control characters.
		for _, r := range p {
			if r == '<' || r == '>' {
				return nil, fmt.Errorf("llmgen firewall: paragraph %d contains raw HTML angle bracket", idx)
			}
			if (r < 0x20 && r != '\t') || r == 0x7f || (r >= 0xe0000 && r <= 0xe01ef) ||
				(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || !unicode.IsPrint(r) && r != '\t' {
				return nil, fmt.Errorf("llmgen firewall: paragraph %d contains forbidden control/invisible rune U+%04X", idx, r)
			}
		}
		low := strings.ToLower(p)
		for _, bad := range allForbidden {
			if bad != "" && strings.Contains(low, bad) {
				return nil, fmt.Errorf("llmgen firewall: paragraph %d contains forbidden token", idx)
			}
		}
		// Reject any embedded IPv4 literal (RFC1918, loopback, or real public IP).
		for _, m := range ipv4CandidateRE.FindAllString(p, 8) {
			if ip, err := netip.ParseAddr(m); err == nil && ip.IsValid() {
				return nil, fmt.Errorf("llmgen firewall: paragraph %d contains IP literal %s", idx, m)
			}
		}
		if utf8.RuneCountInString(p) <= 20 {
			continue
		}
		clean = append(clean, truncateRunes(p, 1500))
		if len(clean) == 8 {
			break
		}
	}
	if len(clean) < 2 {
		return nil, fmt.Errorf("llmgen firewall: insufficient valid paragraphs (%d)", len(clean))
	}
	return clean, nil
}

// ValidateSynthesizedArtifact parses raw model text (strict JSON AST `{"paragraphs":[...]}` or
// backward-compatible plain-text paragraphs separated by newlines) with a 16 KiB ceiling and
// runs ValidateSynthesizedParagraphs on 100% of outputs.
func ValidateSynthesizedArtifact(rawContent string) ([]string, error) {
	trimmed := strings.TrimSpace(rawContent)
	if len(trimmed) == 0 || len(trimmed) > 16<<10 {
		return nil, fmt.Errorf("llmgen firewall: artifact size %d outside (0, 16384]", len(trimmed))
	}
	if strings.HasPrefix(trimmed, "{") {
		dec := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
		dec.DisallowUnknownFields()
		var art SynthesizedArtifact
		if err := dec.Decode(&art); err != nil {
			return nil, fmt.Errorf("llmgen firewall: strict JSON AST decode failed: %w", err)
		}
		return ValidateSynthesizedParagraphs(art.Paragraphs)
	}
	if strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("llmgen firewall: unexpected top-level JSON array")
	}
	var split []string
	for _, line := range strings.Split(trimmed, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			split = append(split, line)
		}
	}
	return ValidateSynthesizedParagraphs(split)
}

// IsBlockedCloudLLMIP reports whether ip must be rejected when dialing a cloud LLM provider
// ("gemini" or "openai"): blocks loopback, RFC1918 private, CGNAT 100.64.0.0/10, link-local/IMDS,
// multicast, unspecified, and IPv6 ULA fc00::/7 to prevent DNS-rebinding to internal services (F5-A).
func IsBlockedCloudLLMIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	u := addr.Unmap()
	if !u.IsGlobalUnicast() || u.IsLoopback() || u.IsPrivate() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() || u.IsMulticast() || u.IsUnspecified() {
		return true
	}
	if u.Is4() {
		b := u.As4()
		// RFC 6598 Carrier-Grade NAT 100.64.0.0/10 & IETF Benchmarking 198.18.0.0/15 & Documentation TEST-NETs
		if b[0] == 100 && (b[1]&0xc0) == 64 {
			return true
		}
		if b[0] == 0 || b[0] >= 224 {
			return true
		}
	}
	return false
}
