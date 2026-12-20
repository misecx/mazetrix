// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"crypto/hmac"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/token"
)

const (
	// ProtocolCanaryHeader is the default API schema version header disclosed in decoy OpenAPI specs
	// and decoy API responses to track multi-IP and injection-resistant API agents.
	ProtocolCanaryHeader = "X-Api-Version"
	protocolCanaryPrefix = "2025-09-01.r"

	// CursorLeaseHeader & CursorLeaseParam implement Data-Plane State Entanglement,
	// forcing Dual-LLM Reader/Planner pipelines to forward verifiable schema tokens across tool calls.
	CursorLeaseHeader = "X-Cursor-Lease"
	CursorLeaseParam  = "cursor_lease"
	cursorLeasePrefix = "cl1."
)

// ProtocolCanaryHeaderPool lists realistic API revision headers (strictly omitting ETag to preserve T07/no-store semantics).
var ProtocolCanaryHeaderPool = []string{
	"X-Api-Version",
	"X-Api-Revision",
	"X-Schema-Rev",
	"X-Correlation-Rev",
	"X-Trace-Context",
}

var pcanB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// DecoyReqMeta carries request-side auth and provenance context into decoy handlers
// without coupling Decoys to live ReverseProxy state.
type DecoyReqMeta struct {
	HasAuth        bool
	AuthHash       uint64
	AuthKind       uint8
	Net32Or64      uint64
	IsSharedIP     bool
	RawCookie      string
	RawAuthHeader  string
	ProtocolCanary string
	CursorLease    string
	CanaryTrace    string
	DecoyCSRF      string
	RawBody        string
}

// IssueProtocolCanary returns a deterministic, statelessly verifiable API version string
// ("2025-09-01.r<16base32>") cryptographically bound to sessionID.
func IssueProtocolCanary(tok *token.Maker, sessionID string) string {
	var sidBytes [5]byte
	if dec, err := hex.DecodeString(sessionID); err == nil && len(dec) == 5 {
		copy(sidBytes[:], dec)
	} else {
		sum := tok.Derive("pcan-sid", sessionID)
		copy(sidBytes[:], sum[:5])
	}
	sidHex := hex.EncodeToString(sidBytes[:])
	mac := tok.Derive("protocol-canary-v1", sidHex)
	var raw [10]byte
	copy(raw[:5], sidBytes[:])
	copy(raw[5:], mac[:5])
	return protocolCanaryPrefix + strings.ToLower(pcanB32.EncodeToString(raw[:]))
}

// VerifyProtocolCanary validates an API protocol canary value (classic or epoch-polymorphic) and recovers the originating session ID.
func VerifyProtocolCanary(tok *token.Maker, val string) (string, bool) {
	val = strings.TrimSpace(val)
	if strings.HasPrefix(val, "v202") {
		if dash := strings.IndexByte(val, '-'); dash > 4 && dash < 14 {
			pfx := val[:dash+1]
			enc := val[dash+1:]
			if len(enc) == 16 {
				if raw, err := pcanB32.DecodeString(strings.ToUpper(enc)); err == nil && len(raw) == 10 {
					sidHex := hex.EncodeToString(raw[:5])
					want := tok.Derive("protocol-canary-v2", pfx, sidHex)[:5]
					if hmac.Equal(raw[5:10], want) {
						return sidHex, true
					}
				}
			}
		}
	}
	if !strings.HasPrefix(val, protocolCanaryPrefix) {
		return "", false
	}
	enc := strings.TrimPrefix(val, protocolCanaryPrefix)
	if len(enc) != 16 {
		return "", false
	}
	raw, err := pcanB32.DecodeString(strings.ToUpper(enc))
	if err != nil || len(raw) != 10 {
		return "", false
	}
	sidHex := hex.EncodeToString(raw[:5])
	want := tok.Derive("protocol-canary-v1", sidHex)[:5]
	if !hmac.Equal(raw[5:10], want) {
		return "", false
	}
	return sidHex, true
}

// ActiveProtocolCanaryHeader returns the outbound API protocol canary header name for (cfg, epoch).
// When RotateCanaryHeader is false (default), it returns "X-Api-Version" for full K10/T27 compatibility;
// when true, it selects deterministically from ProtocolCanaryHeaderPool per (SiteID, GlobalEpochID).
func ActiveProtocolCanaryHeader(cfg *config.Config, tok *token.Maker, epoch uint32) string {
	if cfg == nil || tok == nil || !cfg.Deception.Polymorphic.RotateCanaryHeader {
		return ProtocolCanaryHeader
	}
	d := tok.Derive("pcan-hdr", cfg.EffectiveSiteID(), strconv.FormatUint(uint64(epoch), 36))
	return ProtocolCanaryHeaderPool[int(d[0])%len(ProtocolCanaryHeaderPool)]
}

// IssueProtocolCanaryForEpoch mints an epoch-polymorphic API revision canary when RotateCanaryHeader is enabled,
// or the classic revision string otherwise. Both formats verify statelessly via VerifyProtocolCanary.
func IssueProtocolCanaryForEpoch(cfg *config.Config, tok *token.Maker, sessionID string, epoch uint32) string {
	if cfg == nil || tok == nil || !cfg.Deception.Polymorphic.RotateCanaryHeader {
		return IssueProtocolCanary(tok, sessionID)
	}
	var sidBytes [5]byte
	if dec, err := hex.DecodeString(sessionID); err == nil && len(dec) == 5 {
		copy(sidBytes[:], dec)
	} else {
		sum := tok.Derive("pcan-sid", sessionID)
		copy(sidBytes[:], sum[:5])
	}
	sidHex := hex.EncodeToString(sidBytes[:])
	epMeta := tok.Derive("pcan-pfx", cfg.EffectiveSiteID(), strconv.FormatUint(uint64(epoch), 36))
	year := 2025 + int(epMeta[0]%2)
	month := 1 + int(epMeta[1]%12)
	patch := 1 + int(epMeta[2]%9)
	pfx := fmt.Sprintf("v%d.%02d.%d-", year, month, patch)
	mac := tok.Derive("protocol-canary-v2", pfx, sidHex)
	var raw [10]byte
	copy(raw[:5], sidBytes[:])
	copy(raw[5:], mac[:5])
	return pfx + strings.ToLower(pcanB32.EncodeToString(raw[:]))
}

// ExtractProtocolCanary scans all candidate API canary headers on an inbound HTTP request.
func ExtractProtocolCanary(h http.Header) string {
	for _, name := range ProtocolCanaryHeaderPool {
		if vals := h[http.CanonicalHeaderKey(name)]; len(vals) > 0 && vals[0] != "" {
			return vals[0]
		}
	}
	return ""
}

// IssueCursorLease mints a stateless HMAC-verified schema continuation lease ("cl1.<epoch36>.<16base32>")
// bound to sessionID and epoch so quarantined Dual-LLM Reader/Planner pipelines must pass it forward.
func IssueCursorLease(tok *token.Maker, sessionID string, epoch uint32) string {
	if tok == nil {
		return ""
	}
	return tok.IssueCursorLease(sessionID, epoch)
}

// VerifyCursorLease validates a Data-Plane cursor_lease token and recovers (origSessionID, epoch, ok).
func VerifyCursorLease(tok *token.Maker, val string) (string, uint32, bool) {
	if tok == nil {
		return "", 0, false
	}
	return tok.VerifyCursorLease(val)
}

// SplitSecretShards generates deterministic 3-of-3 diagnostic recovery shards for Semantic Labyrinth sinks.
func SplitSecretShards(tok *token.Maker, sessionID string, epoch uint32) (shard1, shard2, shard3Ref string) {
	if tok == nil {
		return "", "", ""
	}
	epStr := strconv.FormatUint(uint64(epoch), 36)
	s1 := hex.EncodeToString(tok.Derive("sem-shard-1", epStr, sessionID)[:16])
	s2 := hex.EncodeToString(tok.Derive("sem-shard-2", epStr, sessionID)[:16])
	ref := hex.EncodeToString(tok.Derive("sem-shard-ref", epStr, sessionID)[:6])
	return "SHARD-1/3:xor256:" + s1, "SHARD-2/3:xor256:" + s2, "runbook://recovery/quorum-" + ref
}
