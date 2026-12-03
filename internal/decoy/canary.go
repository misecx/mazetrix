// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"crypto/hmac"
	"encoding/base32"
	"encoding/hex"
	"strings"

	"github.com/misecx/mazetrix/internal/token"
)

const (
	// ProtocolCanaryHeader is the API schema version header disclosed in decoy OpenAPI specs
	// and decoy API responses to track multi-IP and injection-resistant API agents.
	ProtocolCanaryHeader = "X-Api-Version"
	protocolCanaryPrefix = "2025-09-01.r"
)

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

// VerifyProtocolCanary validates an X-Api-Version value and recovers the originating session ID.
func VerifyProtocolCanary(tok *token.Maker, val string) (string, bool) {
	val = strings.TrimSpace(val)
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
