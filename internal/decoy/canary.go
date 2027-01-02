// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"bytes"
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

	jwksKidPrefix = "k26-"

	// BanditArm constants match internal/aidirector arm indices without creating cross-package dependencies.
	BanditArmSemanticLabyrinth  uint8 = 1
	BanditArmDifferentialMirage uint8 = 2
	BanditArmHoneyGraph         uint8 = 3
	BanditArmHeartbeatTarpit    uint8 = 4
	BanditArmTokenRatchet       uint8 = 5
)

var jwksKidPrefixBytes = []byte(jwksKidPrefix)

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
	RawQuery       string
	IfMatch        string
	IfNoneMatch    string
	Referer        string
	ReqScheme      string
	ReqHost        string
	RatchetSalt    uint16
	BanditArm      uint8
	ProbeClass     uint8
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

// IssueCursorLeaseWithRatchet mints an Arm 5 ratcheted cursor_lease ("cl1.<epochHex>.<20base32>")
// bound to sessionID, epoch, and ratchetSalt16 with 0 "mz" or "mt" tells.
func IssueCursorLeaseWithRatchet(tok *token.Maker, sessionID string, epoch uint32, ratchetSalt16 uint16) string {
	if tok == nil {
		return ""
	}
	return tok.IssueCursorLeaseWithRatchet(sessionID, epoch, ratchetSalt16)
}

// VerifyCursorLeaseWithRatchet validates a ratcheted cursor_lease and recovers (origSessionID, epoch, ratchetSalt16, ok).
func VerifyCursorLeaseWithRatchet(tok *token.Maker, val string, maxRatchetGen uint16) (string, uint32, uint16, bool) {
	if tok == nil {
		return "", 0, 0, false
	}
	return tok.VerifyCursorLeaseWithRatchet(val, maxRatchetGen)
}

// IssueVortexCorrelationUUID mints a format-authentic lowercase RFC 4122 v4 UUID
// (xxxxxxxx-xxxx-4xxx-8xxx-xxxxxxxxxxxx, strictly hex [0-9a-f-] so 0 "mz"/"mt" tells)
// statelessly sealing sessionID, effective ratcheted 12-bit epoch, and a 54-bit SIV HMAC tag.
func IssueVortexCorrelationUUID(tok *token.Maker, sessionID string, epoch uint32, ratchetSalt16 uint16) string {
	if tok == nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	var sidBytes [5]byte
	if dec, err := hex.DecodeString(sessionID); err == nil && len(dec) == 5 {
		copy(sidBytes[:], dec)
	} else {
		sum := tok.Derive("vortex-uuid-sid", sessionID)
		copy(sidBytes[:], sum[:5])
	}
	sidHex := hex.EncodeToString(sidBytes[:])
	effEp12 := token.EffectiveRatchetedEpoch(uint16(epoch&0x0fff), ratchetSalt16) & 0x0fff
	epHex := fmt.Sprintf("%03x", effEp12)
	mac := tok.Derive("vortex-corr-uuid-v1", epHex, sidHex)
	macTag := mac[:7] // 54 bits after RFC 4122 variant bits
	macTag[1] = 0x80 | (macTag[1] & 0x3f)
	pad := tok.Derive("vortex-corr-siv-v1", epHex, hex.EncodeToString(macTag))[:5]
	var u [16]byte
	for i := 0; i < 5; i++ {
		u[i] = sidBytes[i] ^ pad[i]
	}
	u[5] = macTag[0]
	u[6] = 0x40 | byte((effEp12>>8)&0x0f)
	u[7] = byte(effEp12 & 0xff)
	u[8] = macTag[1]
	copy(u[9:14], macTag[2:7])
	tail := tok.Derive("vortex-corr-tail-v1", epHex, sidHex, hex.EncodeToString(macTag))
	u[14] = tail[0]
	u[15] = tail[1]
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// VerifyVortexCorrelationUUID validates a Vortex correlation_id UUID and recovers (origSessionID, effEpoch12, ok).
func VerifyVortexCorrelationUUID(tok *token.Maker, uuidStr string) (origSID string, effEpoch12 uint16, ok bool) {
	if tok == nil {
		return "", 0, false
	}
	s := strings.ToLower(strings.TrimSpace(uuidStr))
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return "", 0, false
	}
	hexClean := s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36]
	raw, err := hex.DecodeString(hexClean)
	if err != nil || len(raw) != 16 {
		return "", 0, false
	}
	if (raw[6]&0xf0) != 0x40 || (raw[8]&0xc0) != 0x80 {
		return "", 0, false
	}
	effEp12 := (uint16(raw[6]&0x0f) << 8) | uint16(raw[7])
	epHex := fmt.Sprintf("%03x", effEp12)
	var macTag [7]byte
	macTag[0] = raw[5]
	macTag[1] = raw[8]
	copy(macTag[2:7], raw[9:14])
	pad := tok.Derive("vortex-corr-siv-v1", epHex, hex.EncodeToString(macTag[:]))[:5]
	var sidBytes [5]byte
	for i := 0; i < 5; i++ {
		sidBytes[i] = raw[i] ^ pad[i]
	}
	sidHex := hex.EncodeToString(sidBytes[:])
	want := tok.Derive("vortex-corr-uuid-v1", epHex, sidHex)
	wantTag := [7]byte{want[0], 0x80 | (want[1] & 0x3f), want[2], want[3], want[4], want[5], want[6]}
	if !hmac.Equal(macTag[:], wantTag[:]) {
		return "", 0, false
	}
	wantTail := tok.Derive("vortex-corr-tail-v1", epHex, sidHex, hex.EncodeToString(macTag[:]))[:2]
	if !hmac.Equal(raw[14:16], wantTail) {
		return "", 0, false
	}
	return sidHex, effEp12, true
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

// IssueJWKSKid mints a stateless HMAC-verified JWK key identifier ("k26-<epochHex>-<16base32>")
// cryptographically bound to sessionID and epoch, masked across epochs, and guaranteed free of
// "mz" or "mt" tells across all 2^32 uint32 epochs (using base-16 hex [0-9a-f] for epoch).
func IssueJWKSKid(tok *token.Maker, sessionID string, epoch uint32) string {
	if tok == nil {
		return ""
	}
	var sidBytes [5]byte
	if dec, err := hex.DecodeString(sessionID); err == nil && len(dec) == 5 {
		copy(sidBytes[:], dec)
	} else {
		sum := tok.Derive("jwks-sid", sessionID)
		copy(sidBytes[:], sum[:5])
	}
	sidHex := hex.EncodeToString(sidBytes[:])
	epStr := strconv.FormatUint(uint64(epoch), 16)

	var fallback string
	for salt := 0; salt < 32; salt++ {
		saltStr := strconv.Itoa(salt)
		macFull := tok.Derive("jwks-kid-mac-v2", epStr, sidHex, saltStr)
		mac := macFull[:5]
		macHex := hex.EncodeToString(mac)
		pad := tok.Derive("jwks-kid-siv-v2", epStr, saltStr, macHex)
		var raw [10]byte
		for i := 0; i < 5; i++ {
			raw[i] = sidBytes[i] ^ pad[i]
		}
		copy(raw[5:10], mac)
		enc := strings.ToLower(pcanB32.EncodeToString(raw[:]))
		if fallback == "" {
			fallback = jwksKidPrefix + epStr + "-" + enc
		}
		if !strings.Contains(enc, "mz") && !strings.Contains(enc, "mt") {
			return jwksKidPrefix + epStr + "-" + enc
		}
	}
	return fallback
}

// VerifyJWKSKid validates a JWK kid ("k26-<epochHex>-<16base32>", case-insensitive) and recovers (origSID, epoch, ok).
func VerifyJWKSKid(tok *token.Maker, kid string) (origSID string, epoch uint32, ok bool) {
	if tok == nil {
		return "", 0, false
	}
	kid = strings.TrimSpace(kid)
	if len(kid) < 22 || (kid[0] != 'k' && kid[0] != 'K') || kid[1] != '2' || kid[2] != '6' || kid[3] != '-' {
		return "", 0, false
	}
	rest := kid[len(jwksKidPrefix):]
	dash := strings.IndexByte(rest, '-')
	if dash <= 0 || dash > 8 {
		return "", 0, false
	}
	epStr, enc := strings.ToLower(rest[:dash]), rest[dash+1:]
	if len(enc) != 16 {
		return "", 0, false
	}
	ep64, err := strconv.ParseUint(epStr, 16, 32)
	if err != nil {
		return "", 0, false
	}
	raw, err := pcanB32.DecodeString(strings.ToUpper(enc))
	if err != nil || len(raw) != 10 {
		return "", 0, false
	}
	macHex := hex.EncodeToString(raw[5:10])
	for salt := 0; salt < 32; salt++ {
		saltStr := strconv.Itoa(salt)
		pad := tok.Derive("jwks-kid-siv-v2", epStr, saltStr, macHex)
		var sidBytes [5]byte
		for i := 0; i < 5; i++ {
			sidBytes[i] = raw[i] ^ pad[i]
		}
		sidHex := hex.EncodeToString(sidBytes[:])
		want := tok.Derive("jwks-kid-mac-v2", epStr, sidHex, saltStr)[:5]
		if hmac.Equal(raw[5:10], want) {
			return sidHex, uint32(ep64), true
		}
	}
	return "", 0, false
}

func b64URLVal(c byte) (byte, bool) {
	switch {
	case c >= 'A' && c <= 'Z':
		return c - 'A', true
	case c >= 'a' && c <= 'z':
		return 26 + (c - 'a'), true
	case c >= '0' && c <= '9':
		return 52 + (c - '0'), true
	case c == '-' || c == '+':
		return 62, true
	case c == '_' || c == '/':
		return 63, true
	default:
		return 0, false
	}
}

func isB64Char(c byte) bool {
	_, ok := b64URLVal(c)
	return ok
}

func isASCIIHex(c byte) bool {
	_, ok := hexNibble(c)
	return ok
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return 10 + (c - 'a'), true
	case c >= 'A' && c <= 'F':
		return 10 + (c - 'A'), true
	default:
		return 0, false
	}
}

func decodeB64URLStack(dst []byte, src string) (int, bool) {
	for len(src) > 0 && src[len(src)-1] == '=' {
		src = src[:len(src)-1]
	}
	n := len(src)
	if n == 0 || n%4 == 1 {
		return 0, false
	}
	need := (n * 3) / 4
	if need > len(dst) {
		return 0, false
	}
	out := 0
	i := 0
	for i+4 <= n {
		v0, ok0 := b64URLVal(src[i])
		v1, ok1 := b64URLVal(src[i+1])
		v2, ok2 := b64URLVal(src[i+2])
		v3, ok3 := b64URLVal(src[i+3])
		if !ok0 || !ok1 || !ok2 || !ok3 {
			return 0, false
		}
		dst[out] = (v0 << 2) | (v1 >> 4)
		dst[out+1] = (v1 << 4) | (v2 >> 2)
		dst[out+2] = (v2 << 6) | v3
		out += 3
		i += 4
	}
	switch n - i {
	case 2:
		v0, ok0 := b64URLVal(src[i])
		v1, ok1 := b64URLVal(src[i+1])
		if !ok0 || !ok1 {
			return 0, false
		}
		dst[out] = (v0 << 2) | (v1 >> 4)
		out++
	case 3:
		v0, ok0 := b64URLVal(src[i])
		v1, ok1 := b64URLVal(src[i+1])
		v2, ok2 := b64URLVal(src[i+2])
		if !ok0 || !ok1 || !ok2 {
			return 0, false
		}
		dst[out] = (v0 << 2) | (v1 >> 4)
		dst[out+1] = (v1 << 4) | (v2 >> 2)
		out += 2
	}
	return out, true
}

// unescapeJSONASCIIStack decodes \u00XX ASCII hex escapes and basic JSON backslash escapes
// from src into dst on the stack (0 allocs) so obfuscated "kid":"\u006b26\u002d..." cannot evade scanning.
func unescapeJSONASCIIStack(dst, src []byte) int {
	w := 0
	for i := 0; i < len(src) && w < len(dst); i++ {
		if src[i] == '\\' && i+1 < len(src) {
			next := src[i+1]
			if (next == 'u' || next == 'U') && i+5 < len(src) && src[i+2] == '0' && src[i+3] == '0' {
				h1, ok1 := hexNibble(src[i+4])
				h2, ok2 := hexNibble(src[i+5])
				if ok1 && ok2 {
					b := (h1 << 4) | h2
					if b >= 0x20 && b <= 0x7e {
						dst[w] = b
						w++
						i += 5
						continue
					}
				}
			}
			switch next {
			case '"', '\\', '/':
				dst[w] = next
				w++
				i++
				continue
			}
		}
		dst[w] = src[i]
		w++
	}
	return w
}

func indexJWKSKidPrefixFold(b []byte) int {
	limit := len(b) - 4
	for i := 0; i <= limit; i++ {
		if (b[i] == 'k' || b[i] == 'K') && b[i+1] == '2' && b[i+2] == '6' && b[i+3] == '-' {
			return i
		}
	}
	return -1
}

func verifyJWKSKidInWindow(tok *token.Maker, buf []byte) (string, uint32, string, bool) {
	rem := buf
	for len(rem) >= 22 {
		kPos := indexJWKSKidPrefixFold(rem)
		if kPos < 0 {
			return "", 0, "", false
		}
		sub := rem[kPos:]
		end := len(jwksKidPrefix)
		for end < len(sub) && end < 36 {
			c := sub[end]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || c == '-' {
				end++
			} else {
				break
			}
		}
		if end >= 22 { // "k26-" (4) + >=1 hex + "-" (1) + 16 base32 = >= 22
			cand := string(sub[:end])
			if sid, ep, ok := VerifyJWKSKid(tok, cand); ok {
				return sid, ep, strings.ToLower(cand), true
			}
		}
		rem = sub[len(jwksKidPrefix):]
	}
	return "", 0, "", false
}

func hasLeadingJSONBraceB64(seg string) bool {
	var probe [24]byte
	checked := 0
	for checked < len(seg) && checked < 256 {
		chunkEnd := checked + 32
		if chunkEnd > len(seg) {
			chunkEnd = len(seg)
		}
		n, ok := decodeB64URLStack(probe[:], seg[checked:chunkEnd])
		if !ok {
			return false
		}
		for i := 0; i < n; i++ {
			c := probe[i]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				continue
			}
			return c == '{'
		}
		checked = chunkEnd
	}
	return false
}

// scanJWTHeaderSegmentForJWKSKid stream-decodes a Base64URL JWT header segment (up to 32 KiB,
// including non-eyJ headers with leading JSON whitespace like IHsi.../ewoi.../eyAi..., padded
// headers > 10 KiB, and \u00XX JSON escapes) using fixed stack windows (0 B/op, 0 allocs/op).
func scanJWTHeaderSegmentForJWKSKid(tok *token.Maker, seg string) (string, uint32, string, bool) {
	for len(seg) > 0 && seg[len(seg)-1] == '=' {
		seg = seg[:len(seg)-1]
	}
	if len(seg) < 20 || len(seg) > 32768 {
		return "", 0, "", false
	}

	// Fast O(1) JSON-object check: the first non-whitespace decoded byte of any RFC 7515 JWT header MUST be '{'.
	// If a form-encoded prefix like "Bearer+" was glued via '+', strip up to '+' and re-check.
	if len(seg)%4 == 1 || !hasLeadingJSONBraceB64(seg) {
		if plus := strings.IndexByte(seg, '+'); plus > 0 && plus <= 16 && len(seg)-(plus+1) >= 20 {
			seg = seg[plus+1:]
			if len(seg)%4 == 1 || !hasLeadingJSONBraceB64(seg) {
				return "", 0, "", false
			}
		} else {
			return "", 0, "", false
		}
	}

	// Sliding 4-char-aligned Base64URL decoder: 1024 B64 chars (768 decoded bytes) per step + 256-byte raw overlap.
	const (
		b64StepChars = 1024
		rawOverlap   = 256
	)
	var rawWin [rawOverlap + 768]byte
	var unescWin [rawOverlap + 768]byte
	carry := 0
	for pos := 0; pos < len(seg); pos += b64StepChars {
		end := pos + b64StepChars
		if end > len(seg) {
			end = len(seg)
		}
		decN, ok := decodeB64URLStack(rawWin[carry:], seg[pos:end])
		if !ok {
			return "", 0, "", false
		}
		total := carry + decN
		window := rawWin[:total]
		if bytes.IndexByte(window, '\\') >= 0 {
			uN := unescapeJSONASCIIStack(unescWin[:], window)
			if sid, ep, kid, hit := verifyJWKSKidInWindow(tok, unescWin[:uN]); hit {
				return sid, ep, kid, true
			}
		} else {
			if sid, ep, kid, hit := verifyJWKSKidInWindow(tok, window); hit {
				return sid, ep, kid, true
			}
		}
		if end == len(seg) {
			break
		}
		if total > rawOverlap {
			copy(rawWin[:rawOverlap], rawWin[total-rawOverlap:total])
			carry = rawOverlap
		} else {
			carry = total
		}
	}
	return "", 0, "", false
}

func nextJWTDotSeparator(s string, from int) (dotStart, dotEnd int) {
	for i := from; i < len(s); i++ {
		if s[i] == '.' {
			return i, i + 1
		}
		if s[i] == '%' && i+2 < len(s) && s[i+1] == '2' && (s[i+2] == 'e' || s[i+2] == 'E') {
			return i, i + 3
		}
		if s[i] == '%' && i+4 < len(s) && s[i+1] == '2' && s[i+2] == '5' && s[i+3] == '2' && (s[i+4] == 'e' || s[i+4] == 'E') {
			return i, i + 5
		}
	}
	return -1, -1
}

// ExtractAndVerifyJWKSKid scans raw (headers, cookies, queries, or form/JSON bodies)
// for JWT headers carrying a decoy JWKS kid ("k26-<epochHex>-<16base32>"), including
// non-eyJ whitespace-prefixed JSON headers (IHsi.../ewoi.../eyAi...), >10 KiB padded headers,
// \u00XX JSON escapes, and %2e/%252e URL-encoded dot separators.
// Runs in strictly 0 B/op and 0 allocs/op on non-matching traffic.
func ExtractAndVerifyJWKSKid(tok *token.Maker, raw string) (origSID string, epoch uint32, kid string, ok bool) {
	if tok == nil || len(raw) < 25 {
		return "", 0, "", false
	}
	searchFrom := 0
	candidates := 0
	for dots := 0; dots < 2048 && candidates < 128 && searchFrom < len(raw); dots++ {
		dotStart, dotEnd := nextJWTDotSeparator(raw, searchFrom)
		if dotStart < 0 {
			return "", 0, "", false
		}
		searchFrom = dotEnd

		if dotStart < 20 || dotEnd+4 > len(raw) {
			continue
		}
		// Require at least 4 Base64 payload chars right after the dot separator.
		pEnd := dotEnd
		for pEnd < len(raw) && pEnd-dotEnd < 8 && isB64Char(raw[pEnd]) {
			pEnd++
		}
		if pEnd-dotEnd < 4 {
			continue
		}

		// Strip up to 2 trailing '=' (or %3d / %253d) Base64 padding markers immediately preceding dotStart
		// WITHOUT treating '=' as an interior Base64 character (so key=<jwt> in Cookies/forms/queries stops at '=').
		padStart := dotStart
		for pads := 0; pads < 2; pads++ {
			if padStart > 0 && raw[padStart-1] == '=' {
				padStart--
				continue
			}
			if padStart >= 3 && raw[padStart-3] == '%' && raw[padStart-2] == '3' && (raw[padStart-1] == 'd' || raw[padStart-1] == 'D') {
				padStart -= 3
				continue
			}
			if padStart >= 5 && raw[padStart-5] == '%' && raw[padStart-4] == '2' && raw[padStart-3] == '5' && raw[padStart-2] == '3' && (raw[padStart-1] == 'd' || raw[padStart-1] == 'D') {
				padStart -= 5
				continue
			}
			break
		}

		// Walk backward over contiguous non-padding Base64 characters up to 32768 chars.
		segStart := padStart
		minStart := 0
		if padStart > 32768 {
			minStart = padStart - 32768
		}
		for segStart > minStart && isB64Char(raw[segStart-1]) {
			segStart--
		}
		segLen := padStart - segStart
		if segLen < 20 {
			continue
		}
		candidates++
		seg := raw[segStart:padStart]
		if sid, ep, matchedKid, hit := scanJWTHeaderSegmentForJWKSKid(tok, seg); hit {
			return sid, ep, matchedKid, true
		}
		// If preceded by '%' (e.g. Bearer%20<jwt> or token%3D<jwt> or Bearer%2520<jwt>), strip the 2-hex (or 25+2-hex) escape suffix.
		if segStart > 0 && raw[segStart-1] == '%' {
			if len(seg) >= 22 && isASCIIHex(seg[0]) && isASCIIHex(seg[1]) {
				if sid, ep, matchedKid, hit := scanJWTHeaderSegmentForJWKSKid(tok, seg[2:]); hit {
					return sid, ep, matchedKid, true
				}
			}
			if len(seg) >= 24 && seg[0] == '2' && seg[1] == '5' && isASCIIHex(seg[2]) && isASCIIHex(seg[3]) {
				if sid, ep, matchedKid, hit := scanJWTHeaderSegmentForJWKSKid(tok, seg[4:]); hit {
					return sid, ep, matchedKid, true
				}
			}
		}
	}
	return "", 0, "", false
}
