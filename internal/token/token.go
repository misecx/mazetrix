// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package token makes unlinkable honeytokens and signed values.
//
// A honeytoken is a credential that looks real but is only ever handed out
// by a decoy. Each token kind derives an independent AES-128 key from the
// master secret and encrypts/permutes the session identifier together with a
// keyed MAC before format-faithful encoding, so tokens of different types
// issued for the same session share no common prefix or structural fingerprint,
// while Scan() decrypts and recovers the exact session ID and kind statelessly.
package token

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	b32       = base32.StdEncoding.WithPadding(base32.NoPadding)
	bcryptB64 = base64.NewEncoding("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789").WithPadding(base64.NoPadding)
)

const (
	base62Alphabet        = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	maxScanMatchesPerKind = 256
)

var (
	big62      = big.NewInt(62)
	bigTwo176  = new(big.Int).Lsh(big.NewInt(1), 176)
	bigMask176 = new(big.Int).Sub(bigTwo176, big.NewInt(1))
	big62Pow30 = new(big.Int).Exp(big.NewInt(62), big.NewInt(30), nil)
)

// Lineage slot identifiers embedded in Tier-128 honeytokens.
const (
	SlotDefault    uint8 = 0
	SlotEnv        uint8 = 1
	SlotSQLi       uint8 = 2
	SlotGraphQL    uint8 = 3
	SlotMCP        uint8 = 4
	SlotExport     uint8 = 5
	SlotMazeAPI    uint8 = 6
	SlotTCP        uint8 = 7
	SlotVault      uint8 = 8
	SlotA2A        uint8 = 9
	SlotJWKS       uint8 = 10
	SlotVortex     uint8 = 11
	SlotHoneyGraph uint8 = 12
)

const jwtHS256HeaderPrefix = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."

// Kind of honeytoken.
const (
	KindAWS = "aws" // AKIA................
	KindAPI = "api" // sk_live_........................
	KindPwd = "pwd" // Polymorphic HMAC-derived prefix + XXXXXXXX-XXXXXXXX
	KindGH  = "gh"  // ghp_ + 30 Base62 body + 6 Base62 CRC32 checksum
	KindJWT = "jwt" // a signed JSON Web Token with encrypted session binding
)

type Maker struct {
	secret      []byte
	ciphers     map[string]cipher.Block
	pwdPrefix   string
	dbPrefix    string
	gitPrefix   string
	redisPrefix string
	rePwd       *regexp.Regexp
	rePwdDB     *regexp.Regexp
	rePwdGit    *regexp.Regexp
	rePwdRedis  *regexp.Regexp
}

func New(secret string) *Maker {
	m := &Maker{
		secret:  []byte(secret),
		ciphers: make(map[string]cipher.Block, 5),
	}
	for _, k := range []string{KindAWS, KindAPI, KindPwd, KindGH, KindJWT} {
		m.ciphers[k] = m.deriveCipher(k)
	}
	m.initPasswordPrefixes()
	return m
}

func (m *Maker) initPasswordPrefixes() {
	m.pwdPrefix = m.derivePasswordPrefix("pwd", "-", 0)
	m.dbPrefix = m.derivePasswordPrefix("pwd:db", "#", 1)
	m.gitPrefix = m.derivePasswordPrefix("pwd:git", "!", 2)
	m.redisPrefix = m.derivePasswordPrefix("pwd:redis", "$", 3)
	m.rePwd = regexp.MustCompile(regexp.QuoteMeta(m.pwdPrefix) + `([A-Z2-7]{8})-([A-Z2-7]{8})`)
	m.rePwdDB = regexp.MustCompile(regexp.QuoteMeta(m.dbPrefix) + `([A-Z2-7]{8})_([A-Z2-7]{8})`)
	m.rePwdGit = regexp.MustCompile(regexp.QuoteMeta(m.gitPrefix) + `([A-Z2-7]{8})\.([A-Z2-7]{8})`)
	m.rePwdRedis = regexp.MustCompile(regexp.QuoteMeta(m.redisPrefix) + `([A-Z2-7]{8})-([A-Z2-7]{8})`)
}

func (m *Maker) derivePasswordPrefix(scope, sep string, salt byte) string {
	h := hmac.New(sha256.New, m.secret)
	h.Write([]byte("pwd-pfx|"))
	h.Write([]byte(scope))
	h.Write([]byte{salt})
	sum := h.Sum(nil)
	c0 := 'A' + sum[0]%26
	c1 := 'a' + sum[1]%26
	c2 := '0' + sum[2]%10
	c3 := 'A' + sum[3]%26
	return string([]byte{c0, c1, c2, c3}) + sep
}

// PasswordPrefix returns the HMAC-derived per-secret password prefix (e.g. "Km4R-").
func (m *Maker) PasswordPrefix() string {
	if m.pwdPrefix == "" {
		m.initPasswordPrefixes()
	}
	return m.pwdPrefix
}

func (m *Maker) deriveCipher(kind string) cipher.Block {
	h := hmac.New(sha256.New, m.secret)
	h.Write([]byte("tok-enc|" + kind))
	key := h.Sum(nil)[:16]
	blk, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return blk
}

func (m *Maker) cipherFor(kind string) cipher.Block {
	if m.ciphers != nil {
		if blk, ok := m.ciphers[kind]; ok {
			return blk
		}
	}
	return m.deriveCipher(kind)
}

func (m *Maker) mac(parts ...string) []byte {
	h := hmac.New(sha256.New, m.secret)
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return h.Sum(nil)
}

// Derive returns deterministic HMAC-SHA256 bytes for the given labels. The maze
// and the decoys use it so that the same URL always renders the same content.
func (m *Maker) Derive(parts ...string) []byte { return m.mac(parts...) }

func rawSessionID(sessionID string) [5]byte {
	var out [5]byte
	if raw, err := hex.DecodeString(sessionID); err == nil && len(raw) == 5 {
		copy(out[:], raw)
		return out
	}
	sum := sha256.Sum256([]byte(sessionID))
	copy(out[:], sum[:5])
	return out
}

// Tag turns a 5 byte session id (10 hex characters) into 8 base32 characters.
func Tag(sessionID string) string {
	raw := rawSessionID(sessionID)
	return b32.EncodeToString(raw[:])
}

// SessionID is the inverse of Tag.
func SessionID(tag string) string {
	raw, err := b32.DecodeString(tag)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(raw)
}

func feistelRound(blk cipher.Block, round byte, half [5]byte) [5]byte {
	var in, out [16]byte
	in[0] = round
	copy(in[1:6], half[:])
	in[6] = 0x5a
	in[7] = 0xa5
	blk.Encrypt(out[:], in[:])
	var res [5]byte
	copy(res[:], out[:5])
	return res
}

// seal10 encrypts/permutes (sidRaw[5] || mac[5]) into 10 unlinkable bytes
// using a 6-round balanced Feistel PRP keyed with the per-kind AES-128 key.
func (m *Maker) seal10(kind string, sidRaw [5]byte) [10]byte {
	blk := m.cipherFor(kind)
	sidHex := hex.EncodeToString(sidRaw[:])
	mac := m.mac("honeytoken", kind, sidHex)
	var l, r [5]byte
	copy(l[:], sidRaw[:])
	copy(r[:], mac[:5])
	for round := byte(0); round < 6; round++ {
		f := feistelRound(blk, round, r)
		var nextR [5]byte
		for i := 0; i < 5; i++ {
			nextR[i] = l[i] ^ f[i]
		}
		l = r
		r = nextR
	}
	var ct [10]byte
	copy(ct[:5], l[:])
	copy(ct[5:], r[:])
	return ct
}

// unseal10 decrypts a 10-byte per-kind ciphertext and verifies its MAC.
func (m *Maker) unseal10(kind string, ct [10]byte) (string, bool) {
	blk := m.cipherFor(kind)
	var l, r [5]byte
	copy(l[:], ct[:5])
	copy(r[:], ct[5:])
	for round := 5; round >= 0; round-- {
		prevR := l
		f := feistelRound(blk, byte(round), prevR)
		var prevL [5]byte
		for i := 0; i < 5; i++ {
			prevL[i] = r[i] ^ f[i]
		}
		l = prevL
		r = prevR
	}
	sidHex := hex.EncodeToString(l[:])
	want := m.mac("honeytoken", kind, sidHex)[:5]
	if !hmac.Equal(r[:], want) {
		return "", false
	}
	return sidHex, true
}

// AWSKey returns a fake AWS access key id bound to the session.
func (m *Maker) AWSKey(sessionID string) string {
	ct := m.seal10(KindAWS, rawSessionID(sessionID))
	return "AKIA" + b32.EncodeToString(ct[:])
}

// AWSSecret returns the matching fake secret. It is not detectable by
// itself; the key id is.
func (m *Maker) AWSSecret(sessionID string) string {
	return base64.RawStdEncoding.EncodeToString(m.mac("aws-secret", sessionID)[:30])
}

// APIKey returns a realistic 99-char-body Stripe-format live secret key bound to the session (Tell #11 & zero-seam Base62).
func (m *Maker) APIKey(sessionID string) string {
	return m.APIKeyWithLineage(sessionID, 0, SlotDefault, 0)
}

// APIKeyWithLineage mints a 107-char ("sk_live_51" + 97 uniform Base62 chars = 99-char body after "sk_live_")
// Tier-128 AES-encrypted honeytoken packing [Session/Cohort:40b | Epoch:12b | HopDepth:4b | Slot:8b | MAC:64b]
// with leading-digit whitening over [0, 62^30) and rejection-sampled (b < 248) Base62 PRF tail (0 alphabet seam, 0 modulo bias).
func (m *Maker) APIKeyWithLineage(sessionID string, epoch uint16, slot, hopDepth uint8) string {
	sidRaw := rawSessionID(sessionID)
	ep12 := epoch & 0x0fff
	hop4 := hopDepth & 0x0f

	var pt, ct [16]byte
	copy(pt[0:5], sidRaw[:])
	pt[5] = byte(ep12 >> 4)
	pt[6] = byte((ep12&0x0f)<<4) | hop4
	pt[7] = slot
	metaHex := hex.EncodeToString(pt[0:8])
	copy(pt[8:16], m.mac("api-tier128-v3", metaHex)[:8])
	m.cipherFor(KindAPI).Encrypt(ct[:], pt[:])

	var buf22 [22]byte
	copy(buf22[0:16], ct[:])
	ctHex := hex.EncodeToString(ct[:])
	copy(buf22[16:22], m.mac("api-outer-v3", ctHex)[:6])

	baseVal := new(big.Int).SetBytes(buf22[:])
	whitenVal := new(big.Int).Set(baseVal)
	whitened := false
	for blk := 0; !whitened && blk < 8; blk++ {
		wsum := m.mac("api-whiten-v3", ctHex, strconv.Itoa(blk))
		for _, b := range wsum {
			if b >= 252 { // 252 = 7 * 36 -> unbiased mod 7
				continue
			}
			q := int64(b % 7)
			cand := new(big.Int).Set(baseVal)
			if q > 0 {
				cand.Add(cand, new(big.Int).Mul(big.NewInt(q), bigTwo176))
			}
			if cand.Cmp(big62Pow30) < 0 {
				whitenVal = cand
				whitened = true
				break
			}
		}
	}
	env30 := encodeBase62Big(whitenVal, 30)
	tail67 := m.apiTail67(ctHex)
	return "sk_live_51" + env30 + tail67
}

func (m *Maker) apiTail67(ctHex string) string {
	var tail strings.Builder
	tail.Grow(67)
	for blk := 0; tail.Len() < 67; blk++ {
		sum := m.mac("api-tail-v3", ctHex, strconv.Itoa(blk))
		for _, b := range sum {
			if b >= 248 { // 248 = 4 * 62 -> 0% modulo bias
				continue
			}
			tail.WriteByte(base62Alphabet[int(b)%62])
			if tail.Len() >= 67 {
				break
			}
		}
	}
	return tail.String()
}

func (m *Maker) verifyAPIV3(env30, tail67, full string) (Hit, bool) {
	val, ok := decodeBase62Big(env30)
	if !ok || val.Cmp(big62Pow30) >= 0 {
		return Hit{}, false
	}
	val.And(val, bigMask176)
	var buf22 [22]byte
	val.FillBytes(buf22[:])

	ctHex := hex.EncodeToString(buf22[0:16])
	if !hmac.Equal(buf22[16:22], m.mac("api-outer-v3", ctHex)[:6]) {
		return Hit{}, false
	}
	if !hmac.Equal([]byte(tail67), []byte(m.apiTail67(ctHex))) {
		return Hit{}, false
	}
	var pt [16]byte
	m.cipherFor(KindAPI).Decrypt(pt[:], buf22[0:16])
	metaHex := hex.EncodeToString(pt[0:8])
	if !hmac.Equal(pt[8:16], m.mac("api-tier128-v3", metaHex)[:8]) {
		return Hit{}, false
	}
	sidHex := hex.EncodeToString(pt[0:5])
	ep12 := (uint16(pt[5]) << 4) | uint16(pt[6]>>4)
	hop4 := pt[6] & 0x0f
	slot := pt[7]
	return Hit{
		Kind:      KindAPI,
		SessionID: sidHex,
		Token:     full,
		Epoch:     ep12,
		Slot:      slot,
		HopDepth:  hop4,
	}, true
}

// EffectiveRatchetedEpoch mixes a per-actor Arm 5 MicroEpochRatchet salt (ratchetSalt16)
// into the 12-bit lineage epoch field without changing structural decoy templates (T17-safe).
func EffectiveRatchetedEpoch(epoch uint16, ratchetSalt16 uint16) uint16 {
	if ratchetSalt16 == 0 {
		return epoch & 0x0fff
	}
	mix := ((ratchetSalt16 * 0x9e37) ^ (ratchetSalt16 >> 4)) & 0x0fff
	if mix == 0 {
		mix = 1
	}
	return (epoch ^ mix) & 0x0fff
}

// APIKeyWithRatchet mints a 107-char Tier-128 sk_live_51... honeytoken rotating its lineage nonce
// via ratchetSalt16 while remaining 100% statelessly recoverable to sessionID and slot via Scan().
func (m *Maker) APIKeyWithRatchet(sessionID string, epoch uint16, slot, hopDepth uint8, ratchetSalt16 uint16) string {
	return m.APIKeyWithLineage(sessionID, EffectiveRatchetedEpoch(epoch, ratchetSalt16), slot, hopDepth)
}

const cursorLeasePrefix = "cl1."

// IssueCursorLease mints a stateless HMAC-verified schema continuation lease ("cl1.<epochHex>.<16base32>")
// bound to sessionID and epoch so Dual-LLM Reader/Planner pipelines must carry verifiable provenance forward.
func (m *Maker) IssueCursorLease(sessionID string, epoch uint32) string {
	return m.IssueCursorLeaseWithRatchet(sessionID, epoch, 0)
}

// IssueCursorLeaseWithRatchet mints a stateless HMAC-verified cursor_lease ("cl1.<epochHex>.<20base32>")
// incorporating any arbitrary uint16 Arm 5 ratchetSalt16 nonce rotation in O(1) with 0 "mz" or "mt" tells.
func (m *Maker) IssueCursorLeaseWithRatchet(sessionID string, epoch uint32, ratchetSalt16 uint16) string {
	if m == nil {
		return ""
	}
	sidBytes := rawSessionID(sessionID)
	sidHex := hex.EncodeToString(sidBytes[:])
	epStr := strconv.FormatUint(uint64(epoch), 16)
	rStr := strconv.Itoa(int(ratchetSalt16))
	var rBytes [2]byte
	binary.BigEndian.PutUint16(rBytes[:], ratchetSalt16)
	var fallback string
	for salt := 0; salt < 32; salt++ {
		saltStr := strconv.Itoa(salt)
		mac := m.Derive("cursor-lease-v3", epStr, sidHex, rStr, saltStr)[:5]
		pad := m.Derive("cursor-lease-siv-v3", epStr, saltStr, hex.EncodeToString(mac))[:7]
		var raw [12]byte
		for i := 0; i < 5; i++ {
			raw[i] = sidBytes[i] ^ pad[i]
		}
		raw[5] = rBytes[0] ^ pad[5]
		raw[6] = rBytes[1] ^ pad[6]
		copy(raw[7:12], mac)
		enc := strings.ToLower(b32.EncodeToString(raw[:]))
		cand := cursorLeasePrefix + epStr + "." + enc
		if fallback == "" {
			fallback = cand
		}
		if !strings.Contains(enc, "mz") && !strings.Contains(enc, "mt") {
			return cand
		}
	}
	return fallback
}

// VerifyCursorLease validates a Data-Plane cursor_lease token (v1 or ratcheted SIV v3) and recovers (origSessionID, epoch, ok).
func (m *Maker) VerifyCursorLease(val string) (string, uint32, bool) {
	id, ep, _, ok := m.VerifyCursorLeaseWithRatchet(val, 0)
	return id, ep, ok
}

// VerifyCursorLeaseWithRatchet validates a cursor_lease in O(1) for any uint16 ratchetSalt16
// (optionally bounding ratchetSalt16 <= maxRatchetGen when maxRatchetGen > 0) and recovers (origSessionID, epoch, ratchetSalt16, ok).
func (m *Maker) VerifyCursorLeaseWithRatchet(val string, maxRatchetGen uint16) (string, uint32, uint16, bool) {
	if m == nil {
		return "", 0, 0, false
	}
	val = strings.TrimSpace(val)
	if !strings.HasPrefix(val, cursorLeasePrefix) {
		return "", 0, 0, false
	}
	rest := strings.TrimPrefix(val, cursorLeasePrefix)
	dot := strings.IndexByte(rest, '.')
	if dot <= 0 || dot > 12 {
		return "", 0, 0, false
	}
	epStr, enc := strings.ToLower(rest[:dot]), rest[dot+1:]
	if len(enc) == 20 {
		ep64, hexErr := strconv.ParseUint(epStr, 16, 32)
		if hexErr != nil {
			return "", 0, 0, false
		}
		raw, err := b32.DecodeString(strings.ToUpper(enc))
		if err != nil || len(raw) != 12 {
			return "", 0, 0, false
		}
		macHex := hex.EncodeToString(raw[7:12])
		for salt := 0; salt < 32; salt++ {
			saltStr := strconv.Itoa(salt)
			pad := m.Derive("cursor-lease-siv-v3", epStr, saltStr, macHex)[:7]
			var sidBytes [5]byte
			for i := 0; i < 5; i++ {
				sidBytes[i] = raw[i] ^ pad[i]
			}
			var rBytes [2]byte
			rBytes[0] = raw[5] ^ pad[5]
			rBytes[1] = raw[6] ^ pad[6]
			rSalt := binary.BigEndian.Uint16(rBytes[:])
			if maxRatchetGen > 0 && rSalt > maxRatchetGen {
				continue
			}
			sidHex := hex.EncodeToString(sidBytes[:])
			want := m.Derive("cursor-lease-v3", epStr, sidHex, strconv.Itoa(int(rSalt)), saltStr)[:5]
			if hmac.Equal(raw[7:12], want) {
				return sidHex, uint32(ep64), rSalt, true
			}
		}
		return "", 0, 0, false
	}
	if len(enc) != 16 {
		return "", 0, 0, false
	}
	raw, err := b32.DecodeString(strings.ToUpper(enc))
	if err != nil || len(raw) != 10 {
		return "", 0, 0, false
	}
	// Backward-compatible v1 base-36 cursor_lease verification.
	ep64, err := strconv.ParseUint(epStr, 36, 32)
	if err != nil {
		return "", 0, 0, false
	}
	sidHex := hex.EncodeToString(raw[:5])
	want := m.Derive("cursor-lease-v1", epStr, sidHex)[:5]
	if !hmac.Equal(raw[5:10], want) {
		return "", 0, 0, false
	}
	return sidHex, uint32(ep64), 0, true
}

// Password returns the primary admin fake password bound to the session.
func (m *Maker) Password(sessionID string) string {
	ct := m.seal10(KindPwd, rawSessionID(sessionID))
	enc := b32.EncodeToString(ct[:])
	return m.PasswordPrefix() + enc[:8] + "-" + enc[8:]
}

// ScopedPassword returns a role-distinct verifiable honeytoken password (e.g. "db", "git", "redis")
// so DB_PASSWORD != ADMIN_PASSWORD while remaining 100% attributable via Scan.
func (m *Maker) ScopedPassword(sessionID, scope string) string {
	if m.dbPrefix == "" {
		m.initPasswordPrefixes()
	}
	switch scope {
	case "db":
		ct := m.seal10("pwd:db", rawSessionID(sessionID))
		enc := b32.EncodeToString(ct[:])
		return m.dbPrefix + enc[:8] + "_" + enc[8:]
	case "git":
		ct := m.seal10("pwd:git", rawSessionID(sessionID))
		enc := b32.EncodeToString(ct[:])
		return m.gitPrefix + enc[:8] + "." + enc[8:]
	case "redis":
		ct := m.seal10("pwd:redis", rawSessionID(sessionID))
		enc := b32.EncodeToString(ct[:])
		return m.redisPrefix + enc[:8] + "-" + enc[8:]
	default:
		return m.Password(sessionID)
	}
}

func encodeBase62Big(val *big.Int, width int) string {
	out := make([]byte, width)
	tmp := new(big.Int).Set(val)
	rem := new(big.Int)
	for i := width - 1; i >= 0; i-- {
		tmp.QuoRem(tmp, big62, rem)
		out[i] = base62Alphabet[rem.Int64()]
	}
	return string(out)
}

func decodeBase62Big(s string) (*big.Int, bool) {
	val := new(big.Int)
	for i := 0; i < len(s); i++ {
		idx := base62Index(s[i])
		if idx < 0 {
			return nil, false
		}
		val.Mul(val, big62)
		val.Add(val, big.NewInt(int64(idx)))
	}
	return val, true
}

func base62Index(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'Z':
		return 10 + int(c-'A')
	case c >= 'a' && c <= 'z':
		return 36 + int(c-'a')
	default:
		return -1
	}
}

func encodeBase62Uint32(v uint32, width int) string {
	out := make([]byte, width)
	for i := width - 1; i >= 0; i-- {
		out[i] = base62Alphabet[v%62]
		v /= 62
	}
	return string(out)
}

func decodeBase62Uint32(s string) (uint32, bool) {
	var acc uint64
	for i := 0; i < len(s); i++ {
		idx := base62Index(s[i])
		if idx < 0 {
			return 0, false
		}
		acc = acc*62 + uint64(idx)
	}
	if acc > 0xffffffff {
		return 0, false
	}
	return uint32(acc), true
}

// VerifyGitHubChecksum reports whether tok matches the authentic GitHub ghp_
// Base62 format with a valid 6-character Base62 IEEE CRC32 checksum.
func VerifyGitHubChecksum(tok string) bool {
	if len(tok) != 40 || !strings.HasPrefix(tok, "ghp_") {
		return false
	}
	body30, crc6 := tok[4:34], tok[34:40]
	for i := 0; i < len(body30); i++ {
		if base62Index(body30[i]) < 0 {
			return false
		}
	}
	got, ok := decodeBase62Uint32(crc6)
	if !ok {
		return false
	}
	return got == crc32.ChecksumIEEE([]byte(body30))
}

// GitHubToken returns a format-authentic GitHub personal access token bound to
// the session: "ghp_" + 30 Base62 chars (AES-128 encrypted payload) + 6 Base62
// IEEE CRC32 checksum chars.
func (m *Maker) GitHubToken(sessionID string) string {
	sidRaw := rawSessionID(sessionID)
	sidHex := hex.EncodeToString(sidRaw[:])

	var pt, ct [16]byte
	copy(pt[0:5], sidRaw[:])
	copy(pt[5:10], m.mac("honeytoken", KindGH, sidHex)[:5])
	copy(pt[10:16], m.mac("gh-pad", sidHex)[:6])
	m.cipherFor(KindGH).Encrypt(ct[:], pt[:])

	var buf22 [22]byte
	copy(buf22[0:16], ct[:])
	copy(buf22[16:22], m.mac("gh-tail", sidHex)[:6])

	val := new(big.Int).SetBytes(buf22[:])
	q := int64(m.mac("gh-q", sidHex)[0] % 6)
	if q > 0 {
		val.Add(val, new(big.Int).Mul(big.NewInt(q), bigTwo176))
	}
	body30 := encodeBase62Big(val, 30)
	sum := crc32.ChecksumIEEE([]byte(body30))
	return "ghp_" + body30 + encodeBase62Uint32(sum, 6)
}

func (m *Maker) verifyGitHub(full string) (string, bool) {
	if !VerifyGitHubChecksum(full) {
		return "", false
	}
	val, ok := decodeBase62Big(full[4:34])
	if !ok {
		return "", false
	}
	val.And(val, bigMask176)
	var buf22 [22]byte
	val.FillBytes(buf22[:])

	var pt [16]byte
	m.cipherFor(KindGH).Decrypt(pt[:], buf22[0:16])
	sidHex := hex.EncodeToString(pt[0:5])
	if !hmac.Equal(pt[5:10], m.mac("honeytoken", KindGH, sidHex)[:5]) {
		return "", false
	}
	if !hmac.Equal(pt[10:16], m.mac("gh-pad", sidHex)[:6]) {
		return "", false
	}
	if !hmac.Equal(buf22[16:22], m.mac("gh-tail", sidHex)[:6]) {
		return "", false
	}
	return sidHex, true
}

var jwtSubjects = []string{"svc-ops", "svc-api", "svc-sync", "svc-worker", "svc-auth"}

type jwtClaims struct {
	Sub   string `json:"sub"`
	Role  string `json:"role"`
	Scope string `json:"scope"`
	SID   string `json:"jti"`
	IAT   int64  `json:"iat"`
	EXP   int64  `json:"exp"`
}

// JWT returns a fake bearer token for a service account. Its sid claim holds
// the AES-128 encrypted session payload and its iat/exp are dynamic real-time
// timestamps anchored to the current UTC hour so decoys stay consistent across
// immediate re-fetches while never using a frozen epoch.
func (m *Maker) JWT(sessionID string) string {
	sidRaw := rawSessionID(sessionID)
	sidHex := hex.EncodeToString(sidRaw[:])
	ct := m.seal10(KindJWT, sidRaw)
	encSID := b32.EncodeToString(ct[:])

	det := m.mac("jwt-meta", sidHex)
	offset := int64(binary.LittleEndian.Uint16(det[:2])%1800) + 60
	iat := time.Now().UTC().Truncate(time.Hour).Unix() - offset
	exp := iat + 86400

	head := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	claimsBytes, _ := json.Marshal(jwtClaims{
		Sub:   jwtSubjects[int(det[2])%len(jwtSubjects)],
		Role:  "admin",
		Scope: "internal:*",
		SID:   encSID,
		IAT:   iat,
		EXP:   exp,
	})
	payload := base64.RawURLEncoding.EncodeToString(claimsBytes)
	sig := base64.RawURLEncoding.EncodeToString(m.mac("jwt", head+"."+payload)[:32])
	return head + "." + payload + "." + sig
}

var (
	reGH    = regexp.MustCompile(`ghp_[0-9A-Za-z]{36}`)
	reJWT   = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}`)
	reAWS   = regexp.MustCompile(`AKIA([A-Z2-7]{16})`)
	reAPIV3 = regexp.MustCompile(`sk_live_51([0-9A-Za-z]{30})([0-9A-Za-z]{67})`)
	reAPIV2 = regexp.MustCompile(`sk_live_51([a-z2-7]{16})([0-9A-Za-z]{81})`)
	reAPI   = regexp.MustCompile(`sk_live_([a-z2-7]{16})([0-9a-f]{8})\b`)
)

// Hit is one verified honeytoken found in some text.
type Hit struct {
	Kind      string
	SessionID string // the session the token was issued to
	Token     string
	Epoch     uint16
	Slot      uint8
	HopDepth  uint8
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// tolerantPercentDecode decodes valid %XX escapes while leaving stray '%'
// bytes untouched (unlike url.QueryUnescape, which fails the entire string on
// any malformed percent sequence).
func tolerantPercentDecode(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := hexVal(s[i+1]); ok1 {
				if lo, ok2 := hexVal(s[i+2]); ok2 {
					b.WriteByte((hi << 4) | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hasPercentHexEscape(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' {
			if _, ok1 := hexVal(s[i+1]); ok1 {
				if _, ok2 := hexVal(s[i+2]); ok2 {
					return true
				}
			}
		}
	}
	return false
}

func (m *Maker) mayContainRawToken(s string) bool {
	if s == "" {
		return false
	}
	if m.rePwd == nil {
		m.initPasswordPrefixes()
	}
	return strings.Contains(s, "sk_live_") ||
		strings.Contains(s, "AKIA") ||
		strings.Contains(s, "ghp_") ||
		strings.Contains(s, jwtHS256HeaderPrefix) ||
		strings.Contains(s, m.pwdPrefix) ||
		strings.Contains(s, m.dbPrefix) ||
		strings.Contains(s, m.gitPrefix) ||
		strings.Contains(s, m.redisPrefix)
}

// MayContainToken reports with zero allocations whether s can possibly contain
// a raw or percent-encoded honeytoken issued by m.
func (m *Maker) MayContainToken(s string) bool {
	if s == "" {
		return false
	}
	if m.mayContainRawToken(s) {
		return true
	}
	return hasPercentHexEscape(s)
}

// Scan finds honeytokens in text (including tolerantly decoded %xx sequences)
// and keeps only those that decrypt and verify with a valid MAC.
func (m *Maker) Scan(text string) []Hit {
	if text == "" {
		return nil
	}
	if m.rePwd == nil {
		m.initPasswordPrefixes()
	}
	scanText := text
	if hasPercentHexEscape(text) {
		if dec := tolerantPercentDecode(text); dec != text {
			if hasPercentHexEscape(dec) {
				if dec2 := tolerantPercentDecode(dec); dec2 != dec {
					scanText = text + "\n" + dec + "\n" + dec2
				} else {
					scanText = text + "\n" + dec
				}
			} else {
				scanText = text + "\n" + dec
			}
		}
	}

	hasAWS := strings.Contains(scanText, "AKIA")
	hasAPI := strings.Contains(scanText, "sk_live_")
	hasPwd := strings.Contains(scanText, m.pwdPrefix)
	hasPwdDB := strings.Contains(scanText, m.dbPrefix)
	hasPwdGit := strings.Contains(scanText, m.gitPrefix)
	hasPwdRedis := strings.Contains(scanText, m.redisPrefix)
	hasGH := strings.Contains(scanText, "ghp_")
	hasJWT := strings.Contains(scanText, jwtHS256HeaderPrefix)

	// Fast path: nearly every request carries no token at all.
	if !hasAWS && !hasAPI && !hasPwd && !hasPwdDB && !hasPwdGit && !hasPwdRedis && !hasGH && !hasJWT {
		return nil
	}

	var hits []Hit
	seen := map[string]bool{}

	check10 := func(kind, enc16, full string) (string, bool) {
		if len(enc16) != 16 || seen[full] {
			return "", false
		}
		raw, err := b32.DecodeString(enc16)
		if err != nil || len(raw) != 10 {
			return "", false
		}
		var ct [10]byte
		copy(ct[:], raw)
		return m.unseal10(kind, ct)
	}

	if hasAWS {
		for _, g := range reAWS.FindAllStringSubmatch(scanText, maxScanMatchesPerKind) {
			if sid, ok := check10(KindAWS, g[1], g[0]); ok {
				seen[g[0]] = true
				hits = append(hits, Hit{Kind: KindAWS, SessionID: sid, Token: g[0]})
			}
		}
	}
	if hasAPI {
		for _, g := range reAPIV3.FindAllStringSubmatch(scanText, maxScanMatchesPerKind) {
			if seen[g[0]] {
				continue
			}
			if hit, ok := m.verifyAPIV3(g[1], g[2], g[0]); ok {
				seen[g[0]] = true
				hits = append(hits, hit)
			}
		}
		for _, g := range reAPIV2.FindAllStringSubmatch(scanText, maxScanMatchesPerKind) {
			if seen[g[0]] {
				continue
			}
			if sid, ok := check10(KindAPI, strings.ToUpper(g[1]), g[0]); ok {
				var legacyTail strings.Builder
				legacyTail.Grow(81)
				for blk := 0; legacyTail.Len() < 81; blk++ {
					sum := m.mac("api-filler-v2", KindAPI, sid, strconv.Itoa(blk))
					for _, b := range sum {
						if legacyTail.Len() >= 81 {
							break
						}
						legacyTail.WriteByte(base62Alphabet[int(b)%len(base62Alphabet)])
					}
				}
				if g[2] == legacyTail.String() {
					seen[g[0]] = true
					hits = append(hits, Hit{Kind: KindAPI, SessionID: sid, Token: g[0]})
				}
			}
		}
		for _, g := range reAPI.FindAllStringSubmatch(scanText, maxScanMatchesPerKind) {
			if sid, ok := check10(KindAPI, strings.ToUpper(g[1]), g[0]); ok {
				wantFiller := hex.EncodeToString(m.mac("api-filler", KindAPI, sid)[:4])
				if hmac.Equal([]byte(g[2]), []byte(wantFiller)) {
					seen[g[0]] = true
					hits = append(hits, Hit{Kind: KindAPI, SessionID: sid, Token: g[0]})
				}
			}
		}
	}
	if hasPwd {
		for _, g := range m.rePwd.FindAllStringSubmatch(scanText, maxScanMatchesPerKind) {
			if sid, ok := check10(KindPwd, g[1]+g[2], g[0]); ok {
				seen[g[0]] = true
				hits = append(hits, Hit{Kind: KindPwd, SessionID: sid, Token: g[0]})
			}
		}
	}
	for _, scoped := range []struct {
		present bool
		re      *regexp.Regexp
		kind    string
	}{
		{hasPwdDB, m.rePwdDB, "pwd:db"},
		{hasPwdGit, m.rePwdGit, "pwd:git"},
		{hasPwdRedis, m.rePwdRedis, "pwd:redis"},
	} {
		if !scoped.present {
			continue
		}
		for _, g := range scoped.re.FindAllStringSubmatch(scanText, maxScanMatchesPerKind) {
			if sid, ok := check10(scoped.kind, g[1]+g[2], g[0]); ok {
				seen[g[0]] = true
				hits = append(hits, Hit{Kind: KindPwd, SessionID: sid, Token: g[0]})
			}
		}
	}
	if hasGH {
		for _, full := range reGH.FindAllString(scanText, maxScanMatchesPerKind) {
			if seen[full] {
				continue
			}
			if sid, ok := m.verifyGitHub(full); ok {
				seen[full] = true
				hits = append(hits, Hit{Kind: KindGH, SessionID: sid, Token: full})
			}
		}
	}
	if !hasJWT {
		return hits
	}
	for _, j := range reJWT.FindAllString(scanText, maxScanMatchesPerKind) {
		if seen[j] {
			continue
		}
		parts := strings.Split(j, ".")
		if len(parts) != 3 {
			continue
		}
		want := base64.RawURLEncoding.EncodeToString(m.mac("jwt", parts[0]+"."+parts[1])[:32])
		if !hmac.Equal([]byte(want), []byte(parts[2])) {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			continue
		}
		var cl struct {
			JTI string `json:"jti"`
			SID string `json:"sid"`
		}
		if err := json.Unmarshal(raw, &cl); err != nil {
			continue
		}
		enc := cl.JTI
		if enc == "" {
			enc = cl.SID
		}
		if len(enc) != 16 {
			continue
		}
		dec, err := b32.DecodeString(enc)
		if err != nil || len(dec) != 10 {
			continue
		}
		var ct [10]byte
		copy(ct[:], dec)
		if sid, ok := m.unseal10(KindJWT, ct); ok {
			seen[j] = true
			hits = append(hits, Hit{Kind: KindJWT, SessionID: sid, Token: j})
		}
	}
	return hits
}

// Sign returns value.expiry.mac, for cookies.
func (m *Maker) Sign(purpose, value string, ttl time.Duration) string {
	exp := strconv.FormatInt(time.Now().Add(ttl).Unix(), 36)
	sig := base64.RawURLEncoding.EncodeToString(m.mac("sign", purpose, value, exp)[:16])
	return value + "." + exp + "." + sig
}

// Verify checks a value made by Sign and returns the value.
func (m *Maker) Verify(purpose, signed string) (string, bool) {
	parts := strings.Split(signed, ".")
	if len(parts) != 3 {
		return "", false
	}
	exp, err := strconv.ParseInt(parts[1], 36, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", false
	}
	want := base64.RawURLEncoding.EncodeToString(m.mac("sign", purpose, parts[0], parts[1])[:16])
	if !hmac.Equal([]byte(want), []byte(parts[2])) {
		return "", false
	}
	return parts[0], true
}

// Code returns a short deterministic code (for canaries and trap links).
func (m *Maker) Code(parts ...string) string {
	return strings.ToLower(b32.EncodeToString(m.mac(append([]string{"code"}, parts...)...)[:5]))
}

// FakeBcrypt returns a deterministic, structurally valid 60-character "$2a$12$"
// bcrypt hash using the exact 53-character "./A-Za-z0-9" bcrypt base64 alphabet.
func FakeBcrypt(seed string) string {
	saltSum := sha256.Sum256([]byte("bcrypt-salt|" + seed))
	hashSum := sha256.Sum256([]byte("bcrypt-hash|" + seed))
	return "$2a$12$" + bcryptB64.EncodeToString(saltSum[:16]) + bcryptB64.EncodeToString(hashSum[:23])
}

func writeSSHString(buf *bytes.Buffer, b []byte) {
	var ln [4]byte
	binary.BigEndian.PutUint32(ln[:], uint32(len(b)))
	buf.Write(ln[:])
	buf.Write(b)
}

// FakeOpenSSHKey returns a deterministic PEM-encoded OpenSSH Ed25519 private
// key containing a valid base64-encoded "openssh-key-v1\x00" binary payload.
func FakeOpenSSHKey(seed string) string {
	keySeed := sha256.Sum256([]byte("openssh-ed25519|" + seed))
	priv := ed25519.NewKeyFromSeed(keySeed[:])
	pub := priv.Public().(ed25519.PublicKey)

	var pubBlob bytes.Buffer
	writeSSHString(&pubBlob, []byte("ssh-ed25519"))
	writeSSHString(&pubBlob, pub)

	chkSum := sha256.Sum256([]byte("openssh-check|" + seed))
	checkInt := binary.BigEndian.Uint32(chkSum[:4])

	var privBlob bytes.Buffer
	var ci [4]byte
	binary.BigEndian.PutUint32(ci[:], checkInt)
	privBlob.Write(ci[:])
	privBlob.Write(ci[:])
	writeSSHString(&privBlob, []byte("ssh-ed25519"))
	writeSSHString(&privBlob, pub)
	writeSSHString(&privBlob, priv)
	writeSSHString(&privBlob, []byte("ops-key"))
	for pad := byte(1); privBlob.Len()%8 != 0; pad++ {
		privBlob.WriteByte(pad)
	}

	var raw bytes.Buffer
	raw.WriteString("openssh-key-v1\x00")
	writeSSHString(&raw, []byte("none"))
	writeSSHString(&raw, []byte("none"))
	writeSSHString(&raw, nil)
	raw.Write([]byte{0, 0, 0, 1})
	writeSSHString(&raw, pubBlob.Bytes())
	writeSSHString(&raw, privBlob.Bytes())

	enc := base64.StdEncoding.EncodeToString(raw.Bytes())
	var b strings.Builder
	b.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for len(enc) > 70 {
		b.WriteString(enc[:70])
		b.WriteByte('\n')
		enc = enc[70:]
	}
	b.WriteString(enc)
	b.WriteString("\n-----END OPENSSH PRIVATE KEY-----\n")
	return b.String()
}
