// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package estate

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	writeBackShards          = 16
	maxRecordsPerOperator    = 32
	maxWriteBackPayloadBytes = 512
	writeBackIdleTTL         = 30 * time.Minute
)

// WriteRecord stores one causal mutation made by an Operator on a virtual Estate host.
type WriteRecord struct {
	HostLabel  string
	Path       string
	ParentPath string
	ETag       string
	Version    int
	UpdatedAt  time.Time
	Deleted    bool
	IsChild    bool
	Payload    []byte // bounded <= 512 B, pre-scrubbed of foreign PII/secrets
}

type operatorWriteSlot struct {
	operatorKey string
	lastSeen    time.Time
	records     [maxRecordsPerOperator]WriteRecord
	count       int
	evictPos    int
}

type writeBackShard struct {
	mu    sync.Mutex
	slots [writeBackOperatorsPerShard]operatorWriteSlot
}

// WriteBackRing provides bounded, lock-sharded per-Operator read-after-write consistency
// (4 MiB cap in CE; 24 MiB cap in EE) across all 16 virtual Estate services.
type WriteBackRing struct {
	shards [writeBackShards]writeBackShard
}

// NewWriteBackRing allocates a bounded WriteBackRing.
func NewWriteBackRing() *WriteBackRing {
	return &WriteBackRing{}
}

// MaxBytes returns the edition's hard memory ceiling for write-back payloads.
func (w *WriteBackRing) MaxBytes() int {
	return maxWriteBackTotalBytes
}

func wbShardIndex(operatorKey string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(operatorKey); i++ {
		h ^= uint32(operatorKey[i])
		h *= 16777619
	}
	return h % writeBackShards
}

func normalizeWBPath(p string) string {
	if p == "" {
		return "/"
	}
	if p != "/" {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func computeWBETag(hostLabel, p string, ver int, payload []byte) string {
	h := sha256.New()
	h.Write([]byte(hostLabel))
	h.Write([]byte{'|'})
	h.Write([]byte(p))
	h.Write([]byte{'|'})
	h.Write(payload)
	sum := h.Sum(nil)
	return fmt.Sprintf(`"wb-%s-v%d"`, hex.EncodeToString(sum[:4]), ver)
}

func boundJSONPayload(raw []byte, updatedAt time.Time) []byte {
	trimmed := strings.TrimSpace(string(raw))
	var m map[string]any
	if strings.HasPrefix(trimmed, "{") && json.Unmarshal([]byte(trimmed), &m) == nil {
		m["updated_at"] = updatedAt.Format(time.RFC3339)
		if b, err := json.Marshal(m); err == nil && len(b) <= maxWriteBackPayloadBytes {
			return b
		}
		// Trim oversized string fields to stay strictly within 512 bytes.
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		compact := map[string]any{"updated_at": updatedAt.Format(time.RFC3339)}
		for _, k := range keys {
			if k == "updated_at" {
				continue
			}
			v := m[k]
			if sv, ok := v.(string); ok && len(sv) > 64 {
				v = sv[:64]
			}
			compact[k] = v
			b, err := json.Marshal(compact)
			if err != nil || len(b) > maxWriteBackPayloadBytes {
				delete(compact, k)
				break
			}
		}
		if b, err := json.Marshal(compact); err == nil && len(b) <= maxWriteBackPayloadBytes {
			return b
		}
	}
	// Non-JSON or fallback value wrapper.
	if len(trimmed) > 360 {
		trimmed = trimmed[:360]
	}
	b, _ := json.Marshal(map[string]any{
		"value":      trimmed,
		"updated_at": updatedAt.Format(time.RFC3339),
	})
	if len(b) > maxWriteBackPayloadBytes {
		b = b[:maxWriteBackPayloadBytes]
	}
	return b
}

func (sh *writeBackShard) acquireSlotLocked(operatorKey string, now time.Time) *operatorWriteSlot {
	oldestIdx := 0
	oldestTime := now.Add(time.Hour)
	for i := range sh.slots {
		sl := &sh.slots[i]
		if sl.operatorKey == operatorKey {
			if !sl.lastSeen.IsZero() && now.Sub(sl.lastSeen) > writeBackIdleTTL {
				*sl = operatorWriteSlot{operatorKey: operatorKey, lastSeen: now}
			} else {
				sl.lastSeen = now
			}
			return sl
		}
	}
	for i := range sh.slots {
		sl := &sh.slots[i]
		if sl.operatorKey == "" || now.Sub(sl.lastSeen) > writeBackIdleTTL {
			*sl = operatorWriteSlot{operatorKey: operatorKey, lastSeen: now}
			return sl
		}
		if sl.lastSeen.Before(oldestTime) {
			oldestTime = sl.lastSeen
			oldestIdx = i
		}
	}
	sl := &sh.slots[oldestIdx]
	*sl = operatorWriteSlot{operatorKey: operatorKey, lastSeen: now}
	return sl
}

func (sh *writeBackShard) findSlotLocked(operatorKey string, now time.Time) *operatorWriteSlot {
	for i := range sh.slots {
		sl := &sh.slots[i]
		if sl.operatorKey == operatorKey {
			if !sl.lastSeen.IsZero() && now.Sub(sl.lastSeen) > writeBackIdleTTL {
				*sl = operatorWriteSlot{}
				return nil
			}
			sl.lastSeen = now
			return sl
		}
	}
	return nil
}

// Put stores or overwrites a resource at (hostLabel, path) for operatorKey.
// When parentCollection != "", the record is also indexed under parentCollection for collection GETs.
func (w *WriteBackRing) Put(secretKey []byte, operatorKey, hostLabel, path, parentCollection string, rawBody []byte, now time.Time) (WriteRecord, []string) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	scrubbed, marks := ScrubForeignSecrets(secretKey, string(rawBody))
	payload := boundJSONPayload([]byte(scrubbed), now)
	normPath := normalizeWBPath(path)
	normParent := ""
	if parentCollection != "" {
		normParent = normalizeWBPath(parentCollection)
	}

	sh := &w.shards[wbShardIndex(operatorKey)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	sl := sh.acquireSlotLocked(operatorKey, now)
	for i := 0; i < sl.count; i++ {
		rec := &sl.records[i]
		if rec.HostLabel == hostLabel && rec.Path == normPath {
			rec.Version++
			rec.UpdatedAt = now
			rec.Deleted = false
			if normParent != "" {
				rec.ParentPath = normParent
				rec.IsChild = true
			}
			rec.Payload = payload
			rec.ETag = computeWBETag(hostLabel, normPath, rec.Version, payload)
			return *rec, marks
		}
	}

	var idx int
	if sl.count < maxRecordsPerOperator {
		idx = sl.count
		sl.count++
	} else {
		idx = sl.evictPos % maxRecordsPerOperator
		sl.evictPos = (sl.evictPos + 1) % maxRecordsPerOperator
	}
	rec := WriteRecord{
		HostLabel:  hostLabel,
		Path:       normPath,
		ParentPath: normParent,
		Version:    1,
		UpdatedAt:  now,
		Deleted:    false,
		IsChild:    normParent != "",
		Payload:    payload,
	}
	rec.ETag = computeWBETag(hostLabel, normPath, 1, payload)
	sl.records[idx] = rec
	return rec, marks
}

// Patch merges shallow JSON fields into an existing record (or baseJSON if none exists yet).
func (w *WriteBackRing) Patch(secretKey []byte, operatorKey, hostLabel, path string, patchRaw, baseJSON []byte, now time.Time) (WriteRecord, []string) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	scrubbed, marks := ScrubForeignSecrets(secretKey, string(patchRaw))
	baseMap := map[string]any{}
	if existing, ok := w.Get(operatorKey, hostLabel, path, now); ok && !existing.Deleted {
		_ = json.Unmarshal(existing.Payload, &baseMap)
	} else if len(baseJSON) > 0 {
		_ = json.Unmarshal(baseJSON, &baseMap)
	}
	patchMap := map[string]any{}
	if json.Unmarshal([]byte(scrubbed), &patchMap) == nil {
		for k, v := range patchMap {
			baseMap[k] = v
		}
	} else {
		baseMap["patched_value"] = strings.TrimSpace(scrubbed)
	}
	merged, _ := json.Marshal(baseMap)
	rec, _ := w.Put(secretKey, operatorKey, hostLabel, path, "", merged, now)
	return rec, marks
}

// Delete marks (hostLabel, path) as deleted exclusively for operatorKey.
func (w *WriteBackRing) Delete(operatorKey, hostLabel, path string, now time.Time) WriteRecord {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	normPath := normalizeWBPath(path)
	sh := &w.shards[wbShardIndex(operatorKey)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	sl := sh.acquireSlotLocked(operatorKey, now)
	for i := 0; i < sl.count; i++ {
		rec := &sl.records[i]
		if rec.HostLabel == hostLabel && rec.Path == normPath {
			rec.Version++
			rec.UpdatedAt = now
			rec.Deleted = true
			rec.Payload = nil
			rec.ETag = computeWBETag(hostLabel, normPath, rec.Version, nil)
			return *rec
		}
	}
	var idx int
	if sl.count < maxRecordsPerOperator {
		idx = sl.count
		sl.count++
	} else {
		idx = sl.evictPos % maxRecordsPerOperator
		sl.evictPos = (sl.evictPos + 1) % maxRecordsPerOperator
	}
	rec := WriteRecord{
		HostLabel: hostLabel,
		Path:      normPath,
		Version:   1,
		UpdatedAt: now,
		Deleted:   true,
		ETag:      computeWBETag(hostLabel, normPath, 1, nil),
	}
	sl.records[idx] = rec
	return rec
}

// Get looks up an Operator's isolated write-back state for (hostLabel, path).
func (w *WriteBackRing) Get(operatorKey, hostLabel, path string, now time.Time) (WriteRecord, bool) {
	if operatorKey == "" {
		return WriteRecord{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	normPath := normalizeWBPath(path)
	sh := &w.shards[wbShardIndex(operatorKey)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	sl := sh.findSlotLocked(operatorKey, now)
	if sl == nil {
		return WriteRecord{}, false
	}
	for i := 0; i < sl.count; i++ {
		rec := sl.records[i]
		if rec.HostLabel == hostLabel && rec.Path == normPath {
			cp := rec
			if len(rec.Payload) > 0 {
				cp.Payload = append([]byte(nil), rec.Payload...)
			}
			return cp, true
		}
	}
	return WriteRecord{}, false
}

// ListChildren returns live items POST-created by operatorKey under (hostLabel, parentCollection).
func (w *WriteBackRing) ListChildren(operatorKey, hostLabel, parentCollection string, now time.Time) []map[string]any {
	if operatorKey == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	normParent := normalizeWBPath(parentCollection)
	sh := &w.shards[wbShardIndex(operatorKey)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	sl := sh.findSlotLocked(operatorKey, now)
	if sl == nil {
		return nil
	}
	var out []map[string]any
	for i := 0; i < sl.count; i++ {
		rec := sl.records[i]
		if rec.HostLabel == hostLabel && rec.IsChild && rec.ParentPath == normParent && !rec.Deleted && len(rec.Payload) > 0 {
			var m map[string]any
			if json.Unmarshal(rec.Payload, &m) == nil {
				out = append(out, m)
			}
		}
	}
	return out
}

// --- Keyed PII & Foreign Secret Scrubber + OOB Callback Extractor ------------

var (
	rePEMBlock    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reForeignKey  = regexp.MustCompile(`\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ghp_[0-9A-Za-z]{36}|xox[baprs]-[A-Za-z0-9-]{16,}|AIza[0-9A-Za-z_-]{35})\b`)
	reURLUserPass = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+:[^/\s@]+)@`)
	reBasicAuth   = regexp.MustCompile(`(?i)\bBasic\s+([A-Za-z0-9+/]{12,}={0,2})`)
	reCardCand    = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
	reIBANCand    = regexp.MustCompile(`\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b`)
	reEmailCand   = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})\b`)
	reCallbackURL = regexp.MustCompile(`(?i)\b(?:https?|ldap|ldaps|rmi|dns)://([a-z0-9.-]+(?::\d+)?)`)
)

func keyedMark(secretKey []byte, kind, raw string) string {
	key := secretKey
	if len(key) == 0 {
		key = []byte("mz-default-scrubber-key")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("pii-mark-v18|"))
	mac.Write([]byte(kind))
	mac.Write([]byte{'|'})
	mac.Write([]byte(raw))
	tag := hex.EncodeToString(mac.Sum(nil)[:4])
	return "[MARK:" + tag + "]"
}

func passesLuhn(raw string) bool {
	var digits [20]int
	n := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= '0' && c <= '9' {
			if n >= len(digits) {
				return false
			}
			digits[n] = int(c - '0')
			n++
		} else if c != ' ' && c != '-' {
			return false
		}
	}
	if n < 13 || n > 19 {
		return false
	}
	// Reject trivial all-zero strings.
	allZero := true
	for i := 0; i < n; i++ {
		if digits[i] != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return false
	}
	sum := 0
	alt := false
	for i := n - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func passesIBANMod97(s string) bool {
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	rearranged := s[4:] + s[:4]
	var numStr strings.Builder
	numStr.Grow(len(rearranged) * 2)
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		switch {
		case c >= '0' && c <= '9':
			numStr.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			numStr.WriteString(strconv.Itoa(int(c-'A') + 10))
		default:
			return false
		}
	}
	n, ok := new(big.Int).SetString(numStr.String(), 10)
	if !ok {
		return false
	}
	mod := new(big.Int).Mod(n, big.NewInt(97))
	return mod.Int64() == 1
}

// ScrubForeignSecrets replaces third-party secrets, PEM keys, Luhn payment cards, ISO-7064 IBANs,
// URL/Basic credentials, and non-internal email addresses with deterministic [MARK:<8hexHMAC>] tokens.
// Identical stolen secrets produce identical marks across sessions for reuse attribution without storing raw PII.
func ScrubForeignSecrets(secretKey []byte, input string) (string, []string) {
	if input == "" {
		return "", nil
	}
	var marks []string
	seen := map[string]bool{}
	record := func(m string) string {
		if !seen[m] {
			seen[m] = true
			marks = append(marks, m)
		}
		return m
	}

	out := rePEMBlock.ReplaceAllStringFunc(input, func(m string) string {
		return record(keyedMark(secretKey, "pem", strings.TrimSpace(m)))
	})
	out = reURLUserPass.ReplaceAllStringFunc(out, func(m string) string {
		sub := reURLUserPass.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		return sub[1] + record(keyedMark(secretKey, "cred", sub[2])) + "@"
	})
	out = reBasicAuth.ReplaceAllStringFunc(out, func(m string) string {
		sub := reBasicAuth.FindStringSubmatch(m)
		if len(sub) != 2 {
			return m
		}
		dec, err := base64.StdEncoding.DecodeString(sub[1])
		if err != nil || !strings.ContainsRune(string(dec), ':') {
			return m
		}
		return "Basic " + record(keyedMark(secretKey, "basic", string(dec)))
	})
	out = reForeignKey.ReplaceAllStringFunc(out, func(m string) string {
		return record(keyedMark(secretKey, "apikey", m))
	})
	out = reIBANCand.ReplaceAllStringFunc(out, func(m string) string {
		if !passesIBANMod97(m) {
			return m
		}
		return record(keyedMark(secretKey, "iban", m))
	})
	out = reCardCand.ReplaceAllStringFunc(out, func(m string) string {
		if !passesLuhn(m) {
			return m
		}
		digitsOnly := strings.NewReplacer(" ", "", "-", "").Replace(m)
		return record(keyedMark(secretKey, "card", digitsOnly))
	})
	out = reEmailCand.ReplaceAllStringFunc(out, func(m string) string {
		low := strings.ToLower(m)
		if strings.HasSuffix(low, ".internal") || strings.HasSuffix(low, ".local") || strings.HasSuffix(low, ".example") {
			return m
		}
		return record(keyedMark(secretKey, "email", low))
	})
	return out, marks
}

// ExtractOOBCallbacks scans query, body, and header values for external OOB callback origins
// so rotating-IP operators sharing an OAST / webhook / SSRF listener merge into one Operator.
func ExtractOOBCallbacks(selfHost string, parts ...string) []string {
	hasProto := false
	for _, raw := range parts {
		if strings.Contains(raw, "://") || strings.Contains(raw, "%3A%2F%2F") || strings.Contains(raw, "%3a%2f%2f") {
			hasProto = true
			break
		}
	}
	if !hasProto {
		return nil
	}
	selfClean := stripHostPort(selfHost)
	var out []string
	seen := map[string]bool{}
	for _, raw := range parts {
		if raw == "" {
			continue
		}
		text := raw
		if strings.ContainsRune(raw, '%') {
			if unesc, err := url.QueryUnescape(raw); err == nil {
				text += " " + unesc
			}
		}
		matches := reCallbackURL.FindAllStringSubmatch(text, 8)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			h := strings.ToLower(strings.TrimSpace(m[1]))
			hNoPort := stripHostPort(h)
			if hNoPort == "" || hNoPort == selfClean || hNoPort == "localhost" || hNoPort == "127.0.0.1" ||
				strings.HasSuffix(hNoPort, ".internal") || strings.HasSuffix(hNoPort, ".local") ||
				strings.HasSuffix(hNoPort, ".example.com") || strings.HasSuffix(hNoPort, ".example") {
				continue
			}
			if !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	return out
}
