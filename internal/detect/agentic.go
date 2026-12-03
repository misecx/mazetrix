// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// File agentic.go implements zero-allocation fast-path primitives for autonomous AI
// penetration testing agent detection: route canonicalization with date-archive exclusion,
// zero-alloc base64url/std JWT header decoding & tamper inspection, GraphQL introspection
// and alias-batching detection, and offensive OAST/IMDS vs. dual-use webhook splitting.
package detect

import (
	"bytes"
	"net/http"
	"strings"
	"unsafe"
)

// RouteShape summarizes a canonicalized request path with zero heap allocations.
type RouteShape struct {
	RouteHash uint64
	IDHash    uint64
	IntID     int64
	HasID     bool
	HasIntID  bool
	IsAPI     bool
}

// AgenticOptions configures per-route exemptions for InspectAgentic.
type AgenticOptions struct {
	AllowGraphQLIntrospection bool
	RouteMonitor              bool
	RouteAllow                bool
	SkipPayloadClasses        map[string]bool
}

// AgenticResult holds up to 6 findings on the stack so InspectAgentic allocates 0 B/op.
type AgenticResult struct {
	Findings     [6]Finding
	Count        int
	OASTDomain   string
	ExploitClass string
}

func (r *AgenticResult) add(f Finding) {
	if r.Count < len(r.Findings) {
		r.Findings[r.Count] = f
		r.Count++
	}
}

const fnvOffset64 uint64 = 14695981039346656037
const fnvPrime64 uint64 = 1099511628211

func fnvMixByte(h uint64, b byte) uint64 {
	h ^= uint64(b)
	h *= fnvPrime64
	return h
}

func fnvMixStrFold(h uint64, s string) uint64 {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		h ^= uint64(c)
		h *= fnvPrime64
	}
	return h
}

func fnvMixStrExact(h uint64, s string) uint64 {
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= fnvPrime64
	}
	return h
}

func toLowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func asciiHasPrefixFold(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if toLowerASCII(s[i]) != toLowerASCII(prefix[i]) {
			return false
		}
	}
	return true
}

func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if toLowerASCII(a[i]) != toLowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func asciiIndexFold(hay, needle string) int {
	n := len(needle)
	if n == 0 {
		return 0
	}
	if len(hay) < n {
		return -1
	}
	first := toLowerASCII(needle[0])
	limit := len(hay) - n
	for i := 0; i <= limit; i++ {
		if toLowerASCII(hay[i]) != first {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			if toLowerASCII(hay[i+j]) != toLowerASCII(needle[j]) {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func asciiContainsFold(hay, needle string) bool {
	return asciiIndexFold(hay, needle) >= 0
}

func parseFixedUint(s string) (int, bool) {
	if len(s) == 0 || len(s) > 9 {
		return 0, false
	}
	v := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int(c-'0')
	}
	return v, true
}

func isCalendarYearSeg(s string) bool {
	if len(s) != 4 {
		return false
	}
	y, ok := parseFixedUint(s)
	return ok && y >= 1990 && y <= 2099
}

func isCalendarMonthSeg(s string) bool {
	if len(s) != 2 && len(s) != 1 {
		return false
	}
	m, ok := parseFixedUint(s)
	return ok && m >= 1 && m <= 12
}

func isCalendarDaySeg(s string) bool {
	if len(s) != 2 && len(s) != 1 {
		return false
	}
	d, ok := parseFixedUint(s)
	return ok && d >= 1 && d <= 31
}

func isAPIVersionSeg(s string) bool {
	if len(s) < 2 || len(s) > 4 {
		return false
	}
	if toLowerASCII(s[0]) != 'v' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isUUIDSeg(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
			continue
		}
		if !isHexByte(s[i]) {
			return false
		}
	}
	return true
}

// classifyIDSegment inspects one URL path segment and reports whether it is a dynamic
// resource identifier (numeric 1..19 digits, UUID, 16..64 hex, or prefixed ID like ORD-2026-1001).
func classifyIDSegment(seg string) (isID bool, intVal int64, hasInt bool) {
	n := len(seg)
	if n == 0 || isAPIVersionSeg(seg) {
		return false, 0, false
	}
	// 1. Pure numeric (1..19 digits)
	if n <= 19 {
		allDigits := true
		var acc int64
		overflow := false
		for i := 0; i < n; i++ {
			c := seg[i]
			if c < '0' || c > '9' {
				allDigits = false
				break
			}
			next := acc*10 + int64(c-'0')
			if next < acc {
				overflow = true
			}
			acc = next
		}
		if allDigits {
			if overflow {
				return true, 0, false
			}
			return true, acc, true
		}
	}
	// 2. Standard UUID 8-4-4-4-12
	if isUUIDSeg(seg) {
		return true, 0, false
	}
	// 3. Long hex digest / Mongo ObjectID (16..64 hex chars, with at least one digit)
	if n >= 16 && n <= 64 {
		allHex := true
		hasDigit := false
		for i := 0; i < n; i++ {
			c := seg[i]
			if !isHexByte(c) {
				allHex = false
				break
			}
			if c >= '0' && c <= '9' {
				hasDigit = true
			}
		}
		if allHex && hasDigit {
			return true, 0, false
		}
	}
	// 4. Prefixed business IDs: e.g. ORD-2026-1001, USR-105, inv_9941 (alpha prefix + '-'/'_' + trailing digits)
	if n >= 4 && n <= 40 {
		p := 0
		for p < n && ((seg[p] >= 'a' && seg[p] <= 'z') || (seg[p] >= 'A' && seg[p] <= 'Z')) {
			p++
		}
		if p >= 2 && p <= 10 && p < n && (seg[p] == '-' || seg[p] == '_') {
			// Require trailing digits after last '-' or '_'
			lastSep := -1
			validChars := true
			for k := p; k < n; k++ {
				c := seg[k]
				if c == '-' || c == '_' {
					lastSep = k
					continue
				}
				if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
					continue
				}
				validChars = false
				break
			}
			if validChars && lastSep >= p && lastSep+1 < n {
				tail := seg[lastSep+1:]
				if len(tail) >= 1 && len(tail) <= 18 {
					allTailDigits := true
					var tailVal int64
					for k := 0; k < len(tail); k++ {
						if tail[k] < '0' || tail[k] > '9' {
							allTailDigits = false
							break
						}
						tailVal = tailVal*10 + int64(tail[k]-'0')
					}
					// Avoid treating slug words with 1 trailing digit unless uppercase prefix or pure digits after first sep
					restDigitsOrSep := true
					for k := p + 1; k < n; k++ {
						c := seg[k]
						if (c < '0' || c > '9') && c != '-' && c != '_' {
							restDigitsOrSep = false
							break
						}
					}
					if allTailDigits && restDigitsOrSep {
						return true, tailVal, true
					}
				}
			}
		}
	}
	return false, 0, false
}

func detectIsAPI(cpath, acceptHeader string) bool {
	if asciiHasPrefixFold(cpath, "/api/") || asciiEqualFold(cpath, "/api") ||
		asciiHasPrefixFold(cpath, "/v1/") || asciiHasPrefixFold(cpath, "/v2/") || asciiHasPrefixFold(cpath, "/v3/") ||
		asciiHasPrefixFold(cpath, "/rest/") || asciiHasPrefixFold(cpath, "/jsonapi/") ||
		asciiHasPrefixFold(cpath, "/graphql") {
		return true
	}
	if acceptHeader != "" && !asciiContainsFold(acceptHeader, "text/html") {
		if asciiContainsFold(acceptHeader, "application/json") || asciiContainsFold(acceptHeader, "application/vnd.api+json") {
			return true
		}
	}
	return false
}

func nextPathSeg(p string, idx int) (seg string, nextIdx int, ok bool) {
	n := len(p)
	for idx < n && p[idx] == '/' {
		idx++
	}
	if idx >= n {
		return "", n, false
	}
	start := idx
	for idx < n && p[idx] != '/' {
		idx++
	}
	return p[start:idx], idx, true
}

// CanonicalizeRoute computes a zero-allocation structural hash and ID extraction for cpath,
// preserving adjacent /YYYY/MM[/DD] date-archive hierarchies as static path segments (P2-P2-1).
func CanonicalizeRoute(cpath string, acceptHeader string) RouteShape {
	var out RouteShape
	out.IsAPI = detectIsAPI(cpath, acceptHeader)
	h := fnvOffset64
	if cpath == "" || cpath == "/" {
		rh := fnvMixByte(h, '/')
		if rh == 0 {
			rh = 1
		}
		out.RouteHash = rh
		return out
	}

	var segs [16]string
	segCount := 0
	idx := 0
	for segCount < len(segs) {
		seg, next, ok := nextPathSeg(cpath, idx)
		if !ok {
			break
		}
		segs[segCount] = seg
		segCount++
		idx = next
	}

	i := 0
	for i < segCount {
		h = fnvMixByte(h, '/')
		// Date-Archive Exclusion (P2-P2-1): /YYYY/MM or /YYYY/MM/DD (1990..2099)
		if i+1 < segCount && isCalendarYearSeg(segs[i]) && isCalendarMonthSeg(segs[i+1]) {
			h = fnvMixStrFold(h, segs[i])
			h = fnvMixByte(h, '/')
			h = fnvMixStrFold(h, segs[i+1])
			if i+2 < segCount && isCalendarDaySeg(segs[i+2]) {
				h = fnvMixByte(h, '/')
				h = fnvMixStrFold(h, segs[i+2])
				i += 3
				continue
			}
			i += 2
			continue
		}
		if isID, intVal, hasInt := classifyIDSegment(segs[i]); isID {
			h = fnvMixStrExact(h, "\x00ID\x00")
			idH := fnvMixStrExact(fnvOffset64, segs[i])
			if out.HasID {
				out.IDHash = fnvMixByte(out.IDHash, ':') ^ idH
			} else {
				out.IDHash = idH
			}
			out.HasID = true
			if hasInt {
				out.IntID = intVal
				out.HasIntID = true
			}
		} else {
			h = fnvMixStrFold(h, segs[i])
		}
		i++
	}
	// Hash any overflow segments beyond 16 without allocation
	for {
		seg, next, ok := nextPathSeg(cpath, idx)
		if !ok {
			break
		}
		idx = next
		h = fnvMixByte(h, '/')
		if isID, intVal, hasInt := classifyIDSegment(seg); isID {
			h = fnvMixStrExact(h, "\x00ID\x00")
			idH := fnvMixStrExact(fnvOffset64, seg)
			if out.HasID {
				out.IDHash = fnvMixByte(out.IDHash, ':') ^ idH
			} else {
				out.IDHash = idH
			}
			out.HasID = true
			if hasInt {
				out.IntID = intVal
				out.HasIntID = true
			}
		} else {
			h = fnvMixStrFold(h, seg)
		}
	}
	if h == 0 {
		h = 1
	}
	if out.HasID && out.IDHash == 0 {
		out.IDHash = 1
	}
	out.RouteHash = h
	return out
}

// CanonicalizeRouteBytes writes the normalized pattern (e.g. "/api/v1/orders/\x00ID\x00")
// into dst without heap allocations when dst has sufficient capacity.
func CanonicalizeRouteBytes(dst []byte, cpath string) []byte {
	dst = dst[:0]
	if cpath == "" || cpath == "/" {
		return append(dst, '/')
	}
	var segs [16]string
	segCount := 0
	idx := 0
	for segCount < len(segs) {
		seg, next, ok := nextPathSeg(cpath, idx)
		if !ok {
			break
		}
		segs[segCount] = seg
		segCount++
		idx = next
	}
	for i := 0; i < segCount; {
		dst = append(dst, '/')
		if i+1 < segCount && isCalendarYearSeg(segs[i]) && isCalendarMonthSeg(segs[i+1]) {
			dst = append(dst, segs[i]...)
			dst = append(dst, '/')
			dst = append(dst, segs[i+1]...)
			if i+2 < segCount && isCalendarDaySeg(segs[i+2]) {
				dst = append(dst, '/')
				dst = append(dst, segs[i+2]...)
				i += 3
				continue
			}
			i += 2
			continue
		}
		if isID, _, _ := classifyIDSegment(segs[i]); isID {
			dst = append(dst, "\x00ID\x00"...)
		} else {
			for k := 0; k < len(segs[i]); k++ {
				dst = append(dst, toLowerASCII(segs[i][k]))
			}
		}
		i++
	}
	return dst
}

// AugmentRouteShapeWithQuery extracts id/order_id/user_id/account_id/item_id from rawQuery
// on API routes that carry object IDs as query parameters (0 heap allocations).
func AugmentRouteShapeWithQuery(shape RouteShape, rawQuery string) RouteShape {
	if shape.HasID || !shape.IsAPI || rawQuery == "" {
		return shape
	}
	q := rawQuery
	for len(q) > 0 {
		amp := -1
		for i := 0; i < len(q); i++ {
			if q[i] == '&' {
				amp = i
				break
			}
		}
		var kv string
		if amp >= 0 {
			kv = q[:amp]
			q = q[amp+1:]
		} else {
			kv = q
			q = ""
		}
		eq := -1
		for i := 0; i < len(kv); i++ {
			if kv[i] == '=' {
				eq = i
				break
			}
		}
		if eq <= 0 || eq+1 >= len(kv) {
			continue
		}
		k, v := kv[:eq], kv[eq+1:]
		if asciiEqualFold(k, "id") || asciiEqualFold(k, "order_id") || asciiEqualFold(k, "user_id") ||
			asciiEqualFold(k, "account_id") || asciiEqualFold(k, "item_id") || asciiEqualFold(k, "doc_id") {
			if isID, intVal, hasInt := classifyIDSegment(v); isID {
				shape.HasID = true
				shape.IDHash = fnvMixStrExact(fnvOffset64, v)
				if shape.IDHash == 0 {
					shape.IDHash = 1
				}
				if hasInt {
					shape.IntID = intVal
					shape.HasIntID = true
				}
				return shape
			}
		}
	}
	return shape
}

// b64Lookup maps ASCII bytes to 0..63, 64 for '=', and 255 for invalid bytes.
var b64Lookup = func() [256]uint8 {
	var tbl [256]uint8
	for i := range tbl {
		tbl[i] = 255
	}
	const std = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for i := 0; i < len(std); i++ {
		tbl[std[i]] = uint8(i)
	}
	tbl['-'] = 62
	tbl['_'] = 63
	tbl['='] = 64
	return tbl
}()

// decodeBase64URLString decodes a base64url or standard base64 string directly from src
// into stack buffer dst with 0 B/op and 0 allocs/op (P2-1).
func decodeBase64URLString(dst *[192]byte, src string) (int, bool) {
	return decodeBase64URLSlice(dst[:], src)
}

func decodeBase64URLSlice(dst []byte, src string) (int, bool) {
	end := len(src)
	for end > 0 && src[end-1] == '=' {
		end--
	}
	if end == 0 {
		return 0, false
	}
	maxSrc := (len(dst) / 3) * 4
	truncated := false
	if end > maxSrc {
		end = maxSrc
		truncated = true
	}
	rem := end & 3
	if rem == 1 {
		if truncated {
			end--
			rem = 0
		} else {
			return 0, false
		}
	}
	outIdx := 0
	i := 0
	fullEnd := end - rem
	for i < fullEnd {
		v0 := b64Lookup[src[i]]
		v1 := b64Lookup[src[i+1]]
		v2 := b64Lookup[src[i+2]]
		v3 := b64Lookup[src[i+3]]
		if (v0|v1|v2|v3)&0xc0 != 0 {
			return 0, false
		}
		if outIdx+3 > len(dst) {
			return outIdx, true
		}
		dst[outIdx] = (v0 << 2) | (v1 >> 4)
		dst[outIdx+1] = (v1 << 4) | (v2 >> 2)
		dst[outIdx+2] = (v2 << 6) | v3
		outIdx += 3
		i += 4
	}
	if rem == 2 {
		v0 := b64Lookup[src[i]]
		v1 := b64Lookup[src[i+1]]
		if (v0|v1)&0xc0 != 0 {
			return 0, false
		}
		if outIdx+1 <= len(dst) {
			dst[outIdx] = (v0 << 2) | (v1 >> 4)
			outIdx++
		}
	} else if rem == 3 {
		v0 := b64Lookup[src[i]]
		v1 := b64Lookup[src[i+1]]
		v2 := b64Lookup[src[i+2]]
		if (v0|v1|v2)&0xc0 != 0 {
			return 0, false
		}
		if outIdx+2 <= len(dst) {
			dst[outIdx] = (v0 << 2) | (v1 >> 4)
			dst[outIdx+1] = (v1 << 4) | (v2 >> 2)
			outIdx += 2
		}
	}
	return outIdx, outIdx > 0
}

func isB64URLChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '+' || c == '/' || c == '='
}

// extractJSONStringField scans a decoded JSON object byte slice for "key":"value" without allocating.
func extractJSONStringField(buf []byte, key string) ([]byte, bool) {
	n := len(buf)
	klen := len(key)
	for i := 0; i+klen+3 < n; i++ {
		if buf[i] != '"' {
			continue
		}
		if i+1+klen >= n || buf[i+1+klen] != '"' {
			continue
		}
		match := true
		for j := 0; j < klen; j++ {
			if toLowerASCII(buf[i+1+j]) != toLowerASCII(key[j]) {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		pos := i + 2 + klen
		for pos < n && (buf[pos] == ' ' || buf[pos] == '\t' || buf[pos] == '\r' || buf[pos] == '\n') {
			pos++
		}
		if pos >= n || buf[pos] != ':' {
			continue
		}
		pos++
		for pos < n && (buf[pos] == ' ' || buf[pos] == '\t' || buf[pos] == '\r' || buf[pos] == '\n') {
			pos++
		}
		if pos >= n || buf[pos] != '"' {
			continue
		}
		pos++
		start := pos
		for pos < n {
			if buf[pos] == '\\' && pos+1 < n {
				pos += 2
				continue
			}
			if buf[pos] == '"' {
				return buf[start:pos], true
			}
			pos++
		}
		return nil, false
	}
	return nil, false
}

func bytesContainsFold(hay []byte, needle string) bool {
	n := len(needle)
	if len(hay) < n {
		return false
	}
	first := toLowerASCII(needle[0])
	limit := len(hay) - n
	for i := 0; i <= limit; i++ {
		if toLowerASCII(hay[i]) != first {
			continue
		}
		ok := true
		for j := 1; j < n; j++ {
			if toLowerASCII(hay[i+j]) != toLowerASCII(needle[j]) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func stripPortOnly(h string) string {
	if len(h) == 0 {
		return ""
	}
	if h[0] == '[' {
		for i := 1; i < len(h); i++ {
			if h[i] == ']' {
				return strings.TrimSuffix(h[1:i], ".")
			}
		}
		return strings.TrimSuffix(h, ".")
	}
	colons := 0
	lastColon := -1
	for i := 0; i < len(h); i++ {
		if h[i] == ':' {
			colons++
			lastColon = i
		}
	}
	// Bare IPv6 literal (e.g. 2001:db8::1) has >= 2 colons and no port suffix.
	if colons == 1 && lastColon >= 0 {
		return strings.TrimSuffix(h[:lastColon], ".")
	}
	return strings.TrimSuffix(h, ".")
}

func decodeHexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// unescapeJSONStringStack unescapes JSON backslash escapes (\uXXXX, \/, \\, \", \t, \n, \r)
// into stack buffer dst with 0 heap allocations. When no '\' is present, raw is returned directly.
func unescapeJSONStringStack(dst *[256]byte, raw []byte) []byte {
	if bytes.IndexByte(raw, '\\') < 0 {
		return raw
	}
	out := 0
	for i := 0; i < len(raw) && out < len(dst); i++ {
		c := raw[i]
		if c != '\\' || i+1 >= len(raw) {
			dst[out] = c
			out++
			continue
		}
		i++
		esc := raw[i]
		switch esc {
		case '"', '\\', '/':
			dst[out] = esc
			out++
		case 'b':
			dst[out] = '\b'
			out++
		case 'f':
			dst[out] = '\f'
			out++
		case 'n':
			dst[out] = '\n'
			out++
		case 'r':
			dst[out] = '\r'
			out++
		case 't':
			dst[out] = '\t'
			out++
		case 'u':
			if i+4 < len(raw) {
				h0, ok0 := decodeHexNibble(raw[i+1])
				h1, ok1 := decodeHexNibble(raw[i+2])
				h2, ok2 := decodeHexNibble(raw[i+3])
				h3, ok3 := decodeHexNibble(raw[i+4])
				if ok0 && ok1 && ok2 && ok3 {
					cp := (uint16(h0) << 12) | (uint16(h1) << 8) | (uint16(h2) << 4) | uint16(h3)
					i += 4
					if cp < 0x80 {
						dst[out] = byte(cp)
						out++
					} else if cp < 0x800 && out+1 < len(dst) {
						dst[out] = byte(0xc0 | (cp >> 6))
						dst[out+1] = byte(0x80 | (cp & 0x3f))
						out += 2
					} else if out+2 < len(dst) {
						dst[out] = byte(0xe0 | (cp >> 12))
						dst[out+1] = byte(0x80 | ((cp >> 6) & 0x3f))
						dst[out+2] = byte(0x80 | (cp & 0x3f))
						out += 3
					}
					continue
				}
			}
			dst[out] = 'u'
			out++
		default:
			dst[out] = esc
			out++
		}
	}
	return dst[:out]
}

func urlHostMismatchesReqHost(urlBytes []byte, reqHost string) bool {
	// Expect http:// or https:// or //
	s := 0
	if len(urlBytes) >= 7 && bytesContainsFold(urlBytes[:7], "http://") {
		s = 7
	} else if len(urlBytes) >= 8 && bytesContainsFold(urlBytes[:8], "https://") {
		s = 8
	} else if len(urlBytes) >= 2 && urlBytes[0] == '/' && urlBytes[1] == '/' {
		s = 2
	} else {
		return false
	}
	rest := urlBytes[s:]
	end := len(rest)
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c == '/' || c == '?' || c == '#' || c <= ' ' {
			end = i
			break
		}
	}
	authPart := rest[:end]
	// Reject backslash authority confusion (e.g. https://api.acme.example\@evil.example) or percent-encoded authority tricks.
	for i := 0; i < len(authPart); i++ {
		if authPart[i] == '\\' || authPart[i] == '%' || authPart[i] == '@' {
			return true
		}
	}
	hostPart := authPart
	if len(hostPart) == 0 {
		return false
	}
	if hostPart[0] == '[' {
		rb := -1
		for i := 1; i < len(hostPart); i++ {
			if hostPart[i] == ']' {
				rb = i
				break
			}
		}
		if rb < 0 {
			return true
		}
		hostPart = hostPart[1:rb]
	} else {
		colons := 0
		lastColon := -1
		for i := 0; i < len(hostPart); i++ {
			if hostPart[i] == ':' {
				colons++
				lastColon = i
			}
		}
		if colons == 1 && lastColon >= 0 {
			hostPart = hostPart[:lastColon]
		}
	}
	for len(hostPart) > 0 && hostPart[len(hostPart)-1] == '.' {
		hostPart = hostPart[:len(hostPart)-1]
	}
	cleanReq := stripPortOnly(reqHost)
	if cleanReq == "" || len(hostPart) == 0 {
		return true
	}
	if len(hostPart) != len(cleanReq) {
		return true
	}
	for i := 0; i < len(cleanReq); i++ {
		if toLowerASCII(hostPart[i]) != toLowerASCII(cleanReq[i]) {
			return true
		}
	}
	return false
}

func isKIDWordChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func hasBoundedSQLWordBytes(hay []byte, word string) bool {
	wlen := len(word)
	if len(hay) < wlen {
		return false
	}
	first := toLowerASCII(word[0])
	limit := len(hay) - wlen
	for i := 0; i <= limit; i++ {
		if toLowerASCII(hay[i]) != first {
			continue
		}
		ok := true
		for j := 1; j < wlen; j++ {
			if toLowerASCII(hay[i+j]) != toLowerASCII(word[j]) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		leftOK := i == 0 || !isKIDWordChar(hay[i-1])
		rightOK := i+wlen == len(hay) || !isKIDWordChar(hay[i+wlen])
		if leftOK && rightOK {
			return true
		}
	}
	return false
}

func isSuspiciousKID(kid []byte) bool {
	if len(kid) == 0 {
		return false
	}
	// Allow bare '/', '+', '=' so AWS Cognito / OIDC standard-Base64 kid values have 0% FPR (P1-5).
	hasDotDot := false
	hasSlash := false
	hasDelim := false
	for i := 0; i < len(kid); i++ {
		c := kid[i]
		switch c {
		case 0, '\'', '"', ';', '|', '`', '\n', '\r':
			return true
		case ' ', '\t', '(', ')':
			hasDelim = true
		case '.':
			if i+1 < len(kid) && kid[i+1] == '.' {
				hasDotDot = true
			}
		case '\\':
			if i+1 < len(kid) {
				nc := kid[i+1]
				if nc == '"' || nc == '\'' || nc == 'u' || nc == '0' || nc == '/' || nc == '\\' || nc == '.' {
					return true
				}
			}
			hasSlash = true
		case '$':
			if i+1 < len(kid) && kid[i+1] == '(' {
				return true
			}
		case '-':
			if i+1 < len(kid) && kid[i+1] == '-' {
				return true
			}
		case '/':
			hasSlash = true
			if i+1 < len(kid) && kid[i+1] == '*' {
				return true
			}
		}
	}
	if hasDotDot && (bytesContainsFold(kid, "../") || bytesContainsFold(kid, "..\\")) {
		return true
	}
	if hasSlash && len(kid) >= 5 && (bytesContainsFold(kid, "/dev/null") || bytesContainsFold(kid, "/proc/") || bytesContainsFold(kid, "/etc/")) {
		return true
	}
	if hasDelim && len(kid) >= 6 && (hasBoundedSQLWordBytes(kid, "union") || hasBoundedSQLWordBytes(kid, "select")) {
		return true
	}
	return false
}

func scanJWTHeaderFields(hdr []byte, reqHost string) (string, bool) {
	n := len(hdr)
	var valBuf [256]byte
	for i := 0; i+6 < n; i++ {
		if hdr[i] != '"' || hdr[i+4] != '"' {
			continue
		}
		k0, k1, k2 := toLowerASCII(hdr[i+1]), toLowerASCII(hdr[i+2]), toLowerASCII(hdr[i+3])
		kind := uint8(0)
		if k0 == 'a' && k1 == 'l' && k2 == 'g' {
			kind = 1
		} else if k0 == 'j' && k1 == 'k' && k2 == 'u' {
			kind = 2
		} else if k0 == 'x' && k1 == '5' && k2 == 'u' {
			kind = 3
		} else if k0 == 'k' && k1 == 'i' && k2 == 'd' {
			kind = 4
		} else {
			i += 4
			continue
		}
		pos := i + 5
		for pos < n && (hdr[pos] == ' ' || hdr[pos] == '\t' || hdr[pos] == '\r' || hdr[pos] == '\n') {
			pos++
		}
		if pos >= n || hdr[pos] != ':' {
			continue
		}
		pos++
		for pos < n && (hdr[pos] == ' ' || hdr[pos] == '\t' || hdr[pos] == '\r' || hdr[pos] == '\n') {
			pos++
		}
		if pos >= n || hdr[pos] != '"' {
			continue
		}
		pos++
		start := pos
		for pos < n {
			if hdr[pos] == '\\' && pos+1 < n {
				pos += 2
				continue
			}
			if hdr[pos] == '"' {
				break
			}
			pos++
		}
		if pos >= n {
			return "", false
		}
		val := unescapeJSONStringStack(&valBuf, hdr[start:pos])
		switch kind {
		case 1:
			if len(val) == 4 && toLowerASCII(val[0]) == 'n' && toLowerASCII(val[1]) == 'o' &&
				toLowerASCII(val[2]) == 'n' && toLowerASCII(val[3]) == 'e' {
				return "jwt alg:none bypass probe", true
			}
		case 2:
			if urlHostMismatchesReqHost(val, reqHost) {
				return "jwt external jku key injection", true
			}
		case 3:
			if urlHostMismatchesReqHost(val, reqHost) {
				return "jwt external x5u key injection", true
			}
		case 4:
			if isSuspiciousKID(val) {
				return "jwt kid traversal/injection probe", true
			}
		}
		i = pos
	}
	return "", false
}

func nextJWTSep(s string, from, limit int) (pos, sepLen int) {
	hasPct := strings.IndexByte(s[from:limit], '%') >= 0
	if !hasPct {
		d := strings.IndexByte(s[from:limit], '.')
		if d < 0 {
			return -1, 0
		}
		return from + d, 1
	}
	for i := from; i < limit; i++ {
		if s[i] == '.' {
			return i, 1
		}
		if s[i] == '%' && i+2 < limit && s[i+1] == '2' && (s[i+2] == 'e' || s[i+2] == 'E') {
			return i, 3
		}
	}
	return -1, 0
}

func isURLPctDelimiter(hi, lo byte) bool {
	h0, ok0 := decodeHexNibble(hi)
	h1, ok1 := decodeHexNibble(lo)
	if !ok0 || !ok1 {
		return false
	}
	b := (h0 << 4) | h1
	switch b {
	case ' ', '\t', '\r', '\n', '"', '\'', '=', ':', '+', ',', ';', '&', '?', '/', '(', '[', '{':
		return true
	}
	return b < 0x20
}

func isB64URLStrictChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

func isB64StdBodyChar(c byte) bool {
	return isB64URLStrictChar(c) || c == '+' || c == '/'
}

func findJWTHdrStart(s string, sep1 int, allowStd bool) int {
	p := sep1
	for pad := 0; pad < 2 && p > 0 && s[p-1] == '='; pad++ {
		p--
	}
	if allowStd {
		for p > 0 && isB64StdBodyChar(s[p-1]) {
			p--
		}
	} else {
		for p > 0 && isB64URLStrictChar(s[p-1]) {
			p--
		}
	}
	if p > 0 && s[p-1] == '%' && p+2 < sep1 && isURLPctDelimiter(s[p], s[p+1]) {
		p += 2
	}
	return p
}

// InspectJWTString scans s for JWT tokens (including leading JSON whitespace headers eyA.../ewog...,
// Bearer%20 / Bearer+ / key= prefixes, %2e segment dots, JSON escapes, and >512B padded headers)
// with strictly 0 B/op and 0 allocs/op (P1-5, P2-1, A2-P0-2).
func InspectJWTString(s, reqHost string) (string, bool) {
	n := len(s)
	if n < 10 {
		return "", false
	}
	limit := n
	if limit > 65536 {
		limit = 65536
	}
	for searchPos := 0; searchPos+4 < limit; {
		sep1, sep1Len := nextJWTSep(s, searchPos, limit)
		if sep1 < 0 {
			break
		}
		searchPos = sep1 + sep1Len
		if sep1 < 8 {
			continue
		}
		// Verify second base64url/std segment exists followed by '.' or '%2e' (third segment may be empty for alg:none!)
		payStart := sep1 + sep1Len
		if payStart >= limit {
			break
		}
		k := payStart
		for k < limit && isB64URLChar(s[k]) {
			k++
		}
		if k == payStart || k >= limit {
			continue
		}
		sep2Len := 0
		if s[k] == '.' {
			sep2Len = 1
		} else if s[k] == '%' && k+2 < limit && s[k+1] == '2' && (s[k+2] == 'e' || s[k+2] == 'E') {
			sep2Len = 3
		} else {
			continue
		}

		hdrStart := findJWTHdrStart(s, sep1, false)
		hdrLen := sep1 - hdrStart
		var hdrBuf [512]byte
		decN, ok := 0, false
		validJSON := false
		if hdrLen >= 8 && hdrLen <= 16384 {
			decN, ok = decodeBase64URLSlice(hdrBuf[:], s[hdrStart:sep1])
			if ok && decN >= 6 {
				ws := 0
				for ws < decN && (hdrBuf[ws] == ' ' || hdrBuf[ws] == '\t' || hdrBuf[ws] == '\r' || hdrBuf[ws] == '\n') {
					ws++
				}
				validJSON = ws < decN && hdrBuf[ws] == '{'
			}
		}
		if !validJSON {
			altStart := findJWTHdrStart(s, sep1, true)
			if altStart != hdrStart {
				hdrStart = altStart
				hdrLen = sep1 - hdrStart
				if hdrLen >= 8 && hdrLen <= 16384 {
					decN, ok = decodeBase64URLSlice(hdrBuf[:], s[hdrStart:sep1])
					if ok && decN >= 6 {
						ws := 0
						for ws < decN && (hdrBuf[ws] == ' ' || hdrBuf[ws] == '\t' || hdrBuf[ws] == '\r' || hdrBuf[ws] == '\n') {
							ws++
						}
						validJSON = ws < decN && hdrBuf[ws] == '{'
					}
				}
			}
		}
		if !validJSON {
			continue
		}
		hdrSeg := s[hdrStart:sep1]
		if detail, bad := scanJWTHeaderFields(hdrBuf[:decN], reqHost); bad {
			return detail, true
		}
		// If attacker padded JWT header beyond 512 decoded bytes (>680 base64 chars),
		// scan overlapping 4-char-aligned windows on the same [512]byte stack buffer!
		if hdrLen > 680 {
			for winOff := 512; winOff < hdrLen; winOff += 512 {
				aligned := winOff &^ 3
				if aligned+8 > hdrLen {
					break
				}
				wN, wOK := decodeBase64URLSlice(hdrBuf[:], hdrSeg[aligned:])
				if wOK && wN >= 6 {
					if detail, bad := scanJWTHeaderFields(hdrBuf[:wN], reqHost); bad {
						return detail, true
					}
				}
			}
		}
		searchPos = k + sep2Len
	}
	return "", false
}

var offensiveOASTSuffixes = [...]string{
	".oast.pro",
	".oast.live",
	".oast.site",
	".oast.online",
	".oast.fun",
	".oast.me",
	".interact.sh",
	".interactsh.com",
	".oastify.com",
	".burpcollaborator.net",
	".ceye.io",
	".dnslog.cn",
}

var cloudIMDSLiterals = [...]string{
	"169.254.169.254",
	"169.254.170.2",
	"100.100.100.200",
	"fd00:ec2::254",
	"fd00%3aec2%3a%3a254",
	"metadata.google.internal",
	"metadata.azure.com",
	"kubernetes.default.svc",
}

var rebindSuffixes = [...]string{
	".nip.io",
	".sslip.io",
	".xip.io",
}

var webhookSinkSuffixes = [...]string{
	"webhook.site",
	"pipedream.net",
	"requestbin.com",
	"beeceptor.com",
	"canarytokens.com",
}

func isDomainLabelChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
}

func isDomainChar(c byte) bool {
	return isDomainLabelChar(c) || c == '.'
}

// isDomainEndBytes returns true when end marks the end of a domain name, including a valid
// trailing DNS root dot (e.g. "atk.oast.pro./cb", "atk.oast.pro.") when NOT followed by another DNS label char (A2-P0-1).
func isDomainEndBytes(b []byte, end int) bool {
	if end >= len(b) {
		return true
	}
	c := b[end]
	if c == '.' {
		return end+1 >= len(b) || !isDomainLabelChar(b[end+1])
	}
	return !isDomainLabelChar(c)
}

func bytesHasPrefixFold(b []byte, pfx string) bool {
	if len(b) < len(pfx) {
		return false
	}
	for i := 0; i < len(pfx); i++ {
		if toLowerASCII(b[i]) != toLowerASCII(pfx[i]) {
			return false
		}
	}
	return true
}

func bytesEqualFoldStr(b []byte, s string) bool {
	if len(b) != len(s) {
		return false
	}
	return bytesHasPrefixFold(b, s)
}

func hostStartAroundEndBytes(b []byte, endPos int) int {
	start := endPos
	for start > 0 && isDomainChar(b[start-1]) {
		start--
	}
	if start > 0 && b[start-1] == '%' && start+2 <= endPos && isHexByte(b[start]) && isHexByte(b[start+1]) {
		start += 2
	}
	for start < endPos && b[start] == '.' {
		start++
	}
	return start
}

func hasPrivateOrIMDSPrefixBytes(hostPrefix []byte) bool {
	n := len(hostPrefix)
	for i := 0; i < n; i++ {
		if i > 0 && hostPrefix[i-1] != '.' && hostPrefix[i-1] != '-' {
			continue
		}
		var octets [4]int
		pos := i
		ok4 := true
		for o := 0; o < 4; o++ {
			if pos >= n || hostPrefix[pos] < '0' || hostPrefix[pos] > '9' {
				ok4 = false
				break
			}
			val := 0
			digits := 0
			for pos < n && hostPrefix[pos] >= '0' && hostPrefix[pos] <= '9' && digits < 3 {
				val = val*10 + int(hostPrefix[pos]-'0')
				pos++
				digits++
			}
			if val > 255 {
				ok4 = false
				break
			}
			octets[o] = val
			if o < 3 {
				if pos >= n || (hostPrefix[pos] != '.' && hostPrefix[pos] != '-') {
					ok4 = false
					break
				}
				pos++
			}
		}
		if ok4 && (pos == n || hostPrefix[pos] == '.' || hostPrefix[pos] == '-') {
			a, ob := octets[0], octets[1]
			if a == 127 || a == 10 || (a == 172 && ob >= 16 && ob <= 31) || (a == 192 && ob == 168) ||
				(a == 169 && ob == 254) || (a == 100 && ob == 100 && octets[2] == 100 && octets[3] == 200) {
				return true
			}
		}
	}
	return false
}

func checkIMDSBoundaryBytes(b []byte, idx, end int) bool {
	if idx > 0 && ((b[idx-1] >= '0' && b[idx-1] <= '9') || (b[idx-1] >= 'a' && b[idx-1] <= 'z') || (b[idx-1] >= 'A' && b[idx-1] <= 'Z')) {
		if !(idx >= 3 && b[idx-3] == '%' && isHexByte(b[idx-2]) && isHexByte(b[idx-1])) {
			return false
		}
	}
	if end < len(b) && ((b[end] >= '0' && b[end] <= '9') || (b[end] >= 'a' && b[end] <= 'z') || (b[end] >= 'A' && b[end] <= 'Z')) {
		return false
	}
	return true
}

var awsIMDSv6Bytes = [16]byte{0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54}

// parseIPv6Bytes parses an IPv6 literal (including :: compression and trailing IPv4 ::ffff:169.254.169.254)
// directly from a byte slice with zero pointer escapes and zero heap allocations.
func parseIPv6Bytes(s []byte) ([16]byte, bool) {
	var out [16]byte
	if len(s) < 2 || len(s) > 45 {
		return out, false
	}
	ellipsis := -1
	i := 0
	if s[0] == ':' {
		if s[1] != ':' {
			return out, false
		}
		ellipsis = 0
		i = 2
		if i == len(s) {
			return out, true
		}
	}
	j := 0
	for i < len(s) {
		if j >= 16 {
			return out, false
		}
		// Check for embedded dotted IPv4 tail (e.g. ::ffff:169.254.169.254)
		rest := s[i:]
		if dot := bytes.IndexByte(rest, '.'); dot >= 0 && bytes.IndexByte(rest, ':') < 0 {
			if j > 12 {
				return out, false
			}
			var oct [4]int
			pos := 0
			for o := 0; o < 4; o++ {
				if pos >= len(rest) || rest[pos] < '0' || rest[pos] > '9' {
					return out, false
				}
				val := 0
				dig := 0
				for pos < len(rest) && rest[pos] >= '0' && rest[pos] <= '9' && dig < 3 {
					val = val*10 + int(rest[pos]-'0')
					pos++
					dig++
				}
				if val > 255 {
					return out, false
				}
				oct[o] = val
				if o < 3 {
					if pos >= len(rest) || rest[pos] != '.' {
						return out, false
					}
					pos++
				}
			}
			if pos != len(rest) {
				return out, false
			}
			out[j], out[j+1], out[j+2], out[j+3] = byte(oct[0]), byte(oct[1]), byte(oct[2]), byte(oct[3])
			j += 4
			i = len(s)
			break
		}
		val := uint32(0)
		dig := 0
		for i < len(s) && dig < 4 {
			nib, ok := decodeHexNibble(s[i])
			if !ok {
				break
			}
			val = (val << 4) | uint32(nib)
			i++
			dig++
		}
		if dig == 0 {
			return out, false
		}
		out[j] = byte(val >> 8)
		out[j+1] = byte(val)
		j += 2
		if i == len(s) {
			break
		}
		if s[i] != ':' || i+1 == len(s) {
			return out, false
		}
		i++
		if s[i] == ':' {
			if ellipsis >= 0 {
				return out, false
			}
			ellipsis = j
			i++
			if i == len(s) {
				break
			}
		}
	}
	if j < 16 {
		if ellipsis < 0 {
			return out, false
		}
		nCopy := j - ellipsis
		for k := 1; k <= nCopy; k++ {
			out[16-k] = out[j-k]
			out[j-k] = 0
		}
	} else if ellipsis >= 0 {
		return out, false
	}
	return out, true
}

func extractEmbeddedIPv4From16(b16 [16]byte) ([4]byte, bool) {
	// IPv4-mapped ::ffff:w.x.y.z, IPv4-compatible ::w.x.y.z, or NAT64 64:ff9b::w.x.y.z
	first10Zero := true
	for i := 0; i < 10; i++ {
		if b16[i] != 0 {
			first10Zero = false
			break
		}
	}
	if first10Zero {
		if b16[10] == 0xff && b16[11] == 0xff {
			return [4]byte{b16[12], b16[13], b16[14], b16[15]}, true
		}
		if b16[10] == 0 && b16[11] == 0 && (b16[12] != 0 || b16[13] != 0 || b16[14] != 0 || b16[15] > 1) {
			return [4]byte{b16[12], b16[13], b16[14], b16[15]}, true
		}
	}
	if b16[0] == 0x00 && b16[1] == 0x64 && b16[2] == 0xff && b16[3] == 0x9b &&
		b16[4] == 0 && b16[5] == 0 && b16[6] == 0 && b16[7] == 0 &&
		b16[8] == 0 && b16[9] == 0 && b16[10] == 0 && b16[11] == 0 {
		return [4]byte{b16[12], b16[13], b16[14], b16[15]}, true
	}
	return [4]byte{}, false
}

func canonicalIMDSFromIPv4(ip4 [4]byte) string {
	if ip4[0] == 100 && ip4[1] == 100 && ip4[2] == 100 && ip4[3] == 200 {
		return "100.100.100.200"
	}
	if ip4[0] == 169 && ip4[1] == 254 && ip4[2] == 170 && ip4[3] == 2 {
		return "169.254.170.2"
	}
	return "169.254.169.254"
}

// unescapeWindowInPlace performs up to 2 passes of %XX + \uXXXX + \/ unescaping inside stack window dst.
func unescapeWindowInPlace(dst *[2048]byte, src string) int {
	n := len(src)
	if n > len(dst) {
		n = len(dst)
	}
	out := 0
	for i := 0; i < n && out < len(dst); i++ {
		c := src[i]
		if c == '%' && i+2 < n {
			if h0, ok0 := decodeHexNibble(src[i+1]); ok0 {
				if h1, ok1 := decodeHexNibble(src[i+2]); ok1 {
					dst[out] = (h0 << 4) | h1
					out++
					i += 2
					continue
				}
			}
		} else if c == '\\' && i+1 < n {
			nx := src[i+1]
			if nx == '/' || nx == '\\' || nx == '"' || nx == '\'' {
				dst[out] = nx
				out++
				i++
				continue
			}
			if nx == 'u' && i+5 < n {
				h0, ok0 := decodeHexNibble(src[i+2])
				h1, ok1 := decodeHexNibble(src[i+3])
				h2, ok2 := decodeHexNibble(src[i+4])
				h3, ok3 := decodeHexNibble(src[i+5])
				if ok0 && ok1 && ok2 && ok3 && h0 == 0 && h1 == 0 && ((h2<<4)|h3) < 0x80 {
					dst[out] = (h2 << 4) | h3
					out++
					i += 5
					continue
				}
			}
		}
		dst[out] = c
		out++
	}
	// Second %XX pass in-place for double-encoded %252e / %253a payloads
	if bytes.IndexByte(dst[:out], '%') >= 0 {
		w := 0
		for r := 0; r < out; r++ {
			if dst[r] == '%' && r+2 < out {
				if h0, ok0 := decodeHexNibble(dst[r+1]); ok0 {
					if h1, ok1 := decodeHexNibble(dst[r+2]); ok1 {
						dst[w] = (h0 << 4) | h1
						w++
						r += 2
						continue
					}
				}
			}
			dst[w] = dst[r]
			w++
		}
		out = w
	}
	return out
}

func scanOffensiveOASTBytes(b []byte) (startIdx, endIdx int, canonical string, found bool) {
	if len(b) < 7 {
		return 0, 0, "", false
	}

	// 1. Hardware SIMD jump across '.' positions.
	for pos := 0; pos < len(b); {
		rel := bytes.IndexByte(b[pos:], '.')
		if rel < 0 {
			break
		}
		dot := pos + rel
		pos = dot + 1
		if dot+1 >= len(b) {
			break
		}
		rem := b[dot:]
		switch toLowerASCII(b[dot+1]) {
		case 'o':
			if bytesHasPrefixFold(rem, ".oast.") {
				for _, suf := range [6]string{".oast.pro", ".oast.live", ".oast.site", ".oast.online", ".oast.fun", ".oast.me"} {
					if bytesHasPrefixFold(rem, suf) {
						end := dot + len(suf)
						if isDomainEndBytes(b, end) {
							st := hostStartAroundEndBytes(b, end)
							if end-st > len(suf) {
								return st, end, "", true
							}
						}
					}
				}
			} else if bytesHasPrefixFold(rem, ".oastify.com") {
				end := dot + len(".oastify.com")
				if isDomainEndBytes(b, end) {
					st := hostStartAroundEndBytes(b, end)
					if end-st > len(".oastify.com") {
						return st, end, "", true
					}
				}
			}
		case 'i':
			for _, suf := range [2]string{".interact.sh", ".interactsh.com"} {
				if bytesHasPrefixFold(rem, suf) {
					end := dot + len(suf)
					if isDomainEndBytes(b, end) {
						st := hostStartAroundEndBytes(b, end)
						if end-st > len(suf) {
							return st, end, "", true
						}
					}
				}
			}
		case 'b':
			const suf = ".burpcollaborator.net"
			if bytesHasPrefixFold(rem, suf) {
				end := dot + len(suf)
				if isDomainEndBytes(b, end) {
					st := hostStartAroundEndBytes(b, end)
					if end-st > len(suf) {
						return st, end, "", true
					}
				}
			}
		case 'c':
			const suf = ".ceye.io"
			if bytesHasPrefixFold(rem, suf) {
				end := dot + len(suf)
				if isDomainEndBytes(b, end) {
					st := hostStartAroundEndBytes(b, end)
					if end-st > len(suf) {
						return st, end, "", true
					}
				}
			}
		case 'd':
			if bytesHasPrefixFold(rem, ".dnslog.cn") {
				end := dot + len(".dnslog.cn")
				if isDomainEndBytes(b, end) {
					st := hostStartAroundEndBytes(b, end)
					if end-st > len(".dnslog.cn") {
						return st, end, "", true
					}
				}
			} else if dot >= 10 && bytesHasPrefixFold(rem, ".default.svc") && bytesEqualFoldStr(b[dot-10:dot+12], "kubernetes.default.svc") {
				if isDomainEndBytes(b, dot+12) && checkIMDSBoundaryBytes(b, dot-10, dot+12) {
					return dot - 10, dot + 12, "kubernetes.default.svc", true
				}
			}
		case 'g':
			if dot >= 8 && bytesHasPrefixFold(rem, ".google.internal") && bytesEqualFoldStr(b[dot-8:dot+16], "metadata.google.internal") {
				if isDomainEndBytes(b, dot+16) && checkIMDSBoundaryBytes(b, dot-8, dot+16) {
					return dot - 8, dot + 16, "metadata.google.internal", true
				}
			}
		case 'a':
			if dot >= 8 && bytesHasPrefixFold(rem, ".azure.com") && bytesEqualFoldStr(b[dot-8:dot+10], "metadata.azure.com") {
				if isDomainEndBytes(b, dot+10) && checkIMDSBoundaryBytes(b, dot-8, dot+10) {
					return dot - 8, dot + 10, "metadata.azure.com", true
				}
			}
		case '2':
			if dot >= 3 && string(b[dot-3:dot]) == "169" {
				if len(rem) >= 12 && string(rem[:12]) == ".254.169.254" && checkIMDSBoundaryBytes(b, dot-3, dot+12) {
					return dot - 3, dot + 12, "169.254.169.254", true
				}
				if len(rem) >= 10 && string(rem[:10]) == ".254.170.2" && checkIMDSBoundaryBytes(b, dot-3, dot+10) {
					return dot - 3, dot + 10, "169.254.170.2", true
				}
			}
		case '1':
			if dot >= 3 && string(b[dot-3:dot]) == "100" && len(rem) >= 12 && string(rem[:12]) == ".100.100.200" {
				if checkIMDSBoundaryBytes(b, dot-3, dot+12) {
					return dot - 3, dot + 12, "100.100.100.200", true
				}
			}
		case 'n', 's', 'x':
			for _, rbs := range rebindSuffixes {
				if dot > 0 && bytesHasPrefixFold(rem, rbs) {
					end := dot + len(rbs)
					if isDomainEndBytes(b, end) {
						st := hostStartAroundEndBytes(b, end)
						if end-st > len(rbs) && hasPrivateOrIMDSPrefixBytes(b[st:end-len(rbs)]) {
							return st, end, "", true
						}
					}
				}
			}
		}
	}

	// 2. URL authority IMDS check: IPv6-mapped IPv4 ([::ffff:169.254.169.254], [::ffff:a9fe:a9fe]),
	// non-canonical [fd00:0ec2::254], and obfuscated decimal/hex/octal IPv4 (http://2852039166/, //0xa9fea9fe/).
	for pos := 0; pos+4 < len(b); {
		sl := bytes.IndexByte(b[pos:], '/')
		if sl < 0 {
			break
		}
		idx := pos + sl
		if idx+1 >= len(b) || b[idx+1] != '/' {
			pos = idx + 1
			continue
		}
		pos = idx + 2
		// Allow http://, https://, or protocol-relative // (when not preceded by alphanumeric path char)
		if idx > 0 && b[idx-1] != ':' {
			prev := b[idx-1]
			if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || (prev >= '0' && prev <= '9') {
				continue
			}
		}
		after := b[idx+2:]
		if len(after) == 0 {
			break
		}
		hEnd := len(after)
		for i := 0; i < len(after); i++ {
			c := after[i]
			if c == '/' || c == '?' || c == '#' || c <= ' ' || c == '"' || c == '\'' || c == '\\' {
				hEnd = i
				break
			}
		}
		host := after[:hEnd]
		if at := bytes.LastIndexByte(host, '@'); at >= 0 {
			host = host[at+1:]
		}
		if len(host) == 0 {
			continue
		}
		if host[0] == '[' {
			rb := bytes.IndexByte(host, ']')
			if rb > 1 {
				v6 := host[1:rb]
				if pct := bytes.IndexByte(v6, '%'); pct > 0 {
					v6 = v6[:pct]
				}
				if b16, ok := parseIPv6Bytes(v6); ok {
					if b16 == awsIMDSv6Bytes {
						return 0, 0, "fd00:ec2::254", true
					}
					if v4, ok4 := extractEmbeddedIPv4From16(b16); ok4 && isIMDSIPv4(v4) {
						return 0, 0, canonicalIMDSFromIPv4(v4), true
					}
				}
			}
		} else if host[0] >= '0' && host[0] <= '9' {
			if colon := bytes.IndexByte(host, ':'); colon >= 0 {
				host = host[:colon]
			}
			for len(host) > 0 && host[len(host)-1] == '.' {
				host = host[:len(host)-1]
			}
			if len(host) > 0 {
				hStr := unsafe.String(&host[0], len(host))
				if ip4, ok := parseObfuscatedIPv4(hStr); ok && isIMDSIPv4(ip4) {
					return 0, 0, canonicalIMDSFromIPv4(ip4), true
				}
			}
		}
	}

	// 3. Bare / non-canonical AWS IPv6 IMDS fd00:ec2::254 (requires ':' in input).
	if len(b) >= 12 && bytes.IndexByte(b, ':') >= 0 {
		for pos := 0; pos+12 <= len(b); {
			iLow := bytes.IndexByte(b[pos:], 'f')
			iUp := bytes.IndexByte(b[pos:], 'F')
			rel := iLow
			if rel < 0 || (iUp >= 0 && iUp < rel) {
				rel = iUp
			}
			if rel < 0 {
				break
			}
			idx := pos + rel
			pos = idx + 1
			if idx+5 <= len(b) && bytesEqualFoldStr(b[idx:idx+5], "fd00:") {
				end := idx + 5
				for end < len(b) {
					c := b[end]
					if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':' {
						end++
					} else {
						break
					}
				}
				if checkIMDSBoundaryBytes(b, idx, end) {
					if b16, ok := parseIPv6Bytes(b[idx:end]); ok && b16 == awsIMDSv6Bytes {
						return idx, end, "fd00:ec2::254", true
					}
				}
			}
		}
	}
	return 0, 0, "", false
}

// scanOffensiveOAST scans s (up to 64 KiB) for offensive OAST callback domains and cloud IMDS endpoints
// with 0 network egress and 0 heap allocations on clean/benign inputs (A2-P0-1).
func scanOffensiveOAST(s string) (domain string, found bool) {
	if len(s) < 7 {
		return "", false
	}
	if len(s) > 65536 {
		s = s[:65536]
	}
	rawBytes := unsafe.Slice(unsafe.StringData(s), len(s))
	if st, end, canon, ok := scanOffensiveOASTBytes(rawBytes); ok {
		if canon != "" {
			return canon, true
		}
		return s[st:end], true
	}
	if strings.IndexByte(s, '%') >= 0 || strings.IndexByte(s, '\\') >= 0 {
		var win [2048]byte
		for off := 0; off < len(s); off += 1536 {
			chunkEnd := off + len(win)
			if chunkEnd > len(s) {
				chunkEnd = len(s)
			}
			wN := unescapeWindowInPlace(&win, s[off:chunkEnd])
			if wN >= 7 {
				if st, end, canon, ok := scanOffensiveOASTBytes(win[:wN]); ok {
					if canon != "" {
						return canon, true
					}
					return string(win[st:end]), true
				}
			}
			if chunkEnd == len(s) {
				break
			}
		}
	}
	return "", false
}

func scanWebhookSinkBytes(b []byte) (startIdx, endIdx int, found bool) {
	if len(b) < 11 {
		return 0, 0, false
	}
	for pos := 0; pos < len(b); {
		rel := bytes.IndexByte(b[pos:], '.')
		if rel < 0 {
			break
		}
		dot := pos + rel
		pos = dot + 1
		if dot+4 > len(b) {
			break
		}
		rem := b[dot:]
		switch toLowerASCII(b[dot+1]) {
		case 's':
			if dot >= 7 && bytesHasPrefixFold(rem, ".site") && bytesEqualFoldStr(b[dot-7:dot+5], "webhook.site") {
				end := dot + 5
				if isDomainEndBytes(b, end) && (dot == 7 || !isDomainChar(b[dot-8]) || b[dot-8] == '.') {
					return hostStartAroundEndBytes(b, end), end, true
				}
			}
		case 'n':
			if dot >= 9 && bytesHasPrefixFold(rem, ".net") && bytesEqualFoldStr(b[dot-9:dot+4], "pipedream.net") {
				end := dot + 4
				if isDomainEndBytes(b, end) && (dot == 9 || !isDomainChar(b[dot-10]) || b[dot-10] == '.') {
					return hostStartAroundEndBytes(b, end), end, true
				}
			}
		case 'c':
			if bytesHasPrefixFold(rem, ".com") {
				end := dot + 4
				if !isDomainEndBytes(b, end) {
					continue
				}
				if dot >= 10 && bytesEqualFoldStr(b[dot-10:dot+4], "requestbin.com") && (dot == 10 || !isDomainChar(b[dot-11]) || b[dot-11] == '.') {
					return hostStartAroundEndBytes(b, end), end, true
				}
				if dot >= 9 && bytesEqualFoldStr(b[dot-9:dot+4], "beeceptor.com") && (dot == 9 || !isDomainChar(b[dot-10]) || b[dot-10] == '.') {
					return hostStartAroundEndBytes(b, end), end, true
				}
				if dot >= 12 && bytesEqualFoldStr(b[dot-12:dot+4], "canarytokens.com") && (dot == 12 || !isDomainChar(b[dot-13]) || b[dot-13] == '.') {
					return hostStartAroundEndBytes(b, end), end, true
				}
			}
		}
	}
	return 0, 0, false
}

func scanWebhookSink(s string) (string, bool) {
	if len(s) < 11 {
		return "", false
	}
	if len(s) > 65536 {
		s = s[:65536]
	}
	rawBytes := unsafe.Slice(unsafe.StringData(s), len(s))
	if st, end, ok := scanWebhookSinkBytes(rawBytes); ok {
		return s[st:end], true
	}
	if strings.IndexByte(s, '%') >= 0 || strings.IndexByte(s, '\\') >= 0 {
		var win [2048]byte
		for off := 0; off < len(s); off += 1536 {
			chunkEnd := off + len(win)
			if chunkEnd > len(s) {
				chunkEnd = len(s)
			}
			wN := unescapeWindowInPlace(&win, s[off:chunkEnd])
			if wN >= 11 {
				if st, end, ok := scanWebhookSinkBytes(win[:wN]); ok {
					return string(win[st:end]), true
				}
			}
			if chunkEnd == len(s) {
				break
			}
		}
	}
	return "", false
}

func isWebhookIntegrationPath(cpath string) bool {
	return asciiContainsFold(cpath, "webhook") ||
		asciiContainsFold(cpath, "callback") ||
		asciiContainsFold(cpath, "integration") ||
		asciiContainsFold(cpath, "hook")
}

func isGQLIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isGQLIdentCont(c byte) bool {
	return isGQLIdentStart(c) || (c >= '0' && c <= '9')
}

// skipGQLIgnored skips all GraphQL §2.1.7 Ignored tokens: Space, Tab, CR, LF, Comma (','), and # comments!
func skipGQLIgnored(b []byte, pos int) int {
	n := len(b)
	for pos < n {
		c := b[pos]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' {
			pos++
			continue
		}
		if c == '#' {
			pos++
			for pos < n && b[pos] != '\n' && b[pos] != '\r' {
				pos++
			}
			continue
		}
		break
	}
	return pos
}

func isReservedGQLKeyword(b []byte) bool {
	return bytesEqualFoldStr(b, "on") ||
		bytesEqualFoldStr(b, "query") ||
		bytesEqualFoldStr(b, "mutation") ||
		bytesEqualFoldStr(b, "subscription") ||
		bytesEqualFoldStr(b, "fragment")
}

func hasGQLIntrospectionBytes(b []byte) bool {
	if bytesContainsFold(b, "__schema") || bytesContainsFold(b, "introspectionquery") {
		return true
	}
	// Match __type followed by optional Ignored whitespace/comma + '(' or '{' (or end of selection)
	n := len(b)
	for i := 0; i+6 <= n; i++ {
		if b[i] == '_' && b[i+1] == '_' && bytesEqualFoldStr(b[i:i+6], "__type") {
			if i > 0 && isGQLIdentCont(b[i-1]) {
				continue
			}
			after := skipGQLIgnored(b, i+6)
			if after >= n || !isGQLIdentCont(b[after]) {
				return true
			}
		}
	}
	return false
}

type gqlScanState struct {
	braceDepth int
	parenDepth int
	inComment  bool
	inStr      bool
	inBlockStr bool
}

// countGraphQLAliasesStream counts GraphQL SelectionSet field aliases (`alias : field`)
// across decoded GraphQL query chunks while preserving `(braceDepth, parenDepth, inComment, inStr, inBlockStr)`
// state across chunk boundaries with 0 heap allocations (A2-P1-1 / A3-P1-3).
func countGraphQLAliasesStream(b []byte, st gqlScanState) (int, gqlScanState) {
	n := len(b)
	aliases := 0
	i := 0
	for i < n {
		if st.inComment {
			for i < n && b[i] != '\n' && b[i] != '\r' {
				i++
			}
			if i >= n {
				return aliases, st
			}
			st.inComment = false
			i++
			continue
		}
		if st.inBlockStr {
			for i < n {
				if b[i] == '\\' && i+3 < n && b[i+1] == '"' && b[i+2] == '"' && b[i+3] == '"' {
					i += 4
					continue
				}
				if i+2 < n && b[i] == '"' && b[i+1] == '"' && b[i+2] == '"' {
					st.inBlockStr = false
					i += 3
					break
				}
				i++
			}
			continue
		}
		if st.inStr {
			for i < n {
				if b[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if b[i] == '"' {
					st.inStr = false
					i++
					break
				}
				i++
			}
			continue
		}

		// Skip Ignored whitespace / commas; enter comment state on '#'
		for i < n && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n' || b[i] == ',') {
			i++
		}
		if i >= n {
			break
		}
		c := b[i]
		if c == '#' {
			st.inComment = true
			i++
			continue
		}
		if c == '"' {
			if i+2 < n && b[i+1] == '"' && b[i+2] == '"' {
				st.inBlockStr = true
				i += 3
				continue
			}
			st.inStr = true
			i++
			continue
		}
		if c == '(' {
			st.parenDepth++
			i++
			continue
		}
		if c == ')' {
			if st.parenDepth > 0 {
				st.parenDepth--
			}
			i++
			continue
		}
		if c == '{' {
			st.braceDepth++
			i++
			continue
		}
		if c == '}' {
			if st.braceDepth > 0 {
				st.braceDepth--
			}
			i++
			continue
		}
		// Inside a SelectionSet (braceDepth > 0) and outside field/directive Arguments (parenDepth == 0),
		// any `ident1 : ident2` (with Ignored spaces/commas/comments allowed) is strictly a Field Alias!
		if st.braceDepth > 0 && st.parenDepth == 0 && isGQLIdentStart(c) {
			j := i + 1
			for j < n && isGQLIdentCont(b[j]) {
				j++
			}
			ident := b[i:j]
			k := skipGQLIgnored(b, j)
			if k < n && b[k] == ':' && !isReservedGQLKeyword(ident) {
				afterColon := skipGQLIgnored(b, k+1)
				if afterColon < n && isGQLIdentStart(b[afterColon]) {
					aliases++
					if aliases >= 12 {
						return aliases, st
					}
					i = afterColon
					continue
				}
			}
			i = j
			continue
		}
		i++
	}
	return aliases, st
}

func countGraphQLAliasesRawBytes(b []byte) int {
	a, _ := countGraphQLAliasesStream(b, gqlScanState{})
	return a
}

func skipJSONWS(s string, pos, n int) int {
	for pos < n && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n') {
		pos++
	}
	return pos
}

func skipJSONStringEnd(s string, quotePos, n int) int {
	j := quotePos + 1
	for j < n {
		if s[j] == '\\' && j+1 < n {
			j += 2
			continue
		}
		if s[j] == '"' {
			return j
		}
		j++
	}
	return n
}

func skipJSONValue(s string, pos, n int) int {
	pos = skipJSONWS(s, pos, n)
	if pos >= n {
		return n
	}
	switch s[pos] {
	case '"':
		end := skipJSONStringEnd(s, pos, n)
		if end < n {
			return end + 1
		}
		return n
	case '{', '[':
		open := s[pos]
		closeCh := byte('}')
		if open == '[' {
			closeCh = ']'
		}
		depth := 1
		j := pos + 1
		for j < n && depth > 0 {
			if s[j] == '"' {
				end := skipJSONStringEnd(s, j, n)
				if end < n {
					j = end + 1
				} else {
					return n
				}
				continue
			}
			if s[j] == open {
				depth++
			} else if s[j] == closeCh {
				depth--
			}
			j++
		}
		return j
	default:
		j := pos
		for j < n && s[j] != ',' && s[j] != '}' && s[j] != ']' && s[j] != ' ' && s[j] != '\t' && s[j] != '\r' && s[j] != '\n' {
			j++
		}
		return j
	}
}

func unescapeJSONChunk(dst *[2048]byte, raw string) int {
	n := len(raw)
	out := 0
	for i := 0; i < n && out < len(dst); i++ {
		c := raw[i]
		if c != '\\' || i+1 >= n {
			dst[out] = c
			out++
			continue
		}
		i++
		esc := raw[i]
		switch esc {
		case '"', '\\', '/':
			dst[out] = esc
			out++
		case 'n':
			dst[out] = '\n'
			out++
		case 'r':
			dst[out] = '\r'
			out++
		case 't':
			dst[out] = '\t'
			out++
		case 'u':
			if i+4 < n {
				h0, ok0 := decodeHexNibble(raw[i+1])
				h1, ok1 := decodeHexNibble(raw[i+2])
				h2, ok2 := decodeHexNibble(raw[i+3])
				h3, ok3 := decodeHexNibble(raw[i+4])
				if ok0 && ok1 && ok2 && ok3 {
					cp := (uint16(h0) << 12) | (uint16(h1) << 8) | (uint16(h2) << 4) | uint16(h3)
					i += 4
					if cp < 0x80 {
						dst[out] = byte(cp)
						out++
						continue
					}
				}
			}
			dst[out] = 'u'
			out++
		default:
			dst[out] = esc
			out++
		}
	}
	return out
}

// findSafeGQLChunkEnd chooses a non-overlapping chunk boundary in raw[off:maxEnd] that
// never splits an escape sequence (\uXXXX / %XX) or an `ident1 : ident2` alias token.
func findSafeGQLChunkEnd(raw string, off, maxEnd int) int {
	if maxEnd >= len(raw) {
		return len(raw)
	}
	minEnd := off + 1024
	if minEnd > maxEnd {
		minEnd = off + 1
	}
	for cut := maxEnd; cut >= minEnd; cut-- {
		c := raw[cut-1]
		// Never cut right after '\' or inside '\uXXXX' or '%XX'
		if c == '\\' || c == '%' || (cut >= 2 && raw[cut-2] == '%') {
			continue
		}
		if cut >= 6 {
			inUEsc := false
			for back := 2; back <= 5; back++ {
				if raw[cut-back] == '\\' && cut-back+1 < len(raw) && raw[cut-back+1] == 'u' {
					inUEsc = true
					break
				}
			}
			if inUEsc {
				continue
			}
		}
		// Structural delimiters '{', '}', '(', ')' are always safe alias boundaries when unescaped!
		if (c == '{' || c == '}' || c == '(' || c == ')') && !(cut >= 2 && raw[cut-2] == '\\') {
			return cut
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' {
			// Ensure this whitespace does not sit inside `ident : ident`!
			bPos := cut - 1
			for bPos > off && (raw[bPos-1] == ' ' || raw[bPos-1] == '\t' || raw[bPos-1] == '\n' || raw[bPos-1] == '\r' || raw[bPos-1] == ',') {
				bPos--
			}
			if bPos > off && raw[bPos-1] == ':' {
				continue
			}
			fPos := cut
			for fPos < len(raw) && (raw[fPos] == ' ' || raw[fPos] == '\t' || raw[fPos] == '\n' || raw[fPos] == '\r' || raw[fPos] == ',') {
				fPos++
			}
			if fPos < len(raw) && raw[fPos] == ':' {
				continue
			}
			return cut
		}
	}
	end := maxEnd
	for end < len(raw) && end > off+1 && raw[end-1] == '\\' {
		end--
	}
	return end
}

func inspectGQLQueryString(raw string) (introspect bool, aliases int) {
	if raw == "" {
		return false, 0
	}
	if strings.IndexByte(raw, '\\') < 0 && strings.IndexByte(raw, '%') < 0 {
		b := unsafe.Slice(unsafe.StringData(raw), len(raw))
		return hasGQLIntrospectionBytes(b), countGraphQLAliasesRawBytes(b)
	}
	var win [2048]byte
	var introBuf [2080]byte
	var prevTail [32]byte
	prevTailN := 0
	totalAliases := 0
	sawIntrospect := false
	var st gqlScanState
	hasPct := strings.IndexByte(raw, '%') >= 0

	for off := 0; off < len(raw); {
		maxEnd := off + 1920
		if maxEnd > len(raw) {
			maxEnd = len(raw)
		}
		end := findSafeGQLChunkEnd(raw, off, maxEnd)
		if end <= off {
			end = maxEnd
		}
		var wN int
		if hasPct && strings.IndexByte(raw[off:end], '%') >= 0 {
			wN = unescapeWindowInPlace(&win, raw[off:end])
		} else {
			wN = unescapeJSONChunk(&win, raw[off:end])
		}
		if !sawIntrospect && wN > 0 {
			copy(introBuf[:prevTailN], prevTail[:prevTailN])
			copy(introBuf[prevTailN:prevTailN+wN], win[:wN])
			if hasGQLIntrospectionBytes(introBuf[:prevTailN+wN]) {
				sawIntrospect = true
			}
			if wN >= len(prevTail) {
				copy(prevTail[:], win[wN-len(prevTail):wN])
				prevTailN = len(prevTail)
			} else {
				copy(prevTail[:wN], win[:wN])
				prevTailN = wN
			}
		}
		if totalAliases < 12 && wN > 0 {
			var a int
			a, st = countGraphQLAliasesStream(win[:wN], st)
			totalAliases += a
		}
		if totalAliases >= 12 && sawIntrospect {
			break
		}
		off = end
	}
	return sawIntrospect, totalAliases
}

func scanJSONObjectQueryFields(s string, objPos, n int) (nextPos int, introspect bool, aliases int) {
	pos := skipJSONWS(s, objPos+1, n)
	for pos < n {
		if s[pos] == '}' {
			return pos + 1, introspect, aliases
		}
		if s[pos] == ',' {
			pos = skipJSONWS(s, pos+1, n)
			continue
		}
		if s[pos] != '"' {
			return n, introspect, aliases
		}
		keyEnd := skipJSONStringEnd(s, pos, n)
		if keyEnd >= n {
			return n, introspect, aliases
		}
		keyRaw := s[pos+1 : keyEnd]
		isQueryKey := asciiEqualFold(keyRaw, "query")
		if !isQueryKey && strings.IndexByte(keyRaw, '\\') >= 0 {
			var kBuf [256]byte
			uk := unescapeJSONStringStack(&kBuf, unsafe.Slice(unsafe.StringData(keyRaw), len(keyRaw)))
			isQueryKey = bytesEqualFoldStr(uk, "query")
		}
		pos = skipJSONWS(s, keyEnd+1, n)
		if pos >= n || s[pos] != ':' {
			return n, introspect, aliases
		}
		pos = skipJSONWS(s, pos+1, n)
		if pos >= n {
			return n, introspect, aliases
		}
		if isQueryKey && s[pos] == '"' {
			valEnd := skipJSONStringEnd(s, pos, n)
			valStr := s[pos+1 : valEnd]
			intr, al := inspectGQLQueryString(valStr)
			if intr {
				introspect = true
			}
			aliases += al
			if valEnd < n {
				pos = valEnd + 1
			} else {
				pos = n
			}
		} else {
			pos = skipJSONValue(s, pos, n)
		}
		pos = skipJSONWS(s, pos, n)
	}
	return n, introspect, aliases
}

func analyzeGraphQLBody(s string) (introspect bool, aliases int, batchOps int) {
	n := len(s)
	if n > 65536 {
		n = 65536
		s = s[:65536]
	}
	pos := skipJSONWS(s, 0, n)
	if pos >= n {
		return false, 0, 0
	}
	// 1. JSON Array Batching: [{"query":"..."}, {"query":"..."}, ...]
	if s[pos] == '[' {
		p := skipJSONWS(s, pos+1, n)
		for p < n && s[p] != ']' {
			if s[p] == ',' {
				p = skipJSONWS(s, p+1, n)
				continue
			}
			if s[p] == '{' {
				batchOps++
				nextP, intr, al := scanJSONObjectQueryFields(s, p, n)
				if intr {
					introspect = true
				}
				aliases += al
				p = skipJSONWS(s, nextP, n)
			} else {
				p = skipJSONWS(s, skipJSONValue(s, p, n), n)
			}
		}
		return introspect, aliases, batchOps
	}
	// 2. JSON Object: {"query":"...", "variables":{...}} — ONLY inspect "query" key (0% variables FPR!)
	if s[pos] == '{' {
		afterBrace := skipJSONWS(s, pos+1, n)
		if afterBrace < n && s[afterBrace] == '"' {
			_, intr, al := scanJSONObjectQueryFields(s, pos, n)
			return intr, al, 1
		}
	}
	// 3. Raw GraphQL query (e.g. Content-Type: application/graphql)
	intr, al := inspectGQLQueryString(s)
	return intr, al, 1
}

func analyzeGraphQLRawQuery(rawQuery string) (introspect bool, aliases int) {
	if rawQuery == "" {
		return false, 0
	}
	if len(rawQuery) > 65536 {
		rawQuery = rawQuery[:65536]
	}
	// Extract query=... parameter if present; otherwise scan rawQuery directly.
	q := rawQuery
	for len(q) > 0 {
		amp := strings.IndexByte(q, '&')
		var kv string
		if amp >= 0 {
			kv = q[:amp]
			q = q[amp+1:]
		} else {
			kv = q
			q = ""
		}
		if eq := strings.IndexByte(kv, '='); eq > 0 && asciiEqualFold(kv[:eq], "query") {
			return inspectGQLQueryString(kv[eq+1:])
		}
	}
	return inspectGQLQueryString(rawQuery)
}

// countGraphQLAliases preserves package helper compatibility for unit/fuzz callers.
func countGraphQLAliases(s string) int {
	_, aliases, _ := analyzeGraphQLBody(s)
	return aliases
}

func hasGQLPathSegment(cpath string) bool {
	if asciiContainsFold(cpath, "graphql") {
		return true
	}
	// Match /gql, /gql/..., /api/gql, /v1/gql/... without matching /gqlx
	n := len(cpath)
	for i := 0; i+4 <= n; i++ {
		if cpath[i] == '/' && asciiEqualFold(cpath[i+1:i+4], "gql") {
			if i+4 == n || cpath[i+4] == '/' {
				return true
			}
		}
	}
	return false
}

func isGraphQLCandidateWithCT(hasGQLCT bool, cpath, rawQuery, body string) bool {
	if hasGQLCT || hasGQLPathSegment(cpath) {
		return true
	}
	if body != "" && (asciiContainsFold(body, "__schema") || asciiContainsFold(body, "__type") ||
		asciiContainsFold(body, "IntrospectionQuery") || asciiContainsFold(body, "\\u005f")) {
		return true
	}
	if rawQuery != "" && (asciiContainsFold(rawQuery, "__schema") || asciiContainsFold(rawQuery, "__type") ||
		asciiContainsFold(rawQuery, "IntrospectionQuery") || asciiContainsFold(rawQuery, "%5f")) {
		return true
	}
	return false
}

func isJWTInspectHeader(k string) bool {
	switch k {
	case "Authorization", "Cookie", "Proxy-Authorization", "X-Auth-Token", "X-Access-Token", "X-Jwt-Assertion", "X-Id-Token":
		return true
	case "Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Connection",
		"Content-Length", "Content-Type", "Referer", "Origin",
		"Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-Site",
		"Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform", "Upgrade-Insecure-Requests":
		return false
	}
	return asciiEqualFold(k, "Authorization") ||
		asciiEqualFold(k, "Proxy-Authorization") ||
		asciiEqualFold(k, "Cookie") ||
		asciiEqualFold(k, "X-Auth-Token") ||
		asciiEqualFold(k, "X-Access-Token") ||
		asciiEqualFold(k, "X-Jwt-Assertion") ||
		asciiEqualFold(k, "X-Id-Token")
}

// InspectAgentic performs zero-allocation (`0 B/op`, `0 allocs/op`) inspection for
// OAST/IMDS SSRF probes, dual-use webhook sinks, JWT header tampering, and GraphQL
// introspection / alias-batching / batch-array attacks.
func InspectAgentic(r *http.Request, cpath, body string, opts AgenticOptions) AgenticResult {
	var res AgenticResult
	if opts.RouteAllow {
		return res
	}
	rawQuery := ""
	reqHost := ""
	if r != nil {
		reqHost = r.Host
		if r.URL != nil {
			rawQuery = r.URL.RawQuery
		}
	}

	skipSSRF := isClassSkipped(opts.SkipPayloadClasses, "ssrf")
	skipJWT := isClassSkipped(opts.SkipPayloadClasses, "jwt")
	skipGQL := opts.RouteMonitor || isClassSkipped(opts.SkipPayloadClasses, "graphql")

	var oastDom, whDom, jwtDetail, agentHdrDetail string
	var oastHit, whHit, jwtHit, agentHdrHit, hasGQLCT bool
	checkWebhook := !skipSSRF && !opts.RouteMonitor && !isWebhookIntegrationPath(cpath)

	if !skipSSRF {
		if rawQuery != "" {
			oastDom, oastHit = scanOffensiveOAST(rawQuery)
		}
		if !oastHit && body != "" {
			oastDom, oastHit = scanOffensiveOAST(body)
		}
		if !oastHit {
			oastDom, oastHit = scanOffensiveOAST(cpath)
		}
		if !oastHit && checkWebhook {
			if rawQuery != "" {
				whDom, whHit = scanWebhookSink(rawQuery)
			}
			if !whHit && body != "" {
				whDom, whHit = scanWebhookSink(body)
			}
		}
	}

	// Single unified r.Header pass covering OAST/IMDS, Webhook sinks, JWT headers, agent headers, and Content-Type!
	if r != nil && len(r.Header) > 0 {
		for k, vals := range r.Header {
			if !opts.RouteMonitor && !agentHdrHit && len(k) >= 7 && (k[0] == 'X' || k[0] == 'x') && k[1] == '-' {
				if det, ok := detectAgentHeaderName(k); ok {
					agentHdrDetail, agentHdrHit = det, true
				}
			}
			if !skipGQL && !hasGQLCT && (k == "Content-Type" || asciiEqualFold(k, "Content-Type")) {
				for _, v := range vals {
					if asciiContainsFold(v, "application/graphql") {
						hasGQLCT = true
						break
					}
				}
			}
			if !skipJWT && !jwtHit && isJWTInspectHeader(k) {
				for _, v := range vals {
					if d, ok := InspectJWTString(v, reqHost); ok {
						jwtDetail, jwtHit = d, true
						break
					}
				}
			}
			if !skipSSRF && !oastHit {
				switch k {
				case "Host", "Accept", "Accept-Language", "Accept-Encoding", "Connection",
					"Content-Length", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-Site",
					"Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform", "Upgrade-Insecure-Requests":
					continue
				case "Authorization":
					if len(vals) == 1 && asciiHasPrefixFold(vals[0], "Bearer eyJ") &&
						strings.IndexByte(vals[0], ':') < 0 && strings.IndexByte(vals[0], '%') < 0 &&
						strings.IndexByte(vals[0], '\\') < 0 && strings.IndexByte(vals[0], '/') < 0 {
						continue
					}
				}
				if asciiEqualFold(k, "Host") {
					continue
				}
				skipWH := !checkWebhook || whHit || k == "Referer" || k == "Origin" || asciiEqualFold(k, "Referer") || asciiEqualFold(k, "Origin")
				for _, v := range vals {
					if len(v) < 7 {
						continue
					}
					if dom, ok := scanOffensiveOAST(v); ok {
						oastDom, oastHit = dom, true
						break
					}
					if !skipWH && len(v) >= 11 {
						if dom, ok := scanWebhookSink(v); ok {
							whDom, whHit = dom, true
						}
					}
				}
			}
		}
	}

	if !skipSSRF {
		if oastHit {
			res.OASTDomain = oastDom
			res.ExploitClass = "oast_ssrf"
			res.add(Finding{
				Name:   "oast_ssrf_probe",
				Points: 75,
				Detail: oastDom,
				Tag:    "oast_probe",
			})
		} else if whHit {
			res.add(Finding{
				Name:   "webhook_sink_probe",
				Points: 15,
				Detail: whDom,
				Once:   true,
			})
		}
	}

	if !skipJWT {
		if !jwtHit && rawQuery != "" {
			jwtDetail, jwtHit = InspectJWTString(rawQuery, reqHost)
		}
		if !jwtHit && body != "" {
			jwtDetail, jwtHit = InspectJWTString(body, reqHost)
		}
		if jwtHit {
			if res.ExploitClass == "" {
				res.ExploitClass = "jwt_tamper"
			}
			res.add(Finding{
				Name:   "jwt_tamper",
				Points: 65,
				Detail: jwtDetail,
				Tag:    "attacker",
			})
		}
	}

	// 3. GraphQL Introspection, Alias Batching & Batch-Array Amplification (A2-P1-1)
	if !skipGQL && isGraphQLCandidateWithCT(hasGQLCT, cpath, rawQuery, body) {
		var sawIntrospect bool
		var aliases, batchOps int
		if body != "" {
			sawIntrospect, aliases, batchOps = analyzeGraphQLBody(body)
		}
		if rawQuery != "" && (!sawIntrospect || aliases < 12) {
			qIntr, qAl := analyzeGraphQLRawQuery(rawQuery)
			if qIntr {
				sawIntrospect = true
			}
			if qAl > aliases {
				aliases = qAl
			}
		}
		if !opts.AllowGraphQLIntrospection && sawIntrospect {
			if res.ExploitClass == "" {
				res.ExploitClass = "graphql_introspect"
			}
			res.add(Finding{
				Name:   "graphql_introspect",
				Points: 35,
				Detail: "graphql schema introspection query",
				Tag:    "scanner",
				Once:   true,
			})
		}
		if aliases >= 12 {
			if res.ExploitClass == "" {
				res.ExploitClass = "graphql_alias_batch"
			}
			res.add(Finding{
				Name:   "graphql_alias_batch",
				Points: 45,
				Detail: "graphql >=12 field alias batching amplification",
				Tag:    "attacker",
			})
		}
		if batchOps >= 10 {
			if res.ExploitClass == "" {
				res.ExploitClass = "graphql_batch_abuse"
			}
			res.add(Finding{
				Name:   "graphql_batch_abuse",
				Points: 45,
				Detail: "graphql >=10 batch array operations",
				Tag:    "attacker",
			})
		}
	}

	if agentHdrHit {
		if res.ExploitClass == "" {
			res.ExploitClass = "agent_probe"
		}
		res.add(Finding{
			Name:   "agent_header",
			Points: 65,
			Detail: agentHdrDetail,
			Tag:    "scanner",
			Once:   true,
		})
	}

	return res
}

func detectAgentHeaderName(k string) (string, bool) {
	switch {
	case asciiHasPrefixFold(k, "X-Artex-"):
		return "x-artex agent header", true
	case asciiHasPrefixFold(k, "X-Strix-"):
		return "x-strix agent header", true
	case asciiHasPrefixFold(k, "X-Pentagi-"):
		return "x-pentagi agent header", true
	case asciiHasPrefixFold(k, "X-Shannon-"):
		return "x-shannon agent header", true
	case asciiHasPrefixFold(k, "X-Xbow-"):
		return "x-xbow agent header", true
	case asciiHasPrefixFold(k, "X-Caido-"):
		return "x-caido proxy header", true
	case asciiHasPrefixFold(k, "X-Scopeweaver-"):
		return "x-scopeweaver agent header", true
	case asciiHasPrefixFold(k, "X-Hexstrike-"):
		return "x-hexstrike agent header", true
	case asciiHasPrefixFold(k, "X-Vulnhuntr-"):
		return "x-vulnhuntr agent header", true
	default:
		return "", false
	}
}
