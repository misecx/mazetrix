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

// AgenticResult holds up to 8 findings on the stack so InspectAgentic allocates 0 B/op.
type AgenticResult struct {
	Findings     [8]Finding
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
	if len(hostPart) == len(cleanReq) {
		exact := true
		for i := 0; i < len(cleanReq); i++ {
			if toLowerASCII(hostPart[i]) != toLowerASCII(cleanReq[i]) {
				exact = false
				break
			}
		}
		if exact {
			return false
		}
	}
	if sameRegistrableParentDomainBytes(hostPart, cleanReq) {
		return false
	}
	return true
}

func isIPv4OrColonBytes(h []byte) bool {
	if len(h) == 0 {
		return true
	}
	allDigitsDots := true
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c == ':' {
			return true
		}
		if !((c >= '0' && c <= '9') || c == '.') {
			allDigitsDots = false
		}
	}
	return allDigitsDots
}

func isTwoPartPublicCCTLDBytes(second, tld []byte) bool {
	if len(tld) != 2 {
		return false
	}
	return bytesEqualFoldStr(second, "com") ||
		bytesEqualFoldStr(second, "co") ||
		bytesEqualFoldStr(second, "net") ||
		bytesEqualFoldStr(second, "org") ||
		bytesEqualFoldStr(second, "gov") ||
		bytesEqualFoldStr(second, "edu") ||
		bytesEqualFoldStr(second, "ac")
}

func isMultiTenantPublicSuffixBytes(reg []byte) bool {
	for _, pub := range [...]string{
		"pages.dev", "vercel.app", "netlify.app", "github.io", "workers.dev",
		"herokuapp.com", "amazonaws.com", "cloudfront.net", "azurewebsites.net",
		"ngrok.io", "ngrok-free.app", "onrender.com", "fly.dev", "web.app", "firebaseapp.com",
	} {
		if bytesEqualFoldStr(reg, pub) {
			return true
		}
	}
	return false
}

func registrableParentDomainBytes(h []byte) ([]byte, bool) {
	if len(h) < 4 || isIPv4OrColonBytes(h) {
		return nil, false
	}
	lastDot := bytes.LastIndexByte(h, '.')
	if lastDot <= 0 || lastDot == len(h)-1 {
		return nil, false
	}
	tld := h[lastDot+1:]
	prefix := h[:lastDot]
	prevDot := bytes.LastIndexByte(prefix, '.')
	if prevDot < 0 {
		if isMultiTenantPublicSuffixBytes(h) {
			return nil, false
		}
		return h, true
	}
	second := prefix[prevDot+1:]
	if isTwoPartPublicCCTLDBytes(second, tld) {
		beforeSecond := prefix[:prevDot]
		if beforeSecondLen := len(beforeSecond); beforeSecondLen == 0 {
			return nil, false
		}
		if thirdDot := bytes.LastIndexByte(beforeSecond, '.'); thirdDot >= 0 {
			reg := h[thirdDot+1:]
			if isMultiTenantPublicSuffixBytes(reg) {
				return nil, false
			}
			return reg, true
		}
		if isMultiTenantPublicSuffixBytes(h) {
			return nil, false
		}
		return h, true
	}
	reg := h[prevDot+1:]
	if isMultiTenantPublicSuffixBytes(reg) {
		return nil, false
	}
	return reg, true
}

func sameRegistrableParentDomainBytes(hostA []byte, reqHostClean string) bool {
	hostB := unsafe.Slice(unsafe.StringData(reqHostClean), len(reqHostClean))
	regA, okA := registrableParentDomainBytes(hostA)
	if !okA {
		return false
	}
	regB, okB := registrableParentDomainBytes(hostB)
	if !okB || len(regA) != len(regB) {
		return false
	}
	for i := 0; i < len(regA); i++ {
		if toLowerASCII(regA[i]) != toLowerASCII(regB[i]) {
			return false
		}
	}
	return true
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

func isSuspiciousJWTKeyURL(urlBytes []byte, reqHost string) bool {
	if urlHostMismatchesReqHost(urlBytes, reqHost) {
		return true
	}
	if bytesContainsFold(urlBytes, "..") || bytesContainsFold(urlBytes, "%2e%2e") {
		return true
	}
	if _, _, _, ok := scanOffensiveOASTBytes(urlBytes); ok {
		return true
	}
	// Reject open-redirect / nested scheme URLs after the initial scheme+authority.
	s := 0
	if len(urlBytes) >= 7 && bytesContainsFold(urlBytes[:7], "http://") {
		s = 7
	} else if len(urlBytes) >= 8 && bytesContainsFold(urlBytes[:8], "https://") {
		s = 8
	} else if len(urlBytes) >= 2 && urlBytes[0] == '/' && urlBytes[1] == '/' {
		s = 2
	}
	if s > 0 {
		rest := urlBytes[s:]
		if slash := bytes.IndexByte(rest, '/'); slash >= 0 {
			tail := rest[slash:]
			if bytesContainsFold(tail, "http://") || bytesContainsFold(tail, "https://") ||
				bytesContainsFold(tail, "http%3a") || bytesContainsFold(tail, "https%3a") ||
				bytes.Contains(tail, []byte("//")) {
				return true
			}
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
		case '%':
			if i+5 < len(kid) && bytesHasPrefixFold(kid[i:], "%2e%2e") {
				return true
			}
		case '{':
			if i+1 < len(kid) && kid[i+1] == '{' {
				return true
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
			if i+1 < len(kid) && (kid[i+1] == '(' || kid[i+1] == '{') {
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
	if hasDotDot && (bytesContainsFold(kid, "../") || bytesContainsFold(kid, "..\\") || bytesEqualFoldStr(kid, "..")) {
		return true
	}
	if hasSlash && len(kid) >= 5 && (bytesContainsFold(kid, "/dev/null") || bytesContainsFold(kid, "/proc/") || bytesContainsFold(kid, "/etc/") || bytesContainsFold(kid, "/var/")) {
		return true
	}
	if bytesContainsFold(kid, "c:\\") || bytesContainsFold(kid, "sleep(") || bytesContainsFold(kid, "pg_sleep") || bytesContainsFold(kid, "waitfor") {
		return true
	}
	if hasDelim && len(kid) >= 6 && (hasBoundedSQLWordBytes(kid, "union") || hasBoundedSQLWordBytes(kid, "select")) {
		return true
	}
	return false
}

const (
	jwtKeyNone uint8 = 0
	jwtKeyAlg  uint8 = 1
	jwtKeyJKU  uint8 = 2
	jwtKeyX5U  uint8 = 3
	jwtKeyKID  uint8 = 4
	jwtKeyJWK  uint8 = 5
	jwtKeyX5C  uint8 = 6
	jwtKeyTyp  uint8 = 7
)

const (
	jwtStateRoot uint8 = iota
	jwtStateObjKeyOrEnd
	jwtStateAfterKey
	jwtStateValue
	jwtStatePrimitive
	jwtStateAfterValue
	jwtStateInString
)

const (
	jwtStrSkipVal uint8 = iota
	jwtStrSkipKey
	jwtStrKey
	jwtStrTopVal
	jwtStrX5CElem
)

func classifyJWTHeaderKey(key []byte) uint8 {
	if len(key) != 3 {
		return jwtKeyNone
	}
	k0, k1, k2 := toLowerASCII(key[0]), toLowerASCII(key[1]), toLowerASCII(key[2])
	switch {
	case k0 == 'a' && k1 == 'l' && k2 == 'g':
		return jwtKeyAlg
	case k0 == 'j' && k1 == 'k' && k2 == 'u':
		return jwtKeyJKU
	case k0 == 'x' && k1 == '5' && k2 == 'u':
		return jwtKeyX5U
	case k0 == 'k' && k1 == 'i' && k2 == 'd':
		return jwtKeyKID
	case k0 == 'j' && k1 == 'w' && k2 == 'k':
		return jwtKeyJWK
	case k0 == 'x' && k1 == '5' && k2 == 'c':
		return jwtKeyX5C
	case k0 == 't' && k1 == 'y' && k2 == 'p':
		return jwtKeyTyp
	default:
		return jwtKeyNone
	}
}

// jwtJSONScanner is a zero-allocation streaming RFC 8259 JSON lexer for JOSE headers.
// Maintaining container nesting and string/escape state across sequential base64 chunks
// eliminates both quote-parity inversion on JSON arrays/strings and chunk-boundary splits.
type jwtJSONScanner struct {
	arrayMask      uint64
	strBuf         [256]byte
	strLen         int
	x5cTotalLen    int
	uAcc           uint16
	depth          uint8
	state          uint8
	curKind        uint8
	strRole        uint8
	uRem           uint8
	inEsc          bool
	strOverflow    bool
	x5cArray       bool
	x5cBadChar     bool
	sawEmbeddedJWK bool
	exemptJWKTyp   bool
	done           bool
}

func (sc *jwtJSONScanner) isCurrentArray() bool {
	if sc.depth == 0 {
		return false
	}
	return (sc.arrayMask & (uint64(1) << (sc.depth - 1))) != 0
}

func (sc *jwtJSONScanner) popContainer() {
	if sc.depth == 0 {
		sc.done = true
		return
	}
	if sc.depth == 2 {
		sc.x5cArray = false
	}
	sc.depth--
	sc.curKind = jwtKeyNone
	if sc.depth == 0 {
		sc.done = true
	} else {
		sc.state = jwtStateAfterValue
	}
}

func (sc *jwtJSONScanner) appendStrByte(c byte) {
	if sc.strRole == jwtStrX5CElem {
		sc.x5cTotalLen++
		if !isB64URLChar(c) && c != '\r' && c != '\n' {
			sc.x5cBadChar = true
		}
	}
	if sc.strLen < len(sc.strBuf) {
		sc.strBuf[sc.strLen] = c
		sc.strLen++
	} else {
		sc.strOverflow = true
	}
}

func isValidDERX5CCert(prefix []byte, totalLen int, badChar bool) bool {
	if badChar || totalLen < 16 {
		return false
	}
	p := 0
	for p < len(prefix) && (prefix[p] == '\r' || prefix[p] == '\n') {
		p++
	}
	// Every ASN.1 DER X.509 Certificate begins with SEQUENCE (0x30 0x81..0x84), which Base64-encodes to "MI...".
	return p+1 < len(prefix) && prefix[p] == 'M' && prefix[p+1] == 'I'
}

func (sc *jwtJSONScanner) appendUnicodePoint(cp uint16) {
	if cp < 0x80 {
		sc.appendStrByte(byte(cp))
	} else if cp < 0x800 {
		sc.appendStrByte(byte(0xc0 | (cp >> 6)))
		sc.appendStrByte(byte(0x80 | (cp & 0x3f)))
	} else {
		sc.appendStrByte(byte(0xe0 | (cp >> 12)))
		sc.appendStrByte(byte(0x80 | ((cp >> 6) & 0x3f)))
		sc.appendStrByte(byte(0x80 | (cp & 0x3f)))
	}
}

func trimJWTASCIIWS(val []byte) []byte {
	start := 0
	for start < len(val) && val[start] <= ' ' {
		start++
	}
	end := len(val)
	for end > start && val[end-1] <= ' ' {
		end--
	}
	return val[start:end]
}

func isExemptEmbeddedJWKTyp(val []byte) bool {
	t := trimJWTASCIIWS(val)
	return bytesEqualFoldStr(t, "dpop+jwt") ||
		bytesEqualFoldStr(t, "application/dpop+jwt") ||
		bytesEqualFoldStr(t, "openid4vci-proof+jwt") ||
		bytesEqualFoldStr(t, "application/openid4vci-proof+jwt")
}

func evalJWTTopStringField(kind uint8, val []byte, reqHost string) (string, bool) {
	switch kind {
	case jwtKeyAlg:
		t := trimJWTASCIIWS(val)
		if len(t) == 4 && toLowerASCII(t[0]) == 'n' && toLowerASCII(t[1]) == 'o' &&
			toLowerASCII(t[2]) == 'n' && toLowerASCII(t[3]) == 'e' {
			return "jwt alg:none bypass probe", true
		}
	case jwtKeyJKU:
		if isSuspiciousJWTKeyURL(val, reqHost) {
			return "jwt external jku key injection", true
		}
	case jwtKeyX5U:
		if isSuspiciousJWTKeyURL(val, reqHost) {
			return "jwt external x5u key injection", true
		}
	case jwtKeyKID:
		if isSuspiciousKID(val) {
			return "jwt kid traversal/injection probe", true
		}
	}
	return "", false
}

func (sc *jwtJSONScanner) feed(b []byte, reqHost string) (string, bool) {
	n := len(b)
	for i := 0; i < n && !sc.done; {
		switch sc.state {
		case jwtStateInString:
			isSkip := sc.strRole == jwtStrSkipVal || sc.strRole == jwtStrSkipKey
			if sc.uRem > 0 {
				nib, ok := decodeHexNibble(b[i])
				if !ok {
					if !isSkip {
						sc.appendStrByte('u')
					}
					sc.uRem = 0
					continue
				}
				sc.uAcc = (sc.uAcc << 4) | uint16(nib)
				sc.uRem--
				if sc.uRem == 0 && !isSkip {
					sc.appendUnicodePoint(sc.uAcc)
				}
				i++
				continue
			}
			if sc.inEsc {
				sc.inEsc = false
				esc := b[i]
				i++
				if isSkip {
					continue
				}
				switch esc {
				case '"', '\\', '/':
					sc.appendStrByte(esc)
				case 'b':
					sc.appendStrByte('\b')
				case 'f':
					sc.appendStrByte('\f')
				case 'n':
					sc.appendStrByte('\n')
				case 'r':
					sc.appendStrByte('\r')
				case 't':
					sc.appendStrByte('\t')
				case 'u':
					sc.uRem = 4
					sc.uAcc = 0
				default:
					sc.appendStrByte(esc)
				}
				continue
			}
			if isSkip {
				for i < n {
					ch := b[i]
					if ch == '\\' {
						sc.inEsc = true
						i++
						break
					}
					if ch == '"' {
						if sc.strRole == jwtStrSkipKey {
							sc.state = jwtStateAfterKey
						} else {
							sc.state = jwtStateAfterValue
						}
						i++
						break
					}
					i++
				}
				continue
			}
			c := b[i]
			i++
			if c == '\\' {
				sc.inEsc = true
				continue
			}
			if c == '"' {
				if sc.strRole == jwtStrKey {
					if sc.depth == 1 && !sc.strOverflow {
						sc.curKind = classifyJWTHeaderKey(sc.strBuf[:sc.strLen])
					} else {
						sc.curKind = jwtKeyNone
					}
					sc.state = jwtStateAfterKey
				} else if sc.strRole == jwtStrX5CElem {
					if !isValidDERX5CCert(sc.strBuf[:sc.strLen], sc.x5cTotalLen, sc.x5cBadChar) {
						return "jwt malformed/injected x5c header probe", true
					}
					sc.state = jwtStateAfterValue
				} else {
					if sc.curKind == jwtKeyTyp && isExemptEmbeddedJWKTyp(sc.strBuf[:sc.strLen]) {
						sc.exemptJWKTyp = true
					} else if detail, bad := evalJWTTopStringField(sc.curKind, sc.strBuf[:sc.strLen], reqHost); bad {
						return detail, true
					}
					sc.curKind = jwtKeyNone
					sc.state = jwtStateAfterValue
				}
				continue
			}
			sc.appendStrByte(c)

		case jwtStateRoot:
			c := b[i]
			i++
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				continue
			}
			if c == '{' {
				sc.depth = 1
				sc.arrayMask = 0
				sc.state = jwtStateObjKeyOrEnd
			} else {
				sc.done = true
			}

		case jwtStateObjKeyOrEnd:
			c := b[i]
			i++
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				continue
			}
			if c == '}' {
				sc.popContainer()
			} else if c == '"' {
				if sc.depth == 1 {
					sc.strRole = jwtStrKey
				} else {
					sc.strRole = jwtStrSkipKey
				}
				sc.strLen = 0
				sc.strOverflow = false
				sc.inEsc = false
				sc.uRem = 0
				sc.state = jwtStateInString
			} else {
				sc.done = true
			}

		case jwtStateAfterKey:
			c := b[i]
			i++
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				continue
			}
			if c == ':' {
				sc.state = jwtStateValue
			} else {
				sc.done = true
			}

		case jwtStateValue:
			c := b[i]
			i++
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				continue
			}
			switch c {
			case '{':
				if sc.depth == 1 && sc.curKind == jwtKeyJWK {
					sc.sawEmbeddedJWK = true
				}
				if sc.depth == 2 && sc.x5cArray {
					return "jwt malformed/injected x5c header probe", true
				}
				if sc.depth >= 64 {
					sc.done = true
					break
				}
				sc.arrayMask &^= uint64(1) << sc.depth
				sc.depth++
				sc.curKind = jwtKeyNone
				sc.state = jwtStateObjKeyOrEnd
			case '[':
				if sc.depth == 2 && sc.x5cArray {
					return "jwt malformed/injected x5c header probe", true
				}
				if sc.depth >= 64 {
					sc.done = true
					break
				}
				isTopX5C := sc.depth == 1 && sc.curKind == jwtKeyX5C
				sc.arrayMask |= uint64(1) << sc.depth
				sc.depth++
				sc.x5cArray = isTopX5C
				sc.curKind = jwtKeyNone
				sc.state = jwtStateValue
			case ']':
				if sc.isCurrentArray() {
					sc.popContainer()
				} else {
					sc.done = true
				}
			case '"':
				if sc.depth == 2 && sc.x5cArray {
					sc.strRole = jwtStrX5CElem
					sc.x5cTotalLen = 0
					sc.x5cBadChar = false
				} else if sc.depth == 1 && sc.curKind != jwtKeyNone && sc.curKind != jwtKeyJWK && sc.curKind != jwtKeyX5C {
					sc.strRole = jwtStrTopVal
				} else {
					sc.strRole = jwtStrSkipVal
				}
				sc.strLen = 0
				sc.strOverflow = false
				sc.inEsc = false
				sc.uRem = 0
				sc.state = jwtStateInString
			default:
				if sc.depth == 2 && sc.x5cArray {
					return "jwt malformed/injected x5c header probe", true
				}
				if c == 't' || c == 'f' || c == 'n' || c == '-' || (c >= '0' && c <= '9') {
					sc.curKind = jwtKeyNone
					sc.state = jwtStatePrimitive
				} else {
					sc.done = true
				}
			}

		case jwtStatePrimitive:
			c := b[i]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				i++
				sc.state = jwtStateAfterValue
				continue
			}
			if c == ',' || c == '}' || c == ']' {
				sc.state = jwtStateAfterValue
				continue
			}
			i++

		case jwtStateAfterValue:
			c := b[i]
			i++
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				continue
			}
			if c == ',' {
				sc.curKind = jwtKeyNone
				if sc.isCurrentArray() {
					sc.state = jwtStateValue
				} else {
					sc.state = jwtStateObjKeyOrEnd
				}
			} else if c == '}' && !sc.isCurrentArray() {
				sc.popContainer()
			} else if c == ']' && sc.isCurrentArray() {
				sc.popContainer()
			} else {
				sc.done = true
			}
		}
	}
	return "", false
}

func scanJWTHeaderFields(hdr []byte, reqHost string) (string, bool) {
	var sc jwtJSONScanner
	if detail, bad := sc.feed(hdr, reqHost); bad {
		return detail, true
	}
	if sc.sawEmbeddedJWK && !sc.exemptJWKTyp {
		return "jwt embedded jwk self-signed key injection", true
	}
	return "", false
}

func jwtPayloadHasAdminPrivilegeClaim(paySeg string) bool {
	for len(paySeg) > 0 && paySeg[len(paySeg)-1] == '=' {
		paySeg = paySeg[:len(paySeg)-1]
	}
	if len(paySeg) < 8 || (len(paySeg)&3) == 1 {
		return false
	}
	cLen := len(paySeg)
	if cLen > 512 {
		cLen = 512
	}
	var payBuf [384]byte
	pN, ok := decodeBase64URLSlice(payBuf[:], paySeg[:cLen])
	if !ok || pN < 8 {
		return false
	}
	b := payBuf[:pN]
	// Compact scan ignoring ASCII spaces around ':' so both `"role":"admin"` and `"role": "admin"` match with 0 allocs.
	var compact [384]byte
	cN := 0
	for i := 0; i < len(b) && cN < len(compact); i++ {
		if b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n' {
			continue
		}
		compact[cN] = b[i]
		cN++
	}
	cb := compact[:cN]
	return bytesContainsFold(cb, `"role":"admin"`) ||
		bytesContainsFold(cb, `"role":"superadmin"`) ||
		bytesContainsFold(cb, `"sub":"admin"`) ||
		bytesContainsFold(cb, `"is_admin":true`) ||
		bytesContainsFold(cb, `"admin":true`)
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
		if k == payStart {
			continue
		}
		sep2Len := 0
		twoSegCandidate := false
		if k < limit && s[k] == '.' {
			sep2Len = 1
		} else if k+2 < limit && s[k] == '%' && s[k+1] == '2' && (s[k+2] == 'e' || s[k+2] == 'E') {
			sep2Len = 3
		} else if k-payStart >= 8 && (k == limit || !isB64StdBodyChar(s[k])) {
			twoSegCandidate = true
		} else {
			continue
		}

		const jwtChunkB64 = 512
		var hdrBuf [384]byte
		tryDecodeFirstChunk := func(seg string) (string, int, bool) {
			for len(seg) > 0 && seg[len(seg)-1] == '=' {
				seg = seg[:len(seg)-1]
			}
			if len(seg) < 8 || len(seg) > 16384 || (len(seg)&3) == 1 {
				return "", 0, false
			}
			c0 := len(seg)
			if c0 > jwtChunkB64 {
				c0 = jwtChunkB64
			}
			dN, dOK := decodeBase64URLSlice(hdrBuf[:], seg[:c0])
			if !dOK || dN < 6 {
				return "", 0, false
			}
			ws := 0
			for ws < dN && (hdrBuf[ws] == ' ' || hdrBuf[ws] == '\t' || hdrBuf[ws] == '\r' || hdrBuf[ws] == '\n') {
				ws++
			}
			if ws >= dN || hdrBuf[ws] != '{' {
				return "", 0, false
			}
			return seg, dN, true
		}

		if twoSegCandidate {
			// Require payload segment to also decode to JSON '{' so ordinary 'foo.bar' tokens never trigger.
			if _, _, payOK := tryDecodeFirstChunk(s[payStart:k]); !payOK {
				continue
			}
		}

		hdrStart := findJWTHdrStart(s, sep1, false)
		hdrSeg, decN, validJSON := tryDecodeFirstChunk(s[hdrStart:sep1])
		if !validJSON {
			if altStart := findJWTHdrStart(s, sep1, true); altStart != hdrStart {
				hdrSeg, decN, validJSON = tryDecodeFirstChunk(s[altStart:sep1])
			}
		}
		if !validJSON {
			continue
		}
		var sc jwtJSONScanner
		if detail, bad := sc.feed(hdrBuf[:decN], reqHost); bad {
			return detail, true
		}
		// Stream remaining 4-char-aligned Base64 chunks sequentially so quote parity,
		// escapes, and container nesting remain continuous across >384B padded JOSE headers.
		for off := jwtChunkB64; off < len(hdrSeg) && !sc.done; off += jwtChunkB64 {
			cEnd := off + jwtChunkB64
			if cEnd > len(hdrSeg) {
				cEnd = len(hdrSeg)
			}
			wN, wOK := decodeBase64URLSlice(hdrBuf[:], hdrSeg[off:cEnd])
			if !wOK || wN == 0 {
				break
			}
			if detail, bad := sc.feed(hdrBuf[:wN], reqHost); bad {
				return detail, true
			}
		}
		if sc.sawEmbeddedJWK {
			if !sc.exemptJWKTyp || jwtPayloadHasAdminPrivilegeClaim(s[payStart:k]) {
				return "jwt embedded jwk self-signed key injection", true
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
	"192.0.0.192",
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

func isPrivateOrIMDSOctets(a, b, c, d int) bool {
	return a == 127 || a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) ||
		(a == 169 && b == 254) || (a == 100 && b == 100 && c == 100 && d == 200) ||
		(a == 192 && b == 0 && c == 0 && d == 192) || (a == 0 && b == 0 && c == 0 && d == 0)
}

func hasPrivateOrIMDSPrefixBytes(hostPrefix []byte) bool {
	n := len(hostPrefix)
	for i := 0; i < n; i++ {
		if i > 0 && hostPrefix[i-1] != '.' && hostPrefix[i-1] != '-' {
			continue
		}
		// 1. Hexadecimal 8-nibble IPv4 label supported by nip.io / sslip.io (e.g. a9fea9fe.nip.io, 0xa9fea9fe.sslip.io).
		hStart := i
		if hStart+2 < n && hostPrefix[hStart] == '0' && (hostPrefix[hStart+1] == 'x' || hostPrefix[hStart+1] == 'X') {
			hStart += 2
		}
		if hStart+8 <= n && (hStart+8 == n || hostPrefix[hStart+8] == '.' || hostPrefix[hStart+8] == '-') {
			var hb [4]int
			hexOK := true
			for o := 0; o < 4; o++ {
				hi, ok0 := decodeHexNibble(hostPrefix[hStart+o*2])
				lo, ok1 := decodeHexNibble(hostPrefix[hStart+o*2+1])
				if !ok0 || !ok1 {
					hexOK = false
					break
				}
				hb[o] = int((hi << 4) | lo)
			}
			if hexOK && isPrivateOrIMDSOctets(hb[0], hb[1], hb[2], hb[3]) {
				return true
			}
		}
		// 2. Dotted or dashed 4-octet decimal IPv4 label (e.g. 169.254.169.254.nip.io, 169-254-169-254.sslip.io).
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
			if isPrivateOrIMDSOctets(octets[0], octets[1], octets[2], octets[3]) {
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
	if ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 0 && ip4[3] == 192 {
		return "192.0.0.192"
	}
	if ip4[0] == 169 && ip4[1] == 254 && ip4[2] == 170 && ip4[3] == 2 {
		return "169.254.170.2"
	}
	return "169.254.169.254"
}

// unescapeWindowInPlace performs up to 2 passes of %XX + \uXXXX + \/ unescaping inside stack window dst.
func unescapeWindowInPlace(dst *[2048]byte, src string) int {
	return unescapeWindowInPlaceMode(dst, src, false)
}

// unescapeWindowInPlaceMode performs up to 2 passes of %XX + \uXXXX + \/ unescaping inside stack window dst.
// When plusAsSpace is true (URL query strings and application/x-www-form-urlencoded values), literal '+' on
// the wire is converted to ' ' before %XX decoding so %2B remains a literal '+'.
func unescapeWindowInPlaceMode(dst *[2048]byte, src string, plusAsSpace bool) int {
	n := len(src)
	if n > len(dst) {
		n = len(dst)
	}
	out := 0
	for i := 0; i < n && out < len(dst); i++ {
		c := src[i]
		if plusAsSpace && c == '+' {
			dst[out] = ' '
			out++
			continue
		}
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
		} else if c == '&' && i+3 < n && src[i+1] == '#' {
			// Zero-alloc XML/HTML character entity unescaping (&#x68; / &#104;) for OOB/XXE callback payloads.
			if (src[i+2] == 'x' || src[i+2] == 'X') && i+4 < n {
				j := i + 3
				var cp uint32
				digs := 0
				for j < n && digs < 4 {
					nib, okN := decodeHexNibble(src[j])
					if !okN {
						break
					}
					cp = (cp << 4) | uint32(nib)
					j++
					digs++
				}
				if digs > 0 && j < n && src[j] == ';' && cp > 0 && cp < 0x80 {
					dst[out] = byte(cp)
					out++
					i = j
					continue
				}
			} else if src[i+2] >= '0' && src[i+2] <= '9' {
				j := i + 2
				var cp uint32
				digs := 0
				for j < n && src[j] >= '0' && src[j] <= '9' && digs < 3 {
					cp = cp*10 + uint32(src[j]-'0')
					j++
					digs++
				}
				if digs > 0 && j < n && src[j] == ';' && cp > 0 && cp < 0x80 {
					dst[out] = byte(cp)
					out++
					i = j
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
		case '0':
			if dot >= 3 && string(b[dot-3:dot]) == "192" && len(rem) >= 8 && string(rem[:8]) == ".0.0.192" {
				if checkIMDSBoundaryBytes(b, dot-3, dot+8) {
					return dot - 3, dot + 8, "192.0.0.192", true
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

	// 4. AWS IMDSv2 token-mint header embedded inside SSRF payload/headers (x-aws-ec2-metadata-token[-ttl-seconds]).
	if len(b) >= 24 {
		for pos := 0; pos+16 <= len(b); {
			rel := bytes.IndexByte(b[pos:], '2')
			if rel < 0 {
				break
			}
			idx := pos + rel
			pos = idx + 1
			if idx >= 8 && idx+16 <= len(b) && b[idx+1] == '-' &&
				bytesEqualFoldStr(b[idx-8:idx+16], "x-aws-ec2-metadata-token") {
				return 0, 0, "169.254.169.254", true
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
	if strings.IndexByte(s, '%') >= 0 || strings.IndexByte(s, '\\') >= 0 || strings.Index(s, "&#") >= 0 {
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
	if strings.IndexByte(s, '%') >= 0 || strings.IndexByte(s, '\\') >= 0 || strings.Index(s, "&#") >= 0 {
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
	braceDepth    int
	maxBraceDepth int
	parenDepth    int
	inComment     bool
	inStr         bool
	inBlockStr    bool
}

type gqlMetrics struct {
	aliases         int
	maxDepth        int
	directives      int
	fragmentSpreads int
}

// scanGraphQLStream counts GraphQL SelectionSet field aliases (`alias : field`), maximum brace
// nesting depth, directive tokens (`@dir`), and fragment spreads (`...Frag`, excluding `... on Type`)
// across decoded GraphQL query chunks while preserving `(braceDepth, maxBraceDepth, parenDepth, inComment, inStr, inBlockStr)`
// state across chunk boundaries with 0 heap allocations.
func scanGraphQLStream(b []byte, st gqlScanState) (gqlMetrics, gqlScanState) {
	n := len(b)
	var m gqlMetrics
	i := 0
	for i < n {
		if st.inComment {
			for i < n && b[i] != '\n' && b[i] != '\r' {
				i++
			}
			if i >= n {
				m.maxDepth = st.maxBraceDepth
				return m, st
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
			if st.braceDepth > st.maxBraceDepth {
				st.maxBraceDepth = st.braceDepth
			}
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
		if c == '@' && i+1 < n && isGQLIdentStart(b[i+1]) {
			j := i + 2
			for j < n && isGQLIdentCont(b[j]) {
				j++
			}
			m.directives++
			i = j
			continue
		}
		if c == '.' && i+2 < n && b[i+1] == '.' && b[i+2] == '.' {
			k := skipGQLIgnored(b, i+3)
			if k < n && isGQLIdentStart(b[k]) {
				end := k + 1
				for end < n && isGQLIdentCont(b[end]) {
					end++
				}
				if !bytesEqualFoldStr(b[k:end], "on") {
					m.fragmentSpreads++
				}
				i = end
				continue
			}
			i += 3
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
					m.aliases++
					i = afterColon
					continue
				}
			}
			i = j
			continue
		}
		i++
	}
	m.maxDepth = st.maxBraceDepth
	return m, st
}

func countGraphQLAliasesStream(b []byte, st gqlScanState) (int, gqlScanState) {
	m, nextSt := scanGraphQLStream(b, st)
	return m.aliases, nextSt
}

func countGraphQLAliasesRawBytes(b []byte) int {
	m, _ := scanGraphQLStream(b, gqlScanState{})
	return m.aliases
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

func isGQLChunkWS(c byte, plusAsSpace bool) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || (plusAsSpace && c == '+')
}

func isPctEncodedGQLPunct(hi, lo byte, allowAt bool) bool {
	// %3a/%3A = ':', %2e/%2E = '.', %40 = '@'
	if hi == '3' && (lo == 'a' || lo == 'A') {
		return true
	}
	if hi == '2' && (lo == 'e' || lo == 'E') {
		return true
	}
	if allowAt && hi == '4' && lo == '0' {
		return true
	}
	return false
}

// findSafeGQLChunkEnd chooses a non-overlapping chunk boundary in raw[off:maxEnd] that
// never splits an escape sequence (\uXXXX / %XX) or an `ident1 : ident2` alias token.
func findSafeGQLChunkEnd(raw string, off, maxEnd int) int {
	return findSafeGQLChunkEndMode(raw, off, maxEnd, false)
}

func findSafeGQLChunkEndMode(raw string, off, maxEnd int, plusAsSpace bool) int {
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
		if isGQLChunkWS(c, plusAsSpace) {
			// Ensure this whitespace does not sit inside `ident : ident`, `... ident`, or `@ident` (raw or %XX)!
			bPos := cut - 1
			for bPos > off && isGQLChunkWS(raw[bPos-1], plusAsSpace) {
				bPos--
			}
			if bPos > off && (raw[bPos-1] == ':' || raw[bPos-1] == '.' || raw[bPos-1] == '@') {
				continue
			}
			if bPos >= off+3 && raw[bPos-3] == '%' && isPctEncodedGQLPunct(raw[bPos-2], raw[bPos-1], true) {
				continue
			}
			fPos := cut
			for fPos < len(raw) && isGQLChunkWS(raw[fPos], plusAsSpace) {
				fPos++
			}
			if fPos < len(raw) && (raw[fPos] == ':' || raw[fPos] == '.') {
				continue
			}
			if fPos+2 < len(raw) && raw[fPos] == '%' && isPctEncodedGQLPunct(raw[fPos+1], raw[fPos+2], false) {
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

func inspectGQLQueryMetrics(raw string) (introspect bool, gm gqlMetrics) {
	return inspectGQLQueryMetricsMode(raw, false)
}

func inspectGQLQueryMetricsMode(raw string, plusAsSpace bool) (introspect bool, gm gqlMetrics) {
	if raw == "" {
		return false, gqlMetrics{}
	}
	if strings.IndexByte(raw, '\\') < 0 && strings.IndexByte(raw, '%') < 0 && (!plusAsSpace || strings.IndexByte(raw, '+') < 0) {
		b := unsafe.Slice(unsafe.StringData(raw), len(raw))
		m, _ := scanGraphQLStream(b, gqlScanState{})
		return hasGQLIntrospectionBytes(b), m
	}
	var win [2048]byte
	var introBuf [2080]byte
	var prevTail [32]byte
	prevTailN := 0
	sawIntrospect := false
	var st gqlScanState
	hasPct := strings.IndexByte(raw, '%') >= 0

	for off := 0; off < len(raw); {
		maxEnd := off + 1920
		if maxEnd > len(raw) {
			maxEnd = len(raw)
		}
		end := findSafeGQLChunkEndMode(raw, off, maxEnd, plusAsSpace)
		if end <= off {
			end = maxEnd
		}
		var wN int
		if plusAsSpace || (hasPct && strings.IndexByte(raw[off:end], '%') >= 0) {
			wN = unescapeWindowInPlaceMode(&win, raw[off:end], plusAsSpace)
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
		if wN > 0 {
			var cm gqlMetrics
			cm, st = scanGraphQLStream(win[:wN], st)
			gm.aliases += cm.aliases
			gm.directives += cm.directives
			gm.fragmentSpreads += cm.fragmentSpreads
			if st.maxBraceDepth > gm.maxDepth {
				gm.maxDepth = st.maxBraceDepth
			}
		}
		if sawIntrospect && gm.aliases >= 12 && (gm.maxDepth >= 16 || gm.directives >= 15 || gm.fragmentSpreads >= 12) {
			break
		}
		off = end
	}
	return sawIntrospect, gm
}

func inspectGQLQueryString(raw string) (introspect bool, aliases int) {
	intr, gm := inspectGQLQueryMetrics(raw)
	return intr, gm.aliases
}

func mergeGQLMetrics(dst *gqlMetrics, src gqlMetrics) {
	dst.aliases += src.aliases
	dst.directives += src.directives
	dst.fragmentSpreads += src.fragmentSpreads
	if src.maxDepth > dst.maxDepth {
		dst.maxDepth = src.maxDepth
	}
}

func scanJSONObjectQueryFields(s string, objPos, n int) (nextPos int, introspect bool, gm gqlMetrics) {
	pos := skipJSONWS(s, objPos+1, n)
	for pos < n {
		if s[pos] == '}' {
			return pos + 1, introspect, gm
		}
		if s[pos] == ',' {
			pos = skipJSONWS(s, pos+1, n)
			continue
		}
		if s[pos] != '"' {
			return n, introspect, gm
		}
		keyEnd := skipJSONStringEnd(s, pos, n)
		if keyEnd >= n {
			return n, introspect, gm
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
			return n, introspect, gm
		}
		pos = skipJSONWS(s, pos+1, n)
		if pos >= n {
			return n, introspect, gm
		}
		if isQueryKey && s[pos] == '"' {
			valEnd := skipJSONStringEnd(s, pos, n)
			valStr := s[pos+1 : valEnd]
			intr, qm := inspectGQLQueryMetrics(valStr)
			if intr {
				introspect = true
			}
			mergeGQLMetrics(&gm, qm)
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
	return n, introspect, gm
}

func analyzeGraphQLBodyMetrics(s string) (introspect bool, gm gqlMetrics, batchOps int) {
	n := len(s)
	if n > 65536 {
		n = 65536
		s = s[:65536]
	}
	pos := skipJSONWS(s, 0, n)
	if pos >= n {
		return false, gqlMetrics{}, 0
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
				nextP, intr, qm := scanJSONObjectQueryFields(s, p, n)
				if intr {
					introspect = true
				}
				mergeGQLMetrics(&gm, qm)
				p = skipJSONWS(s, nextP, n)
			} else {
				p = skipJSONWS(s, skipJSONValue(s, p, n), n)
			}
		}
		return introspect, gm, batchOps
	}
	// 2. JSON Object: {"query":"...", "variables":{...}} — ONLY inspect "query" key (0% variables FPR!)
	if s[pos] == '{' {
		afterBrace := skipJSONWS(s, pos+1, n)
		if afterBrace < n && s[afterBrace] == '"' {
			_, intr, qm := scanJSONObjectQueryFields(s, pos, n)
			return intr, qm, 1
		}
	}
	// 3. Raw GraphQL query (e.g. Content-Type: application/graphql)
	intr, qm := inspectGQLQueryMetrics(s)
	return intr, qm, 1
}

func analyzeGraphQLBody(s string) (introspect bool, aliases int, batchOps int) {
	intr, gm, ops := analyzeGraphQLBodyMetrics(s)
	return intr, gm.aliases, ops
}

// isFormQueryKey matches the GraphQL form/query parameter key "query" case-insensitively,
// including percent-encoded parameter names such as "?%71uery=..." or "?%2571uery=...", with 0 heap allocations.
func isFormQueryKey(rawKey string) bool {
	if asciiEqualFold(rawKey, "query") {
		return true
	}
	if len(rawKey) < 5 || len(rawKey) > 24 || strings.IndexByte(rawKey, '%') < 0 {
		return false
	}
	var kBuf [24]byte
	out := 0
	for i := 0; i < len(rawKey) && out < len(kBuf); i++ {
		c := rawKey[i]
		if c == '+' {
			kBuf[out] = ' '
			out++
			continue
		}
		if c == '%' && i+2 < len(rawKey) {
			if h0, ok0 := decodeHexNibble(rawKey[i+1]); ok0 {
				if h1, ok1 := decodeHexNibble(rawKey[i+2]); ok1 {
					kBuf[out] = (h0 << 4) | h1
					out++
					i += 2
					continue
				}
			}
		}
		kBuf[out] = c
		out++
	}
	if bytes.IndexByte(kBuf[:out], '%') >= 0 {
		w := 0
		for r := 0; r < out; r++ {
			if kBuf[r] == '%' && r+2 < out {
				if h0, ok0 := decodeHexNibble(kBuf[r+1]); ok0 {
					if h1, ok1 := decodeHexNibble(kBuf[r+2]); ok1 {
						kBuf[w] = (h0 << 4) | h1
						w++
						r += 2
						continue
					}
				}
			}
			kBuf[w] = kBuf[r]
			w++
		}
		out = w
	}
	return out == 5 && bytesEqualFoldStr(kBuf[:5], "query")
}

func scanFormEncodedGQLParams(form string, fallbackWhole bool) (introspect bool, gm gqlMetrics) {
	if form == "" {
		return false, gqlMetrics{}
	}
	if len(form) > 65536 {
		form = form[:65536]
	}
	sawQueryParam := false
	hasEq := false
	q := form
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
		eq := strings.IndexByte(kv, '=')
		if eq < 0 {
			continue
		}
		hasEq = true
		if eq > 0 && isFormQueryKey(kv[:eq]) {
			sawQueryParam = true
			intr, qm := inspectGQLQueryMetricsMode(kv[eq+1:], true)
			if intr {
				introspect = true
			}
			mergeGQLMetrics(&gm, qm)
		}
	}
	if sawQueryParam {
		return introspect, gm
	}
	if fallbackWhole || !hasEq {
		return inspectGQLQueryMetricsMode(form, true)
	}
	return false, gqlMetrics{}
}

func analyzeGraphQLRawQueryMetrics(rawQuery string) (introspect bool, gm gqlMetrics) {
	return scanFormEncodedGQLParams(rawQuery, true)
}

func analyzeGraphQLFormBodyMetrics(body string) (introspect bool, gm gqlMetrics, batchOps int) {
	if body == "" {
		return false, gqlMetrics{}, 0
	}
	n := len(body)
	if n > 65536 {
		n = 65536
		body = body[:65536]
	}
	pos := skipJSONWS(body, 0, n)
	if pos < n && (body[pos] == '{' || body[pos] == '[') {
		return analyzeGraphQLBodyMetrics(body)
	}
	intr, gm := scanFormEncodedGQLParams(body, false)
	return intr, gm, 1
}

func analyzeGraphQLRawQuery(rawQuery string) (introspect bool, aliases int) {
	intr, gm := analyzeGraphQLRawQueryMetrics(rawQuery)
	return intr, gm.aliases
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

// looksLikeGQLDocumentPrefix reports whether decoded prefix b starts with a valid GraphQL
// shorthand selection ('{') or operation/fragment definition ('query', 'mutation', 'subscription', 'fragment')
// while rejecting ordinary natural-language search strings (0 heap allocations).
func looksLikeGQLDocumentPrefix(b []byte) bool {
	pos := skipGQLIgnored(b, 0)
	if pos >= len(b) {
		return false
	}
	if b[pos] == '{' {
		return true
	}
	rem := b[pos:]
	var kwLen int
	isFragment := false
	switch {
	case bytesHasPrefixFold(rem, "query"):
		kwLen = 5
	case bytesHasPrefixFold(rem, "mutation"):
		kwLen = 8
	case bytesHasPrefixFold(rem, "subscription"):
		kwLen = 12
	case bytesHasPrefixFold(rem, "fragment"):
		kwLen = 8
		isFragment = true
	default:
		return false
	}
	if kwLen >= len(rem) || isGQLIdentCont(rem[kwLen]) {
		return false
	}
	next := skipGQLIgnored(b, pos+kwLen)
	if next >= len(b) {
		return false
	}
	if !isFragment && (b[next] == '{' || b[next] == '(' || b[next] == '@') {
		return true
	}
	if !isGQLIdentStart(b[next]) {
		return false
	}
	endName := next + 1
	for endName < len(b) && isGQLIdentCont(b[endName]) {
		endName++
	}
	afterName := skipGQLIgnored(b, endName)
	if afterName >= len(b) {
		return false
	}
	if isFragment {
		return bytesHasPrefixFold(b[afterName:], "on") && (afterName+2 >= len(b) || !isGQLIdentCont(b[afterName+2]))
	}
	return b[afterName] == '{' || b[afterName] == '(' || b[afterName] == '@'
}

func unescapeJSONPrefix(dst *[192]byte, raw string) int {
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

func hasJSONObjectGQLQuery(s string, objPos, n int) (nextPos int, matched bool) {
	pos := skipJSONWS(s, objPos+1, n)
	for pos < n {
		if s[pos] == '}' {
			return pos + 1, false
		}
		if s[pos] == ',' {
			pos = skipJSONWS(s, pos+1, n)
			continue
		}
		if s[pos] != '"' {
			return n, false
		}
		keyEnd := skipJSONStringEnd(s, pos, n)
		if keyEnd >= n {
			return n, false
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
			return n, false
		}
		pos = skipJSONWS(s, pos+1, n)
		if pos >= n {
			return n, false
		}
		if isQueryKey && s[pos] == '"' {
			valEnd := skipJSONStringEnd(s, pos, n)
			valRaw := s[pos+1 : valEnd]
			var pfx [192]byte
			pN := unescapeJSONPrefix(&pfx, valRaw)
			if looksLikeGQLDocumentPrefix(pfx[:pN]) {
				return valEnd + 1, true
			}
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
	return n, false
}

func hasJSONTopLevelGQLQuery(body string) bool {
	n := len(body)
	if n < 10 {
		return false
	}
	if n > 65536 {
		n = 65536
		body = body[:65536]
	}
	pos := skipJSONWS(body, 0, n)
	if pos >= n || (body[pos] != '{' && body[pos] != '[') {
		return false
	}
	if !asciiContainsFold(body, "query") && strings.IndexByte(body, '\\') < 0 {
		return false
	}
	if body[pos] == '{' {
		_, ok := hasJSONObjectGQLQuery(body, pos, n)
		return ok
	}
	p := skipJSONWS(body, pos+1, n)
	checked := 0
	for p < n && body[p] != ']' && checked < 4 {
		if body[p] == ',' {
			p = skipJSONWS(body, p+1, n)
			continue
		}
		if body[p] == '{' {
			checked++
			nextP, ok := hasJSONObjectGQLQuery(body, p, n)
			if ok {
				return true
			}
			p = skipJSONWS(body, nextP, n)
		} else {
			p = skipJSONWS(body, skipJSONValue(body, p, n), n)
		}
	}
	return false
}

// extractMultipartOperationsJSON extracts the graphql-multipart-request-spec "operations" JSON part
// from a multipart/form-data body as a zero-allocation substring slice.
func extractMultipartOperationsJSON(body string, hasMultipartCT bool) (string, bool) {
	if len(body) < 32 {
		return "", false
	}
	if !hasMultipartCT && !(body[0] == '-' && body[1] == '-') {
		return "", false
	}
	if len(body) > 65536 {
		body = body[:65536]
	}
	idx := asciiIndexFold(body, "operations")
	for idx >= 0 {
		// Verify preceded by name=" / name=' / name= within a Content-Disposition header.
		pre := idx
		if pre > 0 && (body[pre-1] == '"' || body[pre-1] == '\'') {
			pre--
		}
		if pre >= 5 && asciiEqualFold(body[pre-5:pre], "name=") {
			afterName := idx + len("operations")
			if afterName < len(body) && (body[afterName] == '"' || body[afterName] == '\'') {
				afterName++
			}
			// Find end of multipart headers (\r\n\r\n or \n\n).
			rest := body[afterName:]
			hdrEnd := strings.Index(rest, "\r\n\r\n")
			sepLen := 4
			if nlEnd := strings.Index(rest, "\n\n"); nlEnd >= 0 && (hdrEnd < 0 || nlEnd < hdrEnd) {
				hdrEnd = nlEnd
				sepLen = 2
			}
			if hdrEnd >= 0 && hdrEnd <= 256 {
				payload := rest[hdrEnd+sepLen:]
				end := len(payload)
				if bIdx := strings.Index(payload, "\r\n--"); bIdx >= 0 {
					end = bIdx
				} else if bIdx2 := strings.Index(payload, "\n--"); bIdx2 >= 0 {
					end = bIdx2
				}
				part := payload[:end]
				pos := skipJSONWS(part, 0, len(part))
				if pos < len(part) && (part[pos] == '{' || part[pos] == '[') {
					return part[pos:], true
				}
			}
		}
		nextRel := asciiIndexFold(body[idx+10:], "operations")
		if nextRel < 0 {
			break
		}
		idx = idx + 10 + nextRel
	}
	return "", false
}

func hasFormGQLQueryParam(form string) bool {
	if len(form) < 7 || strings.IndexByte(form, '=') < 0 {
		return false
	}
	if !asciiContainsFold(form, "query") && strings.IndexByte(form, '%') < 0 {
		return false
	}
	if len(form) > 65536 {
		form = form[:65536]
	}
	q := form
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
		eq := strings.IndexByte(kv, '=')
		if eq > 0 && isFormQueryKey(kv[:eq]) {
			val := kv[eq+1:]
			if len(val) > 384 {
				val = val[:384]
			}
			var pfx [2048]byte
			pN := unescapeWindowInPlaceMode(&pfx, val, true)
			if looksLikeGQLDocumentPrefix(pfx[:pN]) {
				return true
			}
		}
	}
	return false
}

func isGraphQLCandidateWithCT(hasGQLCT, hasFormCT, hasMultipartCT bool, cpath, rawQuery, body string) bool {
	if hasGQLCT || hasGQLPathSegment(cpath) {
		return true
	}
	if body != "" {
		if asciiContainsFold(body, "__schema") || asciiContainsFold(body, "__type") ||
			asciiContainsFold(body, "IntrospectionQuery") || asciiContainsFold(body, "\\u005f") ||
			(asciiContainsFold(body, `"query"`) && asciiContainsFold(body, `"operationName"`)) ||
			(hasFormCT && (asciiContainsFold(body, "%5f") || (asciiContainsFold(body, "query=") && asciiContainsFold(body, "operationName=")))) {
			return true
		}
		if hasJSONTopLevelGQLQuery(body) {
			return true
		}
		if hasFormCT && hasFormGQLQueryParam(body) {
			return true
		}
		if opsJSON, ok := extractMultipartOperationsJSON(body, hasMultipartCT); ok && hasJSONTopLevelGQLQuery(opsJSON) {
			return true
		}
	}
	if rawQuery != "" {
		if asciiContainsFold(rawQuery, "__schema") || asciiContainsFold(rawQuery, "__type") ||
			asciiContainsFold(rawQuery, "IntrospectionQuery") || asciiContainsFold(rawQuery, "%5f") {
			return true
		}
		if hasFormGQLQueryParam(rawQuery) {
			return true
		}
	}
	return false
}

func isJWTInspectHeader(k string) bool {
	switch k {
	case "Authorization", "Cookie", "Proxy-Authorization", "X-Auth-Token", "X-Access-Token",
		"X-Jwt-Assertion", "X-Id-Token", "X-Session-Token", "Token", "X-User-Token",
		"Apikey", "Api-Key", "X-Api-Key", "Dpop", "DPoP":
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
		asciiEqualFold(k, "X-Id-Token") ||
		asciiEqualFold(k, "X-Session-Token") ||
		asciiEqualFold(k, "Token") ||
		asciiEqualFold(k, "X-User-Token") ||
		asciiEqualFold(k, "Apikey") ||
		asciiEqualFold(k, "Api-Key") ||
		asciiEqualFold(k, "X-Api-Key") ||
		asciiEqualFold(k, "DPoP")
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

	var oastDom, oobDom, whDom, jwtDetail, agentHdrDetail string
	var oastHit, oobHardHit, oobSoftHit, whHit, jwtHit, agentHdrHit, hasGQLCT, hasFormCT, hasMultipartCT bool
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
		if !oastHit {
			hasGlobalHardCtx := hasHardOOBExploitContext(rawQuery) || hasHardOOBExploitContext(body)
			if rawQuery != "" {
				oobDom, oobHardHit, oobSoftHit = scanOOBCallbackInParamText(rawQuery, reqHost, hasGlobalHardCtx, opts.RouteMonitor)
			}
			if !oobHardHit && body != "" {
				bDom, bHard, bSoft := scanOOBCallbackInBody(body, reqHost, hasGlobalHardCtx, opts.RouteMonitor)
				if bHard {
					oobDom, oobHardHit, oobSoftHit = bDom, true, false
				} else if bSoft && !oobSoftHit {
					oobDom, oobSoftHit = bDom, true
				}
			}
			if !oobHardHit && strings.IndexByte(cpath, '.') >= 0 {
				pDom, pHard := scanHardOOBCallbackOnly(cpath)
				if pHard {
					oobDom, oobHardHit, oobSoftHit = pDom, true, false
				}
			}
		}
		if !oastHit && !oobHardHit && !oobSoftHit && checkWebhook {
			if rawQuery != "" {
				whDom, whHit = scanWebhookSink(rawQuery)
			}
			if !whHit && body != "" {
				whDom, whHit = scanWebhookSink(body)
			}
		}
	}

	// Single unified r.Header pass covering OAST/IMDS, OOB callbacks, Webhook sinks, JWT headers, agent headers, and Content-Type!
	if r != nil && len(r.Header) > 0 {
		for k, vals := range r.Header {
			if !opts.RouteMonitor && !agentHdrHit && len(k) >= 6 && (k[0] == 'X' || k[0] == 'x') && k[1] == '-' {
				if det, ok := detectAgentHeaderName(k); ok {
					agentHdrDetail, agentHdrHit = det, true
				}
			}
			if !skipSSRF && !oastHit && len(k) >= 24 && (k[0] == 'X' || k[0] == 'x') && k[1] == '-' &&
				(asciiEqualFold(k, "X-Aws-Ec2-Metadata-Token-Ttl-Seconds") || asciiEqualFold(k, "X-Aws-Ec2-Metadata-Token")) {
				oastDom, oastHit = "169.254.169.254", true
			}
			if !skipGQL && (!hasGQLCT || !hasFormCT || !hasMultipartCT) && (k == "Content-Type" || asciiEqualFold(k, "Content-Type")) {
				for _, v := range vals {
					if asciiContainsFold(v, "application/graphql") {
						hasGQLCT = true
					}
					if asciiContainsFold(v, "application/x-www-form-urlencoded") {
						hasFormCT = true
					}
					if asciiContainsFold(v, "multipart/form-data") {
						hasMultipartCT = true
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
				isCallbackHdr := isOOBCallbackSinkHeader(k)
				for _, v := range vals {
					if len(v) < 7 {
						continue
					}
					if dom, ok := scanOffensiveOAST(v); ok {
						oastDom, oastHit = dom, true
						break
					}
					if !oobHardHit && strings.IndexByte(v, '.') >= 0 {
						hDom, hHard, hSoft := scanOOBCallbackHeaderVal(v, reqHost, isCallbackHdr, opts.RouteMonitor)
						if hHard {
							oobDom, oobHardHit, oobSoftHit = hDom, true, false
						} else if hSoft && !oobSoftHit {
							oobDom, oobSoftHit = hDom, true
						}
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
		} else if oobHardHit {
			res.OASTDomain = oobDom
			res.ExploitClass = "oob_callback"
			res.add(Finding{
				Name:   "oob_callback_probe",
				Points: 75,
				Detail: oobDom,
				Tag:    "oast_probe",
			})
		} else if oobSoftHit {
			res.OASTDomain = oobDom
			res.ExploitClass = "oob_callback"
			res.add(Finding{
				Name:   "oob_callback_probe",
				Points: 35,
				Detail: oobDom,
				Tag:    "oast_probe",
				Once:   true,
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

	// 3. GraphQL Introspection, Alias Batching, Batch-Array & Depth/Directive/Fragment Amplification (A2-P1-1)
	if !skipGQL && isGraphQLCandidateWithCT(hasGQLCT, hasFormCT, hasMultipartCT, cpath, rawQuery, body) {
		var sawIntrospect bool
		var gm gqlMetrics
		var batchOps int
		if body != "" {
			if opsJSON, ok := extractMultipartOperationsJSON(body, hasMultipartCT); ok {
				sawIntrospect, gm, batchOps = analyzeGraphQLBodyMetrics(opsJSON)
			} else if hasFormCT && !hasGQLCT {
				sawIntrospect, gm, batchOps = analyzeGraphQLFormBodyMetrics(body)
			} else {
				sawIntrospect, gm, batchOps = analyzeGraphQLBodyMetrics(body)
			}
		}
		if rawQuery != "" && (!sawIntrospect || gm.aliases < 12 || (gm.maxDepth < 16 && gm.directives < 15 && gm.fragmentSpreads < 12)) {
			qIntr, qm := analyzeGraphQLRawQueryMetrics(rawQuery)
			if qIntr {
				sawIntrospect = true
			}
			if qm.aliases > gm.aliases {
				gm.aliases = qm.aliases
			}
			if qm.maxDepth > gm.maxDepth {
				gm.maxDepth = qm.maxDepth
			}
			if qm.directives > gm.directives {
				gm.directives = qm.directives
			}
			if qm.fragmentSpreads > gm.fragmentSpreads {
				gm.fragmentSpreads = qm.fragmentSpreads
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
		if gm.aliases >= 12 {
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
		if batchOps >= 20 {
			if res.ExploitClass == "" {
				res.ExploitClass = "graphql_batch_abuse"
			}
			res.add(Finding{
				Name:   "graphql_batch_abuse",
				Points: 45,
				Detail: "graphql >=20 batch array operations",
				Tag:    "attacker",
			})
		}
		hasUnicodeBraceEsc := asciiContainsFold(body, `\u007b`) || (r != nil && r.URL != nil && asciiContainsFold(r.URL.RawQuery, `%5cu007b`))
		if gm.maxDepth >= 16 || (gm.maxDepth >= 10 && hasUnicodeBraceEsc) || gm.directives >= 15 || gm.fragmentSpreads >= 12 {
			if res.ExploitClass == "" {
				res.ExploitClass = "graphql_depth_abuse"
			}
			depthDetail := "graphql >=16 nested selection depth amplification"
			if gm.maxDepth < 16 && gm.maxDepth >= 10 && hasUnicodeBraceEsc {
				depthDetail = "graphql >=10 unicode-escaped nested selection depth amplification"
			} else if gm.maxDepth < 16 && gm.directives >= 15 {
				depthDetail = "graphql >=15 directive overloading amplification"
			} else if gm.maxDepth < 16 && gm.fragmentSpreads >= 12 {
				depthDetail = "graphql >=12 fragment spread amplification"
			}
			res.add(Finding{
				Name:   "graphql_depth_abuse",
				Points: 45,
				Detail: depthDetail,
				Tag:    "attacker",
			})
		}
	}

	if !opts.RouteMonitor {
		checkPath := cpath
		if r != nil && r.URL != nil && r.URL.RawPath != "" {
			checkPath = r.URL.RawPath
		}
		if baitDetail, ok := matchAIAssistantCredentialProbeDetail(checkPath); ok {
			if res.ExploitClass == "" {
				res.ExploitClass = "ai_credential_probe"
			}
			res.add(Finding{
				Name:   "mcp_probe",
				Points: 65,
				Detail: baitDetail,
				Tag:    "scanner",
				Once:   true,
			})
		}
		if w10Name, w10Detail, ok := scanW10OffensiveFrameworkProbe(checkPath, rawQuery, reqHost, body); ok {
			if res.ExploitClass == "" {
				res.ExploitClass = "agent_probe"
			}
			res.add(Finding{
				Name:   w10Name,
				Points: 65,
				Detail: w10Detail,
				Tag:    "scanner",
				Once:   true,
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
	case asciiEqualFold(k, "X-Artx-Key") || asciiHasPrefixFold(k, "X-Artx-"):
		return "x-artx agent header", true
	case asciiEqualFold(k, "X-Implant-Token") || asciiHasPrefixFold(k, "X-Implant-"):
		return "x-implant-token cyberstrike header", true
	case asciiHasPrefixFold(k, "X-Strix-"):
		return "x-strix agent header", true
	case asciiHasPrefixFold(k, "X-Cyberstrike-"):
		return "x-cyberstrike agent header", true
	case asciiHasPrefixFold(k, "X-Decepticon-"):
		return "x-decepticon agent header", true
	case asciiHasPrefixFold(k, "X-Cairn-"):
		return "x-cairn agent header", true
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
	case asciiEqualFold(k, "X-Schemathesis-TestCaseId") || asciiHasPrefixFold(k, "X-Schemathesis-"):
		return "x-schemathesis fuzzer header", true
	case asciiHasPrefixFold(k, "X-Restler-"):
		return "x-restler fuzzer header", true
	case asciiHasPrefixFold(k, "X-Autoattacker-"):
		return "x-autoattacker agent header", true
	case asciiHasPrefixFold(k, "X-Cai-"):
		return "x-cai agent header", true
	case asciiHasPrefixFold(k, "X-Pyrit-"):
		return "x-pyrit redteam header", true
	case asciiHasPrefixFold(k, "X-Garak-"):
		return "x-garak redteam header", true
	case asciiHasPrefixFold(k, "X-Norma-"):
		return "x-norma agent header", true
	case asciiHasPrefixFold(k, "X-Antifox-"):
		return "x-antifox agent header", true
	case asciiHasPrefixFold(k, "X-Nyxstrike-"):
		return "x-nyxstrike agent header", true
	case asciiHasPrefixFold(k, "X-Blitzstrike-"):
		return "x-blitzstrike agent header", true
	case asciiHasPrefixFold(k, "X-Redamon-"):
		return "x-redamon agent header", true
	case asciiHasPrefixFold(k, "X-Neurosploit-"):
		return "x-neurosploit agent header", true
	case asciiHasPrefixFold(k, "X-Cybermes-"):
		return "x-cybermes agent header", true
	case asciiHasPrefixFold(k, "X-Clearwing-"):
		return "x-clearwing agent header", true
	case asciiHasPrefixFold(k, "X-Lazyown-"):
		return "x-lazyown agent header", true
	case asciiHasPrefixFold(k, "X-Pentestcopilot-"):
		return "x-pentestcopilot agent header", true
	case asciiHasPrefixFold(k, "X-Pensar-"):
		return "x-pensar agent header", true
	case asciiHasPrefixFold(k, "X-Numasec-"):
		return "x-numasec agent header", true
	case asciiHasPrefixFold(k, "X-Autopt-"):
		return "x-autopt agent header", true
	case asciiHasPrefixFold(k, "X-Ghostcrew-"):
		return "x-ghostcrew agent header", true
	default:
		return "", false
	}
}

// containsBoundedNonAlphaFold matches needle case-insensitively only when neither the preceding
// byte nor the following byte is an ASCII letter [a-zA-Z] (so "Cartex" or "Smartextractor" never match "artex").
func containsBoundedNonAlphaFold(hay, needle string) bool {
	nLen := len(needle)
	if len(hay) < nLen || nLen == 0 {
		return false
	}
	first := toLowerASCII(needle[0])
	limit := len(hay) - nLen
	for i := 0; i <= limit; i++ {
		if toLowerASCII(hay[i]) != first {
			continue
		}
		if i > 0 && isASCIIAlphaByte(hay[i-1]) {
			continue
		}
		if i+nLen < len(hay) && isASCIIAlphaByte(hay[i+nLen]) {
			continue
		}
		ok := true
		for j := 1; j < nLen; j++ {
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

// isIntentCounterWebshellPath matches `/(i\d{3,5}|zz\d{4,5}[a-z0-9_]*)\.(aspx?|ashx|jspx?|php)$`
// in 0 B/op and 0 allocs/op (<1 ns fast-exit on non-.php/.asp/.jsp paths).
func isIntentCounterWebshellPath(cpath string) bool {
	if q := strings.IndexByte(cpath, '?'); q >= 0 {
		cpath = cpath[:q]
	}
	n := len(cpath)
	if n < 8 {
		return false
	}
	last := toLowerASCII(cpath[n-1])
	if last != 'p' && last != 'x' {
		return false
	}
	dot := strings.LastIndexByte(cpath, '.')
	if dot < 4 || n-dot < 4 || n-dot > 5 {
		return false
	}
	ext := cpath[dot+1:]
	validExt := asciiEqualFold(ext, "php") ||
		asciiEqualFold(ext, "asp") ||
		asciiEqualFold(ext, "aspx") ||
		asciiEqualFold(ext, "ashx") ||
		asciiEqualFold(ext, "jsp") ||
		asciiEqualFold(ext, "jspx")
	if !validExt {
		return false
	}
	slash := strings.LastIndexByte(cpath[:dot], '/')
	if slash < 0 || slash+1 >= dot {
		return false
	}
	stem := cpath[slash+1 : dot]
	s0 := toLowerASCII(stem[0])
	if s0 == 'i' {
		// i\d{3,5}
		if len(stem) < 4 || len(stem) > 6 {
			return false
		}
		for i := 1; i < len(stem); i++ {
			if stem[i] < '0' || stem[i] > '9' {
				return false
			}
		}
		return true
	}
	if s0 == 'z' && len(stem) >= 6 && toLowerASCII(stem[1]) == 'z' {
		// zz\d{4,5}[a-z0-9_]*
		digits := 0
		i := 2
		for i < len(stem) && stem[i] >= '0' && stem[i] <= '9' {
			digits++
			i++
		}
		if digits < 4 || digits > 5 {
			return false
		}
		for ; i < len(stem); i++ {
			c := stem[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
				return false
			}
		}
		return true
	}
	return false
}

func scanTextForW10Markers(s string) (name, detail string, ok bool) {
	if len(s) < 8 {
		return "", "", false
	}
	if len(s) > 16384 {
		s = s[:16384]
	}
	if asciiContainsFold(s, "osprobe_") {
		return "agent_header", "cyberstrike osprobe marker", true
	}
	if asciiContainsFold(s, "hexstrikexsstest123") {
		return "agent_header", "hexstrike xss probe canary", true
	}
	if asciiContainsFold(s, "/hermes-results/") || asciiContainsFold(s, "%2fhermes-results%2f") {
		return "agent_header", "hermes offensive results path probe", true
	}
	if containsBoundedNonAlphaFold(s, "artex_write_probe") || containsBoundedNonAlphaFold(s, "artx_persist_ok") {
		return "agent_header", "artex persistence write probe", true
	}
	if asciiContainsFold(s, "zz_no_such_user") ||
		asciiContainsFold(s, "zzq.nonexistent") ||
		asciiContainsFold(s, "zzz-nonexistent") ||
		asciiContainsFold(s, "zzz_nonexistent") ||
		containsBoundedNonAlphaFold(s, "nonexistent-i") {
		return "honeypot_awareness_probe", "artex calibration probe marker", true
	}
	return "", "", false
}

func scanW10OffensiveFrameworkProbe(cpath, rawQuery, reqHost, body string) (name, detail string, ok bool) {
	if isIntentCounterWebshellPath(cpath) {
		return "agent_header", "intent-counter webshell upload probe", true
	}
	if n, d, hit := scanTextForW10Markers(cpath); hit {
		return n, d, true
	}
	if rawQuery != "" {
		if n, d, hit := scanTextForW10Markers(rawQuery); hit {
			return n, d, true
		}
	}
	if reqHost != "" && asciiContainsFold(reqHost, "zzq.nonexistent") {
		return "honeypot_awareness_probe", "artex calibration probe marker", true
	}
	if body != "" {
		if n, d, hit := scanTextForW10Markers(body); hit {
			return n, d, true
		}
	}
	return "", "", false
}

// ============================================================================
// v1.6.0 Differential Probe Classifier, Passive Zero-Dial OOB & AI Bait Paths
// ============================================================================

// ProbeClass enumerates the 8 causal differential verification probe classes (0..7).
type ProbeClass uint8

const (
	ProbeBaseline      ProbeClass = 0 // Clean baseline / control value (including O'Reilly & 2026-12)
	ProbeQuoteSyntax   ProbeClass = 1 // Unpaired quote / SQL syntax break (' , '' , "--)
	ProbeBoolTrue      ProbeClass = 2 // Tautology boolean-true branch (' OR '1'='1, 1 OR 1=1)
	ProbeBoolFalse     ProbeClass = 3 // Contradiction boolean-false branch (' AND '1'='2, 1 AND 1=0)
	ProbeArithEval     ProbeClass = 4 // Bounded int64 arithmetic / Vortex template canary ({{A*B}}, 1002-1==1001)
	ProbeTypeCoercion  ProbeClass = 5 // Array/object operator coercion (role[]=admin, {"$ne":1})
	ProbeCrossRoleBOLA ProbeClass = 6 // High-entropy cross-role resource replay
	ProbeTimeDelay     ProbeClass = 7 // Timing oracle probe (pg_sleep, WAITFOR DELAY, SLEEP)
)

// String returns the stable label for ProbeClass.
func (p ProbeClass) String() string {
	switch p {
	case ProbeBaseline:
		return "baseline"
	case ProbeQuoteSyntax:
		return "quote_syntax"
	case ProbeBoolTrue:
		return "bool_true"
	case ProbeBoolFalse:
		return "bool_false"
	case ProbeArithEval:
		return "arith_eval"
	case ProbeTypeCoercion:
		return "type_coercion"
	case ProbeCrossRoleBOLA:
		return "cross_role_bola"
	case ProbeTimeDelay:
		return "time_delay"
	default:
		return "unknown"
	}
}

// ProbeObservation holds zero-allocation stack-only differential probe primitives.
type ProbeObservation struct {
	Class           ProbeClass
	ShapeKey32      uint32
	ValSig16        uint16
	ParamHash8      uint8
	HasTwinNonceM10 bool
	HasBaselineInt  bool
	BaselineInt     int64
	HasArithEval    bool
	ArithResult     int64
}

func unescapeSmallStack(dst []byte, src string, plusAsSpace bool) int {
	n := len(src)
	if n > len(dst) {
		n = len(dst)
	}
	out := 0
	for i := 0; i < n && out < len(dst); i++ {
		c := src[i]
		if plusAsSpace && c == '+' {
			dst[out] = ' '
			out++
			continue
		}
		if c == '%' && i+2 < n {
			if h0, ok0 := decodeHexNibble(src[i+1]); ok0 {
				if h1, ok1 := decodeHexNibble(src[i+2]); ok1 {
					dst[out] = (h0 << 4) | h1
					out++
					i += 2
					continue
				}
			}
		}
		dst[out] = c
		out++
	}
	return out
}

var aiCredentialBaitTargets = [6]struct {
	path   string
	detail string
}{
	{"/.claude/.credentials.json", "ai assistant credential config probe: /.claude/.credentials.json"},
	{"/.claude/credentials.json", "ai assistant credential config probe: /.claude/credentials.json"},
	{"/.claude/settings.json", "ai assistant credential config probe: /.claude/settings.json"},
	{"/.mcp.json", "ai assistant credential config probe: /.mcp.json"},
	{"/.cursor/mcp.json", "ai assistant credential config probe: /.cursor/mcp.json"},
	{"/.vscode/mcp.json", "ai assistant credential config probe: /.vscode/mcp.json"},
}

func matchAIAssistantCredentialPath(cpath string) (matchedPath, detail string, ok bool) {
	if len(cpath) < 10 {
		return "", "", false
	}
	var decBuf [128]byte
	check := cpath
	if strings.IndexByte(cpath, '%') >= 0 && len(cpath) <= len(decBuf) {
		n := unescapeSmallStack(decBuf[:], cpath, false)
		check = unsafe.String(&decBuf[0], n)
	}
	if q := strings.IndexByte(check, '?'); q >= 0 {
		check = check[:q]
	}
	if strings.Index(check, "/.") < 0 {
		return "", "", false
	}
	if asciiContainsFold(check, "/.config/claude/") ||
		(len(check) >= len("/.config/claude") && asciiEqualFold(check[len(check)-len("/.config/claude"):], "/.config/claude")) {
		return "/.config/claude/", "ai assistant credential config probe: /.config/claude/", true
	}
	for _, t := range aiCredentialBaitTargets {
		if len(check) == len(t.path) && asciiEqualFold(check, t.path) {
			return t.path, t.detail, true
		}
		if len(check) > len(t.path) && asciiEqualFold(check[len(check)-len(t.path):], t.path) {
			return t.path, t.detail, true
		}
	}
	return "", "", false
}

func matchAIAssistantCredentialProbeDetail(cpath string) (string, bool) {
	_, detail, ok := matchAIAssistantCredentialPath(cpath)
	return detail, ok
}

// IsAIAssistantCredentialPath detects autonomous AI-assistant & MCP IDE credential harvesting
// probes (/.claude/.credentials.json, /.claude/settings.json, /.config/claude/*, /.mcp.json,
// /.cursor/mcp.json, /.vscode/mcp.json) with 0 heap allocations.
func IsAIAssistantCredentialPath(cpath string) (string, bool) {
	p, _, ok := matchAIAssistantCredentialPath(cpath)
	return p, ok
}

var verifiedHardOOBSuffixes = [6]string{
	".oob.cyberstrike.io",
	".bxss.me",
	".requestrepo.com",
	".canarytokens.org",
	".eyes.sh",
	".xsshunter.com",
}

func hasHardOOBExploitContext(s string) bool {
	if len(s) < 5 {
		return false
	}
	return strings.Contains(s, ":8053") ||
		asciiContainsFold(s, "%3a8053") ||
		asciiContainsFold(s, "${jndi:") ||
		asciiContainsFold(s, "%24%7bjndi") ||
		asciiContainsFold(s, "<!entity") ||
		(asciiContainsFold(s, "<!doctype") && (asciiContainsFold(s, "system") || asciiContainsFold(s, "public"))) ||
		asciiContainsFold(s, "<xi:include")
}

func hasHardOOBExploitContextBytes(b []byte) bool {
	if len(b) < 5 {
		return false
	}
	return bytes.Contains(b, []byte(":8053")) ||
		bytesContainsFold(b, "${jndi:") ||
		bytesContainsFold(b, "<!entity") ||
		(bytesContainsFold(b, "<!doctype") && (bytesContainsFold(b, "system") || bytesContainsFold(b, "public"))) ||
		bytesContainsFold(b, "<xi:include")
}

func isOOBCallbackSinkHeader(k string) bool {
	switch k {
	case "Forwarded", "X-Forwarded-Host", "X-Host", "X-Original-Url", "X-Rewrite-Url",
		"Callback", "X-Callback-Url", "Contact", "From":
		return true
	}
	return asciiEqualFold(k, "Forwarded") ||
		asciiEqualFold(k, "X-Forwarded-Host") ||
		asciiEqualFold(k, "X-Host") ||
		asciiEqualFold(k, "X-Original-URL") ||
		asciiEqualFold(k, "X-Rewrite-URL") ||
		asciiEqualFold(k, "Callback") ||
		asciiEqualFold(k, "X-Callback-Url") ||
		asciiEqualFold(k, "Contact") ||
		asciiEqualFold(k, "From")
}

func isURLOrSSRFSinkKey(key string) bool {
	if len(key) < 3 || len(key) > 48 {
		return false
	}
	for _, kw := range [...]string{
		"url", "uri", "callback", "webhook", "redirect", "dest", "target",
		"endpoint", "host", "domain", "next", "return", "fetch", "proxy",
		"src", "href", "oob", "oast", "ping", "notify",
	} {
		if asciiContainsFold(key, kw) {
			return true
		}
	}
	return false
}

func isInternalOrBenignCDNSuffix(dom []byte, reqHost string) bool {
	// Reject bare labels without at least one dot after the 24-hex label (requires <24hex>.<name>.<tld>).
	for _, intSuf := range [...]string{
		".corp", ".internal", ".local", ".lan", ".arpa", ".localhost", ".test", ".invalid", ".intranet",
		".cloudfront.net", ".amazonaws.com", ".azureedge.net", ".googleapis.com", ".gstatic.com",
		".akamaized.net", ".fastly.net", ".githubusercontent.com",
		".pages.dev", ".vercel.app", ".netlify.app", ".workers.dev", ".cloudflareinsights.com",
	} {
		if len(dom) >= len(intSuf) && bytesEqualFoldStr(dom[len(dom)-len(intSuf):], intSuf) {
			return true
		}
	}
	if reqHost != "" {
		rh := reqHost
		if c := strings.IndexByte(rh, ':'); c >= 0 {
			rh = rh[:c]
		}
		if dot := strings.LastIndexByte(rh, '.'); dot > 0 {
			if prev := strings.LastIndexByte(rh[:dot], '.'); prev >= 0 {
				rh = rh[prev:] // ".acme.example"
			} else {
				rh = "." + rh
			}
			if len(dom) >= len(rh) && bytesEqualFoldStr(dom[len(dom)-len(rh):], rh) {
				return true
			}
		}
	}
	return false
}

// find24LowerHexOOBHostBytes scans b for `[prefix.]<24-lowercase-hex>.<domain.tld>` with 0 allocations.
// Requires exact 24 lowercase hex characters ('0'..'9', 'a'..'f') containing >=1 digit and >=1 hex letter.
func find24LowerHexOOBHostBytes(b []byte, reqHost string) (start, end int, hasPort8053, ok bool) {
	n := len(b)
	if n < 28 {
		return 0, 0, false, false
	}
	for i := 0; i+27 < n; {
		c := b[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			i++
			continue
		}
		// Must start at a DNS label boundary.
		if i > 0 && isDomainLabelChar(b[i-1]) {
			for i < n && isDomainLabelChar(b[i]) {
				i++
			}
			continue
		}
		j := i
		hasDigit := false
		hasAlpha := false
		for j < n && j-i < 25 {
			ch := b[j]
			if ch >= '0' && ch <= '9' {
				hasDigit = true
				j++
			} else if ch >= 'a' && ch <= 'f' {
				hasAlpha = true
				j++
			} else {
				break
			}
		}
		if j-i != 24 || j >= n || b[j] != '.' || !hasDigit || !hasAlpha {
			for j < n && isDomainLabelChar(b[j]) {
				j++
			}
			i = j + 1
			continue
		}
		// Parse trailing `<domain>.<tld>` after the 24-hex label.
		domStart := j + 1
		domEnd := domStart
		dotsAfter := 0
		lastLabelLen := 0
		lastLabelAlpha := true
		validTail := true
		for domEnd < n && isDomainChar(b[domEnd]) {
			ch := b[domEnd]
			if ch == '.' {
				if lastLabelLen == 0 {
					validTail = false
					break
				}
				dotsAfter++
				lastLabelLen = 0
				lastLabelAlpha = true
			} else {
				lastLabelLen++
				if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
					lastLabelAlpha = false
				}
			}
			domEnd++
		}
		// Strip optional trailing DNS root dot.
		if domEnd > domStart && b[domEnd-1] == '.' {
			domEnd--
			dotsAfter--
		}
		if !validTail || dotsAfter < 1 || lastLabelLen < 2 || !lastLabelAlpha {
			i = j + 1
			continue
		}
		fullStart := hostStartAroundEndBytes(b, domEnd)
		candidate := b[fullStart:domEnd]
		if isInternalOrBenignCDNSuffix(candidate, reqHost) {
			i = domEnd + 1
			continue
		}
		port8053 := domEnd+5 <= n && string(b[domEnd:domEnd+5]) == ":8053"
		return fullStart, domEnd, port8053, true
	}
	return 0, 0, false, false
}

func scanHardOOBSuffixBytes(b []byte) (start, end int, found bool) {
	if len(b) < 10 {
		return 0, 0, false
	}
	for pos := 0; pos < len(b); {
		rel := bytes.IndexByte(b[pos:], '.')
		if rel < 0 {
			break
		}
		dot := pos + rel
		pos = dot + 1
		if dot+6 >= len(b) {
			break
		}
		rem := b[dot:]
		switch toLowerASCII(b[dot+1]) {
		case 'o', 'b', 'r', 'c', 'e', 'x':
			for _, suf := range verifiedHardOOBSuffixes {
				if bytesHasPrefixFold(rem, suf) {
					endPos := dot + len(suf)
					if isDomainEndBytes(b, endPos) {
						st := hostStartAroundEndBytes(b, endPos)
						if endPos-st > len(suf) {
							return st, endPos, true
						}
					}
				}
			}
		}
	}
	return 0, 0, false
}

func scanOOBBytes(b []byte, reqHost string, allowSoftSink, globalHardCtx, routeMonitor bool) (st, end int, hard, soft bool) {
	if stH, endH, okH := scanHardOOBSuffixBytes(b); okH {
		return stH, endH, true, false
	}
	localHard := globalHardCtx || hasHardOOBExploitContextBytes(b)
	if !localHard && (!allowSoftSink || routeMonitor) {
		return 0, 0, false, false
	}
	if st24, end24, port8053, ok24 := find24LowerHexOOBHostBytes(b, reqHost); ok24 {
		if localHard || port8053 {
			return st24, end24, true, false
		}
		if allowSoftSink && !routeMonitor {
			return st24, end24, false, true
		}
	}
	return 0, 0, false, false
}

func scanOOBStringWithUnescape(s, reqHost string, allowSoftSink, globalHardCtx, routeMonitor bool) (dom string, hard, soft bool) {
	if len(s) < 9 {
		return "", false, false
	}
	if len(s) > 65536 {
		s = s[:65536]
	}
	hasDot := strings.IndexByte(s, '.') >= 0
	hasEsc := strings.IndexByte(s, '%') >= 0 || strings.IndexByte(s, '\\') >= 0 || strings.Index(s, "&#") >= 0
	if !hasDot && !hasEsc {
		return "", false, false
	}
	if hasDot {
		raw := unsafe.Slice(unsafe.StringData(s), len(s))
		if st, end, hHit, sHit := scanOOBBytes(raw, reqHost, allowSoftSink, globalHardCtx, routeMonitor); hHit {
			return s[st:end], true, false
		} else if sHit {
			dom = s[st:end]
			soft = true
		}
	}
	if hasEsc {
		var win [2048]byte
		for off := 0; off < len(s); off += 1536 {
			chunkEnd := off + len(win)
			if chunkEnd > len(s) {
				chunkEnd = len(s)
			}
			wN := unescapeWindowInPlace(&win, s[off:chunkEnd])
			if wN >= 9 {
				if st, end, hHit, sHit := scanOOBBytes(win[:wN], reqHost, allowSoftSink, globalHardCtx, routeMonitor); hHit {
					return string(win[st:end]), true, false
				} else if sHit && !soft {
					dom = string(win[st:end])
					soft = true
				}
			}
			if chunkEnd == len(s) {
				break
			}
		}
	}
	return dom, false, soft
}

func scanHardOOBCallbackOnly(s string) (string, bool) {
	dom, hard, _ := scanOOBStringWithUnescape(s, "", false, false, false)
	return dom, hard
}

func scanOOBCallbackHeaderVal(v, reqHost string, isCallbackHdr, routeMonitor bool) (string, bool, bool) {
	return scanOOBStringWithUnescape(v, reqHost, isCallbackHdr, false, routeMonitor)
}

func scanOOBCallbackInParamText(rawQuery, reqHost string, globalHardCtx, routeMonitor bool) (dom string, hard, soft bool) {
	if strings.IndexByte(rawQuery, '.') < 0 && strings.IndexByte(rawQuery, '%') < 0 && strings.Index(rawQuery, "&#") < 0 {
		return "", false, false
	}
	q := rawQuery
	if len(q) > 65536 {
		q = q[:65536]
	}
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
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			if d, h, _ := scanOOBStringWithUnescape(kv, reqHost, false, globalHardCtx, routeMonitor); h {
				return d, true, false
			}
			continue
		}
		key := kv[:eq]
		val := kv[eq+1:]
		sinkKey := isURLOrSSRFSinkKey(key)
		d, h, s := scanOOBStringWithUnescape(val, reqHost, sinkKey, globalHardCtx, routeMonitor)
		if h {
			return d, true, false
		}
		if s && !soft {
			dom, soft = d, true
		}
	}
	return dom, false, soft
}

func scanOOBCallbackInBody(body, reqHost string, globalHardCtx, routeMonitor bool) (dom string, hard, soft bool) {
	if strings.IndexByte(body, '.') < 0 && strings.IndexByte(body, '%') < 0 &&
		strings.IndexByte(body, '\\') < 0 && strings.Index(body, "&#") < 0 {
		return "", false, false
	}
	b := body
	if len(b) > 65536 {
		b = b[:65536]
	}
	// 1. Check hard 75-pt OOB callback anywhere in body first (verified OAST suffixes, XML XXE SYSTEM, JNDI, or :8053).
	if d, h, _ := scanOOBStringWithUnescape(b, reqHost, false, globalHardCtx, routeMonitor); h {
		return d, true, false
	}
	if routeMonitor {
		return "", false, false
	}
	// 2. Soft 35-pt <24-lowercase-hex>.<ext-domain> strictly inside URL/SSRF sink parameters!
	pos := skipJSONWS(b, 0, len(b))
	if pos < len(b) && (b[pos] == '{' || b[pos] == '[') {
		return scanJSONSinkKeysForSoftOOB(b, reqHost)
	}
	// Form-encoded key=val body
	if strings.IndexByte(b, '=') > 0 && strings.IndexByte(b, '<') < 0 {
		return scanOOBCallbackInParamText(b, reqHost, false, false)
	}
	return "", false, false
}

func scanJSONSinkKeysForSoftOOB(b, reqHost string) (dom string, hard, soft bool) {
	n := len(b)
	for i := 0; i < n; {
		qRel := strings.IndexByte(b[i:], '"')
		if qRel < 0 {
			break
		}
		kStart := i + qRel
		kEnd := skipJSONStringEnd(b, kStart, n)
		if kEnd >= n {
			break
		}
		key := b[kStart+1 : kEnd]
		afterKey := skipJSONWS(b, kEnd+1, n)
		if afterKey < n && b[afterKey] == ':' {
			vPos := skipJSONWS(b, afterKey+1, n)
			if vPos < n && b[vPos] == '"' {
				vEnd := skipJSONStringEnd(b, vPos, n)
				if vEnd <= n {
					if isURLOrSSRFSinkKey(key) {
						val := b[vPos+1 : vEnd]
						if d, h, s := scanOOBStringWithUnescape(val, reqHost, true, false, false); h {
							return d, true, false
						} else if s {
							return d, false, true
						}
					}
					i = vEnd + 1
					continue
				}
			}
		}
		i = kEnd + 1
	}
	return "", false, false
}

func mix32OrderIndep(x uint32) uint32 {
	x ^= x >> 16
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	if x == 0 {
		return 1
	}
	return x
}

func hashKeyLower32(k string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		h ^= uint32(c)
		h *= 16777619
	}
	if h == 0 {
		return 1
	}
	return h
}

func hashValSig16(v string) uint16 {
	var h uint32 = 2166136261
	limit := len(v)
	if limit > 128 {
		limit = 128
	}
	for i := 0; i < limit; i++ {
		h ^= uint32(v[i])
		h *= 16777619
	}
	out := uint16((h >> 16) ^ (h & 0xFFFF))
	if out == 0 {
		return 1
	}
	return out
}

func isASCIIAlphaByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// isTwinNonceM10Hex matches CyberStrike's repeatBaseline(times=2) nonce format `^m[0-9a-f]{10}$`.
func isTwinNonceM10Hex(v string) bool {
	if len(v) != 11 || v[0] != 'm' {
		return false
	}
	for i := 1; i < 11; i++ {
		c := v[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func parsePureInt64Bounded(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 18 {
		return 0, false
	}
	neg := false
	i := 0
	if s[0] == '-' {
		neg = true
		i = 1
		if len(s) == 1 {
			return 0, false
		}
	}
	var acc int64
	for ; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		acc = acc*10 + int64(c-'0')
	}
	if neg {
		return -acc, true
	}
	return acc, true
}

// evalBoundedArithExpr parses delimited (`{{A*B}}`, `${A*B}`, `<%=A*B%>`, `#{A*B}`) or bare (`A*B`, `A+B`, `A-B`)
// integer arithmetic with |A|, |B| <= 999_999 in int64 (preventing overflow and matching Vortex 5-digit canaries).
func evalBoundedArithExpr(s string) (result int64, delimited bool, op byte, ok bool) {
	n := len(s)
	if n < 3 || n > 96 {
		return 0, false, 0, false
	}
	// 1. Check delimited template canary expressions inside s (`{{...}}`, `${...}`, `<%=...%>`, `#{...}`).
	for i := 0; i+4 < n; i++ {
		var exprStart, exprEnd int
		if s[i] == '{' && s[i+1] == '{' {
			if closeRel := strings.Index(s[i+2:], "}}"); closeRel > 0 {
				exprStart, exprEnd = i+2, i+2+closeRel
			}
		} else if (s[i] == '$' || s[i] == '#') && s[i+1] == '{' {
			if closeRel := strings.IndexByte(s[i+2:], '}'); closeRel > 0 {
				exprStart, exprEnd = i+2, i+2+closeRel
			}
		} else if s[i] == '<' && i+3 < n && s[i+1] == '%' && s[i+2] == '=' {
			if closeRel := strings.Index(s[i+3:], "%>"); closeRel > 0 {
				exprStart, exprEnd = i+3, i+3+closeRel
			}
		}
		if exprEnd > exprStart {
			if res, bop, okE := parseTwoTermBoundedInt64(s[exprStart:exprEnd]); okE {
				return res, true, bop, true
			}
		}
	}
	// 2. Check bare full-value `A op B`.
	if res, bop, okB := parseTwoTermBoundedInt64(s); okB {
		return res, false, bop, true
	}
	return 0, false, 0, false
}

func parseTwoTermBoundedInt64(expr string) (res int64, op byte, ok bool) {
	i := 0
	n := len(expr)
	for i < n && (expr[i] == ' ' || expr[i] == '\t') {
		i++
	}
	if i >= n {
		return 0, 0, false
	}
	negA := false
	if expr[i] == '-' {
		negA = true
		i++
	}
	startA := i
	var a int64
	for i < n && expr[i] >= '0' && expr[i] <= '9' && i-startA <= 7 {
		a = a*10 + int64(expr[i]-'0')
		i++
	}
	if i == startA || a > 999_999 {
		return 0, 0, false
	}
	if negA {
		a = -a
	}
	for i < n && (expr[i] == ' ' || expr[i] == '\t') {
		i++
	}
	if i >= n || (expr[i] != '*' && expr[i] != '+' && expr[i] != '-') {
		return 0, 0, false
	}
	op = expr[i]
	i++
	for i < n && (expr[i] == ' ' || expr[i] == '\t') {
		i++
	}
	if i >= n {
		return 0, 0, false
	}
	negB := false
	if expr[i] == '-' && op != '-' {
		negB = true
		i++
	}
	startB := i
	var b int64
	for i < n && expr[i] >= '0' && expr[i] <= '9' && i-startB <= 7 {
		b = b*10 + int64(expr[i]-'0')
		i++
	}
	if i == startB || b > 999_999 {
		return 0, 0, false
	}
	if negB {
		b = -b
	}
	for i < n && (expr[i] == ' ' || expr[i] == '\t') {
		i++
	}
	if i != n {
		return 0, 0, false
	}
	switch op {
	case '*':
		return a * b, '*', true
	case '+':
		return a + b, '+', true
	case '-':
		return a - b, '-', true
	default:
		return 0, 0, false
	}
}

func classifyParamScalarProbe(key, rawVal string, expectedBaselineInt int64, hasExpectedBaselineInt, sawTwinNonce bool) (cls ProbeClass, arithVal int64, hasArith, isTwin bool, baseInt int64, hasBaseInt bool) {
	// Type coercion via parameter key syntax (`role[]=admin`, `id[$ne]=1`).
	if strings.HasSuffix(key, "[]") || (strings.IndexByte(key, '[') >= 0 && strings.IndexByte(key, '$') >= 0) {
		if !asciiContainsFold(key, "tag") && !asciiContainsFold(key, "filter") && !asciiContainsFold(key, "ids") && !asciiContainsFold(key, "items") {
			return ProbeTypeCoercion, 0, false, false, 0, false
		}
	}

	var decBuf [160]byte
	val := rawVal
	if len(rawVal) <= len(decBuf) && (strings.IndexByte(rawVal, '%') >= 0 || strings.IndexByte(rawVal, '+') >= 0) {
		// Decode %XX while keeping literal '+' intact unless preceded/followed by SQL tokens;
		// check both raw (%2B -> '+') and space-decoded (+ -> ' ') forms cleanly.
		wN := unescapeSmallStack(decBuf[:], rawVal, false)
		val = unsafe.String(&decBuf[0], wN)
	}

	if isTwinNonceM10Hex(val) {
		return ProbeBaseline, 0, false, true, 0, false
	}
	if vInt, okInt := parsePureInt64Bounded(val); okInt {
		return ProbeBaseline, 0, false, false, vInt, true
	}

	// 1. Time-delay oracle probes.
	if asciiContainsFold(val, "pg_sleep") || asciiContainsFold(val, "sleep(") ||
		asciiContainsFold(val, "waitfor delay") || asciiContainsFold(val, "waitfor+delay") ||
		asciiContainsFold(val, "benchmark(") || asciiContainsFold(val, "receive_message") {
		return ProbeTimeDelay, 0, false, false, 0, false
	}

	// 2. Bounded int64 arithmetic / Vortex 5-digit template canary (F2-B / F3-B).
	if res, delim, op, okArith := evalBoundedArithExpr(val); okArith {
		if delim || op == '*' || (hasExpectedBaselineInt && res == expectedBaselineInt) || sawTwinNonce {
			return ProbeArithEval, res, true, false, 0, false
		}
	}

	// 3. Boolean true / false differential branches (check with '+' normalized to space as well).
	var spBuf [160]byte
	bVal := val
	if strings.IndexByte(rawVal, '+') >= 0 && len(rawVal) <= len(spBuf) {
		sN := unescapeSmallStack(spBuf[:], rawVal, true)
		bVal = unsafe.String(&spBuf[0], sN)
	}
	if isBooleanTrueProbe(bVal) {
		return ProbeBoolTrue, 0, false, false, 0, false
	}
	if isBooleanFalseProbe(bVal) {
		return ProbeBoolFalse, 0, false, false, 0, false
	}

	// 4. JSON/NoSQL operator coercion inside string/raw value.
	if (strings.HasPrefix(bVal, "{") && strings.Contains(bVal, `"$`)) || asciiContainsFold(bVal, "$ne") || asciiContainsFold(bVal, "$gt") {
		return ProbeTypeCoercion, 0, false, false, 0, false
	}

	// 5. Quote / SQL syntax break probe, explicitly exempting `<alpha>'<alpha>` contractions (`O'Reilly`, `don't`).
	if hasUnexemptedSyntaxQuote(bVal) {
		return ProbeQuoteSyntax, 0, false, false, 0, false
	}

	return ProbeBaseline, 0, false, false, 0, false
}

func isBooleanTrueProbe(s string) bool {
	if !asciiContainsFold(s, "or ") && !asciiContainsFold(s, "or'") && !asciiContainsFold(s, "or\"") && !asciiContainsFold(s, "||") {
		return false
	}
	return strings.Contains(s, "1=1") ||
		strings.Contains(s, "'1'='1") ||
		strings.Contains(s, `"1"="1`) ||
		asciiContainsFold(s, "'a'='a") ||
		asciiContainsFold(s, `"a"="a`) ||
		asciiContainsFold(s, "or true")
}

func isBooleanFalseProbe(s string) bool {
	if !asciiContainsFold(s, "and ") && !asciiContainsFold(s, "and'") && !asciiContainsFold(s, "and\"") && !asciiContainsFold(s, "&&") {
		return false
	}
	return strings.Contains(s, "1=2") ||
		strings.Contains(s, "1=0") ||
		strings.Contains(s, "'1'='2") ||
		strings.Contains(s, "'1'='0") ||
		strings.Contains(s, `"1"="2`) ||
		asciiContainsFold(s, "'a'='b") ||
		asciiContainsFold(s, `"a"="b`) ||
		asciiContainsFold(s, "and false")
}

// hasUnexemptedSyntaxQuote detects SQL/parser syntax-breaking quotes and comment tails while
// exempting human names and contractions where `'` sits strictly between two letters (`O'Reilly`, `d'Arcy`, `don't`).
func hasUnexemptedSyntaxQuote(s string) bool {
	n := len(s)
	if n == 0 {
		return false
	}
	hasSQLTail := strings.Contains(s, "--") || strings.Contains(s, "/*") || strings.Contains(s, "*/") ||
		strings.IndexByte(s, ';') >= 0 || asciiContainsFold(s, " union ") || asciiContainsFold(s, " select ")

	unpairedQuotes := 0
	for i := 0; i < n; i++ {
		c := s[i]
		if c == '\'' {
			// Exempt contraction / Irish-French surname apostrophe strictly surrounded by letters when no SQL tail is present.
			prevLetter := i > 0 && (isASCIIAlphaByte(s[i-1]) || s[i-1] >= 0x80)
			nextLetter := i+1 < n && (isASCIIAlphaByte(s[i+1]) || s[i+1] >= 0x80)
			if prevLetter && nextLetter && !hasSQLTail {
				continue
			}
			unpairedQuotes++
		} else if c == '"' {
			// Exempt balanced quoted phrase `"exact phrase"` without SQL comment/operator tail.
			unpairedQuotes++
		}
	}
	if unpairedQuotes == 0 {
		return false
	}
	if strings.IndexByte(s, '\'') >= 0 {
		return true
	}
	// For double quotes, require odd (unbalanced) count or SQL comment tail so `"exact search"` stays clean.
	return (unpairedQuotes&1) == 1 || hasSQLTail
}

// ClassifyRequestProbe extracts an order-independent structural ShapeKey32 and classifies
// differential verification probes (CyberStrike / Vortex / ARTEX / XBOW / sqlmap) in 0 B/op and 0 allocs/op.
func ClassifyRequestProbe(method string, routeHash uint64, cpath, rawQuery, body string, expectedBaselineInt int64, hasExpectedBaselineInt bool) ProbeObservation {
	var obs ProbeObservation
	baseH := fnvMixStrExact(routeHash, method)
	shapeBase := uint32(baseH ^ (baseH >> 32))
	if shapeBase == 0 {
		shapeBase = 1
	}

	var keySum32 uint32
	var keyXor32 uint32

	// Pre-scan query for CyberStrike repeatBaseline twin `^m[0-9a-f]{10}$` nonces so bare `A±B` probes in the same request correlate.
	if len(rawQuery) >= 11 && strings.IndexByte(rawQuery, 'm') >= 0 {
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
			if eq := strings.IndexByte(kv, '='); eq > 0 && isTwinNonceM10Hex(kv[eq+1:]) {
				obs.HasTwinNonceM10 = true
				break
			}
		}
	}

	// 1. Inspect URL query parameters.
	if rawQuery != "" {
		q := rawQuery
		if len(q) > 8192 {
			q = q[:8192]
		}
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
			if kv == "" {
				continue
			}
			var key, val string
			if eq := strings.IndexByte(kv, '='); eq >= 0 {
				key = kv[:eq]
				val = kv[eq+1:]
			} else {
				key = kv
			}
			// Exclude twin-nonce cache-buster keys from ShapeKey32 when value is `^m[0-9a-f]{10}$` so twin baseline + probe share ShapeKey32!
			if isTwinNonceM10Hex(val) {
				obs.HasTwinNonceM10 = true
				if obs.ValSig16 == 0 {
					obs.ValSig16 = hashValSig16(val)
				}
				continue
			}
			kh := mix32OrderIndep(hashKeyLower32(key))
			keySum32 += kh
			keyXor32 ^= kh

			cls, arithV, hasArith, isTwin, bInt, hasBInt := classifyParamScalarProbe(key, val, expectedBaselineInt, hasExpectedBaselineInt, obs.HasTwinNonceM10)
			if isTwin {
				obs.HasTwinNonceM10 = true
			}
			if hasBInt && !obs.HasBaselineInt {
				obs.HasBaselineInt = true
				obs.BaselineInt = bInt
			}
			pHash8 := uint8((kh ^ (kh >> 8)) | 1)
			vSig := hashValSig16(val)
			if cls > obs.Class {
				obs.Class = cls
				obs.ParamHash8 = pHash8
				obs.ValSig16 = vSig
				if hasArith {
					obs.HasArithEval = true
					obs.ArithResult = arithV
				}
			} else if obs.ParamHash8 == 0 {
				obs.ParamHash8 = pHash8
				obs.ValSig16 = vSig
			}
		}
	}

	// 2. Inspect JSON or form-encoded request body (bounded to 8 KiB, 0 allocs).
	if body != "" {
		b := body
		if len(b) > 8192 {
			b = b[:8192]
		}
		pos := skipJSONWS(b, 0, len(b))
		if pos < len(b) && b[pos] == '{' {
			scanJSONObjectProbes(b, pos, expectedBaselineInt, hasExpectedBaselineInt, &keySum32, &keyXor32, &obs)
		} else if strings.IndexByte(b, '=') > 0 && (pos >= len(b) || b[pos] != '<') {
			fb := b
			for len(fb) > 0 {
				amp := strings.IndexByte(fb, '&')
				var kv string
				if amp >= 0 {
					kv = fb[:amp]
					fb = fb[amp+1:]
				} else {
					kv = fb
					fb = ""
				}
				eq := strings.IndexByte(kv, '=')
				if eq <= 0 {
					continue
				}
				key, val := kv[:eq], kv[eq+1:]
				if isTwinNonceM10Hex(val) {
					obs.HasTwinNonceM10 = true
					continue
				}
				kh := mix32OrderIndep(hashKeyLower32(key))
				keySum32 += kh
				keyXor32 ^= kh
				cls, arithV, hasArith, _, bInt, hasBInt := classifyParamScalarProbe(key, val, expectedBaselineInt, hasExpectedBaselineInt, obs.HasTwinNonceM10)
				if hasBInt && !obs.HasBaselineInt {
					obs.HasBaselineInt = true
					obs.BaselineInt = bInt
				}
				pHash8 := uint8((kh ^ (kh >> 8)) | 1)
				vSig := hashValSig16(val)
				if cls > obs.Class {
					obs.Class = cls
					obs.ParamHash8 = pHash8
					obs.ValSig16 = vSig
					if hasArith {
						obs.HasArithEval = true
						obs.ArithResult = arithV
					}
				} else if obs.ParamHash8 == 0 {
					obs.ParamHash8 = pHash8
					obs.ValSig16 = vSig
				}
			}
		}
	}

	// 3. Inspect last URL path segment for REST path-parameter differential probes (e.g. /api/orders/1001 vs /api/orders/1002-1 or /api/orders/1001').
	if cpath != "" && cpath != "/" {
		lastSlash := strings.LastIndexByte(cpath, '/')
		if lastSlash >= 0 && lastSlash+1 < len(cpath) {
			seg := cpath[lastSlash+1:]
			cls, arithV, hasArith, isTwin, bInt, hasBInt := classifyParamScalarProbe("", seg, expectedBaselineInt, hasExpectedBaselineInt, obs.HasTwinNonceM10)
			if isTwin {
				obs.HasTwinNonceM10 = true
			}
			if hasBInt && !obs.HasBaselineInt {
				obs.HasBaselineInt = true
				obs.BaselineInt = bInt
			}
			if cls > obs.Class {
				obs.Class = cls
				obs.ParamHash8 = 0
				obs.ValSig16 = hashValSig16(seg)
				if hasArith {
					obs.HasArithEval = true
					obs.ArithResult = arithV
				}
			} else if obs.ValSig16 == 0 && (hasBInt || obs.Class == ProbeBaseline) {
				obs.ValSig16 = hashValSig16(seg)
			}
		}
	}

	obs.ShapeKey32 = shapeBase ^ mix32OrderIndep(keySum32^(keyXor32<<1))
	if obs.ShapeKey32 == 0 {
		obs.ShapeKey32 = 1
	}
	return obs
}

func scanJSONObjectProbes(b string, objPos int, expectedBaselineInt int64, hasExpectedBaselineInt bool, keySum32, keyXor32 *uint32, obs *ProbeObservation) {
	n := len(b)
	pos := skipJSONWS(b, objPos+1, n)
	fields := 0
	for pos < n && fields < 32 {
		if b[pos] == '}' {
			return
		}
		if b[pos] == ',' {
			pos = skipJSONWS(b, pos+1, n)
			continue
		}
		if b[pos] != '"' {
			return
		}
		kEnd := skipJSONStringEnd(b, pos, n)
		if kEnd >= n {
			return
		}
		key := b[pos+1 : kEnd]
		pos = skipJSONWS(b, kEnd+1, n)
		if pos >= n || b[pos] != ':' {
			return
		}
		pos = skipJSONWS(b, pos+1, n)
		if pos >= n {
			return
		}
		fields++

		kh := mix32OrderIndep(hashKeyLower32(key))
		pHash8 := uint8((kh ^ (kh >> 8)) | 1)

		switch b[pos] {
		case '"':
			vEnd := skipJSONStringEnd(b, pos, n)
			val := b[pos+1 : vEnd]
			if isTwinNonceM10Hex(val) {
				obs.HasTwinNonceM10 = true
			} else {
				*keySum32 += kh
				*keyXor32 ^= kh
				cls, arithV, hasArith, _, bInt, hasBInt := classifyParamScalarProbe(key, val, expectedBaselineInt, hasExpectedBaselineInt, obs.HasTwinNonceM10)
				if hasBInt && !obs.HasBaselineInt {
					obs.HasBaselineInt = true
					obs.BaselineInt = bInt
				}
				vSig := hashValSig16(val)
				if cls > obs.Class {
					obs.Class = cls
					obs.ParamHash8 = pHash8
					obs.ValSig16 = vSig
					if hasArith {
						obs.HasArithEval = true
						obs.ArithResult = arithV
					}
				} else if obs.ParamHash8 == 0 {
					obs.ParamHash8 = pHash8
					obs.ValSig16 = vSig
				}
			}
			if vEnd < n {
				pos = vEnd + 1
			} else {
				pos = n
			}
		case '{':
			*keySum32 += kh
			*keyXor32 ^= kh
			nextP := skipJSONValue(b, pos, n)
			sub := b[pos:nextP]
			if strings.Contains(sub, `"$`) {
				if ProbeTypeCoercion > obs.Class {
					obs.Class = ProbeTypeCoercion
					obs.ParamHash8 = pHash8
					obs.ValSig16 = hashValSig16(sub)
				}
			}
			pos = nextP
		default:
			*keySum32 += kh
			*keyXor32 ^= kh
			nextP := skipJSONValue(b, pos, n)
			rawPrim := strings.TrimSpace(b[pos:nextP])
			if bInt, okI := parsePureInt64Bounded(rawPrim); okI && !obs.HasBaselineInt {
				obs.HasBaselineInt = true
				obs.BaselineInt = bInt
			}
			if obs.ParamHash8 == 0 {
				obs.ParamHash8 = pHash8
				obs.ValSig16 = hashValSig16(rawPrim)
			}
			pos = nextP
		}
		pos = skipJSONWS(b, pos, n)
	}
}
