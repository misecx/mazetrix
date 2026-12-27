// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// File lexer.go implements pure-Go lexical and structural analyzers for SQL,
// HTML/DOM event markup, encoded-IP SSRF targets, overlong UTF-8 path sequences,
// and CRLF header splitting (WS4 / F12) with zero external dependencies.
package detect

import (
	"net/netip"
	"strings"
)

type sqlTokKind uint8

const (
	tokWord sqlTokKind = iota + 1
	tokNum
	tokStr
	tokOp
	tokComment
	tokParen
	tokComma
	tokSemi
)

type sqlTok struct {
	kind sqlTokKind
	val  string
}

func isIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '@' || c == '$'
}

// tokenizeSQL performs fast single-pass lexical tokenization over candidate input.
func tokenizeSQL(s string) []sqlTok {
	if len(s) > 4096 {
		s = s[:4096]
	}
	toks := make([]sqlTok, 0, 24)
	n := len(s)
	for i := 0; i < n && len(toks) < 128; {
		c := s[i]
		if c <= ' ' {
			i++
			continue
		}
		// SQL line comments: -- (followed by space/end/control) or #
		if c == '-' && i+1 < n && s[i+1] == '-' && (i+2 == n || s[i+2] <= ' ' || s[i+2] == '+') {
			toks = append(toks, sqlTok{kind: tokComment, val: "--"})
			break
		}
		if c == '#' {
			toks = append(toks, sqlTok{kind: tokComment, val: "#"})
			break
		}
		// SQL block comment /* ... */
		if c == '/' && i+1 < n && s[i+1] == '*' {
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				toks = append(toks, sqlTok{kind: tokComment, val: "/*"})
				break
			}
			i += 2 + end + 2
			continue
		}
		// Quoted string literal
		if c == '\'' || c == '"' {
			q := c
			j := i + 1
			for j < n {
				if s[j] == '\\' && j+1 < n {
					j += 2
					continue
				}
				if s[j] == q {
					if j+1 < n && s[j+1] == q {
						j += 2
						continue
					}
					break
				}
				j++
			}
			end := j
			if j < n && s[j] == q {
				j++
			}
			toks = append(toks, sqlTok{kind: tokStr, val: strings.ToLower(s[i+1 : end])})
			i = j
			continue
		}
		// Numeric literal (decimal or 0x hex)
		if (c >= '0' && c <= '9') || (c == '.' && i+1 < n && s[i+1] >= '0' && s[i+1] <= '9') {
			j := i + 1
			for j < n && ((s[j] >= '0' && s[j] <= '9') || (s[j] >= 'a' && s[j] <= 'f') || (s[j] >= 'A' && s[j] <= 'F') || s[j] == 'x' || s[j] == 'X' || s[j] == '.') {
				j++
			}
			toks = append(toks, sqlTok{kind: tokNum, val: strings.ToLower(s[i:j])})
			i = j
			continue
		}
		// Identifiers / keywords
		if isIdentByte(c) {
			j := i + 1
			for j < n && isIdentByte(s[j]) {
				j++
			}
			toks = append(toks, sqlTok{kind: tokWord, val: strings.ToLower(s[i:j])})
			i = j
			continue
		}
		switch c {
		case '(', ')':
			toks = append(toks, sqlTok{kind: tokParen, val: string(c)})
			i++
		case ',':
			toks = append(toks, sqlTok{kind: tokComma, val: ","})
			i++
		case ';':
			toks = append(toks, sqlTok{kind: tokSemi, val: ";"})
			i++
		case '|':
			if i+1 < n && s[i+1] == '|' {
				toks = append(toks, sqlTok{kind: tokOp, val: "||"})
				i += 2
			} else {
				toks = append(toks, sqlTok{kind: tokOp, val: "|"})
				i++
			}
		case '!', '<', '>', '=':
			if i+1 < n && (s[i+1] == '=' || (c == '<' && s[i+1] == '>')) {
				toks = append(toks, sqlTok{kind: tokOp, val: s[i : i+2]})
				i += 2
			} else {
				toks = append(toks, sqlTok{kind: tokOp, val: string(c)})
				i++
			}
		default:
			i++
		}
	}
	return toks
}

func isComparisonOp(v string) bool {
	return v == "=" || v == "!=" || v == "<>" || v == "<" || v == ">" || v == "<=" || v == ">="
}

func isValueTok(t sqlTok) bool {
	return t.kind == tokNum || t.kind == tokStr
}

func hasSQLIdentWord(s, lowerWord string) bool {
	wlen := len(lowerWord)
	if wlen == 0 || len(s) < wlen {
		return false
	}
	first := lowerWord[0]
	firstUpper := first - ('a' - 'A')
	for i := 0; i <= len(s)-wlen; i++ {
		c := s[i]
		if c != first && c != firstUpper {
			continue
		}
		if i > 0 && isIdentByte(s[i-1]) {
			continue
		}
		end := i + wlen
		if end < len(s) && isIdentByte(s[end]) {
			continue
		}
		matched := true
		for j := 1; j < wlen; j++ {
			b := s[i+j]
			if b != lowerWord[j] && b != lowerWord[j]-('a'-'A') {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// detectLexicalSQL evaluates tokenized input per line/segment to recognize structured SQL
// probes while keeping natural prose ("1 and 2", "order by price") at zero false positives.
func detectLexicalSQL(text string) (string, bool) {
	return detectLexicalSQLWithLow(text, foldLower(text))
}

func detectLexicalSQLWithLow(text, low string) (string, bool) {
	if !hasSQLIdentWord(text, "and") && !hasSQLIdentWord(text, "or") &&
		!hasSQLIdentWord(text, "order") && !hasSQLIdentWord(text, "sleep") &&
		!strings.Contains(low, "pg_sleep") && !strings.Contains(low, "benchmark") &&
		!strings.Contains(low, "select") && strings.IndexByte(text, '\'') < 0 {
		return "", false
	}
	rest := text
	for {
		line := rest
		hasNL := false
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			line = rest[:nl]
			rest = rest[nl+1:]
			hasNL = true
		}
		if line != "" {
			// Inspect query-parameter values or path segments individually.
			for _, seg := range splitCandidateSegments(line) {
				if m, ok := evalSQLSegment(seg); ok {
					if len(m) > 80 {
						m = m[:80]
					}
					return m, true
				}
			}
		}
		if !hasNL {
			break
		}
	}
	return "", false
}

func splitCandidateSegments(line string) []string {
	out := []string{line}
	if _, q, ok := strings.Cut(line, "?"); ok {
		for _, kv := range strings.Split(q, "&") {
			if _, v, ok2 := strings.Cut(kv, "="); ok2 && v != "" {
				out = append(out, v)
			} else if kv != "" {
				out = append(out, kv)
			}
		}
	}
	return out
}

func evalSQLSegment(seg string) (string, bool) {
	toks := tokenizeSQL(seg)
	if len(toks) < 2 {
		return "", false
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		// 1. Time-delay DB functions: sleep(...), pg_sleep(...), benchmark(...)
		if t.kind == tokWord && (t.val == "sleep" || t.val == "pg_sleep" || t.val == "benchmark") {
			if i+1 < len(toks) && toks[i+1].val == "(" {
				return seg, true
			}
		}
		// 2. Boolean comparison tautology / differential: <val/word> AND|OR <val> <cmp> <val>
		if t.kind == tokWord && (t.val == "and" || t.val == "or") && i >= 1 && i+3 < len(toks) {
			lhs, op, rhs := toks[i+1], toks[i+2], toks[i+3]
			if isValueTok(lhs) && isComparisonOp(op.val) && isValueTok(rhs) {
				return seg, true
			}
		}
		// 3. ORDER BY <number> combined with quote or SQL comment (avoids flagging benign `?sort=order by 1` without quote/comment unless numeric column probe with comment/quote)
		if t.kind == tokWord && t.val == "order" && i+2 < len(toks) && toks[i+1].kind == tokWord && toks[i+1].val == "by" && toks[i+2].kind == tokNum {
			hasQuoteOrComment := strings.ContainsRune(seg, '\'') || strings.ContainsRune(seg, '"')
			if !hasQuoteOrComment {
				for _, tk := range toks {
					if tk.kind == tokComment {
						hasQuoteOrComment = true
						break
					}
				}
			}
			if hasQuoteOrComment {
				return seg, true
			}
		}
		// 4. RLIKE / REGEXP / EXTRACTVALUE / UPDATEXML with subquery or SELECT
		if t.kind == tokWord && (t.val == "rlike" || t.val == "regexp" || t.val == "extractvalue" || t.val == "updatexml") {
			for j := i + 1; j < len(toks) && j <= i+4; j++ {
				if toks[j].kind == tokWord && toks[j].val == "select" {
					return seg, true
				}
			}
		}
		// 5. UNION [ALL] SELECT
		if t.kind == tokWord && t.val == "union" && i+1 < len(toks) {
			next := toks[i+1]
			if next.kind == tokWord && next.val == "select" {
				return seg, true
			}
			if next.kind == tokWord && next.val == "all" && i+2 < len(toks) && toks[i+2].kind == tokWord && toks[i+2].val == "select" {
				return seg, true
			}
		}
	}
	return "", false
}

// detectLexicalHTML scans for HTML tag attributes carrying event handlers (on*=) or iframe srcdoc.
func detectLexicalHTML(text string) (string, bool) {
	if strings.IndexByte(text, '<') < 0 {
		return "", false
	}
	return detectLexicalHTMLWithLow(text, strings.ToLower(text))
}

func detectLexicalHTMLWithLow(text, low string) (string, bool) {
	if strings.IndexByte(low, '<') < 0 {
		return "", false
	}
	idx := strings.IndexByte(low, '<')
	for idx >= 0 {
		rest := low[idx:]
		end := strings.IndexByte(rest, '>')
		chunk := rest
		if end >= 0 {
			chunk = rest[:end+1]
		} else if len(chunk) > 160 {
			chunk = chunk[:160]
		}
		if len(chunk) > 3 && ((chunk[1] >= 'a' && chunk[1] <= 'z') || chunk[1] == '!') {
			if strings.HasPrefix(chunk, "<iframe") && strings.Contains(chunk, "srcdoc") && strings.Contains(chunk, "=") {
				return chunk, true
			}
			// Scan attributes inside tag for any on[a-z]{3,}= handler (ontoggle, onpointerover, etc.)
			for pos := 1; pos+5 < len(chunk); pos++ {
				ch := chunk[pos]
				if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '/' {
					attr := chunk[pos+1:]
					if strings.HasPrefix(attr, "on") {
						k := 2
						for k < len(attr) && attr[k] >= 'a' && attr[k] <= 'z' {
							k++
						}
						if k >= 5 {
							rem := strings.TrimLeft(attr[k:], " \t\r\n")
							if strings.HasPrefix(rem, "=") {
								return chunk, true
							}
						}
					}
				}
			}
		}
		if end < 0 || idx+end+1 >= len(low) {
			break
		}
		next := strings.IndexByte(low[idx+end+1:], '<')
		if next < 0 {
			break
		}
		idx = idx + end + 1 + next
	}
	return "", false
}

var awsIMDSv6Addr = netip.MustParseAddr("fd00:ec2::254")

// detectEncodedSSRF catches hexadecimal (0xA9FEA9FE), decimal (2852039166), octal,
// protocol-relative (//2852039166/), DNS-rebinding metadata hosts (.nip.io/.sslip.io/.xip.io),
// and IPv6-mapped / non-canonical cloud-metadata or loopback URLs.
func detectEncodedSSRF(text string) (string, bool) {
	return detectEncodedSSRFWithLow(text, strings.ToLower(text))
}

func detectRebindSSRFWithLow(low string) (string, bool) {
	if !strings.Contains(low, ".io") {
		return "", false
	}
	for _, suf := range [3]string{".nip.io", ".sslip.io", ".xip.io"} {
		search := low
		offset := 0
		for {
			pos := strings.Index(search, suf)
			if pos < 0 {
				break
			}
			absPos := offset + pos
			end := absPos + len(suf)
			endOK := end >= len(low) || !isDomainLabelChar(low[end])
			if !endOK && low[end] == '.' {
				endOK = end+1 >= len(low) || !isDomainLabelChar(low[end+1])
			}
			if endOK && absPos > 0 {
				st := absPos
				for st > 0 && (isDomainLabelChar(low[st-1]) || low[st-1] == '.') {
					st--
				}
				for st < absPos && low[st] == '.' {
					st++
				}
				if absPos > st && hasPrivateOrIMDSPrefixBytes([]byte(low[st:absPos])) {
					return low[st:end], true
				}
			}
			if pos+len(suf) >= len(search) {
				break
			}
			search = search[pos+len(suf):]
			offset += pos + len(suf)
		}
	}
	return "", false
}

func detectEncodedSSRFWithLow(text, low string) (string, bool) {
	if m, ok := detectRebindSSRFWithLow(low); ok {
		return m, true
	}
	if !strings.Contains(low, "//") {
		return "", false
	}
	for _, scheme := range [3]string{"http://", "https://", "//"} {
		search := low
		offset := 0
		for {
			pos := strings.Index(search, scheme)
			if pos < 0 {
				break
			}
			absPos := offset + pos
			if scheme == "//" && absPos > 0 {
				prev := low[absPos-1]
				// Skip http:// and https:// (already handled above) and path segments like /a//b
				if prev == ':' || (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') {
					search = search[pos+2:]
					offset += pos + 2
					continue
				}
			}
			after := search[pos+len(scheme):]
			hostEnd := len(after)
			for i := 0; i < len(after); i++ {
				if after[i] == '/' || after[i] == '?' || after[i] == '#' || after[i] <= ' ' || after[i] == '"' || after[i] == '\'' || after[i] == '\\' {
					hostEnd = i
					break
				}
			}
			host := after[:hostEnd]
			if at := strings.LastIndexByte(host, '@'); at >= 0 {
				host = host[at+1:]
			}
			if strings.HasPrefix(host, "[") {
				if rb := strings.IndexByte(host, ']'); rb > 0 {
					v6 := host[1:rb]
					if pct := strings.IndexByte(v6, '%'); pct > 0 {
						v6 = v6[:pct]
					}
					if addr, err := netip.ParseAddr(v6); err == nil {
						if v4, ok := extractEmbeddedIPv4(addr); ok {
							if isSensitiveInternalIPv4(v4) {
								return scheme + host, true
							}
						} else if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr == awsIMDSv6Addr {
							return scheme + host, true
						}
					}
				}
			} else if host != "" {
				if colon := strings.IndexByte(host, ':'); colon >= 0 {
					host = host[:colon]
				}
				host = strings.TrimSuffix(host, ".")
				if ip4, ok := parseObfuscatedIPv4(host); ok && isSensitiveInternalIPv4(ip4) {
					return scheme + host, true
				}
			}
			if pos+len(scheme) >= len(search) {
				break
			}
			search = search[pos+len(scheme):]
			offset += pos + len(scheme)
		}
	}
	return "", false
}

func extractEmbeddedIPv4(addr netip.Addr) ([4]byte, bool) {
	if addr.Is4() {
		return addr.As4(), true
	}
	if addr.Is4In6() {
		return addr.Unmap().As4(), true
	}
	if addr.Is6() {
		b16 := addr.As16()
		// IPv4-compatible ::w.x.y.z (excluding :: and ::1) or NAT64 64:ff9b::w.x.y.z
		allZero := true
		for i := 0; i < 12; i++ {
			if b16[i] != 0 {
				allZero = false
				break
			}
		}
		if allZero && (b16[12] != 0 || b16[13] != 0 || b16[14] != 0 || b16[15] > 1) {
			return [4]byte{b16[12], b16[13], b16[14], b16[15]}, true
		}
		if b16[0] == 0x00 && b16[1] == 0x64 && b16[2] == 0xff && b16[3] == 0x9b &&
			b16[4] == 0 && b16[5] == 0 && b16[6] == 0 && b16[7] == 0 &&
			b16[8] == 0 && b16[9] == 0 && b16[10] == 0 && b16[11] == 0 {
			return [4]byte{b16[12], b16[13], b16[14], b16[15]}, true
		}
	}
	return [4]byte{}, false
}

func isSensitiveInternalIPv4(b [4]byte) bool {
	// Cloud metadata 169.254.0.0/16, Alibaba IMDS 100.100.100.200, Oracle IMDS 192.0.0.192, or loopback 127.0.0.0/8 or 0.0.0.0
	if (b[0] == 169 && b[1] == 254) || b[0] == 127 || (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0) ||
		(b[0] == 100 && b[1] == 100 && b[2] == 100 && b[3] == 200) ||
		(b[0] == 192 && b[1] == 0 && b[2] == 0 && b[3] == 192) {
		return true
	}
	return false
}

func isIMDSIPv4(b [4]byte) bool {
	return (b[0] == 169 && b[1] == 254) ||
		(b[0] == 100 && b[1] == 100 && b[2] == 100 && b[3] == 200) ||
		(b[0] == 192 && b[1] == 0 && b[2] == 0 && b[3] == 192)
}

func parsePartUint(p string) (uint64, bool) {
	if len(p) == 0 || len(p) > 16 {
		return 0, false
	}
	var v uint64
	if len(p) >= 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') {
		if len(p) == 2 || len(p) > 10 {
			return 0, false
		}
		for i := 2; i < len(p); i++ {
			c := p[i]
			var d uint64
			switch {
			case c >= '0' && c <= '9':
				d = uint64(c - '0')
			case c >= 'a' && c <= 'f':
				d = uint64(c - 'a' + 10)
			case c >= 'A' && c <= 'F':
				d = uint64(c - 'A' + 10)
			default:
				return 0, false
			}
			v = (v << 4) | d
		}
		return v, true
	}
	if len(p) > 1 && p[0] == '0' {
		for i := 1; i < len(p); i++ {
			c := p[i]
			if c < '0' || c > '7' {
				return 0, false
			}
			v = (v << 3) | uint64(c-'0')
			if v > 0xffffffff {
				return 0, false
			}
		}
		return v, true
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + uint64(c-'0')
		if v > 0xffffffff {
			return 0, false
		}
	}
	return v, true
}

// parseObfuscatedIPv4 parses single-integer, 2-part, 3-part, and 4-part decimal/hex/octal
// IPv4 literals (POSIX inet_aton rules) with zero heap allocations.
func parseObfuscatedIPv4(host string) ([4]byte, bool) {
	var zero [4]byte
	if len(host) == 0 || host[0] < '0' || host[0] > '9' {
		return zero, false
	}
	var parts [4]uint64
	partCount := 0
	rem := host
	for {
		if partCount >= 4 {
			return zero, false
		}
		dot := strings.IndexByte(rem, '.')
		var seg string
		if dot < 0 {
			seg = rem
			rem = ""
		} else {
			seg = rem[:dot]
			rem = rem[dot+1:]
		}
		val, ok := parsePartUint(seg)
		if !ok {
			return zero, false
		}
		parts[partCount] = val
		partCount++
		if dot < 0 {
			break
		}
	}
	switch partCount {
	case 1:
		v := parts[0]
		if v > 0xffffffff {
			return zero, false
		}
		return [4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}, true
	case 2:
		if parts[0] > 0xff || parts[1] > 0xffffff {
			return zero, false
		}
		return [4]byte{byte(parts[0]), byte(parts[1] >> 16), byte(parts[1] >> 8), byte(parts[1])}, true
	case 3:
		if parts[0] > 0xff || parts[1] > 0xff || parts[2] > 0xffff {
			return zero, false
		}
		return [4]byte{byte(parts[0]), byte(parts[1]), byte(parts[2] >> 8), byte(parts[2])}, true
	case 4:
		if parts[0] > 0xff || parts[1] > 0xff || parts[2] > 0xff || parts[3] > 0xff {
			return zero, false
		}
		return [4]byte{byte(parts[0]), byte(parts[1]), byte(parts[2]), byte(parts[3])}, true
	}
	return zero, false
}

// normalizeOverlongUTF8Slash converts overlong 2-byte/3-byte UTF-8 encodings of '/' and '\'
// (such as %c0%af -> \xc0\xaf) into '/' so path traversal detection cannot be bypassed.
func normalizeOverlongUTF8Slash(s string) string {
	if !strings.Contains(s, "\xc0\xaf") && !strings.Contains(s, "\xc1\x9c") && !strings.Contains(s, "\xe0\x80\xaf") {
		return s
	}
	r := strings.NewReplacer("\xc0\xaf", "/", "\xc1\x9c", "/", "\xe0\x80\xaf", "/")
	return r.Replace(s)
}
