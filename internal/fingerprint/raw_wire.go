// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// File raw_wire.go implements zero-allocation raw wire & framework-specific HTTP/TLS
// transport anomaly inspection for autonomous offensive stacks:
//   - CyberStrike BackendFetch (Node undici / raw socket copied Sec-Fetch-* without Sec-CH-UA,
//     or HTTP/1.1 body-bearing POST/PUT/PATCH missing Host / Content-Length)
//   - ARTEX go-mitmproxy (collapsed JA4_c == "ab7e3b40a677" + browser UA + alphabetical HTTP/1.1 headers)
//   - Decepticon curl_cffi (Chrome >=120 + Safari-only HTML Accept + ko-KR Accept-Language,
//     or truncated 2-part Chrome/124.0 / literal Chrome/<CHROME_VER>)
//   - Strix Caido session replay (same-cookie Chrome/131+ -> Chrome/<=125 UA downgrade)
//   - Raw socket URI/Host anomalies (%2e, //, ;matrix excluding ;jsessionid=, duplicate bare query keys,
//     and Host != SNI exempting HTTP/2 :authority, same registrable domain, and configured SANs).
package fingerprint

import (
	"bytes"
	"net/http"
	"strings"
)

// TransportStack classifies the underlying HTTP/TLS client runtime observed on the wire.
type TransportStack uint8

const (
	StackUnknown     TransportStack = 0
	StackBrowserJA4  TransportStack = 1 // Real Chromium / Gecko / WebKit browser TLS & HTTP framing
	StackNodeUndici  TransportStack = 2 // Node.js undici / fetch / raw HTTP agent
	StackGoPythonCLI TransportStack = 3 // Go crypto/tls, Python requests/httpx, curl, Java
	StackKaliScanner TransportStack = 4 // Nuclei, ffuf, sqlmap, dalfox, feroxbuster, nikto, gobuster
	StackRawSocket   TransportStack = 5 // Raw TCP/TLS socket injection framing
)

// Raw wire anomaly bitmask flags (0 on normal browser and standard RFC client traffic).
const (
	RawAnomDotSeg          uint8 = 1 << 0 // Unnormalized %2e / /./ / /../ in raw request URI path
	RawAnomDoubleSlash     uint8 = 1 << 1 // Consecutive // inside raw request URI path
	RawAnomMatrixSemi      uint8 = 1 << 2 // Matrix ;param in URI path (excluding ;jsessionid=)
	RawAnomDupBareKey      uint8 = 1 << 3 // Duplicate bare query keys without '=' (e.g. ?foo&foo)
	RawAnomHostSNIMismatch uint8 = 1 << 4 // HTTP Host != TLS SNI (outside same eTLD+1 and configured SANs)
)

// RawWireReport summarizes zero-allocation transport stack and framework anomaly signals.
type RawWireReport struct {
	Stack                   TransportStack
	AnomMask                uint8
	ChromeMajor             uint8
	CyberStrikeBackendFetch bool
	ArtexMITMProxy          bool
	DecepticonCurlCFFI      bool
	Reason                  string
}

// HasFrameworkAnomaly reports whether any high-precision offensive framework wire signature fired.
func (rep RawWireReport) HasFrameworkAnomaly() bool {
	return rep.CyberStrikeBackendFetch || rep.ArtexMITMProxy || rep.DecepticonCurlCFFI
}

// ExtractChromeMajor returns the claimed Chromium major version (1..255) from ua with 0 allocations,
// or 0 when ua does not claim Chrome/Chromium.
func ExtractChromeMajor(ua string) uint8 {
	if ua == "" {
		return 0
	}
	maj := majorVersion(ua, "Chrome/")
	if maj == 0 {
		maj = majorVersion(ua, "Chromium/")
	}
	if maj <= 0 {
		return 0
	}
	if maj > 255 {
		return 255
	}
	return uint8(maj)
}

// DetectStrixChromeDowngrade catches Strix's Caido replay helper (caido_api.py:193), which
// harvests cookies in modern headless Chrome (>=130/131) and replays them with a hardcoded
// older Chrome/125.0.0.0 User-Agent on the same authenticated session cookie.
func DetectStrixChromeDowngrade(prevChromeMajor, curChromeMajor uint8) bool {
	return prevChromeMajor >= 130 && curChromeMajor >= 100 && curChromeMajor <= 126
}

var kaliScannerTokens = [...]string{
	"nuclei", "ffuf", "fuzz faster u fool", "sqlmap", "dalfox", "feroxbuster",
	"nikto", "gobuster", "dirbuster", "wfuzz", "wpscan", "katana", "whatweb",
	"masscan", "zgrab", "nmap", "commix", "xsstrike", "hexstrike",
}

func isKaliScannerUA(ua string) bool {
	if ua == "" {
		return false
	}
	for _, tok := range kaliScannerTokens {
		if containsFoldASCII(ua, tok) {
			return true
		}
	}
	return false
}

func isNodeUndiciJA4(ja4 string) bool {
	if len(ja4) != 36 || ja4[10] != '_' || ja4[23] != '_' {
		return false
	}
	bhash := ja4[11:23]
	return strings.EqualFold(bhash, "c237806c6e3b") || strings.EqualFold(bhash, "acb858a92679")
}

// ClassifyTransportStack determines the client's transport runtime stack with 0 heap allocations.
func ClassifyTransportStack(r *http.Request, h Hello) TransportStack {
	ua := ""
	if r != nil {
		ua = r.UserAgent()
	}
	if isKaliScannerUA(ua) || h.Family == FamAutomation {
		return StackKaliScanner
	}
	if isNodeUndiciJA4(h.JA4) || containsFoldASCII(ua, "undici") || containsFoldASCII(ua, "node-fetch") || containsFoldASCII(ua, "node/") {
		return StackNodeUndici
	}
	if r != nil && r.ProtoMajor == 1 && isBodyBearingMutationMethod(r.Method) &&
		(r.Host == "" || (r.ContentLength > 0 && len(r.Header["Content-Length"]) == 0 && len(r.Header["Transfer-Encoding"]) == 0)) {
		return StackRawSocket
	}
	switch h.Family {
	case FamGrease, FamFirefox, FamBrowser:
		return StackBrowserJA4
	case FamLibrary:
		return StackGoPythonCLI
	}
	if Claimed(ua) != "" {
		return StackBrowserJA4
	}
	if containsFoldASCII(ua, "curl/") || containsFoldASCII(ua, "python-") || containsFoldASCII(ua, "go-http-client") || containsFoldASCII(ua, "aiohttp") {
		return StackGoPythonCLI
	}
	return StackUnknown
}

func isBodyBearingMutationMethod(m string) bool {
	return m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch
}

// HasRawHTTP1BodyMissingHostOrCL inspects raw HTTP/1.1 request header bytes before Go net/http
// synthesis to catch CyberStrike BackendFetch (`delete headers['host']; delete headers['content-length']`)
// on body-bearing POST/PUT/PATCH requests with 0 heap allocations.
func HasRawHTTP1BodyMissingHostOrCL(rawReq []byte) bool {
	hdrEnd := bytes.Index(rawReq, []byte("\r\n\r\n"))
	sepLen := 4
	if hdrEnd < 0 {
		hdrEnd = bytes.Index(rawReq, []byte("\n\n"))
		sepLen = 2
	}
	if hdrEnd <= 0 {
		return false
	}
	lineEnd := bytes.IndexByte(rawReq[:hdrEnd], '\n')
	if lineEnd <= 0 {
		return false
	}
	reqLine := rawReq[:lineEnd]
	if len(reqLine) > 0 && reqLine[len(reqLine)-1] == '\r' {
		reqLine = reqLine[:len(reqLine)-1]
	}
	if !bytes.HasSuffix(reqLine, []byte("HTTP/1.1")) && !bytes.HasSuffix(reqLine, []byte("HTTP/1.0")) {
		return false
	}
	isMut := bytes.HasPrefix(reqLine, []byte("POST ")) ||
		bytes.HasPrefix(reqLine, []byte("PUT ")) ||
		bytes.HasPrefix(reqLine, []byte("PATCH "))
	if !isMut {
		return false
	}
	hasBody := len(rawReq) > hdrEnd+sepLen
	hasHost := false
	hasCL := false
	hasTE := false

	rem := rawReq[lineEnd+1 : hdrEnd]
	for len(rem) > 0 {
		nl := bytes.IndexByte(rem, '\n')
		var line []byte
		if nl >= 0 {
			line = rem[:nl]
			rem = rem[nl+1:]
		} else {
			line = rem
			rem = nil
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		k := line[:colon]
		switch len(k) {
		case 4:
			if bytesEqualFoldASCII(k, "host") {
				val := bytes.TrimSpace(line[colon+1:])
				if len(val) > 0 {
					hasHost = true
				}
			}
		case 14:
			if bytesEqualFoldASCII(k, "content-length") {
				hasCL = true
			}
		case 17:
			if bytesEqualFoldASCII(k, "transfer-encoding") {
				hasTE = true
			}
		}
	}
	if !hasHost {
		return true
	}
	if hasBody && !hasCL && !hasTE {
		return true
	}
	return false
}

func bytesEqualFoldASCII(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		if toLowerASCIIFP(b[i]) != lower[i] {
			return false
		}
	}
	return true
}

// IsArtexAlphabeticalHTTP1Order checks whether raw HTTP/1.1 wire header names match
// ARTEX go-mitmproxy's deterministic Go net/http serialization: Host, User-Agent,
// optional Content-Length / Transfer-Encoding, followed by >=4 remaining headers in
// strictly non-decreasing case-folded ASCII order (0 B/op, 0 allocs/op).
func IsArtexAlphabeticalHTTP1Order(wireHeaderNames []string) bool {
	idx := 0
	n := len(wireHeaderNames)
	if idx < n && asciiEqualFoldStr(wireHeaderNames[idx], "Host") {
		idx++
	}
	if idx >= n || !asciiEqualFoldStr(wireHeaderNames[idx], "User-Agent") {
		return false
	}
	idx++
	if idx < n && asciiEqualFoldStr(wireHeaderNames[idx], "Content-Length") {
		idx++
	}
	if idx < n && asciiEqualFoldStr(wireHeaderNames[idx], "Transfer-Encoding") {
		idx++
	}
	tailCount := n - idx
	if tailCount < 4 {
		return false
	}
	hasSecOrAccept := false
	prev := wireHeaderNames[idx]
	if asciiEqualFoldStr(prev, "Host") {
		return false
	}
	if hasPrefixFoldASCII(prev, "accept") || hasPrefixFoldASCII(prev, "sec-") {
		hasSecOrAccept = true
	}
	for i := idx + 1; i < n; i++ {
		cur := wireHeaderNames[i]
		if asciiEqualFoldStr(cur, "Host") || asciiCompareFold(prev, cur) > 0 {
			return false
		}
		if !hasSecOrAccept && (hasPrefixFoldASCII(cur, "accept") || hasPrefixFoldASCII(cur, "sec-")) {
			hasSecOrAccept = true
		}
		prev = cur
	}
	return hasSecOrAccept
}

func asciiCompareFold(a, b string) int {
	minLen := len(a)
	if len(b) < minLen {
		minLen = len(b)
	}
	for i := 0; i < minLen; i++ {
		ca := toLowerASCIIFP(a[i])
		cb := toLowerASCIIFP(b[i])
		if ca < cb {
			return -1
		}
		if ca > cb {
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

// hasTruncatedTwoPartChromeVersion detects Decepticon's `Chrome/124.0 ` 2-part version token
// inside a full `(KHTML, like Gecko)` Chromium UA (modern Chromium >=100 always emits 4-part `Chrome/NNN.0.0.0`).
func hasTruncatedTwoPartChromeVersion(ua string) bool {
	if !strings.Contains(ua, "(KHTML, like Gecko)") {
		return false
	}
	idx := strings.Index(ua, "Chrome/")
	if idx < 0 {
		return false
	}
	rest := ua[idx+len("Chrome/"):]
	i := 0
	maj := 0
	for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' && i < 5 {
		maj = maj*10 + int(rest[i]-'0')
		i++
	}
	if maj < 120 || i >= len(rest) || rest[i] != '.' {
		return false
	}
	i++ // skip first '.'
	minDigits := 0
	for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' && minDigits < 5 {
		i++
		minDigits++
	}
	if minDigits == 0 {
		return false
	}
	// If followed immediately by end-of-string or space/delimiter instead of a second '.', it's 2-part!
	if i == len(rest) || rest[i] == ' ' || rest[i] == ')' || rest[i] == ';' {
		return true
	}
	return false
}

func isDecepticonCurlCFFIMismatch(r *http.Request, ua string, chromeMajor uint8) (bool, string) {
	if ua == "" {
		return false, ""
	}
	if strings.Contains(ua, "Chrome/<CHROME_VER>") || containsFoldASCII(ua, "chrome/<chrome_ver>") {
		return true, "Decepticon curl_cffi unexpanded Chrome/<CHROME_VER> template User-Agent"
	}
	if chromeMajor < 120 {
		return false, ""
	}
	if strings.Contains(ua, "CriOS/") || IsInAppWebView(ua) || isDesktopAppEmbedUA(ua) {
		return false, ""
	}
	if hasTruncatedTwoPartChromeVersion(ua) {
		return true, "Decepticon curl_cffi 2-part Chrome version token lacking .0.0 patch segments"
	}
	if r == nil {
		return false, ""
	}
	acc := trimSpaceASCII(r.Header.Get("Accept"))
	lang := trimSpaceASCII(r.Header.Get("Accept-Language"))
	if acc != "" && lang != "" && containsFoldASCII(acc, "text/html") && containsFoldASCII(acc, "application/xhtml+xml") {
		// Real Chromium >=120 navigation Accept ALWAYS advertises image/webp or image/avif;
		// Decepticon's transport.py pairs Chrome >=120 UA/JA4 with Safari's Accept + hardcoded ko-KR Accept-Language.
		if !containsFoldASCII(acc, "image/webp") && !containsFoldASCII(acc, "image/avif") &&
			containsFoldASCII(lang, "ko-kr") {
			return true, "Decepticon curl_cffi Chrome User-Agent paired with Safari Accept and hardcoded ko-KR profile"
		}
	}
	return false, ""
}

func stripHostPortASCII(h string) string {
	h = trimSpaceASCII(h)
	if h == "" {
		return ""
	}
	if h[0] == '[' {
		if rb := strings.IndexByte(h, ']'); rb > 1 {
			return h[1:rb]
		}
		return h
	}
	// If single ':' (host:port), strip :port; leave bare IPv6 intact.
	firstColon := strings.IndexByte(h, ':')
	if firstColon >= 0 && strings.IndexByte(h[firstColon+1:], ':') < 0 {
		h = h[:firstColon]
	}
	for len(h) > 0 && h[len(h)-1] == '.' {
		h = h[:len(h)-1]
	}
	return h
}

func isTwoPartCCTLD(second, tld string) bool {
	if len(tld) != 2 {
		return false
	}
	return asciiEqualFoldStr(second, "com") ||
		asciiEqualFoldStr(second, "co") ||
		asciiEqualFoldStr(second, "net") ||
		asciiEqualFoldStr(second, "org") ||
		asciiEqualFoldStr(second, "gov") ||
		asciiEqualFoldStr(second, "edu") ||
		asciiEqualFoldStr(second, "ac")
}

func asciiEqualFoldStr(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if toLowerASCIIFP(a[i]) != toLowerASCIIFP(b[i]) {
			return false
		}
	}
	return true
}

// registrableDomainASCII extracts an eTLD+1 registrable domain suffix with 0 allocations.
func registrableDomainASCII(host string) string {
	host = stripHostPortASCII(host)
	if host == "" {
		return ""
	}
	lastDot := strings.LastIndexByte(host, '.')
	if lastDot <= 0 || lastDot == len(host)-1 {
		return host
	}
	tld := host[lastDot+1:]
	prefix := host[:lastDot]
	prevDot := strings.LastIndexByte(prefix, '.')
	if prevDot < 0 {
		return host
	}
	second := prefix[prevDot+1:]
	if isTwoPartCCTLD(second, tld) {
		beforeSecond := prefix[:prevDot]
		if thirdDot := strings.LastIndexByte(beforeSecond, '.'); thirdDot >= 0 {
			return host[thirdDot+1:]
		}
		return host
	}
	return host[prevDot+1:]
}

func domainMatchesAllowedList(host string, allowed []string) bool {
	for _, pat := range allowed {
		p := stripHostPortASCII(pat)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "*.") {
			suf := p[1:] // ".example.com"
			if len(host) > len(suf) && asciiEqualFoldStr(host[len(host)-len(suf):], suf) {
				return true
			}
			if asciiEqualFoldStr(host, p[2:]) {
				return true
			}
		} else if asciiEqualFoldStr(host, p) {
			return true
		}
	}
	return false
}

func inspectRawURIPathAndQuery(r *http.Request) uint8 {
	if r == nil {
		return 0
	}
	var mask uint8
	rawPath := ""
	rawQuery := ""
	if r.RequestURI != "" {
		uri := r.RequestURI
		// Handle absolute-form http://host/path?query
		if strings.HasPrefix(uri, "http://") || strings.HasPrefix(uri, "https://") {
			if sl := strings.Index(uri, "://"); sl >= 0 {
				afterScheme := uri[sl+3:]
				if pIdx := strings.IndexByte(afterScheme, '/'); pIdx >= 0 {
					uri = afterScheme[pIdx:]
				} else {
					uri = "/"
				}
			}
		}
		if qIdx := strings.IndexByte(uri, '?'); qIdx >= 0 {
			rawPath = uri[:qIdx]
			rawQuery = uri[qIdx+1:]
		} else {
			rawPath = uri
		}
	} else if r.URL != nil {
		if r.URL.RawPath != "" {
			rawPath = r.URL.RawPath
		} else {
			rawPath = r.URL.Path
		}
		rawQuery = r.URL.RawQuery
	}

	if rawPath != "" {
		if strings.Contains(rawPath, "//") {
			mask |= RawAnomDoubleSlash
		}
		if containsFoldASCII(rawPath, "%2e") || strings.Contains(rawPath, "/./") || strings.Contains(rawPath, "/../") || strings.HasSuffix(rawPath, "/..") {
			mask |= RawAnomDotSeg
		}
		if semi := strings.IndexByte(rawPath, ';'); semi >= 0 {
			// Scan each matrix segment; explicitly exempt Java Servlet `;jsessionid=` (F2-A).
			rem := rawPath[semi:]
			for len(rem) > 0 {
				sIdx := strings.IndexByte(rem, ';')
				if sIdx < 0 {
					break
				}
				after := rem[sIdx+1:]
				if !hasPrefixFoldASCII(after, "jsessionid=") {
					mask |= RawAnomMatrixSemi
					break
				}
				rem = after
			}
		}
	}

	if rawQuery != "" {
		if hasDuplicateBareQueryKey(rawQuery) {
			mask |= RawAnomDupBareKey
		}
	}
	return mask
}

func hasPrefixFoldASCII(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		if toLowerASCIIFP(s[i]) != lowerPrefix[i] {
			return false
		}
	}
	return true
}

// hasDuplicateBareQueryKey detects duplicate bare query keys lacking '=' (e.g. `?debug&debug`)
// with 0 allocations while never penalizing repeated `key=v1&key=v2` multi-select parameters.
func hasDuplicateBareQueryKey(rawQuery string) bool {
	var seen [8]uint32
	seenN := 0
	q := rawQuery
	for len(q) > 0 {
		amp := strings.IndexByte(q, '&')
		var part string
		if amp >= 0 {
			part = q[:amp]
			q = q[amp+1:]
		} else {
			part = q
			q = ""
		}
		if part == "" || strings.IndexByte(part, '=') >= 0 {
			continue
		}
		var h uint32 = 2166136261
		for i := 0; i < len(part); i++ {
			h ^= uint32(toLowerASCIIFP(part[i]))
			h *= 16777619
		}
		if h == 0 {
			h = 1
		}
		for i := 0; i < seenN; i++ {
			if seen[i] == h {
				return true
			}
		}
		if seenN < len(seen) {
			seen[seenN] = h
			seenN++
		}
	}
	return false
}

// InspectRawWire evaluates HTTP/TLS wire anomalies and offensive framework transport quirks
// with 0 heap allocations.
func InspectRawWire(r *http.Request, h Hello, isHTTPS bool, siteDomains []string) RawWireReport {
	return InspectRawWireWithOrder(r, h, isHTTPS, siteDomains, nil)
}

// InspectRawWireWithOrder evaluates InspectRawWire plus optional raw HTTP/1.1 wire header ordering.
func InspectRawWireWithOrder(r *http.Request, h Hello, isHTTPS bool, siteDomains []string, wireHeaderOrder []string) RawWireReport {
	var rep RawWireReport
	if r == nil {
		return rep
	}
	ua := r.UserAgent()
	rep.ChromeMajor = ExtractChromeMajor(ua)
	rep.Stack = ClassifyTransportStack(r, h)
	rep.AnomMask = inspectRawURIPathAndQuery(r)

	// 1. Host != SNI inspection (exempting HTTP/2 missing Host header, same eTLD+1 registrable domain, and configured site/SAN domains).
	if isHTTPS && r.TLS != nil && r.TLS.ServerName != "" {
		sniHost := stripHostPortASCII(r.TLS.ServerName)
		reqHost := stripHostPortASCII(r.Host)
		if reqHost == "" {
			// HTTP/2 uses :authority (mapped to r.Host by Go net/http); HTTP/1.1 missing Host is an anomaly.
			if r.ProtoMajor == 1 {
				rep.AnomMask |= RawAnomHostSNIMismatch
			}
		} else if !asciiEqualFoldStr(reqHost, sniHost) {
			sameReg := asciiEqualFoldStr(registrableDomainASCII(reqHost), registrableDomainASCII(sniHost))
			bothAllowedSAN := len(siteDomains) > 0 && domainMatchesAllowedList(reqHost, siteDomains) && domainMatchesAllowedList(sniHost, siteDomains)
			if !sameReg && !bothAllowedSAN {
				rep.AnomMask |= RawAnomHostSNIMismatch
			}
		}
	}

	// 2. CyberStrike BackendFetch (`inject-probe/send.ts:62-63`):
	//    (a) HTTP/1.1 body-bearing POST/PUT/PATCH missing Host or Content-Length; OR
	//    (b) Non-browser TLS stack (Node undici / FamLibrary / FamAutomation) replaying copied
	//        browser Sec-Fetch-Site / Sec-Fetch-Mode without Sec-CH-UA.
	if r.ProtoMajor == 1 && isBodyBearingMutationMethod(r.Method) {
		missingHost := trimSpaceASCII(r.Host) == ""
		missingCL := r.ContentLength > 0 && len(r.Header["Content-Length"]) == 0 && len(r.Header["Transfer-Encoding"]) == 0
		if missingHost || missingCL {
			rep.CyberStrikeBackendFetch = true
			rep.Stack = StackRawSocket
			rep.Reason = "CyberStrike BackendFetch HTTP/1.1 body mutation missing Host or Content-Length"
		}
	}
	if !rep.CyberStrikeBackendFetch && isHTTPS &&
		(h.Family == FamLibrary || h.Family == FamAutomation || isNodeUndiciJA4(h.JA4)) &&
		!IsInAppWebView(ua) && !isDesktopAppEmbedUA(ua) {
		sfSite := trimSpaceASCII(r.Header.Get("Sec-Fetch-Site"))
		sfMode := trimSpaceASCII(r.Header.Get("Sec-Fetch-Mode"))
		secCH := trimSpaceASCII(r.Header.Get("Sec-Ch-Ua"))
		if (sfSite != "" || sfMode != "") && secCH == "" && !isPureFirefoxUA(ua) && !isPureSafariUA(ua) {
			rep.CyberStrikeBackendFetch = true
			if isNodeUndiciJA4(h.JA4) {
				rep.Stack = StackNodeUndici
			}
			rep.Reason = "CyberStrike BackendFetch copied browser Sec-Fetch-* headers over non-browser TLS without Sec-CH-UA"
		}
	}

	// 3. ARTEX go-mitmproxy: collapsed JA4_c == "ab7e3b40a677" + claimed browser UA, or alphabetical HTTP/1.1 wire headers.
	if Claimed(ua) != "" {
		hasArtexJA4c := asciiEqualFoldStr(JA4cDigest(h.JA4), "ab7e3b40a677")
		hasArtexOrder := r.ProtoMajor == 1 && len(wireHeaderOrder) >= 5 && IsArtexAlphabeticalHTTP1Order(wireHeaderOrder)
		if hasArtexJA4c || (hasArtexOrder && (h.Family == FamLibrary || h.JA4 == "" || hasArtexJA4c)) {
			rep.ArtexMITMProxy = true
			if rep.Reason == "" {
				if hasArtexJA4c && hasArtexOrder {
					rep.Reason = "ARTEX go-mitmproxy JA4_c ab7e3b40a677 with alphabetical HTTP/1.1 header serialization"
				} else if hasArtexJA4c {
					rep.Reason = "ARTEX go-mitmproxy collapsed JA4_c ab7e3b40a677 with browser User-Agent"
				} else {
					rep.Reason = "ARTEX go-mitmproxy alphabetical HTTP/1.1 header serialization"
				}
			}
		}
	}

	// 4. Decepticon curl_cffi (`web/transport.py`): Chrome >=120 + Safari Accept + ko-KR, or 2-part Chrome/124.0 / <CHROME_VER>.
	if bad, reason := isDecepticonCurlCFFIMismatch(r, ua, rep.ChromeMajor); bad {
		rep.DecepticonCurlCFFI = true
		if rep.Reason == "" {
			rep.Reason = reason
		}
	}

	return rep
}
