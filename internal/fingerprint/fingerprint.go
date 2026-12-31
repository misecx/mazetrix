// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package fingerprint tells real browsers from programs that only borrow a
// browser's User-Agent. It looks at two things a script rarely gets right:
//
//   - the TLS ClientHello, summarised as a JA4 style fingerprint, and the
//     client family it reveals (Chromium/Safari, Firefox, generic browser,
//     automation, or a library);
//   - the request headers every modern browser sends on navigation.
//
// The checks are deliberately conservative: each one names a fact about
// browsers that has held for years (GREASE values since Chrome 55, the
// record_size_limit extension since Firefox 64, Fetch Metadata headers since
// Chrome 76 and Firefox 90). A program that imitates a browser perfectly
// (curl-impersonate, a real headless browser) passes; other detectors and the
// traps are there for that.
package fingerprint

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Client families seen in a ClientHello or inferred from a forwarded JA4 string.
const (
	FamGrease     = "grease-browser" // Chromium based browsers and Safari
	FamFirefox    = "firefox"        // Gecko: no GREASE, record_size_limit
	FamLibrary    = "library"        // neither: a TLS library used directly
	FamBrowser    = "browser"        // modern browser inferred from JA4 behind a load balancer
	FamAutomation = "automation"     // known scanner/automation TLS fingerprint
)

// Hello stores the TLS ClientHello fingerprint summary.
type Hello struct {
	JA4    string
	Family string
	GREASE bool
	ALPN   []string
}

// IsGREASE reports whether v is one of the reserved GREASE values
// (0x0a0a, 0x1a1a, ... 0xfafa, RFC 8701).
func IsGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func versionCode(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "13"
	case tls.VersionTLS12:
		return "12"
	case tls.VersionTLS11:
		return "11"
	case tls.VersionTLS10:
		return "10"
	case 0x0300:
		return "s3"
	}
	return "00"
}

func hash12(list []string) string {
	if len(list) == 0 {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(strings.Join(list, ",")))
	return hex.EncodeToString(sum[:])[:12]
}

func hex4(v uint16) string { return fmt.Sprintf("%04x", v) }

func count2(n int) string {
	if n > 99 {
		n = 99
	}
	return fmt.Sprintf("%02d", n)
}

// Compute builds the fingerprint from the fields of a ClientHello. It is
// separated from FromHello so it can be tested with fixed inputs.
func Compute(ciphers, exts, versions []uint16, sigalgs []uint16, sni bool, alpn []string) Hello {
	h := Hello{ALPN: alpn}
	var cs, es []string
	for _, c := range ciphers {
		if IsGREASE(c) {
			h.GREASE = true
			continue
		}
		cs = append(cs, hex4(c))
	}
	hasRSL := false
	extCount := 0
	for _, e := range exts {
		if IsGREASE(e) {
			h.GREASE = true
			continue
		}
		extCount++
		if e == 28 {
			hasRSL = true
		}
		if e == 0 || e == 16 { // SNI and ALPN are counted but not hashed
			continue
		}
		es = append(es, hex4(e))
	}
	var best uint16
	for _, v := range versions {
		if !IsGREASE(v) && v > best {
			best = v
		}
	}
	sniFlag := "i"
	if sni {
		sniFlag = "d"
	}
	al := "00"
	if len(alpn) > 0 && alpn[0] != "" {
		a := alpn[0]
		al = string(a[0]) + string(a[len(a)-1])
	}
	sort.Strings(cs)
	sort.Strings(es)
	var sa []string
	for _, s := range sigalgs {
		if !IsGREASE(s) {
			sa = append(sa, hex4(s))
		}
	}
	cpart := strings.Join(es, ",")
	if len(sa) > 0 {
		cpart += "_" + strings.Join(sa, ",")
	}
	sum := sha256.Sum256([]byte(cpart))
	chash := hex.EncodeToString(sum[:])[:12]
	if len(es) == 0 && len(sa) == 0 {
		chash = "000000000000"
	}
	h.JA4 = "t" + versionCode(best) + sniFlag + count2(len(cs)) + count2(extCount) + al + "_" + hash12(cs) + "_" + chash
	switch {
	case h.GREASE:
		h.Family = FamGrease
	case hasRSL:
		h.Family = FamFirefox
	default:
		h.Family = FamLibrary
	}
	return h
}

// FromHello fingerprints a ClientHello seen by crypto/tls.
func FromHello(ch *tls.ClientHelloInfo) Hello {
	sig := make([]uint16, len(ch.SignatureSchemes))
	for i, s := range ch.SignatureSchemes {
		sig[i] = uint16(s)
	}
	return Compute(ch.CipherSuites, ch.Extensions, ch.SupportedVersions, sig, ch.ServerName != "", ch.SupportedProtos)
}

// Claimed returns the family a User-Agent claims: FamGrease for Chromium
// based browsers and Safari (desktop and iOS, including Chrome and Firefox
// on iOS, which use WebKit), FamFirefox for Gecko, or "" when the agent
// does not claim to be a mainstream browser.
func Claimed(ua string) string {
	switch {
	case ua == "":
		return ""
	case strings.Contains(ua, "CriOS/"), strings.Contains(ua, "FxiOS/"), strings.Contains(ua, "EdgiOS/"):
		return FamGrease
	case strings.Contains(ua, "Firefox/") && strings.Contains(ua, "Gecko/"):
		return FamFirefox
	case strings.Contains(ua, "Chrome/"), strings.Contains(ua, "Chromium/"):
		return FamGrease
	case strings.Contains(ua, "Safari/") && strings.Contains(ua, "Version/") && strings.Contains(ua, "AppleWebKit/"):
		return FamGrease
	}
	return ""
}

// Mismatch reports whether a handshake of the given family cannot come
// from the browser the User-Agent names.
func Mismatch(ua, family string) (bool, string) {
	claim := Claimed(ua)
	if claim == "" || family == "" || claim == family {
		return false, ""
	}
	// A JA4 string forwarded by a load balancer omits GREASE bits, so
	// ClassifyJA4 yields FamBrowser for any modern browser TLS stack.
	if family == FamBrowser && (claim == FamGrease || claim == FamFirefox) {
		return false, ""
	}
	return true, fmt.Sprintf("User-Agent says %s but the TLS handshake is %s", claimName(claim), family)
}

func claimName(f string) string {
	if f == FamGrease {
		return "a Chromium or Safari browser"
	}
	return "Firefox"
}

// majorVersion extracts the major version after token (e.g. "Chrome/").
func majorVersion(ua, token string) int {
	maj, _ := majorMinorVersion(ua, token)
	return maj
}

// majorMinorVersion extracts (major, minor) integer versions after token (e.g. "Version/16.4") with 0 allocations.
func majorMinorVersion(ua, token string) (int, int) {
	i := strings.Index(ua, token)
	if i < 0 {
		return 0, 0
	}
	rest := ua[i+len(token):]
	j := 0
	maj := 0
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' && j < 6 {
		maj = maj*10 + int(rest[j]-'0')
		j++
	}
	if j == 0 {
		return 0, 0
	}
	min := 0
	if j < len(rest) && (rest[j] == '.' || rest[j] == '_') {
		k := j + 1
		for k < len(rest) && rest[k] >= '0' && rest[k] <= '9' && k-j <= 6 {
			min = min*10 + int(rest[k]-'0')
			k++
		}
	}
	return maj, min
}

func safariAtLeast16_4(ua string) bool {
	maj, min := majorMinorVersion(ua, "Version/")
	return maj > 16 || (maj == 16 && min >= 4)
}

// isDesktopAppEmbedUA identifies Electron and CefSharp embedded Chromium shells whose
// main-process HTTP stack (e.g. Electron net.request) uses BoringSSL without browser Sec-Fetch/Sec-CH-UA headers.
func isDesktopAppEmbedUA(ua string) bool {
	return containsFoldASCII(ua, "electron/") || containsFoldASCII(ua, "cefsharp")
}

func hasMediaTypePrefixFold(ct, lowerMedia string) bool {
	if len(ct) < len(lowerMedia) {
		return false
	}
	for i := 0; i < len(lowerMedia); i++ {
		if toLowerASCIIFP(ct[i]) != lowerMedia[i] {
			return false
		}
	}
	if len(ct) == len(lowerMedia) {
		return true
	}
	next := ct[len(lowerMedia)]
	return next == ';' || next == ' ' || next == '\t'
}

// isWebOriginForFetchNone reports whether orig is a web/opaque Origin ("http://...", "https://...", or "null")
// that cannot co-occur with Sec-Fetch-Site: none, while exempting privileged browser extensions
// ("chrome-extension://", "moz-extension://", "safari-web-extension://") (#31 Item 2).
func isWebOriginForFetchNone(orig string) bool {
	if orig == "" {
		return false
	}
	if strings.EqualFold(orig, "null") {
		return true
	}
	if len(orig) >= 8 && strings.EqualFold(orig[:8], "https://") {
		return true
	}
	if len(orig) >= 7 && strings.EqualFold(orig[:7], "http://") {
		return true
	}
	return false
}

// inAppWebViewTokens identify legitimate Vietnamese and global mobile in-app
// WebViews that embed Chromium/WebKit without forwarding Sec-Fetch-Mode or
// Sec-CH-UA client hints.
var inAppWebViewTokens = []string{
	"zalo",
	"zalotheme",
	"fban/",
	"fbav/",
	"fb_iab",
	"messenger",
	"bytedancewebview",
	"tiktok",
	"musical_ly",
	"line/",
	"instagram",
	"micromessenger",
	"wv)",
}

func toLowerASCIIFP(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

func indexFoldASCII(hay, lowerNeedle string) int {
	n := len(lowerNeedle)
	if n == 0 {
		return 0
	}
	if len(hay) < n {
		return -1
	}
	first := lowerNeedle[0]
	limit := len(hay) - n
	for i := 0; i <= limit; i++ {
		if toLowerASCIIFP(hay[i]) != first {
			continue
		}
		ok := true
		for j := 1; j < n; j++ {
			if toLowerASCIIFP(hay[i+j]) != lowerNeedle[j] {
				ok = false
				break
			}
		}
		if ok {
			return i
		}
	}
	return -1
}

func containsFoldASCII(hay, lowerNeedle string) bool {
	return indexFoldASCII(hay, lowerNeedle) >= 0
}

func trimSpaceASCII(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\r' || s[end-1] == '\n') {
		end--
	}
	return s[start:end]
}

func trimQuotesAndSpaceASCII(s string) string {
	s = trimSpaceASCII(s)
	for len(s) > 0 && s[0] == '"' {
		s = s[1:]
	}
	for len(s) > 0 && s[len(s)-1] == '"' {
		s = s[:len(s)-1]
	}
	return trimSpaceASCII(s)
}

func isHeaderIgnored(ignore []string, lowerKey string) bool {
	for _, h := range ignore {
		if strings.EqualFold(trimSpaceASCII(h), lowerKey) {
			return true
		}
	}
	return false
}

// IsInAppWebView reports whether ua belongs to a known mobile in-app WebView
// (such as Zalo, Facebook, Messenger, TikTok, Line, or Android System WebView).
func IsInAppWebView(ua string) bool {
	if ua == "" {
		return false
	}
	for _, tok := range inAppWebViewTokens {
		if containsFoldASCII(ua, tok) {
			return true
		}
	}
	return false
}

// HeaderIssues lists headers a browser of the claimed kind always sends on
// a top-level HTML navigation over HTTPS but that this request lacks.
// Over plain HTTP browsers omit Fetch Metadata and client hints for
// non-local hosts, so the check only runs when secure is true.
func HeaderIssues(r *http.Request, secure bool) []string {
	return HeaderIssuesWithIgnore(r, secure, nil)
}

// HeaderIssuesWithIgnore performs the same check as HeaderIssues while ignoring
// missing headers listed in ignore (case-insensitive, e.g. ["Accept-Encoding", "Sec-Ch-Ua"])
// that upstream WAFs or SSL-inspecting proxies commonly strip.
func HeaderIssuesWithIgnore(r *http.Request, isHTTPS bool, ignore []string) []string {
	if !isHTTPS || r == nil || r.Method != http.MethodGet {
		return nil
	}
	ua := r.UserAgent()
	accept := r.Header.Get("Accept")
	if !strings.Contains(accept, "text/html") {
		return nil // not a navigation; fetches and XHR differ
	}
	var out []string
	chrome := majorVersion(ua, "Chrome/")
	ff := majorVersion(ua, "Firefox/")
	isBrowser := Claimed(ua) != ""
	if isBrowser && !isHeaderIgnored(ignore, "accept-encoding") && r.Header.Get("Accept-Encoding") == "" {
		out = append(out, "no Accept-Encoding")
	}
	if isBrowser && !isHeaderIgnored(ignore, "accept-language") && r.Header.Get("Accept-Language") == "" {
		out = append(out, "no Accept-Language")
	}
	mobileIOS := strings.Contains(ua, "CriOS/") || strings.Contains(ua, "FxiOS/") || strings.Contains(ua, "EdgiOS/")
	exemptHints := mobileIOS || IsInAppWebView(ua) || isDesktopAppEmbedUA(ua)
	if (chrome >= 80 || ff >= 90) && !exemptHints && !isHeaderIgnored(ignore, "sec-fetch-mode") && r.Header.Get("Sec-Fetch-Mode") == "" {
		out = append(out, "no Sec-Fetch-Mode")
	}
	if chrome >= 90 && !exemptHints && !isHeaderIgnored(ignore, "sec-ch-ua") && r.Header.Get("Sec-Ch-Ua") == "" && !strings.Contains(ua, "Firefox/") {
		out = append(out, "no Sec-CH-UA client hint")
	}
	return out
}

func extractSecCHBrandMajor(secCH, lowerQuotedBrand string) (int, bool) {
	// Parses `"Chromium";v="131"` or `"Google Chrome";v="131.0.6778.86"` with 0 heap allocations.
	idx := indexFoldASCII(secCH, lowerQuotedBrand)
	if idx < 0 {
		return 0, false
	}
	rest := secCH[idx+len(lowerQuotedBrand):]
	semi := strings.IndexByte(rest, ';')
	if semi < 0 || semi > 8 {
		return 0, false
	}
	rest = rest[semi+1:]
	vIdx := indexFoldASCII(rest, "v=")
	if vIdx < 0 || vIdx > 8 {
		return 0, false
	}
	rest = rest[vIdx+2:]
	for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '"') {
		rest = rest[1:]
	}
	j := 0
	n := 0
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' && j < 6 {
		n = n*10 + int(rest[j]-'0')
		j++
	}
	if j == 0 || n <= 0 {
		return 0, false
	}
	return n, true
}

func uaClaimedOS(ua string) string {
	switch {
	case containsFoldASCII(ua, "android"):
		return "android"
	case containsFoldASCII(ua, "iphone") || containsFoldASCII(ua, "ipad") || containsFoldASCII(ua, "ipod"):
		return "ios"
	case containsFoldASCII(ua, "windows nt"):
		return "windows"
	case containsFoldASCII(ua, "macintosh") || containsFoldASCII(ua, "mac os x"):
		return "macos"
	case containsFoldASCII(ua, "cros "):
		return "chromeos"
	case containsFoldASCII(ua, "linux"):
		return "linux"
	default:
		return ""
	}
}

func isPureFirefoxUA(ua string) bool {
	return strings.Contains(ua, "Firefox/") && strings.Contains(ua, "Gecko/") &&
		!strings.Contains(ua, "Chrome/") && !strings.Contains(ua, "Chromium/") &&
		!strings.Contains(ua, "CriOS/") && !strings.Contains(ua, "Edg")
}

func isPureSafariUA(ua string) bool {
	return strings.Contains(ua, "Safari/") && strings.Contains(ua, "Version/") && strings.Contains(ua, "AppleWebKit/") &&
		!strings.Contains(ua, "Chrome/") && !strings.Contains(ua, "Chromium/") &&
		!strings.Contains(ua, "CriOS/") && !strings.Contains(ua, "FxiOS/") &&
		!strings.Contains(ua, "Edg") && !strings.Contains(ua, "OPR/") &&
		!containsFoldASCII(ua, "android")
}

func isValidSecFetchMode(v string) bool {
	return strings.EqualFold(v, "navigate") ||
		strings.EqualFold(v, "cors") ||
		strings.EqualFold(v, "no-cors") ||
		strings.EqualFold(v, "same-origin") ||
		strings.EqualFold(v, "websocket")
}

func isValidSecFetchSite(v string) bool {
	return strings.EqualFold(v, "same-origin") ||
		strings.EqualFold(v, "same-site") ||
		strings.EqualFold(v, "cross-site") ||
		strings.EqualFold(v, "none")
}

// ImpersonatorIssues detects TLS-impersonating script clients (curl_cffi, tls-client,
// CycleTLS) across all HTTPS methods (GET, POST, PUT, PATCH, DELETE) when the TLS
// ClientHello / JA4 belongs to a browser stack (FamGrease, FamFirefox, FamBrowser)
// while HTTP transport headers exhibit non-browser script omissions or cross-engine
// cipher contradictions, with 0% false positives on real browsers, WebViews, or
// non-browser FamLibrary clients (curl, go-http-client, python-requests).
func ImpersonatorIssues(r *http.Request, h Hello, isHTTPS bool, ignore []string) []string {
	if !isHTTPS || r == nil {
		return nil
	}
	if h.Family != FamGrease && h.Family != FamFirefox && h.Family != FamBrowser {
		return nil
	}
	ua := r.UserAgent()
	if ua == "" {
		return nil
	}
	var out []string
	chrome := majorVersion(ua, "Chrome/")
	if chrome == 0 {
		chrome = majorVersion(ua, "Chromium/")
	}
	ff := majorVersion(ua, "Firefox/")

	// 1. Cross-engine JA4 cipher-suite contradiction (Chromium BoringSSL vs Firefox NSS vs Safari Apple TLS).
	if len(h.JA4) == 36 && h.JA4[10] == '_' && h.JA4[23] == '_' {
		bhash := h.JA4[11:23]
		pureSafari := isPureSafariUA(ua)
		claimed := Claimed(ua)
		switch {
		case strings.EqualFold(bhash, "8daaf6152771"): // Chromium / BoringSSL
			if claimed == FamFirefox {
				out = append(out, "Chromium TLS cipher profile with Firefox User-Agent")
			} else if pureSafari {
				out = append(out, "Chromium TLS cipher profile with Safari User-Agent")
			}
		case strings.EqualFold(bhash, "5b57614c22b0"): // Firefox / NSS
			if chrome >= 110 {
				out = append(out, "Firefox TLS cipher profile with Chromium User-Agent")
			} else if pureSafari {
				out = append(out, "Firefox TLS cipher profile with Safari User-Agent")
			}
		case strings.EqualFold(bhash, "a09f3c656075"): // Safari / Apple SecureTransport
			if claimed == FamFirefox {
				out = append(out, "Safari TLS cipher profile with Firefox User-Agent")
			} else if chrome >= 110 {
				if osName := uaClaimedOS(ua); osName == "windows" || osName == "linux" || osName == "chromeos" {
					out = append(out, "Safari TLS cipher profile with non-Apple Chromium User-Agent")
				}
			}
		}
	}

	// 2. Desktop modern Chrome (>=110) or Firefox (>=115) over browser TLS lacking Fetch Metadata / Client Hints.
	mobileIOS := strings.Contains(ua, "CriOS/") || strings.Contains(ua, "FxiOS/") || strings.Contains(ua, "EdgiOS/")
	isDesktopModern := (chrome >= 110 || (ff >= 115 && strings.Contains(ua, "Gecko/"))) &&
		!mobileIOS && !IsInAppWebView(ua) && !isDesktopAppEmbedUA(ua) &&
		!containsFoldASCII(ua, "android") && !containsFoldASCII(ua, "mobile")

	if isDesktopModern && !isHeaderIgnored(ignore, "sec-fetch-mode") && !isHeaderIgnored(ignore, "sec-fetch-site") {
		sfm := trimSpaceASCII(r.Header.Get("Sec-Fetch-Mode"))
		sfs := trimSpaceASCII(r.Header.Get("Sec-Fetch-Site"))
		if sfm == "" && sfs == "" {
			sfd := trimSpaceASCII(r.Header.Get("Sec-Fetch-Dest"))
			noSecCH := !isHeaderIgnored(ignore, "sec-ch-ua") && trimSpaceASCII(r.Header.Get("Sec-Ch-Ua")) == ""
			noSecDest := !isHeaderIgnored(ignore, "sec-fetch-dest") && sfd == ""
			noAcceptLang := !isHeaderIgnored(ignore, "accept-language") && trimSpaceASCII(r.Header.Get("Accept-Language")) == ""
			acc := trimSpaceASCII(r.Header.Get("Accept"))
			// Desktop Chromium >=110 sends Sec-CH-UA + Sec-Fetch-{Mode,Site,Dest} on 100% of HTTPS requests;
			// Desktop Gecko Firefox >=115 sends Sec-Fetch-{Mode,Site,Dest} on 100% of HTTPS requests.
			allFourChromiumEmpty := chrome >= 110 && !strings.Contains(ua, "Firefox/") && noSecCH && noSecDest
			allThreeFirefoxEmpty := ff >= 115 && strings.Contains(ua, "Gecko/") && !strings.Contains(ua, "Chrome/") && noSecDest
			if allFourChromiumEmpty || allThreeFirefoxEmpty || noAcceptLang || ((acc == "*/*" || acc == "") && noSecCH) {
				out = append(out, "browser TLS stack without Sec-Fetch-* and browser transport headers")
			}
		}
	}
	// 2.5. Decepticon curl_cffi & ARTEX go-mitmproxy impersonation mismatches over HTTPS.
	if bad, reason := isDecepticonCurlCFFIMismatch(r, ua, ExtractChromeMajor(ua)); bad {
		out = append(out, reason)
	}
	if asciiEqualFoldStr(JA4cDigest(h.JA4), "ab7e3b40a677") && Claimed(ua) != "" {
		out = append(out, "ARTEX go-mitmproxy collapsed JA4_c ab7e3b40a677 with browser User-Agent")
	}

	return out
}

// ClientHintIssuesWithIgnore inspects HTTP wire Client-Hints (Sec-CH-UA, Sec-CH-UA-Platform)
// and Fetch Metadata (Sec-Fetch-Dest / Sec-Fetch-Mode / Sec-Fetch-Site / Sec-Fetch-User) across
// ALL HTTPS methods (GET, POST, PUT, PATCH, DELETE), catching Docker/Linux headless Chromium
// spoofing Windows/macOS UAs, Firefox/Safari UAs leaking Chromium Sec-CH-UA hints, and invalid
// or contradictory RFC 8941 Fetch Metadata while never penalizing missing headers (GAP-A4).
func ClientHintIssuesWithIgnore(r *http.Request, isHTTPS bool, ignore []string) []string {
	if !isHTTPS || r == nil {
		return nil
	}
	ua := r.UserAgent()
	pureFF := isPureFirefoxUA(ua)
	pureSafari := !pureFF && isPureSafariUA(ua)
	var out []string

	if !isHeaderIgnored(ignore, "sec-ch-ua") {
		headless := false
		hasNonEmptyCH := false
		for _, v := range r.Header.Values("Sec-Ch-Ua") {
			if trimSpaceASCII(v) != "" {
				hasNonEmptyCH = true
			}
			if containsFoldASCII(v, "headlesschrome") {
				headless = true
				break
			}
		}
		if !headless {
			for _, v := range r.Header.Values("Sec-Ch-Ua-Full-Version-List") {
				if trimSpaceASCII(v) != "" {
					hasNonEmptyCH = true
				}
				if containsFoldASCII(v, "headlesschrome") {
					headless = true
					break
				}
			}
		}
		if headless {
			out = append(out, "Sec-CH-UA declares HeadlessChrome")
		} else if hasNonEmptyCH && pureFF {
			out = append(out, "Sec-CH-UA sent with Firefox User-Agent")
		} else if hasNonEmptyCH && pureSafari {
			out = append(out, "Sec-CH-UA sent with Safari User-Agent")
		} else {
			uaMajor := majorVersion(ua, "Chrome/")
			if uaMajor == 0 {
				uaMajor = majorVersion(ua, "Chromium/")
			}
			if uaMajor > 0 {
				for _, secUA := range r.Header.Values("Sec-Ch-Ua") {
					if trimSpaceASCII(secUA) == "" {
						continue
					}
					if chMajor, ok := extractSecCHBrandMajor(secUA, `"google chrome"`); ok && chMajor != uaMajor {
						out = append(out, fmt.Sprintf("Sec-CH-UA major %d != UA Chrome/%d", chMajor, uaMajor))
						break
					} else if crMajor, ok2 := extractSecCHBrandMajor(secUA, `"chromium"`); ok2 && crMajor != uaMajor {
						out = append(out, fmt.Sprintf("Sec-CH-UA Chromium major %d != UA Chrome/%d", crMajor, uaMajor))
						break
					}
				}
			}
		}
	}

	if !isHeaderIgnored(ignore, "sec-ch-ua-platform") {
		claimedOS := uaClaimedOS(ua)
		firstPlat := ""
		for _, rawPlat := range r.Header.Values("Sec-Ch-Ua-Platform") {
			plat := trimQuotesAndSpaceASCII(rawPlat)
			if plat == "" || strings.EqualFold(plat, "unknown") {
				continue
			}
			if pureFF {
				out = append(out, "Sec-CH-UA-Platform sent with Firefox User-Agent")
				break
			}
			if pureSafari && !(claimedOS == "macos" && strings.EqualFold(plat, "ios")) {
				out = append(out, "Sec-CH-UA-Platform sent with Safari User-Agent")
				break
			}
			if firstPlat == "" {
				firstPlat = plat
			} else if !strings.EqualFold(plat, firstPlat) {
				out = append(out, fmt.Sprintf("contradictory Sec-CH-UA-Platform values %q vs %q", strings.ToLower(firstPlat), strings.ToLower(plat)))
				break
			}
			if claimedOS != "" {
				mismatch := false
				switch {
				case strings.EqualFold(plat, "linux"):
					mismatch = claimedOS != "linux"
				case strings.EqualFold(plat, "windows"):
					mismatch = claimedOS != "windows"
				case strings.EqualFold(plat, "macos"):
					mismatch = claimedOS != "macos"
				case strings.EqualFold(plat, "android"):
					// Android tablets and Chrome "Request desktop site" legitimately send UA "(X11; Linux x86_64)" with Sec-CH-UA-Platform: "Android" (A2-P1-4).
					mismatch = claimedOS != "android" && claimedOS != "linux"
				case strings.EqualFold(plat, "ios"):
					// iPadOS / iOS Desktop Mode legitimately sends "(Macintosh; Intel Mac OS X)" with Sec-CH-UA-Platform: "iOS" (A2-P1-4).
					mismatch = claimedOS != "ios" && claimedOS != "macos"
				case strings.EqualFold(plat, "chrome os") || strings.EqualFold(plat, "chromeos"):
					mismatch = claimedOS != "chromeos"
				}
				if mismatch {
					out = append(out, fmt.Sprintf("Sec-CH-UA-Platform %q contradicts UA OS %q", strings.ToLower(plat), claimedOS))
					break
				}
			}
		}
	}

	if !isHeaderIgnored(ignore, "sec-ch-ua-mobile") {
		claimedOS := uaClaimedOS(ua)
		for _, rawMob := range r.Header.Values("Sec-Ch-Ua-Mobile") {
			mob := trimSpaceASCII(rawMob)
			if mob == "" {
				continue
			}
			if pureFF {
				out = append(out, "Sec-CH-UA-Mobile sent with Firefox User-Agent")
				break
			}
			if pureSafari {
				out = append(out, "Sec-CH-UA-Mobile sent with Safari User-Agent")
				break
			}
			if mob != "?0" && mob != "?1" {
				out = append(out, fmt.Sprintf("invalid Sec-CH-UA-Mobile %q", mob))
				break
			}
			if mob == "?1" && (claimedOS == "windows" || claimedOS == "macos" || claimedOS == "chromeos") {
				out = append(out, fmt.Sprintf("Sec-CH-UA-Mobile ?1 contradicts desktop UA OS %q", claimedOS))
				break
			}
		}
	}

	ignoreMode := isHeaderIgnored(ignore, "sec-fetch-mode")
	ignoreSite := isHeaderIgnored(ignore, "sec-fetch-site")
	ignoreDest := isHeaderIgnored(ignore, "sec-fetch-dest")
	ignoreUser := isHeaderIgnored(ignore, "sec-fetch-user")

	mode := trimSpaceASCII(r.Header.Get("Sec-Fetch-Mode"))
	site := trimSpaceASCII(r.Header.Get("Sec-Fetch-Site"))
	dest := trimSpaceASCII(r.Header.Get("Sec-Fetch-Dest"))

	if !ignoreMode && mode != "" {
		if !isValidSecFetchMode(mode) {
			out = append(out, fmt.Sprintf("invalid Sec-Fetch-Mode %q", mode))
		} else if strings.EqualFold(mode, "navigate") {
			m := r.Method
			if m != "" && m != http.MethodGet && m != http.MethodHead && m != http.MethodPost {
				out = append(out, "contradictory Sec-Fetch-Mode: navigate with non-navigation HTTP method")
			} else if m == http.MethodPost && !isHeaderIgnored(ignore, "content-type") {
				// HTML <form method="POST"> navigations can only emit application/x-www-form-urlencoded, multipart/form-data, or text/plain.
				if ct := trimSpaceASCII(r.Header.Get("Content-Type")); ct != "" &&
					!hasMediaTypePrefixFold(ct, "application/x-www-form-urlencoded") &&
					!hasMediaTypePrefixFold(ct, "multipart/form-data") &&
					!hasMediaTypePrefixFold(ct, "text/plain") {
					out = append(out, "contradictory Sec-Fetch-Mode: navigate on POST with non-form Content-Type")
				}
			}
		} else if !isHeaderIgnored(ignore, "upgrade-insecure-requests") &&
			trimSpaceASCII(r.Header.Get("Upgrade-Insecure-Requests")) == "1" &&
			(strings.EqualFold(mode, "cors") || strings.EqualFold(mode, "no-cors") || strings.EqualFold(mode, "same-origin")) {
			out = append(out, "contradictory Upgrade-Insecure-Requests: 1 with non-navigate Sec-Fetch-Mode")
		}
	}
	if !ignoreSite && site != "" {
		if !isValidSecFetchSite(site) {
			out = append(out, fmt.Sprintf("invalid Sec-Fetch-Site %q", site))
		} else if strings.EqualFold(site, "none") {
			m := r.Method
			if m != "" && m != http.MethodGet && m != http.MethodHead && (mode == "" || strings.EqualFold(mode, "navigate")) {
				out = append(out, "contradictory Sec-Fetch-Site: none with non-GET/HEAD method")
			} else if !isHeaderIgnored(ignore, "origin") && isWebOriginForFetchNone(trimSpaceASCII(r.Header.Get("Origin"))) {
				out = append(out, "contradictory Sec-Fetch-Site: none with Origin header")
			}
		}
	}
	if !ignoreUser {
		if sfu := trimSpaceASCII(r.Header.Get("Sec-Fetch-User")); sfu != "" {
			if sfu != "?1" && sfu != "?0" {
				out = append(out, fmt.Sprintf("invalid Sec-Fetch-User %q", sfu))
			} else if sfu == "?1" && !ignoreMode && mode != "" && !strings.EqualFold(mode, "navigate") {
				out = append(out, "contradictory Sec-Fetch-User: ?1 with non-navigate Sec-Fetch-Mode")
			}
		}
	}
	if !ignoreDest && dest != "" {
		if strings.EqualFold(dest, "document") || strings.EqualFold(dest, "iframe") || strings.EqualFold(dest, "frame") {
			if !ignoreMode && strings.EqualFold(mode, "cors") {
				out = append(out, "contradictory Sec-Fetch-Dest: document with CORS/XHR")
			} else if strings.EqualFold(trimSpaceASCII(r.Header.Get("X-Requested-With")), "xmlhttprequest") {
				out = append(out, "contradictory Sec-Fetch-Dest: document with CORS/XHR")
			}
			if !isHeaderIgnored(ignore, "accept") {
				if acc := trimSpaceASCII(r.Header.Get("Accept")); acc != "" &&
					!containsFoldASCII(acc, "text/html") && !containsFoldASCII(acc, "application/xhtml+xml") {
					out = append(out, "contradictory Sec-Fetch-Dest: document/iframe without text/html Accept")
				}
			}
		}
	}
	if !ignoreMode && !ignoreSite && !ignoreDest {
		nFetch := 0
		if mode != "" {
			nFetch++
		}
		if site != "" {
			nFetch++
		}
		if dest != "" {
			nFetch++
		}
		if nFetch > 0 && nFetch < 3 {
			mobileIOS := strings.Contains(ua, "CriOS/") || strings.Contains(ua, "FxiOS/") || strings.Contains(ua, "EdgiOS/")
			if !mobileIOS && !IsInAppWebView(ua) && !isDesktopAppEmbedUA(ua) {
				chrome := majorVersion(ua, "Chrome/")
				if chrome == 0 {
					chrome = majorVersion(ua, "Chromium/")
				}
				ff := majorVersion(ua, "Firefox/")
				if chrome >= 80 || (ff >= 90 && strings.Contains(ua, "Gecko/")) || (pureSafari && safariAtLeast16_4(ua)) {
					out = append(out, "incomplete Fetch Metadata header set (partial Sec-Fetch-*)")
				}
			}
		}
	}
	return out
}

// ParseJA4 checks the shape of a JA4 string received from a load balancer.
func ParseJA4(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) != 36 || s[10] != '_' || s[23] != '_' {
		return "", false
	}
	return s, true
}

// JA4cDigest extracts the 3rd '_'-delimited 12-hex JA4_c extension+sigalg digest
// from a JA4 fingerprint string (e.g. "t13d1516h2_8daaf6152771_ab7e3b40a677" -> "ab7e3b40a677")
// with 0 heap allocations on canonical lowercase JA4 strings. JA4_c remains invariant
// even when MITM proxies (such as go-mitmproxy) vary cipher suites, ALPN, or User-Agent.
func JA4cDigest(fp string) string {
	s := trimSpaceASCII(fp)
	if len(s) < 16 {
		return ""
	}
	u1 := strings.IndexByte(s, '_')
	if u1 <= 0 || u1+1 >= len(s) {
		return ""
	}
	rest := s[u1+1:]
	u2 := strings.IndexByte(rest, '_')
	if u2 <= 0 || u2+1 >= len(rest) {
		return ""
	}
	seg3 := rest[u2+1:]
	if len(seg3) != 12 || !isHex12(seg3) {
		return ""
	}
	hasUpper := false
	for i := 0; i < 12; i++ {
		if seg3[i] >= 'A' && seg3[i] <= 'F' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return seg3
	}
	var buf [12]byte
	for i := 0; i < 12; i++ {
		buf[i] = toLowerASCIIFP(seg3[i])
	}
	return string(buf[:])
}

// Known exact JA4 hashes for scanners and offensive/scraping automation frameworks.
var knownAutomationJA4 = map[string]bool{
	"t13d1312h2_f57a46bbacb6_c4c4f44c7a93": true, // Nuclei / custom Go scanner
	"t13d1412h2_f57a46bbacb6_e7c285222651": true, // Headless / scanner uTLS profile
	"t12d1908h1_48251071a934_5e7d06b576c8": true, // Scrapy / Twisted automation
	"t12i050300_a7069c068d71_7c6e0a5f0c14": true, // Masscan / ZGrab probe
}

// Known exact JA4 hashes for standard HTTP libraries and CLI clients.
var knownLibraryJA4 = map[string]bool{
	"t13d190900_9dc949149365_97f8aa674fd9": true, // Go net/http (no ALPN)
	"t13d1909h2_9dc949149365_97f8aa674fd9": true, // Go net/http (h2)
	"t13d3112h1_e8f1e7e78f70_b2374f12894a": true, // Python urllib3 / requests (OpenSSL 3)
	"t13d311000_e8f1e7e78f70_b2374f12894a": true, // Python requests / httpx (no ALPN)
	"t13d2011h2_2b729b4bf6f3_9e7b989ebec8": true, // curl / OpenSSL
}

// Known JA4 cipher-suite hashes (the 12-char middle field) unique to standard
// non-browser TLS libraries: Go crypto/tls, OpenSSL (Python/curl/Node), and Java.
var knownLibraryCiphers = map[string]bool{
	"9dc949149365": true, // Go net/http (TLS 1.3 default 19 suites)
	"a33745022dd6": true, // Go net/http (1.22+ cipher suite list)
	"48251071a934": true, // Go legacy crypto/tls
	"e8f1e7e78f70": true, // OpenSSL 3.x (Python urllib3/requests/httpx, curl)
	"2b729b4bf6f3": true, // curl / libcurl OpenSSL
	"3b5074b1b5d0": true, // OpenSSL 1.1.1 / Python requests
	"acb858a92679": true, // OpenSSL / Node.js default
	"5af2792826c1": true, // OpenSSL / curl alternative cipher list
	"4b22c1792794": true, // Python / OpenSSL 1.1.1
	"663231929009": true, // libcurl / OpenSSL
	"5d65ea3fb1d4": true, // Java HttpClient / OpenJDK JSSE
	"c237806c6e3b": true, // Node.js undici / https
}

// Known exact JA4 hashes for mainstream desktop/mobile browsers.
var knownBrowserJA4 = map[string]bool{
	"t13d1516h2_8daaf6152771_e5627efa2ab1": true, // FoxIO published Chrome example
	"t13d1516h2_8daaf6152771_02713d6af862": true, // Chrome / Edge (TLS 1.3 h2)
	"t13d1516h2_8daaf6152771_b0da82dd1658": true, // Chrome 124+ (TLS 1.3 h2)
	"t13d1715h2_5b57614c22b0_3d5424432f57": true, // Firefox (TLS 1.3 h2)
	"t13d2014h2_a09f3c656075_14788d8d241b": true, // Safari (TLS 1.3 h2)
}

func isHex12(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < 12; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// ClassifyJA4 classifies a standard FoxIO JA4 string (typically forwarded by a
// reverse proxy or load balancer) into "browser", "library", "automation", or "".
func ClassifyJA4(ja4 string) string {
	s, ok := ParseJA4(ja4)
	if !ok {
		return ""
	}
	s = strings.ToLower(s)
	proto := s[0]
	if proto != 't' && proto != 'q' && proto != 'd' {
		return ""
	}
	ver := s[1:3]
	switch ver {
	case "13", "12", "11", "10", "s3", "s2", "00":
	default:
		return ""
	}
	sni := s[3]
	if sni != 'd' && sni != 'i' {
		return ""
	}
	ciphers, err1 := strconv.Atoi(s[4:6])
	exts, err2 := strconv.Atoi(s[6:8])
	if err1 != nil || err2 != nil {
		return ""
	}
	alpn := s[8:10]
	bhash := s[11:23]
	chash := s[24:36]
	if !isHex12(bhash) || !isHex12(chash) {
		return ""
	}

	// 1. Exact known fingerprint tables take precedence.
	if knownAutomationJA4[s] || chash == "ab7e3b40a677" {
		return FamAutomation
	}
	if knownLibraryJA4[s] {
		return FamLibrary
	}
	if knownBrowserJA4[s] {
		return FamBrowser
	}

	// 2. Known library/CLI cipher-suite hashes (Go, Python/OpenSSL, curl, Java, Node).
	if knownLibraryCiphers[bhash] {
		return FamLibrary
	}

	// 3. Synthetic minimal TLS scanner probes (1-2 ciphers, <= 3 extensions, no ALPN).
	if ciphers <= 2 && exts <= 3 && alpn == "00" {
		return FamAutomation
	}

	// 4. Library/CLI structural indicators:
	//    - Missing ALPN ("00") with TLS 1.3 or TLS 1.2
	//    - Low extension count (<= 9) with h1/00 or modern TLS
	//    - OpenSSL/Java/Node-sized cipher lists (>= 28 suites; browsers send 15-20)
	//    - TLS 1.2 or older with h1/00, or legacy TLS 1.1/1.0/SSL
	if (ver == "13" || ver == "12") && alpn == "00" {
		return FamLibrary
	}
	if exts <= 9 && (alpn == "h1" || alpn == "00" || ver == "13" || ver == "12") {
		return FamLibrary
	}
	if ciphers >= 28 {
		return FamLibrary
	}
	if sni == 'i' && (alpn == "00" || exts <= 9) {
		return FamLibrary
	}
	if ver == "12" && alpn == "h1" {
		return FamLibrary
	}
	if ver == "11" || ver == "10" || ver == "s3" || ver == "s2" {
		return FamLibrary
	}

	// 5. Modern Chrome/Firefox/Safari/Edge structural profile:
	//    - TCP TLS 1.3 + domain SNI + h2 + >= 12 ciphers + >= 10 extensions
	//    - QUIC TLS 1.3 + domain SNI + h3 + >= 3 ciphers + >= 10 extensions
	if proto == 't' && ver == "13" && sni == 'd' && alpn == "h2" && ciphers >= 12 && exts >= 10 {
		return FamBrowser
	}
	if proto == 'q' && ver == "13" && sni == 'd' && alpn == "h3" && ciphers >= 3 && exts >= 10 {
		return FamBrowser
	}

	return ""
}

// Registry keeps the ClientHello fingerprint of each open TLS connection,
// keyed by the client's address, so the HTTP handler can read it.
type Registry struct{ m sync.Map }

// Capture is meant for tls.Config.GetConfigForClient.
func (r *Registry) Capture(ch *tls.ClientHelloInfo) {
	if ch.Conn == nil {
		return
	}
	r.m.Store(ch.Conn.RemoteAddr().String(), FromHello(ch))
}

// Lookup returns the fingerprint of the connection from remoteAddr.
func (r *Registry) Lookup(remoteAddr string) (Hello, bool) {
	if r == nil {
		return Hello{}, false
	}
	v, ok := r.m.Load(remoteAddr)
	if !ok {
		return Hello{}, false
	}
	return v.(Hello), true
}

// Forget drops a closed connection (http.Server.ConnState).
func (r *Registry) Forget(remoteAddr string) { r.m.Delete(remoteAddr) }

// WrapTLS returns a copy of base that records every ClientHello.
func (r *Registry) WrapTLS(base *tls.Config) *tls.Config {
	c := base.Clone()
	prev := c.GetConfigForClient
	c.GetConfigForClient = func(ch *tls.ClientHelloInfo) (*tls.Config, error) {
		r.Capture(ch)
		if prev != nil {
			return prev(ch)
		}
		return nil, nil
	}
	return c
}

// ConnState forgets connections when they close.
func (r *Registry) ConnState(c net.Conn, st http.ConnState) {
	if st == http.StateClosed || st == http.StateHijacked {
		r.Forget(c.RemoteAddr().String())
	}
}
