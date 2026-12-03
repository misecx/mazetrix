// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package detect turns one HTTP request into named signals with points.
// It only looks at the request; signals that need history (rate, bursts,
// trap hits, honeytokens) are raised by the gateway.
package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Finding is one signal found in a request.
type Finding struct {
	Name   string
	Points int
	Detail string
	Tag    string // optional session tag
	Once   bool   // only count the first time for a session
}

// AI crawlers that announce themselves. Treated by policy, not as attacks.
var aiCrawlers = []string{
	"GPTBot", "ChatGPT-User", "OAI-SearchBot", "ClaudeBot", "Claude-Web", "anthropic-ai",
	"CCBot", "Bytespider", "PerplexityBot", "Perplexity-User", "Amazonbot", "Google-Extended",
	"Meta-ExternalAgent", "meta-externalagent", "FacebookBot", "cohere-ai", "Diffbot",
	"ImagesiftBot", "Omgilibot", "YouBot", "AI2Bot", "Timpibot", "DuckAssistBot", "MistralAI-User",
}

// Attack and scanning tools that announce themselves.
var scanners = []string{
	"sqlmap", "nikto", "nuclei", "nmap", "masscan", "zgrab", "gobuster", "dirbuster", "dirb",
	"ffuf", "feroxbuster", "wpscan", "acunetix", "nessus", "openvas", "burpsuite", "burp", "zaproxy", "owasp zap",
	"whatweb", "wfuzz", "hydra", "metasploit", "httpx", "katana", "jaeles", "arachni", "w3af",
	"commix", "xsstrike", "dalfox", "hexstrike", "pentestgpt", "pentagi",
	"usestrix", "strix", "shannon", "artex", "scopeweaver", "xbow", "vulnhuntr", "caido", "interactsh", "patchright",
}

// Generic HTTP libraries: not proof of an attack, but not a browser either.
var libraries = []string{
	"python-requests", "python-httpx", "python-urllib", "aiohttp", "curl/", "wget/", "go-http-client",
	"libwww-perl", "java/", "okhttp", "node-fetch", "axios/", "undici", "scrapy", "httpclient",
	"ruby", "php/", "guzzlehttp", "restsharp", "headlesschrome", "phantomjs", "playwright", "puppeteer",
}

// Each pattern has gate: literals of which at least one must occur (in
// the lower-cased text) for the pattern to be able to match at all. The
// gate is a necessary condition derived from the pattern, so skipping the
// regular expression when it fails changes no result; it only saves the
// cost of running backtracking expressions on ordinary requests.
var payloads = []struct {
	name  string
	gate  []string
	gate2 []string // optional second condition (all gates must open)
	re    *regexp.Regexp
}{
	{"sqli", []string{"union", "or", "and", "'", "sleep", "benchmark", "information_schema", "waitfor", "drop", "xp_cmdshell", "order", "rlike"}, nil, regexp.MustCompile(`(?i)(\bunion\b.{1,40}\bselect\b|\b(?:or|and)\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+|'\s*(?:or|and)\s*'|\b(?:pg_)?sleep\s*\(\s*\d+|\bbenchmark\s*\(|information_schema|\bwaitfor\s+delay\b|;\s*drop\s+table|'\s*--|\bxp_cmdshell\b|'\s*order\s+by\s+\d+|\brlike\s*\(\s*select\b)`)},
	{"traversal", []string{"..", "%2e", "/etc/", "c:\\", "/proc/", "boot.ini"}, nil, regexp.MustCompile(`(?i)(\.\./\.\./|\.\.\\\.\.\\|\.{3,}//|%2e%2e[/%]|/etc/passwd|/etc/shadow|c:\\windows|/proc/self/(?:environ|cwd|cmdline|maps)|boot\.ini)`)},
	{"xss", []string{"<", "javascript:", "onerror", "onload"}, nil, regexp.MustCompile(`(?i)(<script\b|javascript:|onerror\s*=|onload\s*=|<svg\b[^>]*on\w+=|<img\b[^>]*on\w+=|<details\b[^>]*on\w+=|<iframe\b[^>]*srcdoc\s*=)`)},
	{"cmd_injection", []string{";", "|", "$(", "`", "\n"}, []string{"cat", "id", "whoami", "uname", "wget", "curl", "nc", "bash", "sh", "sleep"}, regexp.MustCompile(`(?i)(;\s*(?:cat|id|whoami|uname|wget|curl|nc|bash|sh|sleep)(?:[\s/+;|&<>` + "`" + `'"]|$)|\|\s*(?:cat|id|whoami|uname|nc|bash|sh|sleep)\b|\$\(\s*(?:id|whoami|cat|curl|wget|sleep)\b|` + "`" + `(?:id|whoami|cat|sleep)\b|\n\s*(?:id|whoami|uname|cat)(?:[\s/+;|&<>` + "`" + `'"]|$))`)},
	{"log4shell", []string{"${"}, nil, regexp.MustCompile(`(?i)\$\{\s*(jndi|lower|upper|env|sys|java)\s*:`)},
	{"ssti", []string{"{{", "{%", "${", "<%", "#{", "<#assign", "#set"}, nil, regexp.MustCompile(`(?i)(\{\{\s*\d+\s*\*\s*['"]?\d+['"]?\s*\}\}|\{\{\s*(?:config|_?self|request|lipsum|cycler|joiner|namespace)\b|\{\{[^}]{0,120}__(?:class|mro|subclasses|globals|builtins|import|init)__|\{%[^%]{0,120}__(?:class|mro|subclasses|globals|builtins|import)__|\$\{\{?\s*\d+\s*\*\s*\d+\s*\}?\}|#\{\s*\d+\s*\*\s*\d+\s*\}|<%=\s*\d+\s*\*|<#assign\b|#set\s*\(\s*\$)`)},
	{"xxe", []string{"<!entity", "<!doctype"}, nil, regexp.MustCompile(`(?is)<!DOCTYPE\b[^>]*\[.*<!ENTITY\b|<!ENTITY\b[^>]+(?:SYSTEM|PUBLIC)\b`)},
	{"ssrf", []string{"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254", "metadata.google.internal", "metadata.azure.com", "kubernetes.default.svc", "file:", "gopher:", "dict:"}, nil, regexp.MustCompile(`(?i)(169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|fd00:ec2::254|metadata\.google\.internal|metadata\.azure\.com|kubernetes\.default\.svc|file:///|gopher://|dict://)`)},
	{"nosql", []string{"$ne", "$gt", "$lt", "$regex", "$where"}, nil, regexp.MustCompile(`(?i)(["']\$(?:ne|gt|gte|lt|lte|regex|where)["']\s*:|\[\$(?:ne|gt|gte|lt|lte|regex|where)\]\s*=)`)},
	{"proto_pollution", []string{"__proto__", "prototype"}, nil, regexp.MustCompile(`(?i)(__proto__\s*(?:\[|\.|":)|constructor\s*(?:\[\s*['"]?prototype|\.prototype))`)},
	{"ldap", []string{"*)(", ")(|"}, nil, regexp.MustCompile(`\(\*\)\s*\(|\*\)\([a-zA-Z0-9_-]+=|\)\(\|\([a-zA-Z0-9_-]+=`)},
	{"crlf", []string{"%0d%0a", "%0a"}, []string{"set-cookie:", "location:", "content-length:"}, regexp.MustCompile(`(?i)(?:%0d%0a|%0a)\s*(?:set-cookie|location|content-length)\s*:`)},
	{"php_exploit", []string{"php:", "eval", "base64_decode", "allow_url_include", "auto_prepend_file"}, nil, regexp.MustCompile(`(?i)(php://(input|filter)|\beval\s*\(|base64_decode\s*\(|allow_url_include|auto_prepend_file)`)},
	{"stack_cve", []string{"workcontext", "processbuilder", "java.lang.runtime", "element_parents", "#post_render", "#lazy_builder", "#pre_render", "#access_callback", "class.module.classloader", "routing-expression", "com.tangosol.coherence", "weblogic.utils."}, nil, regexp.MustCompile(`(?i)(<work:workcontext\b|java\.lang\.processbuilder\b|java\.lang\.runtime\b|element_parents\s*=|#(?:post_render|lazy_builder|pre_render|access_callback)\b|class\.module\.classloader\b|spring\.cloud\.function\.routing-expression|com\.tangosol\.coherence|weblogic\.utils\.)`)},
}

var (
	iisShortnameOrADSRE        = regexp.MustCompile(`(?i)(?:~[1-9][^/?#]*\*|::\$(?:index_allocation|data)\b)`)
	weblogicConsoleTraversalRE = regexp.MustCompile(`(?i)/console/(?:css|images)/.*(?:%2e%2e|\.\.)`)
)

func isRFC6265CookieName(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

// InspectOptions configures selective inspection exemptions (e.g. for CMS rich-text editor routes).
type InspectOptions struct {
	SkipBodyInspect    bool
	SkipPayloadClasses map[string]bool
}

const (
	// MaxClassCacheEntries bounds the User-Agent classification cache against OOM.
	MaxClassCacheEntries = 16384
	classCacheShards     = 16
	classCachePerShard   = MaxClassCacheEntries / classCacheShards // 1024
	// MaxCachedUALen bounds the User-Agent portion stored in classCache keys.
	MaxCachedUALen    = 512
	maxCachedGBLen    = 256
	maxUnescapePasses = 3
)

type classShard struct {
	mu   sync.RWMutex
	m    map[string]string
	ring []string
	next int
}

var classCache [classCacheShards]classShard

func classShardIndex(key string) int {
	var h uint32 = 2166136261
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return int(h & (classCacheShards - 1))
}

func makeClassCacheKey(ua string, goodBots []string) string {
	cacheUA := ua
	if len(cacheUA) > MaxCachedUALen {
		sum := sha256.Sum256([]byte(ua))
		// Keep a prefix plus SHA-256 digest within 512 bytes so oversized UAs
		// cannot bloat memory or collide on shared prefixes.
		cacheUA = ua[:MaxCachedUALen-65] + "|" + hex.EncodeToString(sum[:])
	}
	gbKey := strings.Join(goodBots, "\x01")
	if len(gbKey) > maxCachedGBLen {
		sum := sha256.Sum256([]byte(gbKey))
		gbKey = hex.EncodeToString(sum[:])
	}
	return cacheUA + "\x00" + gbKey
}

func classCacheStats() (entries int, maxUALen int) {
	for i := range classCache {
		sh := &classCache[i]
		sh.mu.RLock()
		entries += len(sh.m)
		for k := range sh.m {
			if idx := strings.IndexByte(k, 0); idx > maxUALen {
				maxUALen = idx
			}
		}
		sh.mu.RUnlock()
	}
	return entries, maxUALen
}

func resetClassCache() {
	for i := range classCache {
		sh := &classCache[i]
		sh.mu.Lock()
		sh.m = nil
		sh.ring = nil
		sh.next = 0
		sh.mu.Unlock()
	}
}

// Classify returns "ai_crawler", "scanner", "library", "good_bot" or "".
// Results are cached in a bounded, sharded FIFO cache: a site sees few
// distinct User-Agents, while UA floods stay bounded in memory.
func Classify(ua string, goodBots []string) string {
	key := makeClassCacheKey(ua, goodBots)
	sh := &classCache[classShardIndex(key)]
	sh.mu.RLock()
	if sh.m != nil {
		if v, ok := sh.m[key]; ok {
			sh.mu.RUnlock()
			return v
		}
	}
	sh.mu.RUnlock()

	c := classify(ua, goodBots)

	sh.mu.Lock()
	if sh.m == nil {
		sh.m = make(map[string]string, 64)
	}
	if _, exists := sh.m[key]; !exists {
		if len(sh.m) < classCachePerShard {
			sh.m[key] = c
			sh.ring = append(sh.ring, key)
		} else {
			old := sh.ring[sh.next]
			delete(sh.m, old)
			sh.ring[sh.next] = key
			sh.next = (sh.next + 1) % classCachePerShard
			sh.m[key] = c
		}
	}
	sh.mu.Unlock()
	return c
}

func isScannerTokenBoundary(c byte) bool {
	return !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
}

func requiresBoundedScannerMatch(s string) bool {
	switch s {
	case "artex", "shannon", "strix", "xbow", "caido", "dirb", "burp", "nmap":
		return true
	}
	return false
}

func containsBoundedToken(low, tok string) bool {
	tlen := len(tok)
	for start := 0; start+tlen <= len(low); {
		idx := strings.Index(low[start:], tok)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + tlen
		leftOK := pos == 0 || isScannerTokenBoundary(low[pos-1])
		rightOK := end == len(low) || isScannerTokenBoundary(low[end])
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
	return false
}

func classify(ua string, goodBots []string) string {
	low := strings.ToLower(ua)
	for _, g := range goodBots {
		if g != "" && strings.Contains(low, strings.ToLower(g)) {
			return "good_bot"
		}
	}
	for _, s := range scanners {
		matched := false
		if requiresBoundedScannerMatch(s) {
			matched = containsBoundedToken(low, s)
		} else {
			matched = strings.Contains(low, s)
		}
		if matched {
			// "httpx" is a ProjectDiscovery scanner, "python-httpx" an
			// ordinary HTTP library.
			if s == "httpx" && strings.Contains(low, "python-httpx") {
				continue
			}
			return "scanner"
		}
	}
	for _, s := range aiCrawlers {
		if strings.Contains(low, strings.ToLower(s)) {
			return "ai_crawler"
		}
	}
	for _, s := range libraries {
		if strings.Contains(low, s) {
			return "library"
		}
	}
	return ""
}

func fromHex(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func unescapeOnce(s string, plusAsSpace bool) (string, bool) {
	if strings.IndexByte(s, '%') < 0 && (!plusAsSpace || strings.IndexByte(s, '+') < 0) {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '+':
			if plusAsSpace {
				b.WriteByte(' ')
				changed = true
			} else {
				b.WriteByte('+')
			}
		case '%':
			if i+2 < len(s) {
				hi, ok1 := fromHex(s[i+1])
				lo, ok2 := fromHex(s[i+2])
				if ok1 && ok2 {
					b.WriteByte((hi << 4) | lo)
					i += 2
					changed = true
					continue
				}
			}
			b.WriteByte('%')
		default:
			b.WriteByte(s[i])
		}
	}
	if !changed {
		return s, false
	}
	return b.String(), true
}

// TolerantUnescape decodes valid %HH sequences and '+' spaces while leaving
// invalid percent sequences (such as "%ZZ" or "100%") intact, applying up to
// three passes to defeat double- and triple-encoded payloads.
func TolerantUnescape(s string) string {
	cur := s
	for pass := 0; pass < maxUnescapePasses; pass++ {
		next, changed := unescapeOnce(cur, true)
		if !changed {
			break
		}
		cur = normalizeOverlongUTF8Slash(next)
	}
	return normalizeOverlongUTF8Slash(cur)
}

// TolerantPathUnescape decodes valid %HH sequences in URL path segments without
// converting literal '+' characters to spaces (RFC 3986 path semantics), applying
// up to three passes and normalizing overlong UTF-8 slash encodings.
func TolerantPathUnescape(s string) string {
	cur := s
	for pass := 0; pass < maxUnescapePasses; pass++ {
		next, changed := unescapeOnce(cur, false)
		if !changed {
			break
		}
		cur = normalizeOverlongUTF8Slash(next)
	}
	return normalizeOverlongUTF8Slash(cur)
}

func appendDecoded(b *strings.Builder, s string) {
	if s == "" {
		return
	}
	if b.Len() > 0 {
		b.WriteByte('\n')
	}
	b.WriteString(s)
	cur := s
	for pass := 0; pass < maxUnescapePasses; pass++ {
		next, changed := unescapeOnce(cur, true)
		if !changed {
			break
		}
		norm := normalizeOverlongUTF8Slash(next)
		b.WriteByte('\n')
		b.WriteString(norm)
		cur = norm
	}
}

func appendStructuredHeader(b *strings.Builder, key, val string) {
	switch strings.ToLower(key) {
	case "cookie":
		// Parse individual name=value pairs so legitimate "; id=5" or "; cat=books"
		// cookie separators never trigger cmd_injection, while real payloads inside
		// cookie values (encoded ";", "$(...)", SQLi, XSS, JNDI) or bare non-pair
		// shell fragments ("; cat /etc/passwd") are still detected.
		for _, rawSeg := range strings.Split(val, ";") {
			seg := strings.TrimSpace(rawSeg)
			if seg == "" {
				continue
			}
			if eq := strings.IndexByte(seg, '='); eq > 0 && isRFC6265CookieName(seg[:eq]) {
				appendDecoded(b, seg[:eq]+"="+strings.TrimSpace(seg[eq+1:]))
			} else {
				appendDecoded(b, "; "+seg)
			}
		}
	case "accept", "accept-language", "accept-encoding", "content-type", "forwarded", "cache-control":
		for _, rawSeg := range strings.Split(val, ";") {
			seg := strings.TrimSpace(rawSeg)
			if seg == "" {
				continue
			}
			appendDecoded(b, seg)
		}
	default:
		appendDecoded(b, val)
	}
}

func appendHeaderText(b *strings.Builder, h http.Header) {
	if len(h) == 0 {
		return
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vals := h.Values(k)
		if len(vals) == 0 {
			vals = h[k]
		}
		for _, v := range vals {
			if v == "" {
				continue
			}
			appendStructuredHeader(b, k, v)
		}
	}
}

func isClassSkipped(skip map[string]bool, className string) bool {
	if len(skip) == 0 {
		return false
	}
	if skip[className] {
		return true
	}
	switch className {
	case "log4shell":
		return skip["jndi"] || skip["log4j"]
	case "nosql":
		return skip["nosqli"]
	}
	return false
}

func normalizeSkipClasses(in map[string]bool) map[string]bool {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]bool, len(in))
	for k, v := range in {
		if v {
			out[strings.ToLower(strings.TrimSpace(k))] = true
		}
	}
	return out
}

func scanHeaderStackCVEs(h http.Header) []Finding {
	if len(h) == 0 {
		return nil
	}
	var out []Finding
	for k, vals := range h {
		lk := strings.ToLower(k)
		nonEmpty := false
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				nonEmpty = true
				break
			}
		}
		if !nonEmpty {
			continue
		}
		switch lk {
		case "x-middleware-subrequest":
			out = append(out, Finding{
				Name:   "payload_stack_cve",
				Points: 60,
				Detail: "nextjs x-middleware-subrequest auth bypass probe",
				Tag:    "attacker",
			})
		case "spring.cloud.function.routing-expression":
			out = append(out, Finding{
				Name:   "payload_stack_cve",
				Points: 60,
				Detail: "spring cloud function spel routing-expression header probe",
				Tag:    "attacker",
			})
		}
	}
	return out
}

// ScanHeaders scans every value of every HTTP header (via h.Values) for attack
// payloads, including single-, double-, and triple-URL-encoded variants.
func ScanHeaders(h http.Header) []Finding {
	if len(h) == 0 {
		return nil
	}
	var b strings.Builder
	appendHeaderText(&b, h)
	var out []Finding
	if b.Len() > 0 {
		out = append(out, matchPayloadsWithSkip(b.String(), "", nil)...)
	}
	out = append(out, scanHeaderStackCVEs(h)...)
	return out
}

// Inspect looks at one request. body is the (bounded) request body.
func Inspect(r *http.Request, body string, goodBots []string) []Finding {
	return InspectWithOptions(r, body, goodBots, InspectOptions{})
}

// InspectWithOptions inspects a request with optional body-skip and per-payload-class exemptions.
func InspectWithOptions(r *http.Request, body string, goodBots []string, opts InspectOptions) []Finding {
	var out []Finding
	ua := r.UserAgent()
	switch Classify(ua, goodBots) {
	case "good_bot":
		return nil
	case "scanner":
		out = append(out, Finding{Name: "scanner_ua", Points: 45, Detail: ua, Tag: "scanner", Once: true})
	case "ai_crawler":
		out = append(out, Finding{Name: "ai_crawler_ua", Points: 0, Detail: ua, Tag: "ai_crawler", Once: true})
	case "library":
		out = append(out, Finding{Name: "library_ua", Points: 10, Detail: ua, Tag: "automation", Once: true})
	}
	if ua == "" {
		out = append(out, Finding{Name: "empty_ua", Points: 20, Once: true})
	}
	// Browsers always send these on navigation; scripts usually do not.
	if r.Method == http.MethodGet && r.Header.Get("Accept-Language") == "" && r.Header.Get("Accept") != "" &&
		strings.Contains(r.Header.Get("Accept"), "text/html") {
		out = append(out, Finding{Name: "no_accept_language", Points: 5, Once: true})
	}
	if r.Header.Get("Accept") == "" && ua != "" {
		out = append(out, Finding{Name: "no_accept", Points: 5, Once: true})
	}

	skip := normalizeSkipClasses(opts.SkipPayloadClasses)

	// Attack payloads in the URL, all header values, and (unless skipped) the body.
	var target strings.Builder
	appendDecoded(&target, r.URL.Path+"?"+r.URL.RawQuery)
	appendHeaderText(&target, r.Header)

	// The body is matched separately and its text is never copied into the
	// log: it can hold a password or other personal data.
	var inBody strings.Builder
	if body != "" && !opts.SkipBodyInspect {
		appendDecoded(&inBody, body)
	}
	out = append(out, matchPayloadsWithSkip(target.String(), inBody.String(), skip)...)

	if !isClassSkipped(skip, "stack_cve") {
		stackCVEIdx := -1
		for i, f := range out {
			if f.Name == "payload_stack_cve" {
				stackCVEIdx = i
				break
			}
		}
		if hdrFindings := scanHeaderStackCVEs(r.Header); len(hdrFindings) > 0 {
			out = append(out, hdrFindings...)
			if stackCVEIdx < 0 {
				stackCVEIdx = len(out) - 1
			}
		}
		rawURI := r.RequestURI
		if rawURI == "" {
			rawURI = r.URL.RawPath
			if rawURI == "" {
				rawURI = r.URL.Path
			}
		}
		decodedURI := TolerantPathUnescape(rawURI)
		if weblogicConsoleTraversalRE.MatchString(rawURI) || weblogicConsoleTraversalRE.MatchString(decodedURI) {
			if stackCVEIdx >= 0 {
				if out[stackCVEIdx].Points < 60 {
					out[stackCVEIdx].Points = 60
				}
			} else {
				out = append(out, Finding{
					Name:   "payload_stack_cve",
					Points: 60,
					Detail: "weblogic console traversal cve-2020-14882 probe",
					Tag:    "attacker",
				})
				stackCVEIdx = len(out) - 1
			}
		}
		if stackCVEIdx < 0 && (iisShortnameOrADSRE.MatchString(rawURI) || iisShortnameOrADSRE.MatchString(decodedURI)) {
			out = append(out, Finding{
				Name:   "payload_stack_cve",
				Points: 45,
				Detail: "iis 8.3 shortname or ntfs ads probe",
				Tag:    "attacker",
			})
		}
	}
	return out
}

// matchPayloads runs gated regexes plus pure-Go lexical/structural analyzers.
func matchPayloads(target, inBody string) []Finding {
	return matchPayloadsWithSkip(target, inBody, nil)
}

func matchPayloadsWithSkip(target, inBody string, skip map[string]bool) (out []Finding) {
	seen := map[string]bool{}
	lowT, lowB := foldLower(target), foldLower(inBody)
	for _, p := range payloads {
		if isClassSkipped(skip, p.name) {
			continue
		}
		inT := gateOpen(lowT, p.gate) && (p.gate2 == nil || gateOpen(lowT, p.gate2))
		inB := inBody != "" && gateOpen(lowB, p.gate) && (p.gate2 == nil || gateOpen(lowB, p.gate2))
		if !inT && !inB {
			continue
		}
		fname := "payload_" + p.name
		if m := ""; inT {
			m = p.re.FindString(target)
			if m != "" {
				if len(m) > 80 {
					m = m[:80]
				}
				seen[fname] = true
				out = append(out, Finding{Name: fname, Points: 45, Detail: m, Tag: "attacker"})
				continue
			}
		}
		if inB && p.re.MatchString(inBody) {
			seen[fname] = true
			out = append(out, Finding{Name: fname, Points: 45, Detail: "in the request body (content not logged)", Tag: "attacker"})
		}
	}
	return appendLexicalFindingsWithSkip(out, seen, target, inBody, skip)
}

func appendLexicalFindings(out []Finding, seen map[string]bool, target, inBody string) []Finding {
	return appendLexicalFindingsWithSkip(out, seen, target, inBody, nil)
}

func appendLexicalFindingsWithSkip(out []Finding, seen map[string]bool, target, inBody string, skip map[string]bool) []Finding {
	if !seen["payload_sqli"] && !isClassSkipped(skip, "sqli") {
		if m, ok := detectLexicalSQL(target); ok {
			seen["payload_sqli"] = true
			out = append(out, Finding{Name: "payload_sqli", Points: 45, Detail: m, Tag: "attacker"})
		} else if inBody != "" {
			if _, ok := detectLexicalSQL(inBody); ok {
				seen["payload_sqli"] = true
				out = append(out, Finding{Name: "payload_sqli", Points: 45, Detail: "in the request body (content not logged)", Tag: "attacker"})
			}
		}
	}
	if !seen["payload_xss"] && !isClassSkipped(skip, "xss") {
		if m, ok := detectLexicalHTML(target); ok {
			seen["payload_xss"] = true
			out = append(out, Finding{Name: "payload_xss", Points: 45, Detail: m, Tag: "attacker"})
		} else if inBody != "" {
			if _, ok := detectLexicalHTML(inBody); ok {
				seen["payload_xss"] = true
				out = append(out, Finding{Name: "payload_xss", Points: 45, Detail: "in the request body (content not logged)", Tag: "attacker"})
			}
		}
	}
	if !seen["payload_ssrf"] && !isClassSkipped(skip, "ssrf") {
		if m, ok := detectEncodedSSRF(target); ok {
			seen["payload_ssrf"] = true
			out = append(out, Finding{Name: "payload_ssrf", Points: 45, Detail: m, Tag: "attacker"})
		} else if inBody != "" {
			if _, ok := detectEncodedSSRF(inBody); ok {
				seen["payload_ssrf"] = true
				out = append(out, Finding{Name: "payload_ssrf", Points: 45, Detail: "in the request body (content not logged)", Tag: "attacker"})
			}
		}
	}
	return out
}

// Under (?i) Go's regexp also matches U+017F (long s) for "s" and U+212A
// (Kelvin sign) for "k", the only non-ASCII letters that fold to ASCII.
var folder = strings.NewReplacer("\u017f", "s", "\u212a", "k")

func foldLower(s string) string { return folder.Replace(strings.ToLower(s)) }

func gateOpen(low string, gate []string) bool {
	for _, g := range gate {
		if strings.Contains(low, g) {
			return true
		}
	}
	return false
}

// inspectUngated is the 0.1.0 loop without gates. It is kept as the
// reference that TestGatesChangeNoResult compares against.
func inspectUngated(target, inBody string) (out []Finding) {
	seen := map[string]bool{}
	for _, p := range payloads {
		fname := "payload_" + p.name
		if m := p.re.FindString(target); m != "" {
			if len(m) > 80 {
				m = m[:80]
			}
			seen[fname] = true
			out = append(out, Finding{Name: fname, Points: 45, Detail: m, Tag: "attacker"})
		} else if inBody != "" && p.re.MatchString(inBody) {
			seen[fname] = true
			out = append(out, Finding{Name: fname, Points: 45, Detail: "in the request body (content not logged)", Tag: "attacker"})
		}
	}
	return appendLexicalFindings(out, seen, target, inBody)
}
