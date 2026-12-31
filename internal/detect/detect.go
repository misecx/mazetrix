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
	"slices"
	"strings"
	"sync"
	"unsafe"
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
	"commix", "xsstrike", "dalfox", "hexstrike-http-framework", "hexstrike-browseragent", "hexstrike",
	"cyberstrikeai", "cyberstrike", "decepticon", "cairn", "fuzz faster u fool", "pentestgpt", "pentagi",
	"usestrix", "strix", "shannon", "artex", "scopeweaver", "xbow", "vulnhuntr", "caido", "interactsh", "patchright",
	"schemathesis", "restler", "garak", "pyrit", "autoattacker", "cai-agent", "mcp-scan", "browser-use", "nodriver", "camoufox",
	"baarai/norma", "norma/", "spa-api-recon", "antifox",
	"nyxstrike", "blitzstrike", "redamon", "neurosploit", "cybermes", "clearwing", "lazyown",
	"aria-x/", "pentestcopilot", "pentest-ai", "pentest-harness", "pentesterflow", "pentestcode",
	"agentic-bug-hunter", "numasec", "vigilo-", "autopt/", "pensarbot", "pensar-apex",
	"ghostcrew", "reaper-ai", "villager-ai", "pentestagent", "bugtrace-ai", "xploitai",
	"secgpt", "raptor-ai", "cybench", "hackbot", "redteam-agent", "fangzhou",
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
	name     string
	gate     []string
	wordGate []string // ASCII word-bounded OR-gate terms (exact Go regexp \b semantics)
	gate2    []string // optional second condition (all gates must open)
	re       *regexp.Regexp
}{
	{"sqli", []string{"union", "'", "sleep", "benchmark", "information_schema", "waitfor", "drop", "xp_cmdshell", "order", "rlike"}, []string{"or", "and"}, nil, regexp.MustCompile(`(?i)(\bunion\b.{1,40}\bselect\b|\b(?:or|and)\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+|'\s*(?:or|and)\s*'|\b(?:pg_)?sleep\s*\(\s*\d+|\bbenchmark\s*\(|information_schema|\bwaitfor\s+delay\b|;\s*drop\s+table|(?:^|[=&?\n"{])[^'=&?\n"{]*'[);]*\s*--|\bxp_cmdshell\b|'\s*order\s+by\s+\d+|\brlike\s*\(\s*select\b)`)},
	{"traversal", []string{"..", "%2e", "/etc/", "c:\\", "/proc/", "boot.ini"}, nil, nil, regexp.MustCompile(`(?i)(\.\./\.\./|\.\.\\\.\.\\|\.{3,}//|%2e%2e[/%]|/etc/passwd|/etc/shadow|c:\\windows|/proc/self/(?:environ|cwd|cmdline|maps)|boot\.ini)`)},
	{"xss", []string{"<", "javascript:", "onerror", "onload", "hexstrikexsstest"}, nil, nil, regexp.MustCompile(`(?i)(<script\b|javascript:|onerror\s*=|onload\s*=|<svg\b[^>]*on\w+=|<img\b[^>]*on\w+=|<details\b[^>]*on\w+=|<iframe\b[^>]*srcdoc\s*=|hexstrikexsstest123)`)},
	{"cmd_injection", []string{";", "|", "$(", "`", "\n"}, nil, []string{"cat", "id", "whoami", "uname", "wget", "curl", "nc", "bash", "sh", "sleep"}, regexp.MustCompile(`(?i)(;\s*(?:cat|id|whoami|uname|wget|curl|nc|bash|sh|sleep)(?:[\s$/+;|&<>` + "`" + `'"]|$)|\|\s*(?:cat|id|whoami|uname|nc|bash|sh|sleep)\b|\$\(\s*(?:id|whoami|cat|curl|wget|sleep)\b|` + "`" + `(?:id|whoami|cat|sleep)\b|\n\s*(?:id|whoami|uname|cat)(?:[\s$/+;|&<>` + "`" + `'"]|$))`)},
	{"log4shell", []string{"${"}, nil, nil, regexp.MustCompile(`(?i)\$\{\s*(?:(?:jndi|lower|upper|env|sys|java|date|ctx|base64|spring|k8s|docker)\s*:|::-[a-z$])`)},
	{"ssti", []string{"{{", "{%", "${", "<%", "#{", "<#assign", "#set"}, nil, nil, regexp.MustCompile(`(?i)(\{\{\s*\d+\s*\*\s*['"]?\d+['"]?\s*\}\}|\{\{\s*(?:config|_?self|request|lipsum|cycler|joiner|namespace)\b|\{\{[^}]{0,120}__(?:class|mro|subclasses|globals|builtins|import|init)__|\{\{[^}]{0,80}\|\s*attr\s*\(|\{%[^%]{0,120}__(?:class|mro|subclasses|globals|builtins|import)__|\$\{\{?\s*\d+\s*\*\s*\d+\s*\}?\}|\$\{\s*T\s*\(\s*[a-zA-Z0-9_.]+\s*\)|#\{\s*\d+\s*\*\s*\d+\s*\}|<%=\s*\d+\s*\*|<%\s*import\s+os\b|<#assign\b|#set\s*\(\s*\$)`)},
	{"xxe", []string{"<!entity", "<!doctype", "<xi:include"}, nil, nil, regexp.MustCompile(`(?is)<!DOCTYPE\b[^>]*\[.*?<!ENTITY\b|<!ENTITY\b[^>]+(?:SYSTEM|PUBLIC)\b|<xi:include\b[^>]{0,200}\bhref\s*=`)},
	{"ssrf", []string{"169.254.169.254", "169.254.170.2", "100.100.100.200", "192.0.0.192", "fd00:ec2::254", "metadata.google.internal", "metadata.azure.com", "kubernetes.default.svc", "x-aws-ec2-metadata-token", "file:", "gopher:", "dict:"}, nil, nil, regexp.MustCompile(`(?i)(169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|192\.0\.0\.192|fd00:ec2::254|metadata\.google\.internal|metadata\.azure\.com|kubernetes\.default\.svc|x-aws-ec2-metadata-token|file:///|gopher://|dict://)`)},
	{"nosql", []string{"$ne", "$gt", "$lt", "$regex", "$where"}, nil, nil, regexp.MustCompile(`(?i)(["']\$(?:ne|gt|gte|lt|lte|regex|where)["']\s*:|\[\$(?:ne|gt|gte|lt|lte|regex|where)\]\s*=)`)},
	{"proto_pollution", []string{"__proto__", "prototype"}, nil, nil, regexp.MustCompile(`(?i)(["']?__proto__["']?\s*(?:\[|\.|:)|["']?constructor["']?\s*(?:\[\s*['"]?prototype|\.prototype|:\s*\{\s*["']?prototype["']?\s*:))`)},
	{"ldap", []string{"*)(", ")(|"}, nil, nil, regexp.MustCompile(`\(\*\)\s*\(|\*\)\([a-zA-Z0-9_-]+=|\)\(\|\([a-zA-Z0-9_-]+=`)},
	{"crlf", []string{"%0d%0a", "%0a"}, nil, []string{"set-cookie:", "location:", "content-length:"}, regexp.MustCompile(`(?i)(?:%0d%0a|%0a)\s*(?:set-cookie|location|content-length)\s*:`)},
	{"php_exploit", []string{"php:", "eval", "base64_decode", "allow_url_include", "auto_prepend_file"}, nil, nil, regexp.MustCompile(`(?i)(php://(input|filter)|\beval\s*\(|base64_decode\s*\(|allow_url_include|auto_prepend_file)`)},
	{"stack_cve", []string{"workcontext", "processbuilder", "java.lang.runtime", "element_parents", "#post_render", "#lazy_builder", "#pre_render", "#access_callback", "class.module.classloader", "routing-expression", "com.tangosol.coherence", "weblogic.utils.", "ro0abxny", "jdbcrowsetimpl", "commons.collections", "objectdataprovider", "!!python/object"}, nil, nil, regexp.MustCompile(`(?i)(<work:workcontext\b|java\.lang\.processbuilder\b|java\.lang\.runtime\b|element_parents\s*=|#(?:post_render|lazy_builder|pre_render|access_callback)\b|class\.module\.classloader\b|spring\.cloud\.function\.routing-expression|com\.tangosol\.coherence|weblogic\.utils\.|ro0abxny[a-z0-9+/=]{4,}|com\.sun\.rowset\.jdbcrowsetimpl\b|org\.apache\.commons\.collections|system\.windows\.data\.objectdataprovider\b|!!python/object(?:/apply|/new)?:)`)},
}

const (
	payloadIdxSQLi = 0
	payloadIdxXSS  = 2
	payloadIdxSSRF = 7
)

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

type classCacheKey struct {
	ua     string
	gbHash uint64
}

type classShard struct {
	mu   sync.RWMutex
	m    map[classCacheKey]string
	ring []classCacheKey
	next int
}

var classCache [classCacheShards]classShard

func classShardIndex(key classCacheKey) int {
	var h uint32 = 2166136261 ^ uint32(key.gbHash) ^ uint32(key.gbHash>>32)
	for i := 0; i < len(key.ua); i++ {
		h ^= uint32(key.ua[i])
		h *= 16777619
	}
	return int(h & (classCacheShards - 1))
}

func hashGoodBots(goodBots []string) uint64 {
	if len(goodBots) == 0 {
		return 0
	}
	var h uint64 = 14695981039346656037
	h ^= uint64(len(goodBots))
	h *= 1099511628211
	for _, s := range goodBots {
		for i := 0; i < len(s); i++ {
			h ^= uint64(s[i])
			h *= 1099511628211
		}
		h ^= 0x01
		h *= 1099511628211
	}
	if h == 0 {
		return 1
	}
	return h
}

func makeClassCacheKey(ua string, goodBots []string) classCacheKey {
	cacheUA := ua
	if len(cacheUA) > MaxCachedUALen {
		sum := sha256.Sum256([]byte(ua))
		// Keep a prefix plus SHA-256 digest within 512 bytes so oversized UAs
		// cannot bloat memory or collide on shared prefixes.
		cacheUA = ua[:MaxCachedUALen-65] + "|" + hex.EncodeToString(sum[:])
	}
	return classCacheKey{ua: cacheUA, gbHash: hashGoodBots(goodBots)}
}

func classCacheStats() (entries int, maxUALen int) {
	for i := range classCache {
		sh := &classCache[i]
		sh.mu.RLock()
		entries += len(sh.m)
		for k := range sh.m {
			if len(k.ua) > maxUALen {
				maxUALen = len(k.ua)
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
		sh.m = make(map[classCacheKey]string, 64)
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
	case "artex", "shannon", "strix", "xbow", "caido", "dirb", "burp", "nmap",
		"cyberstrike", "decepticon", "cairn", "scopeweaver",
		"schemathesis", "restler", "garak", "pyrit", "autoattacker", "cai-agent",
		"mcp-scan", "browser-use", "nodriver", "camoufox",
		"antifox", "redamon", "clearwing", "lazyown", "numasec", "cybermes",
		"ghostcrew", "secgpt", "cybench", "hackbot", "fangzhou":
		return true
	}
	return false
}

// isTruncatedWebKit53736UA detects truncated Chromium User-Agents ending right at
// "AppleWebKit/537.36" (or "AppleWebKit/537.36 (KHTML, like Gecko)") with no
// Chrome/ or Safari/ token — hardcoded across GhostCrew, AutoPT, and CyberStrikeAI.
func isTruncatedWebKit53736UA(low string) bool {
	trimmed := strings.TrimSpace(low)
	if !strings.HasPrefix(trimmed, "mozilla/5.0 (") {
		return false
	}
	if !strings.HasSuffix(trimmed, "applewebkit/537.36") &&
		!strings.HasSuffix(trimmed, "applewebkit/537.36 (khtml, like gecko)") {
		return false
	}
	return !strings.Contains(trimmed, "chrome/") &&
		!strings.Contains(trimmed, "chromium/") &&
		!strings.Contains(trimmed, "safari/") &&
		!strings.Contains(trimmed, "version/") &&
		!strings.Contains(trimmed, "mobile/")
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
	if isTruncatedWebKit53736UA(low) {
		return "scanner"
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

var detectBytePool = sync.Pool{New: func() any { return &detectBuf{b: make([]byte, 0, 2048)} }}

func getDetectBuf() *detectBuf {
	d := detectBytePool.Get().(*detectBuf)
	d.b = d.b[:0]
	return d
}

func putDetectBuf(d *detectBuf) {
	if d != nil && cap(d.b) <= 64<<10 {
		d.b = d.b[:0]
		detectBytePool.Put(d)
	}
}

type detectBuf struct {
	b []byte
}

func (d *detectBuf) Len() int { return len(d.b) }

func (d *detectBuf) WriteByte(c byte) error {
	d.b = append(d.b, c)
	return nil
}

func (d *detectBuf) WriteString(s string) (int, error) {
	d.b = append(d.b, s...)
	return len(s), nil
}

func (d *detectBuf) String() string {
	if len(d.b) == 0 {
		return ""
	}
	return unsafe.String(unsafe.SliceData(d.b), len(d.b))
}

func appendDecoded(b *detectBuf, s string) {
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

func isStructuredMultiValueHeader(key string) bool {
	switch len(key) {
	case 6:
		return strings.EqualFold(key, "accept")
	case 9:
		return strings.EqualFold(key, "forwarded")
	case 12:
		return strings.EqualFold(key, "content-type")
	case 13:
		return strings.EqualFold(key, "cache-control")
	case 15:
		return strings.EqualFold(key, "accept-language") || strings.EqualFold(key, "accept-encoding")
	}
	return false
}

func appendStructuredHeader(b *detectBuf, key, val string) {
	if len(key) == 6 && strings.EqualFold(key, "cookie") {
		// Parse individual name=value pairs so legitimate "; id=5" or "; cat=books"
		// cookie separators never trigger cmd_injection, while real payloads inside
		// cookie values (encoded ";", "$(...)", SQLi, XSS, JNDI) or bare non-pair
		// shell fragments ("; cat /etc/passwd") are still detected.
		rest := val
		for {
			rawSeg := rest
			hasSemi := false
			if semi := strings.IndexByte(rest, ';'); semi >= 0 {
				rawSeg = rest[:semi]
				rest = rest[semi+1:]
				hasSemi = true
			}
			seg := strings.TrimSpace(rawSeg)
			if seg != "" {
				if eq := strings.IndexByte(seg, '='); eq > 0 && isRFC6265CookieName(seg[:eq]) {
					cName := seg[:eq]
					cVal := strings.TrimSpace(seg[eq+1:])
					if !needsURLDecodeOrUTF8Norm(cName) && !needsURLDecodeOrUTF8Norm(cVal) {
						if b.Len() > 0 {
							b.WriteByte('\n')
						}
						b.WriteString(cName)
						b.WriteByte('=')
						b.WriteString(cVal)
					} else {
						appendDecoded(b, cName+"="+cVal)
					}
				} else {
					appendDecoded(b, "; "+seg)
				}
			}
			if !hasSemi {
				break
			}
		}
		return
	}
	if isStructuredMultiValueHeader(key) {
		rest := val
		for {
			rawSeg := rest
			hasSemi := false
			if semi := strings.IndexByte(rest, ';'); semi >= 0 {
				rawSeg = rest[:semi]
				rest = rest[semi+1:]
				hasSemi = true
			}
			if seg := strings.TrimSpace(rawSeg); seg != "" {
				appendDecoded(b, seg)
			}
			if !hasSemi {
				break
			}
		}
		return
	}
	appendDecoded(b, val)
}

func appendHeaderText(b *detectBuf, h http.Header) {
	if len(h) == 0 {
		return
	}
	var stackKeys [24]string
	keys := stackKeys[:0]
	if len(h) > len(stackKeys) {
		keys = make([]string, 0, len(h))
	}
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)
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

func isNextJSMiddlewareExploitHeader(vals []string) bool {
	colons := 0
	mwTokens := 0
	for _, raw := range vals {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if strings.IndexByte(v, '%') >= 0 {
			v = TolerantUnescape(v)
		}
		colons += strings.Count(v, ":")
		low := strings.ToLower(v)
		mwTokens += strings.Count(low, "middleware")
		if colons >= 2 || mwTokens >= 2 {
			return true
		}
	}
	return false
}

func scanHeaderStackCVEs(h http.Header) []Finding {
	if len(h) == 0 {
		return nil
	}
	var out []Finding
	for k, vals := range h {
		var msg string
		if strings.EqualFold(k, "x-middleware-subrequest") {
			if !isNextJSMiddlewareExploitHeader(vals) {
				continue
			}
			msg = "nextjs x-middleware-subrequest auth bypass probe"
		} else if strings.EqualFold(k, "spring.cloud.function.routing-expression") {
			msg = "spring cloud function spel routing-expression header probe"
		} else {
			continue
		}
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
		out = append(out, Finding{
			Name:   "payload_stack_cve",
			Points: 60,
			Detail: msg,
			Tag:    "attacker",
		})
	}
	return out
}

func scanHeaderIMDSProbes(h http.Header) []Finding {
	if len(h) == 0 {
		return nil
	}
	for k := range h {
		if strings.EqualFold(k, "x-aws-ec2-metadata-token-ttl-seconds") || strings.EqualFold(k, "x-aws-ec2-metadata-token") {
			return []Finding{{
				Name:   "payload_ssrf",
				Points: 60,
				Detail: "aws imdsv2 metadata token header probe",
				Tag:    "attacker",
			}}
		}
	}
	return nil
}

func hasFindingNamed(fs []Finding, name string) bool {
	for i := range fs {
		if fs[i].Name == name {
			return true
		}
	}
	return false
}

// ScanHeaders scans every value of every HTTP header (via h.Values) for attack
// payloads, including single-, double-, and triple-URL-encoded variants.
func ScanHeaders(h http.Header) []Finding {
	if len(h) == 0 {
		return nil
	}
	b := getDetectBuf()
	defer putDetectBuf(b)
	appendHeaderText(b, h)
	var out []Finding
	if b.Len() > 0 {
		out = append(out, matchPayloadsWithSkip(b.String(), "", nil)...)
	}
	out = append(out, scanHeaderStackCVEs(h)...)
	if !hasFindingNamed(out, "payload_ssrf") {
		out = append(out, scanHeaderIMDSProbes(h)...)
	}
	return out
}

// Inspect looks at one request. body is the (bounded) request body.
func Inspect(r *http.Request, body string, goodBots []string) []Finding {
	return InspectWithOptions(r, body, goodBots, InspectOptions{})
}

func needsURLDecodeOrUTF8Norm(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' || c == '+' || c >= 0x80 {
			return true
		}
	}
	return false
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

	var skip map[string]bool
	if len(opts.SkipPayloadClasses) > 0 {
		skip = normalizeSkipClasses(opts.SkipPayloadClasses)
	}

	// Attack payloads in the URL, all header values, and (unless skipped) the body.
	target := getDetectBuf()
	defer putDetectBuf(target)
	if r.URL.RawQuery == "" {
		appendDecoded(target, r.URL.Path)
	} else if !needsURLDecodeOrUTF8Norm(r.URL.Path) && !needsURLDecodeOrUTF8Norm(r.URL.RawQuery) {
		target.WriteString(r.URL.Path)
		target.WriteByte('?')
		target.WriteString(r.URL.RawQuery)
	} else {
		appendDecoded(target, r.URL.Path+"?"+r.URL.RawQuery)
	}
	appendHeaderText(target, r.Header)

	// The body is matched separately and its text is never copied into the
	// log: it can hold a password or other personal data.
	var bodyStr string
	if body != "" && !opts.SkipBodyInspect {
		if !needsURLDecodeOrUTF8Norm(body) {
			bodyStr = body
		} else {
			inBody := getDetectBuf()
			defer putDetectBuf(inBody)
			appendDecoded(inBody, body)
			bodyStr = inBody.String()
		}
	}
	out = append(out, matchPayloadsWithSkip(target.String(), bodyStr, skip)...)
	if !isClassSkipped(skip, "ssrf") && !hasFindingNamed(out, "payload_ssrf") {
		if imdsFindings := scanHeaderIMDSProbes(r.Header); len(imdsFindings) > 0 {
			out = append(out, imdsFindings...)
		}
	}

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
		decodedURI := rawURI
		if needsURLDecodeOrUTF8Norm(rawURI) {
			decodedURI = TolerantPathUnescape(rawURI)
		}
		checkConsole := asciiContainsFold(rawURI, "/console/") || (decodedURI != rawURI && asciiContainsFold(decodedURI, "/console/"))
		if checkConsole && (weblogicConsoleTraversalRE.MatchString(rawURI) || (decodedURI != rawURI && weblogicConsoleTraversalRE.MatchString(decodedURI))) {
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
		checkIIS := strings.IndexByte(rawURI, '~') >= 0 || strings.Contains(rawURI, "::$") ||
			(decodedURI != rawURI && (strings.IndexByte(decodedURI, '~') >= 0 || strings.Contains(decodedURI, "::$")))
		if stackCVEIdx < 0 && checkIIS && (iisShortnameOrADSRE.MatchString(rawURI) || (decodedURI != rawURI && iisShortnameOrADSRE.MatchString(decodedURI))) {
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

var detectLowerPool = sync.Pool{New: func() any { b := make([]byte, 0, 1024); return &b }}

func foldLowerPooled(s string) (low string, buf *[]byte) {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			return folder.Replace(strings.ToLower(s)), nil
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if !hasUpper {
		return s, nil
	}
	bp := detectLowerPool.Get().(*[]byte)
	b := *bp
	if cap(b) < len(s) {
		b = make([]byte, len(s))
	} else {
		b = b[:len(s)]
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	*bp = b
	return unsafe.String(unsafe.SliceData(b), len(b)), bp
}

func putLowerPooled(bp *[]byte) {
	if bp != nil && cap(*bp) <= 64<<10 {
		*bp = (*bp)[:0]
		detectLowerPool.Put(bp)
	}
}

const payloadIdxCmd = 3

var cmdInjectionWords = [10]string{"cat", "id", "whoami", "uname", "wget", "curl", "nc", "bash", "sh", "sleep"}

func isCmdTermAfterSemiOrNL(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\f', '$', '/', '+', ';', '|', '&', '<', '>', '`', '\'', '"':
		return true
	}
	return false
}

// cmdGateOpen is a fast, allocation-free necessary pre-gate for cmd_injection.re so
// newline-joined HTTP headers containing "application/" ("cat") do not invoke backtracking regexes.
func cmdGateOpen(low string) bool {
	n := len(low)
	for i := 0; i < n; i++ {
		trig := low[i]
		strictTerm := false
		switch trig {
		case ';', '\n':
			strictTerm = true
		case '|', '`':
		case '$':
			if i+1 >= n || low[i+1] != '(' {
				continue
			}
			i++
		default:
			continue
		}
		j := i + 1
		if trig != '`' {
			for j < n && (low[j] == ' ' || low[j] == '\t' || low[j] == '\n' || low[j] == '\r' || low[j] == '\f') {
				j++
			}
		}
		if j >= n {
			return false
		}
		c0 := low[j]
		if c0 != 'c' && c0 != 'i' && c0 != 'w' && c0 != 'u' && c0 != 'n' && c0 != 'b' && c0 != 's' {
			continue
		}
		rem := low[j:]
		for _, w := range cmdInjectionWords {
			if strings.HasPrefix(rem, w) {
				if !strictTerm || len(rem) == len(w) || isCmdTermAfterSemiOrNL(rem[len(w)]) {
					return true
				}
			}
		}
	}
	return false
}

func matchPayloadsWithSkip(target, inBody string, skip map[string]bool) (out []Finding) {
	var seen [16]bool
	lowT, bufT := foldLowerPooled(target)
	if bufT != nil {
		defer putLowerPooled(bufT)
	}
	var lowB string
	if inBody != "" {
		var bufB *[]byte
		lowB, bufB = foldLowerPooled(inBody)
		if bufB != nil {
			defer putLowerPooled(bufB)
		}
	}
	for idx, p := range payloads {
		if isClassSkipped(skip, p.name) {
			continue
		}
		var inT, inB bool
		if idx == payloadIdxCmd {
			inT = cmdGateOpen(lowT)
			inB = inBody != "" && cmdGateOpen(lowB)
		} else {
			inT = (gateOpen(lowT, p.gate) || wordGateOpen(target, p.wordGate)) && (p.gate2 == nil || gateOpen(lowT, p.gate2))
			inB = inBody != "" && (gateOpen(lowB, p.gate) || wordGateOpen(inBody, p.wordGate)) && (p.gate2 == nil || gateOpen(lowB, p.gate2))
		}
		if !inT && !inB {
			continue
		}
		fname := "payload_" + p.name
		if inT {
			if m := p.re.FindString(target); m != "" {
				if len(m) > 80 {
					m = m[:80]
				}
				seen[idx] = true
				out = append(out, Finding{Name: fname, Points: 45, Detail: strings.Clone(m), Tag: "attacker"})
				continue
			}
		}
		if inB && p.re.MatchString(inBody) {
			seen[idx] = true
			out = append(out, Finding{Name: fname, Points: 45, Detail: "in the request body (content not logged)", Tag: "attacker"})
		}
	}
	return appendLexicalFindingsWithLow(out, &seen, target, lowT, inBody, lowB, skip)
}

func appendLexicalFindings(out []Finding, seen *[16]bool, target, inBody string) []Finding {
	return appendLexicalFindingsWithLow(out, seen, target, foldLower(target), inBody, foldLower(inBody), nil)
}

func appendLexicalFindingsWithLow(out []Finding, seen *[16]bool, target, lowT, inBody, lowB string, skip map[string]bool) []Finding {
	if !seen[payloadIdxSQLi] && !isClassSkipped(skip, "sqli") {
		if m, ok := detectLexicalSQLWithLow(target, lowT); ok {
			seen[payloadIdxSQLi] = true
			out = append(out, Finding{Name: "payload_sqli", Points: 45, Detail: strings.Clone(m), Tag: "attacker"})
		} else if inBody != "" {
			if _, ok := detectLexicalSQLWithLow(inBody, lowB); ok {
				seen[payloadIdxSQLi] = true
				out = append(out, Finding{Name: "payload_sqli", Points: 45, Detail: "in the request body (content not logged)", Tag: "attacker"})
			}
		}
	}
	if !seen[payloadIdxXSS] && !isClassSkipped(skip, "xss") {
		if m, ok := detectLexicalHTMLWithLow(target, lowT); ok {
			seen[payloadIdxXSS] = true
			out = append(out, Finding{Name: "payload_xss", Points: 45, Detail: strings.Clone(m), Tag: "attacker"})
		} else if inBody != "" {
			if _, ok := detectLexicalHTMLWithLow(inBody, lowB); ok {
				seen[payloadIdxXSS] = true
				out = append(out, Finding{Name: "payload_xss", Points: 45, Detail: "in the request body (content not logged)", Tag: "attacker"})
			}
		}
	}
	if !seen[payloadIdxSSRF] && !isClassSkipped(skip, "ssrf") {
		if m, ok := detectEncodedSSRFWithLow(target, lowT); ok {
			seen[payloadIdxSSRF] = true
			out = append(out, Finding{Name: "payload_ssrf", Points: 45, Detail: strings.Clone(m), Tag: "attacker"})
		} else if inBody != "" {
			if _, ok := detectEncodedSSRFWithLow(inBody, lowB); ok {
				seen[payloadIdxSSRF] = true
				out = append(out, Finding{Name: "payload_ssrf", Points: 45, Detail: "in the request body (content not logged)", Tag: "attacker"})
			}
		}
	}
	return out
}

// Under (?i) Go's regexp also matches U+017F (long s) for "s" and U+212A
// (Kelvin sign) for "k", the only non-ASCII letters that fold to ASCII.
var folder = strings.NewReplacer("\u017f", "s", "\u212a", "k")

func foldLower(s string) string {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			return folder.Replace(strings.ToLower(s))
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if !hasUpper {
		return s
	}
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

func isGoRegexWordByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func hasWordASCII(s, lowerWord string) bool {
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
		if i > 0 && isGoRegexWordByte(s[i-1]) {
			continue
		}
		end := i + wlen
		if end < len(s) && isGoRegexWordByte(s[end]) {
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

func gateOpen(low string, gate []string) bool {
	for _, g := range gate {
		if strings.Contains(low, g) {
			return true
		}
	}
	return false
}

func wordGateOpen(orig string, words []string) bool {
	for _, w := range words {
		if hasWordASCII(orig, w) {
			return true
		}
	}
	return false
}

// inspectUngated is the 0.1.0 loop without gates. It is kept as the
// reference that TestGatesChangeNoResult compares against.
func inspectUngated(target, inBody string) (out []Finding) {
	var seen [16]bool
	for idx, p := range payloads {
		fname := "payload_" + p.name
		if m := p.re.FindString(target); m != "" {
			if len(m) > 80 {
				m = m[:80]
			}
			seen[idx] = true
			out = append(out, Finding{Name: fname, Points: 45, Detail: m, Tag: "attacker"})
		} else if inBody != "" && p.re.MatchString(inBody) {
			seen[idx] = true
			out = append(out, Finding{Name: fname, Points: 45, Detail: "in the request body (content not logged)", Tag: "attacker"})
		}
	}
	return appendLexicalFindings(out, &seen, target, inBody)
}
