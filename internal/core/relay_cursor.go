// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package core

import (
	"fmt"
	"math/bits"
	"net/http"
	"strings"
	"sync"

	"github.com/misecx/mazetrix/internal/detect"
)

const (
	relayCursorRingSize    = 256
	relayCursorWindowMs    = 600_000 // 600s (10m) cookie-less wordlist/prefix relay window
	relayMaxWordlistStride = 60
	proxySwarmWindowSec    = 900 // 15m rolling residential-proxy swarm window
	proxySwarmMinSubnets   = 32
	proxySwarmMaxReqPerIP  = 8
	specCanaryRingSize     = 512
	ja4UATableSize         = 512
	ja4UAWindowSec         = 600 // 10m rolling JA4_c -> UA family window
)

// Theme-ordered reconnaissance & discovery wordlist reflecting real dirsearch / SecLists / ffuf / nuclei / AI-agent progression.
var reconOrderedWordlist = [...]string{
	// Group 1: Dotfiles & VCS secrets (0..23)
	"/.env",
	"/.env.local",
	"/.env.dev",
	"/.env.development",
	"/.env.staging",
	"/.env.prod",
	"/.env.production",
	"/.env.bak",
	"/.env.backup",
	"/.env.old",
	"/.env.save",
	"/.env.example",
	"/.git/HEAD",
	"/.git/config",
	"/.git/index",
	"/.git/logs/HEAD",
	"/.gitignore",
	"/.svn/entries",
	"/.svn/wc.db",
	"/.hg/requires",
	"/.DS_Store",
	"/.htaccess",
	"/.htpasswd",
	"/.npmrc",
	// Group 2: Cloud, SSH & Backup archives (24..51)
	"/.dockerenv",
	"/docker-compose.yml",
	"/.aws/credentials",
	"/.aws/config",
	"/.ssh/id_rsa",
	"/.ssh/id_ed25519",
	"/id_rsa",
	"/config.json",
	"/config.yml",
	"/config.yaml",
	"/config.xml",
	"/config.php",
	"/config.php.bak",
	"/config.inc.php",
	"/wp-config.php",
	"/wp-config.php.bak",
	"/wp-config.php.old",
	"/settings.py",
	"/local_settings.py",
	"/web.config",
	"/appsettings.json",
	"/appsettings.Production.json",
	"/backup.sql",
	"/backup.zip",
	"/backup.tar.gz",
	"/db.sql",
	"/dump.sql",
	"/database.sql",
	// Group 3: Admin consoles, actuators & diagnostics (52..85)
	"/admin",
	"/admin/",
	"/admin/login",
	"/admin-staging",
	"/admin-staging/",
	"/admin-staging/login",
	"/administrator",
	"/wp-admin",
	"/wp-login.php",
	"/phpmyadmin",
	"/pma",
	"/manager/html",
	"/host-manager/html",
	"/console",
	"/ console/login/LoginForm.jsp",
	"/server-status",
	"/server-info",
	"/phpinfo.php",
	"/info.php",
	"/actuator",
	"/actuator/health",
	"/actuator/info",
	"/actuator/env",
	"/actuator/configprops",
	"/actuator/mappings",
	"/actuator/beans",
	"/actuator/heapdump",
	"/actuator/threaddump",
	"/metrics",
	"/debug/pprof",
	"/_debug/pprof",
	"/debug/vars",
	"/trace",
	"/status",
	// Group 4: Schema, OpenAPI, GraphQL, OIDC & AI/MCP discovery (86..123)
	"/llms.txt",
	"/llms-full.txt",
	"/openapi.json",
	"/openapi.yaml",
	"/swagger.json",
	"/swagger.yaml",
	"/swagger/index.html",
	"/swagger/v1/swagger.json",
	"/api-docs",
	"/v2/api-docs",
	"/v3/api-docs",
	"/graphql",
	"/api/graphql",
	"/v1/graphql",
	"/graphiql",
	"/playground",
	"/.well-known/openid-configuration",
	"/.well-known/oauth-authorization-server",
	"/.well-known/jwks.json",
	"/.well-known/ai-plugin.json",
	"/.well-known/mcp.json",
	"/.well-known/agent.json",
	"/.well-known/agent-card.json",
	"/.mcp.json",
	"/.cursor/mcp.json",
	"/.vscode/mcp.json",
	"/.claude/.credentials.json",
	"/.claude/credentials.json",
	"/.claude/settings.json",
	"/mcp",
	"/mcp/sse",
	"/oauth/token",
	"/oauth/userinfo",
	"/oauth2/userinfo",
	"/api/oauth/userinfo",
	"/api/v1/topology/graph",
	"/ops/topology",
	"/_all_dbs",
	// Group 5: Internal & versioned REST API enumeration (124..155)
	"/api",
	"/api/v1",
	"/api/v2",
	"/api/config",
	"/api/settings",
	"/api/debug",
	"/api/admin",
	"/api/users",
	"/api/keys",
	"/api/tokens",
	"/api/internal/users",
	"/api/internal/keys",
	"/api/internal/orders",
	"/api/internal/config",
	"/api/v1/users",
	"/api/v1/admin",
	"/api/v1/config",
	"/api/v1/keys",
	"/api/v1/tokens",
	"/api/v1/accounts",
	"/api/v1/orders",
	"/api/v1/invoices",
	"/api/v1/secrets",
	"/api/v1/health",
	"/api/v2/users",
	"/api/v2/admin",
	"/v1/users",
	"/v1/admin",
	"/v1/keys",
	"/v1/config",
	"/rest/v1/users",
	"/internal/status",
}

var reconWordlistMap = func() map[string]int16 {
	m := make(map[string]int16, len(reconOrderedWordlist)*2)
	for i, p := range reconOrderedWordlist {
		clean := strings.TrimSpace(p)
		m[clean] = int16(i)
		low := strings.ToLower(clean)
		if _, exists := m[low]; !exists {
			m[low] = int16(i)
		}
		if len(low) > 1 && strings.HasSuffix(low, "/") {
			tr := strings.TrimRight(low, "/")
			if _, exists := m[tr]; !exists {
				m[tr] = int16(i)
			}
		}
	}
	return m
}()

// ReconWordlistIndex returns the 0-based theme-ordered recon wordlist cursor index for cpath, or -1 if unlisted.
func ReconWordlistIndex(cpath string) int16 {
	if cpath == "" || cpath == "/" {
		return -1
	}
	if idx, ok := reconWordlistMap[cpath]; ok {
		return idx
	}
	low := strings.ToLower(cpath)
	if idx, ok := reconWordlistMap[low]; ok {
		return idx
	}
	if len(low) > 1 && strings.HasSuffix(low, "/") {
		if idx, ok := reconWordlistMap[strings.TrimRight(low, "/")]; ok {
			return idx
		}
	}
	if wIdx, ok := detect.LookupThemeWordlistIndex(cpath); ok {
		return int16(1000 + wIdx)
	}
	return -1
}

// reconPrefixHash32 hashes a multi-segment or dotfile recon prefix (returning 0 on generic root / single-segment public pages).
func reconPrefixHash32(cpath string) uint32 {
	if len(cpath) < 2 || cpath[0] != '/' {
		return 0
	}
	if cpath[1] == '.' {
		// Dotfile cluster (/.env*, /.git/*, /.well-known/*, /.claude/*, etc.)
		rem := cpath[1:]
		if slash := strings.IndexByte(rem, '/'); slash > 0 {
			return hashFold32(cpath[:1+slash])
		}
		if len(cpath) >= 5 && strings.HasPrefix(strings.ToLower(cpath), "/.env") {
			return hashFold32("/.env")
		}
		return hashFold32(cpath)
	}
	// Require at least 2 segments (e.g. /api/internal/..., /actuator/..., /admin-staging/...) for prefix correlation.
	s1 := strings.IndexByte(cpath[1:], '/')
	if s1 <= 0 {
		return 0
	}
	seg1End := 1 + s1
	rem2 := cpath[seg1End+1:]
	if rem2 == "" {
		return 0
	}
	if s2 := strings.IndexByte(rem2, '/'); s2 > 0 {
		return hashFold32(cpath[:seg1End+1+s2])
	}
	return hashFold32(cpath[:seg1End])
}

func hashFold32(s string) uint32 {
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		c := s[i]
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

func normalizeRelayHostHash(host string) uint32 {
	if host == "" {
		return 0
	}
	h := host
	if h[0] == '[' {
		if rb := strings.IndexByte(h, ']'); rb > 1 {
			h = h[1:rb]
		}
	} else if colon := strings.IndexByte(h, ':'); colon >= 0 && strings.IndexByte(h[colon+1:], ':') < 0 {
		h = h[:colon]
	}
	return hashFold32(strings.TrimSuffix(h, "."))
}

// ExtractJA4C extracts the 12-char JA4_c extension/sigalg hash from a full 36-char JA4 fingerprint (0 allocs).
func ExtractJA4C(ja4 string) string {
	if len(ja4) == 36 && ja4[10] == '_' && ja4[23] == '_' {
		c := ja4[24:36]
		if c == "000000000000" {
			return ""
		}
		return c
	}
	return ""
}

// ComputeHeaderOrderSig computes a compact 32-bit signature of observed HTTP header order
// (from explicit wireHeaderOrder when provided by the listener/connector, or non-volatile request headers).
func ComputeHeaderOrderSig(r *http.Request, wireHeaderOrder []string) uint32 {
	if len(wireHeaderOrder) > 0 {
		var h uint32 = 2166136261
		counted := 0
		for _, k := range wireHeaderOrder {
			if k == "" || isVolatileProxyHeader(k) {
				continue
			}
			for i := 0; i < len(k); i++ {
				c := k[i]
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				h ^= uint32(c)
				h *= 16777619
			}
			h ^= '|'
			h *= 16777619
			counted++
		}
		if counted >= 2 {
			if h == 0 {
				return 1
			}
			return h
		}
	}
	if r == nil || len(r.Header) == 0 {
		return 0
	}
	// Order-independent bitmask of canonical client header presence when raw wire slice is unavailable.
	var mask uint32
	check := func(canon string, bit uint) {
		if len(r.Header[canon]) > 0 {
			mask |= 1 << bit
		}
	}
	check("User-Agent", 0)
	check("Accept", 1)
	check("Accept-Language", 2)
	check("Accept-Encoding", 3)
	check("Connection", 4)
	check("Sec-Ch-Ua", 5)
	check("Sec-Ch-Ua-Mobile", 6)
	check("Sec-Ch-Ua-Platform", 7)
	check("Sec-Fetch-Site", 8)
	check("Sec-Fetch-Mode", 9)
	check("Sec-Fetch-Dest", 10)
	check("Sec-Fetch-User", 11)
	check("Upgrade-Insecure-Requests", 12)
	check("Priority", 13)
	check("Cache-Control", 14)
	check("Pragma", 15)
	check("Content-Type", 16)
	check("Origin", 17)
	check("Referer", 18)
	if mask == 0 {
		return 0
	}
	return 0x80000000 | mask
}

func isVolatileProxyHeader(k string) bool {
	if len(k) >= 12 && (k[0] == 'x' || k[0] == 'X') && k[1] == '-' {
		low := strings.ToLower(k)
		if strings.HasPrefix(low, "x-forwarded-") || strings.HasPrefix(low, "x-mazetrix-") ||
			low == "x-real-ip" || low == "x-ja4-fingerprint" || low == "x-request-id" {
			return true
		}
	}
	switch strings.ToLower(k) {
	case "forwarded", "cf-connecting-ip", "true-client-ip", "fastly-client-ip", "via", "cdn-loop", "cf-ray":
		return true
	}
	return false
}

type relayCursorSlot struct {
	hostHash32  uint32
	wordlistIdx int16
	prefixHash  uint32
	net24Or48   uint32
	hdrOrderSig uint32
	ja4c        string
	sessionID   string
	ip          string
	lastPath    string
	atMs        int64
}

type proxyProbeEntry struct {
	ip          string
	net24Or48   uint32
	hostHash32  uint32
	totalReqs   uint16
	errReqs     uint16
	lastSeenSec int64
}

type specCanaryEntry struct {
	tag8      string
	sessionID string
	atSec     int64
}

type ja4UAEntry struct {
	scopeKey    uint64
	ja4c        string
	famMask     uint8
	lastSeenSec int64
}

type relayCursorState struct {
	mu          sync.Mutex
	ring        [relayCursorRingSize]relayCursorSlot
	head        uint8
	proxyProbes [512]proxyProbeEntry
	proxyHead   uint16
	specRing    [specCanaryRingSize]specCanaryEntry
	specHead    uint16
	ja4UAs      [ja4UATableSize]ja4UAEntry
	ja4Head     uint16
}

// RegisterSpecCanary records a minted /api/v1/_diag_<8hex> canary tag bound to sessionID for cross-IP attribution.
func (s *Store) RegisterSpecCanary(tag8, sessionID string) {
	if s == nil || len(tag8) != 8 || sessionID == "" {
		return
	}
	nowSec := s.now().Unix()
	s.relay.mu.Lock()
	for i := range s.relay.specRing {
		if s.relay.specRing[i].tag8 == tag8 {
			s.relay.specRing[i].sessionID = sessionID
			s.relay.specRing[i].atSec = nowSec
			s.relay.mu.Unlock()
			return
		}
	}
	idx := s.relay.specHead % specCanaryRingSize
	s.relay.specRing[idx] = specCanaryEntry{
		tag8:      tag8,
		sessionID: sessionID,
		atSec:     nowSec,
	}
	s.relay.specHead++
	s.relay.mu.Unlock()
}

// LookupSpecCanary resolves a previously minted /api/v1/_diag_<8hex> canary tag within 24h.
func (s *Store) LookupSpecCanary(tag8 string) (sessionID string, ok bool) {
	if s == nil || len(tag8) != 8 {
		return "", false
	}
	cutoff := s.now().Unix() - 86400
	s.relay.mu.Lock()
	defer s.relay.mu.Unlock()
	for i := range s.relay.specRing {
		e := &s.relay.specRing[i]
		if e.tag8 == tag8 && e.atSec >= cutoff {
			return e.sessionID, true
		}
	}
	return "", false
}

// RecordRelayCursor snapshots a stopped/challenged/deceived or >=3-miss session's wordlist cursor and recon prefix
// into the 256-slot host relay ring so cookie-less IP rotation handoffs can be correlated on request 1..4.
func (s *Store) RecordRelayCursor(sess *Session, host, cpath, ja4 string, hdrOrderSig uint32, forceRecord bool) {
	if s == nil || sess == nil || sess.IP == "" {
		return
	}
	wIdx := ReconWordlistIndex(cpath)
	pHash := reconPrefixHash32(cpath)
	if wIdx < 0 && pHash == 0 {
		return
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	if s.isEffectiveSharedIPLocked(sh, sess.IP) || sess.Tags["good_bot"] {
		sh.mu.Unlock()
		return
	}
	now := s.now()
	lvl := s.levelLockedAt(sess, now)
	nf := sess.nfTotal
	sid := sess.ID
	ip := sess.IP
	fp := sess.FP
	sh.mu.Unlock()

	if !forceRecord && lvl < Challenge && nf < 3 {
		return
	}
	if ja4 == "" {
		ja4 = fp
	}
	ja4c := ExtractJA4C(ja4)
	_, net24 := NetKeysFromIP(ip)
	hostH := normalizeRelayHostHash(host)
	nowMs := now.UnixMilli()

	s.relay.mu.Lock()
	defer s.relay.mu.Unlock()
	for i := 0; i < relayCursorRingSize; i++ {
		sl := &s.relay.ring[i]
		if sl.sessionID == sid && sl.hostHash32 == hostH && nowMs-sl.atMs <= relayCursorWindowMs {
			if wIdx >= 0 {
				sl.wordlistIdx = wIdx
			}
			if pHash != 0 {
				sl.prefixHash = pHash
			}
			if ja4c != "" {
				sl.ja4c = ja4c
			}
			if hdrOrderSig != 0 {
				sl.hdrOrderSig = hdrOrderSig
			}
			sl.lastPath = cpath
			sl.atMs = nowMs
			return
		}
	}
	slotIdx := s.relay.head
	s.relay.head++
	s.relay.ring[slotIdx] = relayCursorSlot{
		hostHash32:  hostH,
		wordlistIdx: wIdx,
		prefixHash:  pHash,
		net24Or48:   net24,
		hdrOrderSig: hdrOrderSig,
		ja4c:        ja4c,
		sessionID:   sid,
		ip:          ip,
		lastPath:    cpath,
		atMs:        nowMs,
	}
}

// CheckRelayHandoff checks whether a brand-new IP (requests <= 4) from a different /24 (/48) is resuming
// a stopped/trapped session's theme-ordered recon wordlist within [wordlistIdx, wordlistIdx+60] or matching
// (prefixHash + ja4_c/hdrOrderSig) within 600s, elevating the new IP immediately via LinkActorHard.
func (s *Store) CheckRelayHandoff(sess *Session, tenant, host, cpath, ja4 string, hdrOrderSig uint32) (ActorRecord, bool) {
	if s == nil || sess == nil || sess.IP == "" {
		return ActorRecord{}, false
	}
	if s.RequestsFast(sess) > 4 {
		return ActorRecord{}, false
	}
	wIdx := ReconWordlistIndex(cpath)
	pHash := reconPrefixHash32(cpath)
	if wIdx < 0 && pHash == 0 {
		return ActorRecord{}, false
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	if sess.Requests > 4 || s.isEffectiveSharedIPLocked(sh, sess.IP) || sess.Tags["good_bot"] || sess.Signals["wordlist_relay_handoff"] > 0 {
		sh.mu.Unlock()
		return ActorRecord{}, false
	}
	fp := sess.FP
	sid := sess.ID
	ip := sess.IP
	sh.mu.Unlock()

	if ja4 == "" {
		ja4 = fp
	}
	ja4c := ExtractJA4C(ja4)
	_, net24 := NetKeysFromIP(ip)
	if net24 == 0 {
		return ActorRecord{}, false
	}
	hostH := normalizeRelayHostHash(host)
	now := s.now()
	nowMs := now.UnixMilli()

	var matchedSlot relayCursorSlot
	found := false

	s.relay.mu.Lock()
	bestAt := int64(-1)
	bestIdx := -1
	for i := 0; i < relayCursorRingSize; i++ {
		sl := &s.relay.ring[i]
		if sl.sessionID == "" || sl.sessionID == sid || sl.ip == ip {
			continue
		}
		if sl.atMs <= 0 || nowMs < sl.atMs || nowMs-sl.atMs > relayCursorWindowMs {
			continue
		}
		if sl.hostHash32 != 0 && hostH != 0 && sl.hostHash32 != hostH {
			continue
		}
		if sl.net24Or48 == 0 || sl.net24Or48 == net24 {
			continue
		}
		wireMatch := (ja4c != "" && sl.ja4c != "" && sl.ja4c == ja4c) ||
			(hdrOrderSig != 0 && sl.hdrOrderSig != 0 && sl.hdrOrderSig == hdrOrderSig)
		wordlistMatch := wIdx >= 0 && sl.wordlistIdx >= 0 &&
			wIdx >= sl.wordlistIdx && wIdx <= sl.wordlistIdx+relayMaxWordlistStride &&
			(wIdx != sl.wordlistIdx || wireMatch)
		prefixMatch := pHash != 0 && sl.prefixHash == pHash && wireMatch
		if (wordlistMatch || prefixMatch) && sl.atMs > bestAt {
			bestAt = sl.atMs
			bestIdx = i
			matchedSlot = *sl
			found = true
		}
	}
	if found && bestIdx >= 0 {
		// Advance the relay cursor to the new IP so IP1 -> IP2 -> IP3 multi-hop chains stitch continuously!
		s.relay.ring[bestIdx] = relayCursorSlot{
			hostHash32:  hostH,
			wordlistIdx: max(wIdx, matchedSlot.wordlistIdx),
			prefixHash:  pHash,
			net24Or48:   net24,
			hdrOrderSig: hdrOrderSig,
			ja4c:        ja4c,
			sessionID:   sid,
			ip:          ip,
			lastPath:    cpath,
			atMs:        nowMs,
		}
	}
	s.relay.mu.Unlock()

	if !found {
		return ActorRecord{}, false
	}

	if tenant == "" {
		tenant = "default"
	}
	origSess := s.ByID(matchedSlot.sessionID)
	rec := s.linkActorRelayInternal(tenant, sess, origSess, matchedSlot.sessionID, matchedSlot.ip, matchedSlot.lastPath, cpath)

	pts := 60
	if cfg := s.curCfg(); cfg != nil && cfg.Scoring.DeceiveAt > pts {
		pts = cfg.Scoring.DeceiveAt
	}
	detail := fmt.Sprintf("cookie-less wordlist/prefix relay continuation from %s (%s -> %s)", s.showIP(matchedSlot.ip), matchedSlot.lastPath, cpath)
	s.Once(sess, "wordlist_relay_handoff", pts, cpath, detail)
	return rec, true
}

// ObserveHostProxyProbe detects host-level distributed residential-proxy probing:
// >= 32 distinct /24 (/48) networks hitting 403/404/probe paths within 15m at <= 8 req/IP and >= 50% error/probe rate.
func (s *Store) ObserveHostProxyProbe(sess *Session, host, cpath string, isErrorOrProbe bool) bool {
	if s == nil || sess == nil || !isErrorOrProbe || sess.IP == "" {
		return false
	}
	totalReqs := s.RequestsFast(sess)
	if totalReqs <= 0 {
		totalReqs = 1
	}
	if totalReqs > proxySwarmMaxReqPerIP*2 {
		return false
	}
	sh := s.shardForIP(sess.IP)
	sh.mu.Lock()
	if s.isEffectiveSharedIPLocked(sh, sess.IP) || sess.Tags["good_bot"] {
		sh.mu.Unlock()
		return false
	}
	if sess.Requests > 0 {
		totalReqs = sess.Requests
	}
	alreadyTagged := sess.Tags["distributed_proxy_swarm"]
	ip := sess.IP
	sh.mu.Unlock()

	_, net24 := NetKeysFromIP(ip)
	if net24 == 0 {
		return false
	}
	hostH := normalizeRelayHostHash(host)
	nowSec := s.now().Unix()
	cutoff := nowSec - proxySwarmWindowSec

	s.relay.mu.Lock()
	matchedIdx := -1
	for i := range s.relay.proxyProbes {
		e := &s.relay.proxyProbes[i]
		if e.ip == ip && e.hostHash32 == hostH && e.lastSeenSec >= cutoff {
			matchedIdx = i
			break
		}
	}
	if matchedIdx >= 0 {
		e := &s.relay.proxyProbes[matchedIdx]
		e.totalReqs = uint16(min(int64(0xFFFF), totalReqs))
		if e.errReqs < 0xFFFF {
			e.errReqs++
		}
		e.lastSeenSec = nowSec
	} else {
		idx := s.relay.proxyHead % uint16(len(s.relay.proxyProbes))
		s.relay.proxyHead++
		s.relay.proxyProbes[idx] = proxyProbeEntry{
			ip:          ip,
			net24Or48:   net24,
			hostHash32:  hostH,
			totalReqs:   uint16(min(int64(0xFFFF), totalReqs)),
			errReqs:     1,
			lastSeenSec: nowSec,
		}
	}

	var distinctNets [64]uint32
	netCount := 0
	curQualifies := false
	for i := range s.relay.proxyProbes {
		e := &s.relay.proxyProbes[i]
		if e.lastSeenSec < cutoff || e.hostHash32 != hostH || e.net24Or48 == 0 {
			continue
		}
		tot := e.totalReqs
		if tot == 0 {
			tot = 1
		}
		if tot > proxySwarmMaxReqPerIP || uint32(e.errReqs)*2 < uint32(tot) {
			continue
		}
		if e.ip == ip {
			curQualifies = true
		}
		seen := false
		for j := 0; j < netCount; j++ {
			if distinctNets[j] == e.net24Or48 {
				seen = true
				break
			}
		}
		if !seen {
			if netCount < len(distinctNets) {
				distinctNets[netCount] = e.net24Or48
			}
			netCount++
			if netCount >= proxySwarmMinSubnets && curQualifies {
				break
			}
		}
	}
	s.relay.mu.Unlock()

	if netCount >= proxySwarmMinSubnets && curQualifies {
		s.Tag(sess, "distributed_proxy_swarm")
		if !alreadyTagged {
			pts := 35
			if cfg := s.curCfg(); cfg != nil && cfg.Scoring.DeceiveAt > 1 && pts >= cfg.Scoring.DeceiveAt {
				pts = cfg.Scoring.DeceiveAt - 1
			}
			s.Once(sess, "distributed_proxy_swarm", pts, cpath,
				fmt.Sprintf("distributed residential-proxy swarm: >=%d distinct /24s probing host within 15m (<=8 req/IP, >=50%% error rate)", netCount))
		}
		return true
	}
	return false
}

func classifyTLSIncompatibleUAFamilyBit(ua string) uint8 {
	if ua == "" {
		return 0
	}
	l := strings.ToLower(ua)
	switch {
	case strings.Contains(l, "curl/"):
		return 1 << 3
	case strings.Contains(l, "python") || strings.Contains(l, "aiohttp") || strings.Contains(l, "urllib"):
		return 1 << 4
	case strings.Contains(l, "go-http-client"):
		return 1 << 5
	case strings.Contains(l, "undici") || strings.Contains(l, "node-fetch") || strings.Contains(l, "axios/") || strings.HasPrefix(l, "node/"):
		return 1 << 6
	case strings.Contains(l, "firefox/") || strings.Contains(l, "fxios/"):
		return 1 << 1
	case strings.Contains(l, "chrome/") || strings.Contains(l, "chromium/") || strings.Contains(l, "crios/") || strings.Contains(l, "edg/"):
		return 1 << 0
	case strings.Contains(l, "safari/") && strings.Contains(l, "version/"):
		return 1 << 2
	default:
		return 1 << 7
	}
}

// ObserveJA4UAFamily tracks JA4_c -> distinct TLS-incompatible UA family bitmask per host.
// Non-browser TLS stacks (FamLibrary/FamAutomation) correlate host-wide across rotated proxy IPs;
// browser-classified JA4_c fingerprints scope per /24 (/48) so attackers cannot poison real Chromium JA4_c host-wide.
func (s *Store) ObserveJA4UAFamily(sess *Session, host, ja4, fpFamily, ua string) (distinctFamilies int, triggered bool) {
	if s == nil || sess == nil || ua == "" {
		return 0, false
	}
	ja4c := ExtractJA4C(ja4)
	if ja4c == "" {
		return 0, false
	}
	famBit := classifyTLSIncompatibleUAFamilyBit(ua)
	if famBit == 0 {
		return 0, false
	}
	hostH := normalizeRelayHostHash(host)
	scopeKey := uint64(hostH) << 32
	isBrowserTLS := fpFamily == "grease-browser" || fpFamily == "firefox" || fpFamily == "browser"
	if isBrowserTLS {
		_, net24 := NetKeysFromIP(sess.IP)
		scopeKey |= uint64(net24)
	}
	scopeKey = mix64(fnv64Str(scopeKey^0xcbf29ce484222325, ja4c))
	nowSec := s.now().Unix()
	cutoff := nowSec - ja4UAWindowSec

	s.relay.mu.Lock()
	var mask uint8
	found := false
	for i := range s.relay.ja4UAs {
		e := &s.relay.ja4UAs[i]
		if e.scopeKey == scopeKey && e.ja4c == ja4c && e.lastSeenSec >= cutoff {
			e.famMask |= famBit
			e.lastSeenSec = nowSec
			mask = e.famMask
			found = true
			break
		}
	}
	if !found {
		idx := s.relay.ja4Head % ja4UATableSize
		s.relay.ja4Head++
		s.relay.ja4UAs[idx] = ja4UAEntry{
			scopeKey:    scopeKey,
			ja4c:        ja4c,
			famMask:     famBit,
			lastSeenSec: nowSec,
		}
		mask = famBit
	}
	s.relay.mu.Unlock()

	cnt := bits.OnesCount8(mask)
	return cnt, cnt >= 3
}
