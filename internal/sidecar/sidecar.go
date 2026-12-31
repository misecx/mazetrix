// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package sidecar implements Model 1 (Customer Server Add-on): a low-latency
// local decision and deception agent listening on a Unix Domain Socket or loopback TCP.
// Thin connectors (Nginx/OpenResty, Windows IIS, Apache, Envoy, Cloudflare Worker)
// call Sidecar with a hard <=10ms Fail-Open timeout so customer websites stay 100% available.
package sidecar

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/engine"
	"github.com/misecx/mazetrix/internal/gateway"
	"github.com/misecx/mazetrix/internal/netutil"
)

// SiteHandler binds a site name, hostnames (exact or "*.example.com"), engine, and config
// to a multi-site Sidecar routing table.
type SiteHandler struct {
	Name   string
	Hosts  []string
	Engine *engine.Engine
	Config *config.Config
}

type sidecarHeaderMeta struct {
	cfg           *config.Config
	extPrefixes   []netip.Prefix
	edgePrefixes  []netip.Prefix
	cfgIPHdrs     map[string]bool
	ja4Hdr        string
	ja4HdrLower   string
	auditHdrLower string
	auditEnabled  bool
}

type siteEntry struct {
	name          string
	eng           *engine.Engine
	cfg           *config.Config
	externalTrust []*net.IPNet
	edgeProxies   []*net.IPNet
	meta          atomic.Pointer[sidecarHeaderMeta]
}

func (e *siteEntry) curConfig(fallback *config.Config) *config.Config {
	if e != nil && e.eng != nil && e.eng.Gateway() != nil {
		if c := e.eng.Gateway().Config(); c != nil {
			return c
		}
	}
	if e != nil && e.cfg != nil {
		return e.cfg
	}
	return fallback
}

type wildSite struct {
	suffix string // ".example.com"
	entry  *siteEntry
}

type siteTable struct {
	rootCfg       *config.Config
	token         string
	externalTrust []*net.IPNet
	edgeProxies   []*net.IPNet
	hasHostHeader bool
	def           *siteEntry
	exact         map[string]*siteEntry
	wild          []wildSite
}

type cachedDecision struct {
	dec     engine.Decision
	expires time.Time
}

const recentShardCount = 32

type recentShard struct {
	mu sync.Mutex
	m  map[string]cachedDecision
}

// Server serves Model 1 Add-on Thin Connector APIs over Unix Socket or loopback HTTP.
type Server struct {
	table  atomic.Pointer[siteTable]
	server *http.Server
	recent [recentShardCount]recentShard
}

func recentShardFor(key string) int {
	var h uint32 = 2166136261
	for i := 0; i < len(key); i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	return int(h & (recentShardCount - 1))
}

func netipPrefixesFromCIDRs(list []string, excludeLoopback bool) []netip.Prefix {
	if len(list) == 0 {
		return nil
	}
	var out []netip.Prefix
	for _, raw := range list {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		p = p.Masked()
		if excludeLoopback && p.Addr().IsLoopback() {
			continue
		}
		out = append(out, p)
	}
	return out
}

func ipInPrefixes(addr netip.Addr, pfxs []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for i := range pfxs {
		if pfxs[i].Contains(addr) {
			return true
		}
	}
	return false
}

func compileSidecarHeaderMeta(cfg *config.Config, fallbackExt, fallbackEdge []netip.Prefix) *sidecarHeaderMeta {
	ext := fallbackExt
	edge := fallbackEdge
	var cfgIPHdrs map[string]bool
	ja4Raw := "X-JA4-Fingerprint"
	ja4Lower := "x-ja4-fingerprint"
	var auditLower string
	auditEnabled := false
	if cfg != nil {
		if t := netipPrefixesFromCIDRs(cfg.TrustedProxies, true); len(t) > 0 {
			ext = t
		}
		if ep := netipPrefixesFromCIDRs(cfg.Network.EdgeProxyCIDRs, false); len(ep) > 0 {
			edge = ep
		}
		if h := strings.ToLower(strings.TrimSpace(cfg.Network.ClientIPHeader)); h != "" && h != "x-forwarded-for" {
			cfgIPHdrs = map[string]bool{h: true}
		}
		for _, h := range cfg.Network.ClientIPHeaders {
			if lh := strings.ToLower(strings.TrimSpace(h)); lh != "" && lh != "x-forwarded-for" {
				if cfgIPHdrs == nil {
					cfgIPHdrs = make(map[string]bool, len(cfg.Network.ClientIPHeaders))
				}
				cfgIPHdrs[lh] = true
			}
		}
		if hdr := strings.TrimSpace(cfg.Detection.TLSFingerprintHeader); hdr != "" {
			ja4Raw = hdr
			ja4Lower = strings.ToLower(hdr)
		}
		auditLower = strings.ToLower(cfg.Detection.SanctionedAudit.EffectiveHeaderName())
		auditEnabled = cfg.Detection.SanctionedAudit.Enabled
	}
	return &sidecarHeaderMeta{
		cfg:           cfg,
		extPrefixes:   ext,
		edgePrefixes:  edge,
		cfgIPHdrs:     cfgIPHdrs,
		ja4Hdr:        ja4Raw,
		ja4HdrLower:   ja4Lower,
		auditHdrLower: auditLower,
		auditEnabled:  auditEnabled,
	}
}

func (e *siteEntry) headerMeta(cfg *config.Config, rootCfg *config.Config) *sidecarHeaderMeta {
	if cur := e.meta.Load(); cur != nil && cur.cfg == cfg {
		return cur
	}
	var fallbackExt, fallbackEdge []netip.Prefix
	if rootCfg != nil {
		fallbackExt = netipPrefixesFromCIDRs(rootCfg.TrustedProxies, true)
		fallbackEdge = netipPrefixesFromCIDRs(rootCfg.Network.EdgeProxyCIDRs, false)
	}
	m := compileSidecarHeaderMeta(cfg, fallbackExt, fallbackEdge)
	e.meta.Store(m)
	return m
}

func parseNonLoopbackCIDRs(list []string) []*net.IPNet {
	var out []*net.IPNet
	for _, raw := range list {
		if _, n, err := net.ParseCIDR(raw); err == nil {
			if !n.IP.IsLoopback() {
				out = append(out, n)
			}
		}
	}
	return out
}

func parseAllCIDRs(list []string) []*net.IPNet {
	var out []*net.IPNet
	for _, raw := range list {
		if _, n, err := net.ParseCIDR(raw); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func ipInNets(ip string, nets []*net.IPNet) bool {
	p := net.ParseIP(strings.TrimSpace(ip))
	if p == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

func normalizeHostKey(raw string) string {
	first, _, _ := strings.Cut(raw, ",")
	h := strings.TrimSpace(first)
	if h == "" {
		return ""
	}
	if splitH, _, err := net.SplitHostPort(h); err == nil {
		h = splitH
	}
	h = strings.Trim(h, "[]")
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func buildSiteEntry(sh SiteHandler, rootCfg *config.Config, rootExtTrust, rootEdge []*net.IPNet) *siteEntry {
	cfg := sh.Config
	if cfg == nil && sh.Engine != nil && sh.Engine.Gateway() != nil {
		cfg = sh.Engine.Gateway().Config()
	}
	if cfg == nil {
		cfg = rootCfg
	}
	extTrust := rootExtTrust
	edge := rootEdge
	if cfg != nil {
		if t := parseNonLoopbackCIDRs(cfg.TrustedProxies); len(t) > 0 {
			extTrust = t
		}
		if ep := parseAllCIDRs(cfg.Network.EdgeProxyCIDRs); len(ep) > 0 {
			edge = ep
		}
	}
	name := sh.Name
	if name == "" && cfg != nil && cfg.SiteName != "" {
		name = cfg.SiteName
	}
	if name == "" {
		name = "default"
	}
	if sh.Engine != nil && sh.Engine.Gateway() != nil {
		sh.Engine.Gateway().SetHosts(sh.Hosts)
	}
	ent := &siteEntry{
		name:          name,
		eng:           sh.Engine,
		cfg:           cfg,
		externalTrust: extTrust,
		edgeProxies:   edge,
	}
	ent.meta.Store(compileSidecarHeaderMeta(cfg, netipPrefixesFromCIDRs(cfgSafeTrusted(rootCfg), true), netipPrefixesFromCIDRs(cfgSafeEdge(rootCfg), false)))
	return ent
}

func cfgSafeTrusted(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	return cfg.TrustedProxies
}

func cfgSafeEdge(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	return cfg.Network.EdgeProxyCIDRs
}

func mergeCIDRNets(base, extra []*net.IPNet) []*net.IPNet {
	if len(extra) == 0 {
		return base
	}
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]*net.IPNet, 0, len(base)+len(extra))
	for _, n := range base {
		k := n.String()
		if !seen[k] {
			seen[k] = true
			out = append(out, n)
		}
	}
	for _, n := range extra {
		k := n.String()
		if !seen[k] {
			seen[k] = true
			out = append(out, n)
		}
	}
	return out
}

func buildSiteTable(cfg *config.Config, defaultSite SiteHandler, sites []SiteHandler) *siteTable {
	if cfg == nil {
		cfg = config.Default()
	}
	tok := cfg.Sidecar.ConnectorToken
	if tok == "" {
		tok = config.EnvFirst("MAZETRIX_CONNECTOR_TOKEN", "METRAN_CONNECTOR_TOKEN")
	}
	rootExt := parseNonLoopbackCIDRs(cfg.TrustedProxies)
	rootEdge := parseAllCIDRs(cfg.Network.EdgeProxyCIDRs)

	tbl := &siteTable{
		rootCfg:       cfg,
		token:         tok,
		externalTrust: rootExt,
		edgeProxies:   rootEdge,
		hasHostHeader: strings.TrimSpace(cfg.Network.HostHeader) != "",
		exact:         make(map[string]*siteEntry),
	}

	defEntry := buildSiteEntry(defaultSite, cfg, rootExt, rootEdge)
	tbl.def = defEntry
	tbl.externalTrust = mergeCIDRNets(tbl.externalTrust, defEntry.externalTrust)
	if defEntry.cfg != nil && strings.TrimSpace(defEntry.cfg.Network.HostHeader) != "" {
		tbl.hasHostHeader = true
	}

	registerHosts := func(hosts []string, ent *siteEntry) {
		for _, h := range hosts {
			h = normalizeHostKey(h)
			if h == "" {
				continue
			}
			if strings.HasPrefix(h, "*.") {
				tbl.wild = append(tbl.wild, wildSite{suffix: h[1:], entry: ent})
			} else {
				tbl.exact[h] = ent
			}
		}
	}

	registerHosts(defaultSite.Hosts, defEntry)
	for _, sh := range sites {
		ent := buildSiteEntry(sh, cfg, rootExt, rootEdge)
		tbl.externalTrust = mergeCIDRNets(tbl.externalTrust, ent.externalTrust)
		if ent.cfg != nil && strings.TrimSpace(ent.cfg.Network.HostHeader) != "" {
			tbl.hasHostHeader = true
		}
		if tbl.def.eng == nil && ent.eng != nil {
			tbl.def = ent
		}
		registerHosts(sh.Hosts, ent)
	}
	return tbl
}

// New constructs a Model 1 Sidecar HTTP handler backed by a single unified Mazetrix Engine.
func New(cfg *config.Config, eng *engine.Engine) *Server {
	return NewMultiSite(cfg, SiteHandler{
		Name:   "default",
		Engine: eng,
		Config: cfg,
	}, nil)
}

// NewMultiSite constructs a Model 1 Sidecar HTTP handler supporting per-host multi-site routing.
func NewMultiSite(cfg *config.Config, defaultSite SiteHandler, sites []SiteHandler) *Server {
	s := &Server{}
	for i := range s.recent {
		s.recent[i].m = make(map[string]cachedDecision)
	}
	s.table.Store(buildSiteTable(cfg, defaultSite, sites))
	s.server = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	return s
}

// ReloadSites atomically replaces the Sidecar multi-site routing table and clears stale cached decisions.
func (s *Server) ReloadSites(cfg *config.Config, defaultSite SiteHandler, sites []SiteHandler) {
	s.table.Store(buildSiteTable(cfg, defaultSite, sites))
	for i := range s.recent {
		sh := &s.recent[i]
		sh.mu.Lock()
		sh.m = make(map[string]cachedDecision)
		sh.mu.Unlock()
	}
}

// ListenAndServe starts the Sidecar on unix://... or TCP address until ctx cancels.
func (s *Server) ListenAndServe(ctx context.Context) error {
	addr := s.table.Load().rootCfg.Sidecar.Listen
	if addr == "" {
		addr = "127.0.0.1:9081"
	}
	var (
		ln  net.Listener
		err error
	)
	if strings.HasPrefix(addr, "unix://") || strings.HasPrefix(addr, "unix:") {
		sock := strings.TrimPrefix(strings.TrimPrefix(addr, "unix://"), "unix:")
		if err := os.MkdirAll(filepath.Dir(sock), 0o750); err != nil {
			return fmt.Errorf("sidecar socket dir: %w", err)
		}
		_ = os.Remove(sock)
		ln, err = net.Listen("unix", sock)
		if err != nil {
			return fmt.Errorf("sidecar listen unix %s: %w", sock, err)
		}
		_ = os.Chmod(sock, 0o660)
		defer os.Remove(sock)
	} else {
		ln, err = netutil.Listen("tcp", addr, netutil.WantReusePort())
		if err != nil {
			return fmt.Errorf("sidecar listen tcp %s: %w", addr, err)
		}
	}

	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.server.Shutdown(sctx)
	}()

	err = s.server.Serve(ln)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (s *Server) checkConnectorAuth(r *http.Request, tbl *siteTable) bool {
	if tbl.token == "" {
		return true
	}
	got := r.Header.Get("X-Mazetrix-Connector-Token")
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(tbl.token)) == 1
}

func (s *Server) curConfig() *config.Config {
	tbl := s.table.Load()
	return tbl.def.curConfig(tbl.rootCfg)
}

func headerSliceFast(h http.Header, canonKey, altKey string) []string {
	if vals := h[canonKey]; len(vals) > 0 && vals[0] != "" {
		return vals
	}
	if altKey != "" {
		if vals := h[altKey]; len(vals) > 0 && vals[0] != "" {
			return vals
		}
	}
	return nil
}

func isCanonicalIPv4Peer(s string, a netip.Addr) bool {
	if !a.Is4() || len(s) < 7 || len(s) > 15 {
		return false
	}
	v4 := a.As4()
	pos := 0
	for oct := 0; oct < 4; oct++ {
		if oct > 0 {
			if pos >= len(s) || s[pos] != '.' {
				return false
			}
			pos++
		}
		val := int(v4[oct])
		if val >= 100 {
			if pos+3 > len(s) || s[pos] != byte('0'+val/100) || s[pos+1] != byte('0'+(val/10)%10) || s[pos+2] != byte('0'+val%10) {
				return false
			}
			pos += 3
		} else if val >= 10 {
			if pos+2 > len(s) || s[pos] != byte('0'+val/10) || s[pos+1] != byte('0'+val%10) {
				return false
			}
			pos += 2
		} else {
			if pos+1 > len(s) || s[pos] != byte('0'+val) {
				return false
			}
			pos++
		}
	}
	return pos == len(s)
}

func parsePeerAddr(raw string) (string, netip.Addr, bool) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(t); err == nil {
		addr = addr.Unmap()
		if isCanonicalIPv4Peer(t, addr) {
			return t, addr, true
		}
		return addr.String(), addr, true
	}
	if colon := strings.LastIndexByte(t, ':'); colon > 0 {
		if t[0] == '[' && colon > 2 && t[colon-1] == ']' {
			inner := t[1 : colon-1]
			if addr, err := netip.ParseAddr(inner); err == nil {
				addr = addr.Unmap()
				return addr.String(), addr, true
			}
		} else if strings.IndexByte(t, ':') == colon {
			inner := t[:colon]
			if addr, err := netip.ParseAddr(inner); err == nil {
				addr = addr.Unmap()
				if isCanonicalIPv4Peer(inner, addr) {
					return inner, addr, true
				}
				return addr.String(), addr, true
			}
		}
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		h = strings.Trim(h, "[]")
		if addr, err := netip.ParseAddr(h); err == nil {
			addr = addr.Unmap()
			if isCanonicalIPv4Peer(h, addr) {
				return h, addr, true
			}
			return addr.String(), addr, true
		}
	}
	return "", netip.Addr{}, false
}

func parsePeerIP(raw string) (string, bool) {
	ip, _, ok := parsePeerAddr(raw)
	return ip, ok
}

func isTrustedForwardedHostPeer(r *http.Request, tbl *siteTable) bool {
	if rawCIP := strings.TrimSpace(r.Header.Get("X-Mazetrix-Client-IP")); rawCIP != "" {
		cip, ok := parsePeerIP(rawCIP)
		return ok && ipInNets(cip, tbl.externalTrust)
	}
	if peer, ok := parsePeerIP(r.RemoteAddr); ok {
		if ipInNets(peer, tbl.externalTrust) {
			return true
		}
		p := net.ParseIP(peer)
		return tbl.hasHostHeader && p != nil && p.IsLoopback()
	}
	return false
}

// resolveSite dispatches a request to its matching site handler using strict host precedence:
// overrideHost (e.g. /v1/inspect JSON) -> X-Mazetrix-Orig-Host -> X-Forwarded-Host (if trusted)
// -> r.Host -> default site.
func (s *Server) resolveSite(tbl *siteTable, r *http.Request, overrideHost string) *siteEntry {
	candidates := make([]string, 0, 4)
	if h := strings.TrimSpace(overrideHost); h != "" {
		candidates = append(candidates, h)
	}
	if h := strings.TrimSpace(r.Header.Get("X-Mazetrix-Orig-Host")); h != "" {
		candidates = append(candidates, h)
	}
	if isTrustedForwardedHostPeer(r, tbl) {
		if h := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); h != "" {
			candidates = append(candidates, h)
		}
	}
	if h := strings.TrimSpace(r.Host); h != "" {
		candidates = append(candidates, h)
	}
	for _, raw := range candidates {
		host := normalizeHostKey(raw)
		if host == "" {
			continue
		}
		if ent, ok := tbl.exact[host]; ok {
			return ent
		}
		for _, w := range tbl.wild {
			if len(host) > len(w.suffix) && strings.HasSuffix(host, w.suffix) {
				return w.entry
			}
		}
		// Once we have a non-empty highest-priority host and it does not match any
		// specific site, fall back to default rather than letting lower-priority headers hijack it.
		break
	}
	return tbl.def
}

func hasPrefixFoldASCII(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func equalFoldASCII(a, lowerB string) bool {
	if len(a) != len(lowerB) {
		return false
	}
	return hasPrefixFoldASCII(a, lowerB)
}

func isUntrustedEdgeOrClientHeaderKey(k string) bool {
	switch len(k) {
	case 9:
		return equalFoldASCII(k, "x-real-ip") || equalFoldASCII(k, "forwarded")
	case 11:
		return equalFoldASCII(k, "x-client-ip")
	case 14:
		return equalFoldASCII(k, "true-client-ip")
	case 15:
		return equalFoldASCII(k, "incap-client-ip")
	case 16:
		return equalFoldASCII(k, "fastly-client-ip") || equalFoldASCII(k, "cf-connecting-ip")
	case 25:
		return equalFoldASCII(k, "cloudfront-viewer-address")
	}
	return false
}

func isSingleValueEdgeHeaderKey(k string) bool {
	switch len(k) {
	case 14:
		return equalFoldASCII(k, "true-client-ip")
	case 15:
		return equalFoldASCII(k, "incap-client-ip")
	case 16:
		return equalFoldASCII(k, "fastly-client-ip") || equalFoldASCII(k, "cf-connecting-ip")
	case 25:
		return equalFoldASCII(k, "cloudfront-viewer-address")
	}
	return false
}

func parseFastSidecarURI(rawURI string) *url.URL {
	for i := 0; i < len(rawURI); i++ {
		c := rawURI[i]
		if c <= 0x20 || c >= 0x7f || c == '%' || c == '#' || c == '\\' {
			u, err := url.ParseRequestURI(rawURI)
			if err != nil {
				rawPath, rawQuery, _ := strings.Cut(rawURI, "?")
				if rawPath == "" {
					rawPath = "/"
				}
				return &url.URL{Path: rawPath, RawPath: rawPath, RawQuery: rawQuery}
			}
			return u
		}
	}
	if q := strings.IndexByte(rawURI, '?'); q >= 0 {
		return &url.URL{Path: rawURI[:q], RawQuery: rawURI[q+1:]}
	}
	return &url.URL{Path: rawURI}
}

func xffEndsWithIP(xff, clientIP string) bool {
	want, err := netip.ParseAddr(strings.TrimSpace(clientIP))
	if err != nil {
		return false
	}
	want = want.Unmap()
	rest := xff
	for len(rest) > 0 {
		var tok string
		if comma := strings.LastIndexByte(rest, ','); comma >= 0 {
			tok = strings.TrimSpace(rest[comma+1:])
			rest = rest[:comma]
		} else {
			tok = strings.TrimSpace(rest)
			rest = ""
		}
		if tok == "" {
			return false
		}
		if ipStr, ok := parsePeerIP(tok); ok {
			if got, perr := netip.ParseAddr(ipStr); perr == nil {
				return got.Unmap() == want
			}
		}
		return false
	}
	return false
}

func parseTrustedForwardedMethod(raw string) string {
	first, _, _ := strings.Cut(raw, ",")
	m := strings.ToUpper(strings.TrimSpace(first))
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	default:
		return ""
	}
}

// reconstructRequest builds an equivalent http.Request from Thin Connector forwarded headers.
// F04, F16 & P1-5 fixes: strips untrusted client IP / edge override headers (Incap-Client-IP,
// Fastly-Client-IP, True-Client-IP, CF-Connecting-IP, CloudFront-Viewer-Address, X-Client-IP,
// X-Real-IP, Forwarded, and configured ClientIPHeader/ClientIPHeaders) and X-JA4-Fingerprint
// unless the direct peer IP belongs to a configured non-loopback trusted proxy/CDN/LB (and
// EdgeProxyCIDRs when set for single-value edge headers). Also avoids double-appending clientIP
// to X-Forwarded-For when X-Mazetrix-Forwarded-For already ends with it.
func (s *Server) reconstructRequest(tbl *siteTable, site *siteEntry, r *http.Request, overridePath string) *http.Request {
	trustedPeer := isTrustedForwardedHostPeer(r, tbl)
	method := strings.TrimSpace(r.Header.Get("X-Mazetrix-Orig-Method"))
	if method == "" && trustedPeer {
		method = parseTrustedForwardedMethod(r.Header.Get("X-Forwarded-Method"))
	}
	if method == "" {
		method = r.Method
	}
	rawURI := strings.TrimSpace(r.Header.Get("X-Mazetrix-Orig-URI"))
	if rawURI == "" && trustedPeer && (overridePath == "" || overridePath == "/") {
		if xfu := strings.TrimSpace(r.Header.Get("X-Forwarded-Uri")); xfu != "" {
			first, _, _ := strings.Cut(xfu, ",")
			rawURI = strings.TrimSpace(first)
		}
	}
	if rawURI == "" {
		if overridePath != "" {
			rawURI = overridePath
			if r.URL.RawQuery != "" {
				rawURI += "?" + r.URL.RawQuery
			}
		} else {
			rawURI = r.URL.RequestURI()
		}
	}
	if !strings.HasPrefix(rawURI, "/") {
		rawURI = "/" + rawURI
	}
	u := parseFastSidecarURI(rawURI)
	host := strings.TrimSpace(r.Header.Get("X-Mazetrix-Orig-Host"))
	if host == "" && trustedPeer {
		if xfh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); xfh != "" {
			first, _, _ := strings.Cut(xfh, ",")
			host = strings.TrimSpace(first)
		}
	}
	if host == "" {
		host = r.Host
	}

	cfg := site.curConfig(tbl.rootCfg)
	meta := site.headerMeta(cfg, tbl.rootCfg)
	clientIP, clientAddr, validClientIP := parsePeerAddr(r.Header.Get("X-Mazetrix-Client-IP"))
	trustedUpstreamProxy := validClientIP && ipInPrefixes(clientAddr, meta.extPrefixes)
	trustedEdgeProxy := trustedUpstreamProxy && (len(meta.edgePrefixes) == 0 || ipInPrefixes(clientAddr, meta.edgePrefixes))

	clone := new(http.Request)
	*clone = *r
	clone.Method = method
	clone.URL = u
	clone.Header = make(http.Header, len(r.Header))
	clone.Host = host
	clone.RequestURI = rawURI

	// Copy safe original headers forwarded by Thin Connector or Envoy, stripping untrusted
	// client-spoofable IP/edge and JA4 headers with zero strings.ToLower/slice allocations.
	hasCustomIPHdrs := len(meta.cfgIPHdrs) > 0
	for k, vals := range r.Header {
		if hasPrefixFoldASCII(k, "x-mazetrix-") && (!meta.auditEnabled || !equalFoldASCII(k, meta.auditHdrLower)) {
			continue
		}
		if !trustedUpstreamProxy {
			if isUntrustedEdgeOrClientHeaderKey(k) || (hasCustomIPHdrs && meta.cfgIPHdrs[strings.ToLower(k)]) {
				continue
			}
		} else if len(meta.edgePrefixes) > 0 && !trustedEdgeProxy && isSingleValueEdgeHeaderKey(k) {
			continue
		}
		if equalFoldASCII(k, meta.ja4HdrLower) || equalFoldASCII(k, "x-ja4-fingerprint") {
			if !trustedUpstreamProxy && !cfg.Detection.TrustConnectorJA4 {
				continue
			}
		}
		clone.Header[k] = vals
	}
	if vals := headerSliceFast(r.Header, "X-Mazetrix-User-Agent", "x-mazetrix-user-agent"); vals != nil {
		clone.Header["User-Agent"] = vals
	}
	if vals := headerSliceFast(r.Header, "X-Mazetrix-Accept", "x-mazetrix-accept"); vals != nil {
		clone.Header["Accept"] = vals
	}
	if vals := headerSliceFast(r.Header, "X-Mazetrix-Accept-Lang", "x-mazetrix-accept-lang"); vals != nil {
		clone.Header["Accept-Language"] = vals
	}
	if vals := headerSliceFast(r.Header, "X-Mazetrix-Cookie", "x-mazetrix-cookie"); vals != nil {
		clone.Header["Cookie"] = vals
	}
	if vals := headerSliceFast(r.Header, "X-Mazetrix-Auth", "x-mazetrix-auth"); vals != nil {
		clone.Header["Authorization"] = vals
	}
	if vals := headerSliceFast(r.Header, "X-Mazetrix-Content-Type", "x-mazetrix-content-type"); vals != nil {
		clone.Header["Content-Type"] = vals
	}
	if vals := headerSliceFast(r.Header, "X-Mazetrix-Scheme", "x-mazetrix-scheme"); vals != nil {
		clone.Header["X-Forwarded-Proto"] = vals
	}
	if vals := headerSliceFast(r.Header, "X-Mazetrix-Ja4", "X-Mazetrix-JA4"); vals != nil && (trustedUpstreamProxy || cfg.Detection.TrustConnectorJA4) {
		clone.Header[http.CanonicalHeaderKey(meta.ja4Hdr)] = vals
	}
	if vals := headerSliceFast(r.Header, "X-Mazetrix-Header-Order", "x-mazetrix-header-order"); vals != nil {
		clone.Header["X-Mazetrix-Header-Order"] = vals
	}

	// When the direct peer connecting to the customer server is itself a trusted external proxy/CDN/WAF,
	// preserve its real IP in clone.RemoteAddr so Gateway evaluates EdgeProxyCIDRs, fromTrusted, secure,
	// and fail-closed fallback against the real trusted proxy IP (never collapsing to 127.0.0.1!).
	// Otherwise keep RemoteAddr on trusted loopback and append clientIP as the rightmost XFF hop.
	xff := strings.TrimSpace(r.Header.Get("X-Mazetrix-Forwarded-For"))
	if trustedUpstreamProxy {
		clone.RemoteAddr = net.JoinHostPort(clientIP, "0")
		if xff != "" {
			if xffEndsWithIP(xff, clientIP) {
				clone.Header["X-Forwarded-For"] = []string{xff}
			} else {
				clone.Header["X-Forwarded-For"] = []string{xff + ", " + clientIP}
			}
		}
	} else {
		clone.RemoteAddr = "127.0.0.1:0"
		switch {
		case xff != "" && validClientIP:
			if xffEndsWithIP(xff, clientIP) {
				clone.Header["X-Forwarded-For"] = []string{xff}
			} else {
				clone.Header["X-Forwarded-For"] = []string{xff + ", " + clientIP}
			}
		case validClientIP:
			if rawCIPVals := headerSliceFast(r.Header, "X-Mazetrix-Client-Ip", "X-Mazetrix-Client-IP"); len(rawCIPVals) == 1 && rawCIPVals[0] == clientIP {
				clone.Header["X-Forwarded-For"] = rawCIPVals
			} else {
				clone.Header["X-Forwarded-For"] = []string{clientIP}
			}
		case xff != "":
			clone.Header["X-Forwarded-For"] = []string{xff}
		}
	}
	// F05 fix: cap forwarded POST/PUT/PATCH/DELETE body safely at 64 KiB so InspectRequest evaluates JSON/form payloads.
	if r.Body != nil && (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete) {
		b, _ := readBodyBounded(r)
		clone.Body = io.NopCloser(bytes.NewReader([]byte(b)))
		clone.ContentLength = int64(len(b))
	}
	return clone
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tbl := s.table.Load()
	p := r.URL.Path
	if p == "/v1/health" || p == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"status":     "ok",
			"mode":       "sidecar",
			"timeout_ms": tbl.def.curConfig(tbl.rootCfg).Sidecar.TimeoutMs,
		})
		return
	}

	if !s.checkConnectorAuth(r, tbl) {
		http.Error(w, "forbidden connector", http.StatusForbidden)
		return
	}

	switch {
	case p == "/v1/auth_request":
		s.handleAuthRequest(w, r, tbl)
	case p == "/v1/inspect":
		s.handleInspectJSON(w, r, tbl)
	case strings.HasPrefix(p, "/v1/ext_authz"):
		sub := strings.TrimPrefix(p, "/v1/ext_authz")
		if sub == "" {
			sub = "/"
		}
		s.handleExtAuthz(w, r, tbl, sub)
	case strings.HasPrefix(p, "/v1/decoy"):
		sub := strings.TrimPrefix(p, "/v1/decoy")
		if sub == "" {
			sub = "/"
		}
		s.handleDecoy(w, r, tbl, sub)
	case strings.HasPrefix(p, "/v1/fallback404"):
		sub := strings.TrimPrefix(p, "/v1/fallback404")
		if sub == "" {
			sub = "/"
		}
		s.handleFallback404(w, r, tbl, sub)
	case strings.HasPrefix(p, "/v1/outcome"):
		sub := strings.TrimPrefix(p, "/v1/outcome")
		if sub == "" {
			sub = "/"
		}
		s.handleOutcome(w, r, tbl, sub)
	default:
		site := s.resolveSite(tbl, r, "")
		if site != nil && site.eng != nil {
			cfg := site.curConfig(tbl.rootCfg)
			cpath := gateway.CanonicalPath(p)
			pre := cfg.InternalPrefix() + "/"
			matched := strings.HasPrefix(cpath, pre) ||
				(cfg.Network.CaseInsensitivePath && strings.HasPrefix(strings.ToLower(cpath), strings.ToLower(pre)))
			if matched {
				s.handleDecoyForSite(w, r, tbl, site, p)
				return
			}
		}
		http.NotFound(w, r)
	}
}

// handleFallback404 implements safe Model 1 404 Discovery & Sensitive-Path Fallback (F06/F13):
// never mutates real 200 HTML; serves discovery bait (/llms.txt, openapi.json, mcp.json) or
// sensitive-family decoys ONLY when the customer upstream returned 404.
func (s *Server) handleFallback404(w http.ResponseWriter, r *http.Request, tbl *siteTable, subPath string) {
	site := s.resolveSite(tbl, r, "")
	orig := s.reconstructRequest(tbl, site, r, subPath)
	if stRaw := strings.TrimSpace(r.Header.Get("X-Mazetrix-Upstream-Status")); stRaw != "" && stRaw != "404" {
		if code, err := strconv.Atoi(stRaw); err == nil {
			site.eng.Gateway().ObserveUpstreamStatus(orig, code)
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	if !site.eng.Gateway().ServeFallback404(w, orig) {
		http.NotFound(w, r)
	}
}

func (s *Server) handleOutcome(w http.ResponseWriter, r *http.Request, tbl *siteTable, subPath string) {
	site := s.resolveSite(tbl, r, "")
	orig := s.reconstructRequest(tbl, site, r, subPath)
	stRaw := strings.TrimSpace(r.Header.Get("X-Mazetrix-Upstream-Status"))
	if stRaw == "" && r.URL != nil {
		stRaw = strings.TrimSpace(r.URL.Query().Get("status"))
	}
	if code, err := strconv.Atoi(stRaw); err == nil {
		site.eng.Gateway().ObserveUpstreamStatus(orig, code)
	}
	w.WriteHeader(http.StatusNoContent)
}

func decisionCacheKey(siteName string, orig *http.Request) string {
	return siteName + "\x00" + strings.ToLower(orig.Host) + "\x00" + orig.Header.Get("X-Forwarded-For") + "\x00" + orig.Method + "\x00" + orig.RequestURI + "\x00" + orig.UserAgent()
}

func (s *Server) rememberDecision(key string, dec engine.Decision) {
	now := time.Now()
	sh := &s.recent[recentShardFor(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.m == nil {
		sh.m = make(map[string]cachedDecision)
	}
	if len(sh.m) >= 256 {
		for k, v := range sh.m {
			if now.After(v.expires) {
				delete(sh.m, k)
			}
		}
		if len(sh.m) >= 256 {
			sh.m = make(map[string]cachedDecision)
		}
	}
	sh.m[key] = cachedDecision{dec: dec, expires: now.Add(5 * time.Second)}
}

func (s *Server) popDecision(key string) (engine.Decision, bool) {
	now := time.Now()
	sh := &s.recent[recentShardFor(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	ent, ok := sh.m[key]
	if !ok {
		return engine.Decision{}, false
	}
	delete(sh.m, key)
	if now.After(ent.expires) {
		return engine.Decision{}, false
	}
	return ent.dec, true
}

// handleAuthRequest implements Nginx/IIS/Apache/Cloudflare thin bouncer protocol:
//   - 200 OK      => allow request through to real customer app
//   - 418 (or 403 when ?deny_status=403 for stock Nginx auth_request) => route to /v1/decoy
func (s *Server) handleAuthRequest(w http.ResponseWriter, r *http.Request, tbl *siteTable) {
	t0 := time.Now()
	site := s.resolveSite(tbl, r, "")
	s.serveAuthRequest(w, r, tbl, site)
	if site != nil && site.eng != nil {
		site.eng.Store().ObserveSidecarLatency(time.Since(t0))
	}
}

func (s *Server) serveAuthRequest(w http.ResponseWriter, r *http.Request, tbl *siteTable, site *siteEntry) {
	orig := s.reconstructRequest(tbl, site, r, "")
	cfg := site.curConfig(tbl.rootCfg)
	// F02 fast-path: O(1) RLock check for already hard-trapped IPs avoids Store.mu contention under flood.
	if !site.eng.QuietMode() && cfg.Scoring.Enforce != "log_only" && cfg.Scoring.UnifiedIPDeceive() {
		ip := site.eng.Gateway().ClientIP(orig)
		cpath := gateway.CanonicalPath(orig.URL.Path)
		pre := cfg.InternalPrefix() + "/"
		isInternal := strings.HasPrefix(cpath, pre) ||
			(cfg.Network.CaseInsensitivePath && strings.HasPrefix(strings.ToLower(cpath), strings.ToLower(pre)))
		if !isInternal &&
			!site.eng.Gateway().IsSharedIP(ip) &&
			site.eng.Store().IsIPTrappedFast(ip) &&
			!site.eng.Gateway().IsBypassOrAllowed(orig) {
			w.Header().Set("X-Mazetrix-Action", "deceive")
			w.Header().Set("X-Mazetrix-Cache-Trap", "1")
			if r.URL.Query().Get("deny_status") == "403" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusTeapot)
			return
		}
	}
	dec := site.eng.Inspect(nil, orig)
	if dec.Session != nil {
		w.Header().Set("X-Mazetrix-Session", dec.Session.ID)
	}
	w.Header().Set("X-Mazetrix-Action", dec.Action)
	if dec.Action == "deceive" && !dec.IsSharedIP && !site.eng.QuietMode() {
		w.Header().Set("X-Mazetrix-Cache-Trap", "1")
	}
	if dec.Action == "allow" {
		site.eng.Store().CountIP("proxied", dec.IP)
		w.WriteHeader(http.StatusOK)
		return
	}
	if dec.Action == "reject" && dec.RejectCode == http.StatusMisdirectedRequest {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Query().Get("deny_status") == "403" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusMisdirectedRequest)
		return
	}
	// Cache the computed decision for the immediate follow-up /v1/decoy call
	// to prevent double-scoring the same HTTP request (MEDIUM-03).
	s.rememberDecision(decisionCacheKey(site.name, orig), dec)
	if r.URL.Query().Get("deny_status") == "403" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusTeapot) // 418 signals Thin Connector (njs/IIS/Apache/CF) to delegate to /v1/decoy
}

// handleInspectJSON returns structured JSON decision metadata for custom/API/gRPC gateways.
func (s *Server) handleInspectJSON(w http.ResponseWriter, r *http.Request, tbl *siteTable) {
	t0 := time.Now()
	var in struct {
		Method  string            `json:"method"`
		URI     string            `json:"uri"`
		Host    string            `json:"host"`
		IP      string            `json:"ip"`
		Scheme  string            `json:"scheme"`
		JA4     string            `json:"ja4"`
		Headers map[string]string `json:"headers"`
	}
	if r.Method == http.MethodPost {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&in)
	}
	site := s.resolveSite(tbl, r, in.Host)
	orig := s.reconstructRequest(tbl, site, r, in.URI)
	if in.Method != "" {
		orig.Method = in.Method
	}
	if in.Host != "" {
		orig.Host = in.Host
	}
	cfg := site.curConfig(tbl.rootCfg)
	meta := site.headerMeta(cfg, tbl.rootCfg)
	ja4Hdr := strings.TrimSpace(cfg.Detection.TLSFingerprintHeader)
	if ja4Hdr == "" {
		ja4Hdr = "X-JA4-Fingerprint"
	}
	savedXFF := append([]string(nil), orig.Header.Values("X-Forwarded-For")...)
	savedProto := append([]string(nil), orig.Header.Values("X-Forwarded-Proto")...)
	savedJA4 := append([]string(nil), orig.Header.Values(ja4Hdr)...)

	// AB-1: Copy untrusted request headers FIRST, scrub all forwarding/fingerprint/internal headers,
	// and apply connector-authoritative in.IP, in.Scheme, and in.JA4 LAST so attackers can never spoof allowlisted or victim IPs.
	for k, v := range in.Headers {
		if hasPrefixFoldASCII(k, "x-mazetrix-") && (!meta.auditEnabled || !equalFoldASCII(k, meta.auditHdrLower)) {
			continue
		}
		orig.Header.Set(k, v)
	}
	for _, h := range []string{
		"X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP",
		"True-Client-IP", "X-Client-IP", "Fastly-Client-IP", "Incap-Client-IP",
		"CloudFront-Viewer-Address", "X-Forwarded-Proto", "X-Forwarded-Host",
		"X-Forwarded-Uri", "X-Original-URI", "X-JA4-Fingerprint",
	} {
		orig.Header.Del(h)
	}
	orig.Header.Del(ja4Hdr)
	for k := range meta.cfgIPHdrs {
		orig.Header.Del(k)
	}
	if ipStr, ok := parsePeerIP(in.IP); ok {
		orig.Header.Set("X-Forwarded-For", ipStr)
	} else if len(savedXFF) > 0 {
		orig.Header["X-Forwarded-For"] = append([]string(nil), savedXFF...)
	}
	if in.Scheme != "" {
		orig.Header.Set("X-Forwarded-Proto", in.Scheme)
	} else if len(savedProto) > 0 {
		orig.Header["X-Forwarded-Proto"] = append([]string(nil), savedProto...)
	}
	if in.JA4 != "" {
		orig.Header.Set(ja4Hdr, in.JA4)
	} else if len(savedJA4) > 0 {
		orig.Header[http.CanonicalHeaderKey(ja4Hdr)] = append([]string(nil), savedJA4...)
	}
	dec := site.eng.Inspect(nil, orig)
	resp := map[string]any{
		"action": dec.Action,
		"level":  dec.Level.String(),
		"ip":     dec.IP,
		"path":   dec.CanonPath,
		"site":   site.name,
	}
	if dec.Session != nil {
		v := site.eng.Store().View(dec.Session)
		resp["session_id"] = v.ID
		resp["score"] = v.Score
		resp["fp_family"] = v.FPFamily
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
	if site != nil && site.eng != nil {
		site.eng.Store().ObserveSidecarLatency(time.Since(t0))
	}
}

// envoyDenyWriter guarantees Envoy HTTP ext_authz NEVER receives a 2xx status
// on a denied/deceived/challenged request (in Envoy ext_authz, 2xx discards the
// response body and forwards the request to the real upstream — BLOCKER-04).
type envoyDenyWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (e *envoyDenyWriter) WriteHeader(code int) {
	if e.wroteHeader {
		return
	}
	e.wroteHeader = true
	if code >= 200 && code < 300 {
		code = http.StatusForbidden
	}
	e.ResponseWriter.WriteHeader(code)
}

func (e *envoyDenyWriter) Write(b []byte) (int, error) {
	if !e.wroteHeader {
		e.WriteHeader(http.StatusForbidden)
	}
	return e.ResponseWriter.Write(b)
}

// handleExtAuthz implements Envoy HTTP ext_authz natively (200 Allow, or non-2xx Challenge/Deceive response).
func (s *Server) handleExtAuthz(w http.ResponseWriter, r *http.Request, tbl *siteTable, subPath string) {
	t0 := time.Now()
	site := s.resolveSite(tbl, r, "")
	orig := s.reconstructRequest(tbl, site, r, subPath)
	dec := site.eng.Inspect(nil, orig)
	if dec.Action == "allow" {
		site.eng.Store().CountIP("proxied", dec.IP)
		if dec.Session != nil {
			w.Header().Set("X-Mazetrix-Session", dec.Session.ID)
		}
		w.WriteHeader(http.StatusOK)
		if site != nil && site.eng != nil {
			site.eng.Store().ObserveSidecarLatency(time.Since(t0))
		}
		return
	}
	dw := &envoyDenyWriter{ResponseWriter: w}
	site.eng.ServeAction(dw, orig, dec, true)
	if site != nil && site.eng != nil {
		site.eng.Store().ObserveSidecarLatency(time.Since(t0))
	}
}

// handleDecoy serves PoW/Internal/Deception responses safely without worker-pool starvation.
func (s *Server) handleDecoy(w http.ResponseWriter, r *http.Request, tbl *siteTable, subPath string) {
	site := s.resolveSite(tbl, r, "")
	s.handleDecoyForSite(w, r, tbl, site, subPath)
}

func (s *Server) handleDecoyForSite(w http.ResponseWriter, r *http.Request, tbl *siteTable, site *siteEntry, subPath string) {
	orig := s.reconstructRequest(tbl, site, r, subPath)
	dec, cached := s.popDecision(decisionCacheKey(site.name, orig))
	if !cached || dec.Action == "internal" {
		// Re-inspect if called directly without /v1/auth_request, or for /__mt/* POSTs that carry body data.
		if !cached {
			dec = site.eng.Inspect(w, orig)
		} else {
			// Read body for /__mt/pow POST without re-scoring the session.
			if orig.Body != nil && (orig.Method == http.MethodPost || orig.Method == http.MethodPut || orig.Method == http.MethodPatch || orig.Method == http.MethodDelete) {
				b, _ := readBodyBounded(orig)
				dec.Body = b
			}
		}
	}
	if dec.Action == "allow" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	site.eng.ServeAction(w, orig, dec, true)
}

func readBodyBounded(r *http.Request) (string, error) {
	if r.Body == nil {
		return "", nil
	}
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 4096)
	for len(buf) < 64<<10 {
		n, err := r.Body.Read(tmp)
		if n > 0 {
			rem := (64 << 10) - len(buf)
			if n > rem {
				n = rem
			}
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			break
		}
	}
	return string(buf), nil
}
