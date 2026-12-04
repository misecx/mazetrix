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

func parsePeerIP(raw string) (string, bool) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", false
	}
	if ip := net.ParseIP(t); ip != nil {
		return ip.String(), true
	}
	if h, _, err := net.SplitHostPort(t); err == nil {
		h = strings.Trim(h, "[]")
		if ip := net.ParseIP(h); ip != nil {
			return ip.String(), true
		}
	}
	return "", false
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

func isUntrustedEdgeOrClientHeader(lk string) bool {
	switch lk {
	case "incap-client-ip", "fastly-client-ip", "true-client-ip", "cf-connecting-ip",
		"cloudfront-viewer-address", "x-client-ip", "x-real-ip", "forwarded":
		return true
	}
	return false
}

func isSingleValueEdgeHeader(lk string) bool {
	switch lk {
	case "cf-connecting-ip", "incap-client-ip", "true-client-ip", "cloudfront-viewer-address", "fastly-client-ip":
		return true
	}
	return false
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

// reconstructRequest builds an equivalent http.Request from Thin Connector forwarded headers.
// F04, F16 & P1-5 fixes: strips untrusted client IP / edge override headers (Incap-Client-IP,
// Fastly-Client-IP, True-Client-IP, CF-Connecting-IP, CloudFront-Viewer-Address, X-Client-IP,
// X-Real-IP, Forwarded, and configured ClientIPHeader/ClientIPHeaders) and X-JA4-Fingerprint
// unless the direct peer IP belongs to a configured non-loopback trusted proxy/CDN/LB (and
// EdgeProxyCIDRs when set for single-value edge headers). Also avoids double-appending clientIP
// to X-Forwarded-For when X-Mazetrix-Forwarded-For already ends with it.
func (s *Server) reconstructRequest(tbl *siteTable, site *siteEntry, r *http.Request, overridePath string) *http.Request {
	method := r.Header.Get("X-Mazetrix-Orig-Method")
	if method == "" {
		method = r.Method
	}
	rawURI := r.Header.Get("X-Mazetrix-Orig-URI")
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
	u, err := url.ParseRequestURI(rawURI)
	if err != nil {
		// BLOCKER-05 fix: preserve raw path and query on malformed percent-escapes
		// (e.g. /.env%ZZ) so CanonicalPath + TolerantUnescape still inspect the payload.
		rawPath, rawQuery, _ := strings.Cut(rawURI, "?")
		if rawPath == "" {
			rawPath = "/"
		}
		u = &url.URL{Path: rawPath, RawPath: rawPath, RawQuery: rawQuery}
	}
	host := strings.TrimSpace(r.Header.Get("X-Mazetrix-Orig-Host"))
	if host == "" && isTrustedForwardedHostPeer(r, tbl) {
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
	clientIP, validClientIP := parsePeerIP(r.Header.Get("X-Mazetrix-Client-IP"))
	var clientAddr netip.Addr
	if validClientIP {
		clientAddr, _ = netip.ParseAddr(clientIP)
	}
	trustedUpstreamProxy := validClientIP && ipInPrefixes(clientAddr, meta.extPrefixes)
	trustedEdgeProxy := trustedUpstreamProxy && (len(meta.edgePrefixes) == 0 || ipInPrefixes(clientAddr, meta.edgePrefixes))

	clone := (&http.Request{
		Method:        method,
		URL:           u,
		Proto:         r.Proto,
		ProtoMajor:    r.ProtoMajor,
		ProtoMinor:    r.ProtoMinor,
		Header:        make(http.Header, len(r.Header)),
		Body:          r.Body,
		ContentLength: r.ContentLength,
		Host:          host,
		RemoteAddr:    r.RemoteAddr,
		RequestURI:    rawURI,
		TLS:           r.TLS,
	}).WithContext(r.Context())

	// Copy safe original headers forwarded by Thin Connector or Envoy, stripping untrusted
	// client-spoofable IP/edge and JA4 headers.
	for k, vals := range r.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-mazetrix-") && (!meta.auditEnabled || lk != meta.auditHdrLower) {
			continue
		}
		if !trustedUpstreamProxy {
			if isUntrustedEdgeOrClientHeader(lk) || meta.cfgIPHdrs[lk] {
				continue
			}
		} else if len(meta.edgePrefixes) > 0 && !trustedEdgeProxy && isSingleValueEdgeHeader(lk) {
			continue
		}
		if lk == meta.ja4HdrLower || lk == "x-ja4-fingerprint" {
			if !trustedUpstreamProxy && !cfg.Detection.TrustConnectorJA4 {
				continue
			}
		}
		clone.Header[k] = append([]string(nil), vals...)
	}
	if ua := r.Header.Get("X-Mazetrix-User-Agent"); ua != "" {
		clone.Header.Set("User-Agent", ua)
	}
	if acc := r.Header.Get("X-Mazetrix-Accept"); acc != "" {
		clone.Header.Set("Accept", acc)
	}
	if lang := r.Header.Get("X-Mazetrix-Accept-Lang"); lang != "" {
		clone.Header.Set("Accept-Language", lang)
	}
	if ck := r.Header.Get("X-Mazetrix-Cookie"); ck != "" {
		clone.Header.Set("Cookie", ck)
	}
	if auth := r.Header.Get("X-Mazetrix-Auth"); auth != "" {
		clone.Header.Set("Authorization", auth)
	}
	if ct := r.Header.Get("X-Mazetrix-Content-Type"); ct != "" {
		clone.Header.Set("Content-Type", ct)
	}
	if scheme := r.Header.Get("X-Mazetrix-Scheme"); scheme != "" {
		clone.Header.Set("X-Forwarded-Proto", scheme)
	}
	if ja4 := r.Header.Get("X-Mazetrix-JA4"); ja4 != "" && (trustedUpstreamProxy || cfg.Detection.TrustConnectorJA4) {
		hdr := cfg.Detection.TLSFingerprintHeader
		if hdr == "" {
			hdr = "X-JA4-Fingerprint"
		}
		clone.Header.Set(hdr, ja4)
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
				clone.Header.Set("X-Forwarded-For", xff)
			} else {
				clone.Header.Set("X-Forwarded-For", xff+", "+clientIP)
			}
		}
	} else {
		clone.RemoteAddr = "127.0.0.1:0"
		switch {
		case xff != "" && validClientIP:
			if xffEndsWithIP(xff, clientIP) {
				clone.Header.Set("X-Forwarded-For", xff)
			} else {
				clone.Header.Set("X-Forwarded-For", xff+", "+clientIP)
			}
		case validClientIP:
			clone.Header.Set("X-Forwarded-For", clientIP)
		case xff != "":
			clone.Header.Set("X-Forwarded-For", xff)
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
	if !site.eng.Gateway().ServeFallback404(w, orig) {
		http.NotFound(w, r)
	}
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
	if in.IP != "" && net.ParseIP(in.IP) != nil {
		orig.Header.Set("X-Forwarded-For", in.IP)
	}
	if in.Scheme != "" {
		orig.Header.Set("X-Forwarded-Proto", in.Scheme)
	}
	if in.JA4 != "" {
		hdr := site.curConfig(tbl.rootCfg).Detection.TLSFingerprintHeader
		if hdr == "" {
			hdr = "X-JA4-Fingerprint"
		}
		orig.Header.Set(hdr, in.JA4)
	}
	for k, v := range in.Headers {
		orig.Header.Set(k, v)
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
