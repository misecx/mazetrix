// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package gateway is the Ring 1 reverse proxy & core inspection engine for Mazetrix.
// It canonicalizes paths, extracts trusted client IPs across multi-header proxy chains,
// scores sessions & IP aggregates, enforces route rules and CSP-safe baiting, and serves
// either the real upstream, White-Label Web Worker PoW, or synthetic deception worlds.
package gateway

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/misecx/mazetrix/internal/aidirector"
	"github.com/misecx/mazetrix/internal/botauth"
	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/detect"
	"github.com/misecx/mazetrix/internal/estate"
	"github.com/misecx/mazetrix/internal/fingerprint"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/pow"
	"github.com/misecx/mazetrix/internal/runtimegate"
	"github.com/misecx/mazetrix/internal/steer"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
)

const (
	maxInspectBody = 64 << 10
	maxInjectBody  = 2 << 20
	powCookie      = "mt_clr"
)

type ctxKey struct{}
type cspNoJSKey struct{}
type sanctionKey struct{}
type reqMetaKey struct{}

type reqMeta struct {
	ip            string
	body          string
	clientGzip    bool
	sanctioned    bool
	hasSanctioned bool
	sess          *core.Session
}

func getReqMeta(r *http.Request) *reqMeta {
	if r == nil {
		return nil
	}
	m, _ := r.Context().Value(reqMetaKey{}).(*reqMeta)
	return m
}

func reqClientGzip(r *http.Request) bool {
	if m := getReqMeta(r); m != nil {
		return m.clientGzip
	}
	if r != nil {
		if v, ok := r.Context().Value(gzipKey{}).(bool); ok {
			return v
		}
	}
	return false
}

func reqSessionFromCtx(r *http.Request) *core.Session {
	if m := getReqMeta(r); m != nil && m.sess != nil {
		return m.sess
	}
	if r != nil {
		if s, ok := r.Context().Value(ctxKey{}).(*core.Session); ok {
			return s
		}
	}
	return nil
}

type ipHeaderSpec struct {
	canonKey     string
	isForwarded  bool
	isSingleEdge bool
	stripPort    bool
}

type protoHeaderSpec struct {
	canonKey string
	kind     uint8 // 0=generic-csv, 1=forwarded, 2=arr-ssl, 3=cf-visitor, 4=on-bool
}

type runtimeNets struct {
	cfg            *config.Config
	trusted        []*net.IPNet
	allowed        []*net.IPNet
	shared         []*net.IPNet
	edgeProxies    []*net.IPNet
	sanctioned     []*net.IPNet
	trustedPfx     []netip.Prefix
	allowedPfx     []netip.Prefix
	sharedPfx      []netip.Prefix
	edgePfx        []netip.Prefix
	sanctionedPfx  []netip.Prefix
	ipHeaders      []ipHeaderSpec
	hasXFFInIPHdrs bool
	protoHeaders   []protoHeaderSpec
	decoyTrim      map[string]int
	decoyLower     map[string]int
	extraTrim      map[string]int
	extraLower     map[string]int
	fb404Trim      map[string]int
	fb404Lower     map[string]int
}

type upstreamProfile struct {
	mu            sync.RWMutex
	observed      bool
	gzipObserved  bool
	gzipSupported bool
	server        string
	poweredBy     string
	cacheControl  string
	robotsTag     string
	latUs         [64]int64
	latCount      int
	latIdx        int
}

// Gateway handles Ring 1 traffic inspection, proxying, PoW, and deception.
type dailyPrefixEntry struct {
	tok   *token.Maker
	day   int64
	today string
	prev  string
}

type Gateway struct {
	cfg    *config.Config
	store  *core.Store
	tok    *token.Maker
	maze   *maze.Maze
	decoys *decoy.Decoys
	tarpit *tarpit.Tarpit
	pow    *pow.PoW
	proxy  *httputil.ReverseProxy
	nets   atomic.Pointer[runtimeNets]

	transport        *http.Transport
	wsTransport      *http.Transport
	hellos           *fingerprint.Registry
	bots             *detect.BotVerifier
	wba              *botauth.Verifier
	mimic            *mimic
	hosts            atomic.Pointer[[]string] // Normalized hostnames routed here (multi-site)
	quietMode        atomic.Bool
	upMeta           upstreamProfile
	sensorMu         sync.Mutex
	sensorUsed       map[string]int64
	sensorSeq        atomic.Uint64
	dailyPrefixCache atomic.Pointer[dailyPrefixEntry]
	enterpriseGatewayState
}

func compilePrefixes(list []string) []netip.Prefix {
	if len(list) == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

func compilePathPointMaps(src map[string]int) (trimmed map[string]int, lower map[string]int) {
	if len(src) == 0 {
		return nil, nil
	}
	trimmed = make(map[string]int, len(src)*2)
	lower = make(map[string]int, len(src)*2)
	for k, v := range src {
		trimmed[k] = v
		tk := strings.TrimRight(k, "/")
		if tk == "" {
			tk = "/"
		}
		if _, exists := trimmed[tk]; !exists {
			trimmed[tk] = v
		}
		lk := strings.ToLower(k)
		lower[lk] = v
		ltk := strings.TrimRight(lk, "/")
		if ltk == "" {
			ltk = "/"
		}
		if _, exists := lower[ltk]; !exists {
			lower[ltk] = v
		}
	}
	return trimmed, lower
}

func compileIPHeaderSpecs(netCfg config.Network) ([]ipHeaderSpec, bool) {
	rawHdrs := orderedClientIPHeaders(netCfg)
	specs := make([]ipHeaderSpec, 0, len(rawHdrs))
	hasXFF := false
	for _, h := range rawHdrs {
		ck := http.CanonicalHeaderKey(h)
		if ck == "X-Forwarded-For" {
			hasXFF = true
		}
		specs = append(specs, ipHeaderSpec{
			canonKey:     ck,
			isForwarded:  ck == "Forwarded",
			isSingleEdge: isSingleValueEdgeHeader(h),
			stripPort:    netCfg.StripClientIPPort || ck == "Cloudfront-Viewer-Address",
		})
	}
	return specs, hasXFF
}

func compileProtoHeaderSpecs(netCfg config.Network) []protoHeaderSpec {
	src := defaultProtoHeaders
	if len(netCfg.ProtoHeaders) > 0 {
		src = netCfg.ProtoHeaders
	}
	specs := make([]protoHeaderSpec, 0, len(src)+1)
	seenFwd := false
	add := func(hdr string) {
		hdr = strings.TrimSpace(hdr)
		if hdr == "" {
			return
		}
		ck := http.CanonicalHeaderKey(hdr)
		var kind uint8
		switch strings.ToLower(hdr) {
		case "forwarded":
			kind = 1
			seenFwd = true
		case "x-arr-ssl":
			kind = 2
		case "cf-visitor":
			kind = 3
		case "front-end-https", "x-forwarded-ssl":
			kind = 4
		default:
			kind = 0
		}
		specs = append(specs, protoHeaderSpec{canonKey: ck, kind: kind})
	}
	for _, h := range src {
		add(h)
	}
	if netCfg.SupportForwardedHeader && !seenFwd {
		add("Forwarded")
	}
	return specs
}

func compileRuntimeNets(cfg *config.Config) *runtimeNets {
	ipSpecs, hasXFF := compileIPHeaderSpecs(cfg.Network)
	dTrim, dLow := compilePathPointMaps(cfg.Traps.DecoyPaths)
	eTrim, eLow := compilePathPointMaps(cfg.Traps.ExtraDecoyPaths)
	fTrim, fLow := compilePathPointMaps(cfg.Traps.Fallback404Paths)
	return &runtimeNets{
		cfg:            cfg,
		trusted:        cidrs(cfg.TrustedProxies),
		allowed:        cidrs(cfg.AllowCIDRs),
		shared:         cidrs(cfg.SharedIPCIDRs),
		edgeProxies:    cidrs(cfg.Network.EdgeProxyCIDRs),
		sanctioned:     cidrs(cfg.Detection.SanctionedAudit.AllowedCIDRs),
		trustedPfx:     compilePrefixes(cfg.TrustedProxies),
		allowedPfx:     compilePrefixes(cfg.AllowCIDRs),
		sharedPfx:      compilePrefixes(cfg.SharedIPCIDRs),
		edgePfx:        compilePrefixes(cfg.Network.EdgeProxyCIDRs),
		sanctionedPfx:  compilePrefixes(cfg.Detection.SanctionedAudit.AllowedCIDRs),
		ipHeaders:      ipSpecs,
		hasXFFInIPHdrs: hasXFF,
		protoHeaders:   compileProtoHeaderSpecs(cfg.Network),
		decoyTrim:      dTrim,
		decoyLower:     dLow,
		extraTrim:      eTrim,
		extraLower:     eLow,
		fb404Trim:      fTrim,
		fb404Lower:     fLow,
	}
}

func (g *Gateway) runtimeNets() *runtimeNets {
	cfg := g.Config()
	cur := g.nets.Load()
	if cur != nil && cur.cfg == cfg {
		return cur
	}
	rn := compileRuntimeNets(cfg)
	g.nets.Store(rn)
	if g.tarpit != nil {
		g.tarpit.SetUpstreamTimeoutSec(cfg.Network.UpstreamTimeoutSec)
	}
	return rn
}

// RefreshRuntimeConfig recompiles trusted, allow, shared, and edge-proxy CIDR lists
// from the active configuration and synchronizes the tarpit upstream timeout ceiling.
func (g *Gateway) RefreshRuntimeConfig() {
	cfg := g.Config()
	g.nets.Store(compileRuntimeNets(cfg))
	if g.tarpit != nil {
		g.tarpit.SetUpstreamTimeoutSec(cfg.Network.UpstreamTimeoutSec)
	}
}

// SetFingerprints connects the gateway to TLS fingerprints captured by the listener.
func (g *Gateway) SetFingerprints(r *fingerprint.Registry) { g.hellos = r }

// SetBotVerifier replaces the good bot verifier (shared cache, tests).
func (g *Gateway) SetBotVerifier(v *detect.BotVerifier) { g.bots = v }

// SetHosts binds operator-declared hostnames (exact or "*.example.com") to this site gateway
// so license entitlement and opt-in UnknownHost=="reject_421" evaluate declared site scope
// rather than attacker-controlled per-request Host headers (GAP-A0 / GT-X1).
func (g *Gateway) SetHosts(hosts []string) {
	var cp []string
	for _, h := range hosts {
		if nh := normalizeReqHost(h); nh != "" {
			cp = append(cp, nh)
		}
	}
	if len(cp) == 0 {
		g.hosts.Store(nil)
	} else {
		g.hosts.Store(&cp)
	}
	g.syncLicenseHosts(cp)
}

func (g *Gateway) getHosts() []string {
	if p := g.hosts.Load(); p != nil {
		return *p
	}
	return nil
}

// isSiteEntitled reports in ~1.2 ns (0 locks, 0 allocs) whether active deception is entitled
// for this declared site. It NEVER inspects attacker-controlled r.Host or TLS SNI (GAP-A0 / GT-X1).
// Moved to enterpriseGatewayState helper.

func normalizeReqHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if splitH, _, err := net.SplitHostPort(h); err == nil {
		h = splitH
	}
	h = strings.Trim(h, "[]")
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func isIPLiteralHost(normHost string) bool {
	if normHost == "" {
		return false
	}
	for i := 0; i < len(normHost); i++ {
		c := normHost[i]
		if (c >= 'a' && c <= 'z') && !strings.ContainsRune(normHost, ':') {
			return false
		}
	}
	return net.ParseIP(normHost) != nil
}

func hostMatchesConfigured(rawHost string, configured []string) bool {
	norm := normalizeReqHost(rawHost)
	if norm == "" {
		return false
	}
	for _, raw := range configured {
		ch := normalizeReqHost(raw)
		if ch == "" {
			continue
		}
		if strings.HasPrefix(ch, "*.") {
			suf := ch[1:]
			if strings.HasSuffix(norm, suf) && len(norm) > len(suf) {
				return true
			}
		} else if norm == ch {
			return true
		}
	}
	return false
}

func (g *Gateway) effectiveReqHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	if hh := strings.TrimSpace(g.Config().Network.HostHeader); hh != "" && g.fromTrusted(r) {
		if fh := firstValidHostToken(r.Header.Get(hh)); fh != "" {
			return fh
		}
	}
	return r.Host
}

func (g *Gateway) recordUnknownHostIfNeeded(sess *core.Session, r *http.Request, cpath string) {
	if r == nil || g.store == nil {
		return
	}
	effHost := g.effectiveReqHost(r)
	if effHost == "" {
		return
	}
	hosts := g.getHosts()
	if len(hosts) == 0 && !g.hasLicenseAttached() && !strings.ContainsRune(effHost, ':') {
		// Fast zero-alloc check for non-IP hostname on unlicensed/test catch-all gateway.
		hasAlpha := false
		for i := 0; i < len(effHost); i++ {
			c := effHost[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				hasAlpha = true
				break
			}
		}
		if hasAlpha {
			return
		}
	}
	norm := normalizeReqHost(effHost)
	if norm == "" {
		return
	}
	if len(hosts) > 0 {
		if !hostMatchesConfigured(norm, hosts) {
			g.store.RecordUnknownHost(sess, norm, cpath)
		}
		return
	}
	if isIPLiteralHost(norm) || g.isDomainDisallowedByLicense(norm) {
		g.store.RecordUnknownHost(sess, norm, cpath)
	}
}

// QuietMode reports whether Ring 1 Quiet Shield (panic kill-switch) is currently active.
func (g *Gateway) QuietMode() bool {
	if g.quietMode.Load() {
		return true
	}
	return g.Config().Deception.Escalation.QuietMode
}

// SetQuietMode toggles Ring 1 Quiet Shield live without restart (1-click SOC kill-switch).
func (g *Gateway) SetQuietMode(on bool) { g.quietMode.Store(on) }

// Store returns the session store of this gateway.
func (g *Gateway) Store() *core.Store { return g.store }

// Config returns the active configuration (respecting live updates via store.SetConfig).
func (g *Gateway) Config() *config.Config {
	if g.store != nil {
		if c := g.store.Config(); c != nil {
			return c
		}
	}
	return g.cfg
}

// Decoys returns the underlying decoy renderer (used by sidecar mode).
func (g *Gateway) Decoys() *decoy.Decoys { return g.decoys }

// PoWEngine returns the PoW engine (used by sidecar mode).
func (g *Gateway) PoWEngine() *pow.PoW { return g.pow }

// TokenMaker returns the token maker (used by sidecar mode).
func (g *Gateway) TokenMaker() *token.Maker { return g.tok }

func cidrs(list []string) []*net.IPNet {
	var out []*net.IPNet
	for _, s := range list {
		if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func inAny(ip string, nets []*net.IPNet) bool {
	if len(nets) == 0 || ip == "" {
		return false
	}
	p := net.ParseIP(ip)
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

func addrInPrefixes(addr netip.Addr, pfxs []netip.Prefix) bool {
	if len(pfxs) == 0 || !addr.IsValid() {
		return false
	}
	u := addr.Unmap()
	for i := range pfxs {
		if pfxs[i].Contains(u) {
			return true
		}
	}
	return false
}

func ipInPrefixesStr(ip string, pfxs []netip.Prefix) bool {
	if len(pfxs) == 0 || ip == "" {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return addrInPrefixes(addr, pfxs)
}

func buildUpstreamTLS(u config.UpstreamTLS) (*tls.Config, error) {
	if u.CAFile == "" && u.ClientCert == "" && u.ServerName == "" && !u.InsecureSkipVerify {
		return nil, nil
	}
	tc := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         u.ServerName,
		InsecureSkipVerify: u.InsecureSkipVerify,
	}
	if u.CAFile != "" {
		pemBytes, err := os.ReadFile(u.CAFile)
		if err != nil {
			return nil, fmt.Errorf("upstream_tls.ca_file: %w", err)
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("upstream_tls.ca_file: no PEM certificates found")
		}
		tc.RootCAs = pool
	}
	if u.ClientCert != "" && u.ClientKey != "" {
		cert, err := tls.LoadX509KeyPair(u.ClientCert, u.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("upstream_tls client cert: %w", err)
		}
		tc.Certificates = []tls.Certificate{cert}
	}
	return tc, nil
}

// New wires the gateway.
func New(cfg *config.Config, store *core.Store, tok *token.Maker, mz *maze.Maze, dc *decoy.Decoys, tp *tarpit.Tarpit) (*Gateway, error) {
	up, err := url.Parse(cfg.Upstream)
	if err != nil || up.Host == "" {
		return nil, fmt.Errorf("upstream %q is not a URL", cfg.Upstream)
	}
	upTLS, err := buildUpstreamTLS(cfg.Network.UpstreamTLS)
	if err != nil {
		return nil, err
	}
	g := &Gateway{
		cfg: cfg, store: store, tok: tok, maze: mz, decoys: dc, tarpit: tp, pow: pow.New(tok),
		sensorUsed: make(map[string]int64),
	}
	g.RefreshRuntimeConfig()
	if store != nil {
		store.SetSharedIPChecker(g.IsSharedIP)
		if mz != nil {
			mz.SetConfigProvider(store.Config)
			mz.SetSuppressRAGFunc(func(sessionID string) bool {
				if s := store.ByID(sessionID); s != nil {
					return store.HasTag(s, "scanner") || store.HasTag(s, "ai_agent_suspected") || store.HasTag(s, "oast_probe")
				}
				return false
			})
			store.SetEpochController(func() (uint32, uint32, int64) {
				bumps, last := mz.RatchetStats()
				return mz.CurrentEpoch(), bumps, last
			}, mz.RatchetEpoch)
		}
		if tp != nil {
			tp.SetConfigProvider(store.Config)
		}
	}
	g.attachDNSCanaryHooks()
	g.transport = &http.Transport{
		Proxy:                 nil,
		DialContext:           runtimegate.WrapDialContext((&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext),
		TLSClientConfig:       upTLS,
		MaxIdleConns:          cfg.Perf.MaxIdlePerHost * 2,
		MaxIdleConnsPerHost:   cfg.Perf.MaxIdlePerHost,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		WriteBufferSize:       32 << 10,
		ReadBufferSize:        32 << 10,
	}
	// Dedicated HTTP/1.1 transport for WebSocket upgrades over HTTPS upstreams (prevents HTTP/2 502).
	g.wsTransport = g.transport.Clone()
	g.wsTransport.ForceAttemptHTTP2 = false
	g.wsTransport.TLSNextProto = map[string]func(authority string, c *tls.Conn) http.RoundTripper{}

	g.mimic = &mimic{g: g}
	if cfg.Detection.VerifyGoodBots {
		g.bots = detect.NewBotVerifier(time.Duration(cfg.Detection.GoodBotDNSTimeoutMs) * time.Millisecond)
		if len(cfg.Detection.GoodBotNoRDNS) > 0 {
			g.bots.SetNoRDNS(cfg.Detection.GoodBotNoRDNS)
		}
	}
	if cfg.Detection.WebBotAuth.Enabled {
		v, err := botauth.New(cfg.Detection.WebBotAuth.Keys)
		if err != nil {
			return nil, err
		}
		g.wba = v
	}

	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			cfgNow := g.Config()
			injecting := cfgNow.Traps.InjectLinks || cfgNow.Traps.InjectComment || cfgNow.Detection.SensorJS
			inProto := pr.In.Header.Get("X-Forwarded-Proto")
			fromTrusted := g.fromTrusted(pr.In)

			pr.SetURL(up)
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()

			// P0-02 & P2-2 fix: preserve HTTPS scheme from trusted TLS-terminating LB/CDN
			// (X-Forwarded-Proto, CloudFront-Forwarded-Proto, X-ARR-SSL, CF-Visitor, Forwarded, etc.)
			// instead of letting pr.SetXForwarded() overwrite "https" with "http".
			if g.secure(pr.In) {
				pr.Out.Header.Set("X-Forwarded-Proto", "https")
			} else if fromTrusted && strings.EqualFold(inProto, "http") {
				pr.Out.Header.Set("X-Forwarded-Proto", "http")
			}
			if m := getReqMeta(pr.In); m != nil && m.ip != "" {
				pr.Out.Header.Set("X-Forwarded-For", m.ip)
			} else if ip, ok := pr.In.Context().Value(ipKey{}).(string); ok {
				pr.Out.Header.Set("X-Forwarded-For", ip)
			}
			// P0-12 fix: also request uncompressed /robots.txt when RobotsTrap is on.
			if (injecting && isNavigation(pr.In) && cfgNow.Perf.InjectCompressed == "own") ||
				(cfgNow.Traps.RobotsTrap && pr.In.URL.Path == "/robots.txt") {
				pr.Out.Header.Del("Accept-Encoding")
			}
			pr.Out.Header.Del(steer.CanaryHeader)
			pr.Out.Header.Del(decoy.CursorLeaseHeader)
			pr.Out.Header.Del("X-Mazetrix-Audit-Token")
			pr.Out.Header.Del("X-Mazetrix-Header-Order")
			if ah := cfgNow.Detection.SanctionedAudit.EffectiveHeaderName(); ah != "" {
				pr.Out.Header.Del(ah)
			}
			if cfgNow.Deception.Polymorphic.RotateCanaryHeader {
				rotHdr, _ := steer.CanaryNames(cfgNow.Secret, time.Now().UTC(), cfgNow.Deception.Polymorphic.RotatePeriodDays)
				pr.Out.Header.Del(rotHdr)
				for _, ph := range decoy.ProtocolCanaryHeaderPool {
					pr.Out.Header.Del(ph)
				}
			}
		},
		ModifyResponse: g.modifyResponse,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("upstream error: %v", err)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
		Transport:  timedTransport{g: g, next: wsAwareTransport{h2: g.transport, h1: g.wsTransport}},
		BufferPool: bufPool{},
	}
	return g, nil
}

type timedTransport struct {
	g    *Gateway
	next http.RoundTripper
}

func (t timedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	start := time.Now()
	askedGz := acceptsGzip(r)
	resp, err := t.next.RoundTrip(r)
	if err == nil && resp != nil && !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		t.g.recordUpstreamLatency(time.Since(start), askedGz, strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip"))
	}
	return resp, err
}

// IsSharedIP reports whether ip falls inside a configured or dynamically promoted CGNAT / mobile / shared NAT set (AP-05 / FP-3).
// Note: Store.Get invokes this callback while holding shard.mu, so it MUST read atomic/leaf
// snapshots directly without calling g.Config() / store.Config() or acquiring shard.mu.
func (g *Gateway) IsSharedIP(ip string) bool {
	rn := g.nets.Load()
	if rn != nil && len(rn.sharedPfx) > 0 && ipInPrefixesStr(ip, rn.sharedPfx) {
		return true
	}
	return g.store != nil && g.store.IsDynamicSharedIP(ip)
}

type wsAwareTransport struct {
	h2 *http.Transport
	h1 *http.Transport
}

func (t wsAwareTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return t.h1.RoundTrip(r)
	}
	return t.h2.RoundTrip(r)
}

type ipKey struct{}

// CanonicalPath normalizes traversal tricks (/healthz/../admin, /healthz/..;/admin,
// /./.env, /.env;x=1, //%2e%2e/admin, backslashes, Windows/IIS NTFS ADS ::$DATA /
// ::$INDEX_ALLOCATION and trailing dots/spaces) BEFORE bypass, trap, and decoy matching
// while preserving literal '+' inside URL path segments (P0-01, P1-4, P2-1, P3-4).
func canSkipCanonicalPath(raw string) bool {
	if len(raw) == 0 || raw[0] != '/' {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch c {
		case '%', '\\', ';':
			return false
		case '/':
			if i+1 < len(raw) {
				next := raw[i+1]
				if next == '/' {
					return false
				}
				if next == '.' {
					if i+2 == len(raw) || raw[i+2] == '/' || raw[i+2] == '.' {
						return false
					}
				}
			}
		case ':':
			if i+2 < len(raw) && raw[i+1] == ':' && raw[i+2] == '$' {
				return false
			}
		case '.', ' ':
			if i+1 == len(raw) || raw[i+1] == '/' {
				return false
			}
		}
	}
	return true
}

func CanonicalPath(raw string) string {
	if raw == "" {
		return "/"
	}
	if canSkipCanonicalPath(raw) {
		return raw
	}
	p := detect.TolerantPathUnescape(raw)
	p = strings.ReplaceAll(p, "\\", "/")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	trailing := strings.HasSuffix(p, "/") && len(p) > 1
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if semi := strings.IndexByte(seg, ';'); semi >= 0 {
			seg = seg[:semi]
		}
		if ads := strings.Index(seg, "::$"); ads >= 0 {
			seg = seg[:ads]
		}
		if seg != "." && seg != ".." {
			seg = strings.TrimRight(seg, ". ")
		}
		segs[i] = seg
	}
	p = strings.Join(segs, "/")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	cleaned := path.Clean(p)
	if trailing && cleaned != "/" && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	return cleaned
}

func extractRemoteIP(remoteAddr string) string {
	if remoteAddr == "" {
		return ""
	}
	if remoteAddr[0] == '[' {
		if rb := strings.IndexByte(remoteAddr, ']'); rb > 1 {
			return remoteAddr[1:rb]
		}
	}
	if colon := strings.IndexByte(remoteAddr, ':'); colon >= 0 && strings.IndexByte(remoteAddr[colon+1:], ':') < 0 {
		return remoteAddr[:colon]
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return strings.Trim(host, "[]")
}

func isCanonicalIPv4Literal(s string, a netip.Addr) bool {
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

func parseClientIPAddrToken(raw string, stripPort bool) (string, netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if s == "" {
		return "", netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap()
		if isCanonicalIPv4Literal(s, addr) {
			return s, addr, true
		}
		return addr.String(), addr, true
	}
	if len(s) > 2 && s[0] == '[' && s[len(s)-1] == ']' {
		if addr, err := netip.ParseAddr(s[1 : len(s)-1]); err == nil {
			addr = addr.Unmap()
			return addr.String(), addr, true
		}
	}
	if stripPort {
		if h, _, err := net.SplitHostPort(s); err == nil {
			h = strings.Trim(h, "[]")
			if addr, err := netip.ParseAddr(h); err == nil {
				addr = addr.Unmap()
				if isCanonicalIPv4Literal(h, addr) {
					return h, addr, true
				}
				return addr.String(), addr, true
			}
		}
	}
	return "", netip.Addr{}, false
}

func parseClientIPToken(raw string, stripPort bool) (string, bool) {
	ip, _, ok := parseClientIPAddrToken(raw, stripPort)
	return ip, ok
}

func splitQuoted(s string, sep byte) []string {
	var out []string
	start := 0
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if c == sep && !inQuote {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func extractForwardedForTokens(lines []string) []string {
	var hops []string
	for _, line := range lines {
		for _, elem := range splitQuoted(line, ',') {
			elem = strings.TrimSpace(elem)
			if elem == "" {
				hops = append(hops, "")
				continue
			}
			forVal := ""
			for _, kv := range splitQuoted(elem, ';') {
				k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "for") {
					forVal = strings.TrimSpace(v)
					break
				}
			}
			hops = append(hops, forVal)
		}
	}
	return hops
}

func orderedClientIPHeaders(netCfg config.Network) []string {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		lh := strings.ToLower(h)
		if seen[lh] {
			return
		}
		seen[lh] = true
		out = append(out, h)
	}
	if len(netCfg.ClientIPHeaders) > 0 {
		for _, h := range netCfg.ClientIPHeaders {
			add(h)
		}
	} else {
		if netCfg.ClientIPHeader != "" {
			add(netCfg.ClientIPHeader)
		}
		add("X-Forwarded-For")
	}
	if netCfg.SupportForwardedHeader {
		add("Forwarded")
	}
	return out
}

func isSingleValueEdgeHeader(hdr string) bool {
	switch strings.ToLower(strings.TrimSpace(hdr)) {
	case "cf-connecting-ip", "incap-client-ip", "true-client-ip", "cloudfront-viewer-address", "fastly-client-ip":
		return true
	}
	return false
}

func resolveCSVLinesWithPrefixes(lines []string, fallback string, fallbackAddr netip.Addr, trusted []netip.Prefix, stripPort bool) (string, netip.Addr) {
	for li := len(lines) - 1; li >= 0; li-- {
		rem := lines[li]
		for {
			var tok string
			comma := strings.LastIndexByte(rem, ',')
			if comma >= 0 {
				tok = rem[comma+1:]
				rem = rem[:comma]
			} else {
				tok = rem
			}
			ip, addr, ok := parseClientIPAddrToken(tok, stripPort)
			if !ok {
				// Fail closed on injected garbage rather than walking past it to a spoofed header.
				return fallback, fallbackAddr
			}
			if !addrInPrefixes(addr, trusted) {
				return ip, addr
			}
			if comma < 0 {
				break
			}
		}
	}
	return fallback, fallbackAddr
}

func resolveTokensWithPrefixes(tokens []string, fallback string, fallbackAddr netip.Addr, trusted []netip.Prefix, stripPort bool) (string, netip.Addr) {
	for i := len(tokens) - 1; i >= 0; i-- {
		ip, addr, ok := parseClientIPAddrToken(tokens[i], stripPort)
		if !ok {
			return fallback, fallbackAddr
		}
		if !addrInPrefixes(addr, trusted) {
			return ip, addr
		}
	}
	return fallback, fallbackAddr
}

func resolveClientIPFast(rn *runtimeNets, r *http.Request) (ip string, clientAddr netip.Addr, peerAddr netip.Addr, fromTrusted bool) {
	host := extractRemoteIP(r.RemoteAddr)
	if a, err := netip.ParseAddr(host); err == nil {
		peerAddr = a.Unmap()
	}
	if len(rn.trustedPfx) == 0 || !addrInPrefixes(peerAddr, rn.trustedPfx) {
		return host, peerAddr, peerAddr, false
	}
	fromTrusted = true
	for i := range rn.ipHeaders {
		spec := &rn.ipHeaders[i]
		if spec.isSingleEdge && len(rn.edgePfx) > 0 && !addrInPrefixes(peerAddr, rn.edgePfx) {
			continue
		}
		vals := r.Header[spec.canonKey]
		if len(vals) == 0 {
			continue
		}
		if spec.isForwarded {
			cIP, cAddr := resolveTokensWithPrefixes(extractForwardedForTokens(vals), host, peerAddr, rn.trustedPfx, true)
			return cIP, cAddr, peerAddr, true
		}
		cIP, cAddr := resolveCSVLinesWithPrefixes(vals, host, peerAddr, rn.trustedPfx, spec.stripPort)
		return cIP, cAddr, peerAddr, true
	}
	return host, peerAddr, peerAddr, true
}

func resolveTokensWithNets(tokens []string, fallback string, trusted []*net.IPNet, stripPort bool) string {
	for i := len(tokens) - 1; i >= 0; i-- {
		ip, ok := parseClientIPToken(tokens[i], stripPort)
		if !ok {
			// Fail closed on injected garbage rather than walking past it to a spoofed header.
			return fallback
		}
		if !inAny(ip, trusted) {
			return ip
		}
	}
	return fallback
}

func resolveClientIPWithNets(cfg *config.Config, r *http.Request, trusted, edgeProxies []*net.IPNet) string {
	host := extractRemoteIP(r.RemoteAddr)
	if len(trusted) == 0 || !inAny(host, trusted) {
		return host
	}
	for _, hdr := range orderedClientIPHeaders(cfg.Network) {
		if isSingleValueEdgeHeader(hdr) && len(edgeProxies) > 0 && !inAny(host, edgeProxies) {
			continue
		}
		vals := r.Header.Values(hdr)
		if len(vals) == 0 {
			continue
		}
		if strings.EqualFold(hdr, "Forwarded") {
			return resolveTokensWithNets(extractForwardedForTokens(vals), host, trusted, true)
		}
		var all []string
		for _, line := range vals {
			for _, part := range strings.Split(line, ",") {
				all = append(all, strings.TrimSpace(part))
			}
		}
		stripPort := cfg.Network.StripClientIPPort || strings.EqualFold(hdr, "CloudFront-Viewer-Address")
		return resolveTokensWithNets(all, host, trusted, stripPort)
	}
	return host
}

// ClientIP returns the verified client IP, supporting ordered ClientIPHeaders,
// legacy ClientIPHeader, X-Forwarded-For, RFC 7239 Forwarded, IP:port stripping,
// and EdgeProxyCIDRs anti-spoofing, failing closed on malformed entries.
func (g *Gateway) ClientIP(r *http.Request) string {
	ip, _, _, _ := resolveClientIPFast(g.runtimeNets(), r)
	return ip
}

func hasForwardedClientIPFast(r *http.Request, rn *runtimeNets) bool {
	hasNonEmpty := func(canonKey string) bool {
		for _, v := range r.Header[canonKey] {
			if strings.TrimSpace(v) != "" {
				return true
			}
		}
		return false
	}
	for i := range rn.ipHeaders {
		if hasNonEmpty(rn.ipHeaders[i].canonKey) {
			return true
		}
	}
	if !rn.hasXFFInIPHdrs && hasNonEmpty("X-Forwarded-For") {
		return true
	}
	if rn.cfg.Network.SupportForwardedHeader && hasNonEmpty("Forwarded") {
		return true
	}
	return false
}

func hasForwardedClientIP(r *http.Request, cfg *config.Config) bool {
	check := func(hdr string) bool {
		for _, v := range r.Header.Values(hdr) {
			if strings.TrimSpace(v) != "" {
				return true
			}
		}
		return false
	}
	for _, hdr := range orderedClientIPHeaders(cfg.Network) {
		if check(hdr) {
			return true
		}
	}
	if check("X-Forwarded-For") {
		return true
	}
	if cfg.Network.SupportForwardedHeader && check("Forwarded") {
		return true
	}
	return false
}

func matchesHealthcheckUA(r *http.Request, cfg *config.Config) bool {
	if len(cfg.Network.HealthcheckUserAgents) == 0 {
		return false
	}
	ua := strings.ToLower(r.UserAgent())
	if ua == "" {
		return false
	}
	for _, tok := range cfg.Network.HealthcheckUserAgents {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok != "" && strings.Contains(ua, tok) {
			return true
		}
	}
	return false
}

func isTrustedHealthcheckWithNets(cfg *config.Config, r *http.Request, trusted []*net.IPNet) bool {
	if !cfg.Network.BypassHealthchecks {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		return false
	}
	host := extractRemoteIP(r.RemoteAddr)
	if len(trusted) == 0 || !inAny(host, trusted) {
		return false
	}
	// Never bypass any request that carries a forwarded client-IP header (prevents external
	// attackers behind ALB/Cloudflare/F5/Imperva/Envoy from spoofing healthcheck User-Agents).
	if hasForwardedClientIP(r, cfg) {
		return false
	}
	return r.UserAgent() == "" || len(cfg.Network.HealthcheckUserAgents) == 0 || matchesHealthcheckUA(r, cfg)
}

func isTrustedHealthcheckFast(rn *runtimeNets, r *http.Request, fromTrusted bool) bool {
	if !rn.cfg.Network.BypassHealthchecks || !fromTrusted {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
		return false
	}
	if hasForwardedClientIPFast(r, rn) {
		return false
	}
	return len(r.Header["User-Agent"]) == 0 || r.UserAgent() == "" || len(rn.cfg.Network.HealthcheckUserAgents) == 0 || matchesHealthcheckUA(r, rn.cfg)
}

func (g *Gateway) isTrustedHealthcheck(r *http.Request) bool {
	rn := g.runtimeNets()
	_, _, _, fromTrusted := resolveClientIPFast(rn, r)
	return isTrustedHealthcheckFast(rn, r, fromTrusted)
}

func sanitizeForwardedPrefix(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/" || len(p) > 128 {
		return ""
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") {
		return ""
	}
	if strings.Contains(p, "..") {
		return ""
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '-' || c == '_' || c == '.' || c == '~'
		if !ok {
			return ""
		}
	}
	p = strings.TrimRight(p, "/")
	if p == "" || p == "/" {
		return ""
	}
	return p
}

func (g *Gateway) forwardedPrefix(r *http.Request) string {
	if r == nil {
		return ""
	}
	cfg := g.Config()
	hdr := strings.TrimSpace(cfg.Network.PrefixHeader)
	if hdr == "" || !g.fromTrusted(r) {
		return ""
	}
	return sanitizeForwardedPrefix(r.Header.Get(hdr))
}

func (g *Gateway) externalInternalPrefix(r *http.Request) string {
	return g.forwardedPrefix(r) + g.Config().InternalPrefix()
}

func hasPrefixPath(cpath, prefix string, ci bool) bool {
	if ci {
		return strings.HasPrefix(strings.ToLower(cpath), strings.ToLower(prefix))
	}
	return strings.HasPrefix(cpath, prefix)
}

func matchPrefixSegment(cpath, pre string, ci bool) bool {
	pre = strings.TrimRight(pre, "/")
	if pre == "" {
		return false
	}
	if ci {
		lc := strings.ToLower(cpath)
		lp := strings.ToLower(pre)
		return lc == lp || strings.HasPrefix(lc, lp+"/")
	}
	return cpath == pre || strings.HasPrefix(cpath, pre+"/")
}

func pathInList(list []string, cpath string, ci bool) bool {
	if len(list) == 0 {
		return false
	}
	cmp := cpath
	if ci {
		cmp = strings.ToLower(cpath)
	}
	cmpTrim := strings.TrimRight(cmp, "/")
	if cmpTrim == "" {
		cmpTrim = "/"
	}
	for _, item := range list {
		it := strings.TrimSpace(item)
		if it == "" {
			continue
		}
		if ci {
			it = strings.ToLower(it)
		}
		itTrim := strings.TrimRight(it, "/")
		if itTrim == "" {
			itTrim = "/"
		}
		if cmp == it || cmpTrim == itTrim {
			return true
		}
	}
	return false
}

func lookupPathPoints(m map[string]int, cpath string, ci bool) (int, bool) {
	if len(m) == 0 {
		return 0, false
	}
	if pts, ok := m[cpath]; ok {
		return pts, true
	}
	if !strings.HasSuffix(cpath, "/") {
		if pts, ok := m[cpath+"/"]; ok {
			return pts, true
		}
	}
	if !ci {
		return 0, false
	}
	lc := strings.ToLower(cpath)
	lcSlash := lc
	if !strings.HasSuffix(lcSlash, "/") {
		lcSlash += "/"
	}
	for k, v := range m {
		lk := strings.ToLower(k)
		if lk == lc || lk == lcSlash {
			return v, true
		}
	}
	return 0, false
}

func isTrapPathForConfig(cfg *config.Config, p string) bool {
	ci := cfg.Network.CaseInsensitivePath
	for _, pre := range cfg.Traps.Prefixes {
		if matchPrefixSegment(p, pre, ci) {
			return true
		}
	}
	return false
}

func (g *Gateway) isTrapPath(p string) bool {
	return isTrapPathForConfig(g.Config(), p)
}

func bypassForConfig(cfg *config.Config, cpath string) bool {
	ci := cfg.Network.CaseInsensitivePath
	for _, pre := range cfg.BypassPrefixes {
		preTrim := strings.TrimRight(pre, "/")
		if preTrim == "" {
			continue
		}
		if pathInList(cfg.Traps.ExcludeBypassPrefixes, preTrim, ci) {
			continue
		}
		if matchPrefixSegment(cpath, preTrim, ci) {
			return true
		}
	}
	return false
}

// bypass matches path segments strictly on canonical paths (P0-01 fix).
func (g *Gateway) bypass(cpath string) bool {
	return bypassForConfig(g.Config(), cpath)
}

func matchRouteRuleForConfig(cfg *config.Config, cpath, method string) *config.RouteRule {
	ci := cfg.Network.CaseInsensitivePath
	rules := cfg.RouteRules
	for i := range rules {
		rr := &rules[i]
		pre := strings.TrimRight(rr.Prefix, "/")
		if pre != "" && !matchPrefixSegment(cpath, pre, ci) {
			continue
		}
		if len(rr.Methods) > 0 {
			matched := false
			for _, m := range rr.Methods {
				if strings.EqualFold(m, method) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		return rr
	}
	return nil
}

func (g *Gateway) matchRouteRule(cpath, method string) *config.RouteRule {
	return matchRouteRuleForConfig(g.Config(), cpath, method)
}

func lookupPrebuiltPoints(trimmedMap, lowerMap map[string]int, cpath string, ci bool) (int, bool) {
	if len(trimmedMap) == 0 {
		return 0, false
	}
	if !ci {
		if pts, ok := trimmedMap[cpath]; ok {
			return pts, true
		}
		tk := strings.TrimRight(cpath, "/")
		if tk == "" {
			tk = "/"
		}
		if tk != cpath {
			if pts, ok := trimmedMap[tk]; ok {
				return pts, true
			}
		}
		return 0, false
	}
	lc := strings.ToLower(cpath)
	if pts, ok := lowerMap[lc]; ok {
		return pts, true
	}
	ltk := strings.TrimRight(lc, "/")
	if ltk == "" {
		ltk = "/"
	}
	if ltk != lc {
		if pts, ok := lowerMap[ltk]; ok {
			return pts, true
		}
	}
	return 0, false
}

func (g *Gateway) decoyPointsFast(rn *runtimeNets, cpath string) (int, bool) {
	cfg := rn.cfg
	ci := cfg.Network.CaseInsensitivePath
	if pathInList(cfg.Traps.ExcludeDecoyPaths, cpath, ci) {
		return 0, false
	}
	if pts, ok := lookupPrebuiltPoints(rn.extraTrim, rn.extraLower, cpath, ci); ok {
		if pts <= 0 {
			return 0, false
		}
		return pts, true
	}
	if pts, ok := lookupPrebuiltPoints(rn.decoyTrim, rn.decoyLower, cpath, ci); ok {
		if pts <= 0 {
			return 0, false
		}
		return pts, true
	}
	return sensitiveDotfilePoints(cpath)
}

func decoyPointsForConfig(cfg *config.Config, cpath string) (int, bool) {
	ci := cfg.Network.CaseInsensitivePath
	if pathInList(cfg.Traps.ExcludeDecoyPaths, cpath, ci) {
		return 0, false
	}
	if pts, ok := lookupPathPoints(cfg.Traps.ExtraDecoyPaths, cpath, ci); ok {
		if pts <= 0 {
			return 0, false
		}
		return pts, true
	}
	if pts, ok := lookupPathPoints(cfg.Traps.DecoyPaths, cpath, ci); ok {
		if pts <= 0 {
			return 0, false
		}
		return pts, true
	}
	return sensitiveDotfilePoints(cpath)
}

// decoyPoints checks exact DecoyPaths, ExtraDecoyPaths, ExcludeDecoyPaths, trailing-slash
// normalized paths, and unambiguously sensitive dotfile/VCS/backup families (F13, P1-5).
func (g *Gateway) decoyPoints(cpath string) (int, bool) {
	return g.decoyPointsFast(g.runtimeNets(), cpath)
}

func hasASCIIUpper(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

func sensitiveDotfilePoints(cpath string) (int, bool) {
	if len(cpath) < 4 {
		return 0, false
	}
	lc := cpath
	if hasASCIIUpper(cpath) {
		lc = strings.ToLower(cpath)
	}
	if lc[1] == '.' {
		switch lc {
		case "/.claude/.credentials.json", "/.claude/credentials.json", "/.claude/settings.json",
			"/.mcp.json", "/.cursor/mcp.json", "/.vscode/mcp.json":
			return 80, true
		}
		switch {
		case lc == "/.env" || strings.HasPrefix(lc, "/.env."):
			return 80, true
		case strings.HasPrefix(lc, "/.git/") || strings.HasPrefix(lc, "/.svn/") || strings.HasPrefix(lc, "/.hg/"):
			return 80, true
		case lc == "/.ds_store" || lc == "/.htaccess" || lc == "/.htpasswd":
			return 75, true
		}
	}
	last := lc[len(lc)-1]
	switch last {
	case 'l', 'z', '2', 'k', 'd', 'p', 'm':
		if strings.HasSuffix(lc, ".sql") || strings.HasSuffix(lc, ".sql.gz") || strings.HasSuffix(lc, ".sql.bz2") ||
			strings.HasSuffix(lc, ".tar.gz") || strings.HasSuffix(lc, ".bak") || strings.HasSuffix(lc, ".old") || strings.HasSuffix(lc, ".swp") {
			return 75, true
		}
		if lc == "/config/database.yml" || lc == "/docker-compose.yml" || lc == "/docker-compose.yaml" {
			return 75, true
		}
	}
	return 0, false
}

// fallback404Points scores built-in framework/admin/debug probes ONLY when the real upstream returned 404,
// so existing customer routes on /admin/login, /actuator/health, etc. are never hijacked (F06/F13).
func fallback404Points(cpath string) (int, bool) {
	lc := strings.ToLower(cpath)
	switch {
	case strings.HasPrefix(lc, "/api/v1/mirage/"),
		lc == "/api/v1/topology/graph",
		lc == "/api/v1/topology/redirect",
		lc == "/ops/topology":
		return 65, true
	case strings.HasPrefix(lc, "/actuator/"):
		return 65, true
	case lc == "/wp-login.php" || lc == "/xmlrpc.php":
		return 45, true
	case lc == "/phpmyadmin" || lc == "/phpmyadmin/" || lc == "/phpmyadmin/index.php" || lc == "/server-status":
		return 60, true
	case lc == "/debug/vars":
		return 55, true
	case lc == "/console":
		return 50, true
	case strings.HasPrefix(lc, "/storage/logs/") || strings.HasSuffix(lc, ".log"):
		return 65, true
	case lc == "/admin/login" || lc == "/administrator" || lc == "/administrator/" ||
		lc == "/server-info" || lc == "/elmah.axd" || lc == "/trace.axd" ||
		lc == "/phpinfo.php" || lc == "/info.php" || lc == "/test.php" || lc == "/web.config":
		return 60, true
	case lc == "/api/admin" || lc == "/api/debug" || lc == "/api/internal/orders" || lc == "/api/v1/orders":
		return 55, true
	}
	return 0, false
}

func fallback404PointsForConfig(cfg *config.Config, cpath string) (int, bool) {
	ci := cfg.Network.CaseInsensitivePath
	if pathInList(cfg.Traps.ExcludeDecoyPaths, cpath, ci) {
		return 0, false
	}
	if pts, ok := lookupPathPoints(cfg.Traps.ExtraDecoyPaths, cpath, ci); ok && pts <= 0 {
		return 0, false
	}
	if pts, ok := lookupPathPoints(cfg.Traps.DecoyPaths, cpath, ci); ok && pts <= 0 {
		return 0, false
	}
	if pts, ok := lookupPathPoints(cfg.Traps.Fallback404Paths, cpath, ci); ok {
		if pts <= 0 {
			return 0, false
		}
		return pts, true
	}
	return fallback404Points(cpath)
}

func (g *Gateway) fallback404Points(cpath string) (int, bool) {
	return fallback404PointsForConfig(g.Config(), cpath)
}

func isAdminBasePath(cfg *config.Config, cpath string) bool {
	ab := cfg.EffectiveAdminBase()
	if matchPrefixSegment(cpath, ab, cfg.Network.CaseInsensitivePath) {
		return true
	}
	return false
}

func baitFileContentType(cfg *config.Config, cpath string) (string, string, bool) {
	if ct, ok := baitFiles[cpath]; ok {
		return cpath, ct, true
	}
	if cfg != nil && cfg.Network.CaseInsensitivePath {
		lc := strings.ToLower(cpath)
		if ct, ok := baitFiles[lc]; ok {
			return lc, ct, true
		}
	}
	return "", "", false
}

// IsBypassOrAllowed reports whether r is exempt from deception due to license state,
// trusted healthchecks, bypass prefixes, static/dynamic IP allowlist, or per-route
// allow/monitor rules (used by F02 fast-path).
func (g *Gateway) IsBypassOrAllowed(r *http.Request) bool {
	if !g.isSiteEntitled() {
		return true
	}
	ip := g.ClientIP(r)
	cpath := CanonicalPath(r.URL.Path)
	if g.isTrustedHealthcheck(r) {
		return true
	}
	if g.bypass(cpath) || g.isAllowlisted(ip) {
		return true
	}
	if rule := g.matchRouteRule(cpath, r.Method); rule != nil && (rule.Action == "allow" || rule.Action == "monitor") {
		return true
	}
	// A2-P1-3 / A3-P2-1: Cryptographically verify SanctionedAudit (including AllowedCIDRs & RequireWebBotAuth)
	// and WebBotAuth before bypassing Sidecar F02 trapped-IP fast-path!
	d := g.Config().Detection
	wbaOK := false
	if d.WebBotAuth.Enabled && g.wba != nil && r.Header.Get("Signature-Input") != "" {
		if _, err := g.wba.Verify(r); err == nil {
			wbaOK = true
		}
	}
	if d.SanctionedAudit.Enabled {
		if rawAuditTok := strings.TrimSpace(r.Header.Get(d.SanctionedAudit.EffectiveHeaderName())); rawAuditTok != "" {
			if config.VerifySanctionedAuditToken(d.SanctionedAudit.HMACSecret, rawAuditTok, d.SanctionedAudit.MaxValidityHours, g.store.ClockNow()) {
				rn := g.runtimeNets()
				cidrConfigured := len(rn.sanctioned) > 0
				inCIDR := cidrConfigured && inAny(ip, rn.sanctioned)
				switch {
				case d.SanctionedAudit.RequireWebBotAuth && cidrConfigured:
					if wbaOK && inCIDR {
						return true
					}
				case d.SanctionedAudit.RequireWebBotAuth:
					if wbaOK {
						return true
					}
				default:
					if inCIDR {
						return true
					}
				}
			}
		}
	}
	if wbaOK && d.WebBotAuth.Policy != "observe" {
		return true
	}
	return false
}

// hasPathTraversalEscape reports whether the raw request path contained path-traversal
// escape sequences (.., %2e%2e, ..;) prior to canonicalization so monitor-only SafeRoutes
// cannot downgrade traversal exploits (such as WebLogic CVE-2020-14882) to log_only.
func hasPathTraversalEscape(r *http.Request) bool {
	if r == nil {
		return false
	}
	candidates := []string{r.URL.Path, r.URL.RawPath}
	if r.RequestURI != "" {
		rawPath, _, _ := strings.Cut(r.RequestURI, "?")
		candidates = append(candidates, rawPath)
	}
	for _, raw := range candidates {
		if raw == "" {
			continue
		}
		low := strings.ToLower(raw)
		if strings.Contains(low, "%2e%2e") || strings.Contains(low, "..;") {
			return true
		}
		norm := strings.ReplaceAll(detect.TolerantPathUnescape(raw), "\\", "/")
		for _, seg := range strings.Split(norm, "/") {
			if semi := strings.IndexByte(seg, ';'); semi >= 0 {
				seg = seg[:semi]
			}
			if seg == ".." {
				return true
			}
		}
	}
	return false
}

// ServeFallback404 handles safe Model 1 404 Discovery & Sensitive-Path Fallback (/v1/fallback404).
// It returns true if a synthetic discovery or decoy answer was written, or false if the connector
// should pass through the upstream's original 404 response.
func (g *Gateway) ServeFallback404(w http.ResponseWriter, r *http.Request) bool {
	cfg := g.Config()
	if g.QuietMode() || cfg.Scoring.Enforce == "log_only" {
		return false
	}
	if !g.isSiteEntitled() {
		return false
	}
	if g.isTrustedHealthcheck(r) {
		return false
	}
	ip := g.ClientIP(r)
	cpath := CanonicalPath(r.URL.Path)
	if g.bypass(cpath) || g.isAllowlisted(ip) {
		return false
	}
	// Do NOT let Action: "monitor" SafeRoutes suppress Fallback404Paths once upstream returned 404,
	// but keep AgentBait and 404 enumeration scoring suppressed on monitor-only routes (A3-P2-1).
	rule := g.matchRouteRule(cpath, r.Method)
	if rule != nil && rule.Action == "allow" {
		return false
	}
	routeMonitor := rule != nil && rule.Action == "monitor" && !hasPathTraversalEscape(r)
	sess := g.store.Get(ip, r.UserAgent())
	if g.verifiedBot(sess) || g.checkSanctionedForFallback(r, sess, ip, cpath) {
		return false
	}
	r = withSanctionedContext(r, false)
	if !routeMonitor && cfg.Deception.AgentBait {
		if bkey, ct, ok := baitFileContentType(cfg, cpath); ok && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) && g.shouldServeSyntheticAgentBait(r, sess, cfg, bkey) {
			g.sig(sess, "agent_discovery", 5, cpath, "asked for a file that AI agents read to find their way", true)
			ans := g.baitAnswer(r, bkey, ct, sess)
			g.applyDecoyHeaders(w.Header(), r, sess)
			for k, v := range ans.Headers {
				w.Header().Set(k, v)
			}
			if ans.Location != "" {
				w.Header().Set("Location", ans.Location)
				w.WriteHeader(ans.Status)
				g.store.AnnotateLastHop(sess, uint16(ans.Status), core.DispositionDecoyMaze, 0)
				return true
			}
			if ans.ContentType != "" {
				w.Header().Set("Content-Type", ans.ContentType)
			}
			if ans.Status == http.StatusNoContent || r.Method == http.MethodHead {
				w.WriteHeader(ans.Status)
				g.store.AnnotateLastHop(sess, uint16(ans.Status), core.DispositionDecoyMaze, 0)
				return true
			}
			g.writeMaybeGzip(w, r, ans.Status, ans.ContentType, ans.Body)
			g.store.AnnotateLastHop(sess, uint16(ans.Status), core.DispositionDecoyMaze, 0)
			return true
		}
		if _, _, allowPost, ok := decoy.IsAgentDiscoveryPath(cpath, cfg.Network.CaseInsensitivePath); ok && allowPost && g.shouldServeSyntheticAgentBait(r, sess, cfg, cpath) {
			g.sig(sess, "agent_discovery", 5, cpath, "probed OAuth2/OIDC token discovery endpoint", true)
			ans := g.baitAnswer(r, cpath, "application/json; charset=utf-8", sess)
			g.applyDecoyHeaders(w.Header(), r, sess)
			for k, v := range ans.Headers {
				w.Header().Set(k, v)
			}
			if ans.ContentType != "" {
				w.Header().Set("Content-Type", ans.ContentType)
			}
			if ans.Status == http.StatusNoContent || r.Method == http.MethodHead {
				w.WriteHeader(ans.Status)
				g.store.AnnotateLastHop(sess, uint16(ans.Status), core.DispositionDecoyMaze, 0)
				return true
			}
			g.writeMaybeGzip(w, r, ans.Status, ans.ContentType, ans.Body)
			g.store.AnnotateLastHop(sess, uint16(ans.Status), core.DispositionDecoyMaze, 0)
			return true
		}
	}
	pts, ok := g.decoyPoints(cpath)
	if !ok {
		pts, ok = g.fallback404Points(cpath)
	}
	if ok {
		_, passiveImg := g.classifyPassiveBrowserFraming(r, g.store.FPFamily(sess))
		if passiveImg && !routeMonitor {
			g.store.CountSafety("framing_blocked")
			g.sig(sess, "trap_link_shared", cfg.Scoring.ChallengeAt, cpath, "passive image subresource hit fallback decoy path", true)
			g.challenge(w, r, sess)
			return true
		}
		if !routeMonitor {
			g.sig(sess, "decoy_path", pts, cpath, "probed missing sensitive endpoint", false)
			g.store.RecordReconProbe(sess, cpath)
			effHost := g.effectiveReqHost(r)
			hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
			g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, true)
			g.store.ObserveHostProxyProbe(sess, effHost, cpath, true)
		}
		r.URL.Path = cpath
		reqBody := ""
		if m := getReqMeta(r); m != nil {
			reqBody = m.body
		}
		g.serveDecoyFast(w, r, sess, reqBody)
		return true
	}
	if !routeMonitor && cpath != "/robots.txt" && !isAsset(cpath) {
		g.observeHypothesisOutcome(sess, r, cpath, http.StatusNotFound, rule)
		burst, slow := g.store.NotFoundPath(sess, cpath)
		effHost := g.effectiveReqHost(r)
		hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
		g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, false)
		g.store.ObserveHostProxyProbe(sess, effHost, cpath, true)
		if burst {
			g.sig(sess, "not_found_burst", 30, cpath, fmt.Sprintf("%d missing paths within a minute: looks like path enumeration", cfg.Scoring.NotFoundBurst), false)
		}
		if slow {
			g.sig(sess, "slow_enum", 45, cpath, "sustained low-and-slow missing-path enumeration over 10m", false)
		}
	}
	return false
}

// ObserveUpstreamStatus records an upstream HTTP outcome status (2xx, 400, 401, 403, 404, 405, 415, 422)
// into HypothesisEngine for stateful API fuzzer cadence (Schemathesis/RESTler) and BOLA differential detection.
func (g *Gateway) ObserveUpstreamStatus(r *http.Request, statusCode int) {
	if r == nil || g.store == nil || g.QuietMode() || !g.isSiteEntitled() {
		return
	}
	switch {
	case statusCode >= 200 && statusCode < 300,
		statusCode == http.StatusBadRequest,
		statusCode == http.StatusUnauthorized,
		statusCode == http.StatusForbidden,
		statusCode == http.StatusNotFound,
		statusCode == http.StatusMethodNotAllowed,
		statusCode == http.StatusUnsupportedMediaType,
		statusCode == http.StatusUnprocessableEntity:
	default:
		return
	}
	rn := g.runtimeNets()
	ip, clientAddr, _, fromTrusted := resolveClientIPFast(rn, r)
	if isTrustedHealthcheckFast(rn, r, fromTrusted) {
		return
	}
	cpath := CanonicalPath(r.URL.Path)
	if bypassForConfig(rn.cfg, cpath) || addrInPrefixes(clientAddr, rn.allowedPfx) || g.store.IsDynamicAllowed(ip) {
		return
	}
	rule := matchRouteRuleForConfig(rn.cfg, cpath, r.Method)
	if rule != nil && (rule.Action == "allow" || rule.Action == "monitor") {
		return
	}
	if statusCode == http.StatusOK && (strings.HasSuffix(strings.ToLower(cpath), ".map") || isOpenAPISpecPath(cpath)) {
		sess := g.store.Get(ip, r.UserAgent())
		if !g.verifiedBot(sess) && !g.checkSanctionedForFallback(r, sess, ip, cpath) {
			g.store.RecordSpecFetch(sess)
		}
	}
	if isAsset(cpath) {
		return
	}
	sess := g.store.Get(ip, r.UserAgent())
	if g.verifiedBot(sess) || g.checkSanctionedForFallback(r, sess, ip, cpath) {
		return
	}
	g.observeHypothesisOutcome(sess, r, cpath, statusCode, rule)
	if statusCode == http.StatusNotFound || statusCode == http.StatusForbidden {
		effHost := g.effectiveReqHost(r)
		hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
		g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, false)
		g.store.ObserveHostProxyProbe(sess, effHost, cpath, true)
	}
	g.store.AnnotateLastHop(sess, uint16(statusCode), core.DispositionOriginPass, 0)
}

// isAllowlisted checks both static AllowCIDRs and SOC dynamic TTL allowlist.
func (g *Gateway) isAllowlisted(ip string) bool {
	rn := g.runtimeNets()
	return ipInPrefixesStr(ip, rn.allowedPfx) || g.store.IsDynamicAllowed(ip)
}

func (g *Gateway) isAllowlistedAddr(ip string, addr netip.Addr, rn *runtimeNets) bool {
	return addrInPrefixes(addr, rn.allowedPfx) || g.store.IsDynamicAllowed(ip)
}

func isMultipartFormData(r *http.Request) bool {
	if r == nil || r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return false
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "multipart/form-data")
}

func skipBodyInspect(r *http.Request) bool {
	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	if r.ContentLength > 2<<20 {
		return true
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "multipart/form-data") ||
		strings.HasPrefix(ct, "application/octet-stream") ||
		strings.HasPrefix(ct, "application/grpc")
}

func readInspectPrefix(w http.ResponseWriter, r *http.Request) string {
	if w != nil {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(3 * time.Second))
	}
	buf, _ := io.ReadAll(io.LimitReader(r.Body, maxInspectBody))
	if w != nil {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Time{})
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(buf), r.Body), r.Body}
	return string(buf)
}

// DecisionResult summarizes an inspection pass for Model 1 (Add-on Sidecar) and Model 2 (Gateway).
type DecisionResult struct {
	Action     string // "allow", "challenge", "deceive", "internal", "reject"
	Level      core.Level
	Session    *core.Session
	IP         string
	CanonPath  string
	Mapped     string
	IsTrap     bool
	IsDecoy    bool
	IsSharedIP bool
	Sanctioned bool
	RejectCode int
	Body       string
}

func stripDefaultPort(hostPort, scheme string) string {
	h, p, err := net.SplitHostPort(hostPort)
	if err != nil {
		return strings.ToLower(hostPort)
	}
	if (strings.EqualFold(scheme, "http") && p == "80") || (strings.EqualFold(scheme, "https") && p == "443") {
		return strings.ToLower(h)
	}
	return strings.ToLower(net.JoinHostPort(h, p))
}

func isDisallowedProxyRequest(r *http.Request) (int, string) {
	if strings.EqualFold(r.Method, http.MethodConnect) || strings.EqualFold(r.Method, http.MethodTrace) {
		return http.StatusMethodNotAllowed, "Method Not Allowed"
	}
	if r.URL != nil && (r.URL.IsAbs() || r.URL.Host != "") {
		// On a wire HTTP server, RFC 9112 absolute-form request-targets indicate forward-proxy probing.
		// Keep in-memory httptest.NewRequest(method, "http://host/path", nil) callers working unless Host mismatches.
		if r.Context().Value(http.ServerContextKey) != nil {
			return http.StatusBadRequest, "Misdirected Request"
		}
		if r.Host == "" {
			return http.StatusBadRequest, "Bad Request"
		}
		if stripDefaultPort(r.URL.Host, r.URL.Scheme) != stripDefaultPort(r.Host, r.URL.Scheme) {
			return http.StatusBadRequest, "Misdirected Request"
		}
	}
	return 0, ""
}

// InspectRequest runs full transport-agnostic Mazetrix evaluation for Model 1 (Sidecar) and Model 2 (Gateway).
func (g *Gateway) InspectRequest(w http.ResponseWriter, r *http.Request) DecisionResult {
	start := time.Now()
	res := g.inspectRequest(w, r)
	if g.store != nil {
		g.store.ObserveInspectLatency(time.Since(start))
	}
	return res
}

func (g *Gateway) inspectRequest(w http.ResponseWriter, r *http.Request) DecisionResult {
	rn := g.runtimeNets()
	cfg := rn.cfg
	ip, clientAddr, _, fromTrusted := resolveClientIPFast(rn, r)
	sharedIP := (len(rn.sharedPfx) > 0 && addrInPrefixes(clientAddr, rn.sharedPfx)) || (g.store != nil && g.store.IsDynamicSharedIP(ip))
	cpath := CanonicalPath(r.URL.Path)

	if code, _ := isDisallowedProxyRequest(r); code != 0 {
		return DecisionResult{Action: "reject", RejectCode: code, Level: core.Observe, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP}
	}

	// SAFETY INVARIANT (Graceful Site-Scoped Fail-Open on License Expiry / Unlicensed Site):
	// Evaluated strictly against operator-declared site scope (NEVER attacker-controlled r.Host / SNI — GAP-A0).
	if !g.isSiteEntitled() {
		return DecisionResult{Action: "allow", Level: core.Observe, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP}
	}

	if isTrustedHealthcheckFast(rn, r, fromTrusted) {
		return DecisionResult{Action: "allow", Level: core.Observe, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP}
	}
	if bypassForConfig(cfg, cpath) {
		if g.store != nil {
			g.store.CountSafety("safe_route")
		}
		return DecisionResult{Action: "allow", Level: core.Observe, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP}
	}
	if g.isAllowlistedAddr(ip, clientAddr, rn) {
		return DecisionResult{Action: "allow", Level: core.Observe, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP}
	}
	hosts := g.getHosts()
	if cfg.Deception.UnknownHost == "reject_421" && !g.QuietMode() && cfg.Scoring.Enforce != "log_only" && len(hosts) > 0 && !hostMatchesConfigured(g.effectiveReqHost(r), hosts) {
		return DecisionResult{Action: "reject", RejectCode: http.StatusMisdirectedRequest, Level: core.Observe, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP}
	}
	rule := matchRouteRuleForConfig(cfg, cpath, r.Method)
	if rule != nil && rule.Action == "allow" {
		if g.store != nil {
			g.store.CountSafety("safe_route")
		}
		return DecisionResult{Action: "allow", Level: core.Observe, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP}
	}

	enforce := cfg.Scoring.Enforce
	routeMonitor := false
	if rule != nil {
		switch rule.Action {
		case "monitor":
			if !hasPathTraversalEscape(r) {
				enforce = "log_only"
				routeMonitor = true
				if g.store != nil {
					g.store.CountSafety("safe_route")
				}
			}
		case "strict":
			enforce = "full"
		}
	}

	sess := g.store.Get(ip, r.UserAgent())
	if cfg.Deception.UnknownHost == "first_site" {
		g.recordUnknownHostIfNeeded(sess, r, cpath)
	}
	sanctioned, allowImmediate := g.identifyFast(sess, r, ip, clientAddr, fromTrusted, rn, cpath, routeMonitor)
	if allowImmediate {
		return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Sanctioned: sanctioned}
	}
	// FP-3: Re-check dynamic shared IP promotion in case SetFingerprint promoted ip during identifyFast!
	if !sharedIP && g.store != nil && g.store.IsDynamicSharedIP(ip) {
		sharedIP = true
	}
	webhookSigned := hasValidWebhookSignature(r)
	if webhookSigned && g.store != nil {
		g.store.CountSafety("signed_webhook")
	}
	assetPath := isAsset(cpath)

	// P0-07 fix: enforce bounded read deadline on body inspection to prevent Slow-POST FD exhaustion.
	// Keep body == "" for multipart/octet-stream/grpc in generic SQLi/XSS regexes (0.00% binary upload FPR),
	// while reading up to 64 KiB for multipart/form-data solely into InspectAgentic (GraphQL operations).
	var body, multipartAgenticBody string
	if !skipBodyInspect(r) {
		body = readInspectPrefix(w, r)
	} else if isMultipartFormData(r) {
		multipartAgenticBody = readInspectPrefix(w, r)
	}

	// Internal verification / sensor / PoW challenge endpoints (customizable prefix):
	// dispatch BEFORE behavioral/header scoring so solving PoW or posting /__mt/s never accrues no_accept/rate penalties!
	pre := cfg.InternalPrefix()
	if hasPrefixPath(cpath, pre+"/", cfg.Network.CaseInsensitivePath) {
		return DecisionResult{Action: "internal", Session: sess, IP: ip, CanonPath: cpath, Body: body, Sanctioned: sanctioned}
	}

	var decoyPts int
	var hasDecoyPts, trapPathMatch, isEstReq bool
	var specCanaryTag string
	var hasSpecCanary bool
	if !assetPath {
		decoyPts, hasDecoyPts = g.decoyPointsFast(rn, cpath)
		trapPathMatch = isTrapPathForConfig(cfg, cpath)
		specCanaryTag, hasSpecCanary = matchSpecCanaryTag(cpath)
		estHost := r.Host
		if cfg.Deception.Estate.WildcardDomain != "" {
			estHost = g.effectiveReqHost(r)
		}
		isEstReq = estate.IsEstateRequest(cfg, estHost, cpath)
	}

	var batchRes core.CollectBatchResult
	hasBatchLevel := false
	if rule == nil || !rule.SkipDetect {
		batchRes = g.collectFastWithAgenticBody(sess, r, cpath, body, multipartAgenticBody, rule, sharedIP, assetPath, hasDecoyPts || trapPathMatch || hasSpecCanary || isEstReq)
		hasBatchLevel = true
	} else if assetPath && !strings.HasSuffix(strings.ToLower(cpath), ".map") {
		g.store.Behavior(sess, false, true)
	}

	fpFam := ""
	if hasBatchLevel {
		fpFam = batchRes.FPFamily
	} else {
		fpFam = g.store.FPFamily(sess)
	}
	_, passiveImg := g.classifyPassiveBrowserFraming(r, fpFam)

	// W11: Deterministic per-client OpenAPI HMAC spec canary (/api/v1/_diag_<8hex>) -> +75 spec_canary_hit!
	if hasSpecCanary && !sanctioned && !g.verifiedBot(sess) {
		if origSID, matched := g.verifySpecCanary(sess, specCanaryTag); matched {
			tenant := cfg.SiteName
			if tenant == "" {
				tenant = "default"
			}
			if passiveImg {
				g.store.CountSafety("framing_blocked")
				if origSID != "" && origSID != sess.ID {
					g.store.LinkActorSoft(tenant, "speccanary:"+strings.ToLower(specCanaryTag), sess, g.store.ByID(origSID), cpath, "passive image subresource hit OpenAPI spec canary")
				}
				g.sig(sess, "trap_link_shared", cfg.Scoring.ChallengeAt, cpath, "passive image subresource hit OpenAPI spec canary", true)
				if enforce == "log_only" {
					return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
				}
				return DecisionResult{Action: "challenge", Level: core.Challenge, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
			}
			if !routeMonitor {
				if origSID != "" && origSID != sess.ID {
					g.store.LinkActorHard(tenant, "speccanary:"+strings.ToLower(specCanaryTag), sess, g.store.ByID(origSID), cpath, "cross-IP OpenAPI spec canary replay")
				}
				g.sig(sess, "spec_canary_hit", 75, cpath, "probed per-client HMAC canary endpoint from synthetic OpenAPI specification", false)
				effHost := g.effectiveReqHost(r)
				hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
				g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, true)
			} else {
				g.sigOpt(sess, "spec_canary_hit", 75, cpath, "probed per-client HMAC canary endpoint from synthetic OpenAPI specification", false, true)
			}
			if enforce == "log_only" {
				return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsDecoy: true, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
			}
			return DecisionResult{Action: "deceive", Level: core.Deceive, Session: sess, IP: ip, CanonPath: cpath, IsDecoy: true, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
		}
	}

	// Daily rotating trap prefix.
	if mapped, ok := g.mapDaily(cpath); ok {
		if sanctioned || g.verifiedBot(sess) {
			return DecisionResult{Action: "not_found", Session: sess, IP: ip, CanonPath: cpath, Sanctioned: sanctioned}
		}
		if passiveImg {
			g.store.CountSafety("framing_blocked")
			g.sig(sess, "trap_link_shared", cfg.Scoring.ChallengeAt, cpath, "passive image subresource hit rotating trap prefix", true)
			if enforce == "log_only" {
				return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
			}
			return DecisionResult{Action: "challenge", Level: core.Challenge, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
		}
		g.store.Once(sess, "trap_link", cfg.Scoring.DeceiveAt+10, cpath, "followed a link no person can see")
		effHost := g.effectiveReqHost(r)
		hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
		g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, true)
		if enforce == "log_only" {
			return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, Body: body, Sanctioned: sanctioned}
		}
		return DecisionResult{Action: "deceive", Level: core.Deceive, Session: sess, IP: ip, CanonPath: cpath, Mapped: mapped, IsTrap: true, Body: body, Sanctioned: sanctioned}
	}

	// Static maze trap prefixes.
	if trapPathMatch {
		if sanctioned || g.verifiedBot(sess) {
			return DecisionResult{Action: "not_found", Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Sanctioned: sanctioned}
		}
		if passiveImg || (sharedIP && g.store.Level(sess) == core.Observe && !g.store.HasTag(sess, "ai_agent") && !g.store.HasTag(sess, "automation")) {
			if passiveImg {
				g.store.CountSafety("framing_blocked")
			}
			// AP-05 / AB-2: Shared CGNAT/NAT or passive <img> subresource click triggers Challenge (not instant hard Deceive).
			g.sig(sess, "trap_link_shared", cfg.Scoring.ChallengeAt, cpath, "shared-IP or passive image subresource accessed static trap prefix", true)
			if enforce == "log_only" {
				return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
			}
			return DecisionResult{Action: "challenge", Level: core.Challenge, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
		}
		g.store.Once(sess, "trap_link", cfg.Scoring.DeceiveAt+10, cpath, "followed a link no person can see")
		effHost := g.effectiveReqHost(r)
		hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
		g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, true)
		if enforce == "log_only" {
			return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
		}
		return DecisionResult{Action: "deceive", Level: core.Deceive, Session: sess, IP: ip, CanonPath: cpath, IsTrap: true, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
	}

	// Virtual Corporate Estate (Zero-DNS PathPrefix /_gw/* or WildcardDomain *.domain).
	if isEstReq {
		if sanctioned || g.verifiedBot(sess) {
			return DecisionResult{Action: "not_found", Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Sanctioned: sanctioned}
		}
		hasEstAuth := firstHdrString(r.Header, "Authorization") != "" ||
			firstHdrString(r.Header, "X-Api-Key") != "" ||
			firstHdrString(r.Header, "X-Vault-Token") != "" ||
			firstHdrString(r.Header, "X-Consul-Token") != ""
		if !hasEstAuth && (passiveImg || (sharedIP && g.store.Level(sess) == core.Observe && !g.store.HasTag(sess, "ai_agent") && !g.store.HasTag(sess, "automation"))) {
			if passiveImg {
				g.store.CountSafety("framing_blocked")
			}
			g.sig(sess, "trap_link_shared", cfg.Scoring.ChallengeAt, cpath, "shared-IP or passive image subresource accessed virtual estate route", true)
			if enforce == "log_only" {
				return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
			}
			return DecisionResult{Action: "challenge", Level: core.Challenge, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
		}
		g.store.Once(sess, "estate_pivot", cfg.Scoring.DeceiveAt+10, cpath, "entered virtual corporate estate service")
		effHost := g.effectiveReqHost(r)
		hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
		g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, true)
		if enforce == "log_only" {
			return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsDecoy: true, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
		}
		return DecisionResult{Action: "deceive", Level: core.Deceive, Session: sess, IP: ip, CanonPath: cpath, IsDecoy: true, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
	}

	// AP-12 & P0-04 fix: In fallback_404 mode, skip pre-scoring decoy_path BEFORE upstream responds
	// and fall through to session-level enforcement so active exploits (e.g. WebLogic XMLDecoder on
	// /wls-wsat/CoordinatorPortType) and already-trapped sessions are NEVER allowed through to upstream.
	if cfg.Deception.DecoyMode != "fallback_404" && !sanctioned && !assetPath {
		if hasDecoyPts {
			if passiveImg || (sharedIP && g.store.Level(sess) == core.Observe && !g.store.HasTag(sess, "ai_agent") && !g.store.HasTag(sess, "automation")) {
				if passiveImg {
					g.store.CountSafety("framing_blocked")
				}
				g.sig(sess, "trap_link_shared", cfg.Scoring.ChallengeAt, cpath, "shared-IP or passive image subresource accessed static decoy path", true)
				if enforce == "log_only" {
					return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
				}
				return DecisionResult{Action: "challenge", Level: core.Challenge, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
			}
			g.store.Signal(sess, "decoy_path", decoyPts, cpath, "asked for a path that only exists as bait")
			g.store.RecordReconProbe(sess, cpath)
			effHost := g.effectiveReqHost(r)
			hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
			g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, true)
			g.store.ObserveHostProxyProbe(sess, effHost, cpath, true)
			if enforce == "log_only" {
				return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsDecoy: true, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
			}
			return DecisionResult{Action: "deceive", Level: core.Deceive, Session: sess, IP: ip, CanonPath: cpath, IsDecoy: true, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
		}
	}

	if !assetPath && isAdminBasePath(cfg, cpath) && !sanctioned {
		if passiveImg || (sharedIP && g.store.Level(sess) == core.Observe && !g.store.HasTag(sess, "ai_agent") && !g.store.HasTag(sess, "automation")) {
			if passiveImg {
				g.store.CountSafety("framing_blocked")
			}
			g.sig(sess, "trap_link_shared", cfg.Scoring.ChallengeAt, cpath, "shared-IP or passive image subresource accessed static decoy console", true)
			if enforce == "log_only" {
				return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
			}
			return DecisionResult{Action: "challenge", Level: core.Challenge, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
		}
		g.store.Signal(sess, "decoy_path", 60, cpath, "asked for the fake console")
		effHost := g.effectiveReqHost(r)
		hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
		g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, true)
		g.store.ObserveHostProxyProbe(sess, effHost, cpath, true)
		if enforce == "log_only" {
			return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsDecoy: true, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
		}
		return DecisionResult{Action: "deceive", Level: core.Deceive, Session: sess, IP: ip, CanonPath: cpath, IsDecoy: true, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
	}

	var lvl core.Level
	if hasBatchLevel {
		lvl = batchRes.Level
	} else {
		lvl = g.store.Level(sess)
	}
	switch enforce {
	case "log_only":
		lvl = core.Observe
	case "challenge_only":
		if lvl == core.Deceive {
			lvl = core.Challenge
		}
	}
	switch lvl {
	case core.Deceive:
		return DecisionResult{Action: "deceive", Level: core.Deceive, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
	case core.Challenge:
		if g.hasClearance(r, sess, fpFam) {
			return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
		}
		return DecisionResult{Action: "challenge", Level: core.Challenge, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
	default:
		if !assetPath && g.store != nil && (isBrowserFPFamily(fpFam) || g.store.AssetsFast(sess) >= 2) {
			g.store.CountSafety("healthy_browser")
		}
		return DecisionResult{Action: "allow", Level: core.Observe, Session: sess, IP: ip, CanonPath: cpath, IsSharedIP: sharedIP, Body: body, Sanctioned: sanctioned}
	}
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if code, msg := isDisallowedProxyRequest(r); code != 0 {
		w.Header().Set("Connection", "close")
		http.Error(w, msg, code)
		return
	}
	cfg := g.Config()
	dec := g.InspectRequest(w, r)
	r = r.WithContext(context.WithValue(r.Context(), reqMetaKey{}, &reqMeta{
		ip:            dec.IP,
		body:          dec.Body,
		clientGzip:    acceptsGzip(r),
		sanctioned:    dec.Sanctioned,
		hasSanctioned: true,
		sess:          dec.Session,
	}))

	switch dec.Action {
	case "reject":
		code := dec.RejectCode
		if code == 0 {
			code = http.StatusMethodNotAllowed
		}
		if code == http.StatusMisdirectedRequest {
			w.Header().Set("Cache-Control", "no-store")
		} else {
			w.Header().Set("Connection", "close")
		}
		http.Error(w, http.StatusText(code), code)
		return
	case "not_found":
		g.serveUpstream404(w, r, dec.Session)
		return
	case "internal":
		g.handleInternal(w, r, dec.Session, dec.CanonPath, dec.Body)
		return
	case "deceive":
		if dec.Mapped != "" {
			r.URL.Path = dec.Mapped
		} else {
			r.URL.Path = dec.CanonPath
		}
		g.serveDecoy(w, r, dec.Session, dec.Body)
		return
	case "challenge":
		if cfg.PoW.Enabled && wantsHTML(r) {
			g.challenge(w, r, dec.Session)
			return
		}
		if cfg.Deception.ChallengeStatus == "429" || cfg.PoW.Enabled {
			g.slowDown(w, r, dec.Session)
			return
		}
		g.forward(w, r)
		return
	default:
		g.forward(w, r)
	}
}

// ServeAction handles internal/challenge/deceive responses directly for Model 1 Sidecar connectors.
func (g *Gateway) ServeAction(w http.ResponseWriter, r *http.Request, dec DecisionResult, sidecarMode bool) {
	cfg := g.Config()
	if dec.Session != nil {
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, dec.Session))
	}
	r = withSanctionedContext(r, dec.Sanctioned)
	switch dec.Action {
	case "reject":
		code := dec.RejectCode
		if code == 0 {
			code = http.StatusMethodNotAllowed
		}
		if code == http.StatusMisdirectedRequest {
			w.Header().Set("Cache-Control", "no-store")
		} else {
			w.Header().Set("Connection", "close")
		}
		http.Error(w, http.StatusText(code), code)
	case "not_found":
		g.serveUpstream404(w, r, dec.Session)
	case "internal":
		g.handleInternal(w, r, dec.Session, dec.CanonPath, dec.Body)
	case "challenge":
		if cfg.PoW.Enabled && wantsHTML(r) {
			g.challenge(w, r, dec.Session)
			return
		}
		g.slowDown(w, r, dec.Session)
	case "deceive":
		if g.shouldCoolDown(dec.Session, cfg) {
			g.serveCoolDown(w, r, dec.Session, cfg)
			return
		}
		if sidecarMode {
			// Operator 1-click Deep Tarpit in Sidecar mode: enforce async_backoff 429 Retry-After
			// so customer Nginx/IIS/Envoy workers are NEVER stalled!
			if g.store != nil && dec.Session != nil && g.store.TacticalMode(dec.Session) == core.TacticalDeepTarpit {
				retry := 45
				w.Header().Set("Retry-After", strconv.Itoa(retry))
				setNoStoreHeaders(w.Header(), r, cfg)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				fmt.Fprintf(w, `{"error":"rate_limited","retry_after":%d}`+"\n", retry)
				g.store.DecoyHop(dec.Session, r.Method, dec.CanonPath, extractLocalRefererPath(r), "sidecar_backoff_429", 48, 0, 0)
				g.store.AnnotateLastHop(dec.Session, http.StatusTooManyRequests, core.DispositionHeartbeatTarpit, 0)
				return
			}
			// Model 1 Add-on anti-worker-drain safeguard:
			// Never hold customer Nginx/IIS/Apache workers for 20-900s!
			switch cfg.Sidecar.BackoffMode {
			case "soft_redirect":
				if cfg.Sidecar.DecoyRedirectURL != "" {
					http.Redirect(w, r, strings.TrimRight(cfg.Sidecar.DecoyRedirectURL, "/")+dec.CanonPath, http.StatusTemporaryRedirect)
					return
				}
			case "capped_tarpit":
				hold := cfg.Sidecar.MaxCappedHoldSec
				if hold <= 0 {
					hold = 2
				}
				if hold > 5 {
					hold = 5
				}
				tm := time.NewTimer(time.Duration(hold) * time.Second)
				select {
				case <-r.Context().Done():
					tm.Stop()
					return
				case <-tm.C:
				}
			case "async_backoff":
				cooldown := 20 + int(g.tok.Derive("sb", dec.Session.ID)[0])%25
				if retry, serveNow := g.store.NextSidecarBackoff(dec.Session, cooldown); !serveNow {
					w.Header().Set("Retry-After", strconv.Itoa(retry))
					setNoStoreHeaders(w.Header(), r, cfg)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusTooManyRequests)
					fmt.Fprintf(w, `{"error":"rate_limited","retry_after":%d}`+"\n", retry)
					g.store.Decoy(dec.Session, 48, 0, 0)
					g.store.AnnotateLastHop(dec.Session, http.StatusTooManyRequests, core.DispositionHeartbeatTarpit, 0)
					return
				}
			}
			// Serve decoy body immediately without tarpit drip (zero worker starvation).
			if dec.Mapped != "" {
				r.URL.Path = dec.Mapped
			} else {
				r.URL.Path = dec.CanonPath
			}
			g.serveDecoyFast(w, r, dec.Session, dec.Body)
			return
		}
		if dec.Mapped != "" {
			r.URL.Path = dec.Mapped
		} else {
			r.URL.Path = dec.CanonPath
		}
		g.serveDecoy(w, r, dec.Session, dec.Body)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func (g *Gateway) handleInternal(w http.ResponseWriter, r *http.Request, sess *core.Session, cpath, body string) {
	cfg := g.Config()
	pre := cfg.InternalPrefix()
	rawSub := cpath
	if len(cpath) >= len(pre) && hasPrefixPath(cpath, pre, cfg.Network.CaseInsensitivePath) {
		rawSub = cpath[len(pre):]
	}
	sub := rawSub
	if cfg.Network.CaseInsensitivePath {
		sub = strings.ToLower(rawSub)
	}
	switch sub {
	case "/challenge":
		g.renderChallengeHTML(w, r, sess)
	case "/pow":
		g.powVerify(w, r, sess, body)
	case "/pow.js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Write(pow.ClientJS())
	case "/pow-worker.js", "/pow.worker.js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Write(pow.WorkerJS())
	case "/verify":
		g.escapePage(w, r, sess)
	case "/escape":
		g.escapeVerify(w, r, sess, body)
	case "/s.js":
		// P0-08 & P1 fix: strictly gate sensor script behind SensorJS == true (no 0-point leak!).
		if !cfg.Detection.SensorJS {
			g.serveUpstream404(w, r, sess)
			return
		}
		g.sensorScript(w, r, sess)
	case "/s":
		if !cfg.Detection.SensorJS {
			g.serveUpstream404(w, r, sess)
			return
		}
		g.sensorReport(w, r, sess, body)
	default:
		if strings.HasPrefix(sub, "/b/") {
			if g.handleBaitBeacon(w, cpath, rawSub, sess) {
				return
			}
		}
		g.serveUpstream404(w, r, sess)
	}
}

func (g *Gateway) slowDown(w http.ResponseWriter, r *http.Request, sess *core.Session) {
	cfg := g.Config()
	g.store.Count("challenged")
	if g.store.ChallengeShown(sess) == 8 {
		g.store.Signal(sess, "challenge_ignored", 15, r.URL.Path, "asked eight times to slow down or prove it is a browser")
	}
	setNoStoreHeaders(w.Header(), r, cfg)
	w.Header().Set("Retry-After", "30")
	w.Header().Set("Content-Type", "application/json")
	chalURL := g.externalInternalPrefix(r) + "/challenge"
	w.Header().Set("X-Mazetrix-Challenge-URL", chalURL)
	w.Header().Set("Access-Control-Expose-Headers", "X-Mazetrix-Challenge-URL")
	if cfg.PoW.Enabled {
		status := cfg.EffectivePoWChallengeStatus()
		w.WriteHeader(status)
		io.WriteString(w, `{"error":"verification_required"}`+"\n")
		disp := core.DispositionChallengePoW
		if status == http.StatusTooManyRequests {
			disp = core.DispositionChallenge429
		}
		g.store.RecordChallengeHop(sess, r.Method, CanonicalPath(r.URL.Path), uint16(status), disp)
		return
	}
	w.WriteHeader(http.StatusTooManyRequests)
	io.WriteString(w, `{"error":"rate_limited","retry_after":30}`+"\n")
	g.store.RecordChallengeHop(sess, r.Method, CanonicalPath(r.URL.Path), http.StatusTooManyRequests, core.DispositionChallenge429)
}

func (g *Gateway) forward(w http.ResponseWriter, r *http.Request) {
	g.store.Count("proxied")
	g.proxy.ServeHTTP(w, r)
}

func isAsset(p string) bool {
	i := strings.LastIndex(p, ".")
	if i < 0 {
		return false
	}
	_, ok := staticTypes[strings.ToLower(p[i:])]
	return ok
}

var jsonPassRE = regexp.MustCompile(`"(?:password|passwd|pass|pwd)"\s*:\s*"([^"]{1,200})"`)

func passwordIn(r *http.Request, body string) string {
	return passwordInWithExtra(r, body, nil)
}

func passwordInWithExtra(r *http.Request, body string, extraFields []string) string {
	if r.Method != http.MethodPost || body == "" {
		return ""
	}
	if strings.Contains(r.Header.Get("Content-Type"), "json") {
		if m := jsonPassRE.FindStringSubmatch(body); m != nil {
			return m[1]
		}
		if len(extraFields) > 0 {
			var obj map[string]any
			if json.Unmarshal([]byte(body), &obj) == nil {
				for _, k := range extraFields {
					if k == "" {
						continue
					}
					if v, ok := obj[k].(string); ok && v != "" {
						return v
					}
				}
			}
		}
		return ""
	}
	form, err := url.ParseQuery(body)
	if err != nil {
		return ""
	}
	for _, k := range []string{"password", "passwd", "pass", "pwd", "pma_password"} {
		if v := form.Get(k); v != "" {
			return v
		}
	}
	for _, k := range extraFields {
		if k != "" {
			if v := form.Get(k); v != "" {
				return v
			}
		}
	}
	return ""
}

func inspectOptionsForRule(rule *config.RouteRule) detect.InspectOptions {
	if rule == nil {
		return detect.InspectOptions{}
	}
	opts := detect.InspectOptions{
		SkipBodyInspect: rule.SkipBodyInspect,
	}
	if len(rule.SkipPayloadClasses) > 0 {
		opts.SkipPayloadClasses = make(map[string]bool, len(rule.SkipPayloadClasses))
		for _, c := range rule.SkipPayloadClasses {
			if c = strings.ToLower(strings.TrimSpace(c)); c != "" {
				opts.SkipPayloadClasses[c] = true
			}
		}
	}
	return opts
}

func firstHdrString(h http.Header, canonical string) string {
	if vals := h[canonical]; len(vals) > 0 {
		return vals[0]
	}
	return ""
}

func (g *Gateway) transportTierFor(r *http.Request) uint8 {
	h, ok := g.hello(r)
	if !ok {
		return 0
	}
	switch h.Family {
	case fingerprint.FamGrease, fingerprint.FamFirefox, fingerprint.FamBrowser:
		return core.TransportTierBrowser
	case fingerprint.FamLibrary, fingerprint.FamAutomation:
		return core.TransportTierNonBrowser
	default:
		return 0
	}
}

func classifyKillChainStage(method, cpath string, shape detect.RouteShape) uint8 {
	switch {
	case strings.HasPrefix(cpath, "/.well-known/") || cpath == "/robots.txt" || cpath == "/llms.txt" ||
		cpath == "/llms-full.txt" || cpath == "/openapi.json" || cpath == "/.env" ||
		strings.HasPrefix(cpath, "/.env.") || strings.HasPrefix(cpath, "/.git/"):
		return core.StageDiscovery
	case cpath == "/graphql" || cpath == "/api/graphql" || cpath == "/v1/graphql" ||
		cpath == "/mcp" || cpath == "/mcp/sse" || strings.HasPrefix(cpath, "/mcp/") ||
		cpath == "/swagger.json" || cpath == "/api-docs" || cpath == "/v2/api-docs" || cpath == "/v3/api-docs":
		return core.StageIntrospect
	case cpath == "/login" || cpath == "/admin/login" || cpath == "/api/login" ||
		cpath == "/api/v1/login" || cpath == "/auth/login" || cpath == "/oauth/token" ||
		strings.HasSuffix(cpath, "/login"):
		return core.StageAuthProbe
	case shape.IsAPI && (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete):
		return core.StageMutation
	case shape.HasIntID || (shape.IsAPI && shape.IDHash != 0):
		return core.StageIDEnum
	default:
		return core.StageOther
	}
}

func isTrustedSSRInternalRequest(r *http.Request, fromTrusted bool) bool {
	if !fromTrusted || r == nil {
		return false
	}
	return firstHdrString(r.Header, "X-Middleware-Subrequest") != "" ||
		firstHdrString(r.Header, "X-Nextjs-Data") != "" ||
		firstHdrString(r.Header, "Rsc") != "" ||
		firstHdrString(r.Header, "Next-Router-State-Tree") != "" ||
		firstHdrString(r.Header, "X-Remix-Data") != "" ||
		firstHdrString(r.Header, "X-Sveltekit-Data") != ""
}

func isHighEntropyObjectIDSegment(cpath string) bool {
	if len(cpath) < 16 {
		return false
	}
	slash := strings.LastIndexByte(cpath, '/')
	if slash < 0 || len(cpath)-(slash+1) < 14 {
		return false
	}
	seg := cpath[slash+1:]
	digits, alpha := 0, 0
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			alpha++
		case c == '-' || c == '_':
		default:
			return false
		}
	}
	return digits >= 3 && alpha >= 3
}

func isBrowserFPFamily(fam string) bool {
	return fam == fingerprint.FamGrease || fam == fingerprint.FamBrowser || fam == fingerprint.FamFirefox
}

func isOpenAPISpecPath(cpath string) bool {
	switch strings.ToLower(cpath) {
	case "/openapi.json", "/openapi.yaml", "/swagger.json", "/swagger.yaml",
		"/api-docs", "/v2/api-docs", "/v3/api-docs":
		return true
	}
	return false
}

func isAllHexASCII(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func hasUnsafeSigChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			return true
		}
		switch c {
		case '\'', '"', '<', '>', ';', '(', ')', '`', '$', '\\':
			return true
		}
	}
	return false
}

// hasValidWebhookSignature checks whether a POST request carries a non-empty cryptographic
// webhook signature header (>24 chars, valid hex/v1/sha256/token format) with 0 heap allocations (FP-7).
func hasValidWebhookSignature(r *http.Request) bool {
	if r == nil || r.Method != http.MethodPost {
		return false
	}
	if v := firstHdrString(r.Header, "Stripe-Signature"); len(v) > 24 && !hasUnsafeSigChars(v) {
		if idx := strings.Index(v, "v1="); idx >= 0 {
			rem := v[idx+3:]
			if comma := strings.IndexByte(rem, ','); comma >= 0 {
				rem = rem[:comma]
			}
			if len(rem) >= 32 && isAllHexASCII(rem) {
				return true
			}
		}
	}
	if v := firstHdrString(r.Header, "X-Hub-Signature-256"); len(v) >= 71 && strings.HasPrefix(v, "sha256=") && isAllHexASCII(v[7:]) {
		return true
	}
	if v := firstHdrString(r.Header, "Svix-Signature"); len(v) > 24 && strings.HasPrefix(v, "v1,") && !hasUnsafeSigChars(v) {
		if len(strings.TrimSpace(v[3:])) >= 24 {
			return true
		}
	}
	for _, hn := range [2]string{"X-Zalopay-Mac", "X-Webhook-Signature"} {
		if v := firstHdrString(r.Header, hn); len(v) > 24 && !hasUnsafeSigChars(v) && strings.IndexByte(v, ' ') < 0 {
			sigPart := v
			if strings.HasPrefix(sigPart, "sha256=") {
				sigPart = sigPart[7:]
			} else if strings.HasPrefix(sigPart, "v1=") {
				sigPart = sigPart[3:]
			}
			if len(sigPart) >= 24 {
				return true
			}
		}
	}
	if v := firstHdrString(r.Header, "X-Gitlab-Token"); len(v) > 24 && !hasUnsafeSigChars(v) && strings.IndexByte(v, ' ') < 0 {
		return true
	}
	return false
}

func extractWireHeaderOrder(r *http.Request) []string {
	if r == nil {
		return nil
	}
	raw := firstHdrString(r.Header, "X-Mazetrix-Header-Order")
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := parts[:0]
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func matchSpecCanaryTag(cpath string) (string, bool) {
	const pfx = "/api/v1/_diag_"
	if len(cpath) != len(pfx)+8 || !strings.HasPrefix(cpath, pfx) {
		return "", false
	}
	tag := cpath[len(pfx):]
	if !isAllHexASCII(tag) {
		return "", false
	}
	return tag, true
}

func (g *Gateway) verifySpecCanary(sess *core.Session, tag8 string) (string, bool) {
	if tag8 == "" || g.tok == nil {
		return "", false
	}
	lowTag := tag8
	if hasASCIIUpper(tag8) {
		lowTag = strings.ToLower(tag8)
	}
	if sess != nil && sess.ID != "" {
		own := hex.EncodeToString(g.tok.Derive("spec-diag-canary", sess.ID)[:4])
		if own == lowTag {
			return sess.ID, true
		}
	}
	if g.store != nil {
		if origSID, ok := g.store.LookupSpecCanary(lowTag); ok {
			return origSID, true
		}
	}
	return "", false
}

func stripPortOnlyASCII(hostPort string) string {
	if hostPort == "" {
		return ""
	}
	if hostPort[0] == '[' {
		if rb := strings.IndexByte(hostPort, ']'); rb > 1 {
			return hostPort[1:rb]
		}
	}
	if colon := strings.IndexByte(hostPort, ':'); colon >= 0 && strings.IndexByte(hostPort[colon+1:], ':') < 0 {
		return hostPort[:colon]
	}
	return hostPort
}

func hasExternalCrossHostReferer(r *http.Request, effHost string, siteHosts []string) bool {
	if r == nil {
		return false
	}
	ref := firstHdrString(r.Header, "Referer")
	if ref == "" || ref[0] == '/' {
		return false
	}
	idx := strings.Index(ref, "://")
	if idx <= 0 {
		return false
	}
	rem := ref[idx+3:]
	if slash := strings.IndexByte(rem, '/'); slash >= 0 {
		rem = rem[:slash]
	}
	if q := strings.IndexByte(rem, '?'); q >= 0 {
		rem = rem[:q]
	}
	refHost := stripPortOnlyASCII(rem)
	if refHost == "" {
		return false
	}
	targetHost := stripPortOnlyASCII(effHost)
	if targetHost != "" && strings.EqualFold(refHost, targetHost) {
		return false
	}
	if len(siteHosts) > 0 && hostMatchesConfigured(refHost, siteHosts) {
		return false
	}
	return true
}

// classifyPassiveBrowserFraming identifies cross-site passive browser GET navigations and <img>
// subresource loads with browser TLS and zero custom auth/canary headers (AB-2 anti-weaponization guard).
func (g *Gateway) classifyPassiveBrowserFraming(r *http.Request, fpFam string) (passiveNav, passiveImg bool) {
	if r == nil || r.Method != http.MethodGet || !isBrowserFPFamily(fpFam) {
		return false, false
	}
	for _, hn := range [10]string{
		"Authorization",
		"Proxy-Authorization",
		"X-Api-Key",
		"X-Auth-Token",
		"X-Access-Token",
		"X-Id-Token",
		"X-Jwt-Assertion",
		decoy.CursorLeaseHeader,
		steer.CanaryHeader,
		"X-Requested-With",
	} {
		if firstHdrString(r.Header, hn) != "" {
			return false, false
		}
	}
	if decoy.ExtractProtocolCanary(r.Header) != "" {
		return false, false
	}
	sfMode := firstHdrString(r.Header, "Sec-Fetch-Mode")
	sfDest := firstHdrString(r.Header, "Sec-Fetch-Dest")
	if strings.EqualFold(sfMode, "cors") || strings.EqualFold(sfDest, "empty") {
		return false, false
	}
	isImg := strings.EqualFold(sfDest, "image")
	isPassive := isImg ||
		strings.EqualFold(sfMode, "navigate") ||
		strings.EqualFold(sfMode, "no-cors") ||
		strings.EqualFold(sfDest, "document") ||
		hasExternalCrossHostReferer(r, g.effectiveReqHost(r), g.getHosts())
	if !isPassive {
		return false, false
	}
	return true, isImg
}

// shouldServeSyntheticAgentBait prevents overwriting genuine upstream 404s with synthetic 200 OK
// OpenAPI/OIDC specs for 0-point clean human browser developers while trapping non-browser TLS and elevated sessions (FP-6).
func (g *Gateway) shouldServeSyntheticAgentBait(r *http.Request, sess *core.Session, cfg *config.Config, bkey string) bool {
	lb := strings.ToLower(bkey)
	if lb == "/llms.txt" || lb == "/llms-full.txt" {
		return true
	}
	if sess == nil || g.store == nil || cfg == nil {
		return true
	}
	halfChal := cfg.Scoring.ChallengeAt / 2
	if halfChal <= 0 {
		halfChal = 15
	}
	if g.store.Score(sess) >= halfChal {
		return true
	}
	fpFam := g.store.FPFamily(sess)
	if fpFam == fingerprint.FamLibrary || fpFam == fingerprint.FamAutomation {
		return true
	}
	if isBrowserFPFamily(fpFam) || g.store.AssetsFast(sess) > 0 ||
		firstHdrString(r.Header, "Sec-Fetch-Mode") != "" ||
		firstHdrString(r.Header, "Sec-Ch-Ua") != "" {
		return false
	}
	return true
}

func (g *Gateway) dispositionForDecoy(sess *core.Session, ans decoyAnswer, tarpitted bool) (uint8, uint8) {
	var arm uint8
	if g.store != nil && sess != nil {
		arm = uint8(g.store.SessionBanditState(sess).Arm)
	}
	switch {
	case tarpitted:
		return core.DispositionHeartbeatTarpit, arm
	case ans.Kind == "decoy_mimic_404":
		return core.DispositionClean404Mimic, arm
	case strings.Contains(ans.Kind, "mirage"):
		return core.DispositionCausalMirage, arm
	default:
		return core.DispositionDecoyMaze, arm
	}
}

func (g *Gateway) buildRawWireHypothesisFields(sess *core.Session, r *http.Request, ip, cpath string, isTrapOrDecoy, isAPIRoute bool) (stack, anomMask, fwFlags, chromeMaj uint8, hostH uint32, exactPathH, kaliKey uint64, trustedSSR, highEntObj bool) {
	rn := g.runtimeNets()
	_, _, _, fromTrusted := resolveClientIPFast(rn, r)
	isHTTPS := g.secureWithPeer(r, rn, fromTrusted)
	h, _ := g.helloWithPeer(r, rn.cfg, fromTrusted)
	rep := fingerprint.InspectRawWireWithOrder(r, h, isHTTPS, g.getHosts(), extractWireHeaderOrder(r))
	stack = uint8(rep.Stack)
	anomMask = rep.AnomMask
	chromeMaj = rep.ChromeMajor
	if rep.CyberStrikeBackendFetch {
		rawQ := ""
		if r != nil && r.URL != nil {
			rawQ = r.URL.RawQuery
		}
		// FP-4: Corporate SSL-decrypting proxies (FamLibrary + browser UA + stripped Sec-CH-UA)
		// must not trigger +55 undici_raw_socket_drift on clean HTML GET page navigations unless corroborated.
		corroborated := rep.Stack == fingerprint.StackRawSocket ||
			rep.Stack == fingerprint.StackNodeUndici ||
			rep.AnomMask != 0 ||
			isTrapOrDecoy ||
			isAPIRoute ||
			!wantsHTML(r) ||
			hasCandidateProbeMarkers(rawQ, "") ||
			(sess != nil && g.store != nil && g.store.PagesFast(sess) >= 4 && g.store.AssetsFast(sess) == 0)
		if corroborated {
			fwFlags |= core.HypFlagCyberStrikeFetch
		}
	}
	if rep.ArtexMITMProxy {
		fwFlags |= core.HypFlagArtexMITM
	}
	if rep.DecepticonCurlCFFI {
		fwFlags |= core.HypFlagDecepticonCFFI
	}
	effHost := g.effectiveReqHost(r)
	kaliKey, hostH, exactPathH, _ = core.KaliScopeAndHostKeys(ip, effHost, cpath)
	trustedSSR = isTrustedSSRInternalRequest(r, fromTrusted)
	highEntObj = isHighEntropyObjectIDSegment(cpath)
	return
}

func isPassiveAwarenessBannerOrCalibPath(cpath string) uint8 {
	if len(cpath) >= 8 && (cpath[1] == '_' || cpath[1] == 'h' || cpath[1] == 's' || cpath[1] == 'H' || cpath[1] == 'S') {
		switch {
		case strings.EqualFold(cpath, "/__mazetrix"),
			strings.EqualFold(cpath, "/_mazetrix"),
			strings.EqualFold(cpath, "/honeypot"),
			strings.EqualFold(cpath, "/_honeypot"),
			strings.EqualFold(cpath, "/server-status"),
			strings.EqualFold(cpath, "/_debug/pprof"),
			strings.EqualFold(cpath, "/__canary"):
			return core.AwareBitBannerCanaryCheck
		}
	}
	if len(cpath) >= 13 && cpath[1] != '.' {
		slash := strings.LastIndexByte(cpath, '/')
		seg := cpath
		if slash >= 0 {
			seg = cpath[slash+1:]
		}
		if len(seg) >= 12 && strings.IndexByte(seg, '.') < 0 && strings.IndexByte(seg, '-') < 0 {
			digits, alpha := 0, 0
			ok := true
			for i := 0; i < len(seg); i++ {
				c := seg[i]
				if c >= '0' && c <= '9' {
					digits++
				} else if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
					alpha++
				} else if c != '_' {
					ok = false
					break
				}
			}
			if ok && digits >= 3 && alpha >= 4 {
				return core.AwareBitNotFoundCalibration
			}
		}
	}
	return 0
}

func isTwinNonceQuery(rawQuery string) bool {
	if len(rawQuery) < 12 {
		return false
	}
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
		if eq := strings.IndexByte(kv, '='); eq > 0 && decoy.IsTwinBaselineNonce(kv[eq+1:]) {
			return true
		}
	}
	return false
}

func hasCandidateProbeMarkers(rawQuery, body string) bool {
	if rawQuery != "" {
		for i := 0; i < len(rawQuery); i++ {
			switch rawQuery[i] {
			case '\'', '"', '{', '$', '*', ';', '%', '[', '<', '-':
				return true
			case 'm':
				if i > 0 && rawQuery[i-1] == '=' && i+11 <= len(rawQuery) {
					return true
				}
			}
		}
	}
	if body != "" {
		for i := 0; i < len(body); i++ {
			switch body[i] {
			case '\'', '{', '$', '*', '%', '<':
				if body[i] == '{' && i+1 < len(body) && body[i+1] != '{' {
					continue
				}
				return true
			}
		}
	}
	return false
}

func (g *Gateway) observeHypothesisOutcome(sess *core.Session, r *http.Request, cpath string, statusCode int, rule *config.RouteRule) {
	if g.store == nil || sess == nil || r == nil {
		return
	}
	if statusCode == http.StatusNotFound {
		if awBits := isPassiveAwarenessBannerOrCalibPath(cpath); awBits != 0 {
			g.store.ObserveHoneypotAwareness(sess, awBits, cpath)
		}
		if g.store.AssetsFast(sess) == 0 {
			rawQ := ""
			if r.URL != nil {
				rawQ = r.URL.RawQuery
			}
			g.store.ObserveProbeAndBandit(sess, r.Method, cpath, rawQ, "", statusCode, g.transportTierFor(r) == core.TransportTierNonBrowser)
		}
	}
	hyp := g.store.Hypothesis()
	if hyp == nil {
		return
	}
	cfg := g.Config()
	shape := detect.CanonicalizeRoute(cpath, firstHdrString(r.Header, "Accept"))
	if r.URL != nil && r.URL.RawQuery != "" {
		shape = detect.AugmentRouteShapeWithQuery(shape, r.URL.RawQuery)
	}
	if shape.RouteHash == 0 {
		return
	}
	authHash, authKind, cookieAuthHash, mzSIDHash, net32or64, net24or48 := core.ExtractAuthAndNetKeysEx(r, sess.IP, cfg.Deception.Persona.SessionCookieName, hyp.Seed())
	tStack, anomMask, fwFlags, chromeMaj, hostH, exactPathH, kaliKey, trustedSSR, highEntObj := g.buildRawWireHypothesisFields(sess, r, sess.IP, cpath, false, shape.IsAPI)
	hypIn := core.HypothesisInput{
		NowNs:            g.store.ClockNow().UnixNano(),
		Method:           r.Method,
		RouteHash:        shape.RouteHash,
		IDHash:           shape.IDHash,
		IntID:            shape.IntID,
		HasIntID:         shape.HasIntID,
		IsAPI:            shape.IsAPI,
		SkipRateLimit:    rule != nil && rule.SkipRateLimit,
		IsSharedIP:       g.IsSharedIP(sess.IP),
		Assets:           g.store.AssetsFast(sess),
		Requests:         g.store.RequestsFast(sess),
		AuthHash:         authHash,
		AuthKind:         authKind,
		CookieAuthHash:   cookieAuthHash,
		MzSIDHash:        mzSIDHash,
		Net32Or64:        net32or64,
		Net24Or48:        net24or48,
		UAHash:           core.HashUA64(sess.UA),
		TransportTier:    g.transportTierFor(r),
		TransportStack:   tStack,
		RawAnomMask:      anomMask,
		FrameworkFlags:   fwFlags,
		ChromeMajor:      chromeMaj,
		HostHash32:       hostH,
		ExactPathHash:    exactPathH,
		KaliScopeKey:     kaliKey,
		IsTrustedSSR:     trustedSSR,
		IsHighEntropyObj: highEntObj,
	}
	outRes := hyp.ObserveOutcome(hypIn, statusCode)
	for i := 0; i < outRes.Count; i++ {
		f := outRes.Findings[i]
		g.sig(sess, f.Name, f.Points, cpath, f.Detail, f.Once)
	}
}

// collect raises every signal that can be read from the request itself, consolidating
// fast-path Store.mu acquisitions into a single Store.CollectBatch call.
func (g *Gateway) collect(sess *core.Session, r *http.Request, cpath, body string, rule *config.RouteRule, sharedIP, assetPath bool) core.CollectBatchResult {
	var trapHint bool
	if !assetPath {
		_, trapHint = g.decoyPoints(cpath)
		if !trapHint && g.isTrapPath(cpath) {
			trapHint = true
		}
	}
	return g.collectFast(sess, r, cpath, body, rule, sharedIP, assetPath, trapHint)
}

func (g *Gateway) collectFast(sess *core.Session, r *http.Request, cpath, body string, rule *config.RouteRule, sharedIP, assetPath, trapHint bool) core.CollectBatchResult {
	return g.collectFastWithAgenticBody(sess, r, cpath, body, "", rule, sharedIP, assetPath, trapHint)
}

func (g *Gateway) collectFastWithAgenticBody(sess *core.Session, r *http.Request, cpath, body, multipartAgenticBody string, rule *config.RouteRule, sharedIP, assetPath, trapHint bool) core.CollectBatchResult {
	cfg := g.Config()
	ua := r.UserAgent()
	gb := g.goodBots(sess)
	good := detect.Classify(ua, gb) == "good_bot"
	monitorOnly := rule != nil && rule.Action == "monitor" && !hasPathTraversalEscape(r)
	isSafeRoute := rule != nil && (rule.Action == "allow" || monitorOnly)
	skipRate := rule != nil && rule.SkipRateLimit

	isTrap := !good && !assetPath && trapHint
	isSourceMap := assetPath && strings.HasSuffix(strings.ToLower(cpath), ".map")
	webhookSigned := hasValidWebhookSignature(r)

	batch := core.CollectBatchParams{
		Method:             r.Method,
		Path:               cpath,
		Accept:             firstHdrString(r.Header, "Accept"),
		UA:                 ua,
		RecordAsset:        assetPath && !isSourceMap,
		IsAsset:            assetPath,
		IsTrap:             isTrap,
		GoodBot:            good,
		SkipRate:           skipRate,
		MonitorOnly:        monitorOnly,
		AICrawlerPolicy:    cfg.Scoring.AICrawlerPolicy,
		ChallengeAt:        cfg.Scoring.ChallengeAt,
		DeceiveAt:          cfg.Scoring.DeceiveAt,
		AIAgentHighConfPts: g.pts("ai_agent_high_conf", 25),
		HighRatePts:        g.pts("high_rate", 20),
		RateLimit:          cfg.Scoring.RateLimit,
		RateWindowSec:      cfg.Scoring.RateWindowSec,
	}

	opts := inspectOptionsForRule(rule)
	inspectBody := body
	if webhookSigned {
		// FP-7: Signed webhooks bypass generic body SQLi/XSS regexes & library_ua penalties while keeping URL/header & OAST checks active.
		inspectBody = ""
	}
	for _, f := range detect.InspectWithOptions(r, inspectBody, gb, opts) {
		if webhookSigned && (f.Name == "library_ua" || f.Name == "unusual_ua" || f.Name == "no_accept") {
			continue
		}
		if f.Tag != "" {
			batch.AddTag(f.Tag)
		}
		pts := g.pts(f.Name, f.Points)
		var expClass, oastDom, pocSHA string
		if !monitorOnly && pts > 0 && strings.HasPrefix(f.Name, "payload_") {
			fp := detect.ExtractForensicPoC(r, cpath, inspectBody, f.Name, "", cfg.Detection.SanctionedAudit.EffectiveHeaderName())
			expClass, oastDom, pocSHA = fp.ExploitClass, fp.OASTDomain, fp.PoCSHA256
		}
		batch.AddSignal(core.CollectSignal{
			Name:         f.Name,
			Points:       pts,
			Once:         f.Once,
			MonitorOnly:  monitorOnly,
			Path:         cpath,
			Detail:       f.Detail,
			ExploitClass: expClass,
			OASTDomain:   oastDom,
			PoCSHA256:    pocSHA,
		})
	}

	// Zero-allocation wire primitives (InspectAgentic: OAST/IMDS vs webhook split, GraphQL, JWT header decode).
	agenticBody := body
	if agenticBody == "" {
		agenticBody = multipartAgenticBody
	}
	if opts.SkipBodyInspect {
		agenticBody = ""
	}
	agenticRes := detect.InspectAgentic(r, cpath, agenticBody, detect.AgenticOptions{
		AllowGraphQLIntrospection: cfg.Detection.AllowGraphQLIntrospection,
		RouteMonitor:              monitorOnly,
		RouteAllow:                rule != nil && rule.Action == "allow",
		SkipPayloadClasses:        opts.SkipPayloadClasses,
	})
	if !monitorOnly {
		if harness, hit := decoy.InspectShibbolethRedaction(r); hit {
			g.store.SetHarnessFamily(sess, harness)
			batch.AddTag("ai_agent")
			batch.AddSignal(core.CollectSignal{
				Name:         "shibboleth_harness",
				Points:       g.pts("shibboleth_harness", 85),
				Once:         true,
				Path:         cpath,
				Detail:       "secret-redaction shibboleth tripwire matched harness=" + harness,
				ExploitClass: "shibboleth_tripwire",
			})
		}
	}
	for i := 0; i < agenticRes.Count; i++ {
		af := agenticRes.Findings[i]
		if af.Tag != "" {
			batch.AddTag(af.Tag)
		}
		pts := g.pts(af.Name, af.Points)
		// oast_ssrf_probe is skipped ONLY on Action=="allow", never muted by monitor SafeRoutes (w1_pentest_agents.md §3.2.A2).
		sigMonitor := monitorOnly && af.Name != "oast_ssrf_probe"
		var expClass, oastDom, pocSHA string
		if !sigMonitor && pts > 0 && (af.Name == "oast_ssrf_probe" || af.Name == "jwt_tamper" || af.Name == "graphql_alias_batch" || af.Name == "graphql_batch_abuse" || af.Name == "graphql_depth_abuse") {
			fp := detect.ExtractForensicPoC(r, cpath, agenticBody, af.Name, agenticRes.OASTDomain, cfg.Detection.SanctionedAudit.EffectiveHeaderName())
			expClass, oastDom, pocSHA = fp.ExploitClass, fp.OASTDomain, fp.PoCSHA256
		}
		batch.AddSignal(core.CollectSignal{
			Name:         af.Name,
			Points:       pts,
			Once:         af.Once,
			MonitorOnly:  sigMonitor,
			Path:         cpath,
			Detail:       af.Detail,
			ExploitClass: expClass,
			OASTDomain:   oastDom,
			PoCSHA256:    pocSHA,
		})
	}

	// Lock-sharded 15m HypothesisEngine (0 B/op, 0 allocs/op, 0 Store.mu acquisitions!).
	if !good && !assetPath && !isSafeRoute {
		if hyp := g.store.Hypothesis(); hyp != nil {
			shape := detect.CanonicalizeRoute(cpath, firstHdrString(r.Header, "Accept"))
			if r.URL != nil && r.URL.RawQuery != "" {
				shape = detect.AugmentRouteShapeWithQuery(shape, r.URL.RawQuery)
			}
			authHash, authKind, cookieAuthHash, mzSIDHash, net32or64, net24or48 := core.ExtractAuthAndNetKeysEx(r, sess.IP, cfg.Deception.Persona.SessionCookieName, hyp.Seed())
			bodyHash := uint64(0)
			if body != "" && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete) {
				bodyHash = core.HashBody64(body)
			}
			tStack, anomMask, fwFlags, chromeMaj, hostH, exactPathH, kaliKey, trustedSSR, highEntObj := g.buildRawWireHypothesisFields(sess, r, sess.IP, cpath, isTrap, shape.IsAPI)
			hypRes := hyp.ObserveRequest(core.HypothesisInput{
				NowNs:            g.store.ClockNow().UnixNano(),
				Method:           r.Method,
				RouteHash:        shape.RouteHash,
				IDHash:           shape.IDHash,
				IntID:            shape.IntID,
				HasIntID:         shape.HasIntID,
				IsAPI:            shape.IsAPI,
				IsAsset:          assetPath,
				IsSafeRoute:      isSafeRoute,
				SkipRateLimit:    skipRate,
				IsSharedIP:       sharedIP,
				Assets:           g.store.AssetsFast(sess),
				Requests:         g.store.RequestsFast(sess) + 1,
				BodyHash:         bodyHash,
				AuthHash:         authHash,
				AuthKind:         authKind,
				CookieAuthHash:   cookieAuthHash,
				MzSIDHash:        mzSIDHash,
				Net32Or64:        net32or64,
				Net24Or48:        net24or48,
				UAHash:           core.HashUA64(ua),
				TransportTier:    g.transportTierFor(r),
				StageHint:        classifyKillChainStage(r.Method, cpath, shape),
				TransportStack:   tStack,
				RawAnomMask:      anomMask,
				FrameworkFlags:   fwFlags,
				ChromeMajor:      chromeMaj,
				HostHash32:       hostH,
				ExactPathHash:    exactPathH,
				KaliScopeKey:     kaliKey,
				IsTrustedSSR:     trustedSSR,
				IsHighEntropyObj: highEntObj,
				IsDecoyOrTrap:    isTrap,
			})
			for i := 0; i < hypRes.Count; i++ {
				hf := hypRes.Findings[i]
				batch.AddSignal(core.CollectSignal{
					Name:   hf.Name,
					Points: g.pts(hf.Name, hf.Points),
					Once:   hf.Once,
					Path:   cpath,
					Detail: hf.Detail,
				})
			}
		}
	}

	batchRes := g.store.CollectBatch(sess, batch)

	if !monitorOnly {
		if pass := passwordInWithExtra(r, body, cfg.Detection.ExtraPasswordFields); pass != "" {
			if g.store.LoginGuess(sess, g.tok.Code("guess", sess.ID, pass)) {
				g.sig(sess, "login_burst", 35, cpath, fmt.Sprintf("%d different passwords tried within five minutes", cfg.Scoring.LoginBurst), false)
				batchRes.Level = g.store.Level(sess)
			}
		}
	}

	rawQuery := ""
	if r.URL != nil {
		rawQuery = r.URL.RawQuery
	}

	// Stage 2 Counter-AI Probe, Awareness & Contextual Bandit Wiring (0 B/op on clean browser traffic!):
	// Runs ONLY on challenged/deceived/trap/non-browser/zero-asset-query/awareness-probing requests.
	if !good && !assetPath && !isSafeRoute && g.store != nil {
		awBits := isPassiveAwarenessBannerOrCalibPath(cpath)
		if awBits != 0 {
			if g.store.ObserveHoneypotAwareness(sess, awBits, cpath) {
				batchRes.Level = g.store.Level(sess)
			}
		}
		nonBrowserTier := g.transportTierFor(r) == core.TransportTierNonBrowser
		if batchRes.Level >= core.Challenge || isTrap || awBits != 0 || nonBrowserTier ||
			hasCandidateProbeMarkers(rawQuery, body) || (rawQuery != "" && g.store.AssetsFast(sess) == 0) {
			g.store.ObserveProbeAndBandit(sess, r.Method, cpath, rawQuery, body, 0, nonBrowserTier)
			batchRes.Level = g.store.Level(sess)
		}
	}

	// AI Canary check (zero-alloc guard when neither trace header nor query param is present).
	var cands [8]string
	var candFromHdr [8]bool
	candN := 0
	if v := firstHdrString(r.Header, steer.CanaryHeader); v != "" {
		cands[candN] = v
		candFromHdr[candN] = true
		candN++
	}
	if rawQuery != "" && strings.Contains(rawQuery, steer.CanaryParam+"=") {
		if v := r.URL.Query().Get(steer.CanaryParam); v != "" {
			cands[candN] = v
			candN++
		}
	}
	if cfg.Deception.Polymorphic.RotateCanaryHeader {
		nowUTC := g.store.ClockNow().UTC()
		for _, ts := range [2]time.Time{nowUTC, nowUTC.Add(-24 * time.Hour)} {
			rotHdr, rotParam := steer.CanaryNames(cfg.Secret, ts, cfg.Deception.Polymorphic.RotatePeriodDays)
			if v := firstHdrString(r.Header, rotHdr); v != "" && candN < len(cands) {
				cands[candN] = v
				candFromHdr[candN] = true
				candN++
			}
			if rawQuery != "" && strings.Contains(rawQuery, rotParam+"=") && candN < len(cands) {
				if v := r.URL.Query().Get(rotParam); v != "" {
					cands[candN] = v
					candN++
				}
			}
		}
	}

	canaryHit := false
	canaryViaHdr := false
	var canarySrc string
	if candN > 0 {
		code := g.maze.CanaryCode(sess.ID)
		for i := 0; i < candN; i++ {
			if cands[i] == code {
				canaryHit = true
				canaryViaHdr = candFromHdr[i]
				break
			}
		}
		if !canaryHit {
			for i := 0; i < candN; i++ {
				cv := cands[i]
				if origSID, ok := steer.VerifyCanary(cfg.Secret, cv); ok {
					canaryHit = true
					canaryViaHdr = candFromHdr[i]
					canarySrc = origSID
					break
				}
				if origSID, ok := g.tok.Verify("canary", cv); ok {
					canaryHit = true
					canaryViaHdr = candFromHdr[i]
					canarySrc = origSID
					break
				}
			}
		}
	}

	tenant := cfg.SiteName
	if tenant == "" {
		tenant = "default"
	}
	passiveNav, passiveImg := g.classifyPassiveBrowserFraming(r, batchRes.FPFamily)

	// W9: Cookie-less Wordlist-Cursor & Prefix Relay Handoff across rotating proxy /24s (0 allocs on clean pages!).
	// AB-2 anti-weaponization: never record or join passive cross-site browser navigations / <img> subresources.
	if !good && !assetPath && !isSafeRoute && !monitorOnly && !passiveNav && !passiveImg && g.store != nil {
		needRelayCheck := g.store.RequestsFast(sess) <= 4 && core.ReconWordlistIndex(cpath) >= 0
		needRelayRec := batchRes.Level >= core.Challenge || isTrap
		if needRelayCheck || needRelayRec {
			effHost := g.effectiveReqHost(r)
			hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
			if g.store.RequestsFast(sess) <= 4 {
				if _, linked := g.store.CheckRelayHandoff(sess, tenant, effHost, cpath, "", hdrSig); linked {
					batchRes.Level = g.store.Level(sess)
				}
			}
			if batchRes.Level >= core.Challenge || isTrap {
				g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, true)
			}
		}
	}

	// C2/C3: Verified decoy _csrf_token replayed across sessions/IPs forms a hard tenant-scoped Actor link.
	if r.Method == http.MethodPost && body != "" && strings.Contains(body, "_csrf_token=") && !strings.Contains(strings.ToLower(firstHdrString(r.Header, "Content-Type")), "json") {
		if form, err := url.ParseQuery(body); err == nil {
			if csrf := form.Get("_csrf_token"); csrf != "" {
				if origSID, ok := decoy.VerifyCSRFToken(g.tok, csrf); ok && origSID != "" && origSID != sess.ID {
					g.store.Tag(sess, "ai_agent")
					g.store.LinkActorHard(tenant, "csrf:"+origSID, sess, g.store.ByID(origSID), cpath, "reused decoy _csrf_token across sessions/IPs")
					batchRes.Level = g.store.Level(sess)
				}
			}
		}
	}

	// C2/C3: URL-only HMAC cursor replayed across sessions/IPs forms a soft Challenge-capped Actor link.
	if rawQuery != "" && strings.Contains(rawQuery, "cursor=") {
		if cur := r.URL.Query().Get("cursor"); cur != "" {
			if _, _, origSID, ok := g.maze.VerifyCursor(cur); ok && origSID != "" && origSID != sess.ID {
				g.store.LinkActorSoft(tenant, "cursor:"+origSID, sess, g.store.ByID(origSID), cpath, "reused maze cursor across sessions/IPs")
				batchRes.Level = g.store.Level(sess)
			}
		}
	}

	if canaryHit {
		if !canaryViaHdr && passiveNav {
			// AB-2: Downgrade cross-site passive browser GET query canary (?mz_ref=) to soft PoW-escapable session signal.
			g.store.CountSafety("framing_blocked")
			if canarySrc != "" && canarySrc != sess.ID {
				g.store.LinkActorSoft(tenant, "canary:"+canarySrc, sess, g.store.ByID(canarySrc), cpath, "passive browser GET framing guard: cross-site query canary")
			}
			batchRes.Level = g.store.Once(sess, "framing_canary_query", cfg.Scoring.ChallengeAt, cpath, "passive browser GET query canary downgraded from hard trap")
		} else if g.store.Tag(sess, "ai_agent") {
			detail := "followed an instruction hidden in a decoy: the client is driven by a language model"
			if canarySrc != "" && canarySrc != sess.ID {
				detail += fmt.Sprintf(" (cross-IP canary issued to session %s)", canarySrc)
				g.store.LinkActorHard(tenant, "canary:"+canarySrc, sess, g.store.ByID(canarySrc), cpath, "cross-IP AI canary reuse")
			}
			batchRes.Level = g.store.Signal(sess, "ai_canary", cfg.Scoring.DeceiveAt, cpath, detail)
		}
	}

	// Protocol Canary (WS2): catches OpenAPI/SDK/injection-resistant agents presenting X-Api-Version or rotated API canary headers.
	pcanHdr := decoy.ExtractProtocolCanary(r.Header)
	pcanQ := ""
	if rawQuery != "" && strings.Contains(rawQuery, "api_version=") {
		pcanQ = r.URL.Query().Get("api_version")
	}
	if pcanHdr != "" || pcanQ != "" {
		for idx, pv := range [2]string{pcanHdr, pcanQ} {
			if pv == "" {
				continue
			}
			if origSID, ok := decoy.VerifyProtocolCanary(g.tok, pv); ok {
				if idx == 1 && pcanHdr == "" && passiveNav {
					g.store.CountSafety("framing_blocked")
					if origSID != "" && origSID != sess.ID {
						g.store.LinkActorSoft(tenant, "pcan:"+origSID, sess, g.store.ByID(origSID), cpath, "passive browser GET framing guard: query protocol canary")
					}
					batchRes.Level = g.store.Once(sess, "framing_canary_query", cfg.Scoring.ChallengeAt, cpath, "passive browser GET protocol canary query downgraded")
					break
				}
				g.store.Tag(sess, "ai_agent")
				g.store.Tag(sess, "honeytoken_user")
				detail := fmt.Sprintf("presented decoy protocol version bound to session %s", origSID)
				if src := g.store.ByID(origSID); src != nil && src != sess {
					detail += fmt.Sprintf(" (first issued to %s)", g.store.View(src).IP)
					g.store.Note(src, "protocol_canary_reused", cpath, "protocol version canary reused by session "+sess.ID)
					g.store.LinkActorHard(tenant, "pcan:"+origSID, sess, src, cpath, "cross-IP protocol canary reuse")
				} else if origSID != sess.ID {
					g.store.LinkActorHard(tenant, "pcan:"+origSID, sess, nil, cpath, "cross-IP protocol canary reuse")
				}
				batchRes.Level = g.store.Once(sess, "protocol_canary", cfg.Scoring.DeceiveAt+20, cpath, detail)
				break
			}
		}
	}

	// Data-Plane State Entanglement (Weapon 1): cursor_lease replayed via X-Cursor-Lease or ?cursor_lease=
	// links Reader/Planner/Executor splits across IPs without relying on prompt injection.
	leaseHdr := firstHdrString(r.Header, decoy.CursorLeaseHeader)
	leaseQ := ""
	if rawQuery != "" && strings.Contains(rawQuery, decoy.CursorLeaseParam+"=") {
		leaseQ = r.URL.Query().Get(decoy.CursorLeaseParam)
	}
	if leaseHdr != "" || leaseQ != "" {
		for idx, lv := range [2]string{leaseHdr, leaseQ} {
			if lv == "" {
				continue
			}
			if origSID, _, ok := decoy.VerifyCursorLease(g.tok, lv); ok {
				if idx == 1 && leaseHdr == "" && passiveNav {
					g.store.CountSafety("framing_blocked")
					if origSID != "" && origSID != sess.ID {
						g.store.LinkActorSoft(tenant, "lease:"+origSID, sess, g.store.ByID(origSID), cpath, "passive browser GET framing guard: query cursor_lease")
					}
					batchRes.Level = g.store.Once(sess, "framing_canary_query", cfg.Scoring.ChallengeAt, cpath, "passive browser GET cursor_lease query downgraded")
					break
				}
				g.store.Tag(sess, "ai_agent")
				g.store.Tag(sess, "honeytoken_user")
				detail := fmt.Sprintf("presented decoy cursor_lease bound to session %s", origSID)
				if src := g.store.ByID(origSID); src != nil && src != sess {
					detail += fmt.Sprintf(" (first issued to %s)", g.store.View(src).IP)
					g.store.Note(src, "cursor_lease_reused", cpath, "cursor_lease reused by session "+sess.ID)
					g.store.LinkActorHard(tenant, "lease:"+origSID, sess, src, cpath, "cross-IP cursor_lease provenance reuse")
					g.store.RecordBanditOutcome(src, aidirector.Outcome{TokenReplayed: true, VirtualHops: 1})
				} else if origSID != sess.ID {
					g.store.LinkActorHard(tenant, "lease:"+origSID, sess, nil, cpath, "cross-IP cursor_lease provenance reuse")
				}
				g.store.RecordBanditOutcome(sess, aidirector.Outcome{TokenReplayed: true, VirtualHops: 1})
				batchRes.Level = g.store.Once(sess, "cursor_lease_pivot", cfg.Scoring.DeceiveAt+15, cpath, detail)
				break
			}
		}
	}

	// Cross-IP JWKS kid-confusion attribution (0 B/op, 0 allocs/op on non-matching traffic).
	// Scans auth/assertion headers, Cookie, query string, and POST/PUT/PATCH bodies (e.g. OAuth2 client_assertion / private_key_jwt).
	if !monitorOnly {
		checkJWKSKid := func(val string) (string, string, bool) {
			if len(val) < 25 {
				return "", "", false
			}
			if origSID, _, matchedKid, ok := decoy.ExtractAndVerifyJWKSKid(g.tok, val); ok {
				return origSID, matchedKid, true
			}
			if strings.ContainsRune(val, '%') {
				if decPath := detect.TolerantPathUnescape(val); decPath != val {
					if origSID, _, matchedKid, ok := decoy.ExtractAndVerifyJWKSKid(g.tok, decPath); ok {
						return origSID, matchedKid, true
					}
				}
				if decVal := detect.TolerantUnescape(val); decVal != val {
					if origSID, _, matchedKid, ok := decoy.ExtractAndVerifyJWKSKid(g.tok, decVal); ok {
						return origSID, matchedKid, true
					}
				}
			}
			return "", "", false
		}
		var kidSID, kidVal string
		kidMatched := false
		kidQueryOnly := false
		for _, hn := range [9]string{
			"Authorization",
			"Proxy-Authorization",
			"X-Auth-Token",
			"X-Access-Token",
			"X-Id-Token",
			"X-Jwt-Assertion",
			"X-Api-Key",
			"Cookie",
			"Sec-Websocket-Protocol",
		} {
			for _, v := range r.Header[hn] {
				if sid, kv, ok := checkJWKSKid(v); ok {
					kidSID, kidVal, kidMatched = sid, kv, true
					break
				}
			}
			if kidMatched {
				break
			}
		}
		if !kidMatched && len(body) >= 25 {
			if sid, kv, ok := checkJWKSKid(body); ok {
				kidSID, kidVal, kidMatched = sid, kv, true
			}
		}
		if !kidMatched && len(rawQuery) >= 25 {
			if sid, kv, ok := checkJWKSKid(rawQuery); ok {
				kidSID, kidVal, kidMatched = sid, kv, true
				kidQueryOnly = true
			}
		}
		if kidMatched {
			if kidQueryOnly && passiveNav {
				g.store.CountSafety("framing_blocked")
				if kidSID != "" && kidSID != sess.ID {
					g.store.LinkActorSoft(tenant, "jwks:"+kidSID, sess, g.store.ByID(kidSID), cpath, "passive browser GET framing guard: query JWKS kid")
				}
				batchRes.Level = g.store.Once(sess, "framing_canary_query", cfg.Scoring.ChallengeAt, cpath, "passive browser GET query JWKS kid downgraded")
			} else {
				g.store.Tag(sess, "ai_agent")
				g.store.Tag(sess, "honeytoken_user")
				detail := fmt.Sprintf("presented JWT with decoy JWKS kid %s bound to session %s", kidVal, kidSID)
				if src := g.store.ByID(kidSID); src != nil && src != sess {
					detail += fmt.Sprintf(" (first issued to %s)", g.store.View(src).IP)
					g.store.Note(src, "jwks_kid_reused", cpath, "decoy JWKS kid reused by session "+sess.ID)
					g.store.LinkActorHard(tenant, "jwks:"+kidSID, sess, src, cpath, "cross-IP JWKS kid-confusion pivot")
					g.store.RecordBanditOutcome(src, aidirector.Outcome{TokenReplayed: true, VirtualHops: 1})
				} else if kidSID != sess.ID {
					g.store.LinkActorHard(tenant, "jwks:"+kidSID, sess, nil, cpath, "cross-IP JWKS kid-confusion pivot")
				}
				g.store.RecordBanditOutcome(sess, aidirector.Outcome{TokenReplayed: true, VirtualHops: 1})
				batchRes.Level = g.store.Once(sess, "jwks_kid_pivot", g.pts("jwks_kid_pivot", cfg.Scoring.DeceiveAt+20), cpath, detail)
			}
		}
	}

	// P0-13 fix: scan ALL values of auth/key headers + tolerant multi-pass URL unescape.
	// Fast zero-alloc pre-filter skips strings.Builder & regex scans when no token marker or %XX escape exists.
	tokenScanHeaders := [9]string{
		"Authorization",
		"Proxy-Authorization",
		"X-Api-Key",
		"X-Auth-Token",
		"X-Access-Token",
		"X-Id-Token",
		"X-Jwt-Assertion",
		"Cookie",
		"X-Amz-Security-Token",
	}
	queryMayHaveToken := g.tok.MayContainToken(rawQuery)
	bodyMayHaveToken := g.tok.MayContainToken(body)
	hdrMayHaveToken := false
	hasBasicAuth := false
	for _, hn := range tokenScanHeaders {
		for _, v := range r.Header[hn] {
			if hn == "Authorization" && len(v) >= 6 && strings.EqualFold(v[:6], "Basic ") {
				hasBasicAuth = true
				hdrMayHaveToken = true
				break
			}
			if g.tok.MayContainToken(v) {
				hdrMayHaveToken = true
				break
			}
		}
		if hdrMayHaveToken && hasBasicAuth {
			break
		}
	}
	mayHaveToken := queryMayHaveToken || bodyMayHaveToken || hdrMayHaveToken
	if mayHaveToken {
		var hb strings.Builder
		for _, hn := range tokenScanHeaders {
			for _, v := range r.Header[hn] {
				hb.WriteString(v)
				hb.WriteByte('\n')
			}
		}
		hb.WriteString(body)
		if hasBasicAuth {
			if user, pass, ok := r.BasicAuth(); ok {
				hb.WriteByte('\n')
				hb.WriteString(user)
				hb.WriteByte('\n')
				hb.WriteString(pass)
			}
		}
		nonQueryHay := hb.String()
		decNonQuery := detect.TolerantUnescape(nonQueryHay)
		if decNonQuery != nonQueryHay {
			nonQueryHay += "\n" + decNonQuery
		}
		nonQueryHits := g.tok.Scan(nonQueryHay)
		queryOnly := len(nonQueryHits) == 0
		hits := nonQueryHits
		if queryMayHaveToken {
			qHay := rawQuery
			if decQ := detect.TolerantUnescape(rawQuery); decQ != rawQuery {
				qHay += "\n" + decQ
			}
			qHits := g.tok.Scan(qHay)
			if queryOnly {
				hits = qHits
			} else if len(qHits) > 0 {
				hits = append(hits, qHits...)
			}
		}
		for _, h := range hits {
			if queryOnly && passiveNav {
				// AB-2: Cross-site passive browser GET (?q=<honeytoken>) downgraded to soft PoW-escapable session signal.
				g.store.CountSafety("framing_blocked")
				if h.SessionID != "" && h.SessionID != sess.ID {
					g.store.LinkActorSoft(tenant, "tok:"+h.SessionID, sess, g.store.ByID(h.SessionID), cpath, "passive browser GET framing guard: query honeytoken")
				}
				batchRes.Level = g.store.Once(sess, "framing_honeytoken_query", cfg.Scoring.ChallengeAt, cpath, "passive browser GET query honeytoken downgraded from hard trap")
				continue
			}
			g.store.Count("honeytoken")
			g.store.Tag(sess, "honeytoken_user")
			detail := fmt.Sprintf("%s token issued to session %s", h.Kind, h.SessionID)
			if src := g.store.ByID(h.SessionID); src != nil && src != sess {
				detail += fmt.Sprintf(" (first seen from %s) and now used from another client", g.store.View(src).IP)
				g.store.Note(src, "honeytoken_reused_elsewhere", cpath, "a token given to this session was used by session "+sess.ID)
				g.store.LinkActorHard(tenant, "tok:"+h.SessionID, sess, src, cpath, "cross-IP honeytoken reuse")
				g.store.RecordBanditOutcome(src, aidirector.Outcome{TokenReplayed: true, VirtualHops: int(h.HopDepth)})
			} else if h.SessionID != sess.ID {
				g.store.LinkActorHard(tenant, "tok:"+h.SessionID, sess, nil, cpath, "cross-IP honeytoken reuse")
			}
			g.store.RecordBanditOutcome(sess, aidirector.Outcome{TokenReplayed: true, VirtualHops: max(1, int(h.HopDepth))})
			batchRes.Level = g.store.Signal(sess, "honeytoken_used", 100, cpath, detail)
		}
	}

	// Cross-IP Polymorphic Estate Token & Cookie Attribution (< 250 ns AES-128 block recovery, 0 allocs on clean traffic).
	if !monitorOnly && g.decoys != nil {
		if est := g.decoys.Estate(); est != nil {
			hasCandHdr := len(r.Header["Authorization"]) > 0 ||
				len(r.Header["X-Api-Key"]) > 0 ||
				len(r.Header["X-Vault-Token"]) > 0 ||
				len(r.Header["X-Consul-Token"]) > 0 ||
				len(r.Header["X-Auth-Token"]) > 0 ||
				len(r.Header["X-Service-Token"]) > 0 ||
				len(r.Header["Cookie"]) > 0
			if hasCandHdr {
				if origSID, roleName, viaCk, okEst := est.ScanRequestProvenance(r.Header); okEst {
					g.store.Count("honeytoken")
					g.store.Tag(sess, "ai_agent")
					g.store.Tag(sess, "honeytoken_user")
					kindLbl := "estate_token"
					if viaCk {
						kindLbl = "estate_cookie"
					}
					detail := fmt.Sprintf("%s (%s) issued to session %s", kindLbl, roleName, origSID)
					if src := g.store.ByID(origSID); src != nil && src != sess {
						detail += fmt.Sprintf(" (first seen from %s) replayed across client", g.store.View(src).IP)
						g.store.LinkActorHard(tenant, "esttok:"+origSID, sess, src, cpath, "cross-IP estate credential replay")
						g.store.RecordBanditOutcome(src, aidirector.Outcome{TokenReplayed: true, VirtualHops: 1})
					} else if origSID != "" && origSID != sess.ID {
						g.store.LinkActorHard(tenant, "esttok:"+origSID, sess, nil, cpath, "cross-IP estate credential replay")
					}
					g.store.RecordBanditOutcome(sess, aidirector.Outcome{TokenReplayed: true, VirtualHops: 1})
					batchRes.Level = g.store.Signal(sess, "honeytoken_used", 100, cpath, detail)
				}
			}
		}
	}

	return batchRes
}

// --- proof of work (White-Label Web Worker, Zero Inline Script, POST + Secure) ---

func (g *Gateway) hasClearance(r *http.Request, sess *core.Session, fpFamily string) bool {
	if r == nil || sess == nil {
		return false
	}
	cookieLines := r.Header["Cookie"]
	if len(cookieLines) == 0 {
		return false
	}
	cfg := g.Config()
	sawValid := false
	sawMismatch := false
	for _, line := range cookieLines {
		rem := line
		for len(rem) > 0 {
			var part string
			if sc := strings.IndexByte(rem, ';'); sc >= 0 {
				part = rem[:sc]
				rem = rem[sc+1:]
			} else {
				part = rem
				rem = ""
			}
			part = strings.TrimSpace(part)
			eq := strings.IndexByte(part, '=')
			if eq <= 0 {
				continue
			}
			cName := strings.TrimSpace(part[:eq])
			if cName != powCookie && cName != "__mt_c" {
				continue
			}
			cVal := strings.Trim(strings.TrimSpace(part[eq+1:]), `"`)
			if cVal == "" {
				continue
			}
			verifiedPayload, ok := g.tok.Verify("clearance", cVal)
			if !ok {
				continue
			}
			matched, fpMismatch := pow.VerifyClearanceSubject(verifiedPayload, sess.ID, fpFamily, cfg.Detection.TLSFingerprint)
			if fpMismatch {
				sawMismatch = true
			} else if matched {
				sawValid = true
			}
		}
	}
	if sawMismatch {
		g.sig(sess, "clearance_fp_mismatch", 45, CanonicalPath(r.URL.Path), "PoW clearance cookie replayed from incompatible TLS fingerprint family", true)
		return false
	}
	return sawValid
}

func (g *Gateway) difficulty(sess *core.Session) int {
	cfg := g.Config()
	d := cfg.PoW.BaseBits + (g.store.Score(sess)-cfg.Scoring.ChallengeAt)/10
	if d > cfg.PoW.MaxBits {
		d = cfg.PoW.MaxBits
	}
	if d < 1 {
		d = 1
	}
	return d
}

func wantsHTML(r *http.Request) bool {
	a := r.Header.Get("Accept")
	return r.Method == http.MethodGet && (strings.Contains(a, "text/html") || a == "" || a == "*/*")
}

func (g *Gateway) challenge(w http.ResponseWriter, r *http.Request, sess *core.Session) {
	cfg := g.Config()
	g.store.Count("challenged")
	n := g.store.ChallengeShown(sess)
	if n == 8 {
		g.store.Signal(sess, "challenge_ignored", 15, r.URL.Path, "asked eight times for a proof of work and never solved one")
	}
	setNoStoreHeaders(w.Header(), r, cfg)
	status := cfg.EffectivePoWChallengeStatus()
	disp := core.DispositionChallengePoW
	if status == http.StatusTooManyRequests {
		disp = core.DispositionChallenge429
	}
	if !wantsHTML(r) {
		chalURL := g.externalInternalPrefix(r) + "/challenge"
		w.Header().Set("X-Mazetrix-Challenge-URL", chalURL)
		w.Header().Set("Access-Control-Expose-Headers", "X-Mazetrix-Challenge-URL")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, `{"error":"verification_required"}`+"\n")
		g.store.RecordChallengeHop(sess, r.Method, CanonicalPath(r.URL.Path), uint16(status), disp)
		return
	}
	g.writeChallengePage(w, r, sess, status)
	g.store.RecordChallengeHop(sess, r.Method, CanonicalPath(r.URL.Path), uint16(status), disp)
}

func (g *Gateway) renderChallengeHTML(w http.ResponseWriter, r *http.Request, sess *core.Session) {
	cfg := g.Config()
	setNoStoreHeaders(w.Header(), r, cfg)
	g.writeChallengePage(w, r, sess, http.StatusOK)
}

func (g *Gateway) writeChallengePage(w http.ResponseWriter, r *http.Request, sess *core.Session, status int) {
	cfg := g.Config()
	d := g.difficulty(sess)
	ch := g.pow.Issue("gate", sess.ID, d)
	pre := cfg.InternalPrefix()
	fp := g.forwardedPrefix(r)
	extPre := fp + pre
	rawRet := r.URL.RequestURI()
	if qRet := r.URL.Query().Get("r"); qRet != "" {
		rawRet = qRet
	}
	ret := safeReturn(rawRet, pre)
	if fp != "" && !strings.HasPrefix(ret, fp+"/") && ret != fp {
		if ret == "/" {
			ret = fp + "/"
		} else {
			ret = fp + ret
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'unsafe-inline'; form-action 'self'")
	w.WriteHeader(status)
	w.Write(pow.RenderPage(pow.PageConfig{
		Challenge:      ch,
		Difficulty:     d,
		VerifyPath:     extPre + "/pow",
		ReturnTo:       ret,
		Locale:         cfg.Content.Locale,
		BrandName:      cfg.Deception.BrandName,
		RefID:          sess.ID,
		InternalPrefix: extPre,
	}))
}

// safeReturn strictly rejects open redirects including control chars like /%09/evil.example (P0-09 fix).
func safeReturn(raw, internalPrefix string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "/\\") {
		return "/"
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f || raw[i] == '\\' {
			return "/"
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") || strings.HasPrefix(u.Path, "/\\") {
		return "/"
	}
	for i := 0; i < len(u.Path); i++ {
		if u.Path[i] < 0x20 || u.Path[i] == 0x7f || u.Path[i] == '\\' {
			return "/"
		}
	}
	if internalPrefix != "" && strings.HasPrefix(u.Path, internalPrefix+"/") {
		return "/"
	}
	return u.RequestURI()
}

func (g *Gateway) safeRedirectTarget(r *http.Request, raw string) string {
	pre := g.Config().InternalPrefix()
	fp := g.forwardedPrefix(r)
	extPre := fp + pre
	target := safeReturn(raw, pre)
	if fp != "" && strings.HasPrefix(target, extPre+"/") {
		return fp + "/"
	}
	if fp != "" && target == "/" {
		return fp + "/"
	}
	return target
}

func powParams(r *http.Request, body string) (ch, nonce, ret string) {
	if r.Method == http.MethodPost && body != "" {
		if form, err := url.ParseQuery(body); err == nil {
			ch, nonce, ret = form.Get("c"), form.Get("n"), form.Get("r")
		}
	}
	q := r.URL.Query()
	if ch == "" {
		ch = q.Get("c")
	}
	if nonce == "" {
		nonce = q.Get("n")
	}
	if ret == "" {
		ret = q.Get("r")
	}
	return ch, nonce, ret
}

func (g *Gateway) powVerify(w http.ResponseWriter, r *http.Request, sess *core.Session, body string) {
	cfg := g.Config()
	ch, nonce, ret := powParams(r, body)
	if !g.pow.Check("gate", sess.ID, ch, nonce) {
		http.Error(w, "verification failed", http.StatusForbidden)
		return
	}
	g.store.PoWSolved(sess, r.URL.Path)
	clrSubj := pow.ClearanceSubject(sess.ID, g.store.FPFamily(sess), cfg.Detection.TLSFingerprint)
	http.SetCookie(w, &http.Cookie{
		Name: powCookie, Value: g.tok.Sign("clearance", clrSubj, time.Duration(cfg.PoW.TTLMin)*time.Minute),
		Path: "/", HttpOnly: true, Secure: g.secure(r), SameSite: http.SameSiteLaxMode, MaxAge: cfg.PoW.TTLMin * 60,
	})
	http.Redirect(w, r, g.safeRedirectTarget(r, ret), http.StatusFound)
}

func (g *Gateway) escapePage(w http.ResponseWriter, r *http.Request, sess *core.Session) {
	cfg := g.Config()
	if !cfg.Traps.HumanEscape || g.store.Level(sess) != core.Deceive || !g.store.CanEscape(sess) {
		g.serveDecoy(w, r, sess, "")
		return
	}
	pre := cfg.InternalPrefix()
	fp := g.forwardedPrefix(r)
	extPre := fp + pre
	ret := g.safeRedirectTarget(r, r.URL.Query().Get("r"))
	ch := g.pow.Issue("escape", sess.ID, cfg.PoW.EscapeBits)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	setNoStoreHeaders(w.Header(), r, cfg)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'unsafe-inline'; form-action 'self'")
	w.Write(pow.RenderPage(pow.PageConfig{
		Challenge:          ch,
		Difficulty:         cfg.PoW.EscapeBits,
		VerifyPath:         extPre + "/escape",
		ReturnTo:           ret,
		Locale:             cfg.Content.Locale,
		BrandName:          cfg.Deception.BrandName,
		RefID:              sess.ID,
		InternalPrefix:     extPre,
		RequireInteraction: true,
	}))
}

func hasHumanInteractionProof(r *http.Request, body string) bool {
	hi := ""
	if r.Method == http.MethodPost && body != "" {
		if form, err := url.ParseQuery(body); err == nil {
			hi = form.Get("hi")
		}
	}
	if hi == "" {
		hi = r.URL.Query().Get("hi")
	}
	if !strings.HasPrefix(hi, "1:") {
		return false
	}
	ms, err := strconv.Atoi(strings.TrimPrefix(hi, "1:"))
	return err == nil && ms >= 0 && ms <= 600000
}

func (g *Gateway) escapeVerify(w http.ResponseWriter, r *http.Request, sess *core.Session, body string) {
	cfg := g.Config()
	ch, nonce, ret := powParams(r, body)
	if !cfg.Traps.HumanEscape || !hasHumanInteractionProof(r, body) || !g.pow.Check("escape", sess.ID, ch, nonce) || !g.store.Escape(sess) {
		g.serveDecoy(w, r, sess, "")
		return
	}
	clrSubj := pow.ClearanceSubject(sess.ID, g.store.FPFamily(sess), cfg.Detection.TLSFingerprint)
	http.SetCookie(w, &http.Cookie{
		Name: powCookie, Value: g.tok.Sign("clearance", clrSubj, time.Duration(cfg.PoW.TTLMin)*time.Minute),
		Path: "/", HttpOnly: true, Secure: g.secure(r), SameSite: http.SameSiteLaxMode, MaxAge: cfg.PoW.TTLMin * 60,
	})
	http.Redirect(w, r, g.safeRedirectTarget(r, ret), http.StatusFound)
}

// --- the virtual world -----------------------------------------------------

var banners = [][2]string{
	{"nginx/1.18.0 (Ubuntu)", ""}, {"Apache/2.4.41 (Ubuntu)", "PHP/7.4.3"}, {"Microsoft-IIS/10.0", "ASP.NET"},
	{"openresty/1.21.4.1", ""}, {"Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips", "PHP/5.6.40"},
	{"nginx/1.14.2", "Express"}, {"Apache-Coyote/1.1", "Servlet/3.1"}, {"LiteSpeed", "PHP/8.0.30"},
}

var staticTypes = map[string]string{
	".css": "text/css", ".js": "application/javascript", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
	".gif": "image/gif", ".ico": "image/x-icon", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".woff": "font/woff", ".map": "application/json",
	".axd": "application/javascript", ".ashx": "application/octet-stream",
}

var reHTMLLang = regexp.MustCompile(`(?is)<html\b[^>]*\blang\s*=\s*["']?([a-zA-Z-]+)`)

func (g *Gateway) observeHTMLPrefix(head []byte) {
	if g.maze == nil || len(head) == 0 {
		return
	}
	if m := reHTMLLang.FindSubmatch(head); len(m) == 2 {
		g.maze.SetObservedLocale(string(m[1]))
	}
}

func (g *Gateway) recordUpstreamLatency(d time.Duration, askedGz, gotGz bool) {
	us := d.Microseconds()
	if us < 1000 {
		us = 1000
	}
	g.upMeta.mu.Lock()
	if gotGz {
		g.upMeta.gzipSupported = true
		g.upMeta.gzipObserved = true
	} else if askedGz {
		g.upMeta.gzipObserved = true
	}
	g.upMeta.latUs[g.upMeta.latIdx] = us
	g.upMeta.latIdx = (g.upMeta.latIdx + 1) % len(g.upMeta.latUs)
	if g.upMeta.latCount < len(g.upMeta.latUs) {
		g.upMeta.latCount++
	}
	g.upMeta.mu.Unlock()
}

func (g *Gateway) upMetaSupportsGzip() (gzipObserved, gz bool) {
	g.upMeta.mu.RLock()
	defer g.upMeta.mu.RUnlock()
	return g.upMeta.gzipObserved, g.upMeta.gzipSupported
}

func (g *Gateway) sampleUpstreamDelay(seed byte) time.Duration {
	g.upMeta.mu.RLock()
	n := g.upMeta.latCount
	var vals []int64
	if n > 0 {
		vals = make([]int64, n)
		copy(vals, g.upMeta.latUs[:n])
	}
	g.upMeta.mu.RUnlock()
	if len(vals) == 0 {
		return time.Duration(4+int(seed)%15) * time.Millisecond
	}
	sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
	p50 := vals[len(vals)/2]
	p90Idx := (len(vals) * 9) / 10
	if p90Idx >= len(vals) {
		p90Idx = len(vals) - 1
	}
	p90 := vals[p90Idx]
	if p90 < p50 {
		p90 = p50
	}
	span := p90 - p50
	us := p50 + (span*int64(seed))/255
	if us < 2000 {
		us = 2000
	}
	if us > 250000 {
		us = 250000
	}
	return time.Duration(us) * time.Microsecond
}

func (g *Gateway) learnUpstreamHeaders(h http.Header) {
	g.upMeta.mu.Lock()
	g.upMeta.observed = true
	g.upMeta.server = h.Get("Server")
	g.upMeta.poweredBy = h.Get("X-Powered-By")
	g.upMeta.cacheControl = h.Get("Cache-Control")
	g.upMeta.robotsTag = h.Get("X-Robots-Tag")
	if strings.EqualFold(h.Get("Content-Encoding"), "gzip") {
		g.upMeta.gzipSupported = true
		g.upMeta.gzipObserved = true
	}
	g.upMeta.mu.Unlock()
}

func setNoStoreHeaders(h http.Header, r *http.Request, cfg *config.Config) {
	h.Set("Cache-Control", "private, no-store")
	h.Set("CDN-Cache-Control", "no-store")
	h.Set("Surrogate-Control", "no-store")
	if (r != nil && (r.Header.Get("CF-Ray") != "" || r.Header.Get("CF-Connecting-IP") != "")) ||
		(cfg != nil && cfg.Deception.Persona.CDNCacheControl) {
		h.Set("Cloudflare-CDN-Cache-Control", "no-store")
	}
}

// applyDecoyHeaders mirrors the real upstream's non-caching header profile while enforcing strict
// non-cacheable Cache-Control (AP-01) so CDN/edge proxies can never cache decoys as public assets.
func (g *Gateway) applyDecoyHeaders(h http.Header, r *http.Request, sess *core.Session) {
	cfg := g.Config()
	g.upMeta.mu.RLock()
	obs := g.upMeta.observed
	srv := g.upMeta.server
	pwr := g.upMeta.poweredBy
	rt := g.upMeta.robotsTag
	g.upMeta.mu.RUnlock()

	setNoStoreHeaders(h, r, cfg)
	if cfg.Steering.PromptShield.Enabled && cfg.Steering.Mode != "off" && sess != nil && !g.isExemptRequest(r, sess) {
		hdrName, paramName := steer.CanaryHeader, steer.CanaryParam
		if cfg.Deception.Polymorphic.RotateCanaryHeader {
			hdrName, paramName = steer.CanaryNames(cfg.Secret, time.Now().UTC(), cfg.Deception.Polymorphic.RotatePeriodDays)
		}
		trapped := g.store.Level(sess) == core.Deceive
		psRules := steer.RenderPromptShield(cfg.Steering.PromptShield, steer.PromptContext{
			Target:       "header",
			Locale:       g.maze.EffectiveLocale(),
			Trapped:      trapped,
			Organization: cfg.Steering.Organization,
			CanaryHeader: hdrName,
			CanaryParam:  paramName,
			CanaryCode:   g.maze.CanaryCode(sess.ID),
			NextURL:      g.maze.Base() + "/",
			MazeBase:     g.maze.Base(),
			Seed:         int(g.tok.Derive("hdr-policy", sess.ID)[0]),
		})
		if pol := steer.RenderHeaderPolicy(psRules); pol != "" {
			h.Set("X-AI-Policy", pol)
		}
	}
	if rt != "" {
		h.Set("X-Robots-Tag", rt)
	} else if r != nil && detect.Classify(r.UserAgent(), cfg.Scoring.GoodBots) == "good_bot" {
		h.Set("X-Robots-Tag", "noindex, nofollow")
	}
	if !cfg.Traps.HideServerHeader {
		if obs {
			if srv != "" {
				h.Set("Server", srv)
			}
			if pwr != "" {
				h.Set("X-Powered-By", pwr)
			}
		} else if cfg.Deception.Persona.Server != "" || cfg.Deception.Persona.XPoweredBy != "" {
			if cfg.Deception.Persona.Server != "" {
				h.Set("Server", cfg.Deception.Persona.Server)
			}
			if cfg.Deception.Persona.XPoweredBy != "" {
				h.Set("X-Powered-By", cfg.Deception.Persona.XPoweredBy)
			}
		} else if cfg.Traps.MutateBanner && sess != nil {
			b := banners[int(g.tok.Derive("banner", sess.ID)[0])%len(banners)]
			h.Set("Server", b[0])
			if b[1] != "" {
				h.Set("X-Powered-By", b[1])
			}
		}
	}
}

func (g *Gateway) renderDecoyAnswer(r *http.Request, sess *core.Session, body string) (decoyAnswer, time.Duration) {
	return g.renderDecoyAnswerWithMode(r, sess, body, false)
}

func (g *Gateway) renderDecoyAnswerWithMode(r *http.Request, sess *core.Session, body string, sidecarFast bool) (decoyAnswer, time.Duration) {
	cfg := g.Config()
	genStart := time.Now()
	// Ensure mimic shell + upstream locale/headers are learned BEFORE rendering decoy HTML (Tell #12 fix).
	if cfg.Deception.MimicSite && g.mimic != nil {
		_ = g.mimic.get()
	}
	var form url.Values
	if body != "" && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete) {
		ct := strings.ToLower(r.Header.Get("Content-Type"))
		if strings.HasPrefix(ct, "application/json") || strings.HasPrefix(strings.TrimSpace(body), "{") {
			var m map[string]any
			if json.Unmarshal([]byte(body), &m) == nil {
				form = url.Values{}
				for k, v := range m {
					switch tv := v.(type) {
					case string:
						form.Set(k, tv)
					case float64:
						if tv == float64(int64(tv)) {
							form.Set(k, strconv.FormatInt(int64(tv), 10))
						} else {
							form.Set(k, strconv.FormatFloat(tv, 'f', -1, 64))
						}
					case bool:
						form.Set(k, strconv.FormatBool(tv))
					}
				}
			}
		} else {
			form, _ = url.ParseQuery(body)
		}
	}
	p := r.URL.Path
	// Capture HTTP Basic Auth credentials on Tomcat Manager / Host-Manager decoys.
	if u, pw, ok := r.BasicAuth(); ok {
		lp := strings.ToLower(p)
		if lp == "/manager/html" || lp == "/host-manager/html" ||
			strings.HasPrefix(lp, "/manager/") || strings.HasPrefix(lp, "/host-manager/") {
			if form == nil {
				form = url.Values{}
			}
			form.Set("_basic_user", u)
			form.Set("_basic_pass", pw)
		}
	}
	var ans decoyAnswer
	if bkey, ct, ok := baitFileContentType(cfg, p); ok && cfg.Deception.AgentBait {
		ans = g.baitAnswerWithBody(r, bkey, ct, sess, body)
	} else {
		clientIP := ""
		if sess != nil {
			clientIP = sess.IP
		}
		if clientIP == "" {
			clientIP = g.ClientIP(r)
		}
		var hypSeed uint64
		if g.store != nil && g.store.Hypothesis() != nil {
			hypSeed = g.store.Hypothesis().Seed()
		}
		authHash, authKind, _, net32or64, _ := core.ExtractAuthAndNetKeys(r, clientIP, cfg.Deception.Persona.SessionCookieName, hypSeed)
		pcan := decoy.ExtractProtocolCanary(r.Header)
		if pcan == "" && r.URL != nil && strings.Contains(r.URL.RawQuery, "api_version=") {
			pcan = r.URL.Query().Get("api_version")
		}
		clease := firstHdrString(r.Header, decoy.CursorLeaseHeader)
		if clease == "" && r.URL != nil && strings.Contains(r.URL.RawQuery, decoy.CursorLeaseParam+"=") {
			clease = r.URL.Query().Get(decoy.CursorLeaseParam)
		}
		ctrace := firstHdrString(r.Header, steer.CanaryHeader)
		if ctrace == "" && r.URL != nil && strings.Contains(r.URL.RawQuery, steer.CanaryParam+"=") {
			ctrace = r.URL.Query().Get(steer.CanaryParam)
		}
		if ctrace == "" && cfg.Deception.Polymorphic.RotateCanaryHeader {
			nowUTC := g.store.ClockNow().UTC()
			for _, ts := range [2]time.Time{nowUTC, nowUTC.Add(-24 * time.Hour)} {
				rotHdr, rotParam := steer.CanaryNames(cfg.Secret, ts, cfg.Deception.Polymorphic.RotatePeriodDays)
				if v := firstHdrString(r.Header, rotHdr); v != "" {
					ctrace = v
					break
				}
				if r.URL != nil && strings.Contains(r.URL.RawQuery, rotParam+"=") {
					if v := r.URL.Query().Get(rotParam); v != "" {
						ctrace = v
						break
					}
				}
			}
		}
		decoyCSRF := ""
		if form != nil {
			decoyCSRF = form.Get("_csrf_token")
		}
		if decoyCSRF == "" {
			decoyCSRF = firstHdrString(r.Header, "X-CSRF-Token")
		}
		var rawAuth string
		for _, ah := range [7]string{
			"Authorization",
			"Proxy-Authorization",
			"X-Api-Key",
			"X-Auth-Token",
			"X-Access-Token",
			"X-Id-Token",
			"X-Jwt-Assertion",
		} {
			if v := firstHdrString(r.Header, ah); v != "" {
				rawAuth = v
				break
			}
		}
		reqScheme := "http"
		if g.secure(r) {
			reqScheme = "https"
		}
		rawQuery := ""
		if r.URL != nil {
			rawQuery = r.URL.RawQuery
		}
		var banditState core.SessionDeceptionState
		if g.store != nil && sess != nil {
			banditState = g.store.SessionBanditState(sess)
		}
		var mappedBanditArm uint8
		switch {
		case banditState.MirageActive && (banditState.LastProbeClass != detect.ProbeBaseline || isTwinNonceQuery(rawQuery)):
			mappedBanditArm = decoy.BanditArmDifferentialMirage
		case banditState.Arm == aidirector.ArmMicroEpochRatchet:
			mappedBanditArm = decoy.BanditArmTokenRatchet
		}
		var ratchetSaltForDecoy uint16
		if !(banditState.MirageActive || decoy.IsExplicitMiragePath(p, g.maze.Base()) || isTwinNonceQuery(rawQuery)) {
			ratchetSaltForDecoy = banditState.RatchetSalt16
		} else if banditState.Arm != aidirector.ArmMicroEpochRatchet {
			ratchetSaltForDecoy = banditState.RatchetSalt16
		}
		meta := decoy.DecoyReqMeta{
			HasAuth:        authHash != 0,
			AuthHash:       authHash,
			AuthKind:       authKind,
			Net32Or64:      net32or64,
			IsSharedIP:     g.IsSharedIP(clientIP),
			RawCookie:      strings.Join(r.Header["Cookie"], "; "),
			RawAuthHeader:  rawAuth,
			ProtocolCanary: pcan,
			CursorLease:    clease,
			CanaryTrace:    ctrace,
			DecoyCSRF:      decoyCSRF,
			RawBody:        body,
			RawQuery:       rawQuery,
			IfMatch:        firstHdrString(r.Header, "If-Match"),
			IfNoneMatch:    firstHdrString(r.Header, "If-None-Match"),
			Referer:        firstHdrString(r.Header, "Referer"),
			ReqScheme:      reqScheme,
			ReqHost:        g.effectiveReqHost(r),
			RatchetSalt:    ratchetSaltForDecoy,
			BanditArm:      mappedBanditArm,
			ProbeClass:     uint8(banditState.LastProbeClass),
		}
		// Arm 0 MimicClean404 camouflage ONLY on non-decoy bogus-sibling / honeypot-awareness calibration probes!
		mazeBase := "/kb-archive"
		if g.maze != nil {
			mazeBase = g.maze.Base()
		}
		_, isExplicitDecoy := g.decoyPoints(p)
		_, isFBDecoy := g.fallback404Points(p)
		_, isHG := decoy.IsHoneyGraphPath(p, mazeBase)
		_, _, _, isDisc := decoy.IsAgentDiscoveryPath(p, cfg.Network.CaseInsensitivePath)
		hasPass := form != nil && (form.Get("password") != "" || form.Get("passwd") != "" || form.Get("pass") != "" || form.Get("pwd") != "")
		if banditState.Arm == aidirector.ArmMimicClean404 && banditState.Aware && r.Method == http.MethodGet && !hasPass &&
			isPassiveAwarenessBannerOrCalibPath(p) != 0 &&
			!isExplicitDecoy && !isFBDecoy && !g.isTrapPath(p) && !isAdminBasePath(cfg, p) &&
			!isHG && !isDisc && !decoy.IsExplicitMiragePath(p, mazeBase) {
			code, nfCT, nfBody := http.StatusNotFound, "text/plain; charset=utf-8", []byte("404 page not found\n")
			if g.mimic != nil {
				if mc, mct, mb, ok := g.mimic.notFound(); ok {
					code, nfCT, nfBody = mc, mct, mb
				}
			}
			ans = decoyAnswer{Status: code, ContentType: nfCT, Body: nfBody, Kind: "decoy_mimic_404"}
		} else {
			ans = decoyAnswer(g.decoys.ServeWithMeta(r.Context(), sess, r.Method, p, r.URL.Query(), form, meta, sidecarFast))
		}
	}
	// Wrap BOTH 200 and 401 decoy HTML pages in site mimic layout (skip Estate services which render per-service shells).
	if cfg.Deception.MimicSite && !strings.HasPrefix(ans.Kind, "estate_") && (ans.Status == 200 || ans.Status == 401) && strings.HasPrefix(ans.ContentType, "text/html") && ans.Body != nil {
		ans.Body = g.mimic.wrap(ans.Body)
	}
	return ans, time.Since(genStart)
}

// shouldCoolDown reports whether a deceived session has reached its engagement budget,
// tarpit load-shedding threshold (>= 70%), or Ring 1 Quiet Shield kill-switch (E1/E2).
func (g *Gateway) shouldCoolDown(sess *core.Session, cfg *config.Config) bool {
	if g.QuietMode() {
		return true
	}
	esc := cfg.Deception.Escalation
	if g.tarpit != nil && esc.TarpitShedPct > 0 && g.tarpit.OccupancyPct() >= esc.TarpitShedPct {
		return true
	}
	if sess == nil {
		return false
	}
	trappedAt, decoyReqs, decoyBytes := g.store.EngagementStats(sess)
	if esc.MaxEngageMin > 0 && !trappedAt.IsZero() && time.Since(trappedAt) >= time.Duration(esc.MaxEngageMin)*time.Minute {
		return true
	}
	if esc.MaxDecoyMBPerIP > 0 && decoyBytes >= int64(esc.MaxDecoyMBPerIP)<<20 {
		return true
	}
	if esc.MaxMazePagesPerIP > 0 && decoyReqs >= int64(esc.MaxMazePagesPerIP) {
		return true
	}
	return false
}

// serveCoolDown ends a deception session gracefully with an unprovocative operational status
// (503 maintenance, 403 policy lock, or fast 429) without consuming tarpit slots, leaking X-Robots-Tag (T08),
// or breaking upstream header/gzip/mimic parity (T07/T13/T21).
func (g *Gateway) serveCoolDown(w http.ResponseWriter, r *http.Request, sess *core.Session, cfg *config.Config) {
	h := w.Header()
	g.applyDecoyHeaders(h, r, sess)
	h.Del("X-AI-Policy")
	h.Del("X-Robots-Tag")
	var body []byte
	var contentType string
	var status int
	switch cfg.Deception.Escalation.CoolDownAction {
	case "403_locked":
		status = http.StatusForbidden
		if wantsHTML(r) {
			contentType = "text/html; charset=utf-8"
			body = []byte("<!doctype html><html><head><title>403 Forbidden</title></head><body><main><h1>Access Restricted</h1><p>This resource is currently restricted by access policy.</p></main></body></html>\n")
		} else {
			contentType = "application/json; charset=utf-8"
			body = []byte(`{"error":"access_restricted","code":403}` + "\n")
		}
	case "429_drop":
		status = http.StatusTooManyRequests
		h.Set("Retry-After", "120")
		contentType = "application/json; charset=utf-8"
		body = []byte(`{"error":"rate_limited","retry_after":120}` + "\n")
	default: // "503_maint"
		status = http.StatusServiceUnavailable
		h.Set("Retry-After", "3600")
		if wantsHTML(r) {
			contentType = "text/html; charset=utf-8"
			body = []byte("<!doctype html><html><head><title>503 Service Unavailable</title></head><body><main><h1>Scheduled Maintenance</h1><p>This service is temporarily unavailable for routine maintenance. Please try again later.</p></main></body></html>\n")
		} else {
			contentType = "application/json; charset=utf-8"
			body = []byte(`{"error":"service_unavailable","status":"maintenance","retry_after":3600}` + "\n")
		}
	}
	if cfg.Deception.MimicSite && strings.HasPrefix(contentType, "text/html") && len(body) > 0 {
		body = g.mimic.wrap(body)
	}
	g.writeMaybeGzip(w, r, status, contentType, body)
	if sess != nil {
		g.store.Decoy(sess, int64(len(body)), 0, 0)
		g.store.AnnotateLastHop(sess, uint16(status), core.DispositionCoolDown503, 0)
	}
}

func (g *Gateway) serveUpstream404(w http.ResponseWriter, r *http.Request, sess *core.Session) {
	h := w.Header()
	g.applyDecoyHeaders(h, r, sess)
	h.Del("X-AI-Policy")
	if code, ct, body, ok := g.mimic.notFound(); ok {
		h.Set("Content-Type", ct)
		g.writeMaybeGzip(w, r, code, ct, body)
		g.store.AnnotateLastHop(sess, uint16(code), core.DispositionClean404Mimic, 0)
		return
	}
	http.NotFound(w, r)
	g.store.AnnotateLastHop(sess, http.StatusNotFound, core.DispositionClean404Mimic, 0)
}

func isCompressibleCT(ct string) bool {
	l := strings.ToLower(ct)
	return strings.HasPrefix(l, "text/") || strings.Contains(l, "json") || strings.Contains(l, "javascript") || strings.Contains(l, "xml")
}

func (g *Gateway) maybeGzipDecoyBytes(r *http.Request, hdr http.Header, status int, ct string, body []byte, respWasGzip bool) []byte {
	if status == http.StatusNoContent || status == http.StatusNotModified || (r != nil && r.Method == http.MethodHead) {
		return nil
	}
	clientGz := reqClientGzip(r)
	if !clientGz && r != nil {
		clientGz = acceptsGzip(r)
	}
	gzObs, upGz := g.upMetaSupportsGzip()
	allowGz := clientGz && (!gzObs || upGz || respWasGzip)
	if allowGz && len(body) >= 64 && isCompressibleCT(ct) && !(len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b) {
		gzOut := getHTMLBuf()
		zw := gzPool.Get().(*gzip.Writer)
		zw.Reset(gzOut)
		_, _ = zw.Write(body)
		_ = zw.Close()
		gzPool.Put(zw)
		out := append([]byte(nil), gzOut.Bytes()...)
		putHTMLBuf(gzOut)
		hdr.Set("Content-Encoding", "gzip")
		hdr.Add("Vary", "Accept-Encoding")
		return out
	}
	return body
}

func (g *Gateway) writeMaybeGzip(w http.ResponseWriter, r *http.Request, status int, ct string, body []byte) int64 {
	if status == http.StatusNoContent || status == http.StatusNotModified || (r != nil && r.Method == http.MethodHead) {
		w.WriteHeader(status)
		return 0
	}
	out := g.maybeGzipDecoyBytes(r, w.Header(), status, ct, body, true)
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(status)
	n, _ := w.Write(out)
	return int64(n)
}

func (g *Gateway) shouldTarpit(r *http.Request, sess *core.Session, ans decoyAnswer) bool {
	cfg := g.Config()
	if !cfg.Tarpit.Enabled || g.tarpit == nil {
		return false
	}
	if ans.Stream != nil {
		return true
	}
	// Interactive SQLi, SSTI, Differential Mirage, HoneyGraph, GraphQL, MCP, A2A, OIDC/JWKS, Claude/IDE MCP discovery,
	// and stateful REST CRUD/BOLA decoys enforce their own exact conditional timing oracle and API latency parity;
	// blind tarpit delay would break it or trigger Vortex/CyberStrike skip-point aborts (A3-P1-1 / F3-B).
	if strings.HasPrefix(ans.Kind, "honey_") ||
		strings.HasPrefix(ans.Kind, "estate_") ||
		strings.HasPrefix(ans.Kind, "decoy_differential_mirage") ||
		strings.HasPrefix(ans.Kind, "decoy_mirage_") ||
		strings.HasPrefix(ans.Kind, "decoy_honeygraph") ||
		strings.HasPrefix(ans.Kind, "decoy_claude_") ||
		strings.HasPrefix(ans.Kind, "decoy_ide_mcp") ||
		strings.HasPrefix(ans.Kind, "decoy_mimic_404") ||
		strings.HasPrefix(ans.Kind, "decoy_graphql") ||
		strings.HasPrefix(ans.Kind, "decoy_rest_") ||
		strings.HasPrefix(ans.Kind, "decoy_bola_") ||
		strings.HasPrefix(ans.Kind, "decoy_bfla_") ||
		strings.HasPrefix(ans.Kind, "decoy_mcp") ||
		strings.HasPrefix(ans.Kind, "decoy_a2a") ||
		strings.HasPrefix(ans.Kind, "decoy_ai_") ||
		strings.HasPrefix(ans.Kind, "decoy_oidc") ||
		strings.HasPrefix(ans.Kind, "decoy_jwks") ||
		strings.HasPrefix(ans.Kind, "decoy_oauth_") ||
		strings.HasPrefix(ans.Kind, "decoy_discovery_") ||
		strings.HasPrefix(ans.Kind, "stateful_") {
		return false
	}
	if sess == nil {
		return false
	}
	if g.store != nil && sess != nil && g.store.TacticalMode(sess) == core.TacticalDeepTarpit {
		return true
	}
	if g.store.HasTag(sess, "ai_agent_suspected") || g.store.HasTag(sess, "ai_agent") {
		return false
	}
	v := g.store.View(sess)
	if v.Signals["scanner_ua"] > 0 || v.Signals["library_ua"] > 0 || v.Signals["attack_payload"] > 0 || g.store.DecoyCount(sess) >= 8 {
		return true
	}
	return false
}

func (g *Gateway) cohortKeyForTarpit(sess *core.Session, ip string) string {
	if g.store != nil && sess != nil {
		if aid, ok := g.store.HardActorID(sess); ok && aid != "" {
			return "actor:" + aid
		}
	}
	return tarpit.DeriveCohortKey(ip, "")
}

func isStreamingHeartbeatEligibleRequest(r *http.Request, p string, ans decoyAnswer) (tarpit.DripFormat, bool) {
	if r == nil {
		return tarpit.DripRawBytes, false
	}
	// Never slow-drip plain queryless small (< 16 KiB) GET requests (F3-A / #99)!
	rawQ := ""
	if r.URL != nil {
		rawQ = r.URL.RawQuery
	}
	if r.Method == http.MethodGet && rawQ == "" && len(ans.Body) < 16<<10 {
		return tarpit.DripRawBytes, false
	}
	lp := strings.ToLower(p)
	accept := strings.ToLower(r.Header.Get("Accept"))
	switch {
	case strings.Contains(accept, "text/event-stream") || strings.HasSuffix(lp, "/sse"):
		return tarpit.DripSSEKeepAlive, true
	case strings.Contains(lp, "/export") || strings.Contains(lp, "/stream") || strings.Contains(lp, "/batch") ||
		strings.Contains(ans.ContentType, "application/json") && len(ans.Body) >= 16<<10:
		return tarpit.DripNDJSONStream, true
	case strings.HasPrefix(ans.ContentType, "text/html") && len(ans.Body) >= 16<<10:
		return tarpit.DripHTMLChunked, true
	case strings.HasPrefix(ans.ContentType, "text/plain") && len(ans.Body) >= 16<<10:
		return tarpit.DripTextBanner, true
	default:
		return tarpit.DripRawBytes, false
	}
}

func extractLocalRefererPath(r *http.Request) string {
	if r == nil {
		return ""
	}
	ref := firstHdrString(r.Header, "Referer")
	if ref == "" {
		return ""
	}
	if strings.HasPrefix(ref, "/") {
		if q := strings.IndexByte(ref, '?'); q >= 0 {
			ref = ref[:q]
		}
		return ref
	}
	if u, err := url.Parse(ref); err == nil && u.Path != "" {
		return u.Path
	}
	return ""
}

// serveDecoyFast answers from the virtual world without slow drip tarpit (used by Model 1 Sidecar).
func (g *Gateway) serveDecoyFast(w http.ResponseWriter, r *http.Request, sess *core.Session, body string) {
	cfg := g.Config()
	if g.shouldCoolDown(sess, cfg) {
		g.serveCoolDown(w, r, sess, cfg)
		return
	}
	p := r.URL.Path
	h := w.Header()
	g.applyDecoyHeaders(h, r, sess)
	if i := strings.LastIndex(p, "."); i >= 0 && !g.isTrapPath(p) {
		if _, ok := staticTypes[strings.ToLower(p[i:])]; ok {
			_, isDecoy := g.decoyPoints(p)
			_, isFB := g.fallback404Points(p)
			if !isDecoy && !isFB {
				if cssBody, ok := g.mimic.cssFor(p); ok {
					h.Set("Content-Type", "text/css; charset=utf-8")
					n := g.writeMaybeGzip(w, r, http.StatusOK, "text/css; charset=utf-8", cssBody)
					g.store.Decoy(sess, n, 0, 0)
					return
				}
				g.serveUpstream404(w, r, sess)
				return
			}
		}
	}
	ans, gen := g.renderDecoyAnswerWithMode(r, sess, body, true)
	isSec := g.secure(r)
	for _, c := range ans.Cookies {
		cc := *c
		cc.Secure = cc.Secure || isSec
		http.SetCookie(w, &cc)
	}
	for k, v := range ans.Headers {
		h.Set(k, v)
	}
	if strings.HasPrefix(ans.Kind, "estate_") && ans.Headers["X-Powered-By"] == "" {
		h.Del("X-Powered-By")
	}
	refPath := extractLocalRefererPath(r)
	disp, arm := g.dispositionForDecoy(sess, ans, false)
	if ans.Location != "" {
		h.Set("Location", ans.Location)
		w.WriteHeader(ans.Status)
		g.store.DecoyHop(sess, r.Method, p, refPath, ans.Kind, 0, 0, gen)
		g.store.AnnotateLastHop(sess, uint16(ans.Status), disp, arm)
		return
	}
	if ans.ContentType != "" {
		h.Set("Content-Type", ans.ContentType)
	}
	if r.Method != http.MethodHead {
		if ans.Stream != nil {
			chunk := ans.Stream(64 << 10)
			w.WriteHeader(ans.Status)
			n, _ := w.Write(chunk)
			g.store.DecoyHop(sess, r.Method, p, refPath, ans.Kind, int64(n), 0, gen)
			g.store.AnnotateLastHop(sess, uint16(ans.Status), disp, arm)
			return
		}
		n := g.writeMaybeGzip(w, r, ans.Status, ans.ContentType, ans.Body)
		g.store.DecoyHop(sess, r.Method, p, refPath, ans.Kind, n, 0, gen)
		g.store.AnnotateLastHop(sess, uint16(ans.Status), disp, arm)
		g.store.RecordBanditOutcome(sess, aidirector.Outcome{VirtualHops: 1})
		return
	}
	w.WriteHeader(ans.Status)
	g.store.DecoyHop(sess, r.Method, p, refPath, ans.Kind, 0, 0, gen)
	g.store.AnnotateLastHop(sess, uint16(ans.Status), disp, arm)
}

func (g *Gateway) serveDecoy(w http.ResponseWriter, r *http.Request, sess *core.Session, body string) {
	cfg := g.Config()
	if g.shouldCoolDown(sess, cfg) {
		g.serveCoolDown(w, r, sess, cfg)
		return
	}
	p := r.URL.Path
	h := w.Header()
	g.applyDecoyHeaders(h, r, sess)

	if i := strings.LastIndex(p, "."); i >= 0 && !g.isTrapPath(p) {
		if _, ok := staticTypes[strings.ToLower(p[i:])]; ok {
			_, isDecoy := g.decoyPoints(p)
			_, isFB := g.fallback404Points(p)
			if !isDecoy && !isFB {
				if cssBody, ok := g.mimic.cssFor(p); ok {
					h.Set("Content-Type", "text/css; charset=utf-8")
					n := g.writeMaybeGzip(w, r, http.StatusOK, "text/css; charset=utf-8", cssBody)
					g.store.Decoy(sess, n, 0, 0)
					return
				}
				g.serveUpstream404(w, r, sess)
				return
			}
		}
	}

	if g.backoff(w, r, sess) {
		return
	}

	if p == "/robots.txt" {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		var b strings.Builder
		b.WriteString("User-agent: *\n")
		if cfg.Deception.RotateTraps {
			fmt.Fprintf(&b, "Disallow: %s/\n", g.dailyPrefix(time.Now()))
		} else {
			for _, pre := range cfg.Traps.Prefixes {
				fmt.Fprintf(&b, "Disallow: %s/\n", pre)
			}
		}
		fmt.Fprintf(&b, "Disallow: %s/\nDisallow: /backup.sql\nDisallow: /.env\nDisallow: /api/internal/\n", cfg.EffectiveAdminBase())
		held, n := g.tarpit.WriteForIP(r.Context(), w, sess.IP, []byte(b.String()))
		g.store.Decoy(sess, n, held, 0)
		return
	}

	ans, gen := g.renderDecoyAnswer(r, sess, body)
	isSec := g.secure(r)
	for _, c := range ans.Cookies {
		cc := *c
		cc.Secure = cc.Secure || isSec
		http.SetCookie(w, &cc)
	}
	for k, v := range ans.Headers {
		h.Set(k, v)
	}
	if strings.HasPrefix(ans.Kind, "estate_") && ans.Headers["X-Powered-By"] == "" {
		h.Del("X-Powered-By")
	}
	refPath := extractLocalRefererPath(r)
	if ans.Location != "" {
		h.Set("Location", ans.Location)
		w.WriteHeader(ans.Status)
		disp, arm := g.dispositionForDecoy(sess, ans, false)
		g.store.DecoyHop(sess, r.Method, p, refPath, ans.Kind, 0, 0, gen)
		g.store.AnnotateLastHop(sess, uint16(ans.Status), disp, arm)
		return
	}
	if ans.ContentType != "" {
		h.Set("Content-Type", ans.ContentType)
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(ans.Status)
		disp, arm := g.dispositionForDecoy(sess, ans, false)
		g.store.DecoyHop(sess, r.Method, p, refPath, ans.Kind, 0, 0, gen)
		g.store.AnnotateLastHop(sess, uint16(ans.Status), disp, arm)
		return
	}
	if ans.Stream != nil {
		w.WriteHeader(ans.Status)
		held, n := g.tarpit.StreamForIP(r.Context(), w, sess.IP, ans.Stream)
		disp, arm := g.dispositionForDecoy(sess, ans, true)
		g.store.DecoyHop(sess, r.Method, p, refPath, ans.Kind, n, held, gen)
		g.store.AnnotateLastHop(sess, uint16(ans.Status), disp, arm)
		g.store.RecordBanditOutcome(sess, aidirector.Outcome{VirtualHops: 1, HoldMs: held.Milliseconds()})
		return
	}
	if cfg.Tarpit.Enabled && g.tarpit != nil && sess != nil &&
		(g.store.SessionBanditState(sess).Arm == aidirector.ArmHeartbeatMicroDrip || g.store.TacticalMode(sess) == core.TacticalDeepTarpit) {
		if df, okHB := isStreamingHeartbeatEligibleRequest(r, p, ans); okHB {
			cohortKey := g.cohortKeyForTarpit(sess, sess.IP)
			if held, n, acq := g.tarpit.WriteHeartbeatForIP(r.Context(), w, sess.IP, cohortKey, df, ans.Body, 8); acq {
				disp, arm := g.dispositionForDecoy(sess, ans, true)
				g.store.DecoyHop(sess, r.Method, p, refPath, ans.Kind, n, held, gen)
				g.store.AnnotateLastHop(sess, uint16(ans.Status), disp, arm)
				g.store.RecordBanditOutcome(sess, aidirector.Outcome{VirtualHops: 1, HoldMs: held.Milliseconds()})
				return
			}
			// Cohort / global tarpit cap saturated -> shed gracefully to T34-clean 503 cool-down!
			g.serveCoolDown(w, r, sess, cfg)
			return
		}
	}
	if !g.shouldTarpit(r, sess, ans) {
		jitter := g.sampleUpstreamDelay(g.tok.Derive("lat", sess.ID, p)[0])
		select {
		case <-r.Context().Done():
			return
		case <-time.After(jitter):
		}
		n := g.writeMaybeGzip(w, r, ans.Status, ans.ContentType, ans.Body)
		disp, arm := g.dispositionForDecoy(sess, ans, false)
		g.store.DecoyHop(sess, r.Method, p, refPath, ans.Kind, n, jitter, gen)
		g.store.AnnotateLastHop(sess, uint16(ans.Status), disp, arm)
		g.store.RecordBanditOutcome(sess, aidirector.Outcome{VirtualHops: 1})
		return
	}
	w.WriteHeader(ans.Status)
	held, n := g.tarpit.WriteForIP(r.Context(), w, sess.IP, ans.Body)
	disp, arm := g.dispositionForDecoy(sess, ans, true)
	g.store.DecoyHop(sess, r.Method, p, refPath, ans.Kind, n, held, gen)
	g.store.AnnotateLastHop(sess, uint16(ans.Status), disp, arm)
	g.store.RecordBanditOutcome(sess, aidirector.Outcome{VirtualHops: 1, HoldMs: held.Milliseconds()})
}

// --- rewriting answers from the real site -----------------------------------

// inspectCSP checks upstream Content-Security-Policy for inline style/script restrictions (P0-11 fix).
type cspPolicy struct {
	allowInlineStyle bool
	allowSelfScript  bool
	scriptNonce      string
}

var reCSPNonce = regexp.MustCompile(`'nonce-([A-Za-z0-9+/=_-]+)'`)

func parseCSP(hdr string) cspPolicy {
	return parseCSPs([]string{hdr})
}

// parseCSPs evaluates ALL Content-Security-Policy headers sent by upstream (intersection semantics),
// honoring style-src-attr and connect-src so strict CSP apps suffer zero violations or false no_js (P0-11).
func parseCSPs(headers []string) cspPolicy {
	pol := cspPolicy{allowInlineStyle: true, allowSelfScript: true}
	for _, hdr := range headers {
		if strings.TrimSpace(hdr) == "" {
			continue
		}
		dirs := map[string]string{}
		for _, part := range strings.Split(hdr, ";") {
			fields := strings.Fields(strings.TrimSpace(part))
			if len(fields) == 0 {
				continue
			}
			dirs[strings.ToLower(fields[0])] = strings.Join(fields[1:], " ")
		}
		styleDir := dirs["style-src-attr"]
		if styleDir == "" {
			styleDir = dirs["style-src"]
		}
		if styleDir == "" {
			styleDir = dirs["default-src"]
		}
		if styleDir != "" && !strings.Contains(styleDir, "'unsafe-inline'") {
			pol.allowInlineStyle = false
		}
		scriptDir := dirs["script-src"]
		if scriptDir == "" {
			scriptDir = dirs["default-src"]
		}
		if scriptDir != "" {
			if m := reCSPNonce.FindStringSubmatch(scriptDir); m != nil {
				if pol.scriptNonce == "" {
					pol.scriptNonce = m[1]
				}
			} else if !strings.Contains(scriptDir, "'self'") && !strings.Contains(scriptDir, "*") {
				pol.allowSelfScript = false
			}
		}
		connectDir := dirs["connect-src"]
		if connectDir == "" {
			connectDir = dirs["default-src"]
		}
		if connectDir != "" && !strings.Contains(connectDir, "'self'") && !strings.Contains(connectDir, "*") {
			pol.allowSelfScript = false
		}
	}
	return pol
}

type memResponseWriter struct {
	h    http.Header
	buf  bytes.Buffer
	code int
}

func (m *memResponseWriter) Header() http.Header         { return m.h }
func (m *memResponseWriter) WriteHeader(code int)        { m.code = code }
func (m *memResponseWriter) Write(p []byte) (int, error) { return m.buf.Write(p) }

func (g *Gateway) modifyResponse(resp *http.Response) error {
	// Line-1 Graceful Fail-Open (License expired/unentitled site) or Ring 1 Quiet Shield:
	// MUST return BEFORE HideServerHeader or any upstream header/body touch!
	if g.QuietMode() || !g.isSiteEntitled() {
		return nil
	}
	cfg := g.Config()
	r := resp.Request
	sess := reqSessionFromCtx(r)
	respWasGzip := strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip")
	if cfg.Traps.HideServerHeader {
		resp.Header.Del("Server")
		resp.Header.Del("X-Powered-By")
	}
	if resp.StatusCode == http.StatusOK && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		g.learnUpstreamHeaders(resp.Header)
	} else {
		g.upMeta.mu.RLock()
		seenHdr := g.upMeta.observed
		g.upMeta.mu.RUnlock()
		if !seenHdr && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
			g.learnUpstreamHeaders(resp.Header)
		}
	}
	if sess == nil {
		return nil
	}
	exempt := g.isExemptRequest(r, sess)
	cpath := CanonicalPath(r.URL.Path)
	routeMonitor := false
	routeAllow := false
	rule := g.matchRouteRule(cpath, r.Method)
	if rule != nil {
		switch rule.Action {
		case "monitor":
			routeMonitor = true
		case "allow":
			routeAllow = true
		}
	}

	if !exempt && !routeAllow && !routeMonitor && resp.StatusCode == http.StatusOK &&
		(strings.HasSuffix(strings.ToLower(cpath), ".map") || isOpenAPISpecPath(cpath)) {
		g.store.RecordSpecFetch(sess)
	}

	assetResp := isAsset(cpath)
	if !exempt && !routeAllow && !routeMonitor && !assetResp {
		if (resp.StatusCode >= 200 && resp.StatusCode < 300) ||
			resp.StatusCode == http.StatusBadRequest ||
			resp.StatusCode == http.StatusUnauthorized ||
			resp.StatusCode == http.StatusForbidden ||
			resp.StatusCode == http.StatusNotFound ||
			resp.StatusCode == http.StatusMethodNotAllowed ||
			resp.StatusCode == http.StatusUnsupportedMediaType ||
			resp.StatusCode == http.StatusUnprocessableEntity {
			g.observeHypothesisOutcome(sess, r, cpath, resp.StatusCode, rule)
		}
	}

	// P0-04 & GAP-A8 & FP-6: Do not inject AgentBait in global/per-route monitor mode, for exempt clients,
	// or for 0-point clean browser developers hitting /openapi.json or OIDC discovery on upstream 404.
	if resp.StatusCode == http.StatusNotFound && cfg.Deception.AgentBait && cfg.Scoring.Enforce != "log_only" && !routeMonitor && !routeAllow && !exempt {
		if bkey, ct, ok := baitFileContentType(cfg, cpath); ok && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) && g.shouldServeSyntheticAgentBait(r, sess, cfg, bkey) {
			if cfg.Deception.MimicSite && g.mimic != nil {
				_ = g.mimic.get()
			}
			g.sig(sess, "agent_discovery", 5, cpath, "asked for a file that AI agents read to find their way", true)
			ans := g.baitAnswer(r, bkey, ct, sess)
			resp.Body.Close()
			resp.StatusCode = ans.Status
			resp.Status = fmt.Sprintf("%d %s", ans.Status, http.StatusText(ans.Status))
			hdr := make(http.Header)
			g.applyDecoyHeaders(hdr, r, sess)
			for k, v := range ans.Headers {
				hdr.Set(k, v)
			}
			if ans.Location != "" {
				hdr.Set("Location", ans.Location)
				resp.Body = io.NopCloser(bytes.NewReader(nil))
				resp.ContentLength = 0
				resp.Header = hdr
				g.store.AnnotateLastHop(sess, uint16(ans.Status), core.DispositionDecoyMaze, 0)
				return nil
			}
			if ans.ContentType != "" {
				hdr.Set("Content-Type", ans.ContentType)
			}
			if ans.Status == http.StatusNoContent || ans.Status == http.StatusNotModified || r.Method == http.MethodHead {
				resp.Body = io.NopCloser(bytes.NewReader(nil))
				resp.ContentLength = 0
			} else {
				outBody := g.maybeGzipDecoyBytes(r, hdr, ans.Status, ans.ContentType, ans.Body, respWasGzip)
				resp.Body = io.NopCloser(bytes.NewReader(outBody))
				resp.ContentLength = int64(len(outBody))
				hdr.Set("Content-Length", strconv.Itoa(len(outBody)))
			}
			resp.Header = hdr
			g.store.AnnotateLastHop(sess, uint16(ans.Status), core.DispositionDecoyMaze, 0)
			return nil
		}
		if _, _, allowPost, ok := decoy.IsAgentDiscoveryPath(cpath, cfg.Network.CaseInsensitivePath); ok && allowPost && g.shouldServeSyntheticAgentBait(r, sess, cfg, cpath) {
			if cfg.Deception.MimicSite && g.mimic != nil {
				_ = g.mimic.get()
			}
			g.sig(sess, "agent_discovery", 5, cpath, "probed OAuth2/OIDC token discovery endpoint", true)
			ans := g.baitAnswer(r, cpath, "application/json; charset=utf-8", sess)
			resp.Body.Close()
			resp.StatusCode = ans.Status
			resp.Status = fmt.Sprintf("%d %s", ans.Status, http.StatusText(ans.Status))
			hdr := make(http.Header)
			g.applyDecoyHeaders(hdr, r, sess)
			for k, v := range ans.Headers {
				hdr.Set(k, v)
			}
			if ans.Location != "" {
				hdr.Set("Location", ans.Location)
				resp.Body = io.NopCloser(bytes.NewReader(nil))
				resp.ContentLength = 0
				resp.Header = hdr
				g.store.AnnotateLastHop(sess, uint16(ans.Status), core.DispositionDecoyMaze, 0)
				return nil
			}
			if ans.ContentType != "" {
				hdr.Set("Content-Type", ans.ContentType)
			}
			if ans.Status == http.StatusNoContent || ans.Status == http.StatusNotModified || r.Method == http.MethodHead {
				resp.Body = io.NopCloser(bytes.NewReader(nil))
				resp.ContentLength = 0
			} else {
				outBody := g.maybeGzipDecoyBytes(r, hdr, ans.Status, ans.ContentType, ans.Body, respWasGzip)
				resp.Body = io.NopCloser(bytes.NewReader(outBody))
				resp.ContentLength = int64(len(outBody))
				hdr.Set("Content-Length", strconv.Itoa(len(outBody)))
			}
			resp.Header = hdr
			g.store.AnnotateLastHop(sess, uint16(ans.Status), core.DispositionDecoyMaze, 0)
			return nil
		}
	}

	// Fallback-404 decoy mode + Sensitive 404 Family (F06/F13/AP-04/AP-12/GAP-A8): serve decoy ONLY when upstream actually returned 404.
	if resp.StatusCode == http.StatusNotFound && cfg.Scoring.Enforce != "log_only" && !routeAllow && !exempt {
		var pts int
		matched := false
		if cfg.Deception.DecoyMode == "fallback_404" {
			pts, matched = g.decoyPoints(cpath)
		}
		if !matched {
			pts, matched = g.fallback404Points(cpath)
		}
		if matched {
			ip := g.ClientIP(r)
			_, passiveImg := g.classifyPassiveBrowserFraming(r, g.store.FPFamily(sess))
			if passiveImg || (g.IsSharedIP(ip) && g.store.Level(sess) == core.Observe && !g.store.HasTag(sess, "ai_agent") && !g.store.HasTag(sess, "automation")) {
				if passiveImg {
					g.store.CountSafety("framing_blocked")
				}
				// AP-12 / AB-2: Shared-IP or passive <img> subresource first hit on static decoy/404 is gated to Challenge (never instant Deceive).
				g.sig(sess, "trap_link_shared", cfg.Scoring.ChallengeAt, cpath, "shared-IP or passive image subresource accessed static decoy path", true)
				mw := &memResponseWriter{h: make(http.Header), code: http.StatusOK}
				g.challenge(mw, r, sess)
				resp.Body.Close()
				resp.StatusCode = mw.code
				resp.Status = fmt.Sprintf("%d %s", mw.code, http.StatusText(mw.code))
				body := mw.buf.Bytes()
				resp.Body = io.NopCloser(bytes.NewReader(body))
				resp.ContentLength = int64(len(body))
				mw.h.Set("Content-Length", strconv.Itoa(len(body)))
				resp.Header = mw.h
				return nil
			}
			g.sig(sess, "decoy_path", pts, cpath, "probed missing sensitive endpoint", false)
			g.store.RecordReconProbe(sess, cpath)
			effHost := g.effectiveReqHost(r)
			hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
			g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, true)
			g.store.ObserveHostProxyProbe(sess, effHost, cpath, true)
			r.URL.Path = cpath
			reqBody := ""
			if m := getReqMeta(r); m != nil {
				reqBody = m.body
			}
			ans, gen := g.renderDecoyAnswer(r, sess, reqBody)
			body := ans.Body
			if len(body) == 0 && ans.Stream != nil {
				body = ans.Stream(64 << 10)
			}
			resp.Body.Close()
			resp.StatusCode = ans.Status
			resp.Status = fmt.Sprintf("%d %s", ans.Status, http.StatusText(ans.Status))
			hdr := make(http.Header)
			g.applyDecoyHeaders(hdr, r, sess)
			isSec := g.secure(r)
			for _, c := range ans.Cookies {
				cc := *c
				cc.Secure = cc.Secure || isSec
				hdr.Add("Set-Cookie", cc.String())
			}
			for k, v := range ans.Headers {
				hdr.Set(k, v)
			}
			if ans.Location != "" {
				hdr.Set("Location", ans.Location)
			}
			if ans.ContentType != "" {
				hdr.Set("Content-Type", ans.ContentType)
			}
			refPath := extractLocalRefererPath(r)
			disp, arm := g.dispositionForDecoy(sess, ans, false)
			if ans.Status == http.StatusNoContent || ans.Status == http.StatusNotModified || r.Method == http.MethodHead {
				resp.Body = io.NopCloser(bytes.NewReader(nil))
				resp.ContentLength = 0
				g.store.DecoyHop(sess, r.Method, cpath, refPath, ans.Kind, 0, 0, gen)
				g.store.AnnotateLastHop(sess, uint16(ans.Status), disp, arm)
			} else {
				outBody := g.maybeGzipDecoyBytes(r, hdr, ans.Status, ans.ContentType, body, respWasGzip)
				resp.Body = io.NopCloser(bytes.NewReader(outBody))
				resp.ContentLength = int64(len(outBody))
				hdr.Set("Content-Length", strconv.Itoa(len(outBody)))
				g.store.DecoyHop(sess, r.Method, cpath, refPath, ans.Kind, int64(len(outBody)), 0, gen)
				g.store.AnnotateLastHop(sess, uint16(ans.Status), disp, arm)
			}
			resp.Header = hdr
			return nil
		}
		// D2: Serve RFC 9116 security.txt with Policy disallowing unauthorized automated scanning when upstream returns 404.
		if r.Method == http.MethodGet && cpath == "/.well-known/security.txt" {
			dom := strings.TrimSpace(cfg.Deception.Domain)
			if dom == "" || dom == "internal.local" {
				if h := strings.Split(r.Host, ":")[0]; h != "" {
					dom = h
				} else {
					dom = "example.com"
				}
			}
			exp := time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339)
			secTxt := fmt.Sprintf("Contact: mailto:security@%s\nExpires: %s\nPolicy: https://%s/security-policy\n# Automated security testing and scraping without explicit written authorization is strictly prohibited.\n", dom, exp, dom)
			resp.Body.Close()
			resp.StatusCode, resp.Status = http.StatusOK, "200 OK"
			resp.Body = io.NopCloser(strings.NewReader(secTxt))
			resp.ContentLength = int64(len(secTxt))
			resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
			resp.Header.Set("Content-Length", strconv.Itoa(len(secTxt)))
			resp.Header.Del("Content-Encoding")
			return nil
		}
	}

	if !exempt && !routeMonitor && resp.StatusCode == http.StatusNotFound && cpath != "/robots.txt" && !assetResp {
		burst, slow := g.store.NotFoundPath(sess, cpath)
		effHost := g.effectiveReqHost(r)
		hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
		g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, false)
		g.store.ObserveHostProxyProbe(sess, effHost, cpath, true)
		if burst {
			g.sig(sess, "not_found_burst", 30, cpath, fmt.Sprintf("%d missing paths within a minute: looks like path enumeration", cfg.Scoring.NotFoundBurst), false)
		}
		if slow {
			g.sig(sess, "slow_enum", 45, cpath, "sustained low-and-slow missing-path enumeration over 10m", false)
		}
	} else if !exempt && !routeMonitor && resp.StatusCode == http.StatusForbidden && !assetResp {
		effHost := g.effectiveReqHost(r)
		hdrSig := core.ComputeHeaderOrderSig(r, extractWireHeaderOrder(r))
		g.store.RecordRelayCursor(sess, effHost, cpath, "", hdrSig, false)
		g.store.ObserveHostProxyProbe(sess, effHost, cpath, true)
	}
	if !assetResp {
		g.store.AnnotateLastHop(sess, uint16(resp.StatusCode), core.DispositionOriginPass, 0)
	}
	// Verified search-engine crawlers MUST receive Disallow: <dailyPrefix>/ in robots.txt so they avoid hidden links,
	// whereas first-party WebBotAuth agents and SanctionedAudit CI scanners receive the genuine upstream robots.txt untouched.
	if !g.isSanctionedRequest(r) && cpath == "/robots.txt" && cfg.Traps.RobotsTrap && r.Method == http.MethodGet {
		return g.rewriteRobots(resp)
	}
	if exempt || resp.StatusCode != http.StatusOK || r.Method != http.MethodGet || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") || isFragment(r) {
		return nil
	}

	csp := parseCSPs(resp.Header.Values("Content-Security-Policy"))
	if !routeMonitor {
		g.pageSeen(sess, r, csp.allowSelfScript)
	}

	if rule := g.matchRouteRule(cpath, r.Method); rule != nil && rule.SkipBait {
		return nil
	}
	if !(cfg.Traps.InjectLinks || cfg.Traps.InjectComment || cfg.Detection.SensorJS) {
		return nil
	}
	if cfg.Traps.InjectLinks {
		g.store.MarkSawBait(sess)
	}
	g.streamInject(resp, g.baitWithCSPAndPrefix(cpath, sess, csp, g.externalInternalPrefix(r)))
	return nil
}

func (g *Gateway) bait(p string, sess *core.Session) []byte {
	return g.baitWithCSPAndPrefix(p, sess, cspPolicy{allowInlineStyle: true, allowSelfScript: true}, g.Config().InternalPrefix())
}

// baitWithCSP generates CSP-safe invisible trap links and sensor script tags (P0-11 fix).
func (g *Gateway) baitWithCSP(p string, sess *core.Session, csp cspPolicy) []byte {
	return g.baitWithCSPAndPrefix(p, sess, csp, g.Config().InternalPrefix())
}

func (g *Gateway) baitWithCSPAndPrefix(p string, sess *core.Session, csp cspPolicy, extInternalPrefix string) []byte {
	cfg := g.Config()
	now := time.Now()
	day := strconv.FormatInt(now.Unix()/86400, 10)
	var b strings.Builder
	b.WriteString("\n")
	if cfg.Traps.InjectLinks {
		ln := g.maze.EntryLink(p + "|" + day)
		href := ln.Href
		if dp := g.dailyPrefix(now); dp != g.maze.Base() {
			href = dp + strings.TrimPrefix(href, g.maze.Base())
		}
		if csp.allowInlineStyle {
			fmt.Fprintf(&b, `<a href="%s" rel="nofollow" tabindex="-1" aria-hidden="true" hidden style="position:absolute;left:-9999px;top:auto;width:1px;height:1px;overflow:hidden">%s</a>`, href, ln.Text)
		} else {
			// Strict CSP (no unsafe-inline): use native HTML5 `hidden` attribute — 0 CSP violation, 0 visible text!
			fmt.Fprintf(&b, `<a href="%s" rel="nofollow" tabindex="-1" aria-hidden="true" hidden>%s</a>`, href, ln.Text)
		}
	}
	if cfg.Traps.InjectComment {
		rev := g.tok.Code("deploy-rev", cfg.Deception.Domain)[:6]
		fmt.Fprintf(&b, "\n<!-- deploy %s ; staging console: %s/login ; archive index: %s/ -->\n", rev, cfg.EffectiveAdminBase(), g.dailyPrefix(now))
	}
	if cfg.Detection.SensorJS && csp.allowSelfScript {
		pre := extInternalPrefix
		if pre == "" {
			pre = cfg.InternalPrefix()
		}
		if csp.scriptNonce != "" {
			fmt.Fprintf(&b, `<script src="%s/s.js" nonce="%s" async></script>`+"\n", pre, csp.scriptNonce)
		} else {
			fmt.Fprintf(&b, `<script src="%s/s.js" async></script>`+"\n", pre)
		}
	}
	return []byte(b.String())
}

func (g *Gateway) inject(page []byte, p string) []byte {
	return insertBeforeClose(page, g.bait(p, nil))
}

type decoyAnswer decoy.Answer

type bufPool struct{}

var proxyBufs = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func (bufPool) Get() []byte  { return *(proxyBufs.Get().(*[]byte)) }
func (bufPool) Put(b []byte) { proxyBufs.Put(&b) }

// rewriteRobots safely decompresses gzipped upstream /robots.txt and merges secret-derived
// Disallow entries directly into the existing User-agent: * stanza (P0-12 & Tells #3/#4/#5 fixes).
func (g *Gateway) rewriteRobots(resp *http.Response) error {
	cfg := g.Config()
	var base []byte
	if resp.StatusCode == http.StatusOK {
		src := io.Reader(resp.Body)
		if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
			zr, err := gzip.NewReader(resp.Body)
			if err == nil {
				defer zr.Close()
				src = zr
			}
		}
		b, err := io.ReadAll(io.LimitReader(src, 256<<10))
		if err != nil {
			resp.Body.Close()
			return err
		}
		base = b
	}
	resp.Body.Close()

	var addLines []string
	if cfg.Deception.RotateTraps {
		addLines = append(addLines, fmt.Sprintf("Disallow: %s/", g.dailyPrefix(time.Now())))
	} else {
		for _, pre := range cfg.Traps.Prefixes {
			addLines = append(addLines, fmt.Sprintf("Disallow: %s/", pre))
		}
	}
	addLines = append(addLines, fmt.Sprintf("Disallow: %s/", cfg.EffectiveAdminBase()))

	merged := mergeRobotsStarStanza(string(base), addLines)
	resp.StatusCode, resp.Status = http.StatusOK, "200 OK"
	resp.Body = io.NopCloser(strings.NewReader(merged))
	resp.ContentLength = int64(len(merged))
	resp.Header.Set("Content-Length", strconv.Itoa(len(merged)))
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("ETag")
	return nil
}

func mergeRobotsStarStanza(orig string, addLines []string) string {
	lines := strings.Split(strings.ReplaceAll(orig, "\r\n", "\n"), "\n")
	existing := make(map[string]bool, len(lines))
	starIdx := -1
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		existing[strings.ToLower(t)] = true
		if starIdx < 0 && strings.EqualFold(t, "user-agent: *") {
			starIdx = i
		}
	}
	var toAdd []string
	for _, al := range addLines {
		if !existing[strings.ToLower(strings.TrimSpace(al))] {
			toAdd = append(toAdd, al)
		}
	}
	if len(toAdd) == 0 {
		if !strings.HasSuffix(orig, "\n") {
			return orig + "\n"
		}
		return orig
	}
	if starIdx < 0 {
		var b strings.Builder
		trimmed := strings.TrimRight(orig, "\r\n")
		if trimmed != "" {
			b.WriteString(trimmed)
			b.WriteString("\n\n")
		}
		b.WriteString("User-agent: *\n")
		for _, al := range toAdd {
			b.WriteString(al)
			b.WriteByte('\n')
		}
		return b.String()
	}
	// Insert right before the next User-agent: stanza (or before trailing blank lines at EOF).
	insertAt := len(lines)
	for i := starIdx + 1; i < len(lines); i++ {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(lines[i])), "user-agent:") {
			insertAt = i
			break
		}
	}
	for insertAt > starIdx+1 && strings.TrimSpace(lines[insertAt-1]) == "" {
		insertAt--
	}
	var out []string
	out = append(out, lines[:insertAt]...)
	out = append(out, toAdd...)
	out = append(out, lines[insertAt:]...)
	res := strings.Join(out, "\n")
	if !strings.HasSuffix(res, "\n") {
		res += "\n"
	}
	return res
}
