// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package gateway

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/detect"
	"github.com/misecx/mazetrix/internal/fingerprint"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/token"
)

// Router routes each request to the site gateway matching Host, with atomic hot Swap.
type Router struct {
	cur atomic.Pointer[routes]
}

type routes struct {
	exact map[string]*Gateway
	wild  []wildRoute
	list  []*Gateway
}

type wildRoute struct {
	suffix string // ".example.com"
	gw     *Gateway
}

// NewRouter routes to the given gateways (at least one).
func NewRouter(gws []*Gateway) *Router {
	rt := &Router{}
	rt.Swap(gws)
	return rt
}

// Swap installs a new set of gateways atomically.
func (rt *Router) Swap(gws []*Gateway) {
	r := &routes{exact: map[string]*Gateway{}, list: gws}
	for _, g := range gws {
		for _, h := range g.getHosts() {
			h = normalizeReqHost(h)
			if h == "" {
				continue
			}
			if strings.HasPrefix(h, "*.") {
				r.wild = append(r.wild, wildRoute{suffix: h[1:], gw: g})
			} else {
				r.exact[h] = g
			}
		}
	}
	rt.cur.Store(r)
}

// Gateways returns the gateways in configuration order.
func (rt *Router) Gateways() []*Gateway { return rt.cur.Load().list }

func firstValidHostToken(raw string) string {
	for _, part := range strings.Split(raw, ",") {
		h := strings.TrimSpace(part)
		if h == "" {
			continue
		}
		bad := false
		for i := 0; i < len(h); i++ {
			c := h[i]
			if c <= 0x20 || c == 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' {
				bad = true
				break
			}
		}
		if !bad {
			return h
		}
	}
	return ""
}

func (rt *Router) effectiveHost(r *http.Request) string {
	cur := rt.cur.Load()
	if cur != nil && len(cur.list) > 0 {
		seen := map[string]bool{}
		for _, g := range cur.list {
			hh := strings.TrimSpace(g.Config().Network.HostHeader)
			if hh == "" {
				continue
			}
			lhh := strings.ToLower(hh)
			if seen[lhh] {
				continue
			}
			seen[lhh] = true
			if g.fromTrusted(r) {
				if fh := firstValidHostToken(r.Header.Get(hh)); fh != "" {
					return fh
				}
			}
		}
	}
	return r.Host
}

func (rt *Router) pick(host string) (*Gateway, bool) {
	r := rt.cur.Load()
	host = normalizeReqHost(host)
	if host != "" {
		if g, ok := r.exact[host]; ok {
			return g, true
		}
		for _, w := range r.wild {
			if len(host) > len(w.suffix) && strings.HasSuffix(host, w.suffix) {
				return w.gw, true
			}
		}
	}
	return r.list[0], len(r.list) == 1 && len(r.list[0].getHosts()) == 0
}

func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if code, msg := isDisallowedProxyRequest(r); code != 0 {
		w.Header().Set("Connection", "close")
		http.Error(w, msg, code)
		return
	}
	host := rt.effectiveHost(r)
	g, known := rt.pick(host)
	if !known {
		uh := g.Config().Deception.UnknownHost
		switch uh {
		case "decoy":
			g.serveUnknownHost(w, r)
			return
		case "reject_421":
			cpath := CanonicalPath(r.URL.Path)
			ip := g.ClientIP(r)
			if !g.QuietMode() && g.isSiteEntitled() && g.Config().Scoring.Enforce != "log_only" && !g.isTrustedHealthcheck(r) && !g.bypass(cpath) && !g.isAllowlisted(ip) {
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
				return
			}
		}
	}
	g.ServeHTTP(w, r)
}

func (g *Gateway) serveUnknownHost(w http.ResponseWriter, r *http.Request) {
	cfg := g.Config()
	ip := g.ClientIP(r)
	cpath := CanonicalPath(r.URL.Path)
	if g.QuietMode() ||
		!g.isSiteEntitled() ||
		cfg.Scoring.Enforce == "log_only" ||
		g.bypass(cpath) || g.isAllowlisted(ip) {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "Misdirected Request", http.StatusMisdirectedRequest)
		return
	}
	sess := g.store.Get(ip, r.UserAgent())
	g.sig(sess, "unknown_host", 40, cpath, "asked for host "+truncateUTF8(r.Host, 80)+", which no site here serves", true)
	g.serveDecoy(w, r, sess, "")
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	b := s[:n]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[:len(b)-1]
	}
	return b
}

// Shared holds what all sites behind one listener share.
type Shared struct {
	Reputation *core.Reputation
	Hellos     *fingerprint.Registry
	Bots       *detect.BotVerifier
	StateSync  core.StateSync
	Prose      func(*config.Config) maze.Prose
}

// Builder creates per-site gateways and preserves session stores across reloads.
type Builder struct {
	Shared Shared
	mu     sync.Mutex
	stores map[string]*core.Store
	tarpit map[string]*tarpit.Tarpit
}

// NewBuilder prepares shared state.
func NewBuilder(timeout time.Duration) *Builder {
	return &Builder{
		Shared: Shared{Reputation: core.NewReputation(), Hellos: &fingerprint.Registry{}, Bots: detect.NewBotVerifier(timeout)},
		stores: map[string]*core.Store{}, tarpit: map[string]*tarpit.Tarpit{},
	}
}

// RegisterStore registers an external store (for sidecar/sensor/hub modes) so Maintain()
// ALWAYS runs GC() and Flush() on every mode (P0-06 fix!).
func (b *Builder) RegisterStore(name string, st *core.Store) {
	if st == nil {
		return
	}
	b.mu.Lock()
	b.stores[name] = st
	b.mu.Unlock()
	st.ShareReputation(b.Shared.Reputation)
	if b.Shared.StateSync != nil {
		st.SetStateSync(b.Shared.StateSync)
	}
}

// Build builds one gateway per site cleanly (atomic reload on error).
func (b *Builder) Build(root *config.Config) ([]*Gateway, error) {
	cfgs, err := config.BuildSites(root)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var (
		out      []*Gateway
		created  = map[string]*core.Store{}
		existing = map[string]*core.Store{}
		tarpits  = map[string]*tarpit.Tarpit{}
	)
	fail := func(err error) ([]*Gateway, error) {
		for _, st := range created {
			st.Close()
		}
		return nil, err
	}
	for i, c := range cfgs {
		st := b.stores[c.SiteName]
		if st != nil {
			existing[c.SiteName] = st
		} else if st = created[c.SiteName]; st == nil {
			st, err = core.NewStore(c)
			if err != nil {
				return fail(err)
			}
			st.ShareReputation(b.Shared.Reputation)
			if b.Shared.StateSync != nil {
				st.SetStateSync(b.Shared.StateSync)
			}
			created[c.SiteName] = st
		}
		tp := tarpit.New(c.Tarpit)
		tp.SetTimingJitter(c.Deception.Polymorphic.TimingJitterPct)
		tarpits[c.SiteName] = tp
		tok := token.New(c.Secret)
		var prose maze.Prose
		if b.Shared.Prose != nil {
			prose = b.Shared.Prose(c)
		}
		mz := maze.New(c, tok, prose)
		g, err := New(c, st, tok, mz, decoy.New(c, tok, mz, st), tp)
		if err != nil {
			return fail(err)
		}
		g.SetFingerprints(b.Shared.Hellos)
		if c.Detection.VerifyGoodBots {
			g.SetBotVerifier(b.Shared.Bots)
		}
		if len(root.Sites) > 0 {
			g.SetHosts(root.Sites[i].Hosts)
		}
		out = append(out, g)
	}
	for _, c := range cfgs {
		if st := existing[c.SiteName]; st != nil {
			st.SetConfig(c)
		}
	}
	for name, st := range created {
		b.stores[name] = st
	}
	for name, tp := range tarpits {
		b.tarpit[name] = tp
	}
	return out, nil
}

// Stores returns every registered store.
func (b *Builder) Stores() map[string]*core.Store {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := make(map[string]*core.Store, len(b.stores))
	for k, v := range b.stores {
		m[k] = v
	}
	return m
}

// Tarpit returns the tarpit of a site.
func (b *Builder) Tarpit(site string) *tarpit.Tarpit {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tarpit[site]
}

// Close flushes every store.
func (b *Builder) Close() {
	for _, s := range b.Stores() {
		s.Close()
	}
}

// Maintain runs periodic GC, log retention pruning, and log flushes until ctx ends.
func (b *Builder) Maintain(ctx context.Context) {
	flush := time.NewTicker(2 * time.Second)
	gc := time.NewTicker(time.Minute)
	defer flush.Stop()
	defer gc.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-flush.C:
			for _, s := range b.Stores() {
				s.Flush()
			}
		case <-gc.C:
			for _, s := range b.Stores() {
				s.GC()
			}
			b.Shared.Reputation.Prune(time.Now())
		}
	}
}
