// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Command mazetrix runs the Mazetrix Community Edition active cyber-defense and
// anti-AI deception platform across two delivery models:
//   - Model 1 (mode: sidecar): Customer Server Add-on with <=10ms Fail-Open Thin Connectors
//   - Model 2 (mode: gateway): Standalone Edge Gateway / Reverse Proxy
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/control"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/dashboard"
	"github.com/misecx/mazetrix/internal/decoy"
	"github.com/misecx/mazetrix/internal/demosite"
	"github.com/misecx/mazetrix/internal/engine"
	"github.com/misecx/mazetrix/internal/gateway"
	"github.com/misecx/mazetrix/internal/llmgen"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/netutil"
	"github.com/misecx/mazetrix/internal/sidecar"
	"github.com/misecx/mazetrix/internal/tarpit"
	"github.com/misecx/mazetrix/internal/tcpdecoy"
	"github.com/misecx/mazetrix/internal/token"
	"github.com/misecx/mazetrix/internal/version"
)

func usage() {
	fmt.Fprintf(os.Stderr, `%s

Usage:
  mazetrix init [-mode gateway|sidecar] [-upstream URL] [-profile monitor] [-stack generic] [-upstream-profile direct] [-out mazetrix.json]
                                        write configuration and 0600 mazetrix.env with fresh secrets
  mazetrix run [-config file.json]      start this node: gateway (Standalone) or sidecar (Add-on); SIGHUP hot-reloads
  mazetrix attach -stack nginx|apache|iis|envoy|cloudflare|tomcat|haproxy|traefik|f5|modsecurity [-target path] [-sidecar addr]
                                        attach Model 1 Add-on Thin Connector or WAF/Proxy template with automatic backup
  mazetrix detach -target path [-restore-backup]
                                        remove managed Add-on snippet or restore backup in 1 command
  mazetrix doctor [-config file.json]   pre-flight check: multi-site CMS/WAF detection, CSP, robots.txt gzip, TLS, Sidecar RTT
  mazetrix selftest [-tells | -suspect | -scorecard] [-target URL]
                                        run protocol zero-tell, 24-check statistical suspect, or 6-phase scorecard audit
  mazetrix healthcheck [-addr http://127.0.0.1:9090/healthz/live] [-wait 0s]
                                        container/systemd health probe & preStop drain helper
  mazetrix demo-site [-listen :8081]    start sample protected website
  mazetrix check-config [-config file]  validate JSON configuration and print sites
  mazetrix print-config [-profile name] [-stack name] [-upstream name]
                                        print effective configuration for a 3-axis profile combination
  mazetrix profiles [list|show <name>|preview [-profile P] [-stack S] [-upstream U]]
                                        list/inspect/preview Posture, CMS/Stack, and Upstream/WAF profiles
  mazetrix version                      print product version and copyright

Environment: MAZETRIX_SECRET, MAZETRIX_ADMIN_TOKEN, MAZETRIX_UPSTREAM,
MAZETRIX_PROFILE, MAZETRIX_CONNECTOR_TOKEN, MAZETRIX_INTERNAL_PREFIX.
`, version.Banner())
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		path := fs.String("config", "", "configuration file (JSON)")
		fs.Parse(os.Args[2:])
		if err := run(*path); err != nil {
			log.Fatal(err)
		}
	case "init":
		if err := initConfig(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
	case "attach":
		if err := attachCmd(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
	case "detach":
		if err := detachCmd(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
	case "user":
		if err := userCmd(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
	case "doctor":
		if err := doctorCmd(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
	case "selftest":
		if err := selftestCmd(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
	case "healthcheck":
		if err := healthcheckCmd(os.Args[2:]); err != nil {
			log.Fatal(err)
		}
	case "demo-site":
		fs := flag.NewFlagSet("demo-site", flag.ExitOnError)
		listen := fs.String("listen", ":8081", "listen address")
		fs.Parse(os.Args[2:])
		log.Printf("demo site on %s", *listen)
		srv := &http.Server{Addr: *listen, Handler: demosite.Handler(), ReadHeaderTimeout: 10 * time.Second}
		log.Fatal(srv.ListenAndServe())
	case "check-config":
		fs := flag.NewFlagSet("check-config", flag.ExitOnError)
		path := fs.String("config", "", "configuration file (JSON)")
		fs.Parse(os.Args[2:])
		c, err := config.Load(*path)
		if err != nil {
			log.Fatal(err)
		}
		sites, err := config.BuildSites(c)
		if err != nil {
			log.Fatal(err)
		}
		if c.Mode != "gateway" {
			fmt.Printf("mode %s (ring %d, %q)\n", c.Mode, c.Ring, c.SensorName)
		}
		for _, sc := range sites {
			fmt.Printf("site %-12s profile %-9s stack %-13s upstream_profile %-14s enforce %-14s upstream %s  challenge>=%d deceive>=%d\n",
				sc.SiteName, sc.Profile, orGeneric(sc.StackProfile, "generic"), orGeneric(sc.UpstreamProfile, "direct"),
				sc.Scoring.Enforce, sc.Upstream, sc.Scoring.ChallengeAt, sc.Scoring.DeceiveAt)
		}
		fmt.Println("configuration is valid")
	case "print-config":
		fs := flag.NewFlagSet("print-config", flag.ExitOnError)
		prof := fs.String("profile", "balanced", "posture profile to apply")
		stack := fs.String("stack", "generic", "CMS/web stack profile")
		upstream := fs.String("upstream", "direct", "upstream WAF/CDN/proxy profile")
		fs.Parse(os.Args[2:])
		c, err := config.PreviewConfig(*prof, *stack, *upstream)
		if err != nil {
			log.Fatal(err)
		}
		b, _ := json.MarshalIndent(c, "", "  ")
		fmt.Println(string(b))
	case "profiles":
		if err := profilesCmd(os.Args[2:], os.Stdout); err != nil {
			log.Fatal(err)
		}
	case "version":
		fmt.Println(version.Banner())
	default:
		usage()
		os.Exit(2)
	}
}

func run(path string) error {
	return runServiceOrConsole(func(ctx context.Context) error {
		return runWithContext(ctx, path)
	})
}

func runWithContext(ctx context.Context, path string) error {
	if lim, ok := netutil.ApplyAutoMemLimit(); ok {
		log.Printf("cgroup memory limit detected: GOMEMLIMIT=%d MiB", lim>>20)
	}
	if path == "" {
		path = config.EnvFirst("MAZETRIX_CONFIG", "METRAN_CONFIG")
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	if cfg.Mode != "gateway" && cfg.Mode != "sidecar" {
		return fmt.Errorf("unsupported mode %q (supported: gateway, sidecar)", cfg.Mode)
	}
	tokenWasSet := config.EnvFirst("MAZETRIX_ADMIN_TOKEN", "METRAN_ADMIN_TOKEN") != ""
	secretWasSet := config.EnvFirst("MAZETRIX_SECRET", "METRAN_SECRET") != ""
	if path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			var probe struct {
				Admin struct {
					Token string `json:"token"`
				} `json:"admin"`
				Secret string `json:"secret"`
			}
			json.Unmarshal(raw, &probe)
			tokenWasSet = tokenWasSet || probe.Admin.Token != ""
			secretWasSet = secretWasSet || probe.Secret != ""
		}
	}
	if !secretWasSet {
		log.Printf("warning: no MAZETRIX_SECRET configured; honeytokens issued now cannot be recognized after a restart")
	}

	b := gateway.NewBuilder(time.Duration(cfg.Detection.GoodBotDNSTimeoutMs) * time.Millisecond)
	var (
		llmMu      sync.Mutex
		llmClosers []func()
	)
	b.Shared.Prose = func(c *config.Config) maze.Prose {
		if c.Content.Generator == "llm" || c.Content.LLM.Enabled {
			var walPath string
			if strings.TrimSpace(c.DataDir) != "" {
				siteTag := strings.TrimSpace(c.EffectiveSiteID())
				if siteTag == "" {
					siteTag = "default"
				}
				walPath = filepath.Join(c.DataDir, "llmgen_"+siteTag+".wal.jsonl")
			}
			sec := c.Secret
			if sec == "" {
				sec = cfg.Secret
			}
			g := llmgen.NewWithSecret(c.Content.LLM, sec, walPath)
			g.StartAsyncWorkers(2)
			llmMu.Lock()
			llmClosers = append(llmClosers, g.Close)
			llmMu.Unlock()
			return g
		}
		return nil
	}
	defer func() {
		llmMu.Lock()
		closers := make([]func(), len(llmClosers))
		copy(closers, llmClosers)
		llmMu.Unlock()
		for _, fn := range closers {
			fn()
		}
	}()
	defer b.Close()

	var (
		gws    []*gateway.Gateway
		router *gateway.Router
		scSrv  *sidecar.Server
		scPool *sidecarSitePool
		store  *core.Store
		tp     *tarpit.Tarpit
	)
	tok := token.New(cfg.Secret)

	dashboard.HydratePolicyOverrides(cfg)
	dashboard.HydratePromptShieldConfig(cfg)

	var (
		hostsMu   sync.RWMutex
		siteHosts = extractSiteHosts(cfg)
		getHosts  = func(name string) []string {
			hostsMu.RLock()
			defer hostsMu.RUnlock()
			return siteHosts[name]
		}
		setHosts = func(c *config.Config) {
			hostsMu.Lock()
			siteHosts = extractSiteHosts(c)
			hostsMu.Unlock()
		}
	)

	switch cfg.Mode {
	case "gateway":
		if gws, err = b.Build(cfg); err != nil {
			return err
		}
		router = gateway.NewRouter(gws)
		store = gws[0].Store()
		tp = b.Tarpit(gws[0].Config().SiteName)
		for _, g := range gws {
			c := g.Config()
			if t := b.Tarpit(c.SiteName); t != nil {
				t.SetShutdownContext(ctx)
			}
			log.Printf("site %s: profile %s stack %s upstream_profile %s (enforce %s), upstream %s",
				c.SiteName, c.Profile, orGeneric(c.StackProfile, "generic"), orGeneric(c.UpstreamProfile, "direct"), c.Scoring.Enforce, c.Upstream)
		}
	case "sidecar":
		defaultSite, siteHandlers, entries, buildErr := buildSidecarSitesCE(ctx, cfg, b, nil)
		if buildErr != nil {
			return buildErr
		}
		scPool = &sidecarSitePool{entries: entries}
		store = entries[0].store
		tp = entries[0].tarpit
		scSrv = sidecar.NewMultiSite(cfg, defaultSite, siteHandlers)
		for _, e := range entries {
			log.Printf("sidecar site %s (hosts=%v): profile %s stack %s upstream_profile %s (enforce %s)",
				e.name, e.hosts, e.cfg.Profile, orGeneric(e.cfg.StackProfile, "generic"), orGeneric(e.cfg.UpstreamProfile, "direct"), e.cfg.Scoring.Enforce)
		}
	}

	mz := maze.New(cfg, tok, b.Shared.Prose(cfg))
	mz.SetConfigProvider(store.Config)

	node, err := control.Start(ctx, cfg, store, tok, nil)
	if err != nil {
		return err
	}
	quietGet := func() bool {
		if scPool != nil {
			for _, e := range scPool.get() {
				if e.engine.QuietMode() {
					return true
				}
			}
		}
		if router != nil {
			for _, g := range router.Gateways() {
				if g.QuietMode() {
					return true
				}
			}
		}
		if c := store.Config(); c != nil {
			return c.Deception.Escalation.QuietMode
		}
		return cfg.Deception.Escalation.QuietMode
	}
	quietSet := func(on bool) {
		if scPool != nil {
			for _, e := range scPool.get() {
				e.engine.SetQuietMode(on)
			}
		}
		if router != nil {
			for _, g := range router.Gateways() {
				g.SetQuietMode(on)
			}
		}
	}
	node.QuietModeFn = quietGet
	for i := 1; i < len(gws); i++ {
		gws[i].Store().AddSink(node)
	}
	if scPool != nil {
		entries := scPool.get()
		for i := 1; i < len(entries); i++ {
			entries[i].store.AddSink(node)
		}
	}

	var front http.Handler
	if router != nil {
		front = router
	}

	td := tcpdecoy.New(cfg, store, tok, mz)
	if err := td.Start(ctx); err != nil {
		return err
	}

	dash := dashboard.New(cfg, store, tp)
	dash.SetQuietModeHooks(quietGet, quietSet)
	dash.SetRing2ListenersProvider(func() []dashboard.Ring2Listener {
		raw := td.ActiveListeners()
		out := make([]dashboard.Ring2Listener, len(raw))
		for i, ln := range raw {
			out[i] = dashboard.Ring2Listener{
				Type: ln.Type, Label: ln.Label, Listen: ln.Listen, Listening: ln.Listening, Error: ln.Error,
			}
		}
		return out
	})
	dash.SetAuditHook(node.RecordAudit)
	wireDashboardSessionValidator(node, dash)

	if router != nil {
		dash.SetSites(func() []dashboard.SiteView {
			var out []dashboard.SiteView
			for _, g := range router.Gateways() {
				c := g.Config()
				out = append(out, dashboard.SiteView{Name: c.SiteName, Hosts: getHosts(c.SiteName), Profile: c.Profile, Store: g.Store(), Tarpit: b.Tarpit(c.SiteName), Config: c})
			}
			return out
		})
	} else if scPool != nil {
		dash.SetSites(func() []dashboard.SiteView {
			var out []dashboard.SiteView
			for _, e := range scPool.get() {
				c := e.store.Config()
				if c == nil {
					c = e.cfg
				}
				out = append(out, dashboard.SiteView{Name: e.name, Hosts: e.hosts, Profile: c.Profile, Store: e.store, Tarpit: e.tarpit, Config: c})
			}
			return out
		})
	}
	dash.SetPolicyRefreshCallback(func(siteName string) {
		if router != nil {
			for _, g := range router.Gateways() {
				if siteName == "" || g.Config().SiteName == siteName {
					g.RefreshRuntimeConfig()
				}
			}
		}
		if scPool != nil {
			for _, e := range scPool.get() {
				if siteName == "" || e.name == siteName {
					if gw := e.engine.Gateway(); gw != nil {
						gw.RefreshRuntimeConfig()
					}
				}
			}
		}
	})

	public := &http.Server{
		Addr: cfg.Listen, Handler: front,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10,
	}
	admin := &http.Server{
		Addr: cfg.Admin.Listen, Handler: node.Wrap(dash),
		ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 0, IdleTimeout: 60 * time.Second,
	}
	adminTLS := cfg.Admin.TLS.CertFile != ""
	if adminTLS {
		tc, err := ceServerTLSConfig(cfg.Admin.TLS.CertFile, cfg.Admin.TLS.KeyFile, cfg.Admin.TLS.ClientCAFile)
		if err != nil {
			return fmt.Errorf("admin.tls: %w", err)
		}
		admin.TLSConfig = tc
	}

	errc := make(chan error, 3)
	if front != nil {
		go func() {
			ln, err := netutil.Listen("tcp", cfg.Listen, netutil.WantReusePort())
			if err != nil {
				errc <- err
				return
			}
			if cfg.Network.ProxyProtocolV2 {
				ln = gateway.WrapProxyV2(ln, cfg.TrustedProxies)
				log.Printf("public listener: PROXY protocol v2 enabled (trusted=%v)", cfg.TrustedProxies)
			}
			if cfg.TLS.CertFile != "" {
				cert, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
				if err != nil {
					errc <- err
					return
				}
				base := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
				public.TLSConfig = b.Shared.Hellos.WrapTLS(base)
				public.ConnState = b.Shared.Hellos.ConnState
				errc <- public.Serve(tls.NewListener(ln, public.TLSConfig))
				return
			}
			errc <- public.Serve(ln)
		}()
	}
	if scSrv != nil {
		go func() { errc <- scSrv.ListenAndServe(ctx) }()
	}
	go func() {
		if adminTLS {
			errc <- admin.ListenAndServeTLS("", "")
			return
		}
		errc <- admin.ListenAndServe()
	}()
	go b.Maintain(ctx)

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			nc, err := config.Load(path)
			if err == nil {
				nc.Secret, nc.Admin.Token = cfg.Secret, cfg.Admin.Token
				if router != nil {
					var ng []*gateway.Gateway
					if ng, err = reloadGatewaysCE(ctx, dash, b, router, nc, quietGet, node); err == nil {
						setHosts(nc)
						dash.SetAdminPathPrefix(nc.EffectiveAdminPathPrefix())
						node.SetAdminPathPrefix(nc.EffectiveAdminPathPrefix())
						log.Printf("configuration reloaded: %d gateway site(s)", len(ng))
						continue
					}
				} else if scSrv != nil && scPool != nil {
					var count int
					if count, err = reloadSidecarCE(ctx, dash, b, scSrv, scPool, nc, quietGet, node); err == nil {
						setHosts(nc)
						dash.SetAdminPathPrefix(nc.EffectiveAdminPathPrefix())
						node.SetAdminPathPrefix(nc.EffectiveAdminPathPrefix())
						log.Printf("configuration reloaded: %d sidecar site(s)", count)
						continue
					}
				}
			}
			log.Printf("reload refused, keeping running configuration: %v", err)
		}
	}()

	adminScheme := "http"
	if adminTLS {
		adminScheme = "https"
	}
	log.Printf("%s %s (%s)", version.Product, version.Version, version.Copyright)
	switch cfg.Mode {
	case "gateway":
		log.Printf("ring %d standalone gateway %q on %s (%d site(s))", cfg.Ring, cfg.SensorName, cfg.Listen, len(gws))
	case "sidecar":
		log.Printf("ring %d add-on sidecar %q on %s (fail-open budget %dms, backoff=%s)", cfg.Ring, cfg.SensorName, cfg.Sidecar.Listen, cfg.Sidecar.TimeoutMs, cfg.Sidecar.BackoffMode)
	}
	adminPfx := cfg.EffectiveAdminPathPrefix()
	if tokenWasSet {
		log.Printf("Mazetrix Console on %s://%s%s/ (sign in with configured MAZETRIX_ADMIN_TOKEN or RBAC credentials)", adminScheme, cfg.Admin.Listen, adminPfx)
	} else if cfg.DataDir != "" {
		tokFile := filepath.Join(cfg.DataDir, ".admin.token")
		_ = os.WriteFile(tokFile, []byte(cfg.Admin.Token+"\n"), 0o600)
		_ = os.Chmod(tokFile, 0o600)
		log.Printf("Mazetrix Console on %s://%s%s/ (ephemeral admin token written with mode 0600 to %s)", adminScheme, cfg.Admin.Listen, adminPfx, tokFile)
	} else {
		log.Printf("Mazetrix Console on %s://%s%s/ (set MAZETRIX_ADMIN_TOKEN to sign in)", adminScheme, cfg.Admin.Listen, adminPfx)
	}

	select {
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	log.Printf("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if front != nil {
		_ = public.Shutdown(sctx)
	}
	_ = admin.Shutdown(sctx)
	return nil
}

func buildSidecarSitesCE(ctx context.Context, cfg *config.Config, b *gateway.Builder, node *control.Node) (sidecar.SiteHandler, []sidecar.SiteHandler, []sidecarSiteEntry, error) {
	siteConfigs, err := config.BuildSites(cfg)
	if err != nil {
		return sidecar.SiteHandler{}, nil, nil, err
	}
	existingStores := map[string]*core.Store{}
	if b != nil {
		for k, st := range b.Stores() {
			existingStores[k] = st
		}
	}
	var created []*core.Store
	fail := func(err error) (sidecar.SiteHandler, []sidecar.SiteHandler, []sidecarSiteEntry, error) {
		for _, st := range created {
			st.Close()
		}
		return sidecar.SiteHandler{}, nil, nil, err
	}
	handlers := make([]sidecar.SiteHandler, 0, len(siteConfigs))
	entries := make([]sidecarSiteEntry, 0, len(siteConfigs))
	for i, sc := range siteConfigs {
		var hosts []string
		if i < len(cfg.Sites) {
			hosts = append([]string(nil), cfg.Sites[i].Hosts...)
		}
		storeKey := sc.SiteName
		if storeKey == "" {
			storeKey = "sidecar"
		}
		st := existingStores[storeKey]
		isNewStore := false
		if st == nil {
			st, err = core.NewStore(sc)
			if err != nil {
				return fail(err)
			}
			isNewStore = true
			created = append(created, st)
		} else {
			st.SetConfig(sc)
		}
		if b != nil && isNewStore {
			b.RegisterStore(storeKey, st)
		}
		if node != nil && isNewStore {
			st.AddSink(node)
		}
		tp := tarpit.New(sc.Tarpit)
		tp.SetTimingJitter(sc.Deception.Polymorphic.TimingJitterPct)
		tp.SetShutdownContext(ctx)
		tp.SetConfigProvider(st.Config)
		tok := token.New(sc.Secret)
		var prose maze.Prose
		if b != nil && b.Shared.Prose != nil {
			prose = b.Shared.Prose(sc)
		}
		mz := maze.New(sc, tok, prose)
		mz.SetConfigProvider(st.Config)
		eng, err := engine.New(sc, st, tok, mz, decoy.New(sc, tok, mz, st), tp)
		if err != nil {
			return fail(err)
		}
		if gw := eng.Gateway(); gw != nil {
			gw.SetHosts(hosts)
		}
		if st.Config() != nil {
			sc = st.Config()
		}
		handlers = append(handlers, sidecar.SiteHandler{
			Name:   sc.SiteName,
			Hosts:  hosts,
			Engine: eng,
			Config: sc,
		})
		entries = append(entries, sidecarSiteEntry{
			name:   sc.SiteName,
			hosts:  hosts,
			store:  st,
			tarpit: tp,
			engine: eng,
			cfg:    sc,
		})
	}
	return handlers[0], handlers, entries, nil
}

func reloadSidecarCE(ctx context.Context, dash *dashboard.Dashboard, b *gateway.Builder, scSrv *sidecar.Server, scPool *sidecarSitePool, nc *config.Config, quietGet func() bool, node *control.Node) (int, error) {
	var (
		count int
		err   error
	)
	dash.WithPolicyLock(func() {
		dashboard.HydratePolicyOverrides(nc)
		dashboard.HydratePromptShieldConfig(nc)
		var (
			defSite  sidecar.SiteHandler
			handlers []sidecar.SiteHandler
			entries  []sidecarSiteEntry
		)
		defSite, handlers, entries, err = buildSidecarSitesCE(ctx, nc, b, node)
		if err != nil {
			return
		}
		quiet := quietGet != nil && quietGet()
		for _, e := range entries {
			e.engine.SetQuietMode(quiet)
			if gw := e.engine.Gateway(); gw != nil {
				gw.RefreshRuntimeConfig()
			}
		}
		if scSrv != nil {
			scSrv.ReloadSites(nc, defSite, handlers)
		}
		if scPool != nil {
			scPool.set(entries)
		}
		count = len(entries)
	})
	return count, err
}

func reloadGatewaysCE(ctx context.Context, dash *dashboard.Dashboard, b *gateway.Builder, router *gateway.Router, nc *config.Config, quietGet func() bool, node *control.Node) ([]*gateway.Gateway, error) {
	var (
		ng  []*gateway.Gateway
		err error
	)
	dash.WithPolicyLock(func() {
		dashboard.HydratePolicyOverrides(nc)
		dashboard.HydratePromptShieldConfig(nc)
		ng, err = b.Build(nc)
		if err != nil {
			return
		}
		quiet := quietGet != nil && quietGet()
		for _, g := range ng {
			g.SetQuietMode(quiet)
			if node != nil {
				g.Store().AddSink(node)
			}
			c := g.Config()
			dashboard.LoadPolicyOverridesForSite(g.Store(), c)
			dashboard.LoadPromptShieldForSite(g.Store(), c)
			g.RefreshRuntimeConfig()
			if b != nil {
				if t := b.Tarpit(c.SiteName); t != nil {
					t.SetShutdownContext(ctx)
				}
			}
		}
		if router != nil {
			router.Swap(ng)
		}
	})
	return ng, err
}

func ceServerTLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	if clientCAFile != "" {
		pemBytes, err := os.ReadFile(clientCAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("no valid client CA certificates")
		}
		tc.ClientCAs = pool
		tc.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tc, nil
}
