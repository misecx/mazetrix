// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/control"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/dashboard"
	"github.com/misecx/mazetrix/internal/engine"
	"github.com/misecx/mazetrix/internal/tarpit"
)

func wireDashboardSessionValidator(node *control.Node, dash *dashboard.Dashboard) {
	node.SetTenantSessionValidator(func(r *http.Request) (string, string, string, bool) {
		p, ok, fromCookie := dash.Auth().AuthenticateRequest(r)
		if !ok {
			return "", "", "", false
		}
		if fromCookie && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if !dashboard.VerifyCSRF(r, p) {
				return "", "", "", false
			}
		}
		return p.Username, p.Role, p.TenantID, true
	})
}

type sidecarSiteEntry struct {
	name   string
	hosts  []string
	store  *core.Store
	tarpit *tarpit.Tarpit
	engine *engine.Engine
	cfg    *config.Config
}

type sidecarSitePool struct {
	mu      sync.RWMutex
	entries []sidecarSiteEntry
}

func (p *sidecarSitePool) get() []sidecarSiteEntry {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]sidecarSiteEntry, len(p.entries))
	copy(out, p.entries)
	return out
}

func (p *sidecarSitePool) set(entries []sidecarSiteEntry) {
	p.mu.Lock()
	p.entries = entries
	p.mu.Unlock()
}

func extractSiteHosts(cfg *config.Config) map[string][]string {
	m := map[string][]string{}
	if cfg == nil {
		return m
	}
	for _, s := range cfg.Sites {
		m[s.Name] = append([]string(nil), s.Hosts...)
	}
	return m
}

func profilesCmd(args []string, out io.Writer) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}
	switch sub {
	case "list", "":
		fmt.Fprintln(out, "=== Protection Posture Profiles (6) ===")
		for _, n := range config.ProfileNames() {
			fmt.Fprintf(out, "  %-14s %s\n", n, config.Profiles[n])
		}
		stackCatalog := config.StackProfileCatalog()
		fmt.Fprintf(out, "\n=== CMS / Web Stack Profiles (%d) ===\n", len(stackCatalog))
		for _, sp := range stackCatalog {
			fmt.Fprintf(out, "  %-14s %s — %s\n", sp.Name, sp.Title, sp.Description)
		}
		upCatalog := config.UpstreamProfileCatalog()
		fmt.Fprintf(out, "\n=== Upstream / WAF / Proxy Profiles (%d) ===\n", len(upCatalog))
		for _, up := range upCatalog {
			fmt.Fprintf(out, "  %-14s %s — %s\n", up.Name, up.Title, up.Description)
		}
		return nil

	case "show":
		if len(rest) < 1 || strings.TrimSpace(rest[0]) == "" {
			return errors.New("profiles show: profile name is required")
		}
		name := strings.ToLower(strings.TrimSpace(rest[0]))
		if desc, ok := config.Profiles[name]; ok {
			cfg, err := config.PreviewConfig(name, "generic", "direct")
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "Axis:        Posture Profile\nName:        %s\nDescription: %s\n", name, desc)
			fmt.Fprintf(out, "Enforce:     %s (challenge>=%d, deceive>=%d, half_life=%dm)\n",
				cfg.Scoring.Enforce, cfg.Scoring.ChallengeAt, cfg.Scoring.DeceiveAt, cfg.Scoring.HalfLifeMin)
			fmt.Fprintf(out, "AI Policy:   %s | SensorJS: %v | PoW: %v | Tarpit: %v (first=%dms, max=%ds)\n",
				cfg.Scoring.AICrawlerPolicy, cfg.Detection.SensorJS, cfg.PoW.Enabled, cfg.Tarpit.Enabled, cfg.Tarpit.FirstByteMs, cfg.Tarpit.MaxHoldSec)
			fmt.Fprintf(out, "Traps:       inject_links=%v inject_comment=%v robots_trap=%v unknown_host=%s\n",
				cfg.Traps.InjectLinks, cfg.Traps.InjectComment, cfg.Traps.RobotsTrap, cfg.Deception.UnknownHost)
			return nil
		}
		if sp, ok := config.GetStackProfileInfo(name); ok && sp.Name == name {
			fmt.Fprintf(out, "Axis:        CMS / Web Stack Profile\nName:        %s (%s)\nDescription: %s\n", sp.Name, sp.Title, sp.Description)
			fmt.Fprintf(out, "Defaults:    decoy_mode=%s admin_base=%s case_insensitive_path=%v disable_html_bait=%v\n",
				orGeneric(sp.DefaultDecoyMode, "intercept"), orGeneric(sp.AdminBase, "/admin-staging"), sp.CaseInsensitivePath, sp.DisableHTMLBait)
			if sp.Persona.StackName != "" || sp.Persona.Server != "" {
				fmt.Fprintf(out, "Persona:     stack=%s server=%q powered_by=%q cookie=%q db=%s login=(%s/%s)\n",
					sp.Persona.StackName, sp.Persona.Server, sp.Persona.XPoweredBy, sp.Persona.SessionCookieName, sp.Persona.DBEngine, sp.Persona.LoginUserField, sp.Persona.LoginPassField)
			}
			if len(sp.DecoyPaths) > 0 {
				fmt.Fprintln(out, "Decoy Traps:")
				keys := make([]string, 0, len(sp.DecoyPaths))
				for k := range sp.DecoyPaths {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					fmt.Fprintf(out, "  %-55s +%d\n", k, sp.DecoyPaths[k])
				}
			}
			if len(sp.Fallback404Paths) > 0 {
				fmt.Fprintln(out, "Fallback-404 Traps:")
				keys := make([]string, 0, len(sp.Fallback404Paths))
				for k := range sp.Fallback404Paths {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					fmt.Fprintf(out, "  %-55s +%d\n", k, sp.Fallback404Paths[k])
				}
			}
			if len(sp.SafeRoutes) > 0 {
				fmt.Fprintln(out, "Safe Routes:")
				for _, rr := range sp.SafeRoutes {
					fmt.Fprintf(out, "  %-28s action=%-7s methods=%v skip_bait=%v skip_body=%v skip_classes=%v\n",
						rr.Prefix, rr.Action, rr.Methods, rr.SkipBait, rr.SkipBodyInspect, rr.SkipPayloadClasses)
				}
			}
			if len(sp.BypassPrefixes) > 0 {
				fmt.Fprintf(out, "Bypass Prefixes: %s\n", strings.Join(sp.BypassPrefixes, ", "))
			}
			return nil
		}
		if up, ok := config.GetUpstreamProfileInfo(name); ok && up.Name == name {
			fmt.Fprintf(out, "Axis:        Upstream / WAF / Proxy Profile\nName:        %s (%s)\nDescription: %s\n", up.Name, up.Title, up.Description)
			fmt.Fprintf(out, "Client IP:   headers=%v strip_port=%v forwarded_rfc7239=%v\n",
				up.ClientIPHeaders, up.StripClientIPPort, up.SupportForwardedHeader)
			fmt.Fprintf(out, "Proto/TLS:   proto_headers=%v trust_origin_pull_tls=%v tls_fp_header=%q trust_connector_ja4=%v\n",
				up.ProtoHeaders, up.TrustOriginPullTLS, up.TLSFingerprintHeader, up.TrustConnectorJA4)
			fmt.Fprintf(out, "WAF/Edge:    waf_safe_decoy=%v cdn_cache_control=%v upstream_timeout_sec=%d pow_status=%d case_insensitive=%v\n",
				up.WAFSafeDecoy, up.CDNCacheControl, up.UpstreamTimeoutSec, up.PoWChallengeStatus, up.CaseInsensitivePath)
			fmt.Fprintf(out, "Routing/HC:  host_header=%q prefix_header=%q bypass_healthchecks=%v healthcheck_uas=%v\n",
				up.HostHeader, up.PrefixHeader, up.BypassHealthchecks, up.HealthcheckUserAgents)
			if len(up.IgnoreMissingHeaders) > 0 {
				fmt.Fprintf(out, "Ignore Hdr:  %s\n", strings.Join(up.IgnoreMissingHeaders, ", "))
			}
			return nil
		}
		return fmt.Errorf("profiles show: unknown profile %q (run 'mazetrix profiles list')", rest[0])

	case "preview":
		fs := flag.NewFlagSet("profiles preview", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		prof := fs.String("profile", "balanced", "posture profile")
		stack := fs.String("stack", "generic", "CMS/web stack profile")
		upstream := fs.String("upstream", "direct", "upstream WAF/CDN/proxy profile")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg, err := config.PreviewConfig(*prof, *stack, *upstream)
		if err != nil {
			return err
		}
		b, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(out, string(b))
		return nil

	default:
		return fmt.Errorf("profiles: unknown subcommand %q (want list, show <name>, or preview)", sub)
	}
}

func healthcheckCmd(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)
	addr := fs.String("addr", "http://127.0.0.1:9090/healthz/live", "health URL to probe")
	wait := fs.Duration("wait", 0, "optional preStop drain delay before exiting")
	fs.Parse(args)
	if *wait > 0 {
		time.Sleep(*wait)
		return nil
	}
	cl := &http.Client{Timeout: 3 * time.Second}
	resp, err := cl.Get(*addr)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck HTTP %d", resp.StatusCode)
	}
	return nil
}

func secretConfigured(path string) bool {
	if config.EnvFirst("MAZETRIX_SECRET", "METRAN_SECRET") != "" {
		return true
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var probe struct {
		Secret string `json:"secret"`
	}
	json.Unmarshal(raw, &probe)
	return probe.Secret != ""
}
