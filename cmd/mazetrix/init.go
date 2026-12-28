// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/misecx/mazetrix/internal/config"
)

// initConfig writes a clean Mazetrix configuration (Model 1 sidecar OR Model 2 gateway/hub)
// and a 0600 mazetrix.env file with fresh secrets.
func initConfig(args []string) error {
	return initConfigTo(args, os.Stdout)
}

func initConfigTo(args []string, outW io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	mode := fs.String("mode", "gateway", "deployment mode: gateway (Model 2 Standalone), sidecar (Model 1 Add-on), sensor, hub")
	upstream := fs.String("upstream", "", "address of the real website (required for gateway mode), e.g. http://10.0.0.5:80")
	sidecarListen := fs.String("sidecar-listen", "127.0.0.1:9081", "sidecar listener (unix:///run/mazetrix/sidecar.sock or 127.0.0.1:9081)")
	profile := fs.String("profile", "monitor", "protection posture profile: "+strings.Join(config.ProfileNames(), ", "))
	stackProfile := fs.String("stack", "generic", "CMS/web stack profile: "+strings.Join(config.StackProfileNames(), ", "))
	upstreamProfile := fs.String("upstream-profile", "direct", "upstream WAF/CDN/proxy profile: "+strings.Join(config.UpstreamProfileNames(), ", "))
	out := fs.String("out", "mazetrix.json", "configuration file to write")
	listen := fs.String("listen", ":8080", "public address of the gateway")
	behind := fs.String("behind", "", "CIDRs of a load balancer or CDN in front of Mazetrix (comma separated)")
	org := fs.String("org", "", "organisation name shown in legal notices")
	locale := fs.String("locale", "vi", "language of decoy content: vi or en")
	envOut := fs.String("env", "", "secrets file to write (default: mazetrix.env next to the configuration)")
	force := fs.Bool("force", false, "overwrite existing files")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *mode == "gateway" {
		if *upstream == "" {
			return errors.New("init: -upstream is required for gateway mode (or use -mode sidecar / hub)")
		}
		if u, err := url.Parse(*upstream); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("init: %q is not an http(s) URL", *upstream)
		}
	}
	if _, ok := config.Profiles[*profile]; !ok {
		return fmt.Errorf("init: unknown profile %q", *profile)
	}
	probe := config.Default()
	if err := config.ApplyStackProfile(probe, *stackProfile); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	if err := config.ApplyUpstreamProfile(probe, *upstreamProfile); err != nil {
		return fmt.Errorf("init: %w", err)
	}
	envPath := *envOut
	if envPath == "" {
		envPath = filepath.Join(filepath.Dir(*out), "mazetrix.env")
	}
	for _, p := range []string{*out, envPath} {
		if _, err := os.Stat(p); err == nil && !*force {
			return fmt.Errorf("init: %s exists (use -force to overwrite)", p)
		}
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o750); err != nil {
		return err
	}

	internalPrefix := "auto"
	secretHex := randHex(32)
	probeCfg := config.Default()
	probeCfg.Secret = secretHex
	probeCfg.Deception.InternalPrefix = "auto"
	_ = probeCfg.Validate()
	derivedPrefix := probeCfg.InternalPrefix()
	c := map[string]any{
		"mode":             *mode,
		"profile":          *profile,
		"stack_profile":    probe.StackProfile,
		"upstream_profile": probe.UpstreamProfile,
		"data_dir":         "data",
		"content":          map[string]any{"locale": *locale},
		"deception":        map[string]any{"internal_prefix": internalPrefix},
		"admin":            map[string]any{"listen": "127.0.0.1:9090"},
		"steering":         map[string]any{"organization": orDefault(*org, "the system owner")},
		"storage":          map[string]any{"retain_days": 90},
	}
	switch *mode {
	case "gateway":
		c["listen"] = *listen
		c["upstream"] = *upstream
	case "sidecar":
		c["sidecar"] = map[string]any{
			"listen":       *sidecarListen,
			"timeout_ms":   10,
			"backoff_mode": "async_backoff",
		}
	case "hub":
		c["control"] = map[string]any{"accept_events": true}
	}
	if *behind != "" {
		var list []string
		for _, s := range strings.Split(*behind, ",") {
			if s = strings.TrimSpace(s); s != "" {
				list = append(list, s)
			}
		}
		c["trusted_proxies"] = list
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := *out + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	if _, err := config.Load(tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, *out); err != nil {
		return err
	}
	env := fmt.Sprintf("MAZETRIX_SECRET=%s\nMAZETRIX_ADMIN_TOKEN=%s\nMAZETRIX_CONNECTOR_TOKEN=%s\nMAZETRIX_INTERNAL_PREFIX=%s\n",
		secretHex, randHex(24), randHex(16), derivedPrefix)
	if err := os.WriteFile(envPath, []byte(env), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(envPath, 0o600); err != nil {
		return err
	}
	if outW != nil {
		fmt.Fprintf(outW, `Wrote %s (mode %s, profile %s, stack %s, upstream_profile %s) and %s (0600 secrets — keep private).

Next:
  set -a; . %s; set +a
  mazetrix doctor -config %s
  mazetrix run -config %s
  console: http://127.0.0.1:9090/  (sign in with MAZETRIX_ADMIN_TOKEN — never pass token in URL)

Profile %q: %s
`, *out, *mode, *profile, probe.StackProfile, probe.UpstreamProfile, envPath, envPath, *out, *out, *profile, config.Profiles[*profile])
	}
	return nil
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
