// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/dashboard"
)

func userCmd(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: mazetrix user [list|set|delete] [-config file.json]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("user "+sub, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "configuration file (JSON)")
	dataDir := fs.String("data-dir", "", "data directory override")
	username := fs.String("user", "", "console username")
	password := fs.String("password", "", "new password (min 10 chars)")
	role := fs.String("role", dashboard.RoleSuperAdmin, "RBAC role: super_admin, tenant_admin, soc_responder, auditor")
	totpFlag := fs.String("totp", "keep", "OTP option on set: keep | generate | off")
	totpSecret := fs.String("totp-secret", "", "explicit Base32 TOTP secret on set")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	var cfg *config.Config
	var err error
	if *cfgPath != "" {
		cfg, err = config.Load(*cfgPath)
		if err != nil {
			return err
		}
	} else {
		cfg = config.Default()
	}
	if *dataDir != "" {
		cfg.DataDir = *dataDir
	}
	auth := dashboard.NewAuthManager(cfg)

	switch sub {
	case "list":
		users, keys := auth.ListUsers()
		fmt.Printf("Data directory: %s\n", cfg.DataDir)
		if len(users) == 0 {
			fmt.Println("No console RBAC users configured (open Web UI on :9090 to run First-Run Setup, or run 'mazetrix user set').")
		} else {
			for _, u := range users {
				fmt.Printf("user=%-16s role=%-14s otp=%-5v source=%s\n", u.Username, u.Role, u.TOTPEnabled, u.Source)
			}
		}
		if len(keys) > 0 {
			fmt.Printf("API keys: %d active\n", len(keys))
			for _, k := range keys {
				fmt.Printf("  key=%-14s name=%-16s role=%-14s prefix=%s\n", k.ID, k.Name, k.Role, k.Prefix)
			}
		}
		return nil

	case "set":
		if *username == "" {
			return fmt.Errorf("-user is required")
		}
		mode := *totpFlag
		sec := ""
		uri := ""
		if *totpSecret != "" {
			mode = "set"
			sec = *totpSecret
		} else if mode == "generate" {
			mode = "set"
			sec, uri = dashboard.GenerateTOTPSecret(*username)
		}
		rec, err := auth.UpsertUser(*username, *password, *role, "", mode, sec, "", false)
		if err != nil {
			return err
		}
		fmt.Printf("Updated console user %q (role=%s, otp=%v) in %s/admin_users.json\n", rec.Username, rec.Role, rec.TOTPEnabled, cfg.DataDir)
		if sec != "" {
			fmt.Printf("TOTP Secret (Base32): %s\n", sec)
			fmt.Printf("Authenticator URI:    %s\n", uri)
		}
		return nil

	case "delete":
		if *username == "" {
			return fmt.Errorf("-user is required")
		}
		if err := auth.DeleteUser("", *username); err != nil {
			return err
		}
		fmt.Printf("Deleted console user %q\n", *username)
		return nil

	default:
		fmt.Fprintf(os.Stderr, "Usage:\n  mazetrix user list [-config mazetrix.json]\n  mazetrix user set -config mazetrix.json -user admin -password '...' [-role super_admin] [-totp keep|generate|off]\n  mazetrix user delete -config mazetrix.json -user <name>\n")
		return fmt.Errorf("unknown user subcommand %q", sub)
	}
}
