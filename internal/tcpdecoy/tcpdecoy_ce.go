// Copyright (c) 2026 PhuongNA (@misecx). All rights reserved.

package tcpdecoy

import (
	"context"
	"fmt"
	"log"
	"net"

	"github.com/misecx/mazetrix/internal/config"
)

// Listen in Community Edition binds the slow-banner SSH tarpit when sv.Type == "ssh".
// Enterprise-only multi-protocol service decoys require Enterprise Edition.
func (d *Decoys) Listen(ctx context.Context, sv config.Service) (net.Addr, error) {
	if sv.Type == "ssh" {
		return d.ListenSSH(ctx, sv.Listen)
	}
	return nil, fmt.Errorf("tcpdecoy service %q requires Enterprise Edition", sv.Type)
}

// ListenShell requires Enterprise Edition; in Community Edition it returns an explicit notice.
func (d *Decoys) ListenShell(context.Context, string) (net.Addr, error) {
	return nil, fmt.Errorf("fake interactive shell requires Enterprise Edition")
}

// Start launches the Community Edition SSH tarpit listener if configured.
func (d *Decoys) Start(ctx context.Context) error {
	if a := d.cfg.TCP.SSHTarpit; a != "" {
		addr, err := d.ListenSSH(ctx, a)
		if err != nil {
			return fmt.Errorf("ssh tarpit: %w", err)
		}
		log.Printf("ssh tarpit on %s", addr)
	}
	for _, sv := range d.cfg.Services {
		if sv.Type != "ssh" {
			continue
		}
		addr, err := d.ListenSSH(ctx, sv.Listen)
		if err != nil {
			return fmt.Errorf("decoy service %s: %w", sv.Type, err)
		}
		log.Printf("decoy %s on %s", sv.Type, addr)
	}
	return nil
}
