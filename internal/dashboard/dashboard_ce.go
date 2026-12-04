// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"net/http"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
)

type enterpriseDashboardState struct{}

func (d *Dashboard) isCommunityEdition() bool { return true }

func (d *Dashboard) ring3Status(cfg *config.Config, _ core.Summary) Ring3Status {
	ad := 0
	if cfg != nil {
		ad = len(cfg.Internal.DecoyAccounts)
	}
	return Ring3Status{
		State:            "disabled",
		EnabledInEdition: false,
		BaitCount:        0,
		ADAccounts:       ad,
		DNSCanaryActive:  false,
	}
}

func (d *Dashboard) licenseStatus() any {
	return map[string]any{
		"edition":          "community",
		"state":            "community",
		"deception_active": true,
		"host_matched":     true,
	}
}

func (d *Dashboard) serveEnterpriseAPI(w http.ResponseWriter, _ *http.Request, path string, _ Principal) bool {
	if path == "/api/placements" {
		writeJSON(w, []any{})
		return true
	}
	return false
}
