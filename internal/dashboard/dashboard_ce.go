// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
)

type enterpriseDashboardState struct{}

func (d *Dashboard) isCommunityEdition() bool { return true }

func (d *Dashboard) syncEnterpriseTriage(_ *config.Config, _, _, _, _, _ string, _ time.Time) {}

func (d *Dashboard) enterpriseTriageSnapshot(_ string) []TriageRecord { return nil }

func (d *Dashboard) pendingHITLCount() int { return 0 }

func (d *Dashboard) enterpriseMCPTools() []mcpToolDef { return nil }

func (d *Dashboard) dispatchEnterpriseSOCMCPTool(_ http.ResponseWriter, _ *http.Request, _ json.RawMessage, _ Principal, _ string, _ json.RawMessage, _ string, _ *core.Store, _ *config.Config) bool {
	return false
}

func (d *Dashboard) servePreAuthEnterpriseAPI(_ http.ResponseWriter, _ *http.Request, _ string) bool {
	return false
}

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
	switch path {
	case "/api/placements":
		writeJSON(w, []any{})
		return true
	case "/api/v1/soc/hitl":
		writeJSON(w, map[string]any{
			"enabled":       false,
			"edition":       "community",
			"pending_count": 0,
			"proposals":     []any{},
		})
		return true
	}
	return false
}
