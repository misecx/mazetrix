// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"net/http"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
)

type enterpriseDashboardState struct{}

func clonePromptShield(ps config.PromptShield) config.PromptShield { return ps }

func (d *Dashboard) loadPromptShieldFromDisk()                      {}
func (d *Dashboard) loadSitePromptShield(*core.Store, *config.Config) {}

// WithPromptShieldLock runs fn under the dashboard policy lock (no-op prompt shield in CE).
func (d *Dashboard) WithPromptShieldLock(fn func()) {
	if d == nil {
		if fn != nil {
			fn()
		}
		return
	}
	d.psMu.Lock()
	defer d.psMu.Unlock()
	if fn != nil {
		fn()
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
