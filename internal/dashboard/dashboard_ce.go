// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import "net/http"

type enterpriseDashboardState struct{}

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
