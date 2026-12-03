// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/version"
)

func TestNodeCEStandaloneSIEMSTIXEDLEvidenceAndPrefix(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Secret = "control-ce-node-secret-0123456789ab"
	cfg.Admin.Token = "ce-node-admin-token-012345"
	cfg.Admin.PathPrefix = "/adm1nvx"
	cfg.SensorName = "ce-edge-01"
	cfg.AllowCIDRs = []string{"198.51.100.0/24"}

	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	node, err := Start(ctx, cfg, store, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an interactive MCP/Artex attacker session and an allowlisted IP session.
	sBad := store.Get("203.0.113.77", "PentAGI-Agent/1.0")
	store.Signal(sBad, "mcp_tool_call", 95, "/mcp", "invoked MCP decoy tool query_customer_readonly")
	store.ForceDeceive(sBad.ID, "test", time.Hour)

	sAllowed := store.Get("198.51.100.44", "TrustedScanner/1.0")
	store.Signal(sAllowed, "payload_sqli", 80, "/search", "test probe")
	store.ForceDeceive(sAllowed.ID, "test", time.Hour)

	node.RecordAudit("admin", "super_admin", "policy_update", "default", "profile=ai-shield")
	time.Sleep(50 * time.Millisecond)

	h := node.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))

	// 1. Unauthenticated /adm1nvx/api/hub/* and /metrics return 401.
	for _, p := range []string{"/adm1nvx/metrics", "/adm1nvx/api/hub/siem/status", "/adm1nvx/api/hub/stix", "/adm1nvx/api/hub/edl"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, p, nil))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s returned %d, want 401", p, w.Code)
		}
	}

	callAuth := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+cfg.Admin.Token)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	// 2. Non-prefixed paths delegate to dashboard (not stripped into CE hub handlers).
	if w := callAuth(http.MethodGet, "/api/hub/stix", ""); w.Code != http.StatusTeapot {
		t.Fatalf("expected non-prefixed /api/hub/stix to fall through to dashboard, got %d", w.Code)
	}

	// 3. SIEM status, logs export, alert-test, evidence all return 200 OK.
	if w := callAuth(http.MethodGet, "/adm1nvx/api/hub/siem/status", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"storage"`) {
		t.Fatalf("siem status failed: %d %s", w.Code, w.Body.String())
	}
	if w := callAuth(http.MethodPost, "/adm1nvx/api/hub/alert-test", `{}`); w.Code != http.StatusOK {
		t.Fatalf("alert-test failed: %d %s", w.Code, w.Body.String())
	}
	if w := callAuth(http.MethodGet, "/adm1nvx/api/hub/evidence", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"203.0.113.77"`) {
		t.Fatalf("evidence export missing expected session: %d %s", w.Code, w.Body.String())
	}
	if w := callAuth(http.MethodGet, "/adm1nvx/api/hub/logs/export?stream=events&format=json", ""); w.Code != http.StatusOK {
		t.Fatalf("logs export failed: %d %s", w.Code, w.Body.String())
	}

	// 4. EDL and STIX 2.1 include interactive MCP attacker 203.0.113.77 and exclude allowlisted 198.51.100.44.
	wEDL := callAuth(http.MethodGet, "/adm1nvx/api/hub/edl", "")
	if wEDL.Code != http.StatusOK || !strings.Contains(wEDL.Body.String(), "203.0.113.77") || strings.Contains(wEDL.Body.String(), "198.51.100.44") {
		t.Fatalf("unexpected EDL output: code=%d body=%q", wEDL.Code, wEDL.Body.String())
	}
	wSTIX := callAuth(http.MethodGet, "/adm1nvx/api/hub/stix", "")
	var bundle map[string]any
	if err := json.Unmarshal(wSTIX.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("STIX invalid JSON: %v", err)
	}
	bodyStr := wSTIX.Body.String()
	if !strings.Contains(bodyStr, version.Product+" Node") || !strings.Contains(bodyStr, "203.0.113.77") || strings.Contains(bodyStr, "198.51.100.44") {
		t.Fatalf("unexpected STIX bundle: %s", bodyStr)
	}

	// 5. Non-admin session cannot write SIEM sinks or alert-test.
	node.SetSessionValidator(func(*http.Request) (string, string, bool) {
		return "auditor1", "auditor", true
	})
	reqAud := httptest.NewRequest(http.MethodPost, "/adm1nvx/api/hub/alert-test", strings.NewReader(`{}`))
	wAud := httptest.NewRecorder()
	h.ServeHTTP(wAud, reqAud)
	if wAud.Code != http.StatusForbidden {
		t.Fatalf("auditor alert-test got %d, want 403", wAud.Code)
	}
}
