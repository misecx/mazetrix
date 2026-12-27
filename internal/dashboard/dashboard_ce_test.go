// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/version"
)

func TestDashboardCommunityMetaAndOPSEC(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Secret = "dash-ce-opsec-secret-0123456789abcdef"
	cfg.Admin.Token = "ce-admin-token-0123456789"
	cfg.Admin.PathPrefix = "/adm1nvx"
	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	d := New(cfg, store, nil)

	// 1. /healthz returns ok with zero product/version tells.
	for _, hp := range []string{"/healthz", "/healthz/live", "/healthz/ready"} {
		rec := httptest.NewRecorder()
		d.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, hp, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d", hp, rec.Code)
		}
		low := strings.ToLower(rec.Body.String())
		if strings.Contains(low, "mazetrix") || strings.Contains(low, "product") || strings.Contains(low, "version") {
			t.Fatalf("%s leaked identity metadata: %s", hp, rec.Body.String())
		}
	}

	// 2. Decoy /admin/login uses generic realm="restricted".
	recDecoy := httptest.NewRecorder()
	d.ServeHTTP(recDecoy, httptest.NewRequest(http.MethodGet, "/admin/login", nil))
	if recDecoy.Code != http.StatusUnauthorized || recDecoy.Header().Get("WWW-Authenticate") != `Bearer realm="restricted"` {
		t.Fatalf("/admin/login unexpected response: code=%d auth=%q", recDecoy.Code, recDecoy.Header().Get("WWW-Authenticate"))
	}

	// 3. /adm1nvx/api/v1/meta reports edition_build=="community" with CE metadata.
	reqMeta := httptest.NewRequest(http.MethodGet, "/adm1nvx/api/v1/meta", nil)
	reqMeta.Header.Set("Authorization", "Bearer "+cfg.Admin.Token)
	recMeta := httptest.NewRecorder()
	d.ServeHTTP(recMeta, reqMeta)
	if recMeta.Code != http.StatusOK {
		t.Fatalf("/adm1nvx/api/v1/meta returned %d: %s", recMeta.Code, recMeta.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(recMeta.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["edition_build"] != version.EditionBuild || doc["product"] != version.Product {
		t.Fatalf("unexpected CE /api/v1/meta: edition_build=%v product=%v", doc["edition_build"], doc["product"])
	}
}

func TestDashboardCESyncForceDeceiveReleaseAndAuditHook(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Secret = "dash-ce-sync-secret-0123456789abcdef"
	cfg.Admin.Token = "ce-sync-token-0123456789"
	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	d := New(cfg, store, nil)
	var hooked []string
	d.SetAuditHook(func(actor, role, action, target, detail string) {
		hooked = append(hooked, action+":"+target+":"+detail)
	})

	sess := store.Get("203.0.113.55", "Artex/1.0")
	call := func(method, path string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+cfg.Admin.Token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		d.ServeHTTP(rec, req)
		return rec
	}

	// ForceDeceive by IP must increment Summary.Trapped and emit admin_deceive timeline event.
	if rec := call(http.MethodPost, "/api/v1/actions/deceive", map[string]any{"target": "203.0.113.55", "ttl_min": 60}); rec.Code != http.StatusOK {
		t.Fatalf("force deceive by IP status=%d body=%s", rec.Code, rec.Body.String())
	}
	sum := store.Summary()
	if sum.Trapped < 1 || sum.Levels["deceive"] != 1 {
		t.Fatalf("expected Summary.Trapped>=1 and active deceive=1 after IP force_deceive, got trapped=%d levels=%v", sum.Trapped, sum.Levels)
	}
	wDetail := call(http.MethodGet, "/api/v1/sessions/"+sess.ID, nil)
	if wDetail.Code != http.StatusOK || !strings.Contains(wDetail.Body.String(), "admin_deceive") {
		t.Fatalf("expected admin_deceive in session timeline, got code=%d body=%s", wDetail.Code, wDetail.Body.String())
	}

	// Verify /api/sites active_deceive == 1 before release.
	wSites1 := call(http.MethodGet, "/api/sites", nil)
	var sites1 []map[string]any
	if err := json.Unmarshal(wSites1.Body.Bytes(), &sites1); err != nil || len(sites1) == 0 {
		t.Fatalf("unmarshal /api/sites failed: %v body=%s", err, wSites1.Body.String())
	}
	if sites1[0]["active_deceive"] != float64(1) {
		t.Fatalf("expected active_deceive=1 before release, got %v", sites1[0]["active_deceive"])
	}

	// Release session -> /api/sites active_deceive drops to 0 cleanly while total trapped stays recorded.
	if rec := call(http.MethodPost, "/api/v1/actions/release", map[string]any{"session_id": sess.ID, "ip": sess.IP}); rec.Code != http.StatusOK {
		t.Fatalf("release failed: %d %s", rec.Code, rec.Body.String())
	}
	wSites2 := call(http.MethodGet, "/api/sites", nil)
	var sites2 []map[string]any
	_ = json.Unmarshal(wSites2.Body.Bytes(), &sites2)
	if sites2[0]["active_deceive"] != float64(0) || sites2[0]["trapped"] != float64(1) {
		t.Fatalf("unexpected /api/sites after release: active_deceive=%v trapped=%v", sites2[0]["active_deceive"], sites2[0]["trapped"])
	}
	if len(hooked) < 2 {
		t.Fatalf("expected SetAuditHook to record release & force_deceive actions, got %v", hooked)
	}
}

func TestDashboardCESOCMCPReadOnlyBoundary(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Secret = "dash-ce-mcp-secret-0123456789abcdef"
	cfg.Admin.Token = "ce-mcp-admin-token-0123456789"
	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	d := New(cfg, store, nil)

	// Unauthenticated probe returns T30 generic 401 with zero product/MCP banner.
	reqUnauth := httptest.NewRequest(http.MethodPost, "/api/v1/soc/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	wUnauth := httptest.NewRecorder()
	d.ServeHTTP(wUnauth, reqUnauth)
	if wUnauth.Code != http.StatusUnauthorized || wUnauth.Header().Get("WWW-Authenticate") != `Bearer realm="restricted"` {
		t.Fatalf("CE unauth /api/v1/soc/mcp got %d auth=%q", wUnauth.Code, wUnauth.Header().Get("WWW-Authenticate"))
	}

	// Authenticated tools/list in CE exposes ONLY mzk_soc_read tools (zero triage/respond mutation tools).
	reqList := httptest.NewRequest(http.MethodPost, "/api/v1/soc/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	reqList.Header.Set("Authorization", "Bearer "+cfg.Admin.Token)
	wList := httptest.NewRecorder()
	d.ServeHTTP(wList, reqList)
	if wList.Code != http.StatusOK {
		t.Fatalf("CE tools/list failed: %d %s", wList.Code, wList.Body.String())
	}
	body := wList.Body.String()
	if !strings.Contains(body, "soc.get_cockpit_posture") || strings.Contains(body, "soc.propose_quarantine") || strings.Contains(body, "soc.triage_incident") {
		t.Fatalf("CE tools/list exposed unexpected tools: %s", body)
	}
}
