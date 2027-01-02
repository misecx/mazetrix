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
	"github.com/misecx/mazetrix/internal/estate"
	"github.com/misecx/mazetrix/internal/tarpit"
)

func TestEstateConsoleAPIsAndRBAC(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Secret = "test-dashboard-estate-api-secret-2027"
	cfg.Admin.Token = "test-dashboard-admin-token-01234567"
	auditorHash, err := HashPassword("AuditorPass#2027")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Admin.Users = []config.AdminUser{
		{Username: "auditor1", PasswordHash: auditorHash, Role: "auditor"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	st, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	est := estate.New(cfg)
	st.SetEstateEngine(est)

	// Simulate an attacker traversing portal -> api -> llm-gw + probing unmaterialized "kms".
	_, _ = est.Serve(estate.ReqContext{
		SessionID: "aa11bb22cc",
		ClientIP:  "198.51.100.50",
		Method:    http.MethodGet,
		Path:      "/_gw/portal-core-01/",
	})
	catAns, _ := est.Serve(estate.ReqContext{
		SessionID: "aa11bb22cc",
		ClientIP:  "198.51.100.50",
		Method:    http.MethodGet,
		Path:      "/_gw/api-core-01/v1/catalog",
		Referer:   "/_gw/portal-core-01/",
	})
	var catDoc struct {
		ServiceToken string `json:"service_token"`
	}
	_ = json.Unmarshal(catAns.Body, &catDoc)
	_, _ = est.Serve(estate.ReqContext{
		SessionID:     "dd33ee44ff",
		ClientIP:      "203.0.113.51",
		Method:        http.MethodGet,
		Path:          "/_gw/llm-gw-core-01/v1/keys",
		RawAuthHeader: "Bearer " + catDoc.ServiceToken,
		Referer:       "/_gw/api-core-01/v1/catalog",
	})
	_, _ = est.Serve(estate.ReqContext{
		SessionID: "dd33ee44ff",
		ClientIP:  "203.0.113.51",
		Method:    http.MethodGet,
		Path:      "/_gw/kms/",
	})

	dash := New(cfg, st, tarpit.New(cfg.Tarpit))
	callAdmin := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+cfg.Admin.Token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		dash.ServeHTTP(rec, req)
		return rec
	}

	// 1. Overview
	rOv := callAdmin(http.MethodGet, "/api/v1/forensics/estate", "")
	if rOv.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/forensics/estate code=%d body=%s", rOv.Code, rOv.Body.String())
	}
	var ov estate.EstateOverviewResponse
	if err := json.Unmarshal(rOv.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if ov.TotalOperators != 1 || ov.Operators[0].IPCount != 2 || ov.Operators[0].TokensBurned <= 0 {
		t.Fatalf("unexpected overview operators: %+v", ov.Operators)
	}

	// 2. Concentric Map & CSP-clean Animated SVG export
	rMap := callAdmin(http.MethodGet, "/api/v1/forensics/estate/map?operator="+ov.Operators[0].ID, "")
	if rMap.Code != http.StatusOK {
		t.Fatalf("GET map code=%d", rMap.Code)
	}
	var mapResp estate.OperatorMapResponse
	if err := json.Unmarshal(rMap.Body.Bytes(), &mapResp); err != nil || len(mapResp.Nodes) < 3 || len(mapResp.ReplaySteps) < 3 {
		t.Fatalf("unexpected mapResp: err=%v nodes=%d steps=%d", err, len(mapResp.Nodes), len(mapResp.ReplaySteps))
	}
	rSVG := callAdmin(http.MethodGet, "/api/v1/forensics/estate/map.svg?download=1&operator="+ov.Operators[0].ID, "")
	if rSVG.Code != http.StatusOK ||
		!strings.Contains(rSVG.Header().Get("Content-Type"), "image/svg+xml") ||
		!strings.Contains(rSVG.Header().Get("Content-Disposition"), "attachment") ||
		!bytes.Contains(rSVG.Body.Bytes(), []byte(`<animate attributeName="opacity"`)) ||
		bytes.Contains(rSVG.Body.Bytes(), []byte("style=")) ||
		bytes.Contains(rSVG.Body.Bytes(), []byte("<script")) {
		t.Fatalf("invalid Animated SVG response: code=%d hdr=%v", rSVG.Code, rSVG.Header())
	}

	// 3. 1-click Materialize Wanted-404 ("kms") + Run A vs Run B comparison
	rMat := callAdmin(http.MethodPost, "/api/v1/forensics/estate/materialize", `{"name":"kms"}`)
	if rMat.Code != http.StatusOK {
		t.Fatalf("materialize kms failed: code=%d body=%s", rMat.Code, rMat.Body.String())
	}
	rRun := callAdmin(http.MethodPost, "/api/v1/forensics/estate/runs", `{"label":"After KMS Active"}`)
	if rRun.Code != http.StatusOK {
		t.Fatalf("new run failed: code=%d body=%s", rRun.Code, rRun.Body.String())
	}
	rCmp := callAdmin(http.MethodGet, "/api/v1/forensics/estate/compare?run_a=run-1&run_b=run-2", "")
	if rCmp.Code != http.StatusOK {
		t.Fatalf("compare runs failed: code=%d body=%s", rCmp.Code, rCmp.Body.String())
	}

	// 4. Read-only Auditor role must be rejected (403) on state-changing Estate endpoints!
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"auditor1","password":"AuditorPass#2027"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	dash.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("auditor login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var p Principal
	_ = json.Unmarshal(loginRec.Body.Bytes(), &p)
	var sessCk *http.Cookie
	for _, ck := range loginRec.Result().Cookies() {
		if ck.Name == sessionCookieName {
			sessCk = ck
		}
	}
	audMatReq := httptest.NewRequest(http.MethodPost, "/api/v1/forensics/estate/materialize", strings.NewReader(`{"name":"billing"}`))
	audMatReq.AddCookie(sessCk)
	audMatReq.Header.Set("X-CSRF-Token", p.CSRFToken)
	audMatRec := httptest.NewRecorder()
	dash.ServeHTTP(audMatRec, audMatReq)
	if audMatRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for auditor materialize, got %d", audMatRec.Code)
	}

	// 5. Suspect 24/24 UI endpoint
	rSusp := callAdmin(http.MethodPost, "/api/v1/selftest/suspect", "{}")
	if rSusp.Code != http.StatusOK || !strings.Contains(rSusp.Body.String(), `"passed_checks":24`) {
		t.Fatalf("POST /api/v1/selftest/suspect failed: %d %s", rSusp.Code, rSusp.Body.String())
	}
}
