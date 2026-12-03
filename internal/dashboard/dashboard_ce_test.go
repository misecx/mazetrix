// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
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
