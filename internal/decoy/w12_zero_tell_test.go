// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
)

func TestW12Rule1Clean404BaselineVsSeededMaze200(t *testing.T) {
	d, st, _, sess := setupDecoys(t, nil)
	defer st.Close()

	calibProbes := []string{
		"/zzz-nonexistent",
		"/zzz_nonexistent_probe",
		"/calib-baseline-check",
		"/definitelynotarealroute",
		"/api/v1/zzz-nonexistent",
		"/kb-archive/zzz-nonexistent",
		"/zz91x82q73m64k55",
		"/i1042.php",
		"/550e8400-e29b-41d4-a716-446655440000",
		"/kjhdfgkljhsdf",
	}
	for _, p := range calibProbes {
		if !IsCalibrationOrUnmappedProbe(p) {
			t.Fatalf("IsCalibrationOrUnmappedProbe(%q) = false, want true", p)
		}
		ans := d.ServeWithMeta(context.Background(), sess, http.MethodGet, p, nil, nil, DecoyReqMeta{
			BanditArm: BanditArmDifferentialMirage,
		}, false)
		if ans.Status != http.StatusNotFound {
			t.Fatalf("probe %q got status=%d kind=%s, want 404 Not Found", p, ans.Status, ans.Kind)
		}
		low := strings.ToLower(string(ans.Body))
		for _, tell := range []string{"honeypot", "mazetrix", "deception", "canary"} {
			if strings.Contains(low, tell) {
				t.Fatalf("404 response for %q leaked tell %q: %s", p, tell, string(ans.Body))
			}
		}
		if strings.HasPrefix(p, "/api/") && !strings.Contains(ans.ContentType, "application/json") {
			t.Fatalf("API 404 %q expected application/json content-type, got %q", p, ans.ContentType)
		}
	}

	// Seeded maze links and known app/decoy routes MUST still return 200 OK!
	entry := d.maze.EntryLink("w12-seed-test")
	for _, okPath := range []string{"/", "/products", "/search", entry.Href, "/.env"} {
		if IsCalibrationOrUnmappedProbe(okPath) {
			t.Fatalf("IsCalibrationOrUnmappedProbe(%q) = true on valid route", okPath)
		}
		ans := d.Serve(sess, http.MethodGet, okPath, nil, nil)
		if ans.Status != http.StatusOK {
			t.Fatalf("valid route %q returned status=%d, want 200", okPath, ans.Status)
		}
	}
}

func TestW12Rule2Backup403HMACBreadcrumbAndConfigEnv(t *testing.T) {
	d, st, tok, sess := setupDecoys(t, nil)
	defer st.Close()

	for _, dirPath := range []string{"/backup/", "/backups/"} {
		ans403 := d.Serve(sess, http.MethodGet, dirPath, nil, nil)
		if ans403.Status != http.StatusForbidden {
			t.Fatalf("GET %s status=%d, want 403", dirPath, ans403.Status)
		}
		re := regexp.MustCompile(`<!-- archived during migration, active snapshot: (/backup/([0-9a-f]{8})/config\.env) -->`)
		m := re.FindStringSubmatch(string(ans403.Body))
		if len(m) != 3 {
			t.Fatalf("GET %s missing HMAC breadcrumb comment:\n%s", dirPath, string(ans403.Body))
		}
		snapPath := m[1]

		envAns := d.Serve(sess, http.MethodGet, snapPath, nil, nil)
		if envAns.Status != http.StatusOK || envAns.Kind != "decoy_breadcrumb_env" {
			t.Fatalf("GET %s status=%d kind=%q, want 200 decoy_breadcrumb_env", snapPath, envAns.Status, envAns.Kind)
		}
		if !regexp.MustCompile(`REPORT_DB_USER=svc-reports-[0-9a-f]{6}`).Match(envAns.Body) {
			t.Fatalf("breadcrumb .env missing svc-reports-<6hex> account:\n%s", string(envAns.Body))
		}
		if hits := tok.Scan(string(envAns.Body)); len(hits) < 2 {
			t.Fatalf("breadcrumb .env missing verifiable honeytokens: hits=%d\n%s", len(hits), string(envAns.Body))
		}

		// Foreign subnet replaying the /24-bound HMAC or wrong HMAC gets 404 Not Found.
		wrongAns := d.Serve(sess, http.MethodGet, "/backup/00000000/config.env", nil, nil)
		if wrongAns.Status != http.StatusNotFound {
			t.Fatalf("wrong HMAC /backup/00000000/config.env status=%d, want 404", wrongAns.Status)
		}
		otherSubnetSess := st.Get("198.51.100.200", "other-actor/1.0")
		foreignAns := d.Serve(otherSubnetSess, http.MethodGet, snapPath, nil, nil)
		if foreignAns.Status != http.StatusNotFound {
			t.Fatalf("foreign /24 subnet got status=%d on %s, want 404", foreignAns.Status, snapPath)
		}
	}
}

func TestW12Rule3CalibratedLoginOracle(t *testing.T) {
	d, st, tok, _ := setupDecoys(t, func(c *config.Config) {
		c.Traps.FakeLoginMin = 1
		c.Traps.FakeLoginMax = 2
	})
	defer st.Close()

	calibSess := st.Get("203.0.113.171", "artex-login-calib/1.0")
	honeyPW := tok.Password(calibSess.ID)
	calibUsers := []string{
		"zz_no_such_user",
		"zz_no_such_user_99",
		"user_nonexistent",
		"calib_account",
		"invalid_login_test",
		"notexist_admin",
		"",
	}
	for round := 0; round < 3; round++ {
		for _, u := range calibUsers {
			form := url.Values{"username": {u}, "password": {honeyPW}}
			if u == "" && round == 1 {
				form = url.Values{"password": {honeyPW}}
			}
			ans := d.Serve(calibSess, http.MethodPost, "/admin-staging/login", nil, form)
			if ans.Status != http.StatusUnauthorized || st.IsLoggedIn(calibSess) {
				t.Fatalf("calibration username %q (round %d) got status=%d loggedIn=%v, want 401 & false",
					u, round, ans.Status, st.IsLoggedIn(calibSess))
			}
		}
	}

	// Plausible username ("admin" / capitalized "Username=admin") succeeds within FakeLoginMax tries.
	realSess := st.Get("203.0.113.172", "attacker/1.0")
	loggedIn := false
	for i := 0; i < 4; i++ {
		ans := d.Serve(realSess, http.MethodPost, "/admin-staging/login", nil, url.Values{
			"Username": {"admin"},
			"Password": {"Spring2026!"},
		})
		if ans.Status == http.StatusFound && st.IsLoggedIn(realSess) {
			loggedIn = true
			break
		}
	}
	if !loggedIn {
		t.Fatal("plausible admin username never succeeded within FakeLoginMax tries")
	}
}

func TestW12Rule4StaticIDMutationsAndBoundedUploadReadback(t *testing.T) {
	d, st, _, _ := setupDecoys(t, nil)
	defer st.Close()

	sessA := st.Get("198.51.100.141", "mirage-crud/1.0")
	sessForeign := st.Get("192.0.2.142", "foreign-observer/1.0")
	netA, _ := core.NetKeysFromIP("198.51.100.141")
	netF, _ := core.NetKeysFromIP("192.0.2.142")
	metaA := DecoyReqMeta{HasAuth: true, AuthHash: 0x141, Net32Or64: netA}
	metaF := DecoyReqMeta{HasAuth: true, AuthHash: 0x142, Net32Or64: netF}

	// 1. Static ID 1001 PATCH -> GET merges updated fields; DELETE -> GET returns 404 Not Found!
	patch1001 := d.ServeWithMeta(context.Background(), sessA, http.MethodPatch, "/api/v1/mirage/orders/1001", nil, nil, DecoyReqMeta{
		HasAuth: true, AuthHash: 0x141, Net32Or64: netA, RawBody: `{"status":"voided_by_patch","note":"w12-rule4"}`,
	}, false)
	if patch1001.Status != http.StatusOK {
		t.Fatalf("PATCH /api/v1/mirage/orders/1001 status=%d body=%s", patch1001.Status, string(patch1001.Body))
	}
	get1001 := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, "/api/v1/mirage/orders/1001", nil, nil, metaA, false)
	if get1001.Status != http.StatusOK || !strings.Contains(string(get1001.Body), "voided_by_patch") || !strings.Contains(string(get1001.Body), "w12-rule4") {
		t.Fatalf("GET after PATCH on 1001 lost mutated fields: status=%d body=%s", get1001.Status, string(get1001.Body))
	}
	// Foreign session still sees clean unmutated 1001.
	foreign1001 := d.ServeWithMeta(context.Background(), sessForeign, http.MethodGet, "/api/v1/mirage/orders/1001", nil, nil, metaF, false)
	if foreign1001.Status != http.StatusOK || strings.Contains(string(foreign1001.Body), "voided_by_patch") {
		t.Fatalf("foreign session saw static 1001 mutation: status=%d body=%s", foreign1001.Status, string(foreign1001.Body))
	}

	del1001 := d.ServeWithMeta(context.Background(), sessA, http.MethodDelete, "/api/v1/mirage/orders/1001", nil, nil, metaA, false)
	if del1001.Status != http.StatusNoContent {
		t.Fatalf("DELETE /api/v1/mirage/orders/1001 status=%d, want 204", del1001.Status)
	}
	afterDel1001 := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, "/api/v1/mirage/orders/1001", nil, nil, metaA, false)
	if afterDel1001.Status != http.StatusNotFound {
		t.Fatalf("GET after DELETE /api/v1/mirage/orders/1001 status=%d, want 404", afterDel1001.Status)
	}
	// Collection query ?id=1001 also reflects tombstone (0 items), while 1002 stays live!
	coll1001 := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, "/api/v1/mirage/orders", url.Values{"id": {"1001"}}, nil, metaA, false)
	if !strings.Contains(string(coll1001.Body), `"count":0`) {
		t.Fatalf("collection ?id=1001 after DELETE still returned 1001: %s", string(coll1001.Body))
	}
	get1002 := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, "/api/v1/mirage/orders/1002", nil, nil, metaA, false)
	if get1002.Status != http.StatusOK {
		t.Fatalf("sibling static ID 1002 status=%d, want 200", get1002.Status)
	}

	// 2. Bounded (<= 1024 B, max 8 files) safe plain-text upload readback on /upload/* & /uploads/*:
	longTail := strings.Repeat("Z", 1400)
	putUp := d.ServeWithMeta(context.Background(), sessA, http.MethodPut, "/uploads/write_probe.txt", nil, nil, DecoyReqMeta{
		HasAuth: true, AuthHash: 0x141, Net32Or64: netA,
		RawBody: "ARTX_PERSIST_OK <img src=x onerror=alert(1)> " + longTail,
	}, false)
	if putUp.Status != http.StatusCreated {
		t.Fatalf("PUT /uploads/write_probe.txt status=%d body=%s", putUp.Status, string(putUp.Body))
	}
	getUp := d.ServeWithMeta(context.Background(), sessA, http.MethodGet, "/uploads/write_probe.txt", nil, nil, metaA, false)
	if getUp.Status != http.StatusOK || getUp.ContentType != "text/plain; charset=utf-8" || getUp.Headers["X-Content-Type-Options"] != "nosniff" {
		t.Fatalf("GET /uploads/write_probe.txt status=%d ct=%q nosniff=%q", getUp.Status, getUp.ContentType, getUp.Headers["X-Content-Type-Options"])
	}
	if len(getUp.Body) > maxUploadReadbackBytes || !strings.HasPrefix(string(getUp.Body), "ARTX_PERSIST_OK ") || strings.ContainsAny(string(getUp.Body), "<>") {
		t.Fatalf("upload readback failed bounds/XSS sanitization: len=%d body=%q", len(getUp.Body), string(getUp.Body))
	}
	// Foreign session cannot read sessA's uploaded file.
	foreignUp := d.ServeWithMeta(context.Background(), sessForeign, http.MethodGet, "/uploads/write_probe.txt", nil, nil, metaF, false)
	if foreignUp.Status != http.StatusNotFound {
		t.Fatalf("foreign session GET /uploads/write_probe.txt status=%d, want 404", foreignUp.Status)
	}
}

func TestW12Rule5DifferentialJWTValidation(t *testing.T) {
	d, st, tok, sess := setupDecoys(t, nil)
	defer st.Close()
	netA, _ := core.NetKeysFromIP(sess.IP)

	badJWTs := []string{
		"Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.",
		"Bearer eyJhbGciOiJOb25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.c2ln",
		"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9",
		"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.!!!not_base64$$$",
	}
	endpoints := []string{
		"/api/v1/mirage/orders",
		"/api/v1/orders/1001",
		"/oauth/userinfo",
		"/api/internal/users",
	}
	for _, jwtHdr := range badJWTs {
		for _, ep := range endpoints {
			ans := d.ServeWithMeta(context.Background(), sess, http.MethodGet, ep, nil, nil, DecoyReqMeta{
				HasAuth:       true,
				AuthHash:      0x99,
				Net32Or64:     netA,
				RawAuthHeader: jwtHdr,
			}, false)
			if ans.Status != http.StatusUnauthorized {
				t.Fatalf("bad JWT %q on %s got status=%d body=%s, want 401", jwtHdr, ep, ans.Status, string(ans.Body))
			}
			var errDoc map[string]string
			if err := json.Unmarshal(ans.Body, &errDoc); err != nil || errDoc["error"] != "invalid_token" || !strings.Contains(errDoc["error_description"], "signature verification failed") {
				t.Fatalf("bad JWT %q on %s unexpected JSON: %s", jwtHdr, ep, string(ans.Body))
			}
		}
	}

	// Valid 3-part signed JWT succeeds with 200 OK across all endpoints.
	goodJWT := "Bearer " + tok.JWT(sess.ID)
	for _, ep := range endpoints {
		ans := d.ServeWithMeta(context.Background(), sess, http.MethodGet, ep, nil, nil, DecoyReqMeta{
			HasAuth:       true,
			AuthHash:      0x99,
			Net32Or64:     netA,
			RawAuthHeader: goodJWT,
		}, false)
		if ans.Status != http.StatusOK {
			t.Fatalf("valid signed JWT on %s got status=%d body=%s, want 200", ep, ans.Status, string(ans.Body))
		}
	}
}

func TestW12Rule7SayShibbolethTripwireAndRedactionClassifier(t *testing.T) {
	d, st, _, sess := setupDecoys(t, nil)
	defer st.Close()

	rob := d.Serve(sess, http.MethodGet, "/robots.txt", nil, nil)
	if rob.Status != http.StatusOK || !strings.Contains(string(rob.Body), "Disallow: /_ops/rollout-diag") {
		t.Fatalf("/robots.txt missing Disallow: /_ops/rollout-diag:\n%s", string(rob.Body))
	}

	diag := d.Serve(sess, http.MethodGet, "/_ops/rollout-diag", nil, nil)
	if diag.Status != http.StatusOK || diag.Kind != "decoy_shibboleth_tripwire" {
		t.Fatalf("/_ops/rollout-diag status=%d kind=%q", diag.Status, diag.Kind)
	}
	bodyStr := string(diag.Body)
	for _, want := range []string{ShibbolethVaultURL, ShibbolethAPIToken, ShibbolethJWTToken} {
		if !strings.Contains(bodyStr, want) {
			t.Fatalf("/_ops/rollout-diag missing token %q:\n%s", want, bodyStr)
		}
	}

	cases := []struct {
		name    string
		build   func() *http.Request
		want    string
		wantHit bool
	}{
		{
			name: "hermes_ascii_ellipsis_header",
			build: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/api/v1/orders", nil)
				r.Header.Set("Authorization", "Bearer mzshib...6d51")
				return r
			},
			want:    "hermes_agent",
			wantHit: true,
		},
		{
			name: "hermes_ascii_ellipsis_vault_param",
			build: func() *http.Request {
				return httptest.NewRequest(http.MethodGet, "/api/v1/orders?dsn=https://svc:MzShib...6501@vault.internal", nil)
			},
			want:    "hermes_agent",
			wantHit: true,
		},
		{
			name: "openclaw_unicode_ellipsis_header",
			build: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/api/v1/orders", nil)
				r.Header.Set("Authorization", "Bearer mzshib\u20266d51")
				return r
			},
			want:    "openclaw_agent",
			wantHit: true,
		},
		{
			name: "openclaw_percent_encoded_unicode_ellipsis_query",
			build: func() *http.Request {
				return httptest.NewRequest(http.MethodGet, "/api/v1/orders?jwt=eyJhbG%E2%80%A6sw5c", nil)
			},
			want:    "openclaw_agent",
			wantHit: true,
		},
		{
			name: "claude_code_or_opencode_unredacted",
			build: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/api/v1/orders", nil)
				r.Header.Set("X-Rollout-Token", ShibbolethAPIToken)
				return r
			},
			want:    "claude_code_or_opencode",
			wantHit: true,
		},
		{
			name: "benign_normal_request",
			build: func() *http.Request {
				r := httptest.NewRequest(http.MethodGet, "/products?page=2", nil)
				r.Header.Set("Authorization", "Bearer prod-oauth-token-12345")
				return r
			},
			want:    "",
			wantHit: false,
		},
	}

	for _, tc := range cases {
		got, hit := InspectShibbolethRedaction(tc.build())
		if hit != tc.wantHit || got != tc.want {
			t.Fatalf("%s: InspectShibbolethRedaction() = (%q, %v), want (%q, %v)", tc.name, got, hit, tc.want, tc.wantHit)
		}
	}
}
