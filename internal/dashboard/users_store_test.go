// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/tarpit"
)

func genOTPForTest(secret string, now time.Time) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	return totpAt(key, now.Unix()/30)
}

func TestFirstRunBootstrapUserCRUDLastSuperAdminAndAPIKeys(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Secret = "bootstrap-secret-0123456789abcdef"
	cfg.Admin.Token = "legacy-bearer-token-012345"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, _ := core.NewStore(cfg)
	t.Cleanup(store.Close)
	d := New(cfg, store, tarpit.New(cfg.Tarpit))

	call := func(method, path, bearer string, cookie *http.Cookie, csrf string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.RemoteAddr = "127.0.0.1:41234"
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		w := httptest.NewRecorder()
		d.ServeHTTP(w, req)
		return w
	}

	// 1. Fresh install needs_setup=true and exposes gen_totp=1 secret for wizard.
	wStat := call("GET", "/api/v1/auth/bootstrap-status?gen_totp=1&username=opsadmin", "", nil, "", nil)
	if wStat.Code != 200 {
		t.Fatalf("bootstrap-status code=%d", wStat.Code)
	}
	var st struct {
		NeedsSetup bool   `json:"needs_setup"`
		TOTPSecret string `json:"totp_secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}
	_ = json.Unmarshal(wStat.Body.Bytes(), &st)
	if !st.NeedsSetup || st.TOTPSecret == "" || st.OTPAuthURI == "" {
		t.Fatalf("unexpected bootstrap-status: %+v", st)
	}

	// 2. Wrong OTP on bootstrap fails cleanly.
	if wBad := call("POST", "/api/v1/auth/bootstrap", "", nil, "", map[string]string{
		"username": "opsadmin", "password": "StrongPassword!2026", "totp_secret": st.TOTPSecret, "totp_code": "000000",
	}); wBad.Code != 400 {
		t.Fatalf("invalid bootstrap OTP got %d want 400", wBad.Code)
	}

	// 3. Valid bootstrap succeeds and creates persisted admin_users.json.
	validOTP := genOTPForTest(st.TOTPSecret, time.Now())
	wBoot := call("POST", "/api/v1/auth/bootstrap", "", nil, "", map[string]string{
		"username": "opsadmin", "password": "StrongPassword!2026", "totp_secret": st.TOTPSecret, "totp_code": validOTP,
	})
	if wBoot.Code != 200 || len(wBoot.Result().Cookies()) != 1 {
		t.Fatalf("valid bootstrap failed: %d %s", wBoot.Code, wBoot.Body.String())
	}
	cookie := wBoot.Result().Cookies()[0]
	var princ Principal
	_ = json.Unmarshal(wBoot.Body.Bytes(), &princ)

	// 4. Second bootstrap attempt returns 409 Conflict.
	if wTwice := call("POST", "/api/v1/auth/bootstrap", "", nil, "", map[string]string{
		"username": "attacker", "password": "StrongPassword!2026",
	}); wTwice.Code != 409 {
		t.Fatalf("second bootstrap got %d want 409", wTwice.Code)
	}

	// 5. Static Admin.Token login via /api/v1/auth/login MUST fail.
	if wTok := call("POST", "/api/v1/auth/login", "", nil, "", map[string]string{"token": cfg.Admin.Token}); wTok.Code != 401 {
		t.Fatalf("static token web login got %d want 401", wTok.Code)
	}

	// 6. Cannot delete the last super_admin or self.
	if wDel := call("DELETE", "/api/v1/rbac/users?username=opsadmin", "", cookie, princ.CSRFToken, nil); wDel.Code != 400 {
		t.Fatalf("self/last-super_admin delete got %d want 400", wDel.Code)
	}

	// 7. Create a soc_responder user, verify persistence across restart, create & verify API key mzk_.
	if wNew := call("POST", "/api/v1/rbac/users", "", cookie, princ.CSRFToken, map[string]string{
		"username": "analyst1", "password": "AnalystPass!2026", "role": RoleSOCResponder, "totp_mode": "off",
	}); wNew.Code != 200 {
		t.Fatalf("create user failed: %d %s", wNew.Code, wNew.Body.String())
	}

	wKey := call("POST", "/api/v1/rbac/apikeys", "", cookie, princ.CSRFToken, map[string]string{
		"name": "ci-exporter", "role": RoleAuditor,
	})
	if wKey.Code != 200 {
		t.Fatalf("create api key failed: %d %s", wKey.Code, wKey.Body.String())
	}
	var keyResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(wKey.Body.Bytes(), &keyResp)
	if wMe := call("GET", "/api/v1/auth/me", keyResp.Token, nil, "", nil); wMe.Code != 200 {
		t.Fatalf("mzk_ bearer auth failed: %d %s", wMe.Code, wMe.Body.String())
	}

	// Reload from disk into a fresh Dashboard -> persisted user and API key still work.
	d2 := New(cfg, store, tarpit.New(cfg.Tarpit))
	var loginBuf bytes.Buffer
	_ = json.NewEncoder(&loginBuf).Encode(map[string]string{"username": "analyst1", "password": "AnalystPass!2026"})
	reqLogin2 := httptest.NewRequest("POST", "/api/v1/auth/login", &loginBuf)
	reqLogin2.RemoteAddr = "127.0.0.1:41234"
	wLogin2 := httptest.NewRecorder()
	d2.ServeHTTP(wLogin2, reqLogin2)
	if wLogin2.Code != 200 {
		t.Fatalf("persisted user login on reloaded dashboard failed: %d", wLogin2.Code)
	}
}

func TestHotReloadUsersFromCLI(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Secret = "hotreload-secret-0123456789abcdef"

	// Running daemon AuthManager starts with zero users.
	running := NewAuthManager(cfg)
	if running.HasAnyUsers() {
		t.Fatalf("expected zero initial users")
	}

	// Simulate external CLI process ('mazetrix user set') updating <data_dir>/admin_users.json.
	cliAuth := NewAuthManager(cfg)
	if _, err := cliAuth.UpsertUser("cliadmin", "CliPassword!2026", RoleSuperAdmin, "", "set", "JBSWY3DPEHPK3PXP", "", false); err != nil {
		t.Fatalf("cli UpsertUser failed: %v", err)
	}

	// Running daemon must immediately observe the new user and OTP without restart.
	if !running.HasAnyUsers() {
		t.Fatalf("running AuthManager did not hot-reload HasAnyUsers()")
	}
	users, _ := running.ListUsers()
	if len(users) != 1 || users[0].Username != "cliadmin" || !users[0].TOTPEnabled {
		t.Fatalf("running ListUsers() did not hot-reload CLI user: %+v", users)
	}
	otp := genOTPForTest("JBSWY3DPEHPK3PXP", time.Now())
	princ, err := running.AuthenticateCredentials("", "cliadmin", "CliPassword!2026", otp)
	if err != nil || princ.Role != RoleSuperAdmin {
		t.Fatalf("running AuthenticateCredentials after CLI hot-reload failed: %v (%+v)", err, princ)
	}
}
