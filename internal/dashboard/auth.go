// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

const (
	RoleSuperAdmin   = "super_admin"
	RoleTenantAdmin  = "tenant_admin"
	RoleSOCResponder = "soc_responder"
	RoleAuditor      = "auditor"

	maxSessions          = 2048
	loginRateMaxFailures = 20
	loginRateWindow      = 5 * time.Minute
	loginRateMaxTracked  = 4096

	// dummyPasswordHash matches HashPassword parameters (PBKDF2-SHA512, 210000 iters, 16B salt, 32B dk)
	// so unknown-username logins spend the same KDF time as known-username logins.
	dummyPasswordHash = "pbkdf2-sha512$210000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

// Principal represents an authenticated console operator or scoped programmatic API key.
type Principal struct {
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	TenantID  string    `json:"tenant_id,omitempty"`
	APIKeyID  string    `json:"api_key_id,omitempty"`
	Scopes    []string  `json:"scopes,omitempty"`
	CSRFToken string    `json:"csrf_token,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// HasSOCScope checks whether p holds the requested Governed SOC MCP scope
// (mzk_soc_respond => mzk_soc_triage => mzk_soc_read).
func (p Principal) HasSOCScope(want string) bool {
	if len(p.Scopes) > 0 {
		hasRead, hasTriage, hasRespond := false, false, false
		for _, s := range p.Scopes {
			switch s {
			case config.SOCScopeRespond:
				hasRespond, hasTriage, hasRead = true, true, true
			case config.SOCScopeTriage:
				hasTriage, hasRead = true, true
			case config.SOCScopeRead:
				hasRead = true
			}
		}
		switch want {
		case config.SOCScopeRead:
			return hasRead
		case config.SOCScopeTriage:
			return hasTriage
		case config.SOCScopeRespond:
			return hasRespond
		default:
			return false
		}
	}
	switch want {
	case config.SOCScopeRead:
		return p.Role == RoleAuditor || p.CanWrite()
	case config.SOCScopeTriage:
		return p.CanWrite()
	case config.SOCScopeRespond:
		return p.CanAdmin()
	default:
		return false
	}
}

// CanWrite returns true for roles allowed to perform active response actions (Release, Allowlist, Deceive, Triage).
func (p Principal) CanWrite() bool {
	return p.Role == RoleSuperAdmin || p.Role == RoleTenantAdmin || p.Role == RoleSOCResponder
}

// CanAdmin returns true for roles allowed to modify policies, profiles, and users.
func (p Principal) CanAdmin() bool {
	return p.Role == RoleSuperAdmin || p.Role == RoleTenantAdmin
}

type authSession struct {
	id        string
	principal Principal
	seq       uint64
}

type loginAttemptWindow struct {
	count       int
	windowStart time.Time
	lastSeen    time.Time
}

// AuthManager handles PBKDF2-SHA512 passwords, RFC 6238 TOTP MFA, OIDC HS256 JWTs,
// secure short-lived sessions, CSRF protection, login rate limiting, and RBAC.
type AuthManager struct {
	cfg      *config.Config
	mu       sync.Mutex
	sessions map[string]authSession
	nextSeq  uint64

	userMu       sync.Mutex
	usersStat    os.FileInfo
	managedUsers []config.AdminUser
	apiKeys      []ManagedAPIKey

	loginMu    sync.Mutex
	loginFails map[string]loginAttemptWindow
}

// NewAuthManager initializes console authentication and loads persisted managed users.
func NewAuthManager(cfg *config.Config) *AuthManager {
	a := &AuthManager{
		cfg:        cfg,
		sessions:   map[string]authSession{},
		loginFails: map[string]loginAttemptWindow{},
	}
	a.LoadUsersFromDisk()
	return a
}

// HashPassword hashes password using PBKDF2-SHA512 (Go stdlib crypto/pbkdf2, introduced in Go 1.24).
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	const iter = 210000
	dk, err := pbkdf2.Key(sha512.New, password, salt, iter, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha512$%d$%s$%s", iter, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(dk)), nil
}

// VerifyPassword verifies a password against a stored pbkdf2-sha512 hash.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha512" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 10000 || iter > 2000000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha512.New, password, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// VerifyTOTP validates a 6-digit RFC 6238 TOTP code with +/- 1 step (30s) clock skew tolerance.
func VerifyTOTP(secretBase32, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secretBase32), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(clean, "="))
	if err != nil || len(key) == 0 {
		return false
	}
	step := now.Unix() / 30
	codeBytes := []byte(code)
	matched := 0
	for _, delta := range []int64{-1, 0, 1} {
		expected := totpAt(key, step+delta)
		matched |= subtle.ConstantTimeCompare([]byte(expected), codeBytes)
	}
	return matched == 1
}

func totpAt(key []byte, counter int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(counter))
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (int(sum[off]&0x7f) << 24) |
		(int(sum[off+1]) << 16) |
		(int(sum[off+2]) << 8) |
		int(sum[off+3])
	return fmt.Sprintf("%06d", bin%1000000)
}

// VerifyOIDC validates an HS256 OIDC/SSO JWT when admin.oidc_hmac_secret is configured.
func (a *AuthManager) VerifyOIDC(jwtStr string) (Principal, error) {
	if a.cfg.Admin.OIDCHMACSecret == "" {
		return Principal{}, errors.New("oidc not configured")
	}
	parts := strings.Split(jwtStr, ".")
	if len(parts) != 3 {
		return Principal{}, errors.New("malformed jwt")
	}
	mac := hmac.New(sha256.New, []byte(a.cfg.Admin.OIDCHMACSecret))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	wantSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[2]), []byte(wantSig)) != 1 {
		return Principal{}, errors.New("invalid jwt signature")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{}, err
	}
	var claims struct {
		Sub      string `json:"sub"`
		Iss      string `json:"iss"`
		Aud      string `json:"aud"`
		Role     string `json:"role"`
		TenantID string `json:"tenant_id"`
		Exp      int64  `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Principal{}, err
	}
	if claims.Exp <= 0 || time.Now().Unix() > claims.Exp {
		return Principal{}, errors.New("jwt missing or expired exp claim")
	}
	if a.cfg.Admin.OIDCIssuer != "" && claims.Iss != a.cfg.Admin.OIDCIssuer {
		return Principal{}, errors.New("issuer mismatch")
	}
	if a.cfg.Admin.OIDCAudience != "" && claims.Aud != a.cfg.Admin.OIDCAudience {
		return Principal{}, errors.New("audience mismatch")
	}
	role := claims.Role
	switch role {
	case RoleSuperAdmin, RoleTenantAdmin, RoleSOCResponder, RoleAuditor:
	default:
		role = RoleAuditor
	}
	if claims.Sub == "" {
		claims.Sub = "sso-user"
	}
	return Principal{Username: claims.Sub, Role: role, TenantID: strings.TrimSpace(claims.TenantID), ExpiresAt: time.Unix(claims.Exp, 0)}, nil
}

// AuthenticateCredentials verifies local RBAC username/password (+ optional TOTP) or configured OIDC JWT.
// Raw static Admin.Token web sign-ins are disabled to enforce per-operator RBAC and 2FA OTP hygiene.
func (a *AuthManager) AuthenticateCredentials(token, username, password, totp string) (Principal, error) {
	if token != "" {
		if a.cfg != nil && a.cfg.Admin.OIDCHMACSecret != "" {
			if p, err := a.VerifyOIDC(token); err == nil {
				return p, nil
			}
		}
		return Principal{}, errors.New("token web login is disabled; sign in with username and password")
	}
	if username == "" || password == "" {
		return Principal{}, errors.New("credentials required")
	}
	a.userMu.Lock()
	matched := a.findUserLocked(username)
	a.userMu.Unlock()
	if matched == nil {
		// Equalize timing against known-username password verification.
		_ = VerifyPassword(password, dummyPasswordHash)
		return Principal{}, errors.New("invalid credentials")
	}
	if !VerifyPassword(password, matched.PasswordHash) {
		return Principal{}, errors.New("invalid credentials")
	}
	if matched.TOTPSecret != "" && !VerifyTOTP(matched.TOTPSecret, totp, time.Now()) {
		return Principal{}, errors.New("invalid credentials")
	}
	role := matched.Role
	if role == "" {
		role = RoleAuditor
	}
	return Principal{Username: matched.Username, Role: role, TenantID: strings.TrimSpace(matched.TenantID)}, nil
}

// AllowLogin returns false when ip has reached loginRateMaxFailures within loginRateWindow.
func (a *AuthManager) AllowLogin(ip string, now time.Time) bool {
	if ip == "" {
		return true
	}
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	rec, ok := a.loginFails[ip]
	if !ok {
		return true
	}
	if now.Sub(rec.windowStart) >= loginRateWindow {
		delete(a.loginFails, ip)
		return true
	}
	return rec.count < loginRateMaxFailures
}

// RecordLoginFailure increments the per-IP failed login counter with bounded tracking memory.
func (a *AuthManager) RecordLoginFailure(ip string, now time.Time) {
	if ip == "" {
		return
	}
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	if rec, ok := a.loginFails[ip]; ok {
		if now.Sub(rec.windowStart) >= loginRateWindow {
			rec = loginAttemptWindow{count: 1, windowStart: now, lastSeen: now}
		} else {
			rec.count++
			rec.lastSeen = now
		}
		a.loginFails[ip] = rec
		return
	}
	if len(a.loginFails) >= loginRateMaxTracked {
		for k, v := range a.loginFails {
			if now.Sub(v.windowStart) >= loginRateWindow {
				delete(a.loginFails, k)
			}
		}
		if len(a.loginFails) >= loginRateMaxTracked {
			var oldestKey string
			var oldestTime time.Time
			first := true
			for k, v := range a.loginFails {
				if first || v.lastSeen.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.lastSeen
					first = false
				}
			}
			if !first {
				delete(a.loginFails, oldestKey)
			}
		}
	}
	a.loginFails[ip] = loginAttemptWindow{count: 1, windowStart: now, lastSeen: now}
}

// CreateSession issues a cryptographically random short-lived cookie session + CSRF token.
func (a *AuthManager) CreateSession(p Principal) (sessionID string, csrf string, ttl time.Duration) {
	ttlMin := a.cfg.Admin.SessionTTLMin
	if ttlMin <= 0 {
		ttlMin = 480
	}
	ttl = time.Duration(ttlMin) * time.Minute
	sid := randHexBytes(24)
	csrf = randHexBytes(16)
	now := time.Now()
	p.CSRFToken = csrf
	p.ExpiresAt = now.Add(ttl)

	a.mu.Lock()
	// Bound active console sessions to maxSessions (2,048).
	if len(a.sessions) >= maxSessions {
		for k, v := range a.sessions {
			if now.After(v.principal.ExpiresAt) {
				delete(a.sessions, k)
			}
		}
		for len(a.sessions) >= maxSessions {
			var oldestKey string
			var oldestSeq uint64
			first := true
			for k, v := range a.sessions {
				if first || v.seq < oldestSeq {
					oldestKey = k
					oldestSeq = v.seq
					first = false
				}
			}
			if first {
				break
			}
			delete(a.sessions, oldestKey)
		}
	}
	a.nextSeq++
	a.sessions[sid] = authSession{id: sid, principal: p, seq: a.nextSeq}
	a.mu.Unlock()
	return sid, csrf, ttl
}

// DestroySession revokes a cookie session immediately.
func (a *AuthManager) DestroySession(sid string) {
	a.mu.Lock()
	delete(a.sessions, sid)
	a.mu.Unlock()
}

// AuthenticateRequest resolves the caller from Authorization: Bearer or secure session cookie.
// Note: URL query ?token= is explicitly NOT accepted (P0-10 fix).
func (a *AuthManager) AuthenticateRequest(r *http.Request) (Principal, bool, bool) {
	// 1. Programmatic Bearer token (API key mzk_, legacy hub/CLI token, or OIDC JWT) — exempt from CSRF.
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		tok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		if p, kOk := a.VerifyAPIKey(tok); kOk {
			return p, true, false
		}
		if tok != "" && a.cfg != nil && a.cfg.Admin.Token != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(a.cfg.Admin.Token)) == 1 {
			return Principal{Username: "api-token", Role: RoleSuperAdmin, ExpiresAt: time.Now().Add(time.Hour)}, true, false
		}
		if p, err := a.VerifyOIDC(tok); err == nil {
			return p, true, false
		}
		return Principal{}, false, false
	}

	// 2. Secure HttpOnly session cookie (requires CSRF token on state-changing methods).
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		a.mu.Lock()
		s, ok := a.sessions[c.Value]
		if ok && time.Now().After(s.principal.ExpiresAt) {
			delete(a.sessions, c.Value)
			ok = false
		}
		a.mu.Unlock()
		if ok {
			return s.principal, true, true
		}
	}
	return Principal{}, false, false
}

// VerifyCSRF checks that cookie-authenticated state-changing requests carry the matching CSRF token
// and a same-origin Origin header (when present).
func VerifyCSRF(r *http.Request, p Principal) bool {
	got := r.Header.Get("X-CSRF-Token")
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(p.CSRFToken)) != 1 {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		if r.Host == "" {
			return false
		}
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		if (u.Scheme != "http" && u.Scheme != "https") || !strings.EqualFold(u.Host, r.Host) || u.User != nil {
			return false
		}
		if (r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")) && u.Scheme != "https" {
			return false
		}
		if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return false
		}
	}
	return true
}

func isSecureRequest(r *http.Request, cfg *config.Config) bool {
	if r.TLS != nil || cfg.Admin.TLS.CertFile != "" {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func randHexBytes(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
