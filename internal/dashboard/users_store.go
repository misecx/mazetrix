// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package dashboard

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

const adminUsersFilename = "admin_users.json"

// ManagedAPIKey stores a scoped programmatic Bearer API key (hashed with SHA-256).
type ManagedAPIKey struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Prefix      string    `json:"prefix"`
	TokenSHA256 string    `json:"token_sha256"`
	Role        string    `json:"role"`
	TenantID    string    `json:"tenant_id,omitempty"`
	Scopes      []string  `json:"scopes,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	CreatedBy   string    `json:"created_by,omitempty"`
}

// PublicAdminUser strips password hashes and TOTP secrets before returning users to Console UI.
type PublicAdminUser struct {
	Username    string `json:"username"`
	Role        string `json:"role"`
	TenantID    string `json:"tenant_id,omitempty"`
	TOTPEnabled bool   `json:"totp_enabled"`
	Source      string `json:"source"` // "config" or "managed"
}

// PublicAPIKey strips TokenSHA256 for UI listing.
type PublicAPIKey struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Prefix    string    `json:"prefix"`
	Role      string    `json:"role"`
	TenantID  string    `json:"tenant_id,omitempty"`
	Scopes    []string  `json:"scopes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

type adminUsersDisk struct {
	Version int                `json:"version"`
	Users   []config.AdminUser `json:"users"`
	APIKeys []ManagedAPIKey    `json:"api_keys,omitempty"`
}

func (a *AuthManager) usersStorePath() string {
	if a == nil || a.cfg == nil || strings.TrimSpace(a.cfg.DataDir) == "" {
		return ""
	}
	return filepath.Join(a.cfg.DataDir, adminUsersFilename)
}

// syncDiskLocked reloads <data_dir>/admin_users.json when an external CLI command
// (e.g. 'mazetrix user set') atomically replaces or modifies the file on disk.
// Caller must hold a.userMu.
func (a *AuthManager) syncDiskLocked() {
	p := a.usersStorePath()
	if p == "" {
		return
	}
	st, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) && a.usersStat != nil {
			a.managedUsers = nil
			a.apiKeys = nil
			a.usersStat = nil
		}
		return
	}
	if a.usersStat != nil && os.SameFile(a.usersStat, st) && st.ModTime().Equal(a.usersStat.ModTime()) && st.Size() == a.usersStat.Size() {
		return
	}
	if raw, err := os.ReadFile(p); err == nil {
		var doc adminUsersDisk
		if err := json.Unmarshal(raw, &doc); err == nil {
			a.managedUsers = doc.Users
			a.apiKeys = doc.APIKeys
			a.usersStat = st
		}
	}
}

// LoadUsersFromDisk loads managed RBAC users and API keys from <data_dir>/admin_users.json
// and seeds an initial admin from MAZETRIX_ADMIN_USER / MAZETRIX_ADMIN_PASSWORD if provided.
func (a *AuthManager) LoadUsersFromDisk() {
	a.userMu.Lock()
	defer a.userMu.Unlock()

	a.syncDiskLocked()

	envUser := strings.TrimSpace(os.Getenv("MAZETRIX_ADMIN_USER"))
	envPass := os.Getenv("MAZETRIX_ADMIN_PASSWORD")
	envTOTP := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(os.Getenv("MAZETRIX_ADMIN_TOTP_SECRET")), " ", ""))
	if envUser != "" && envPass != "" && a.findUserLocked(envUser) == nil {
		if hash, err := HashPassword(envPass); err == nil {
			a.managedUsers = append(a.managedUsers, config.AdminUser{
				Username:     envUser,
				PasswordHash: hash,
				Role:         RoleSuperAdmin,
				TOTPSecret:   envTOTP,
			})
			_ = a.saveUsersLocked()
		}
	}
}

func (a *AuthManager) saveUsersLocked() error {
	p := a.usersStorePath()
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	doc := adminUsersDisk{
		Version: 1,
		Users:   a.managedUsers,
		APIKeys: a.apiKeys,
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", p, time.Now().UnixNano())
	if err := os.WriteFile(tmp, append(data, '\n'), 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	if st, err := os.Stat(p); err == nil {
		a.usersStat = st
	}
	return nil
}

func (a *AuthManager) effectiveUsersLocked() []config.AdminUser {
	a.syncDiskLocked()
	byName := make(map[string]config.AdminUser)
	order := make([]string, 0)
	if a.cfg != nil {
		for _, u := range a.cfg.Admin.Users {
			if u.Username == "" {
				continue
			}
			if _, seen := byName[u.Username]; !seen {
				order = append(order, u.Username)
			}
			byName[u.Username] = u
		}
	}
	for _, u := range a.managedUsers {
		if u.Username == "" {
			continue
		}
		if _, seen := byName[u.Username]; !seen {
			order = append(order, u.Username)
		}
		byName[u.Username] = u
	}
	out := make([]config.AdminUser, 0, len(order))
	for _, name := range order {
		out = append(out, byName[name])
	}
	return out
}

func (a *AuthManager) findUserLocked(username string) *config.AdminUser {
	var matched *config.AdminUser
	users := a.effectiveUsersLocked()
	for i := range users {
		if subtle.ConstantTimeCompare([]byte(users[i].Username), []byte(username)) == 1 {
			u := users[i]
			matched = &u
		}
	}
	return matched
}

// HasAnyUsers returns true if at least one RBAC console account is configured.
func (a *AuthManager) HasAnyUsers() bool {
	a.userMu.Lock()
	defer a.userMu.Unlock()
	return len(a.effectiveUsersLocked()) > 0
}

// RequiresSetupCode returns true when MAZETRIX_SETUP_CODE is set to gate first-run admin creation.
func (a *AuthManager) RequiresSetupCode() bool {
	return strings.TrimSpace(os.Getenv("MAZETRIX_SETUP_CODE")) != ""
}

// GenerateTOTPSecret creates a cryptographic Base32 secret (RFC 6238) and otpauth URI.
func GenerateTOTPSecret(username string) (string, string) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	sec := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)
	if strings.TrimSpace(username) == "" {
		username = "admin"
	}
	uri := "otpauth://totp/Mazetrix%20CE:" + url.QueryEscape(username) +
		"?secret=" + sec + "&issuer=" + url.QueryEscape("Mazetrix CE") + "&algorithm=SHA1&digits=6&period=30"
	return sec, uri
}

func normalizeValidRole(role string) (string, error) {
	r := strings.TrimSpace(role)
	switch r {
	case RoleSuperAdmin, RoleTenantAdmin, RoleSOCResponder, RoleAuditor:
		return r, nil
	default:
		return "", errors.New("role must be one of super_admin, tenant_admin, soc_responder, auditor")
	}
}

func validateNewCredentials(username, password string, requirePassword bool) error {
	username = strings.TrimSpace(username)
	if len(username) < 3 || len(username) > 64 {
		return errors.New("username must be 3..64 characters")
	}
	for _, ch := range username {
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' || ch == '@'
		if !ok {
			return errors.New("username may only contain letters, digits, '.', '_', '-', '@'")
		}
	}
	if requirePassword && len(password) < 10 {
		return errors.New("password must be at least 10 characters")
	}
	return nil
}

// BootstrapFirstAdmin creates the very first super_admin account when zero users exist.
func (a *AuthManager) BootstrapFirstAdmin(setupCode, username, password, totpSecret, totpCode string) (Principal, error) {
	username = strings.TrimSpace(username)
	if err := validateNewCredentials(username, password, true); err != nil {
		return Principal{}, err
	}
	reqCode := strings.TrimSpace(os.Getenv("MAZETRIX_SETUP_CODE"))
	if reqCode != "" && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(setupCode)), []byte(reqCode)) != 1 {
		return Principal{}, errors.New("invalid setup confirmation code")
	}
	totpSecret = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(totpSecret), " ", ""))
	if totpSecret != "" && !VerifyTOTP(totpSecret, totpCode, time.Now()) {
		return Principal{}, errors.New("invalid 6-digit OTP verification code")
	}
	hash, err := HashPassword(password)
	if err != nil {
		return Principal{}, err
	}

	a.userMu.Lock()
	defer a.userMu.Unlock()
	if len(a.effectiveUsersLocked()) > 0 {
		return Principal{}, errors.New("console already initialized; sign in with an existing account")
	}
	a.managedUsers = append(a.managedUsers, config.AdminUser{
		Username:     username,
		PasswordHash: hash,
		Role:         RoleSuperAdmin,
		TOTPSecret:   totpSecret,
	})
	if err := a.saveUsersLocked(); err != nil {
		return Principal{}, err
	}
	return Principal{Username: username, Role: RoleSuperAdmin}, nil
}

// ListUsers returns safe public metadata for configured/managed accounts and API keys.
func (a *AuthManager) ListUsers() ([]PublicAdminUser, []PublicAPIKey) {
	a.userMu.Lock()
	defer a.userMu.Unlock()

	a.syncDiskLocked()
	managedSet := make(map[string]bool, len(a.managedUsers))
	for _, u := range a.managedUsers {
		managedSet[u.Username] = true
	}
	eff := a.effectiveUsersLocked()
	users := make([]PublicAdminUser, 0, len(eff))
	for _, u := range eff {
		src := "config"
		if managedSet[u.Username] {
			src = "managed"
		}
		users = append(users, PublicAdminUser{
			Username:    u.Username,
			Role:        u.Role,
			TenantID:    u.TenantID,
			TOTPEnabled: strings.TrimSpace(u.TOTPSecret) != "",
			Source:      src,
		})
	}
	keys := make([]PublicAPIKey, 0, len(a.apiKeys))
	for _, k := range a.apiKeys {
		keys = append(keys, PublicAPIKey{
			ID:        k.ID,
			Name:      k.Name,
			Prefix:    k.Prefix,
			Role:      k.Role,
			TenantID:  k.TenantID,
			Scopes:    cloneStringSlice(k.Scopes),
			CreatedAt: k.CreatedAt,
			CreatedBy: k.CreatedBy,
		})
	}
	return users, keys
}

// LookupAdminRole returns the effective RBAC role for a configured or managed username.
func (a *AuthManager) LookupAdminRole(username string) (string, bool) {
	username = strings.TrimSpace(username)
	if username == "" {
		return "", false
	}
	a.userMu.Lock()
	defer a.userMu.Unlock()
	u := a.findUserLocked(username)
	if u == nil {
		return "", false
	}
	if u.Role == "" {
		return RoleAuditor, true
	}
	return u.Role, true
}

// UpsertUser creates or updates an RBAC user account and persists to <data_dir>/admin_users.json.
// When verifyTOTPCode is required (verifyOTP == true), new TOTP activation checks the 6-digit code first.
func (a *AuthManager) UpsertUser(username, password, role, tenantID, totpMode, totpSecret, totpCode string, verifyOTP bool) (PublicAdminUser, error) {
	username = strings.TrimSpace(username)
	normRole, err := normalizeValidRole(role)
	if err != nil {
		return PublicAdminUser{}, err
	}

	a.userMu.Lock()
	defer a.userMu.Unlock()

	existing := a.findUserLocked(username)
	isNew := existing == nil
	if err := validateNewCredentials(username, password, isNew || password != ""); err != nil {
		return PublicAdminUser{}, err
	}

	// Never allow demoting the last super_admin.
	if !isNew && existing.Role == RoleSuperAdmin && normRole != RoleSuperAdmin {
		saCount := 0
		for _, u := range a.effectiveUsersLocked() {
			if u.Role == RoleSuperAdmin {
				saCount++
			}
		}
		if saCount <= 1 {
			return PublicAdminUser{}, errors.New("cannot demote the last super_admin account")
		}
	}

	var hash string
	if password != "" {
		hash, err = HashPassword(password)
		if err != nil {
			return PublicAdminUser{}, err
		}
	} else if existing != nil {
		hash = existing.PasswordHash
	}

	nextTOTP := ""
	if existing != nil {
		nextTOTP = existing.TOTPSecret
	}
	switch strings.ToLower(strings.TrimSpace(totpMode)) {
	case "off", "disable", "disabled":
		nextTOTP = ""
	case "set", "enable", "on":
		cleanSec := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(totpSecret), " ", ""))
		if cleanSec == "" {
			return PublicAdminUser{}, errors.New("totp_secret required when enabling OTP")
		}
		if verifyOTP && !VerifyTOTP(cleanSec, totpCode, time.Now()) {
			return PublicAdminUser{}, errors.New("invalid 6-digit OTP verification code")
		}
		nextTOTP = cleanSec
	case "", "keep":
		// Preserve existing TOTPSecret
	default:
		return PublicAdminUser{}, errors.New("invalid totp_mode (use keep, set, or off)")
	}

	rec := config.AdminUser{
		Username:     username,
		PasswordHash: hash,
		Role:         normRole,
		TenantID:     strings.TrimSpace(tenantID),
		TOTPSecret:   nextTOTP,
	}
	updated := false
	for i := range a.managedUsers {
		if a.managedUsers[i].Username == username {
			a.managedUsers[i] = rec
			updated = true
			break
		}
	}
	if !updated {
		a.managedUsers = append(a.managedUsers, rec)
	}
	if err := a.saveUsersLocked(); err != nil {
		return PublicAdminUser{}, err
	}
	return PublicAdminUser{
		Username:    rec.Username,
		Role:        rec.Role,
		TenantID:    rec.TenantID,
		TOTPEnabled: rec.TOTPSecret != "",
		Source:      "managed",
	}, nil
}

// DeleteUser removes a managed RBAC user while protecting against deleting self or the last super_admin.
func (a *AuthManager) DeleteUser(actor, username string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return errors.New("username required")
	}
	if actor != "" && actor == username {
		return errors.New("cannot delete your own active account")
	}
	a.userMu.Lock()
	defer a.userMu.Unlock()

	target := a.findUserLocked(username)
	if target == nil {
		return errors.New("user not found")
	}
	if target.Role == RoleSuperAdmin {
		saCount := 0
		for _, u := range a.effectiveUsersLocked() {
			if u.Role == RoleSuperAdmin {
				saCount++
			}
		}
		if saCount <= 1 {
			return errors.New("cannot delete the last super_admin account")
		}
	}
	foundIdx := -1
	for i := range a.managedUsers {
		if a.managedUsers[i].Username == username {
			foundIdx = i
			break
		}
	}
	if foundIdx == -1 {
		return errors.New("user is defined statically in mazetrix.json; edit config file to remove it")
	}
	a.managedUsers = append(a.managedUsers[:foundIdx], a.managedUsers[foundIdx+1:]...)
	return a.saveUsersLocked()
}

// ChangeOwnCredentials updates the signed-in user's password and/or OTP after verifying currentPassword.
func (a *AuthManager) ChangeOwnCredentials(username, currentPass, newPass, totpMode, totpSecret, totpCode string) (PublicAdminUser, error) {
	a.userMu.Lock()
	u := a.findUserLocked(username)
	a.userMu.Unlock()
	if u == nil {
		return PublicAdminUser{}, errors.New("account not found")
	}
	if !VerifyPassword(currentPass, u.PasswordHash) {
		return PublicAdminUser{}, errors.New("current password is incorrect")
	}
	return a.UpsertUser(username, newPass, u.Role, u.TenantID, totpMode, totpSecret, totpCode, true)
}

// CreateAPIKey mints a cryptographic mzk_... Bearer API key and returns the raw secret once.
func (a *AuthManager) CreateAPIKey(actor, name, role string) (PublicAPIKey, string, error) {
	return a.CreateScopedAPIKey(actor, name, role, "", nil)
}

// CreateScopedAPIKey mints a scoped mzk_... (or mzk_soc_*_...) Bearer API key hashed with SHA-256.
func (a *AuthManager) CreateScopedAPIKey(actor, name, role, tenantID string, scopes []string) (PublicAPIKey, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "automation"
	}
	normRole, err := normalizeValidRole(role)
	if err != nil {
		return PublicAPIKey{}, "", err
	}
	var normScopes []string
	tokenPrefix := "mzk_"
	if len(scopes) > 0 {
		normScopes, err = config.NormalizeSOCScopes(scopes)
		if err != nil {
			return PublicAPIKey{}, "", err
		}
		topScope := config.SOCScopeRead
		for _, s := range normScopes {
			if s == config.SOCScopeRespond {
				topScope = config.SOCScopeRespond
				break
			}
			if s == config.SOCScopeTriage {
				topScope = config.SOCScopeTriage
			}
		}
		tokenPrefix = topScope + "_"
	}
	rawSecret := tokenPrefix + randHexBytes(20)
	sum := sha256.Sum256([]byte(rawSecret))
	dispPrefix := rawSecret
	if len(dispPrefix) > 18 {
		dispPrefix = dispPrefix[:18]
	}
	rec := ManagedAPIKey{
		ID:          "key_" + randHexBytes(6),
		Name:        name,
		Prefix:      dispPrefix,
		TokenSHA256: hex.EncodeToString(sum[:]),
		Role:        normRole,
		TenantID:    strings.TrimSpace(tenantID),
		Scopes:      normScopes,
		CreatedAt:   time.Now().UTC(),
		CreatedBy:   actor,
	}

	a.userMu.Lock()
	defer a.userMu.Unlock()
	a.syncDiskLocked()
	a.apiKeys = append(a.apiKeys, rec)
	if err := a.saveUsersLocked(); err != nil {
		return PublicAPIKey{}, "", err
	}
	return PublicAPIKey{
		ID:        rec.ID,
		Name:      rec.Name,
		Prefix:    rec.Prefix,
		Role:      rec.Role,
		TenantID:  rec.TenantID,
		Scopes:    cloneStringSlice(rec.Scopes),
		CreatedAt: rec.CreatedAt,
		CreatedBy: rec.CreatedBy,
	}, rawSecret, nil
}

// RevokeAPIKey deletes an API key by ID.
func (a *AuthManager) RevokeAPIKey(id string) error {
	id = strings.TrimSpace(id)
	a.userMu.Lock()
	defer a.userMu.Unlock()
	a.syncDiskLocked()
	idx := -1
	for i := range a.apiKeys {
		if a.apiKeys[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return errors.New("api key not found")
	}
	a.apiKeys = append(a.apiKeys[:idx], a.apiKeys[idx+1:]...)
	return a.saveUsersLocked()
}

// VerifyAPIKey validates an Authorization Bearer mzk_... token in constant time.
func (a *AuthManager) VerifyAPIKey(tok string) (Principal, bool) {
	if !strings.HasPrefix(tok, "mzk_") {
		return Principal{}, false
	}
	sum := sha256.Sum256([]byte(tok))
	hexSum := hex.EncodeToString(sum[:])

	a.userMu.Lock()
	defer a.userMu.Unlock()
	a.syncDiskLocked()
	for _, k := range a.apiKeys {
		if subtle.ConstantTimeCompare([]byte(hexSum), []byte(k.TokenSHA256)) == 1 {
			role := k.Role
			if role == "" {
				role = RoleAuditor
			}
			return Principal{
				Username:  "key:" + k.Name,
				Role:      role,
				TenantID:  k.TenantID,
				APIKeyID:  k.ID,
				Scopes:    cloneStringSlice(k.Scopes),
				ExpiresAt: time.Now().Add(time.Hour),
			}, true
		}
	}
	return Principal{}, false
}
