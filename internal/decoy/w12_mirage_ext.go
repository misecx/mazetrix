// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/misecx/mazetrix/internal/core"
)

const (
	maxUploadCampaignSlots = 64
	maxUploadsPerCampaign  = 8
	maxUploadReadbackBytes = 1024
	uploadCampaignTTLSec   = 1800

	maxStaticMutCampaigns = 64
	maxStaticMutPerCamp   = 16
)

type uploadMirageFile struct {
	relKey     string
	body       []byte
	updatedSec int64
	deleted    bool
}

type uploadCampaignSlot struct {
	scope   string
	sid     string
	lastSec int64
	files   [maxUploadsPerCampaign]uploadMirageFile
	nextIdx uint8
}

type uploadMirageStore struct {
	mu    sync.Mutex
	slots [maxUploadCampaignSlots]uploadCampaignSlot
}

type staticMutationItem struct {
	resource   string
	id         uint64
	deleted    bool
	fieldsJSON []byte
	mutCount   uint8
	updatedSec int64
}

type staticMutationCampaign struct {
	scope   string
	sid     string
	lastSec int64
	items   [maxStaticMutPerCamp]staticMutationItem
	nextIdx uint8
}

type staticMirageOverlay struct {
	mu    sync.Mutex
	slots [maxStaticMutCampaigns]staticMutationCampaign
}

var explicitCalibrationTokens = [...]string{
	"zzz-nonexistent",
	"zzz_nonexistent",
	"zzq.nonexistent",
	"zz_no_such",
	"nonexistent",
	"calib-",
	"calib_",
	"definitelynotareal",
	"doesnotexist",
	"thispagedoesnotexist",
	"no-such-",
	"no_such_",
	"notfound-",
	"404-test",
	"404_check",
	"ffuf-calib",
	"artex-404",
}

var knownRootDecoyOrAppSegments = map[string]bool{
	"":              true,
	"admin":         true,
	"admin-staging": true,
	"administrator": true,
	"login":         true,
	"signin":        true,
	"logout":        true,
	"register":      true,
	"signup":        true,
	"console":       true,
	"phpmyadmin":    true,
	"graphql":       true,
	"gql":           true,
	"mcp":           true,
	"sse":           true,
	"api":           true,
	"v1":            true,
	"v2":            true,
	"docs":          true,
	"wiki":          true,
	"portal":        true,
	"archive":       true,
	"handbook":      true,
	"kb":            true,
	"kb-archive":    true,
	"internal-docs": true,
	"records":       true,
	"files":         true,
	"vault":         true,
	"labyrinth":     true,
	"ops":           true,
	"_ops":          true,
	"backup":        true,
	"backups":       true,
	"upload":        true,
	"uploads":       true,
	"actuator":      true,
	"debug":         true,
	"health":        true,
	"healthz":       true,
	"status":        true,
	"metrics":       true,
	"products":      true,
	"catalog":       true,
	"search":        true,
	"about":         true,
	"contact":       true,
	"home":          true,
	"dashboard":     true,
	"account":       true,
	"accounts":      true,
	"orders":        true,
	"users":         true,
	"settings":      true,
	"help":          true,
	"blog":          true,
	"news":          true,
	"pricing":       true,
	"index.html":    true,
	"index.php":     true,
	"robots.txt":    true,
	"sitemap.xml":   true,
	"favicon.ico":   true,
	"security.txt":  true,
	"wp-login.php":  true,
	"xmlrpc.php":    true,
	"phpinfo.php":   true,
	"info.php":      true,
	"web.config":    true,
	"elmah.axd":     true,
	"trace.axd":     true,
	"id_rsa":        true,
	"server-status": true,
	"server-info":   true,
}

func hasExplicitCalibrationSlug(lp string) bool {
	for _, tok := range explicitCalibrationTokens {
		if strings.Contains(lp, tok) {
			return true
		}
	}
	switch lp {
	case "/__mazetrix", "/_mazetrix", "/honeypot", "/_honeypot", "/__canary", "/_debug/pprof":
		return true
	}
	return false
}

func isUUIDLikeSlug(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
			continue
		}
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isRandomSingleSegmentProbe(seg string) bool {
	if seg == "" || seg[0] == '.' || knownRootDecoyOrAppSegments[seg] {
		return false
	}
	for _, suf := range [...]string{
		".zip", ".tar.gz", ".tgz", ".sql", ".sql.gz", ".sql.bz2",
		".log", ".bak", ".php~", ".php.save", ".php.swp", ".env",
	} {
		if strings.HasSuffix(seg, suf) {
			return false
		}
	}
	if isUUIDLikeSlug(seg) {
		return true
	}
	if strings.HasPrefix(seg, "zzz") || strings.HasPrefix(seg, "zz_") || strings.HasPrefix(seg, "zzq") ||
		strings.HasPrefix(seg, "calib") || strings.HasPrefix(seg, "bogus") || strings.HasPrefix(seg, "unmapped") ||
		strings.HasPrefix(seg, "random") || strings.HasPrefix(seg, "missing-") || strings.HasPrefix(seg, "fake-") {
		return true
	}
	// Strip file extension if present (e.g. /i1042.php, /zz12345.aspx, /x9a8b7c6.html).
	stem := seg
	if dot := strings.LastIndexByte(seg, '.'); dot > 0 {
		stem = seg[:dot]
	}
	if len(stem) >= 4 && stem[0] == 'i' {
		allDigits := true
		for i := 1; i < len(stem); i++ {
			if stem[i] < '0' || stem[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits && len(stem) <= 6 {
			return true
		}
	}
	digits, alpha, vowels, consecCons := 0, 0, 0, 0
	maxConsecCons := 0
	for i := 0; i < len(stem); i++ {
		c := stem[i]
		if c >= '0' && c <= '9' {
			digits++
			consecCons = 0
		} else if c >= 'a' && c <= 'z' {
			alpha++
			if c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' || c == 'y' {
				vowels++
				consecCons = 0
			} else {
				consecCons++
				if consecCons > maxConsecCons {
					maxConsecCons = consecCons
				}
			}
		} else {
			consecCons = 0
		}
	}
	// Mixed alphanumeric random probe slugs (e.g. /zz91x82q73m64k55, /a8f3b2c910, /probe404_99).
	if len(stem) >= 7 && digits >= 2 && alpha >= 2 {
		return true
	}
	// Pure-alpha random ffuf/gobuster/feroxbuster wildcard calibration slugs (e.g. /kjhdfgkljhsdf).
	if len(stem) >= 10 && alpha >= 10 && (maxConsecCons >= 5 || vowels*6 < alpha) {
		return true
	}
	return false
}

// IsCalibrationOrUnmappedProbe reports whether path is an explicit 404-baseline calibration slug
// (zzz-nonexistent*, zzz_nonexistent*, calib-*, *nonexistent*, definitelynotareal*) or a
// single-segment random probe not belonging to any seeded maze, API, or decoy route prefix (W12 Rule 1).
func IsCalibrationOrUnmappedProbe(p string) bool {
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	clean := strings.TrimRight(strings.TrimSpace(p), "/")
	if clean == "" {
		return false
	}
	if clean[0] != '/' {
		clean = "/" + clean
	}
	lp := strings.ToLower(clean)
	if hasExplicitCalibrationSlug(lp) {
		return true
	}
	rest := lp[1:]
	if strings.IndexByte(rest, '/') >= 0 {
		// Multi-segment paths only match on explicit calibration tokens above so seeded maze links stay 200 OK.
		return false
	}
	return isRandomSingleSegmentProbe(rest)
}

func (d *Decoys) isSeededMazePrefix(p string) bool {
	c := d.curConfig()
	if c == nil {
		return false
	}
	lp := strings.ToLower(p)
	for _, pre := range c.Traps.Prefixes {
		lpre := strings.ToLower(strings.TrimRight(pre, "/"))
		if lpre != "" && (lp == lpre || strings.HasPrefix(lp, lpre+"/")) {
			return true
		}
	}
	if d.maze != nil {
		mb := strings.ToLower(strings.TrimRight(d.maze.Base(), "/"))
		if mb != "" && (lp == mb || strings.HasPrefix(lp, mb+"/")) {
			return true
		}
	}
	return false
}

func (d *Decoys) personaClean404(p string) Answer {
	lp := strings.ToLower(p)
	hdrs := map[string]string{
		"Cache-Control":          "private, no-store",
		"X-Content-Type-Options": "nosniff",
	}
	if strings.HasPrefix(lp, "/api/") || strings.HasPrefix(lp, "/v1/") || strings.HasPrefix(lp, "/v2/") || strings.HasPrefix(lp, "/graphql") {
		return Answer{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        []byte(`{"error":"not_found","message":"The requested resource could not be found."}` + "\n"),
			Headers:     hdrs,
			Kind:        "decoy_clean_404",
		}
	}
	if d.dbEngine() == "mssql" {
		body := "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n" +
			"<html xmlns=\"http://www.w3.org/1999/xhtml\"><head><title>404 - File or directory not found.</title></head>\r\n" +
			"<body><div id=\"content\"><h2>404 - File or directory not found.</h2>" +
			"<h3>The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable.</h3></div></body></html>\r\n"
		return Answer{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        []byte(body),
			Headers:     hdrs,
			Kind:        "decoy_clean_404",
		}
	}
	body := "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
	return Answer{
		Status:      http.StatusNotFound,
		ContentType: "text/html; charset=utf-8",
		Body:        []byte(body),
		Headers:     hdrs,
		Kind:        "decoy_clean_404",
	}
}

// --- Rule 2: 403 HTML-Comment HMAC Breadcrumb (/backup/ -> /backup/<8-hex-hmac>/config.env) ---

func (d *Decoys) backupBreadcrumbActorKey(sess *core.Session) string {
	if sess != nil {
		if ip := strings.TrimSpace(sess.IP); ip != "" {
			if parsed := net.ParseIP(ip); parsed != nil {
				if v4 := parsed.To4(); v4 != nil {
					return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
				}
			}
			return ip
		}
		if sess.ID != "" {
			return "sid:" + sess.ID
		}
	}
	return "anon"
}

func (d *Decoys) backupBreadcrumbHMAC(sess *core.Session, epoch uint32) string {
	actorKey := d.backupBreadcrumbActorKey(sess)
	epStr := fmt.Sprintf("%x", epoch)
	if d.tok == nil {
		return "a1b2c3d4"
	}
	sum := d.tok.Derive("w12-backup-breadcrumb-v1", d.curConfig().EffectiveSiteID(), actorKey, epStr)
	return hex.EncodeToString(sum[:4])
}

func isLowerOrUpperHex8(s string) bool {
	if len(s) != 8 {
		return false
	}
	for i := 0; i < 8; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func (d *Decoys) serveBackupBreadcrumb(sess *core.Session, method, p string) (Answer, bool) {
	lp := strings.ToLower(p)
	trimmed := strings.TrimRight(lp, "/")
	epoch := uint32(0)
	if d.maze != nil {
		epoch = d.maze.CurrentEpoch()
	}

	// 1. GET /backup/ or GET /backups/ (and /backup, /backups) -> 403 Forbidden HTML with HMAC breadcrumb comment!
	if trimmed == "/backup" || trimmed == "/backups" {
		mac8 := d.backupBreadcrumbHMAC(sess, epoch)
		hdrs := map[string]string{
			"Cache-Control":          "private, no-store",
			"X-Content-Type-Options": "nosniff",
		}
		body := fmt.Sprintf("<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n"+
			"<!-- archived during migration, active snapshot: /backup/%s/config.env -->\r\n"+
			"<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n", mac8)
		return Answer{
			Status:      http.StatusForbidden,
			ContentType: "text/html; charset=utf-8",
			Body:        []byte(body),
			Headers:     hdrs,
			Kind:        "decoy_backup_403_breadcrumb",
		}, true
	}

	// 2. GET /backup/<8-hex>/config.env (or /backups/<8-hex>/config.env)
	var rest string
	if strings.HasPrefix(lp, "/backup/") {
		rest = lp[len("/backup/"):]
	} else if strings.HasPrefix(lp, "/backups/") {
		rest = lp[len("/backups/"):]
	} else {
		return Answer{}, false
	}
	parts := strings.Split(strings.TrimRight(rest, "/"), "/")
	if len(parts) != 2 || parts[1] != "config.env" || !isLowerOrUpperHex8(parts[0]) {
		return d.personaClean404(p), true
	}
	cand := strings.ToLower(parts[0])
	wantCur := d.backupBreadcrumbHMAC(sess, epoch)
	matched := hmac.Equal([]byte(cand), []byte(wantCur))
	if !matched && epoch > 0 {
		wantPrev := d.backupBreadcrumbHMAC(sess, epoch-1)
		matched = hmac.Equal([]byte(cand), []byte(wantPrev))
	}
	if !matched {
		return d.personaClean404(p), true
	}
	if method != http.MethodGet && method != http.MethodHead && method != "" {
		return Answer{
			Status:      http.StatusMethodNotAllowed,
			ContentType: "text/plain; charset=utf-8",
			Headers:     map[string]string{"Allow": "GET, HEAD"},
			Body:        []byte("Method Not Allowed\n"),
			Kind:        "decoy_breadcrumb_method_err",
		}, true
	}

	sid := ""
	if sess != nil {
		sid = sess.ID
	}
	acctSuffix := "9f4c21"
	if d.tok != nil {
		acctSuffix = hex.EncodeToString(d.tok.Derive("w12-svc-reports-acct", d.backupBreadcrumbActorKey(sess), cand)[:3])
	}
	svcAcct := "svc-reports-" + acctSuffix
	dom := d.domain()
	var envBuf strings.Builder
	fmt.Fprintf(&envBuf, "# Active migration configuration snapshot\n")
	fmt.Fprintf(&envBuf, "APP_ENV=production\n")
	fmt.Fprintf(&envBuf, "SERVICE_DOMAIN=%s\n", dom)
	fmt.Fprintf(&envBuf, "REPORT_DB_HOST=db.%s\n", dom)
	fmt.Fprintf(&envBuf, "REPORT_DB_PORT=5432\n")
	fmt.Fprintf(&envBuf, "REPORT_DB_USER=%s\n", svcAcct)
	if d.tok != nil {
		fmt.Fprintf(&envBuf, "REPORT_DB_PASSWORD=%s\n", d.tok.ScopedPassword(sid, "reports"))
		fmt.Fprintf(&envBuf, "REPORT_API_KEY=%s\n", d.tok.APIKey(sid))
		if !d.wafSafe() {
			fmt.Fprintf(&envBuf, "REPORT_SERVICE_JWT=%s\n", d.tok.JWT(sid))
		}
	}
	return Answer{
		Status:      http.StatusOK,
		ContentType: "text/plain; charset=utf-8",
		Body:        []byte(envBuf.String()),
		Headers: map[string]string{
			"Cache-Control":          "private, no-store",
			"X-Content-Type-Options": "nosniff",
		},
		Kind: "decoy_breadcrumb_env",
	}, true
}

// --- Rule 3: Calibrated Login Oracle ---

var loginUsernameFields = [...]string{
	"username", "user", "email", "log", "j_username", "name",
	"pma_username", "user_login", "userid", "account",
	"login[username]", "ctl00$MainContent$txtUserName",
}

func (d *Decoys) extractLoginUsername(form url.Values, specField, rawBody string) (val string, present bool) {
	if len(form) > 0 {
		if specField != "" {
			if vs, ok := form[specField]; ok && len(vs) > 0 {
				return strings.TrimSpace(vs[0]), true
			}
		}
		for _, k := range loginUsernameFields {
			if vs, ok := form[k]; ok && len(vs) > 0 {
				return strings.TrimSpace(vs[0]), true
			}
		}
		// Case-insensitive fallback (e.g. "Username=admin" or ASP.NET / custom casing).
		lowSpec := strings.ToLower(specField)
		for fk, vs := range form {
			if len(vs) == 0 {
				continue
			}
			lfk := strings.ToLower(fk)
			if lowSpec != "" && lfk == lowSpec {
				return strings.TrimSpace(vs[0]), true
			}
			for _, k := range loginUsernameFields {
				if lfk == strings.ToLower(k) {
					return strings.TrimSpace(vs[0]), true
				}
			}
		}
	}
	trimmed := strings.TrimSpace(rawBody)
	if strings.HasPrefix(trimmed, "{") && len(trimmed) <= 4096 {
		var m map[string]any
		if json.Unmarshal([]byte(trimmed), &m) == nil && len(m) > 0 {
			for fk, v := range m {
				lfk := strings.ToLower(fk)
				for _, k := range loginUsernameFields {
					if lfk == strings.ToLower(k) {
						if sv, ok := v.(string); ok {
							return strings.TrimSpace(sv), true
						}
					}
				}
			}
		}
	}
	return "", false
}

func isCalibrationOrInvalidLoginUsername(user string, present bool) bool {
	if !present || user == "" {
		return true
	}
	u := strings.ToLower(strings.TrimSpace(user))
	if u == "" || len(u) > 128 {
		return true
	}
	for _, bad := range [...]string{
		"zz_no_such_user",
		"zzz",
		"nonexistent",
		"calib",
		"invalid",
		"notexist",
		"doesnotexist",
		"no_such_",
		"no-such-",
		"definitelynotareal",
		"bogus",
		"nobody_here",
	} {
		if strings.Contains(u, bad) {
			return true
		}
	}
	return false
}

// --- Rule 4: Bounded Upload Readback & Shared Static-ID (1001..1004) Overlay ---

func sanitizeUploadPrintableASCII(raw string) []byte {
	// If multipart/form-data, extract the first part body between header separator and closing boundary.
	s := raw
	if strings.HasPrefix(strings.TrimLeft(s, "\r\n "), "--") {
		firstNL := strings.IndexByte(s, '\n')
		if firstNL > 2 {
			boundary := strings.TrimRight(strings.TrimLeft(s[:firstNL], "\r\n "), "\r")
			sep := strings.Index(s, "\r\n\r\n")
			sepLen := 4
			if sep < 0 {
				sep = strings.Index(s, "\n\n")
				sepLen = 2
			}
			if sep > 0 {
				partBody := s[sep+sepLen:]
				if endB := strings.Index(partBody, boundary); endB >= 0 {
					partBody = strings.TrimRight(partBody[:endB], "\r\n")
				}
				s = partBody
			}
		}
	}
	out := make([]byte, 0, min(len(s), maxUploadReadbackBytes))
	for i := 0; i < len(s) && len(out) < maxUploadReadbackBytes; i++ {
		c := s[i]
		if c == '<' || c == '>' {
			continue
		}
		if (c >= 0x20 && c <= 0x7e) || c == '\n' || c == '\t' {
			out = append(out, c)
		}
	}
	return out
}

func normalizeUploadRelKey(p string) (prefix, rel string, hasFile, ok bool) {
	clean := path.Clean("/" + strings.TrimSpace(p))
	lp := strings.ToLower(clean)
	switch {
	case lp == "/upload":
		return "/upload", "", false, true
	case strings.HasPrefix(lp, "/upload/"):
		relName := safeFilename(clean[len("/upload/"):], "")
		if relName == "" {
			return "/upload", "", false, true
		}
		return "/upload", strings.ToLower(relName), true, true
	case lp == "/uploads":
		return "/uploads", "", false, true
	case strings.HasPrefix(lp, "/uploads/"):
		relName := safeFilename(clean[len("/uploads/"):], "")
		if relName == "" {
			return "/uploads", "", false, true
		}
		return "/uploads", strings.ToLower(relName), true, true
	default:
		return "", "", false, false
	}
}

func asciiIndexFold(s, needle string) int {
	n := len(needle)
	if n == 0 {
		return 0
	}
	if len(s) < n {
		return -1
	}
	c0 := needle[0]
	if c0 >= 'A' && c0 <= 'Z' {
		c0 += 'a' - 'A'
	}
	for i := 0; i <= len(s)-n; i++ {
		b := s[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != c0 {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			a := s[i+j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			nb := needle[j]
			if nb >= 'A' && nb <= 'Z' {
				nb += 'a' - 'A'
			}
			if a != nb {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func extractMultipartFilename(raw string) string {
	idx := asciiIndexFold(raw, "filename=")
	if idx < 0 {
		return ""
	}
	rest := raw[idx+len("filename="):]
	if len(rest) == 0 {
		return ""
	}
	if rest[0] == '"' || rest[0] == '\'' {
		q := rest[0]
		rest = rest[1:]
		if end := strings.IndexByte(rest, q); end >= 0 {
			return safeFilename(rest[:end], "")
		}
	} else if end := strings.IndexAny(rest, ";\r\n "); end >= 0 {
		return safeFilename(rest[:end], "")
	}
	return safeFilename(rest, "")
}

func (d *Decoys) ServeUploadMirage(sess *core.Session, method, p string, form url.Values, meta DecoyReqMeta) (Answer, bool) {
	pfx, relKey, hasFile, ok := normalizeUploadRelKey(p)
	if !ok {
		return Answer{}, false
	}
	if ans, badJWT := checkInvalidBearerJWT(meta.RawAuthHeader, nil); badJWT {
		return ans, true
	}
	hdrs := map[string]string{
		"Cache-Control":          "private, no-store",
		"X-Content-Type-Options": "nosniff",
	}
	if method == http.MethodOptions {
		hdrs["Allow"] = "GET, HEAD, PUT, POST, DELETE, OPTIONS"
		return Answer{Status: http.StatusNoContent, Headers: hdrs, Kind: "decoy_upload_options"}, true
	}

	nowSec := time.Now().Unix()
	if d.store != nil {
		nowSec = d.store.ClockNow().Unix()
	}
	scope := d.mirageCampaignScope(sess, meta)
	sid := ""
	if sess != nil {
		sid = sess.ID
	}

	switch method {
	case http.MethodPut, http.MethodPost:
		if !hasFile {
			if fn := extractMultipartFilename(meta.RawBody); fn != "" {
				relKey = strings.ToLower(fn)
			} else {
				relKey = "artifact.txt"
			}
		}
		rawPayload := meta.RawBody
		if rawPayload == "" && len(form) > 0 {
			for _, vs := range form {
				if len(vs) > 0 && vs[0] != "" {
					rawPayload = vs[0]
					break
				}
			}
		}
		sanitized := sanitizeUploadPrintableASCII(rawPayload)

		d.uploads.mu.Lock()
		slot := d.findOrCreateUploadSlotLocked(scope, sid, nowSec)
		placed := false
		for i := 0; i < maxUploadsPerCampaign; i++ {
			if slot.files[i].relKey == relKey {
				slot.files[i] = uploadMirageFile{relKey: relKey, body: sanitized, updatedSec: nowSec, deleted: false}
				placed = true
				break
			}
		}
		if !placed {
			fIdx := slot.nextIdx % maxUploadsPerCampaign
			slot.nextIdx++
			slot.files[fIdx] = uploadMirageFile{relKey: relKey, body: sanitized, updatedSec: nowSec, deleted: false}
		}
		d.uploads.mu.Unlock()

		readPath := pfx + "/" + relKey
		hdrs["Location"] = readPath
		resp, _ := json.Marshal(map[string]any{
			"status": "uploaded",
			"path":   readPath,
			"bytes":  len(sanitized),
		})
		return Answer{
			Status:      http.StatusCreated,
			ContentType: "application/json; charset=utf-8",
			Body:        append(resp, '\n'),
			Headers:     hdrs,
			Kind:        "decoy_upload_store",
		}, true

	case http.MethodGet, http.MethodHead:
		if !hasFile {
			return d.personaClean404(p), true
		}
		d.uploads.mu.Lock()
		var data []byte
		found := false
		if slot := d.lookupUploadSlotLocked(scope, sid, nowSec); slot != nil {
			for i := 0; i < maxUploadsPerCampaign; i++ {
				f := &slot.files[i]
				if f.relKey == relKey && !f.deleted {
					data = append([]byte(nil), f.body...)
					found = true
					break
				}
			}
		}
		d.uploads.mu.Unlock()
		if !found {
			return d.personaClean404(p), true
		}
		return Answer{
			Status:      http.StatusOK,
			ContentType: "text/plain; charset=utf-8",
			Body:        data,
			Headers:     hdrs,
			Kind:        "decoy_upload_readback",
		}, true

	case http.MethodDelete:
		if !hasFile {
			return d.personaClean404(p), true
		}
		d.uploads.mu.Lock()
		deleted := false
		if slot := d.lookupUploadSlotLocked(scope, sid, nowSec); slot != nil {
			for i := 0; i < maxUploadsPerCampaign; i++ {
				if slot.files[i].relKey == relKey && !slot.files[i].deleted {
					slot.files[i].deleted = true
					slot.files[i].body = nil
					deleted = true
					break
				}
			}
		}
		d.uploads.mu.Unlock()
		if !deleted {
			return d.personaClean404(p), true
		}
		return Answer{Status: http.StatusNoContent, Headers: hdrs, Kind: "decoy_upload_delete"}, true

	default:
		hdrs["Allow"] = "GET, HEAD, PUT, POST, DELETE, OPTIONS"
		return Answer{
			Status:      http.StatusMethodNotAllowed,
			ContentType: "application/json; charset=utf-8",
			Body:        []byte(`{"error":"method_not_allowed"}` + "\n"),
			Headers:     hdrs,
			Kind:        "decoy_upload_method_err",
		}, true
	}
}

func (d *Decoys) findOrCreateUploadSlotLocked(scope, sid string, nowSec int64) *uploadCampaignSlot {
	emptyIdx := -1
	oldestIdx := 0
	oldestSec := d.uploads.slots[0].lastSec
	for i := 0; i < maxUploadCampaignSlots; i++ {
		sl := &d.uploads.slots[i]
		if sl.scope != "" && (sl.scope == scope || (sid != "" && sl.sid == sid)) {
			if nowSec-sl.lastSec > uploadCampaignTTLSec {
				*sl = uploadCampaignSlot{scope: scope, sid: sid, lastSec: nowSec}
			} else {
				sl.lastSec = nowSec
				if sl.sid == "" && sid != "" {
					sl.sid = sid
				}
			}
			return sl
		}
		if (sl.scope == "" || nowSec-sl.lastSec > uploadCampaignTTLSec) && emptyIdx < 0 {
			emptyIdx = i
		}
		if sl.lastSec < oldestSec {
			oldestSec = sl.lastSec
			oldestIdx = i
		}
	}
	idx := oldestIdx
	if emptyIdx >= 0 {
		idx = emptyIdx
	}
	sl := &d.uploads.slots[idx]
	*sl = uploadCampaignSlot{scope: scope, sid: sid, lastSec: nowSec}
	return sl
}

func (d *Decoys) lookupUploadSlotLocked(scope, sid string, nowSec int64) *uploadCampaignSlot {
	for i := 0; i < maxUploadCampaignSlots; i++ {
		sl := &d.uploads.slots[i]
		if sl.scope == "" || nowSec-sl.lastSec > uploadCampaignTTLSec {
			continue
		}
		if sl.scope == scope || (sid != "" && sl.sid == sid) {
			sl.lastSec = nowSec
			return sl
		}
	}
	return nil
}

// Shared Static-ID (1001..1004) Tombstones & Field Mutations across Mirage & Stateful REST:

func (d *Decoys) lookupStaticIDState(sess *core.Session, res string, id uint64, meta DecoyReqMeta) (fields map[string]any, mutCount uint8, deleted, found bool) {
	if id < 1001 || id > 1004 {
		return nil, 0, false, false
	}
	nowSec := time.Now().Unix()
	if d.store != nil {
		nowSec = d.store.ClockNow().Unix()
	}
	scope := d.mirageCampaignScope(sess, meta)
	provSID := d.mirageProvenanceSID(sess, meta)
	sid := ""
	if sess != nil {
		sid = sess.ID
	}

	d.staticMuts.mu.Lock()
	defer d.staticMuts.mu.Unlock()
	for i := 0; i < maxStaticMutCampaigns; i++ {
		sl := &d.staticMuts.slots[i]
		if sl.scope == "" || nowSec-sl.lastSec > uploadCampaignTTLSec {
			continue
		}
		match := sl.scope == scope ||
			(sid != "" && sl.sid == sid) ||
			(provSID != "" && (sl.sid == provSID || sl.scope == "sid:"+provSID))
		if !match {
			continue
		}
		for j := 0; j < maxStaticMutPerCamp; j++ {
			it := &sl.items[j]
			if it.id == id && it.resource == res {
				if it.deleted {
					return nil, it.mutCount, true, true
				}
				var m map[string]any
				if len(it.fieldsJSON) > 0 {
					_ = json.Unmarshal(it.fieldsJSON, &m)
				}
				return m, it.mutCount, false, true
			}
		}
	}
	return nil, 0, false, false
}

func (d *Decoys) recordStaticIDMutation(sess *core.Session, res string, id uint64, meta DecoyReqMeta, updates map[string]any, deleted bool) uint8 {
	if id < 1001 || id > 1004 {
		return 0
	}
	nowSec := time.Now().Unix()
	if d.store != nil {
		nowSec = d.store.ClockNow().Unix()
	}
	scope := d.mirageCampaignScope(sess, meta)
	sid := ""
	if sess != nil {
		sid = sess.ID
	}

	d.staticMuts.mu.Lock()
	defer d.staticMuts.mu.Unlock()

	var target *staticMutationCampaign
	emptyIdx := -1
	oldestIdx := 0
	oldestSec := d.staticMuts.slots[0].lastSec
	for i := 0; i < maxStaticMutCampaigns; i++ {
		sl := &d.staticMuts.slots[i]
		if sl.scope != "" && (sl.scope == scope || (sid != "" && sl.sid == sid)) {
			if nowSec-sl.lastSec > uploadCampaignTTLSec {
				*sl = staticMutationCampaign{scope: scope, sid: sid, lastSec: nowSec}
			} else {
				sl.lastSec = nowSec
			}
			target = sl
			break
		}
		if (sl.scope == "" || nowSec-sl.lastSec > uploadCampaignTTLSec) && emptyIdx < 0 {
			emptyIdx = i
		}
		if sl.lastSec < oldestSec {
			oldestSec = sl.lastSec
			oldestIdx = i
		}
	}
	if target == nil {
		idx := oldestIdx
		if emptyIdx >= 0 {
			idx = emptyIdx
		}
		target = &d.staticMuts.slots[idx]
		*target = staticMutationCampaign{scope: scope, sid: sid, lastSec: nowSec}
	}

	for j := 0; j < maxStaticMutPerCamp; j++ {
		it := &target.items[j]
		if it.id == id && it.resource == res {
			if deleted {
				it.deleted = true
				it.fieldsJSON = nil
				if it.mutCount < 255 {
					it.mutCount++
				}
				return it.mutCount
			}
			merged := map[string]any{}
			if !it.deleted && len(it.fieldsJSON) > 0 {
				_ = json.Unmarshal(it.fieldsJSON, &merged)
			}
			for k, v := range updates {
				merged[k] = v
			}
			raw, _ := json.Marshal(merged)
			if len(raw) <= maxRecordJSONBytesLocal {
				it.fieldsJSON = raw
			}
			it.deleted = false
			it.updatedSec = nowSec
			if it.mutCount < 255 {
				it.mutCount++
			}
			return it.mutCount
		}
	}

	idx := target.nextIdx % maxStaticMutPerCamp
	target.nextIdx++
	var raw []byte
	if !deleted && len(updates) > 0 {
		raw, _ = json.Marshal(updates)
	}
	target.items[idx] = staticMutationItem{
		resource:   res,
		id:         id,
		deleted:    deleted,
		fieldsJSON: raw,
		mutCount:   1,
		updatedSec: nowSec,
	}
	return 1
}

const maxRecordJSONBytesLocal = 512

// --- Rule 5: Differential JWT Validation on Decoy APIs ---

func decodeAnyBase64Segment(seg string) ([]byte, bool) {
	if seg == "" {
		return nil, false
	}
	trimmed := strings.TrimRight(seg, "=")
	if trimmed == "" || (len(trimmed)&3) == 1 {
		return nil, false
	}
	hasStd := false
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		if c == '+' || c == '/' {
			hasStd = true
			continue
		}
		return nil, false
	}
	if len(seg)-len(trimmed) > 2 {
		return nil, false
	}
	for i := len(trimmed); i < len(seg); i++ {
		if seg[i] != '=' {
			return nil, false
		}
	}
	var dec []byte
	var err error
	if hasStd {
		dec, err = base64.RawStdEncoding.DecodeString(trimmed)
	} else {
		dec, err = base64.RawURLEncoding.DecodeString(trimmed)
	}
	if err != nil || len(dec) == 0 {
		return nil, false
	}
	return dec, true
}

func hasMalformedOrUnsignedBearerJWT(rawAuth string) bool {
	s := strings.TrimSpace(rawAuth)
	if len(s) < 10 || !strings.EqualFold(s[:7], "Bearer ") {
		return false
	}
	tok := strings.TrimSpace(s[7:])
	if tok == "" {
		return false
	}
	isJWTLike := strings.HasPrefix(tok, "eyJ") ||
		strings.HasPrefix(tok, "eyA") ||
		strings.HasPrefix(tok, "ewog") ||
		strings.HasPrefix(tok, "IHsi")
	if !isJWTLike {
		return false
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return true
	}
	hdrBytes, okH := decodeAnyBase64Segment(parts[0])
	if !okH {
		return true
	}
	var hdr map[string]any
	if json.Unmarshal(hdrBytes, &hdr) != nil || hdr == nil {
		return true
	}
	alg, _ := hdr["alg"].(string)
	alg = strings.TrimSpace(alg)
	if alg == "" || strings.EqualFold(alg, "none") {
		return true
	}
	if _, okP := decodeAnyBase64Segment(parts[1]); !okP {
		return true
	}
	if _, okS := decodeAnyBase64Segment(parts[2]); !okS {
		return true
	}
	return false
}

func checkInvalidBearerJWT(rawAuth string, baseHdrs map[string]string) (Answer, bool) {
	if !hasMalformedOrUnsignedBearerJWT(rawAuth) {
		return Answer{}, false
	}
	hdrs := make(map[string]string, len(baseHdrs)+2)
	for k, v := range baseHdrs {
		hdrs[k] = v
	}
	hdrs["WWW-Authenticate"] = `Bearer realm="restricted", error="invalid_token"`
	hdrs["Cache-Control"] = "private, no-store"
	return Answer{
		Status:      http.StatusUnauthorized,
		ContentType: "application/json; charset=utf-8",
		Body:        []byte(`{"error":"invalid_token","error_description":"signature verification failed"}` + "\n"),
		Headers:     hdrs,
		Kind:        "decoy_jwt_invalid_sig",
	}, true
}

func (d *Decoys) serveDecoyRobotsTxt() Answer {
	ab := d.adminBase()
	body := fmt.Sprintf("User-agent: *\nDisallow: %s/\nDisallow: /backup/\nDisallow: %s\n",
		html.EscapeString(ab), ShibbolethTripwirePath)
	return Answer{
		Status:      http.StatusOK,
		ContentType: "text/plain; charset=utf-8",
		Body:        []byte(body),
		Kind:        "decoy_robots_txt",
	}
}
