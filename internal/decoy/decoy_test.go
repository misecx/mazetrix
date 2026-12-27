// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/token"
)

func setupDecoys(t *testing.T, mut func(*config.Config)) (*Decoys, *core.Store, *token.Maker, *core.Session) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = ""
	cfg.Secret = "decoy-test-secret-0001"
	cfg.Deception.Domain = "bank.internal.example"
	cfg.Deception.ServiceAccount = "svc-platform"
	cfg.Deception.InternalPrefix = "/_chk"
	if mut != nil {
		mut(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, err := core.NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tok := token.New(cfg.Secret)
	mz := maze.New(cfg, tok, nil)
	d := New(cfg, tok, mz, store)
	sess := store.Get("203.0.113.55", "scanner/1.0")
	return d, store, tok, sess
}

func TestFormatFaithfulJSONAndPHPDecoys(t *testing.T) {
	d, _, tok, sess := setupDecoys(t, nil)

	// /actuator/env -> valid JSON with session honeytokens.
	ans := d.Serve(sess, http.MethodGet, "/actuator/env", nil, nil)
	if ans.Status != 200 || !strings.HasPrefix(ans.ContentType, "application/json") {
		t.Fatalf("/actuator/env: status=%d ct=%q", ans.Status, ans.ContentType)
	}
	var envDoc map[string]any
	if err := json.Unmarshal(ans.Body, &envDoc); err != nil {
		t.Fatalf("/actuator/env invalid JSON: %v\n%s", err, string(ans.Body))
	}
	if hits := tok.Scan(string(ans.Body)); len(hits) < 4 {
		t.Fatalf("/actuator/env want >=4 honeytokens, got %d", len(hits))
	}

	// /debug/vars -> valid expvar JSON with session honeytokens.
	ans = d.Serve(sess, http.MethodGet, "/debug/vars", nil, nil)
	if ans.Status != 200 || !strings.HasPrefix(ans.ContentType, "application/json") {
		t.Fatalf("/debug/vars: status=%d ct=%q", ans.Status, ans.ContentType)
	}
	var varsDoc map[string]any
	if err := json.Unmarshal(ans.Body, &varsDoc); err != nil {
		t.Fatalf("/debug/vars invalid JSON: %v", err)
	}
	if _, ok := varsDoc["memstats"]; !ok {
		t.Fatal("/debug/vars missing memstats")
	}
	if hits := tok.Scan(string(ans.Body)); len(hits) < 2 {
		t.Fatalf("/debug/vars want >=2 honeytokens, got %d", len(hits))
	}

	// wp-config.php.bak & config.php.bak -> valid PHP syntax.
	for _, p := range []string{"/wp-config.php.bak", "/config.php.bak"} {
		ans = d.Serve(sess, http.MethodGet, p, nil, nil)
		body := string(ans.Body)
		if !strings.HasPrefix(body, "<?php\n") {
			t.Fatalf("%s does not start with <?php: %q", p, body[:min(30, len(body))])
		}
		if hits := tok.Scan(body); len(hits) < 3 {
			t.Fatalf("%s missing honeytokens: got %d", p, len(hits))
		}
	}
}

func TestFormatFaithfulZIPHeapdumpSQLAndSSHKey(t *testing.T) {
	d, _, tok, sess := setupDecoys(t, nil)

	// /backup.zip -> real ZIP magic PK\x03\x04, opens via archive/zip, NO fake 64MB Content-Length.
	zipAns := d.Serve(sess, http.MethodGet, "/backup.zip", nil, nil)
	if zipAns.Status != 200 || zipAns.ContentType != "application/zip" {
		t.Fatalf("/backup.zip status=%d ct=%q", zipAns.Status, zipAns.ContentType)
	}
	if _, hasCL := zipAns.Headers["Content-Length"]; hasCL {
		t.Fatalf("/backup.zip must not set fake Content-Length header: %v", zipAns.Headers)
	}
	if !bytes.HasPrefix(zipAns.Body, []byte{'P', 'K', 0x03, 0x04}) {
		t.Fatalf("/backup.zip missing PK\\x03\\x04 magic: %x", zipAns.Body[:min(8, len(zipAns.Body))])
	}
	zr, err := zip.NewReader(bytes.NewReader(zipAns.Body), int64(len(zipAns.Body)))
	if err != nil {
		t.Fatalf("/backup.zip failed zip.NewReader: %v", err)
	}
	var extracted strings.Builder
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		extracted.Write(b)
	}
	if hits := tok.Scan(extracted.String()); len(hits) < 4 {
		t.Fatalf("/backup.zip contents missing honeytokens: got %d", len(hits))
	}

	// /actuator/heapdump -> real Java HPROF 1.0.2 header, NO fake 64MB Content-Length.
	heapAns := d.Serve(sess, http.MethodGet, "/actuator/heapdump", nil, nil)
	if heapAns.Stream == nil {
		t.Fatal("/actuator/heapdump missing Stream")
	}
	if _, hasCL := heapAns.Headers["Content-Length"]; hasCL {
		t.Fatalf("/actuator/heapdump must not set fake Content-Length: %v", heapAns.Headers)
	}
	chunk := heapAns.Stream(4096)
	if !bytes.HasPrefix(chunk, []byte("JAVA PROFILE 1.0.2\x00")) {
		t.Fatalf("/actuator/heapdump bad magic header: %q", chunk[:min(24, len(chunk))])
	}
	if hits := tok.Scan(string(chunk)); len(hits) < 4 {
		t.Fatalf("/actuator/heapdump missing embedded honeytokens: got %d", len(hits))
	}

	// /backup.sql -> valid 60-char bcrypt hashes, NO fake 64MB Content-Length.
	sqlAns := d.Serve(sess, http.MethodGet, "/backup.sql", nil, nil)
	if sqlAns.Stream == nil {
		t.Fatal("/backup.sql missing Stream")
	}
	if _, hasCL := sqlAns.Headers["Content-Length"]; hasCL {
		t.Fatalf("/backup.sql must not set fake Content-Length: %v", sqlAns.Headers)
	}
	sqlText := string(sqlAns.Stream(4096))
	if !regexp.MustCompile(`\$2a\$12\$[./A-Za-z0-9]{53}`).MatchString(sqlText) {
		t.Fatalf("/backup.sql missing valid 60-char bcrypt hash:\n%s", sqlText)
	}
	if hits := tok.Scan(sqlText); len(hits) < 3 {
		t.Fatalf("/backup.sql missing honeytokens: got %d", len(hits))
	}

	// /.ssh/id_rsa -> valid OpenSSH key with openssh-key-v1\x00 header.
	keyAns := d.Serve(sess, http.MethodGet, "/.ssh/id_rsa", nil, nil)
	lines := strings.Split(strings.TrimSpace(string(keyAns.Body)), "\n")
	raw, err := base64.StdEncoding.DecodeString(strings.Join(lines[1:len(lines)-1], ""))
	if err != nil || !bytes.HasPrefix(raw, []byte("openssh-key-v1\x00")) {
		t.Fatalf("/.ssh/id_rsa invalid OpenSSH payload: err=%v", err)
	}
}

func TestFakeLoginLayoutConsistencyAdminNavInsideMainAndEscapeLink(t *testing.T) {
	d, store, _, sess := setupDecoys(t, nil)

	// GET (200) and failed POST (401) must share identical layout (<main>, <form>, <footer>).
	getAns := d.Serve(sess, http.MethodGet, "/admin-staging/login", nil, nil)
	postAns := d.Serve(sess, http.MethodPost, "/admin-staging/login", nil, url.Values{"username": {"admin"}, "password": {"wrong1"}})
	if getAns.Status != 200 || postAns.Status != 401 {
		t.Fatalf("login statuses: GET=%d POST=%d", getAns.Status, postAns.Status)
	}
	for name, body := range map[string]string{"GET 200": string(getAns.Body), "POST 401": string(postAns.Body)} {
		for _, want := range []string{"<main>", "<form method=\"post\"", "</main>", `href="/_chk/verify"`} {
			if !strings.Contains(body, want) {
				t.Fatalf("%s login page missing %q", name, want)
			}
		}
	}
	// Strip the single error paragraph from 401 and verify the layout matches 200.
	noErr := strings.Replace(string(postAns.Body), `<p class="err">Invalid username or password.</p>`, "", 1)
	if noErr != string(getAns.Body) {
		t.Fatalf("200 and 401 login layouts differ beyond error notice")
	}

	// Admin console must place <nav> INSIDE <main> so mimic wrapping preserves it.
	store.SetLoggedIn(sess)
	adm := d.Serve(sess, http.MethodGet, "/admin-staging/điều-khiển-hệ-thống", nil, nil)
	admBody := string(adm.Body)
	if !utf8.ValidString(admBody) {
		t.Fatal("admin page with Vietnamese section produced invalid UTF-8")
	}
	mainIdx := strings.Index(admBody, "<main>")
	navIdx := strings.Index(admBody, "<nav")
	mainEnd := strings.Index(admBody, "</main>")
	if mainIdx < 0 || navIdx < mainIdx || navIdx > mainEnd {
		t.Fatalf("admin <nav> must be inside <main> (main=%d nav=%d /main=%d)", mainIdx, navIdx, mainEnd)
	}
	if !strings.Contains(admBody, `href="/_chk/verify"`) {
		t.Fatal("admin page missing escape link")
	}
}

func TestDecoyOPSECZeroBrandOrHardcodedLeakage(t *testing.T) {
	forbidden := []string{"mazetrix", "misecx", "phuongna", "metran", "corp.example", "svc-deploy"}
	paths := []string{
		"/.env", "/.aws/credentials", "/.git/config", "/.git/HEAD", "/.ssh/id_rsa",
		"/actuator/env", "/debug/vars", "/config.php.bak", "/wp-config.php.bak",
		"/server-status", "/xmlrpc.php", "/api/internal/users",
		"/.claude/.credentials.json", "/.claude/settings.json", "/.mcp.json",
		"/.cursor/mcp.json", "/.vscode/mcp.json", "/api/v1/topology/graph",
		"/ops/topology", "/api/v1/mirage/orders",
		"/admin-staging/login", "/admin-staging/dashboard", "/admin-staging/users",
		"/admin-staging/tokens", "/admin-staging/backups",
	}
	for _, loc := range []string{"en", "vi"} {
		d, store, _, sess := setupDecoys(t, func(c *config.Config) { c.Content.Locale = loc })
		store.SetLoggedIn(sess)
		for _, p := range paths {
			ans := d.Serve(sess, http.MethodGet, p, nil, nil)
			content := string(ans.Body)
			if ans.Stream != nil {
				content = string(ans.Stream(4096))
			}
			lower := strings.ToLower(content)
			for _, bad := range forbidden {
				if strings.Contains(lower, bad) {
					t.Fatalf("OPSEC leak %q in %s (locale=%s)", bad, p, loc)
				}
			}
		}
		// Check streamed binary & SQL decoys too.
		for _, p := range []string{"/backup.sql", "/actuator/heapdump"} {
			ans := d.Serve(sess, http.MethodGet, p, nil, nil)
			lower := strings.ToLower(string(ans.Stream(4096)))
			for _, bad := range forbidden {
				if strings.Contains(lower, bad) {
					t.Fatalf("OPSEC leak %q in %s (locale=%s)", bad, p, loc)
				}
			}
		}
	}
}
