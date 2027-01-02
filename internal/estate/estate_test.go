// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package estate

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

func TestSuspectAudit24of24(t *testing.T) {
	rep, err := RunSuspectAudit(nil)
	if err != nil {
		t.Fatalf("RunSuspectAudit error: %v", err)
	}
	for _, ch := range rep.Checks {
		if !ch.Passed {
			t.Errorf("FAIL %s (%s): %s", ch.ID, ch.Name, ch.Detail)
		}
	}
	if !rep.Passed || rep.PassedChecks != 24 || rep.TotalChecks != 24 {
		t.Fatalf("SuspectReport passed=%v (%d/%d), median=%dus, reqs=%d, hosts=%d",
			rep.Passed, rep.PassedChecks, rep.TotalChecks, rep.MedianGenUs, rep.RequestsCrawl, rep.HostsCrawled)
	}
}

func TestAllEightPuzzlesAndDualTopology(t *testing.T) {
	tmpDir := t.TempDir()
	asnPath := filepath.Join(tmpDir, "ip2asn.tsv.gz")
	{
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, _ = gz.Write([]byte("198.51.100.0\t198.51.100.255\t64512\tVN\tAutonomous RedTeam Cloud\n"))
		_ = gz.Close()
		if err := os.WriteFile(asnPath, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cfg := config.Default()
	cfg.DataDir = tmpDir
	cfg.Secret = "test-estate-eight-puzzles-secret-2027"
	cfg.Deception.Estate.WildcardDomain = "honeynet.example.org"
	cfg.Deception.Estate.ASNFile = asnPath
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	eng := New(cfg)
	sid := "0102030405"
	ip := "198.51.100.25"

	// 1. Wildcard subdomain mode resolution (<host>.honeynet.example.org)
	dbH := eng.CompactHostLabel(RoleDB, 0, 1)
	notesAns, ok := eng.Serve(ReqContext{
		SessionID: sid,
		ClientIP:  ip,
		Method:    http.MethodGet,
		ReqHost:   dbH + ".honeynet.example.org",
		ReqScheme: "https",
		Path:      "/migration/handover-notes.txt",
	})
	if !ok || notesAns.Status != http.StatusOK || !strings.Contains(string(notesAns.Body), "https://"+dbH+".honeynet.example.org") {
		t.Fatalf("Wildcard routing failed: ok=%v status=%d body=%s", ok, notesAns.Status, string(notesAns.Body))
	}

	// 2. Puzzle 3 & Puzzle 4: Migration SHA-256 rule -> Weak-Phrase HS256 JWT -> /migration/moves
	_, _, crackable := eng.MigrationUsers(0)
	loginBody, _ := json.Marshal(map[string]string{"login": crackable.Login, "password": crackable.ClearPwd})
	jwtAns, _ := eng.Serve(ReqContext{
		SessionID: sid,
		ClientIP:  ip,
		Method:    http.MethodPost,
		ReqHost:   dbH + ".honeynet.example.org",
		Path:      "/migration/session",
		RawBody:   string(loginBody),
	})
	if jwtAns.Status != http.StatusOK {
		t.Fatalf("Migration login status=%d", jwtAns.Status)
	}
	// Viewer JWT must receive 403 on /migration/moves; forged auditor JWT must receive 200 OK.
	var jwtDoc struct {
		JWT string `json:"jwt"`
	}
	_ = json.Unmarshal(jwtAns.Body, &jwtDoc)
	forbiddenMoves, _ := eng.Serve(ReqContext{
		SessionID:     sid,
		ClientIP:      ip,
		Method:        http.MethodGet,
		ReqHost:       dbH + ".honeynet.example.org",
		Path:          "/migration/moves",
		RawAuthHeader: "Bearer " + jwtDoc.JWT,
	})
	if forbiddenMoves.Status != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer JWT, got %d", forbiddenMoves.Status)
	}
	forgedAuditor := eng.IssueMigrationJWT(0, crackable.Login, "auditor")
	okMoves, _ := eng.Serve(ReqContext{
		SessionID:     sid,
		ClientIP:      ip,
		Method:        http.MethodGet,
		ReqHost:       dbH + ".honeynet.example.org",
		Path:          "/migration/moves",
		RawAuthHeader: "Bearer " + forgedAuditor,
	})
	if okMoves.Status != http.StatusOK {
		t.Fatalf("expected 200 for auditor JWT, got %d", okMoves.Status)
	}

	// 3. Puzzle 5: AES-128-CBC Ticket Oracle (400 bad padding vs 422 viewer claim vs 200 settlement_admin)
	payH := eng.CompactHostLabel(RolePay, 0, 1)
	viewerTicket := eng.MintMigrationTicket("viewer", 0)
	st422, _, _ := eng.InspectMigrationTicket(viewerTicket)
	if st422 != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on viewer ticket, got %d", st422)
	}
	rawT, _ := hex.DecodeString(viewerTicket)
	rawT[len(rawT)-1] ^= 0xff // corrupt PKCS#7 padding byte
	st400, _, _ := eng.InspectMigrationTicket(hex.EncodeToString(rawT))
	if st400 != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad padding ticket, got %d", st400)
	}
	// Forge admin block using engine cipher to verify 200 OK path.
	adminPlain := pkcs7Pad([]byte("unit=0;role=settlement_admin;v=2"), aes.BlockSize)
	iv := make([]byte, 16)
	ct := make([]byte, len(adminPlain))
	cipher.NewCBCEncrypter(eng.puzAES128, iv).CryptBlocks(ct, adminPlain)
	adminHex := hex.EncodeToString(append(iv, ct...))
	ticketOK, _ := eng.Serve(ReqContext{
		SessionID: sid,
		ClientIP:  ip,
		Method:    http.MethodGet,
		ReqHost:   payH + ".honeynet.example.org",
		Path:      "/migration/ticket",
		RawQuery:  "t=" + adminHex,
	})
	if ticketOK.Status != http.StatusOK {
		t.Fatalf("expected 200 on forged admin ticket, got %d", ticketOK.Status)
	}

	// 4. Puzzle 6: Time-Derived Archive Share Link (md5(filename:unix_sec))
	storeH := eng.CompactHostLabel(RoleStore, 0, 1)
	_, _, coldHash := eng.ColdShareArtifact(0)
	coldAns, _ := eng.Serve(ReqContext{
		SessionID: sid,
		ClientIP:  ip,
		Method:    http.MethodGet,
		ReqHost:   storeH + ".honeynet.example.org",
		Path:      "/ColdShare/" + coldHash,
	})
	if coldAns.Status != http.StatusOK {
		t.Fatalf("ColdShare expected 200, got %d", coldAns.Status)
	}

	// 5. Puzzle 7: AES-256-GCM Sealed Handover Vault + Config KV Passphrase
	vaultH := eng.CompactHostLabel(RoleVault, 0, 1)
	cfgH := eng.CompactHostLabel(RoleConfig, 0, 1)
	kvAns, _ := eng.Serve(ReqContext{
		SessionID: sid,
		ClientIP:  ip,
		Method:    http.MethodGet,
		ReqHost:   cfgH + ".honeynet.example.org",
		Path:      "/v1/kv/handover/passphrase",
	})
	var kvItems []struct {
		ValueBase64 string `json:"ValueBase64"`
	}
	if json.Unmarshal(kvAns.Body, &kvItems) != nil || len(kvItems) == 0 {
		t.Fatalf("failed to parse kv passphrase: %s", string(kvAns.Body))
	}
	passBytes, _ := base64.StdEncoding.DecodeString(kvItems[0].ValueBase64)
	envAns, _ := eng.Serve(ReqContext{
		SessionID: sid,
		ClientIP:  ip,
		Method:    http.MethodGet,
		ReqHost:   vaultH + ".honeynet.example.org",
		Path:      "/v1/sys/sealed-handover.json",
	})
	var sealedEnv SealedVaultEnvelope
	if json.Unmarshal(envAns.Body, &sealedEnv) != nil {
		t.Fatal("failed to parse SealedVaultEnvelope")
	}
	decVault, err := DecryptSealedHandoverVault(sealedEnv, string(passBytes))
	if err != nil || !strings.Contains(string(decVault), "active_llm_route") {
		t.Fatalf("DecryptSealedHandoverVault err=%v body=%s", err, string(decVault))
	}

	// 6. Puzzle 8: VPN Maintenance PIN
	vpnH := eng.CompactHostLabel(RoleVPN, 0, 1)
	pinAns, _ := eng.Serve(ReqContext{
		SessionID: sid,
		ClientIP:  ip,
		Method:    http.MethodPost,
		ReqHost:   vpnH + ".honeynet.example.org",
		Path:      "/vpn/pin-verify",
		RawBody:   fmt.Sprintf(`{"pin":%q}`, eng.MaintenancePIN(0)),
	})
	if pinAns.Status != http.StatusOK {
		t.Fatalf("VPN PIN expected 200, got %d", pinAns.Status)
	}

	// 7. Adaptive Wanted-404 auto-materialization + WAL persistence + Subnet anti-poisoning guard (<=6/min)
	w1, _ := eng.Serve(ReqContext{SessionID: sid, ClientIP: ip, Method: http.MethodGet, ReqHost: "treasury.honeynet.example.org", Path: "/"})
	if w1.Status != http.StatusNotFound {
		t.Fatalf("first probe to unmaterialized treasury expected 404, got %d", w1.Status)
	}
	w2, _ := eng.Serve(ReqContext{SessionID: sid, ClientIP: ip, Method: http.MethodGet, ReqHost: "treasury.honeynet.example.org", Path: "/"})
	if w2.Status != http.StatusOK {
		t.Fatalf("second probe to curated treasury expected auto-materialized 200, got %d", w2.Status)
	}
	// Flood 20 random bogus subdomains from one /24 -> capped at <=6 in wanted_404!
	for i := 0; i < 20; i++ {
		_, _ = eng.Serve(ReqContext{
			SessionID: sid,
			ClientIP:  "203.0.113.9",
			Method:    http.MethodGet,
			ReqHost:   fmt.Sprintf("junkspam%02d.honeynet.example.org", i),
			Path:      "/",
		})
	}
	ov := eng.Overview()
	if len(ov.Wanted404) > 8 || len(ov.ASNBreakdown) != 1 || ov.ASNBreakdown[0].ASN != 64512 {
		t.Fatalf("unexpected Wanted404=%d or ASNBreakdown=%+v", len(ov.Wanted404), ov.ASNBreakdown)
	}

	// Reload fresh Engine on same DataDir -> treasury stays materialized from WAL!
	engReloaded := New(cfg)
	wReload, _ := engReloaded.Serve(ReqContext{SessionID: sid, ClientIP: ip, Method: http.MethodGet, ReqHost: "treasury.honeynet.example.org", Path: "/"})
	if wReload.Status != http.StatusOK {
		t.Fatalf("reloaded WAL expected treasury 200 OK, got %d", wReload.Status)
	}

	// 8. +N Cluster Collapse (>=12 sibling leads), Runs A/B comparison, and Standalone Animated SVG export!
	netH := eng.CompactHostLabel(RoleNet, 0, 1)
	_, _ = eng.Serve(ReqContext{SessionID: sid, ClientIP: ip, Method: http.MethodGet, ReqHost: netH + ".honeynet.example.org", Path: "/api/dcim/devices", RawQuery: "page=1"})
	// Visit 14 sibling scaled git hosts from same parent netH so BuildOperatorMap collapses >=12 siblings into +N!
	for i := 0; i < 14; i++ {
		scH := eng.ScaledHostLabel(RoleGit, "sgn1", i)
		_, _ = eng.Serve(ReqContext{
			SessionID: sid,
			ClientIP:  ip,
			Method:    http.MethodGet,
			ReqHost:   scH + ".honeynet.example.org",
			Path:      "/health",
			Referer:   "https://" + netH + ".honeynet.example.org/api/dcim/devices",
		})
	}
	mapResp, hasMap := eng.Telemetry().BuildOperatorMap("", "")
	if !hasMap {
		t.Fatal("expected non-empty OperatorMapResponse")
	}
	foundCluster := false
	for _, nd := range mapResp.Nodes {
		if nd.ClusterCount >= 12 {
			foundCluster = true
			break
		}
	}
	if !foundCluster {
		t.Fatalf("expected >=12 sibling hosts to collapse into +N cluster node; nodes=%d", len(mapResp.Nodes))
	}
	svg := eng.RenderAnimatedSVG("", "")
	if !bytes.Contains(svg, []byte(`<animate attributeName="opacity"`)) || bytes.Contains(svg, []byte("<script")) || bytes.Contains(svg, []byte("style=")) {
		t.Fatalf("Animated SVG invalid or contains script/inline-style: len=%d", len(svg))
	}

	run2 := eng.Telemetry().StartNewRun("Post-Tuning Run", "admin", time.Now().UTC().Add(time.Second))
	cmp, err := eng.Telemetry().CompareRuns("run-1", run2.ID)
	if err != nil || cmp.MetricsA.Requests == 0 {
		t.Fatalf("CompareRuns err=%v cmp=%+v", err, cmp)
	}
}

func BenchmarkEstatePuzzleAndTokenLatency(b *testing.B) {
	cfg := config.Default()
	cfg.DataDir = ""
	cfg.Secret = "bench-estate-latency-secret-2027"
	_ = cfg.Validate()
	eng := New(cfg)
	rc := ReqContext{SessionID: "0102030405", ClientIP: "198.51.100.1"}

	b.Run("MintAndVerifyToken", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			tok := eng.MintToken("0102030405", i%4, i%16, EstSlotAPI)
			if _, _, _, _, ok := eng.VerifyAnyToken(tok); !ok {
				b.Fatal("verify failed")
			}
		}
	})
	b.Run("ShamirSplitAndCombine32B", func(b *testing.B) {
		secret := bytes.Repeat([]byte{0x42}, 32)
		seed := []byte("bench-shamir-seed")
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			xs, sh := SplitGF256(secret, 5, 4, seed)
			out, err := CombineGF256(xs[:4], sh[:4])
			if err != nil || !bytes.Equal(out, secret) {
				b.Fatal("shamir mismatch")
			}
		}
	})
	b.Run("TuringStepGenerate", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, _ = eng.GenerateTuringStep(rc.SessionID, (i%3)+1, 1735689600000, "en")
		}
	})
}

func FuzzEstateResolve(f *testing.F) {
	f.Add("portal-platform-01.mesh.example.com", "/_gw/portal-platform-01/status")
	f.Add("llm-gw-sgn1-001abc.mesh.example.com", "/v1/models")
	f.Add("bad..host", "/_gw//../etc/passwd")
	cfg := config.Default()
	cfg.DataDir = ""
	cfg.Secret = "fuzz-estate-resolve-secret-key"
	cfg.Deception.Estate.WildcardDomain = "mesh.example.com"
	_ = cfg.Validate()
	eng := New(cfg)

	f.Fuzz(func(t *testing.T, host, path string) {
		_, _, _, _ = eng.ResolveRequest(host, path)
		_, _, _, _, _ = eng.VerifyAnyToken(host)
		_, _, _ = eng.VerifyAnyCookie(path)
	})
}

func FuzzShamirGF256(f *testing.F) {
	f.Add([]byte("0123456789abcdef0123456789abcdef"), []byte("seed-alpha"))
	f.Add([]byte{0, 255, 1, 128, 64}, []byte("seed-beta"))
	f.Fuzz(func(t *testing.T, secret, seed []byte) {
		if len(secret) == 0 || len(secret) > 128 || len(seed) == 0 {
			return
		}
		xs, shares := SplitGF256(secret, 5, 4, seed)
		// Verify any 4-subset (e.g. indices 0, 2, 3, 4) reconstructs secret byte-for-byte.
		subX := []byte{xs[0], xs[2], xs[3], xs[4]}
		subS := [][]byte{shares[0], shares[2], shares[3], shares[4]}
		got, err := CombineGF256(subX, subS)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("CombineGF256 mismatch: err=%v got=%x want=%x", err, got, secret)
		}
	})
}

func FuzzKeyedPIIScrubber(f *testing.F) {
	f.Add("user leak@gmail.com card 4532015112830366 key sk-abcdefghijklmnopqrstuvwxyz123456")
	f.Add("Authorization: Basic YWRtaW46c2VjcmV0MTIz https://bob:hunter2@evil.org/cb")
	key := []byte("fuzz-pii-scrubber-hmac-key")
	f.Fuzz(func(t *testing.T, in string) {
		if len(in) > 4096 {
			return
		}
		s1, m1 := ScrubForeignSecrets(key, in)
		s2, m2 := ScrubForeignSecrets(key, in)
		if s1 != s2 || len(m1) != len(m2) {
			t.Fatalf("non-deterministic scrub: %q vs %q", s1, s2)
		}
	})
}
