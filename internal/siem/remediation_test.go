// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package siem

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/misecx/mazetrix/internal/config"
)

// P1-09: File sink must reject symlinks and non-regular files and use O_NOFOLLOW.
func TestFileSinkRejectsSymlinkAndUsesNoFollow(t *testing.T) {
	dir := t.TempDir()
	realTarget := filepath.Join(dir, "real.jsonl")
	if err := os.WriteFile(realTarget, []byte("initial\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(realTarget, linkPath); err != nil {
		t.Skipf("symlink unsupported in test environment: %v", err)
	}

	// Direct openFileNoFollow must fail on a symlink (O_NOFOLLOW).
	if f, err := openFileNoFollow(linkPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640); err == nil {
		f.Close()
		t.Fatal("openFileNoFollow unexpectedly opened a symlink")
	}

	// deliverFile must refuse symlink target.
	w := &sinkWorker{cfg: config.SIEMSink{ID: "f1", Type: "file", Path: linkPath}}
	if err := w.deliverFile([][]byte{[]byte(`{"ok":true}`)}); err == nil {
		t.Fatal("deliverFile unexpectedly wrote through symlink")
	}

	// deliverFile must refuse a directory disguised with .jsonl extension.
	dirTarget := filepath.Join(dir, "subdir.jsonl")
	if err := os.Mkdir(dirTarget, 0o750); err != nil {
		t.Fatal(err)
	}
	wDir := &sinkWorker{cfg: config.SIEMSink{ID: "f2", Type: "file", Path: dirTarget}}
	if err := wDir.deliverFile([][]byte{[]byte(`{"ok":true}`)}); err == nil {
		t.Fatal("deliverFile unexpectedly succeeded on directory target")
	}

	// Regular file inside new safe subdirectory succeeds cleanly.
	goodPath := filepath.Join(dir, "nested", "alerts.jsonl")
	wGood := &sinkWorker{cfg: config.SIEMSink{ID: "f3", Type: "file", Path: goodPath}}
	if err := wGood.deliverFile([][]byte{[]byte(`{"ok":true}`)}); err != nil {
		t.Fatalf("deliverFile failed on safe regular file: %v", err)
	}
}

// P2-02: SIEM HTTP, Syslog, and S3 clients block IMDS/link-local IPs, disable Proxy, and refuse redirects.
func TestSIEMClientsSSRFGuards(t *testing.T) {
	dir := t.TempDir()

	// 1. HTTP sink worker disables Proxy and blocks IMDS.
	wHTTP, err := newSinkWorker(config.SIEMSink{
		ID: "http-imds", Type: "webhook", Endpoint: "http://169.254.169.254/latest/meta-data/",
		Streams: []string{"alerts"}, MaxSpoolMB: 4,
	}, "hub", filepath.Join(dir, "sp-http"))
	if err != nil {
		t.Fatal(err)
	}
	defer wHTTP.close()
	tr, ok := wHTTP.httpCl.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("expected SIEM HTTP transport Proxy == nil, got %v", tr)
	}
	if err := wHTTP.deliverHTTP(context.Background(), [][]byte{[]byte(`{}`)}, "single"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected SIEM HTTP SSRF block, got %v", err)
	}

	// 2. Syslog sink blocks IMDS on TCP, UDP, and TLS, plus trailing-dot metadata host.
	for _, ep := range []string{
		"tcp://169.254.169.254:80",
		"udp://169.254.169.254:514",
		"tls://169.254.169.254:6514",
		"tcp://metadata.google.internal.:80",
	} {
		wSys, err := newSinkWorker(config.SIEMSink{
			ID: "sys-imds", Type: "syslog", Endpoint: ep,
			Streams: []string{"alerts"}, MaxSpoolMB: 4,
		}, "hub", filepath.Join(dir, "sp-sys-"+strings.ReplaceAll(ep, "/", "_")))
		if err != nil {
			t.Fatal(err)
		}
		err = wSys.deliverSyslog(context.Background(), [][]byte{[]byte("<34>1 test")})
		wSys.close()
		if err == nil || !strings.Contains(err.Error(), "blocked") {
			t.Fatalf("expected syslog SSRF block for %s, got %v", ep, err)
		}
	}
}

// P2-3: File sink must reject writing .json state files inside Manager's dataDir
// (e.g. prompt_shield.json, siem-sinks.json, placements.json), while permitting .jsonl logs.
func TestFileSinkBlocksDataDirJSONStateFiles(t *testing.T) {
	dataDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr, err := NewManager(ctx, dataDir, config.SIEM{})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	for _, name := range []string{
		"prompt_shield.json",
		"siem-sinks.json",
		"placements.json",
		"hub.snapshot.json",
		filepath.Join("sub", "state.json"),
	} {
		target := filepath.Join(dataDir, name)
		if _, err := mgr.UpsertSink(config.SIEMSink{
			ID:      "bad-json",
			Type:    "file",
			Path:    target,
			Format:  "wazuh_json",
			Streams: []string{"alerts"},
		}); err == nil {
			t.Fatalf("UpsertSink unexpectedly allowed .json sink inside dataDir: %s", target)
		}
		w := &sinkWorker{
			cfg:     config.SIEMSink{ID: "bad", Type: "file", Path: target},
			dataDir: dataDir,
		}
		if err := w.deliverFile([][]byte{[]byte(`{"corrupt":true}`)}); err == nil {
			t.Fatalf("deliverFile unexpectedly wrote .json state file inside dataDir: %s", target)
		}
	}

	// .jsonl log file inside dataDir must still be allowed.
	okLog := filepath.Join(dataDir, "wazuh-out.jsonl")
	if _, err := mgr.UpsertSink(config.SIEMSink{
		ID:      "ok-jsonl",
		Type:    "file",
		Path:    okLog,
		Format:  "wazuh_json",
		Streams: []string{"alerts"},
	}); err != nil {
		t.Fatalf("UpsertSink rejected legitimate .jsonl sink inside dataDir: %v", err)
	}
}
