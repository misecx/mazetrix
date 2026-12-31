// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/misecx/mazetrix/internal/version"
)

func TestInitSidecarAutoPrefixAndAttachSync(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mazetrix.json")
	if err := initConfig([]string{"-mode", "sidecar", "-profile", "monitor", "-out", cfgPath}); err != nil {
		t.Fatalf("initConfig sidecar failed: %v", err)
	}
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Deception struct {
			InternalPrefix string `json:"internal_prefix"`
		} `json:"deception"`
	}
	if err := json.Unmarshal(rawCfg, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Deception.InternalPrefix != "auto" {
		t.Fatalf("expected auto internal_prefix, got %q", doc.Deception.InternalPrefix)
	}
	rawEnv, err := os.ReadFile(filepath.Join(dir, "mazetrix.env"))
	if err != nil {
		t.Fatal(err)
	}
	envStr := string(rawEnv)
	var derivedPrefix string
	for _, line := range strings.Split(envStr, "\n") {
		if strings.HasPrefix(line, "MAZETRIX_INTERNAL_PREFIX=") {
			derivedPrefix = strings.TrimPrefix(line, "MAZETRIX_INTERNAL_PREFIX=")
			break
		}
	}
	if !strings.HasPrefix(derivedPrefix, "/") || derivedPrefix == "/__mt" {
		t.Fatalf("expected derived non-static MAZETRIX_INTERNAL_PREFIX in mazetrix.env, got %q", derivedPrefix)
	}

	ngConf := filepath.Join(dir, "site.conf")
	sampleNginx := "server {\n    listen 80;\n    location / {\n        proxy_pass http://127.0.0.1:8080;\n    }\n}\n"
	if err := os.WriteFile(ngConf, []byte(sampleNginx), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := attachCmd([]string{"-stack", "nginx", "-target", ngConf, "-env", filepath.Join(dir, "mazetrix.env")}); err != nil {
		t.Fatalf("attachCmd failed: %v", err)
	}
	attached, err := os.ReadFile(ngConf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(attached), derivedPrefix) {
		t.Fatalf("expected attached nginx snippet to reference %q:\n%s", derivedPrefix, string(attached))
	}
}

func TestSelftestTellsAndProfilesList(t *testing.T) {
	if err := selftestCmd([]string{"-tells"}); err != nil {
		t.Fatalf("selftest -tells failed: %v", err)
	}
	var out bytes.Buffer
	if err := profilesCmd([]string{"list"}, &out); err != nil {
		t.Fatalf("profilesCmd list failed: %v", err)
	}
	if !strings.Contains(out.String(), "wordpress") || !strings.Contains(out.String(), "ghost") {
		t.Fatalf("expected stack profiles in list output:\n%s", out.String())
	}

	// Verify `selftest -tells -json` emits strictly valid JSON on stdout with zero stray initConfig text.
	// Drain rPipe concurrently so Windows's 4 KiB CreatePipe buffer never blocks ~12 KiB JSON writes.
	origStdout := os.Stdout
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var rawBuf bytes.Buffer
	readDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(&rawBuf, rPipe)
		close(readDone)
	}()
	os.Stdout = wPipe
	runErr := selftestCmd([]string{"-tells", "-json"})
	os.Stdout = origStdout
	_ = wPipe.Close()
	<-readDone
	_ = rPipe.Close()
	rawJSON := rawBuf.Bytes()
	if runErr != nil {
		t.Fatalf("selftest -tells -json failed: %v\nstdout=%s", runErr, string(rawJSON))
	}
	if !json.Valid(rawJSON) {
		t.Fatalf("selftest -tells -json output is not valid JSON:\n%s", string(rawJSON))
	}
	var rep struct {
		TotalChecks   int  `json:"total_checks"`
		TellsDetected int  `json:"tells_detected"`
		Passed        bool `json:"passed"`
	}
	if err := json.Unmarshal(rawJSON, &rep); err != nil {
		t.Fatalf("unmarshal selftest JSON failed: %v", err)
	}
	wantChecks := 54
	if version.IsCommunity() {
		wantChecks = 42
	}
	if !rep.Passed || rep.TellsDetected != 0 || rep.TotalChecks != wantChecks {
		t.Fatalf("selftest count mismatch: got passed=%v tells=%d total_checks=%d, want %d",
			rep.Passed, rep.TellsDetected, rep.TotalChecks, wantChecks)
	}
}
