// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package siem

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

func TestCEFormattersAndInMemorySink(t *testing.T) {
	rec := Record{
		Timestamp: time.Date(2026, 11, 23, 7, 15, 0, 0, time.UTC),
		Stream:    "alerts",
		EventID:   "ev-ce-1",
		AlertKind: "honeytoken_used",
		Severity:  "high",
		Ring:      1,
		Sensor:    "gw-ce-01",
		SrcIP:     "203.0.113.10",
	}.Normalize()
	wz, err := FormatRecord(rec, "wazuh_json", "gw-ce-01")
	if err != nil || !strings.Contains(string(wz), `"alert_kind":"honeytoken_used"`) {
		t.Fatalf("wazuh_json failed: err=%v body=%s", err, string(wz))
	}

	var count atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr, err := NewManager(ctx, t.TempDir(), config.SIEM{})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	if _, err := mgr.UpsertSink(config.SIEMSink{
		ID:       "ce-hec",
		Type:     "splunk_hec",
		Endpoint: srv.URL,
		Format:   "wazuh_json",
		Streams:  []string{"alerts"},
		Token:    "ce-test-token",
		FlushMs:  20,
	}); err != nil {
		t.Fatalf("UpsertSink failed: %v", err)
	}
	mgr.Emit(rec)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && count.Load() < 1 {
		time.Sleep(20 * time.Millisecond)
	}
	if count.Load() < 1 {
		t.Fatalf("expected CE SIEM sink delivery >= 1, got %d", count.Load())
	}
}
