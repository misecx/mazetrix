// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package siem

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

func TestAB44LogStoreDiskFloodCoalescer(t *testing.T) {
	ls, err := OpenLogStore(t.TempDir(), config.LocalLogs{
		RotateDaily: true,
		MaxFileMB:   10,
		MaxDiskGB:   1,
		RetainDays:  30,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ls.Close()

	t0 := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	cur := t0
	ls.SetClock(func() time.Time { return cur })

	// 1. 2,000 RPS identical (IP, Signal) flood in epoch t0 -> first 8 written synchronously, 1,992 coalesced!
	const floodCount = 2000
	for i := 0; i < floodCount; i++ {
		if err := ls.Append(Record{
			Timestamp: cur,
			Stream:    "alerts",
			AlertKind: "payload_sqli",
			SrcIP:     "198.51.100.44",
			Detail:    fmt.Sprintf("sqli probe #%d", i),
		}); err != nil {
			t.Fatalf("Append(%d) failed: %v", i, err)
		}
	}
	if got := ls.CoalescedCount(); got != floodCount-coalesceBurstLimit {
		t.Fatalf("CoalescedCount() = %d, want %d", got, floodCount-coalesceBurstLimit)
	}

	// 2. Distinct signals from same IP and distinct IPs in the exact same second t0 write 100% with zero loss!
	distinctSignals := []string{"payload_xss", "oob_callback_probe", "honeytoken_used", "jwt_tamper"}
	for _, sig := range distinctSignals {
		if err := ls.Append(Record{
			Timestamp: cur,
			Stream:    "alerts",
			AlertKind: sig,
			SrcIP:     "198.51.100.44",
			Detail:    "distinct signal " + sig,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for ipIdx := 1; ipIdx <= 10; ipIdx++ {
		if err := ls.Append(Record{
			Timestamp: cur,
			Stream:    "alerts",
			AlertKind: "payload_sqli",
			SrcIP:     fmt.Sprintf("203.0.113.%d", ipIdx),
			Detail:    "distinct actor IP",
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Audit stream is never coalesced even above 8 events/sec.
	for a := 0; a < 12; a++ {
		if err := ls.Append(Record{
			Timestamp:   cur,
			Stream:      "audit",
			AuditAction: "policy_reload",
			SrcIP:       "127.0.0.1",
			AlertKind:   "audit_reload",
			Detail:      "operator reload",
		}); err != nil {
			t.Fatal(err)
		}
	}

	recsT0, err := ls.Query("alerts", time.Time{}, time.Time{}, 500)
	if err != nil {
		t.Fatal(err)
	}
	wantAlertsT0 := coalesceBurstLimit + len(distinctSignals) + 10
	if len(recsT0) != wantAlertsT0 {
		t.Fatalf("epoch t0 alerts written = %d, want %d (8 flood + %d distinct signals + 10 distinct IPs)",
			len(recsT0), wantAlertsT0, len(distinctSignals))
	}
	auditsT0, err := ls.Query("audit", time.Time{}, time.Time{}, 100)
	if err != nil || len(auditsT0) != 12 {
		t.Fatalf("audit stream expected 12 uncoalesced records, got %d (err=%v)", len(auditsT0), err)
	}

	// 3. Advance clock to t0 + 1s: next identical (IP, Signal) event writes immediately with [+1992 coalesced]!
	cur = t0.Add(time.Second)
	if err := ls.Append(Record{
		Timestamp: cur,
		Stream:    "alerts",
		AlertKind: "payload_sqli",
		SrcIP:     "198.51.100.44",
		Detail:    "next-second sqli probe",
	}); err != nil {
		t.Fatal(err)
	}

	recsAll, err := ls.Query("alerts", time.Time{}, time.Time{}, 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(recsAll) != wantAlertsT0+1 {
		t.Fatalf("after t0+1s alerts count = %d, want %d", len(recsAll), wantAlertsT0+1)
	}
	last := recsAll[len(recsAll)-1]
	if !strings.Contains(last.Detail, "[+1992 coalesced]") || !strings.Contains(last.Message, "[+1992 coalesced]") {
		t.Fatalf("next-second record missing [+1992 coalesced] annotation: detail=%q message=%q",
			last.Detail, last.Message)
	}
}
