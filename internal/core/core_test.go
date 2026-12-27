package core

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

func newStore(t *testing.T, mut func(*config.Config)) (*Store, *time.Time) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = ""
	if mut != nil {
		mut(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	s, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	return s, &now
}

func TestLevelsFollowTheScore(t *testing.T) {
	s, _ := newStore(t, nil)
	sess := s.Get("192.0.2.1", "ua")
	if s.Level(sess) != Observe {
		t.Fatal("new session must start at observe")
	}
	if s.Signal(sess, "a", 30, "/", "") != Challenge {
		t.Fatal("30 points must reach challenge")
	}
	if s.Signal(sess, "b", 30, "/", "") != Deceive {
		t.Fatal("60 points must reach deceive")
	}
	if s.Summary().Trapped != 1 {
		t.Fatal("trapped counter")
	}
}

func TestScoreDecaysButATrapHolds(t *testing.T) {
	s, now := newStore(t, nil)
	mild := s.Get("192.0.2.1", "ua")
	s.Signal(mild, "a", 40, "/", "")
	trapped := s.Get("192.0.2.2", "ua")
	s.Signal(trapped, "a", 70, "/", "")

	*now = now.Add(60 * time.Minute) // two half lives
	if got := s.Score(mild); got != 10 {
		t.Fatalf("score after two half lives: %d, want 10", got)
	}
	if s.Level(mild) != Observe {
		t.Fatal("a mild suspicion must wear off")
	}
	if s.Level(trapped) != Deceive {
		t.Fatal("a trapped session must stay trapped for its TTL although the score decayed")
	}
	*now = now.Add(25 * time.Hour)
	if s.Level(trapped) != Observe {
		t.Fatal("the trap must end after the TTL")
	}
}

func TestOnceCountsOnlyOnce(t *testing.T) {
	s, _ := newStore(t, nil)
	sess := s.Get("192.0.2.1", "ua")
	for i := 0; i < 5; i++ {
		s.Once(sess, "library_ua", 10, "/", "")
	}
	if got := s.Score(sess); got != 10 {
		t.Fatalf("score %d, want 10", got)
	}
}

func TestSessionsAreSplitByAddressAndUserAgent(t *testing.T) {
	s, _ := newStore(t, nil)
	a := s.Get("192.0.2.1", "ua-1")
	if s.Get("192.0.2.1", "ua-1") != a {
		t.Fatal("same client must map to the same session")
	}
	if s.Get("192.0.2.1", "ua-2") == a || s.Get("192.0.2.2", "ua-1") == a {
		t.Fatal("different clients must not share a session")
	}
}

func TestRateSignalFiresOncePerWindow(t *testing.T) {
	s, now := newStore(t, func(c *config.Config) { c.Scoring.RateLimit = 5; c.Scoring.RateWindowSec = 10 })
	sess := s.Get("192.0.2.1", "ua")
	fired := 0
	for i := 0; i < 20; i++ {
		if s.Rate(sess) {
			fired++
		}
	}
	if fired != 1 {
		t.Fatalf("fired %d times in one window", fired)
	}
	*now = now.Add(11 * time.Second)
	for i := 0; i < 5; i++ {
		if s.Rate(sess) {
			t.Fatal("under the limit in a new window")
		}
	}
}

func TestEventLogIsWrittenAndAnonymised(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.AnonymizeIP = true
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	s, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sess := s.Get("203.0.113.57", "ua")
	s.Signal(sess, "decoy_path", 70, "/.env", "x")
	s.Close()

	f, err := os.Open(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("bad log line: %v", err)
		}
		if ev.IP != "203.0.113.0/24" {
			t.Fatalf("address not anonymised in the log: %q", ev.IP)
		}
		n++
	}
	if n != 2 { // the signal and the level change
		t.Fatalf("%d log lines, want 2", n)
	}
	if v := s.View(sess); v.IP != "203.0.113.0/24" {
		t.Fatalf("address not anonymised on the dashboard: %q", v.IP)
	}
}

func TestGCKeepsTrappedSessions(t *testing.T) {
	s, now := newStore(t, func(c *config.Config) { c.Scoring.DeceiveTTLMin = 72 * 60 })
	idle := s.Get("192.0.2.1", "ua")
	trapped := s.Get("192.0.2.2", "ua")
	s.Signal(trapped, "a", 100, "/", "")
	*now = now.Add(48 * time.Hour)
	if n := s.GC(); n != 1 {
		t.Fatalf("collected %d sessions, want 1", n)
	}
	if s.ByID(idle.ID) != nil || s.ByID(trapped.ID) == nil {
		t.Fatal("GC removed the wrong session")
	}
}

func TestCostEstimates(t *testing.T) {
	s, _ := newStore(t, func(c *config.Config) {
		c.Cost = config.Cost{USDPerMTok: 3, USDPerAgentHour: 18, USDPerCPUHour: 0.05}
	})
	sess := s.Get("192.0.2.1", "ua")
	s.Decoy(sess, 4_000_000, time.Hour, 2*time.Second)
	sum := s.Summary()
	if sum.EstTokens != 1_000_000 || sum.EstTokenUSD != 3 || sum.EstTimeUSD != 18 {
		t.Fatalf("tokens %d, token usd %v, time usd %v", sum.EstTokens, sum.EstTokenUSD, sum.EstTimeUSD)
	}
	if sum.TimeAsymmetry != 1800 {
		t.Fatalf("asymmetry %v, want 1800", sum.TimeAsymmetry)
	}
}

func TestLogRotatesAtTheConfiguredSize(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.LogMaxMB = 1
	s, err := NewStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	sess := s.Get("198.51.100.9", "ua")
	detail := strings.Repeat("x", 1000)
	for i := 0; i < 1500; i++ {
		s.Note(sess, "filler", "/p", detail)
	}
	s.Flush()
	old, err := os.Stat(filepath.Join(cfg.DataDir, "events.jsonl.1"))
	if err != nil {
		t.Fatalf("no rotated file: %v", err)
	}
	cur, err := os.Stat(filepath.Join(cfg.DataDir, "events.jsonl"))
	if err != nil || old.Size() < 1<<20 || cur.Size() >= 1<<20 {
		t.Fatalf("rotated %d bytes, current %v, err %v", old.Size(), cur, err)
	}
}

func TestCleanIdleSessionsAreDroppedEarly(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = ""
	s, _ := NewStore(cfg)
	now := time.Date(2026, 11, 21, 8, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	s.Get("198.51.100.1", "visitor")
	suspect := s.Get("198.51.100.2", "prober")
	s.Signal(suspect, "library_ua", 10, "/", "")
	now = now.Add(45 * time.Minute)
	if n := s.GC(); n != 1 {
		t.Fatalf("dropped %d sessions, want only the clean one", n)
	}
	if s.ByID(suspect.ID) == nil {
		t.Fatal("a session with signals was dropped before a day passed")
	}
}

func TestV160SoftVsHardOOBCallbackEscapeParity(t *testing.T) {
	s, _ := newStore(t, nil)

	// 35-pt soft oob_callback_probe (< 60) must keep CanEscape=true so false-positive PoW escape works (F2-D).
	softSess := s.Get("198.51.100.71", "Mozilla/5.0")
	s.Signal(softSess, "oob_callback_probe", 35, "/api/preview", "soft 24-hex sink")
	if !s.CanEscape(softSess) {
		t.Fatal("35-pt soft oob_callback_probe must remain eligible for PoW Escape")
	}

	// 75-pt hard oob_callback_probe (>= 60) sets HasHardSignal=true and denies self-service PoW Escape (F03).
	hardSess := s.Get("198.51.100.72", "Mozilla/5.0")
	s.Signal(hardSess, "oob_callback_probe", 75, "/api/import", "a1b2.oob.cyberstrike.io")
	if s.CanEscape(hardSess) || s.Escape(hardSess) {
		t.Fatal("75-pt hard oob_callback_probe must disqualify self-service PoW Escape")
	}
}
