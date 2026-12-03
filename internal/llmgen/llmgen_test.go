// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package llmgen

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/misecx/mazetrix/internal/config"
)

func TestModelProseIsCachedPerURL(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("missing API key header")
		}
		var req struct {
			Model string `json:"model"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		if req.Model != "local-model" {
			t.Errorf("model %q", req.Model)
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{
			"content": "The first paragraph describes the service in enough words.\n\nThe second paragraph explains the rotation schedule in detail."}}}})
	}))
	defer srv.Close()
	t.Setenv("LLM_KEY_FOR_TEST", "test-key")
	g := New(config.LLM{Endpoint: srv.URL, Model: "local-model", APIKeyEnv: "LLM_KEY_FOR_TEST"})
	a, ok := g.Paragraphs("/kb/a", "Key Rotation", "en")
	if !ok || len(a) != 2 {
		t.Fatalf("ok=%v paragraphs=%d", ok, len(a))
	}
	b, _ := g.Paragraphs("/kb/a", "Key Rotation", "en")
	if calls.Load() != 1 || a[0] != b[0] {
		t.Fatalf("second visit called the model again (%d calls)", calls.Load())
	}
}

func TestFailureFallsBackAndRecoversAfterShortTTL(t *testing.T) {
	var calls atomic.Int32
	var healthy atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if !healthy.Load() {
			http.Error(w, "overloaded", http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{
			"content": "Service recovered and provides full operational prose here.\n\nSecond paragraph describes backup verification steps."}}}})
	}))
	defer srv.Close()

	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	g := New(config.LLM{Endpoint: srv.URL, Model: "m"})
	g.FailTTL = 10 * time.Second
	g.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	if _, ok := g.Paragraphs("/kb/a", "T", "en"); ok {
		t.Fatal("a failing endpoint must report ok=false")
	}
	// Within FailTTL, negative cache prevents immediate retry storm.
	if _, ok := g.Paragraphs("/kb/a", "T", "en"); ok || calls.Load() != 1 {
		t.Fatalf("within FailTTL should stay negative cached (calls=%d)", calls.Load())
	}

	// After FailTTL expires, transient error is NOT cached permanently.
	healthy.Store(true)
	mu.Lock()
	now = now.Add(15 * time.Second)
	mu.Unlock()
	paras, ok := g.Paragraphs("/kb/a", "T", "en")
	if !ok || len(paras) != 2 || calls.Load() != 2 {
		t.Fatalf("expected recovery after FailTTL: ok=%v len=%d calls=%d", ok, len(paras), calls.Load())
	}
}

func TestSingleflightDeduplicatesConcurrentSameTitle(t *testing.T) {
	var calls atomic.Int32
	gate := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		<-gate
		json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{
			"content": "Coalesced paragraph one with enough operational detail.\n\nCoalesced paragraph two with rotation procedures."}}}})
	}))
	defer srv.Close()

	g := New(config.LLM{Endpoint: srv.URL, Model: "m", MaxConcurrent: 4})
	const N = 12
	var wg sync.WaitGroup
	results := make([][]string, N)
	oks := make([]bool, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], oks[idx] = g.Paragraphs(fmt.Sprintf("/kb/p%d", idx), "Shared Runbook", "en")
		}(i)
	}
	time.Sleep(40 * time.Millisecond)
	close(gate)
	wg.Wait()

	if calls.Load() != 1 {
		t.Fatalf("expected singleflight to coalesce %d concurrent calls into 1, got %d", N, calls.Load())
	}
	for i := 0; i < N; i++ {
		if !oks[i] || len(results[i]) != 2 {
			t.Fatalf("caller %d got ok=%v len=%d", i, oks[i], len(results[i]))
		}
	}
}

func TestConcurrencyIsCapped(t *testing.T) {
	var inFlight, maxSeen atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			prev := maxSeen.Load()
			if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		inFlight.Add(-1)
		json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{
			"content": "Bounded concurrency paragraph one with operational info.\n\nBounded concurrency paragraph two with recovery steps."}}}})
	}))
	defer srv.Close()

	g := New(config.LLM{Endpoint: srv.URL, Model: "m", MaxConcurrent: 2})
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if _, ok := g.Paragraphs(fmt.Sprintf("/kb/doc-%d", idx), fmt.Sprintf("Unique Title %d", idx), "en"); ok {
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if maxSeen.Load() > 2 {
		t.Fatalf("concurrency cap exceeded: max in-flight %d, want <= 2", maxSeen.Load())
	}
	if okCount.Load() == 0 {
		t.Fatal("expected at least some calls to succeed")
	}
}

func TestDailyTokenBudgetCapsExcessCallsAndResetsNextDay(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{
				"content": "Budget tracked paragraph one with plenty of words.\n\nBudget tracked paragraph two explaining archival steps.",
			}}},
			"usage": map[string]int{"total_tokens": 600},
		})
	}))
	defer srv.Close()

	now := time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	g := New(config.LLM{Endpoint: srv.URL, Model: "m", DailyTokenBudget: 1000})
	g.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	if _, ok := g.Paragraphs("/kb/1", "Doc One", "en"); !ok {
		t.Fatal("first call within budget should succeed")
	}
	if _, ok := g.Paragraphs("/kb/2", "Doc Two", "en"); !ok {
		t.Fatal("second call before hitting cap should succeed")
	}
	// Used = 1200 >= 1000: third call must NOT hit the LLM endpoint.
	if _, ok := g.Paragraphs("/kb/3", "Doc Three", "en"); ok {
		t.Fatal("call after exhausting daily token budget must fall back")
	}
	if calls.Load() != 2 {
		t.Fatalf("expected exactly 2 LLM calls before budget stop, got %d", calls.Load())
	}

	// Next UTC day resets budget.
	mu.Lock()
	now = now.Add(24 * time.Hour)
	mu.Unlock()
	if _, ok := g.Paragraphs("/kb/3", "Doc Three", "en"); !ok || calls.Load() != 3 {
		t.Fatalf("expected budget reset next day: calls=%d", calls.Load())
	}
}

func TestEnvFirstAPIKeyFallbackAndUTF8Truncation(t *testing.T) {
	var gotAuth string
	longVI := strings.Repeat("Hệ thống vận hành dữ liệu nội bộ kiểm toán định kỳ ", 60)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{
			"content": longVI + "\n\n" + longVI,
		}}}})
	}))
	defer srv.Close()

	t.Setenv("MAZETRIX_LLM_API_KEY", "mazetrix-env-key")
	t.Setenv("METRAN_LLM_API_KEY", "legacy-env-key")

	g := New(config.LLM{Endpoint: srv.URL, Model: "m", APIKeyEnv: "UNSET_CUSTOM_KEY"})
	paras, ok := g.Paragraphs("/kb/vi", "Tài liệu vận hành", "vi")
	if !ok || len(paras) != 2 {
		t.Fatalf("ok=%v len=%d", ok, len(paras))
	}
	if gotAuth != "Bearer mazetrix-env-key" {
		t.Fatalf("expected fallback to MAZETRIX_LLM_API_KEY, got %q", gotAuth)
	}
	for i, p := range paras {
		if !utf8.ValidString(p) {
			t.Fatalf("paragraph %d contains invalid UTF-8 after truncation", i)
		}
		if utf8.RuneCountInString(p) > 1500 {
			t.Fatalf("paragraph %d exceeds 1500 runes: %d", i, utf8.RuneCountInString(p))
		}
	}
}

// P2-02: LLM client disables Proxy, blocks IMDS/metadata hosts (including trailing dot), and refuses redirects.
func TestLLMGenSSRFGuards(t *testing.T) {
	g := New(config.LLM{Endpoint: "http://169.254.169.254/v1/chat/completions", Model: "m"})
	tr, ok := g.client.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("expected LLM HTTP transport Proxy == nil, got %v", tr)
	}
	if _, _, err := g.ask("Test", "en"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected IMDS block in LLM ask, got %v", err)
	}

	gMeta := New(config.LLM{Endpoint: "http://metadata.google.internal./v1/chat/completions", Model: "m"})
	if _, _, err := gMeta.ask("Test", "en"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected trailing-dot metadata host block in LLM ask, got %v", err)
	}

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redirSrv.Close()
	gRedir := New(config.LLM{Endpoint: redirSrv.URL, Model: "m"})
	if _, _, err := gRedir.ask("Test", "en"); err == nil || !strings.Contains(err.Error(), "status 302") {
		t.Fatalf("expected LLM client to refuse 302 redirect, got %v", err)
	}
}
