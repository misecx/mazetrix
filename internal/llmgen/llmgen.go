// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package llmgen writes decoy prose with a language model out-of-band behind a
// strict 3-layer Data/Control-Plane Prompt-Injection Firewall (SynthJob 6-byte
// categorical enum prompts, strict JSON AST + OPSEC/WAF/boilerplate validation,
// and HMAC-authenticated WAL / signed corpus cache).
//
// It is optional: the default generator is algorithmic and needs no network.
// Supports local sovereign runtimes (Ollama, vLLM, llama.cpp) and cloud endpoints
// (Gemini, OpenAI-compatible) with DNS-rebinding & SSRF protection.
package llmgen

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/runtimegate"
)

const defaultFailTTL = 30 * time.Second

type cacheEntry struct {
	paras     []string  // nil = transient failure negative cache entry
	expiresAt time.Time // non-zero only for negative cache entries
}

type flight struct {
	done  chan struct{}
	paras []string
	ok    bool
}

type walRecord struct {
	KeyHex     string   `json:"key_hex"`
	Paragraphs []string `json:"paragraphs"`
	MACHex     string   `json:"mac_hex"`
}

type Gen struct {
	cfg    config.LLM
	secret []byte
	client *http.Client
	sem    chan struct{}

	// FailTTL bounds how long a transient HTTP/timeout error is negatively
	// cached before retrying. Defaults to 30s (never cached permanently).
	FailTTL time.Duration
	now     func() time.Time

	jobCh     chan SynthJob
	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	walMu   sync.Mutex
	walPath string

	mu         sync.Mutex
	cache      map[[6]byte]cacheEntry
	order      [][6]byte
	inflight   map[[6]byte]*flight
	budgetDay  int64
	tokensUsed int
}

// New constructs a Gen using an ephemeral random HMAC key for topic bucketing and WAL sealing.
func New(cfg config.LLM) *Gen {
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	return NewWithSecret(cfg, hex.EncodeToString(rnd[:]), "")
}

// NewWithSecret constructs a Gen keyed by secret with an optional WAL cache file path
// and optional async background worker pool.
func NewWithSecret(cfg config.LLM, secret, walPath string) *Gen {
	if cfg.TimeoutSec <= 0 {
		cfg.TimeoutSec = 20
	}
	if cfg.CacheSize <= 0 {
		cfg.CacheSize = 2000
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 4
	}
	if cfg.DailyTokenBudget <= 0 {
		cfg.DailyTokenBudget = 200000
	}
	secBytes := []byte(secret)
	if len(secBytes) == 0 {
		secBytes = []byte("default-llmgen-topic-hmac-key")
	}

	isCloud := cfg.IsCloudProvider()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	baseDial := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr.DialContext = runtimegate.WrapDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if err := runtimegate.CheckAddr(addr); err != nil {
			return nil, err
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		cleanHost := strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
		ipHost := cleanHost
		if idx := strings.IndexByte(ipHost, '%'); idx >= 0 {
			ipHost = ipHost[:idx]
		}
		if cleanHost == "metadata.google.internal" || cleanHost == "metadata.goog" || strings.HasSuffix(cleanHost, ".metadata.google.internal") {
			return nil, fmt.Errorf("blocked LLM metadata host %q", host)
		}
		if ip := net.ParseIP(ipHost); ip != nil {
			if config.IsBlockedSSRFIP(ip) {
				return nil, fmt.Errorf("blocked LLM endpoint IP %s", ip.String())
			}
			if isCloud {
				if addrIP, ok := netip.AddrFromSlice(ip); !ok || IsBlockedCloudLLMIP(addrIP) {
					return nil, fmt.Errorf("blocked non-public IP %s for cloud LLM provider %q", ip.String(), cfg.EffectiveProvider())
				}
			}
			return baseDial.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		// Resolve DNS once and pin the dial to the verified IP literal (defeating DNS rebinding!).
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
		if err != nil || len(ips) == 0 {
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("no IP records for %q", host)
		}
		for _, ipAddr := range ips {
			if config.IsBlockedSSRFIP(ipAddr.IP) {
				return nil, fmt.Errorf("blocked resolved LLM endpoint IP %s", ipAddr.IP.String())
			}
			if isCloud {
				if addrIP, ok := netip.AddrFromSlice(ipAddr.IP); !ok || IsBlockedCloudLLMIP(addrIP) {
					return nil, fmt.Errorf("blocked resolved non-public IP %s for cloud LLM provider %q", ipAddr.IP.String(), cfg.EffectiveProvider())
				}
			}
		}
		return baseDial.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	})

	g := &Gen{
		cfg:    cfg,
		secret: secBytes,
		client: &http.Client{
			Timeout:   time.Duration(cfg.TimeoutSec) * time.Second,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		sem:      make(chan struct{}, cfg.MaxConcurrent),
		FailTTL:  defaultFailTTL,
		now:      time.Now,
		jobCh:    make(chan SynthJob, 128),
		stopCh:   make(chan struct{}),
		walPath:  strings.TrimSpace(walPath),
		cache:    map[[6]byte]cacheEntry{},
		inflight: map[[6]byte]*flight{},
	}
	if g.walPath != "" {
		_ = g.LoadWAL(g.walPath)
	}
	if strings.TrimSpace(cfg.CorpusPackPath) != "" && strings.TrimSpace(cfg.CorpusPubKeyHex) != "" {
		_ = g.loadSignedCorpusPack(cfg.CorpusPackPath, cfg.CorpusPubKeyHex)
	}
	return g
}

// StartAsyncWorkers launches n background synthesis goroutines servicing EnqueueAsync
// off the HTTP hot path. Call Close() on shutdown to stop workers cleanly.
func (g *Gen) StartAsyncWorkers(n int) {
	if g == nil {
		return
	}
	if n <= 0 {
		n = 2
	}
	if n > 8 {
		n = 8
	}
	for i := 0; i < n; i++ {
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			for {
				select {
				case <-g.stopCh:
					return
				case job := <-g.jobCh:
					_, _ = g.Synthesize(job)
				}
			}
		}()
	}
}

// Close stops any background synthesis workers started by StartAsyncWorkers.
func (g *Gen) Close() {
	if g == nil {
		return
	}
	g.closeOnce.Do(func() {
		close(g.stopCh)
	})
	g.wg.Wait()
}

// LookupCached returns pre-warmed paragraphs for job in O(1) without performing any
// network or blocking LLM work on the request hot path.
func (g *Gen) LookupCached(job SynthJob) ([]string, bool) {
	if g == nil {
		return nil, false
	}
	key := job.Key()
	g.mu.Lock()
	ent, hit := g.cache[key]
	g.mu.Unlock()
	if hit && ent.paras != nil {
		return ent.paras, true
	}
	return nil, false
}

// EnqueueAsync schedules job for out-of-band background synthesis if not already cached,
// dropping non-blockingly when the bounded 128-entry queue is full (0 ns hot-path stall).
func (g *Gen) EnqueueAsync(job SynthJob) bool {
	if g == nil {
		return false
	}
	if _, hit := g.LookupCached(job); hit {
		return false
	}
	select {
	case <-g.stopCh:
		return false
	default:
	}
	select {
	case g.jobCh <- job:
		return true
	default:
		return false
	}
}

func (g *Gen) walRecordMAC(keyHex string, paras []string) string {
	h := hmac.New(sha256.New, g.secret)
	h.Write([]byte("llmgen-wal-v2|"))
	h.Write([]byte(keyHex))
	for _, p := range paras {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (g *Gen) appendWAL(key [6]byte, paras []string) {
	if g == nil || g.walPath == "" || len(paras) == 0 {
		return
	}
	keyHex := hex.EncodeToString(key[:])
	rec := walRecord{
		KeyHex:     keyHex,
		Paragraphs: paras,
		MACHex:     g.walRecordMAC(keyHex, paras),
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	g.walMu.Lock()
	defer g.walMu.Unlock()
	f, err := os.OpenFile(g.walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(append(line, '\n'))
	_ = f.Close()
}

// LoadWAL loads HMAC-verified and firewall-validated prose entries from walPath into g's cache (F1-A).
// Tampered or firewall-violating WAL lines are rejected and skipped.
func (g *Gen) LoadWAL(walPath string) error {
	f, err := os.Open(walPath)
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 256<<10)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec walRecord
		if json.Unmarshal(line, &rec) != nil {
			continue
		}
		keyBytes, kErr := hex.DecodeString(rec.KeyHex)
		if kErr != nil || len(keyBytes) != 6 {
			continue
		}
		wantMAC := g.walRecordMAC(rec.KeyHex, rec.Paragraphs)
		if !hmac.Equal([]byte(strings.ToLower(rec.MACHex)), []byte(wantMAC)) {
			continue
		}
		cleanParas, vErr := ValidateSynthesizedParagraphs(rec.Paragraphs)
		if vErr != nil {
			continue
		}
		var key [6]byte
		copy(key[:], keyBytes)
		g.mu.Lock()
		g.putCacheLocked(key, cacheEntry{paras: cleanParas})
		g.mu.Unlock()
	}
	return sc.Err()
}

func (g *Gen) currentTime() time.Time {
	if g.now != nil {
		return g.now().UTC()
	}
	return time.Now().UTC()
}

func (g *Gen) syncBudgetDayLocked(now time.Time) {
	day := now.Unix() / 86400
	if day != g.budgetDay {
		g.budgetDay = day
		g.tokensUsed = 0
	}
}

// TokensUsedToday returns the cumulative token count consumed during the
// current UTC day.
func (g *Gen) TokensUsedToday() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.syncBudgetDayLocked(g.currentTime())
	return g.tokensUsed
}

// JobForPath maps (path, locale) deterministically into a zero-attacker-byte 6-byte SynthJob.
func (g *Gen) JobForPath(path, locale string, epochSlot uint16) SynthJob {
	locCode := uint8(0)
	if strings.EqualFold(strings.TrimSpace(locale), "vi") {
		locCode = 1
	}
	return SynthJob{
		Vertical:    g.cfg.VerticalCode(),
		Surface:     SurfaceRunbookHTML,
		Locale:      locCode,
		EpochSlot:   epochSlot & 0x0fff,
		TopicBucket: DeriveTopicBucket(g.secret, path),
	}
}

// Paragraphs maps path via HMAC(secret, canonicalRoute) % 32 into a categorical 6-byte
// SynthJob and delegates 100% to Synthesize — 0 raw title or path bytes ever enter prompts
// or cache keys (F1-A / T46).
func (g *Gen) Paragraphs(path, _ /*unusedTitle*/, locale string) ([]string, bool) {
	if g == nil {
		return nil, false
	}
	return g.Synthesize(g.JobForPath(path, locale, 0))
}

// Synthesize executes or coalesces an enum-only SynthJob through the 3-layer Prompt-Injection
// Firewall, caching validated paragraphs under job.Key() (6 bytes) and persisting to WAL if configured.
func (g *Gen) Synthesize(job SynthJob) ([]string, bool) {
	if g == nil {
		return nil, false
	}
	now := g.currentTime()
	key := job.Key()

	g.mu.Lock()
	if ent, hit := g.cache[key]; hit {
		if ent.paras != nil {
			g.mu.Unlock()
			return ent.paras, true
		}
		if now.Before(ent.expiresAt) {
			g.mu.Unlock()
			return nil, false
		}
		delete(g.cache, key)
		for i, k := range g.order {
			if k == key {
				g.order = append(g.order[:i], g.order[i+1:]...)
				break
			}
		}
	}
	if f, active := g.inflight[key]; active {
		g.mu.Unlock()
		<-f.done
		return f.paras, f.ok
	}
	g.syncBudgetDayLocked(now)
	if g.tokensUsed >= g.cfg.DailyTokenBudget {
		g.mu.Unlock()
		return nil, false
	}
	f := &flight{done: make(chan struct{})}
	g.inflight[key] = f
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		delete(g.inflight, key)
		g.mu.Unlock()
		close(f.done)
	}()

	select {
	case g.sem <- struct{}{}:
		defer func() { <-g.sem }()
	default:
		return nil, false
	}

	paras, used, err := g.askJob(job)

	g.mu.Lock()
	nowAfter := g.currentTime()
	g.syncBudgetDayLocked(nowAfter)
	if used > 0 {
		g.tokensUsed += used
	}
	if err == nil {
		g.putCacheLocked(key, cacheEntry{paras: paras})
		f.paras, f.ok = paras, true
	} else {
		ttl := g.FailTTL
		if ttl > defaultFailTTL {
			ttl = defaultFailTTL
		}
		if ttl > 0 {
			g.putCacheLocked(key, cacheEntry{paras: nil, expiresAt: nowAfter.Add(ttl)})
		}
		f.paras, f.ok = nil, false
	}
	g.mu.Unlock()

	if err == nil && len(paras) > 0 {
		g.appendWAL(key, paras)
	}
	return f.paras, f.ok
}

func (g *Gen) putCacheLocked(key [6]byte, ent cacheEntry) {
	if _, exists := g.cache[key]; !exists {
		g.order = append(g.order, key)
		for len(g.order) > g.cfg.CacheSize {
			delete(g.cache, g.order[0])
			g.order = g.order[1:]
		}
	}
	g.cache[key] = ent
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

func (g *Gen) askJob(job SynthJob) ([]string, int, error) {
	sysPrompt, userPrompt := BuildEnumPrompts(job)
	provider := g.cfg.EffectiveProvider()
	endpoint := strings.TrimSpace(g.cfg.Endpoint)

	var body []byte
	isGeminiNative := provider == "gemini" && (strings.Contains(endpoint, ":generateContent") || strings.Contains(endpoint, "generativelanguage.googleapis.com"))
	isOllamaNative := provider == "ollama" && strings.HasSuffix(strings.TrimRight(endpoint, "/"), "/api/chat")

	switch {
	case isGeminiNative:
		req := map[string]any{
			"systemInstruction": map[string]any{
				"parts": []map[string]string{{"text": sysPrompt}},
			},
			"contents": []map[string]any{
				{
					"role":  "user",
					"parts": []map[string]string{{"text": userPrompt}},
				},
			},
			"generationConfig": map[string]any{
				"temperature":      0.7,
				"maxOutputTokens":  700,
				"responseMimeType": "application/json",
			},
		}
		body, _ = json.Marshal(req)
	case isOllamaNative:
		req := map[string]any{
			"model":  g.cfg.Model,
			"stream": false,
			"format": "json",
			"messages": []map[string]string{
				{"role": "system", "content": sysPrompt},
				{"role": "user", "content": userPrompt},
			},
		}
		body, _ = json.Marshal(req)
	default:
		// OpenAI-compatible chat completions (vLLM, llama.cpp, Ollama /v1/chat/completions, OpenAI, Gemini OpenAI compat)
		req := map[string]any{
			"model":       g.cfg.Model,
			"max_tokens":  700,
			"temperature": 0.7,
			"messages": []map[string]string{
				{"role": "system", "content": sysPrompt},
				{"role": "user", "content": userPrompt},
			},
		}
		body, _ = json.Marshal(req)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(g.cfg.TimeoutSec)*time.Second)
	defer cancel()
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if key := config.EnvFirst(g.cfg.APIKeyEnv, "MAZETRIX_LLM_API_KEY", "METRAN_LLM_API_KEY"); key != "" {
		if isGeminiNative {
			hr.Header.Set("x-goog-api-key", key)
		} else {
			hr.Header.Set("Authorization", "Bearer "+key)
		}
	}
	resp, err := g.client.Do(hr)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("llm endpoint: status %d", resp.StatusCode)
	}

	content, used, err := extractProviderContent(raw, len(sysPrompt)+len(userPrompt))
	if err != nil {
		return nil, 0, err
	}
	paras, vErr := ValidateSynthesizedArtifact(content)
	if vErr != nil {
		return nil, used, vErr
	}
	return paras, used, nil
}

func extractProviderContent(raw []byte, promptBytes int) (string, int, error) {
	var envelope struct {
		// OpenAI / vLLM / llama.cpp / Ollama /v1/chat/completions
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		// Ollama native /api/chat
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		// Gemini native :generateContent
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		Usage struct {
			TotalTokens int `json:"total_tokens"`
		} `json:"usage"`
		UsageMetadata struct {
			TotalTokenCount int `json:"totalTokenCount"`
		} `json:"usageMetadata"`
		EvalCount       int `json:"eval_count"`
		PromptEvalCount int `json:"prompt_eval_count"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return "", 0, fmt.Errorf("llm endpoint: unexpected JSON answer")
	}
	var content string
	switch {
	case len(envelope.Choices) > 0:
		content = envelope.Choices[0].Message.Content
	case len(envelope.Candidates) > 0 && len(envelope.Candidates[0].Content.Parts) > 0:
		content = envelope.Candidates[0].Content.Parts[0].Text
	case envelope.Message.Content != "":
		content = envelope.Message.Content
	default:
		return "", 0, fmt.Errorf("llm endpoint: unexpected answer")
	}
	used := envelope.Usage.TotalTokens
	if used <= 0 {
		used = envelope.UsageMetadata.TotalTokenCount
	}
	if used <= 0 && (envelope.EvalCount > 0 || envelope.PromptEvalCount > 0) {
		used = envelope.EvalCount + envelope.PromptEvalCount
	}
	if used <= 0 {
		used = (promptBytes+len(content))/4 + 1
	}
	return content, used, nil
}
