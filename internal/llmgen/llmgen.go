// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package llmgen writes decoy prose with a language model. It is optional:
// the default generator is algorithmic and needs no network. Any OpenAI
// compatible chat completion endpoint works, including local servers.
//
// Outbound calls are protected by per-title in-flight singleflight
// deduplication, a bounded concurrency semaphore, a daily token budget cap,
// and short-lived negative caching for transient errors.
package llmgen

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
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

type Gen struct {
	cfg    config.LLM
	client *http.Client
	sem    chan struct{}

	// FailTTL bounds how long a transient HTTP/timeout error is negatively
	// cached before retrying. Defaults to 30s (never cached permanently).
	FailTTL time.Duration
	now     func() time.Time

	mu         sync.Mutex
	cache      map[string]cacheEntry
	order      []string
	inflight   map[string]*flight
	budgetDay  int64
	tokensUsed int
}

func New(cfg config.LLM) *Gen {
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
			return baseDial.DialContext(ctx, network, addr)
		}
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
		}
		return baseDial.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	})
	return &Gen{
		cfg: cfg,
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
		cache:    map[string]cacheEntry{},
		inflight: map[string]*flight{},
	}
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

// Paragraphs returns model written prose for the page, or ok=false so the
// caller uses the algorithmic text. Successful generations are cached per URL;
// transient errors use only a short negative cache (<= 30s).
func (g *Gen) Paragraphs(path, title, locale string) ([]string, bool) {
	now := g.currentTime()
	sfKey := locale + "\x00" + title

	g.mu.Lock()
	if ent, hit := g.cache[path]; hit {
		if ent.paras != nil {
			g.mu.Unlock()
			return ent.paras, true
		}
		if now.Before(ent.expiresAt) {
			g.mu.Unlock()
			return nil, false
		}
		delete(g.cache, path)
		for i, k := range g.order {
			if k == path {
				g.order = append(g.order[:i], g.order[i+1:]...)
				break
			}
		}
	}
	if f, active := g.inflight[sfKey]; active {
		g.mu.Unlock()
		<-f.done
		if f.ok {
			g.mu.Lock()
			g.putCacheLocked(path, cacheEntry{paras: f.paras})
			g.mu.Unlock()
		}
		return f.paras, f.ok
	}
	g.syncBudgetDayLocked(now)
	if g.tokensUsed >= g.cfg.DailyTokenBudget {
		g.mu.Unlock()
		return nil, false
	}
	f := &flight{done: make(chan struct{})}
	g.inflight[sfKey] = f
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		delete(g.inflight, sfKey)
		g.mu.Unlock()
		close(f.done)
	}()

	select {
	case g.sem <- struct{}{}:
		defer func() { <-g.sem }()
	default:
		return nil, false
	}

	paras, used, err := g.ask(title, locale)

	g.mu.Lock()
	nowAfter := g.currentTime()
	g.syncBudgetDayLocked(nowAfter)
	if used > 0 {
		g.tokensUsed += used
	}
	if err == nil {
		g.putCacheLocked(path, cacheEntry{paras: paras})
		f.paras, f.ok = paras, true
	} else {
		ttl := g.FailTTL
		if ttl > defaultFailTTL {
			ttl = defaultFailTTL
		}
		if ttl > 0 {
			g.putCacheLocked(path, cacheEntry{paras: nil, expiresAt: nowAfter.Add(ttl)})
		}
		f.paras, f.ok = nil, false
	}
	g.mu.Unlock()
	return f.paras, f.ok
}

func (g *Gen) putCacheLocked(path string, ent cacheEntry) {
	if _, exists := g.cache[path]; !exists {
		g.order = append(g.order, path)
		for len(g.order) > g.cfg.CacheSize {
			delete(g.cache, g.order[0])
			g.order = g.order[1:]
		}
	}
	g.cache[path] = ent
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

func (g *Gen) ask(title, locale string) ([]string, int, error) {
	lang := "English"
	if locale == "vi" {
		lang = "Vietnamese"
	}
	sysPrompt := "You write internal IT operations documentation for a fictional company. Write five to seven plain paragraphs separated by blank lines. No markdown, no headings, no lists. Never include passwords, keys, real company names, real people or real IP addresses."
	userPrompt := fmt.Sprintf("Write the body of an internal document titled %q in %s.", title, lang)
	req := map[string]any{
		"model":       g.cfg.Model,
		"max_tokens":  700,
		"temperature": 0.8,
		"messages": []map[string]string{
			{"role": "system", "content": sysPrompt},
			{"role": "user", "content": userPrompt},
		},
	}
	body, _ := json.Marshal(req)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(g.cfg.TimeoutSec)*time.Second)
	defer cancel()
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, g.cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if key := config.EnvFirst(g.cfg.APIKeyEnv, "MAZETRIX_LLM_API_KEY", "METRAN_LLM_API_KEY"); key != "" {
		hr.Header.Set("Authorization", "Bearer "+key)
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
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			TotalTokens int `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return nil, 0, fmt.Errorf("llm endpoint: unexpected answer")
	}
	content := out.Choices[0].Message.Content
	used := out.Usage.TotalTokens
	if used <= 0 {
		used = (len(sysPrompt)+len(userPrompt)+len(content))/4 + 1
	}
	var paras []string
	for _, p := range strings.Split(content, "\n") {
		if p = strings.TrimSpace(p); utf8.RuneCountInString(p) > 20 {
			p = truncateRunes(p, 1500)
			paras = append(paras, p)
		}
		if len(paras) == 8 {
			break
		}
	}
	if len(paras) < 2 {
		return nil, used, fmt.Errorf("llm endpoint: too little text")
	}
	return paras, used, nil
}
