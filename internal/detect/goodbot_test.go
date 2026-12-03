// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package detect

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeDNS struct {
	ptr map[string][]string
	a   map[string][]string
}

func (f fakeDNS) LookupAddr(_ context.Context, ip string) ([]string, error) {
	if v, ok := f.ptr[ip]; ok {
		return v, nil
	}
	if ip == "192.0.2.99" {
		return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func (f fakeDNS) LookupHost(_ context.Context, h string) ([]string, error) {
	if v, ok := f.a[h]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func TestGoodBotVerification(t *testing.T) {
	dns := fakeDNS{
		ptr: map[string][]string{
			"66.249.66.1":  {"crawl-66-249-66-1.googlebot.com."},
			"203.0.113.9":  {"crawl-1.googlebot.com.evil.example."},
			"198.51.100.7": {"crawl-66-249-66-1.googlebot.com."}, // PTR lies, A does not agree
		},
		a: map[string][]string{"crawl-66-249-66-1.googlebot.com": {"66.249.66.1"}},
	}
	v := &BotVerifier{Res: dns, Timeout: time.Second, cache: map[string]botResult{}}
	ua := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	if st, why := v.Verify("66.249.66.1", ua); st != BotVerified {
		t.Fatalf("real Googlebot: %s %s", st, why)
	}
	for _, ip := range []string{"203.0.113.9", "198.51.100.7", "192.0.2.1"} {
		if st, _ := v.Verify(ip, ua); st != BotSpoofed {
			t.Fatalf("%s: %s", ip, st)
		}
	}
	// A resolver timeout is not proof of a lie, and is not cached.
	if st, _ := v.Verify("192.0.2.99", ua); st != BotUnverified {
		t.Fatalf("timeout: %s", st)
	}
	if len(v.cache) != 4 {
		t.Fatalf("cache holds %d entries, want 4 (the timeout is not cached)", len(v.cache))
	}
	if st, _ := v.Verify("192.0.2.1", "DuckDuckBot/1.1"); st != BotUnverified {
		t.Fatalf("bot without DNS names: %s", st)
	}
}

type countingDNS struct {
	ptrCalls  atomic.Int64
	hostCalls atomic.Int64
	gate      chan struct{}
	ptr       map[string][]string
	a         map[string][]string
}

func (c *countingDNS) LookupAddr(ctx context.Context, ip string) ([]string, error) {
	c.ptrCalls.Add(1)
	if c.gate != nil {
		select {
		case <-c.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if v, ok := c.ptr[ip]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func (c *countingDNS) LookupHost(_ context.Context, h string) ([]string, error) {
	c.hostCalls.Add(1)
	if v, ok := c.a[h]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func TestGoodBotSingleflightDeduplication(t *testing.T) {
	dns := &countingDNS{
		gate: make(chan struct{}),
		ptr:  map[string][]string{"66.249.66.10": {"crawl-66-249-66-10.googlebot.com."}},
		a:    map[string][]string{"crawl-66-249-66-10.googlebot.com": {"66.249.66.10"}},
	}
	v := NewBotVerifierWith(dns, 2*time.Second)
	ua := "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

	const workers = 32
	results := make([]string, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			st, _ := v.Verify("66.249.66.10", ua)
			results[idx] = st
		}(i)
	}

	// Wait until the single in-flight DNS lookup has started, then release it.
	deadline := time.Now().Add(time.Second)
	for dns.ptrCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	// Give remaining goroutines a brief moment to join the in-flight call.
	time.Sleep(15 * time.Millisecond)
	close(dns.gate)
	wg.Wait()

	if got := dns.ptrCalls.Load(); got != 1 {
		t.Fatalf("expected 1 deduplicated LookupAddr call, got %d", got)
	}
	if got := dns.hostCalls.Load(); got != 1 {
		t.Fatalf("expected 1 deduplicated LookupHost call, got %d", got)
	}
	for i, st := range results {
		if st != BotVerified {
			t.Fatalf("worker %d got %s, want %s", i, st, BotVerified)
		}
	}
}

func TestGoodBotPTRCapOfThree(t *testing.T) {
	dns := &countingDNS{
		ptr: map[string][]string{
			"198.51.100.55": {
				"fake1.googlebot.com.",
				"fake2.googlebot.com.",
				"fake3.googlebot.com.",
				"real.googlebot.com.", // 4th PTR record: must NOT be inspected
				"fake5.googlebot.com.",
				"fake6.googlebot.com.",
			},
		},
		a: map[string][]string{
			"fake1.googlebot.com": {"198.51.100.1"},
			"fake2.googlebot.com": {"198.51.100.2"},
			"fake3.googlebot.com": {"198.51.100.3"},
			"real.googlebot.com":  {"198.51.100.55"},
		},
	}
	v := NewBotVerifierWith(dns, time.Second)
	ua := "Mozilla/5.0 (compatible; Googlebot/2.1)"
	st, _ := v.Verify("198.51.100.55", ua)
	if st != BotSpoofed {
		t.Fatalf("4th PTR record should not be inspected, got status %s", st)
	}
	if got := dns.hostCalls.Load(); got != 3 {
		t.Fatalf("LookupHost called %d times, want <= 3", got)
	}
}

func TestGoodBotNoRDNSAllowlist(t *testing.T) {
	dns := fakeDNS{}
	v := NewBotVerifierWith(dns, time.Second)

	if !IsNoRDNS("DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)", DefaultNoRDNS) {
		t.Fatal("IsNoRDNS should match DuckDuckBot")
	}
	if IsNoRDNS("Googlebot/2.1", DefaultNoRDNS) {
		t.Fatal("IsNoRDNS must not match Googlebot")
	}

	// Without allowlist configured, DuckDuckBot is unverifiable.
	if st, _ := v.Verify("192.0.2.1", "DuckDuckBot/1.1"); st != BotUnverified {
		t.Fatalf("without noRDNS: got %s, want %s", st, BotUnverified)
	}

	// With explicit VerifyWithConfig allowlist, DuckDuckBot verifies cleanly.
	if st, _ := v.VerifyWithConfig(context.Background(), "192.0.2.1", "DuckDuckBot/1.1", DefaultNoRDNS); st != BotVerified {
		t.Fatalf("VerifyWithConfig DuckDuckBot: got %s, want %s", st, BotVerified)
	}

	// With SetNoRDNS, backward-compatible Verify preserves DuckDuckBot good-bot status.
	v.SetNoRDNS(DefaultNoRDNS)
	if st, _ := v.Verify("192.0.2.1", "DuckDuckBot/1.1"); st != BotVerified {
		t.Fatalf("after SetNoRDNS: got %s, want %s", st, BotVerified)
	}

	// Spoofer appending DuckDuckBot to Googlebot cannot bypass FCrDNS check!
	if st, _ := v.Verify("192.0.2.1", "Googlebot/2.1 DuckDuckBot/1.1"); st != BotSpoofed {
		t.Fatalf("spoofed Googlebot+DuckDuckBot: got %s, want %s", st, BotSpoofed)
	}

	// Context cancellation on VerifyWithConfig must return promptly without panic.
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if st, _ := v.VerifyWithConfig(canceled, "66.249.66.1", "Googlebot/2.1", DefaultNoRDNS); st != BotUnverified {
		t.Fatalf("canceled ctx: got %s, want %s", st, BotUnverified)
	}
}
