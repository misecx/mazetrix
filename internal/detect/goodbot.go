// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package detect

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/misecx/mazetrix/internal/runtimegate"
)

const (
	// maxPTRRecords bounds how many PTR records are inspected per IP to prevent
	// DNS amplification via attacker-controlled multi-PTR zones.
	maxPTRRecords      = 3
	maxBotCacheEntries = 100000
	defaultDNSTimeout  = 2 * time.Second
)

// DefaultNoRDNS lists well-known legitimate crawlers that do not publish
// forward-confirmed reverse DNS names and may be allowlisted via SetNoRDNS or
// VerifyWithConfig.
var DefaultNoRDNS = []string{"DuckDuckBot"}

type botDomainRule struct {
	name     string
	suffixes []string
}

// Search engine crawlers publish the reverse DNS names their addresses
// resolve to. A claim is confirmed when the address resolves to one of these
// names and that name resolves back to the same address (forward confirmed
// reverse DNS), as Google, Microsoft, Apple, Yandex and Baidu document.
// Ordered deterministically (most specific match first).
var botDomainRules = []botDomainRule{
	// Not .googleusercontent.com: every Google Cloud VM resolves there.
	{"googlebot", []string{".googlebot.com", ".google.com"}},
	{"google", []string{".googlebot.com", ".google.com"}},
	{"bingbot", []string{".search.msn.com"}},
	{"applebot", []string{".applebot.apple.com"}},
	{"yandex", []string{".yandex.ru", ".yandex.net", ".yandex.com"}},
	{"baiduspider", []string{".baidu.com", ".baidu.jp"}},
	{"coccocbot", []string{".coccoc.com"}},
	// Verified social/link-preview crawlers (AP-07: never trust UA alone; verify FCrDNS).
	{"facebookexternalhit", []string{".fbsv.net", ".facebook.com"}},
	{"twitterbot", []string{".twttr.com"}},
	{"linkedinbot", []string{".linkedin.com"}},
}

var botCIDRRules = []struct {
	name  string
	cidrs []*net.IPNet
}{
	{
		name: "telegrambot",
		cidrs: mustParseCIDRs(
			"149.154.160.0/20",
			"91.108.4.0/22",
		),
	},
}

func mustParseCIDRs(list ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(list))
	for _, s := range list {
		if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// Resolver is the part of net.Resolver the verifier needs (tests replace it).
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

type inflightCall struct {
	done      chan struct{}
	ok        bool
	why       string
	transient bool
}

// BotVerifier confirms good bot claims, deduplicates concurrent lookups per IP,
// and caches confirmed answers for a day.
type BotVerifier struct {
	Res     Resolver
	Timeout time.Duration

	mu       sync.Mutex
	cache    map[string]botResult
	inflight map[string]*inflightCall
	noRDNS   []string
}

type botResult struct {
	ok  bool
	at  time.Time
	why string
}

// NewBotVerifier uses the system resolver.
func NewBotVerifier(timeout time.Duration) *BotVerifier {
	return &BotVerifier{
		Res:      net.DefaultResolver,
		Timeout:  timeout,
		cache:    map[string]botResult{},
		inflight: map[string]*inflightCall{},
	}
}

// NewBotVerifierWith uses the given resolver (tests, custom DNS).
func NewBotVerifierWith(res Resolver, timeout time.Duration) *BotVerifier {
	return &BotVerifier{
		Res:      res,
		Timeout:  timeout,
		cache:    map[string]botResult{},
		inflight: map[string]*inflightCall{},
	}
}

// Status of a claim.
const (
	BotVerified   = "verified"
	BotSpoofed    = "spoofed"
	BotUnverified = "unverifiable" // a good bot without published DNS names
)

// SetNoRDNS configures the allowlist of good bots without published reverse
// DNS names (such as DuckDuckBot). Passing nil or an empty slice disables the
// allowlist.
func (v *BotVerifier) SetNoRDNS(list []string) {
	var cp []string
	if len(list) > 0 {
		cp = make([]string, len(list))
		copy(cp, list)
	}
	v.mu.Lock()
	v.noRDNS = cp
	v.mu.Unlock()
}

func (v *BotVerifier) getNoRDNS() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.noRDNS) == 0 {
		return nil
	}
	cp := make([]string, len(v.noRDNS))
	copy(cp, v.noRDNS)
	return cp
}

// IsNoRDNS reports whether ua matches any entry in the no-rDNS allowlist
// (case-insensitive substring match).
func IsNoRDNS(ua string, list []string) bool {
	if ua == "" || len(list) == 0 {
		return false
	}
	low := strings.ToLower(ua)
	for _, entry := range list {
		entry = strings.TrimSpace(entry)
		if entry != "" && strings.Contains(low, strings.ToLower(entry)) {
			return true
		}
	}
	return false
}

// Verify checks that ip really belongs to the good bot named in ua. It
// returns BotVerified, BotSpoofed or BotUnverified and a reason.
func (v *BotVerifier) Verify(ip, ua string) (string, string) {
	return v.VerifyWithConfig(context.Background(), ip, ua, nil)
}

// VerifyWithConfig verifies a good-bot claim with caller context cancellation
// and an optional no-rDNS allowlist. When noRDNS is nil, the verifier falls
// back to the list configured via SetNoRDNS. Crawlers with published DNS
// domains are always verified via FCrDNS and cannot bypass checks by appending
// a no-rDNS token.
func (v *BotVerifier) VerifyWithConfig(ctx context.Context, ip, ua string, noRDNS []string) (string, string) {
	if ctx == nil {
		ctx = context.Background()
	}
	low := strings.ToLower(ua)
	// Check official CIDR rules first (e.g. "TelegramBot (like TwitterBot)" contains "twitterbot").
	for _, cr := range botCIDRRules {
		if strings.Contains(low, cr.name) {
			parsed := net.ParseIP(ip)
			if parsed != nil {
				for _, n := range cr.cidrs {
					if n.Contains(parsed) {
						return BotVerified, "verified official bot IP range (" + cr.name + ")"
					}
				}
			}
			return BotSpoofed, "IP is outside official range for " + cr.name
		}
	}
	var suffixes []string
	var name string
	for _, rule := range botDomainRules {
		if strings.Contains(low, rule.name) {
			suffixes, name = rule.suffixes, rule.name
			break
		}
	}
	if suffixes == nil {
		allow := noRDNS
		if allow == nil {
			allow = v.getNoRDNS()
		}
		if IsNoRDNS(ua, allow) {
			return BotVerified, "allowlisted crawler without published reverse DNS"
		}
		return BotUnverified, "no published DNS names for this crawler"
	}

	// Sovereign Air-Gap egress guard: never emit reverse/forward DNS packets on spoofed crawler UAs.
	if runtimegate.IsAirGapActive() && (v.Res == nil || v.Res == net.DefaultResolver) {
		_, _ = (noOpBotResolver{}).LookupAddr(ctx, ip)
		return BotUnverified, "reverse DNS disabled in air-gap mode"
	}
	if marker, ok := v.Res.(interface{ IsAirGapNoOp() bool }); ok && marker.IsAirGapNoOp() {
		_, _ = v.Res.LookupAddr(ctx, ip)
		return BotUnverified, "reverse DNS disabled in air-gap mode"
	}

	key := ip + "|" + name
	v.mu.Lock()
	if r, ok := v.cache[key]; ok && time.Since(r.at) < 24*time.Hour {
		v.mu.Unlock()
		return statusOf(r.ok), r.why
	}
	if ctx.Err() != nil {
		v.mu.Unlock()
		return BotUnverified, "reverse DNS lookup canceled"
	}
	call, inFlight := v.inflight[key]
	if !inFlight {
		call = &inflightCall{done: make(chan struct{})}
		if v.inflight == nil {
			v.inflight = map[string]*inflightCall{}
		}
		v.inflight[key] = call
		go v.runLookup(key, ip, suffixes, call)
	}
	v.mu.Unlock()

	select {
	case <-call.done:
		if call.transient {
			return BotUnverified, call.why
		}
		return statusOf(call.ok), call.why
	case <-ctx.Done():
		return BotUnverified, "reverse DNS lookup canceled"
	}
}

func (v *BotVerifier) runLookup(key, ip string, suffixes []string, call *inflightCall) {
	ok, why, transient := v.check(ip, suffixes)
	call.ok, call.why, call.transient = ok, why, transient

	v.mu.Lock()
	if !transient {
		if v.cache == nil {
			v.cache = map[string]botResult{}
		}
		if len(v.cache) >= maxBotCacheEntries {
			v.cache = map[string]botResult{}
		}
		v.cache[key] = botResult{ok: ok, at: time.Now(), why: why}
	}
	delete(v.inflight, key)
	v.mu.Unlock()

	close(call.done)
}

func statusOf(ok bool) string {
	if ok {
		return BotVerified
	}
	return BotSpoofed
}

func (v *BotVerifier) check(ip string, suffixes []string) (ok bool, why string, transient bool) {
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = defaultDNSTimeout
	}
	res := v.Res
	if res == nil || (runtimegate.IsAirGapActive() && res == net.DefaultResolver) {
		if runtimegate.IsAirGapActive() {
			res = noOpBotResolver{}
		} else {
			res = net.DefaultResolver
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	names, err := res.LookupAddr(ctx, ip)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return false, "address has no reverse DNS name", false
		}
		return false, "reverse DNS lookup failed: " + err.Error(), true
	}
	if len(names) == 0 {
		return false, "address has no reverse DNS name", false
	}
	if len(names) > maxPTRRecords {
		names = names[:maxPTRRecords]
	}
	fwdFailed := false
	for _, n := range names {
		host := strings.TrimSuffix(strings.ToLower(n), ".")
		match := false
		for _, s := range suffixes {
			if strings.HasSuffix(host, s) {
				match = true
				break
			}
		}
		if !match {
			continue
		}
		addrs, err := res.LookupHost(ctx, host)
		if err != nil {
			var de *net.DNSError
			if !(errors.As(err, &de) && de.IsNotFound) {
				fwdFailed = true
			}
			continue
		}
		for _, a := range addrs {
			if net.ParseIP(a).Equal(net.ParseIP(ip)) {
				return true, "reverse and forward DNS confirm " + host, false
			}
		}
	}
	if fwdFailed {
		return false, "forward DNS lookup failed", true
	}
	return false, "reverse DNS " + strings.Join(names, ",") + " is not the crawler's published domain", false
}

var errNoOpResolverDisabled = errors.New("goodbot DNS verification disabled under strict air-gap policy")

type noOpBotResolver struct{}

func (noOpBotResolver) IsAirGapNoOp() bool { return true }

func (noOpBotResolver) LookupAddr(context.Context, string) ([]string, error) {
	runtimegate.RecordBlockedDNS()
	return nil, errNoOpResolverDisabled
}

func (noOpBotResolver) LookupHost(context.Context, string) ([]string, error) {
	runtimegate.RecordBlockedDNS()
	return nil, errNoOpResolverDisabled
}
