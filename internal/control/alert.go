// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package control

import (
	"bytes"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/runtimegate"
	"github.com/misecx/mazetrix/internal/tlsutil"
	"github.com/misecx/mazetrix/internal/version"
)

const (
	maxDedupKeys      = 20000
	maxRecentAlerts   = 200
	maxWebhookRetries = 5
	defaultRetryBase  = 250 * time.Millisecond
)

type dedupEntry struct {
	key string
	at  time.Time
}

// TestAlertResult summarizes a live connectivity test to configured alert receivers.
type TestAlertResult struct {
	Timestamp     time.Time `json:"timestamp"`
	Format        string    `json:"format"`
	WebhookTested bool      `json:"webhook_tested"`
	WebhookOK     bool      `json:"webhook_ok"`
	WebhookError  string    `json:"webhook_error,omitempty"`
	SyslogTested  bool      `json:"syslog_tested"`
	SyslogOK      bool      `json:"syslog_ok"`
	SyslogError   string    `json:"syslog_error,omitempty"`
}

// Alerter sends alerts to webhook and syslog receivers. It never blocks the
// caller: alerts wait in a bounded queue and are dropped when it is full.
type Alerter struct {
	cfg       config.Control
	baits     runtimegate.BeaconRegistry
	http      *http.Client
	queue     chan Alert
	host      string
	now       func() time.Time
	retryBase time.Duration

	mu       sync.Mutex
	last     map[string]*list.Element
	order    *list.List
	recent   []Alert
	onAlert  func(Alert)
	seq      int64
	sent     int
	muted    int
	failed   int
	total    int64
	Cooldown time.Duration
}

func ssrfSafeDialContext(baseDialer *net.Dialer, label string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	inner := func(ctx context.Context, network, addr string) (net.Conn, error) {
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
			return nil, fmt.Errorf("blocked %s metadata host %q", label, host)
		}
		if ip := net.ParseIP(ipHost); ip != nil {
			if config.IsBlockedSSRFIP(ip) {
				return nil, fmt.Errorf("blocked outbound %s destination IP %s", label, ip.String())
			}
			return baseDialer.DialContext(ctx, network, addr)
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
				return nil, fmt.Errorf("blocked resolved %s destination IP %s", label, ipAddr.IP.String())
			}
		}
		return baseDialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}
	return runtimegate.WrapDialContext(inner)
}

// NewAlerter starts a background alert dispatcher for webhook and syslog receivers.
func NewAlerter(cfg config.Control, baits runtimegate.BeaconRegistry) *Alerter {
	host, _ := os.Hostname()
	if host == "" {
		host = "mazetrix"
	}
	host = sanitizeSyslogToken(host)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	baseDialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	transport.DialContext = ssrfSafeDialContext(baseDialer, "alert")
	if strings.HasPrefix(strings.ToLower(cfg.AlertWebhook), "https://") &&
		(cfg.TLS.CAFile != "" || cfg.TLS.ClientCert != "" || cfg.TLS.InsecureSkipVerify) {
		if tc, err := tlsutil.ClientTLSConfig(cfg.TLS.CAFile, cfg.TLS.ClientCert, cfg.TLS.ClientKey, cfg.TLS.ServerName, cfg.TLS.InsecureSkipVerify); err == nil {
			transport.TLSClientConfig = tc
		}
	}
	a := &Alerter{
		cfg:   cfg,
		baits: baits,
		http: &http.Client{
			Timeout:   5 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		queue:     make(chan Alert, 256),
		host:      host,
		now:       time.Now,
		retryBase: defaultRetryBase,
		last:      map[string]*list.Element{},
		order:     list.New(),
		Cooldown:  10 * time.Minute,
	}
	go a.loop()
	return a
}

// SetClock overrides the wall clock used for deduplication cooldowns (tests).
func (a *Alerter) SetClock(fn func() time.Time) {
	a.mu.Lock()
	a.now = fn
	a.mu.Unlock()
}

// SetOnAlert registers a callback invoked whenever an unmuted alert is accepted.
func (a *Alerter) SetOnAlert(fn func(Alert)) {
	a.mu.Lock()
	a.onAlert = fn
	a.mu.Unlock()
}

// LoadRecent restores persisted recent alerts on Hub startup (oldest first or newest first;
// stored internally oldest-to-newest).
func (a *Alerter) LoadRecent(list []Alert) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(list) == 0 {
		return
	}
	// Accept newest-first slice (from HubStore.ListAlerts) and reverse into oldest-first.
	cp := make([]Alert, len(list))
	copy(cp, list)
	if len(cp) > 1 && cp[0].Time.After(cp[len(cp)-1].Time) {
		for i, j := 0, len(cp)-1; i < j; i, j = i+1, j-1 {
			cp[i], cp[j] = cp[j], cp[i]
		}
	}
	if len(cp) > maxRecentAlerts {
		cp = cp[len(cp)-maxRecentAlerts:]
	}
	a.recent = cp
}

// UpdateTriage updates triage metadata on a matching alert in the recent ring buffer.
func (a *Alerter) UpdateTriage(id, status, notes, actor string, updatedAt time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range a.recent {
		if a.recent[i].ID == id {
			if status != "" {
				a.recent[i].Status = status
			}
			a.recent[i].Notes = notes
			a.recent[i].UpdatedBy = actor
			a.recent[i].UpdatedAt = updatedAt
			return
		}
	}
}

// Enabled reports whether any receiver is configured.
func (a *Alerter) Enabled() bool { return a.cfg.AlertWebhook != "" || a.cfg.AlertSyslog != "" }

// TotalAlerts returns the cumulative number of unmuted alerts produced.
func (a *Alerter) TotalAlerts() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.total
}

// Offer inspects one event and queues an alert when it deserves one.
// Deduplication uses the Hub's wall clock (never untrusted sensor timestamps)
// and keys on kind|ip|sensor|placement|account with strict O(1) bounded eviction.
func (a *Alerter) Offer(w Wire) {
	al, ok := classify(w, a.baits)
	if !ok {
		return
	}
	key := al.Kind + "|" + al.IP + "|" + al.Sensor + "|" + al.Placement + "|" + al.Account

	a.mu.Lock()
	now := a.now().UTC()
	if el, seen := a.last[key]; seen {
		ent := el.Value.(*dedupEntry)
		if now.Sub(ent.at) < a.Cooldown {
			a.muted++
			a.mu.Unlock()
			return
		}
		ent.at = now
		a.order.MoveToBack(el)
	} else {
		// Bounded O(1) batched eviction when at capacity.
		for len(a.last) >= maxDedupKeys {
			front := a.order.Front()
			if front == nil {
				break
			}
			old := front.Value.(*dedupEntry)
			a.order.Remove(front)
			delete(a.last, old.key)
		}
		el := a.order.PushBack(&dedupEntry{key: key, at: now})
		a.last[key] = el
	}

	a.seq++
	a.total++
	if al.Time.IsZero() {
		al.Time = now
	}
	if al.ID == "" {
		al.ID = fmt.Sprintf("al-%d-%04d", now.UnixNano(), a.seq)
	}
	if al.Status == "" {
		al.Status = "open"
	}
	a.recent = append(a.recent, al)
	if len(a.recent) > maxRecentAlerts {
		a.recent = a.recent[len(a.recent)-maxRecentAlerts:]
	}
	cb := a.onAlert
	a.mu.Unlock()

	if cb != nil {
		cb(al)
	}
	if !a.Enabled() {
		return
	}
	select {
	case a.queue <- al:
	default:
		a.mu.Lock()
		a.failed++
		a.mu.Unlock()
	}
}

// Recent returns the latest alerts, newest first, and the delivery counters.
func (a *Alerter) Recent(limit int) (list []Alert, sent, muted, failed int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := len(a.recent) - 1; i >= 0 && len(list) < limit; i-- {
		list = append(list, a.recent[i])
	}
	return list, a.sent, a.muted, a.failed
}

// TestAlert dispatches a synthetic connectivity test alert to configured
// webhook and syslog receivers synchronously, respecting ctx.
func (a *Alerter) TestAlert(ctx context.Context) TestAlertResult {
	a.mu.Lock()
	now := a.now().UTC()
	a.mu.Unlock()

	format := a.cfg.AlertFormat
	if format == "" {
		format = "rfc5424"
	}
	res := TestAlertResult{
		Timestamp: now,
		Format:    format,
	}
	sample := Alert{
		ID:       fmt.Sprintf("test-%d", now.UnixNano()),
		Time:     now,
		Severity: "medium",
		Ring:     1,
		Sensor:   a.host,
		Kind:     "test_alert",
		IP:       "127.0.0.1",
		Detail:   "synthetic connectivity verification from Command Console",
		Text:     "[Mazetrix] TEST alert connectivity verification",
		Status:   "open",
	}
	if a.cfg.AlertWebhook != "" {
		res.WebhookTested = true
		if err := a.webhook(ctx, sample); err != nil {
			res.WebhookError = err.Error()
		} else {
			res.WebhookOK = true
		}
	}
	if a.cfg.AlertSyslog != "" {
		res.SyslogTested = true
		if err := a.syslog(ctx, sample); err != nil {
			res.SyslogError = err.Error()
		} else {
			res.SyslogOK = true
		}
	}
	return res
}

func (a *Alerter) loop() {
	for al := range a.queue {
		ok := true
		if a.cfg.AlertWebhook != "" {
			if err := a.webhook(context.Background(), al); err != nil {
				ok = false
				log.Printf("alert webhook: %v", err)
			}
		}
		if a.cfg.AlertSyslog != "" {
			if err := a.syslog(context.Background(), al); err != nil {
				ok = false
				log.Printf("alert syslog: %v", err)
			}
		}
		a.mu.Lock()
		if ok {
			a.sent++
		} else {
			a.failed++
		}
		a.mu.Unlock()
	}
}

func (a *Alerter) webhook(ctx context.Context, al Alert) error {
	var body []byte
	var err error
	if strings.EqualFold(a.cfg.AlertFormat, "ocsf") {
		body, err = OCSFEvent(al, a.host)
		if err != nil {
			return err
		}
	} else {
		body, err = json.Marshal(al)
		if err != nil {
			return err
		}
	}

	var sig string
	if a.cfg.AlertWebhookSecret != "" {
		mac := hmac.New(sha256.New, []byte(a.cfg.AlertWebhookSecret))
		mac.Write(body)
		sig = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}

	retries := a.cfg.AlertWebhookRetries
	if retries < 0 {
		retries = 0
	}
	if retries > maxWebhookRetries {
		retries = maxWebhookRetries
	}

	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			delay := a.retryBase << uint(attempt-1)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.AlertWebhook, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if sig != "" {
			req.Header.Set("X-Mazetrix-Signature", sig)
		}
		resp, err := a.http.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("receiver answered %s", resp.Status)
		// Do not retry non-429 4xx client errors.
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			return lastErr
		}
	}
	return lastErr
}

// sanitizeSyslog removes NUL bytes and replaces CR, LF, and control characters
// with spaces to prevent RFC 5424 / CEF syslog log-injection attacks.
func sanitizeSyslog(s string) string {
	return strings.Map(func(r rune) rune {
		if r == 0 {
			return -1
		}
		if r == '\r' || r == '\n' || r == '\t' || r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
}

// sanitizeSyslogToken produces an RFC 5424 header token free of whitespace and control chars.
func sanitizeSyslogToken(s string) string {
	s = strings.TrimSpace(sanitizeSyslog(s))
	s = strings.ReplaceAll(s, " ", "_")
	if s == "" {
		return "-"
	}
	return s
}

// SyslogLine formats an alert as one single-line RFC 5424 message (facility auth)
// with all header, structured-data, and body fields sanitized against CRLF/NUL injection.
func SyslogLine(al Alert, host string) string {
	pri := 4*8 + 4 // auth.warning
	if al.Severity == "high" {
		pri = 4*8 + 2 // auth.crit
	}
	escSD := func(s string) string {
		s = sanitizeSyslog(s)
		return strings.NewReplacer(`\`, `\\`, `"`, `\"`, `]`, `\]`).Replace(s)
	}
	h := sanitizeSyslogToken(host)
	kindTok := sanitizeSyslogToken(al.Kind)
	sev := sanitizeSyslogToken(al.Severity)
	sd := fmt.Sprintf(`[mazetrix@32473 ring="%d" sensor="%s" kind="%s" severity="%s" src="%s" session="%s"`,
		al.Ring, escSD(al.Sensor), escSD(al.Kind), escSD(sev), escSD(al.IP), escSD(al.Session))
	if al.Placement != "" {
		sd += fmt.Sprintf(` placement="%s"`, escSD(al.Placement))
	}
	if al.Account != "" {
		sd += fmt.Sprintf(` account="%s"`, escSD(al.Account))
	}
	sd += `]`
	return fmt.Sprintf("<%d>1 %s %s mazetrix - %s %s %s",
		pri, al.Time.UTC().Format(time.RFC3339), h, kindTok, sd, sanitizeSyslog(al.Text))
}

// CEFLine formats an alert as a single-line ArcSight Common Event Format (CEF:0)
// syslog message with proper CEF header and extension escaping.
func CEFLine(al Alert, host string) string {
	pri := 4*8 + 4
	cefSev := 5
	if al.Severity == "high" {
		pri = 4*8 + 2
		cefSev = 8
	}
	escHdr := func(s string) string {
		s = sanitizeSyslog(s)
		return strings.NewReplacer(`\`, `\\`, `|`, `\|`).Replace(s)
	}
	escExt := func(s string) string {
		s = sanitizeSyslog(s)
		return strings.NewReplacer(`\`, `\\`, `=`, `\=`).Replace(s)
	}
	ext := fmt.Sprintf("src=%s dhost=%s cn1=%d cn1Label=Ring",
		escExt(al.IP), escExt(al.Sensor), al.Ring)
	if al.Session != "" {
		ext += " cs3=" + escExt(al.Session) + " cs3Label=Session"
	}
	if al.Placement != "" {
		ext += " cs1=" + escExt(al.Placement) + " cs1Label=Placement"
	}
	if al.Account != "" {
		ext += " suser=" + escExt(al.Account)
	}
	ext += " msg=" + escExt(al.Text)

	return fmt.Sprintf("<%d>1 %s %s mazetrix - - - CEF:0|%s|%s|%s|%s|%s|%d|%s",
		pri, al.Time.UTC().Format(time.RFC3339), sanitizeSyslogToken(host),
		version.Vendor, version.ShortName, version.Version,
		escHdr(al.Kind), escHdr(al.Kind), cefSev, ext)
}

// OCSFEvent formats an alert as an OCSF v1.1 Detection Finding (class_uid 2004) JSON document.
func OCSFEvent(al Alert, host string) ([]byte, error) {
	sevID := 3
	sevName := "Medium"
	if al.Severity == "high" {
		sevID = 4
		sevName = "High"
	}
	doc := map[string]any{
		"class_uid":     2004,
		"class_name":    "Detection Finding",
		"category_uid":  2,
		"category_name": "Findings",
		"activity_id":   1,
		"activity_name": "Create",
		"type_uid":      200401,
		"severity_id":   sevID,
		"severity":      sevName,
		"status_id":     1,
		"status":        "New",
		"time":          al.Time.UTC().UnixMilli(),
		"message":       sanitizeSyslog(al.Text),
		"metadata": map[string]any{
			"version": "1.1.0",
			"product": map[string]any{
				"name":        version.ShortName,
				"vendor_name": version.Vendor,
				"version":     version.Version,
			},
			"logged_time": time.Now().UTC().UnixMilli(),
		},
		"finding_info": map[string]any{
			"uid":   sanitizeSyslog(al.ID),
			"title": sanitizeSyslog(al.Kind),
			"desc":  sanitizeSyslog(al.Detail),
		},
		"src_endpoint": map[string]any{
			"ip": sanitizeSyslog(al.IP),
		},
		"device": map[string]any{
			"hostname": sanitizeSyslog(al.Sensor),
		},
		"unmapped": map[string]any{
			"hub_host":  sanitizeSyslog(host),
			"ring":      al.Ring,
			"session":   sanitizeSyslog(al.Session),
			"placement": sanitizeSyslog(al.Placement),
			"account":   sanitizeSyslog(al.Account),
		},
	}
	return json.Marshal(doc)
}

func (a *Alerter) formatSyslog(al Alert) (string, error) {
	switch strings.ToLower(a.cfg.AlertFormat) {
	case "cef":
		return CEFLine(al, a.host), nil
	case "ocsf":
		b, err := OCSFEvent(al, a.host)
		if err != nil {
			return "", err
		}
		pri := 4*8 + 4
		if al.Severity == "high" {
			pri = 4*8 + 2
		}
		return fmt.Sprintf("<%d>1 %s %s mazetrix - %s - %s",
			pri, al.Time.UTC().Format(time.RFC3339), sanitizeSyslogToken(a.host),
			sanitizeSyslogToken(al.Kind), sanitizeSyslog(string(b))), nil
	default:
		return SyslogLine(al, a.host), nil
	}
}

func (a *Alerter) syslog(ctx context.Context, al Alert) error {
	network, addr, ok := strings.Cut(a.cfg.AlertSyslog, "://")
	if !ok || addr == "" {
		return fmt.Errorf("invalid alert_syslog address %q", a.cfg.AlertSyslog)
	}
	line, err := a.formatSyslog(al)
	if err != nil {
		return err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	safeDial := ssrfSafeDialContext(dialer, "alert syslog")
	var c net.Conn
	switch strings.ToLower(network) {
	case "tls":
		serverName := a.cfg.TLS.ServerName
		if serverName == "" {
			if h, _, err := net.SplitHostPort(addr); err == nil {
				serverName = h
			}
		}
		tlsCfg, err := tlsutil.ClientTLSConfig(a.cfg.TLS.CAFile, a.cfg.TLS.ClientCert, a.cfg.TLS.ClientKey, serverName, a.cfg.TLS.InsecureSkipVerify)
		if err != nil {
			return fmt.Errorf("syslog tls config: %w", err)
		}
		rawConn, err := safeDial(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		tc := tls.Client(rawConn, tlsCfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return err
		}
		c = tc
	case "tcp", "udp":
		c, err = safeDial(ctx, strings.ToLower(network), addr)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported syslog transport %q", network)
	}
	defer c.Close()

	deadline := time.Now().Add(5 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.SetWriteDeadline(deadline)

	var wire []byte
	switch strings.ToLower(network) {
	case "tls":
		// RFC 5425 §4.3 octet-counted framing: MSG-LEN SP SYSLOG-MSG
		wire = []byte(fmt.Sprintf("%d %s", len(line), line))
	case "tcp":
		wire = []byte(line + "\n")
	default:
		wire = []byte(line)
	}
	_, err = c.Write(wire)
	return err
}
