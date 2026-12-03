// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package siem

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/runtimegate"
	"github.com/misecx/mazetrix/internal/tlsutil"
)

var errNonRetryable = errors.New("non-retryable 4xx from receiver")

// SinkStatus describes live health and delivery counters for one SIEM destination.
// Sensitive secrets (Token / Secret) are never serialized back to API callers.
type SinkStatus struct {
	ID          string    `json:"id"`
	Type        string    `json:"type"`
	Endpoint    string    `json:"endpoint,omitempty"`
	Path        string    `json:"path,omitempty"`
	Format      string    `json:"format"`
	Streams     []string  `json:"streams"`
	MinSeverity string    `json:"min_severity,omitempty"`
	Rings       []int     `json:"rings,omitempty"`
	Index       string    `json:"index,omitempty"`
	Sourcetype  string    `json:"sourcetype,omitempty"`
	AuthHeader  string    `json:"auth_header,omitempty"`
	HasToken    bool      `json:"has_token"`
	HasSecret   bool      `json:"has_secret"`
	InsecureTLS bool      `json:"insecure_tls,omitempty"`
	Enabled     bool      `json:"enabled"`
	State       string    `json:"state"` // idle | online | spooling | degraded | disabled
	Sent        int64     `json:"sent"`
	Failed      int64     `json:"failed"`
	SpoolBytes  int64     `json:"spool_bytes"`
	DLQCount    int64     `json:"dlq_count"`
	DroppedOld  int64     `json:"dropped_old"`
	LastSent    time.Time `json:"last_sent,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
}

// ManagerStatus aggregates 3-tier storage telemetry and all SIEM sink statuses.
type ManagerStatus struct {
	Storage StorageStats `json:"storage"`
	Sinks   []SinkStatus `json:"sinks"`
}

// SinkTestResult reports the outcome of a synchronous live test against one SIEM sink.
type SinkTestResult struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Format    string    `json:"format"`
	OK        bool      `json:"ok"`
	LatencyMs float64   `json:"latency_ms"`
	Error     string    `json:"error,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// Manager coordinates 3-tier local log storage plus independent durable SIEM sink workers.
// Sinks may be added, updated, enabled/disabled, or removed live at runtime with atomic 0600 persistence.
type Manager struct {
	host     string
	dataDir  string
	sinkFile string
	logs     *LogStore

	mu       sync.RWMutex
	maxSinks int
	workers  []*sinkWorker
	closed   bool

	ctx    context.Context
	cancel context.CancelFunc
}

// LoadPersistedSinks reads runtime-managed SIEM sinks stored in <dataDir>/siem-sinks.json.
func LoadPersistedSinks(dataDir string) []config.SIEMSink {
	if dataDir == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(dataDir, "siem-sinks.json"))
	if err != nil {
		return nil
	}
	var list []config.SIEMSink
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil
	}
	out := make([]config.SIEMSink, 0, len(list))
	for i := range list {
		if err := config.ValidateSIEMSink(&list[i]); err == nil {
			out = append(out, list[i])
		}
	}
	return out
}

// MergeSinks merges static config sinks with persisted runtime sinks (runtime overrides by ID).
func MergeSinks(base, persisted []config.SIEMSink) []config.SIEMSink {
	if len(persisted) == 0 {
		return append([]config.SIEMSink(nil), base...)
	}
	idx := map[string]int{}
	out := make([]config.SIEMSink, 0, len(base)+len(persisted))
	for _, s := range base {
		idx[s.ID] = len(out)
		out = append(out, s)
	}
	for _, s := range persisted {
		if pos, ok := idx[s.ID]; ok {
			out[pos] = s
		} else {
			idx[s.ID] = len(out)
			out = append(out, s)
		}
	}
	return out
}

// NewManager initializes the 3-tier local LogStore and launches background workers for every configured sink.
func NewManager(ctx context.Context, dataDir string, cfg config.SIEM) (*Manager, error) {
	host, _ := os.Hostname()
	if host == "" {
		host = "mazetrix"
	}
	host = sanitizeToken(host)

	ls, err := OpenLogStore(dataDir, cfg.LocalLogs)
	if err != nil {
		return nil, err
	}
	mctx, cancel := context.WithCancel(ctx)
	sinkFile := ""
	if dataDir != "" {
		sinkFile = filepath.Join(dataDir, "siem-sinks.json")
	}
	m := &Manager{
		host:     host,
		dataDir:  dataDir,
		sinkFile: sinkFile,
		logs:     ls,
		ctx:      mctx,
		cancel:   cancel,
	}

	allSinks := MergeSinks(cfg.Sinks, LoadPersistedSinks(dataDir))
	for _, sc := range allSinks {
		if err := config.ValidateSIEMSink(&sc); err != nil {
			cancel()
			ls.Close()
			return nil, fmt.Errorf("siem sink %q: %w", sc.ID, err)
		}
		if sc.Type == "file" {
			if err := validateFileSinkAgainstDataDir(sc.Path, m.dataDir); err != nil {
				cancel()
				ls.Close()
				return nil, fmt.Errorf("siem sink %q: %w", sc.ID, err)
			}
		}
		w, err := m.buildWorker(sc)
		if err != nil {
			cancel()
			ls.Close()
			return nil, fmt.Errorf("siem sink %q: %w", sc.ID, err)
		}
		m.workers = append(m.workers, w)
		if sc.IsEnabled() {
			w.start(mctx)
		}
	}
	return m, nil
}

// SetMaxSinks enforces a commercial license ceiling on runtime SIEM sinks
// (-1 = disabled, 0 = unlimited, >0 = max active sinks).
func (m *Manager) SetMaxSinks(max int) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.maxSinks = max
	ctx := m.ctx
	closed := m.closed
	var toStop []*sinkWorker
	var toStart []*sinkWorker
	if !closed {
		for i, w := range m.workers {
			allowed := max == 0 || (max > 0 && i < max)
			if !allowed {
				toStop = append(toStop, w)
			} else if w.cfg.IsEnabled() {
				toStart = append(toStart, w)
			}
		}
	}
	m.mu.Unlock()
	for _, w := range toStop {
		w.stop()
	}
	for _, w := range toStart {
		w.start(ctx)
	}
}

func (m *Manager) buildWorker(sc config.SIEMSink) (*sinkWorker, error) {
	spoolDir := ""
	if m.dataDir != "" {
		spoolDir = filepath.Join(m.dataDir, "spool", sanitizeToken(sc.ID))
	}
	w, err := newSinkWorker(sc, m.host, spoolDir)
	if err != nil {
		return nil, err
	}
	w.dataDir = m.dataDir
	return w, nil
}

func (m *Manager) persistLocked() error {
	if m.sinkFile == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.sinkFile), 0o750); err != nil {
		return err
	}
	list := make([]config.SIEMSink, 0, len(m.workers))
	for _, w := range m.workers {
		list = append(list, w.cfg)
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.sinkFile + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.sinkFile)
}

// UpsertSink validates and creates or replaces a SIEM sink live without restarting Mazetrix.
// When updating an existing sink with blank Token/Secret, existing credentials are preserved.
func (m *Manager) UpsertSink(sc config.SIEMSink) (SinkStatus, error) {
	if m == nil {
		return SinkStatus{}, errors.New("siem manager not initialized")
	}
	if err := config.ValidateSIEMSink(&sc); err != nil {
		return SinkStatus{}, err
	}
	if sc.Type == "file" {
		if err := validateFileSinkAgainstDataDir(sc.Path, m.dataDir); err != nil {
			return SinkStatus{}, err
		}
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return SinkStatus{}, errors.New("siem manager is closed")
	}
	if m.maxSinks < 0 {
		m.mu.Unlock()
		return SinkStatus{}, errors.New("license scope: external SIEM sinks are disabled for this license edition")
	}
	existingIdx := -1
	for i, w := range m.workers {
		if w.cfg.ID == sc.ID {
			existingIdx = i
			break
		}
	}
	if existingIdx < 0 && m.maxSinks > 0 && len(m.workers) >= m.maxSinks {
		m.mu.Unlock()
		return SinkStatus{}, fmt.Errorf("license scope: maximum %d SIEM sink(s) reached", m.maxSinks)
	}
	if existingIdx >= 0 && m.maxSinks > 0 && existingIdx >= m.maxSinks {
		m.mu.Unlock()
		return SinkStatus{}, fmt.Errorf("license scope: maximum %d SIEM sink(s) reached", m.maxSinks)
	}
	if existingIdx >= 0 {
		prev := m.workers[existingIdx].cfg
		if sc.Token == "" && sc.TokenEnv == "" {
			sc.Token = prev.Token
			sc.TokenEnv = prev.TokenEnv
		}
		if sc.Secret == "" && sc.SecretEnv == "" {
			sc.Secret = prev.Secret
			sc.SecretEnv = prev.SecretEnv
		}
	}

	nw, err := m.buildWorker(sc)
	if err != nil {
		m.mu.Unlock()
		return SinkStatus{}, err
	}

	var old *sinkWorker
	if existingIdx >= 0 {
		old = m.workers[existingIdx]
		m.workers[existingIdx] = nw
	} else {
		m.workers = append(m.workers, nw)
	}
	if sc.IsEnabled() {
		nw.start(m.ctx)
	}
	perr := m.persistLocked()
	st := nw.status()
	m.mu.Unlock()

	if old != nil {
		old.stop()
		old.close()
	}
	if perr != nil {
		return st, fmt.Errorf("sink active but persist failed: %w", perr)
	}
	return st, nil
}

// SetSinkEnabled toggles an existing SIEM sink on or off live without discarding its disk spool.
func (m *Manager) SetSinkEnabled(id string, enabled bool) (SinkStatus, error) {
	if m == nil {
		return SinkStatus{}, errors.New("siem manager not initialized")
	}
	id = strings.TrimSpace(id)
	m.mu.Lock()
	if enabled && m.maxSinks < 0 {
		m.mu.Unlock()
		return SinkStatus{}, errors.New("license scope: external SIEM sinks are disabled for this license edition")
	}
	var target *sinkWorker
	targetIdx := -1
	for i, w := range m.workers {
		if w.cfg.ID == id {
			target = w
			targetIdx = i
			break
		}
	}
	if target == nil {
		m.mu.Unlock()
		return SinkStatus{}, fmt.Errorf("siem sink %q not found", id)
	}
	if enabled && m.maxSinks > 0 && targetIdx >= m.maxSinks {
		m.mu.Unlock()
		return SinkStatus{}, fmt.Errorf("license scope: maximum %d SIEM sink(s) reached", m.maxSinks)
	}
	v := enabled
	target.mu.Lock()
	target.enabled = enabled
	target.cfg.Enabled = &v
	target.mu.Unlock()
	if enabled {
		target.start(m.ctx)
	} else {
		target.stop()
	}
	perr := m.persistLocked()
	st := target.status()
	m.mu.Unlock()
	if perr != nil {
		return st, fmt.Errorf("sink updated but persist failed: %w", perr)
	}
	return st, nil
}

// RemoveSink stops and removes a SIEM sink live and updates persisted runtime configuration.
func (m *Manager) RemoveSink(id string) error {
	if m == nil {
		return errors.New("siem manager not initialized")
	}
	id = strings.TrimSpace(id)
	m.mu.Lock()
	idx := -1
	for i, w := range m.workers {
		if w.cfg.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		m.mu.Unlock()
		return fmt.Errorf("siem sink %q not found", id)
	}
	removed := m.workers[idx]
	m.workers = append(m.workers[:idx], m.workers[idx+1:]...)
	perr := m.persistLocked()
	m.mu.Unlock()

	removed.stop()
	removed.close()
	return perr
}

func (m *Manager) snapshotWorkers() []*sinkWorker {
	m.mu.RLock()
	out := make([]*sinkWorker, len(m.workers))
	copy(out, m.workers)
	m.mu.RUnlock()
	return out
}

func (m *Manager) activeWorkers() []*sinkWorker {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.maxSinks < 0 {
		return nil
	}
	n := len(m.workers)
	if m.maxSinks > 0 && n > m.maxSinks {
		n = m.maxSinks
	}
	out := make([]*sinkWorker, n)
	copy(out, m.workers[:n])
	return out
}

// Logs returns the underlying 3-tier LogStore (used for Query, ExportArchiveTarGz, Maintain).
func (m *Manager) Logs() *LogStore { return m.logs }

// Emit writes rec to the 3-tier local LogStore and enqueues it to every matching SIEM sink spool.
// It is strictly non-blocking with respect to remote network I/O.
func (m *Manager) Emit(rec Record) {
	if m == nil {
		return
	}
	rec = rec.Normalize()
	if m.logs != nil {
		_ = m.logs.Write(rec)
	}
	for _, w := range m.activeWorkers() {
		if !w.matches(rec) {
			continue
		}
		payload, err := w.encode(rec)
		if err != nil {
			continue
		}
		if err := w.spool.Enqueue(payload); err == nil {
			w.notify()
		}
	}
}

// Maintain runs retention pruning and Disk Quota Circuit Breaker across 3-tier storage.
func (m *Manager) Maintain() (pruned, evicted int) {
	if m == nil || m.logs == nil {
		return 0, 0
	}
	return m.logs.Maintain()
}

// Status returns live health across 3-tier storage and every configured SIEM sink.
func (m *Manager) Status() ManagerStatus {
	if m == nil {
		return ManagerStatus{}
	}
	workers := m.snapshotWorkers()
	sinks := make([]SinkStatus, 0, len(workers))
	var totalSpool int64
	for _, w := range workers {
		st := w.status()
		totalSpool += st.SpoolBytes
		sinks = append(sinks, st)
	}
	var stStats StorageStats
	if m.logs != nil {
		stStats = m.logs.Stats(totalSpool)
	}
	return ManagerStatus{Storage: stStats, Sinks: sinks}
}

// Totals returns aggregate counters for Prometheus /metrics.
func (m *Manager) Totals() (sent, failed, spoolBytes, diskBytes int64) {
	if m == nil {
		return 0, 0, 0, 0
	}
	st := m.Status()
	for _, s := range st.Sinks {
		sent += s.Sent
		failed += s.Failed
		spoolBytes += s.SpoolBytes
	}
	return sent, failed, spoolBytes, st.Storage.TotalBytes
}

// TestSink executes a synchronous live connectivity check for sinkID (or all enabled sinks if sinkID == "").
func (m *Manager) TestSink(ctx context.Context, sinkID string) []SinkTestResult {
	if m == nil {
		return nil
	}
	sample := Record{
		Timestamp: time.Now().UTC(),
		Stream:    "alerts",
		EventID:   fmt.Sprintf("test-%d", time.Now().UnixNano()),
		AlertKind: "test_alert",
		Severity:  "medium",
		Ring:      1,
		Sensor:    m.host,
		SrcIP:     "127.0.0.1",
		Detail:    "Misoft Mazetrix live SIEM connectivity verification",
		Message:   "[Mazetrix] TEST SIEM connectivity verification",
		Status:    "open",
	}.Normalize()

	m.mu.RLock()
	maxSinks := m.maxSinks
	workers := make([]*sinkWorker, len(m.workers))
	copy(workers, m.workers)
	m.mu.RUnlock()

	var out []SinkTestResult
	for idx, w := range workers {
		if sinkID != "" && w.cfg.ID != sinkID {
			continue
		}
		t0 := time.Now()
		res := SinkTestResult{
			ID:        w.cfg.ID,
			Type:      w.cfg.Type,
			Format:    w.cfg.Format,
			Timestamp: sample.Timestamp,
		}
		if maxSinks < 0 || (maxSinks > 0 && idx >= maxSinks) {
			res.Error = "license scope: external SIEM sink disabled for current license posture"
			out = append(out, res)
			continue
		}
		payload, err := w.encode(sample)
		if err == nil {
			err = w.deliverBatch(ctx, [][]byte{payload})
		}
		res.LatencyMs = float64(time.Since(t0).Microseconds()) / 1000.0
		if err != nil {
			res.Error = err.Error()
		} else {
			res.OK = true
		}
		out = append(out, res)
	}
	return out
}

// ReplayDLQ re-enqueues dead-letter entries for sinkID (or all sinks if sinkID == "").
func (m *Manager) ReplayDLQ(sinkID string) (int, error) {
	if m == nil {
		return 0, nil
	}
	total := 0
	for _, w := range m.snapshotWorkers() {
		if sinkID != "" && w.cfg.ID != sinkID {
			continue
		}
		n, err := w.spool.ReplayDLQ()
		if err != nil {
			return total, err
		}
		total += n
		if n > 0 {
			w.notify()
		}
	}
	return total, nil
}

// Close stops all sink workers cleanly and flushes all spools & log files.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.closed = true
	workers := make([]*sinkWorker, len(m.workers))
	copy(workers, m.workers)
	m.mu.Unlock()

	m.cancel()
	for _, w := range workers {
		w.stop()
		w.close()
	}
	if m.logs != nil {
		m.logs.Close()
	}
}

// --- per-sink durable worker ------------------------------------------------

type sinkWorker struct {
	cfg     config.SIEMSink
	host    string
	dataDir string
	spool   *DiskSpool
	httpCl  *http.Client
	streams map[string]bool
	rings   map[int]bool
	minRank int
	token   string
	secret  string
	wake    chan struct{}

	runMu     sync.Mutex
	runCancel context.CancelFunc
	runDone   chan struct{}

	connMu  sync.Mutex
	sysConn net.Conn

	mu        sync.Mutex
	enabled   bool
	sent      int64
	failed    int64
	lastSent  time.Time
	lastError string
	degraded  bool
}

func (w *sinkWorker) start(parent context.Context) {
	w.runMu.Lock()
	defer w.runMu.Unlock()
	if w.runCancel != nil {
		return
	}
	c, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	w.runCancel = cancel
	w.runDone = done
	go func() {
		defer close(done)
		w.run(c)
	}()
}

func (w *sinkWorker) stop() {
	w.runMu.Lock()
	cancel := w.runCancel
	done := w.runDone
	w.runCancel = nil
	w.runDone = nil
	w.runMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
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
				return nil, fmt.Errorf("blocked %s destination IP %s", label, ip.String())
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

func newSSRFSafeHTTPClient(timeout time.Duration, label string) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.MaxIdleConnsPerHost = 8
	tr.IdleConnTimeout = 90 * time.Second
	baseDialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr.DialContext = ssrfSafeDialContext(baseDialer, label)
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newSinkWorker(cfg config.SIEMSink, host, spoolDir string) (*sinkWorker, error) {
	sp, err := OpenDiskSpool(spoolDir, cfg.MaxSpoolMB)
	if err != nil {
		return nil, err
	}
	streams := map[string]bool{}
	for _, st := range cfg.Streams {
		streams[strings.ToLower(st)] = true
	}
	if len(streams) == 0 {
		streams["alerts"] = true
	}
	rings := map[int]bool{}
	for _, r := range cfg.Rings {
		rings[r] = true
	}
	tok := strings.TrimSpace(cfg.Token)
	if tok == "" && cfg.TokenEnv != "" {
		tok = os.Getenv(cfg.TokenEnv)
	}
	sec := strings.TrimSpace(cfg.Secret)
	if sec == "" && cfg.SecretEnv != "" {
		sec = os.Getenv(cfg.SecretEnv)
	}
	httpCl := newSSRFSafeHTTPClient(10*time.Second, "SIEM")
	tr := httpCl.Transport.(*http.Transport)
	if cfg.TLS.CAFile != "" || cfg.TLS.ClientCert != "" || cfg.TLS.InsecureSkipVerify {
		tc, err := tlsutil.ClientTLSConfig(cfg.TLS.CAFile, cfg.TLS.ClientCert, cfg.TLS.ClientKey, cfg.TLS.ServerName, cfg.TLS.InsecureSkipVerify)
		if err != nil {
			sp.Close()
			return nil, fmt.Errorf("tls config: %w", err)
		}
		tr.TLSClientConfig = tc
	}
	return &sinkWorker{
		cfg:     cfg,
		host:    host,
		spool:   sp,
		httpCl:  httpCl,
		streams: streams,
		rings:   rings,
		minRank: SeverityRank(cfg.MinSeverity),
		token:   tok,
		secret:  sec,
		wake:    make(chan struct{}, 1),
		enabled: cfg.IsEnabled(),
	}, nil
}

func (w *sinkWorker) matches(rec Record) bool {
	w.mu.Lock()
	en := w.enabled
	w.mu.Unlock()
	if !en {
		return false
	}
	if !w.streams[strings.ToLower(rec.Stream)] {
		return false
	}
	if SeverityRank(rec.Severity) < w.minRank {
		return false
	}
	if len(w.rings) > 0 && rec.Ring > 0 && !w.rings[rec.Ring] {
		return false
	}
	return true
}

func (w *sinkWorker) encode(rec Record) ([]byte, error) {
	switch w.cfg.Type {
	case "syslog":
		s, err := FormatSyslogWrapped(rec, w.cfg.Format, w.host)
		return []byte(s), err
	case "splunk_hec":
		return FormatSplunkHEC(rec, w.host, w.cfg.Index, w.cfg.Sourcetype)
	default:
		return FormatRecord(rec, w.cfg.Format, w.host)
	}
}

func (w *sinkWorker) notify() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *sinkWorker) run(ctx context.Context) {
	flushEvery := time.Duration(w.cfg.FlushMs) * time.Millisecond
	if flushEvery < 50*time.Millisecond {
		flushEvery = 50 * time.Millisecond
	}
	batchSize := w.cfg.BatchSize
	if batchSize <= 0 {
		batchSize = 100
	}
	backoff := 200 * time.Millisecond
	ticker := time.NewTicker(flushEvery)
	defer ticker.Stop()

	for {
		batch, nextSeg, nextOff, err := w.spool.PeekBatch(batchSize)
		if err == nil && len(batch) > 0 {
			dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			derr := w.deliverBatch(dctx, batch)
			cancel()

			if derr == nil {
				_ = w.spool.Commit(nextSeg, nextOff)
				backoff = 200 * time.Millisecond
				w.mu.Lock()
				w.sent += int64(len(batch))
				w.lastSent = time.Now().UTC()
				w.lastError = ""
				w.degraded = false
				w.mu.Unlock()
				// Immediately loop to drain remaining spooled items!
				continue
			}

			if errors.Is(derr, errNonRetryable) {
				for _, item := range batch {
					_ = w.spool.WriteDLQ(item, derr.Error())
				}
				_ = w.spool.Commit(nextSeg, nextOff)
				w.mu.Lock()
				w.failed += int64(len(batch))
				w.lastError = derr.Error()
				w.mu.Unlock()
				continue
			}

			w.mu.Lock()
			w.failed++
			w.lastError = derr.Error()
			w.degraded = true
			w.mu.Unlock()

			tm := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				tm.Stop()
				return
			case <-tm.C:
			}
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
			continue
		}

		select {
		case <-ctx.Done():
			return
		case <-w.wake:
		case <-ticker.C:
		}
	}
}

func (w *sinkWorker) deliverBatch(ctx context.Context, batch [][]byte) error {
	switch w.cfg.Type {
	case "file":
		return w.deliverFile(batch)
	case "syslog":
		return w.deliverSyslog(ctx, batch)
	case "splunk_hec":
		return w.deliverHTTP(ctx, batch, "splunk")
	case "http_batch":
		return w.deliverHTTP(ctx, batch, "ndjson")
	case "webhook":
		for _, item := range batch {
			if err := w.deliverHTTP(ctx, [][]byte{item}, "single"); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported sink type %q", w.cfg.Type)
	}
}

func resolvePathWithAncestors(raw string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(raw))
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(abs)
	var tail []string
	for {
		_, statErr := os.Lstat(dir)
		if statErr == nil {
			break
		}
		if !os.IsNotExist(statErr) {
			return "", statErr
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return abs, nil
		}
		tail = append(tail, filepath.Base(dir))
		dir = parent
	}
	resolvedAncestor, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	resolved := resolvedAncestor
	for i := len(tail) - 1; i >= 0; i-- {
		resolved = filepath.Join(resolved, tail[i])
	}
	return filepath.Join(resolved, filepath.Base(abs)), nil
}

// validateFileSinkAgainstDataDir blocks file sinks from overwriting or appending to
// JSON state files (e.g. prompt_shield.json, siem-sinks.json, placements.json, hub.snapshot.json)
// inside Mazetrix's data directory.
func validateFileSinkAgainstDataDir(sinkPath, dataDir string) error {
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(sinkPath) == "" {
		return nil
	}
	resDataDir, err := resolvePathWithAncestors(dataDir)
	if err != nil {
		return fmt.Errorf("cannot resolve data directory for file sink validation: %w", err)
	}
	resSink, err := resolvePathWithAncestors(sinkPath)
	if err != nil {
		return fmt.Errorf("cannot resolve file sink path %q: %w", sinkPath, err)
	}
	rel, err := filepath.Rel(resDataDir, resSink)
	if err != nil {
		return nil
	}
	if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		if strings.EqualFold(filepath.Ext(resSink), ".json") {
			return fmt.Errorf("refusing file sink %q: cannot write .json state files inside data directory", sinkPath)
		}
	}
	return nil
}

func (w *sinkWorker) deliverFile(batch [][]byte) error {
	if err := config.ValidateSafeFileSinkPath(w.cfg.Path); err != nil {
		return err
	}
	if err := validateFileSinkAgainstDataDir(w.cfg.Path, w.dataDir); err != nil {
		return err
	}
	if info, err := os.Lstat(w.cfg.Path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return fmt.Errorf("refusing non-regular or symlink file sink %q", w.cfg.Path)
	}
	if err := os.MkdirAll(filepath.Dir(w.cfg.Path), 0o750); err != nil {
		return err
	}
	if err := config.ValidateSafeFileSinkPath(w.cfg.Path); err != nil {
		return err
	}
	if err := validateFileSinkAgainstDataDir(w.cfg.Path, w.dataDir); err != nil {
		return err
	}
	f, err := openFileNoFollow(w.cfg.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular file sink %q", w.cfg.Path)
	}
	var buf bytes.Buffer
	for _, it := range batch {
		buf.Write(it)
		buf.WriteByte('\n')
	}
	_, err = f.Write(buf.Bytes())
	return err
}

func (w *sinkWorker) deliverSyslog(ctx context.Context, batch [][]byte) error {
	network, addr, ok := strings.Cut(w.cfg.Endpoint, "://")
	if !ok || addr == "" {
		return fmt.Errorf("invalid syslog endpoint %q", w.cfg.Endpoint)
	}
	netLower := strings.ToLower(network)

	w.connMu.Lock()
	defer w.connMu.Unlock()

	ensureConn := func() (net.Conn, error) {
		if w.sysConn != nil {
			return w.sysConn, nil
		}
		dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
		safeDial := ssrfSafeDialContext(dialer, "SIEM syslog")
		var c net.Conn
		var err error
		switch netLower {
		case "tls":
			srvName := w.cfg.TLS.ServerName
			if srvName == "" {
				if h, _, err := net.SplitHostPort(addr); err == nil {
					srvName = h
				}
			}
			tc, err := tlsutil.ClientTLSConfig(w.cfg.TLS.CAFile, w.cfg.TLS.ClientCert, w.cfg.TLS.ClientKey, srvName, w.cfg.TLS.InsecureSkipVerify)
			if err != nil {
				return nil, err
			}
			rawConn, err := safeDial(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(rawConn, tc)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			c = tlsConn
		case "tcp", "udp":
			c, err = safeDial(ctx, netLower, addr)
		default:
			return nil, fmt.Errorf("unsupported syslog transport %q", network)
		}
		if err != nil {
			return nil, err
		}
		w.sysConn = c
		return c, nil
	}

	writeAll := func(c net.Conn) error {
		deadline := time.Now().Add(5 * time.Second)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		_ = c.SetWriteDeadline(deadline)
		for _, item := range batch {
			var wire []byte
			switch netLower {
			case "tls":
				// RFC 5425 octet-counted framing
				wire = []byte(fmt.Sprintf("%d %s", len(item), string(item)))
			case "tcp":
				wire = append(append([]byte(nil), item...), '\n')
			default:
				wire = item
			}
			if _, err := c.Write(wire); err != nil {
				return err
			}
		}
		return nil
	}

	c, err := ensureConn()
	if err != nil {
		return err
	}
	if err := writeAll(c); err != nil {
		// Stale pooled TCP/TLS connection: close and retry once on a fresh dial.
		_ = c.Close()
		w.sysConn = nil
		c2, err2 := ensureConn()
		if err2 != nil {
			return err
		}
		if err2 := writeAll(c2); err2 != nil {
			_ = c2.Close()
			w.sysConn = nil
			return err2
		}
	}
	return nil
}

func (w *sinkWorker) deliverHTTP(ctx context.Context, batch [][]byte, mode string) error {
	var body []byte
	ct := "application/json"
	switch mode {
	case "single":
		body = batch[0]
	case "splunk", "ndjson":
		var buf bytes.Buffer
		for _, it := range batch {
			buf.Write(it)
			buf.WriteByte('\n')
		}
		body = buf.Bytes()
		if mode == "ndjson" {
			ct = "application/x-ndjson"
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ct)
	for k, v := range w.cfg.Headers {
		req.Header.Set(k, v)
	}
	if w.token != "" {
		switch {
		case w.cfg.AuthHeader != "":
			req.Header.Set(w.cfg.AuthHeader, w.token)
		case w.cfg.Type == "splunk_hec":
			req.Header.Set("Authorization", "Splunk "+w.token)
		default:
			req.Header.Set("Authorization", "Bearer "+w.token)
		}
	}
	if w.secret != "" {
		mac := hmac.New(sha256.New, []byte(w.secret))
		mac.Write(body)
		req.Header.Set("X-Mazetrix-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}

	resp, err := w.httpCl.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
		return fmt.Errorf("%w: HTTP %s", errNonRetryable, resp.Status)
	}
	return fmt.Errorf("receiver HTTP %s", resp.Status)
}

func (w *sinkWorker) status() SinkStatus {
	spoolBytes, dlqCount, dropped := w.spool.Stats()
	w.mu.Lock()
	defer w.mu.Unlock()
	state := "idle"
	if !w.enabled {
		state = "disabled"
	} else if w.degraded {
		state = "degraded"
	} else if spoolBytes > 0 {
		state = "spooling"
	} else if w.sent > 0 {
		state = "online"
	}
	return SinkStatus{
		ID:          w.cfg.ID,
		Type:        w.cfg.Type,
		Endpoint:    w.cfg.Endpoint,
		Path:        w.cfg.Path,
		Format:      w.cfg.Format,
		Streams:     append([]string(nil), w.cfg.Streams...),
		MinSeverity: w.cfg.MinSeverity,
		Rings:       append([]int(nil), w.cfg.Rings...),
		Index:       w.cfg.Index,
		Sourcetype:  w.cfg.Sourcetype,
		AuthHeader:  w.cfg.AuthHeader,
		HasToken:    w.token != "",
		HasSecret:   w.secret != "",
		InsecureTLS: w.cfg.TLS.InsecureSkipVerify,
		Enabled:     w.enabled,
		State:       state,
		Sent:        w.sent,
		Failed:      w.failed,
		SpoolBytes:  spoolBytes,
		DLQCount:    dlqCount,
		DroppedOld:  dropped,
		LastSent:    w.lastSent,
		LastError:   w.lastError,
	}
}

func (w *sinkWorker) close() {
	w.connMu.Lock()
	if w.sysConn != nil {
		_ = w.sysConn.Close()
		w.sysConn = nil
	}
	w.connMu.Unlock()
	w.spool.Close()
}
