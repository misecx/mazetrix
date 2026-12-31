// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package siem

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

// StorageStats summarizes disk consumption across Hot (active JSONL), Warm (compressed .jsonl.gz),
// and Cold archive tiers for Command Console observability and Prometheus metrics.
type StorageStats struct {
	Dir             string `json:"dir"`
	HotBytes        int64  `json:"hot_bytes"`
	WarmBytes       int64  `json:"warm_bytes"`
	SpoolBytes      int64  `json:"spool_bytes"`
	TotalBytes      int64  `json:"total_bytes"`
	MaxDiskBytes    int64  `json:"max_disk_bytes"`
	UsagePct        int    `json:"usage_pct"`
	HotFiles        int    `json:"hot_files"`
	WarmFiles       int    `json:"warm_files"`
	RetainDays      int    `json:"retain_days"`
	CompressGzip    bool   `json:"compress_gzip"`
	ArchiveDir      string `json:"archive_dir,omitempty"`
	S3Enabled       bool   `json:"s3_enabled"`
	HighWatermark   bool   `json:"high_watermark"`
	EvictedFiles    int64  `json:"evicted_files"`
	CompressedFiles int64  `json:"compressed_files"`
}

const coalesceBurstLimit = 8

type logCoalesceSlot struct {
	keyHash    uint64
	epochSec   int64
	count      uint32
	suppressed uint32
}

type streamWriter struct {
	name string
	file *os.File
	buf  *bufio.Writer
	size int64
	day  string // YYYY-MM-DD UTC
}

// LogStore manages 3-tier structured JSONL logs (alerts.jsonl, events.jsonl, audit.jsonl, health.jsonl):
//   - Hot tier: active single-line JSONL ready for Wazuh Agent <localfile> JSON & Filebeat.
//   - Warm tier: automatic gzip compression (.jsonl.gz) + .sha256 integrity manifest + Disk Quota Guard.
//   - Cold tier: optional ArchiveDir copy, pure-Go S3/MinIO Object Lock upload, and offline tar.gz export.
type LogStore struct {
	cfg            config.LocalLogs
	dir            string
	s3             S3Config
	now            func() time.Time
	customClock    bool
	mu             sync.Mutex
	streams        map[string]*streamWriter
	coalesce       [256]logCoalesceSlot
	coalescedTotal int64
	evicted        int64
	gzipped        int64
	closed         bool
}

// OpenLogStore initializes the 3-tier local log directory (under dataDir/logs if cfg.Dir is empty).
func OpenLogStore(dataDir string, cfg config.LocalLogs) (*LogStore, error) {
	dir := cfg.Dir
	if dir == "" && dataDir != "" {
		dir = filepath.Join(dataDir, "logs")
	}
	if cfg.MaxFileMB <= 0 {
		cfg.MaxFileMB = 100
	}
	if cfg.MaxDiskGB <= 0 {
		cfg.MaxDiskGB = 50
	}
	if cfg.RetainDays <= 0 {
		cfg.RetainDays = 90
	}
	s3c := S3Config{
		Endpoint:   cfg.S3Endpoint,
		Bucket:     cfg.S3Bucket,
		Region:     cfg.S3Region,
		Prefix:     cfg.S3Prefix,
		ObjectLock: cfg.S3ObjectLock,
		RetainDays: cfg.RetainDays,
	}
	if cfg.S3AccessKeyEnv != "" {
		s3c.AccessKey = os.Getenv(cfg.S3AccessKeyEnv)
	}
	if cfg.S3SecretKeyEnv != "" {
		s3c.SecretKey = os.Getenv(cfg.S3SecretKeyEnv)
	}
	ls := &LogStore{
		cfg:     cfg,
		dir:     dir,
		s3:      s3c,
		now:     time.Now,
		streams: map[string]*streamWriter{},
	}
	if dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("siem logstore mkdir %s: %w", dir, err)
		}
		if cfg.ArchiveDir != "" {
			if err := os.MkdirAll(cfg.ArchiveDir, 0o750); err != nil {
				return nil, fmt.Errorf("siem archive_dir mkdir %s: %w", cfg.ArchiveDir, err)
			}
		}
	}
	return ls, nil
}

// SetClock overrides time source (unit tests).
func (ls *LogStore) SetClock(fn func() time.Time) {
	ls.mu.Lock()
	ls.now = fn
	ls.customClock = fn != nil
	ls.mu.Unlock()
}

// SetS3Config overrides S3 uploader settings (unit tests).
func (ls *LogStore) SetS3Config(s3 S3Config) {
	ls.mu.Lock()
	ls.s3 = s3
	ls.mu.Unlock()
}

// Dir returns the active Hot/Warm log directory.
func (ls *LogStore) Dir() string { return ls.dir }

// CoalescedCount returns total bursty duplicate records suppressed by the AB-4.4 1-second coalescer.
func (ls *LogStore) CoalescedCount() int64 {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	return ls.coalescedTotal
}

func coalesceSignalKey(rec Record) string {
	if s := strings.TrimSpace(rec.AlertKind); s != "" {
		return s
	}
	if s := strings.TrimSpace(rec.ExploitClass); s != "" {
		return s
	}
	if rec.AIAttribution != nil && len(rec.AIAttribution.SignalsFired) > 0 {
		return strings.TrimSpace(rec.AIAttribution.SignalsFired[0])
	}
	return ""
}

func coalesceKeyHash64(stream, ip, sig string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for i := 0; i < len(stream); i++ {
		h ^= uint64(stream[i])
		h *= prime64
	}
	h ^= '|'
	h *= prime64
	for i := 0; i < len(ip); i++ {
		h ^= uint64(ip[i])
		h *= prime64
	}
	h ^= '|'
	h *= prime64
	for i := 0; i < len(sig); i++ {
		h ^= uint64(sig[i])
		h *= prime64
	}
	if h == 0 {
		return 1
	}
	return h
}

// Append appends one normalized canonical Record to logs/<stream>.jsonl, applying the AB-4.4
// bounded [256]-slot 1-second (IP, Signal) disk-flood coalescer.
func (ls *LogStore) Append(rec Record) error {
	return ls.Write(rec)
}

// Write appends one normalized canonical Record to logs/<stream>.jsonl as single-line UTF-8 JSON.
func (ls *LogStore) Write(rec Record) error {
	if ls.dir == "" {
		return nil
	}
	rawStream := rec.Stream
	if rawStream == "" {
		rawStream = "alerts"
	}
	stream := validStreamName(rawStream)
	ip := strings.TrimSpace(rec.SrcIP)
	sig := coalesceSignalKey(rec)

	ls.mu.Lock()
	defer ls.mu.Unlock()
	if ls.closed {
		return nil
	}

	now := ls.now().UTC()
	epochSec := now.Unix()
	if !ls.customClock && !rec.Timestamp.IsZero() {
		epochSec = rec.Timestamp.UTC().Unix()
	}

	// AB-4.4 Disk-Flood Coalescer: allow first 8 identical (IP, Signal) events per 1s epoch immediately,
	// coalesce excess bursty duplicates within the same second, and annotate [+N coalesced] on next second's event.
	if stream != "audit" && stream != "health" && ip != "" && sig != "" {
		kh := coalesceKeyHash64(stream, ip, sig)
		slot := &ls.coalesce[kh&0xFF]
		var suppressed uint32
		if slot.keyHash == kh {
			if slot.epochSec == epochSec {
				if slot.count >= coalesceBurstLimit {
					slot.suppressed++
					ls.coalescedTotal++
					return nil
				}
				slot.count++
			} else {
				suppressed = slot.suppressed
				slot.epochSec = epochSec
				slot.count = 1
				slot.suppressed = 0
			}
		} else if slot.keyHash == 0 || (slot.epochSec != epochSec && slot.suppressed == 0) || (epochSec > slot.epochSec && epochSec-slot.epochSec > 60) {
			*slot = logCoalesceSlot{
				keyHash:  kh,
				epochSec: epochSec,
				count:    1,
			}
		}
		if suppressed > 0 {
			note := fmt.Sprintf("[+%d coalesced]", suppressed)
			if rec.Detail == "" {
				rec.Detail = note
			} else {
				rec.Detail = rec.Detail + " " + note
			}
			if rec.Message != "" {
				rec.Message = rec.Message + " " + note
			}
		}
	}

	rec = rec.Normalize()
	stream = validStreamName(rec.Stream)
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	today := now.Format("2006-01-02")
	sw, err := ls.ensureStreamLocked(stream, today)
	if err != nil {
		return err
	}

	maxBytes := int64(ls.cfg.MaxFileMB) << 20
	needRotate := (ls.cfg.RotateDaily && sw.day != today) || (maxBytes > 0 && sw.size+int64(len(line)) > maxBytes && sw.size > 0)
	if needRotate {
		if err := ls.rotateLocked(sw, now); err != nil {
			return err
		}
		sw, err = ls.ensureStreamLocked(stream, today)
		if err != nil {
			return err
		}
	}

	n, err := sw.buf.Write(line)
	if err != nil {
		return err
	}
	sw.size += int64(n)
	// Flush alerts & audit immediately so Wazuh Agent / Filebeat tail them in <100ms.
	if stream == "alerts" || stream == "audit" {
		_ = sw.buf.Flush()
	}
	return nil
}

func validStreamName(s string) string {
	switch s {
	case "alerts", "events", "audit", "health":
		return s
	default:
		return "events"
	}
}

func (ls *LogStore) ensureStreamLocked(stream, today string) (*streamWriter, error) {
	if sw, ok := ls.streams[stream]; ok && sw.file != nil {
		return sw, nil
	}
	p := filepath.Join(ls.dir, stream+".jsonl")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	var sz int64
	if info, err := f.Stat(); err == nil {
		sz = info.Size()
	}
	sw := &streamWriter{
		name: stream,
		file: f,
		buf:  bufio.NewWriterSize(f, 32<<10),
		size: sz,
		day:  today,
	}
	ls.streams[stream] = sw
	return sw, nil
}

func (ls *LogStore) rotateLocked(sw *streamWriter, now time.Time) error {
	if sw.buf != nil {
		_ = sw.buf.Flush()
	}
	if sw.file != nil {
		_ = sw.file.Close()
	}
	delete(ls.streams, sw.name)

	src := filepath.Join(ls.dir, sw.name+".jsonl")
	ts := now.Format("20060102-150405.000")
	rotated := filepath.Join(ls.dir, fmt.Sprintf("%s-%s.jsonl", sw.name, ts))
	if err := os.Rename(src, rotated); err != nil {
		return err
	}

	finalPath := rotated
	if ls.cfg.CompressGzip {
		gzPath := rotated + ".gz"
		if err := compressFileGzip(rotated, gzPath); err == nil {
			_ = os.Remove(rotated)
			finalPath = gzPath
			ls.gzipped++
		}
	}
	// Write per-archive SHA-256 integrity manifest (Law 116/2025/QH15 chain of custody).
	if digest, err := fileSHA256(finalPath); err == nil {
		manifestLine := fmt.Sprintf("%s  %s\n", digest, filepath.Base(finalPath))
		_ = os.WriteFile(finalPath+".sha256", []byte(manifestLine), 0o640)
	}
	// Trigger cold-tier sync asynchronously if archive_dir or S3 is configured.
	if ls.cfg.ArchiveDir != "" || ls.s3.Enabled() {
		go ls.syncColdArchive(finalPath)
	}
	return nil
}

func (ls *LogStore) syncColdArchive(path string) {
	base := filepath.Base(path)
	if ls.cfg.ArchiveDir != "" {
		_ = copyFile(path, filepath.Join(ls.cfg.ArchiveDir, base))
		if _, err := os.Stat(path + ".sha256"); err == nil {
			_ = copyFile(path+".sha256", filepath.Join(ls.cfg.ArchiveDir, base+".sha256"))
		}
	}
	if ls.s3.Enabled() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if raw, err := os.ReadFile(path); err == nil {
			ct := "application/x-ndjson"
			if strings.HasSuffix(base, ".gz") {
				ct = "application/gzip"
			}
			_ = ls.s3.PutObject(ctx, base, ct, raw)
		}
		if rawSum, err := os.ReadFile(path + ".sha256"); err == nil {
			_ = ls.s3.PutObject(ctx, base+".sha256", "text/plain; charset=utf-8", rawSum)
		}
	}
}

// Flush flushes all open JSONL writers to disk.
func (ls *LogStore) Flush() {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	for _, sw := range ls.streams {
		if sw.buf != nil {
			_ = sw.buf.Flush()
		}
	}
}

// Maintain runs retention pruning (Law 91/2025/QH15) and the Disk Quota Circuit Breaker
// (evicting oldest compressed events first while preserving alerts & audit logs).
func (ls *LogStore) Maintain() (pruned int, evicted int) {
	if ls.dir == "" {
		return 0, 0
	}
	ls.Flush()
	ls.mu.Lock()
	now := ls.now().UTC()
	retainDays := ls.cfg.RetainDays
	maxBytes := int64(ls.cfg.MaxDiskGB) << 30
	ls.mu.Unlock()

	cutoff := now.Add(-time.Duration(retainDays) * 24 * time.Hour)
	entries, err := os.ReadDir(ls.dir)
	if err != nil {
		return 0, 0
	}

	type archiveFile struct {
		path    string
		name    string
		size    int64
		modTime time.Time
		prio    int // 0 = events/health (evict first), 1 = alerts, 2 = audit (preserve longest)
	}
	var warm []archiveFile
	var totalBytes int64

	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		info, err := e.Info()
		if err != nil {
			continue
		}
		full := filepath.Join(ls.dir, name)
		isRotated := strings.Contains(name, "-") && (strings.HasSuffix(name, ".jsonl") || strings.HasSuffix(name, ".jsonl.gz"))
		if isRotated && info.ModTime().Before(cutoff) {
			if os.Remove(full) == nil {
				_ = os.Remove(full + ".sha256")
				pruned++
			}
			continue
		}
		totalBytes += info.Size()
		if isRotated {
			prio := 0
			if strings.HasPrefix(name, "alerts-") {
				prio = 1
			} else if strings.HasPrefix(name, "audit-") {
				prio = 2
			}
			warm = append(warm, archiveFile{path: full, name: name, size: info.Size(), modTime: info.ModTime(), prio: prio})
		}
	}

	// Disk Quota Circuit Breaker: if usage >= 95% of MaxDiskGB, evict lowest-priority oldest warm files first
	// until below 85% watermark.
	if maxBytes > 0 && totalBytes >= (maxBytes*95)/100 {
		sort.Slice(warm, func(i, j int) bool {
			if warm[i].prio != warm[j].prio {
				return warm[i].prio < warm[j].prio
			}
			return warm[i].modTime.Before(warm[j].modTime)
		})
		target := (maxBytes * 85) / 100
		for _, f := range warm {
			if totalBytes <= target {
				break
			}
			if os.Remove(f.path) == nil {
				_ = os.Remove(f.path + ".sha256")
				totalBytes -= f.size
				evicted++
			}
		}
		if evicted > 0 {
			ls.mu.Lock()
			ls.evicted += int64(evicted)
			ls.mu.Unlock()
		}
	}
	return pruned, evicted
}

// Stats returns live disk usage across Hot and Warm tiers.
func (ls *LogStore) Stats(spoolBytes int64) StorageStats {
	ls.mu.Lock()
	st := StorageStats{
		Dir:             ls.dir,
		SpoolBytes:      spoolBytes,
		MaxDiskBytes:    int64(ls.cfg.MaxDiskGB) << 30,
		RetainDays:      ls.cfg.RetainDays,
		CompressGzip:    ls.cfg.CompressGzip,
		ArchiveDir:      ls.cfg.ArchiveDir,
		S3Enabled:       ls.s3.Enabled(),
		EvictedFiles:    ls.evicted,
		CompressedFiles: ls.gzipped,
	}
	ls.mu.Unlock()

	if ls.dir != "" {
		if entries, err := os.ReadDir(ls.dir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				info, err := e.Info()
				if err != nil {
					continue
				}
				name := e.Name()
				if strings.HasSuffix(name, ".jsonl") && !strings.Contains(name, "-") {
					st.HotBytes += info.Size()
					st.HotFiles++
				} else if strings.HasSuffix(name, ".jsonl.gz") || (strings.HasSuffix(name, ".jsonl") && strings.Contains(name, "-")) {
					st.WarmBytes += info.Size()
					st.WarmFiles++
				}
			}
		}
	}
	st.TotalBytes = st.HotBytes + st.WarmBytes + st.SpoolBytes
	if st.MaxDiskBytes > 0 {
		pct := int((st.TotalBytes * 100) / st.MaxDiskBytes)
		if pct > 100 {
			pct = 100
		}
		st.UsagePct = pct
		st.HighWatermark = pct >= 80
	}
	return st
}

// Query streams matching Records for stream ("alerts"|"events"|"audit"|"health"|"all")
// within [since, until] across both Warm (.jsonl.gz) and Hot (.jsonl) files.
func (ls *LogStore) Query(stream string, since, until time.Time, limit int) ([]Record, error) {
	if ls.dir == "" {
		return nil, nil
	}
	ls.Flush()
	if limit <= 0 || limit > 50000 {
		limit = 5000
	}
	entries, err := os.ReadDir(ls.dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".jsonl") && !strings.HasSuffix(name, ".jsonl.gz") {
			continue
		}
		if stream != "" && stream != "all" {
			if name != stream+".jsonl" && !strings.HasPrefix(name, stream+"-") {
				continue
			}
		}
		files = append(files, filepath.Join(ls.dir, name))
	}
	sort.Strings(files)

	out := make([]Record, 0, min(limit, 256))
	for _, fp := range files {
		if len(out) >= limit {
			break
		}
		recs, err := readRecordsFile(fp, since, until, limit-len(out))
		if err != nil {
			continue
		}
		out = append(out, recs...)
	}
	return out, nil
}

// ExportArchiveTarGz packages rotated and active logs matching [since, until] together with
// a freshly computed SHA256SUMS manifest into a portable forensic tar.gz archive (air-gapped cold tier).
func (ls *LogStore) ExportArchiveTarGz(since, until time.Time, w io.Writer) (int, error) {
	if ls.dir == "" {
		return 0, fmt.Errorf("siem logstore: data_dir not configured")
	}
	ls.Flush()
	entries, err := os.ReadDir(ls.dir)
	if err != nil {
		return 0, err
	}

	gzw := gzip.NewWriter(w)
	defer gzw.Close()
	tw := tar.NewWriter(gzw)
	defer tw.Close()

	var manifest strings.Builder
	count := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".jsonl") && !strings.HasSuffix(name, ".jsonl.gz") && !strings.HasSuffix(name, ".sha256") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if !since.IsZero() && info.ModTime().Before(since) {
			continue
		}
		if !until.IsZero() && info.ModTime().After(until) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(ls.dir, name))
		if err != nil {
			continue
		}
		hdr := &tar.Header{
			Name:    "logs/" + name,
			Mode:    0o640,
			Size:    int64(len(raw)),
			ModTime: info.ModTime().UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return count, err
		}
		if _, err := tw.Write(raw); err != nil {
			return count, err
		}
		sum := sha256.Sum256(raw)
		fmt.Fprintf(&manifest, "%s  logs/%s\n", hex.EncodeToString(sum[:]), name)
		count++
	}
	mBytes := []byte(manifest.String())
	if err := tw.WriteHeader(&tar.Header{
		Name:    "SHA256SUMS",
		Mode:    0o640,
		Size:    int64(len(mBytes)),
		ModTime: time.Now().UTC(),
	}); err != nil {
		return count, err
	}
	_, err = tw.Write(mBytes)
	return count, err
}

// Close flushes and closes all stream writers cleanly.
func (ls *LogStore) Close() {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	ls.closed = true
	for k, sw := range ls.streams {
		if sw.buf != nil {
			_ = sw.buf.Flush()
		}
		if sw.file != nil {
			_ = sw.file.Close()
		}
		delete(ls.streams, k)
	}
}

func readRecordsFile(path string, since, until time.Time, max int) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		r = gz
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 2<<20)
	var out []Record
	for sc.Scan() && len(out) < max {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec Record
		if json.Unmarshal([]byte(line), &rec) != nil {
			continue
		}
		if !since.IsZero() && rec.Timestamp.Before(since) {
			continue
		}
		if !until.IsZero() && rec.Timestamp.After(until) {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

func compressFileGzip(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	gw, _ := gzip.NewWriterLevel(out, gzip.BestSpeed)
	if _, err := io.Copy(gw, in); err != nil {
		gw.Close()
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := gw.Close(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
