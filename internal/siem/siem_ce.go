// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package siem

import (
	"context"
	"net/http"
	"sync"
)

// S3Config is an Enterprise Edition cold-tier WORM archiver; in Community Edition it is disabled.
type S3Config struct {
	Endpoint   string
	Bucket     string
	Region     string
	Prefix     string
	AccessKey  string
	SecretKey  string
	ObjectLock bool
	RetainDays int
	HTTPClient *http.Client
}

// Enabled always returns false in Community Edition.
func (S3Config) Enabled() bool { return false }

// PutObject is an Enterprise Edition S3 WORM upload feature; in Community Edition it is a no-op.
func (S3Config) PutObject(context.Context, string, string, []byte) error { return nil }

// DiskSpool in Community Edition provides a bounded in-memory ring queue for SIEM sinks.
// Persistent disk WAL spooling and DLQ replay are Enterprise Edition features.
type DiskSpool struct {
	mu       sync.Mutex
	maxBytes int64
	curBytes int64
	seq      int64
	items    [][]byte
	dropped  int64
}

// OpenDiskSpool initializes a bounded in-memory spool queue in Community Edition.
func OpenDiskSpool(_ string, maxMB int) (*DiskSpool, error) {
	if maxMB <= 0 {
		maxMB = 16
	}
	return &DiskSpool{maxBytes: int64(maxMB) << 20}, nil
}

func (s *DiskSpool) Enqueue(payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sz := int64(len(payload))
	for s.curBytes+sz > s.maxBytes && len(s.items) > 0 {
		s.curBytes -= int64(len(s.items[0]))
		s.items = s.items[1:]
		s.dropped++
	}
	cp := append([]byte(nil), payload...)
	s.items = append(s.items, cp)
	s.curBytes += sz
	return nil
}

func (s *DiskSpool) PeekBatch(maxCount int) ([][]byte, int64, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.items) == 0 {
		return nil, s.seq, 0, nil
	}
	n := len(s.items)
	if maxCount > 0 && n > maxCount {
		n = maxCount
	}
	out := make([][]byte, n)
	copy(out, s.items[:n])
	return out, s.seq + int64(n), int64(n), nil
}

func (s *DiskSpool) Commit(_ int64, consumed int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := int(consumed)
	if n <= 0 {
		return nil
	}
	if n > len(s.items) {
		n = len(s.items)
	}
	for i := 0; i < n; i++ {
		s.curBytes -= int64(len(s.items[i]))
	}
	s.items = s.items[n:]
	s.seq += int64(n)
	return nil
}

func (s *DiskSpool) WriteDLQ([]byte, string) error { return nil }
func (s *DiskSpool) ReplayDLQ() (int, error)       { return 0, nil }

func (s *DiskSpool) Stats() (pendingBytes int64, dlqCount int64, dropped int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.curBytes, 0, s.dropped
}

func (s *DiskSpool) Close() {}
