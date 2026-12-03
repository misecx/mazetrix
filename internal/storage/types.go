// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/misecx/mazetrix/internal/core"
)

const (
	// GenesisHash is the initial PrevHash of a fresh tamper-evident audit chain.
	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	// ErrNotFound is returned when a referenced alert ID does not exist.
	ErrNotFound = errors.New("storage: record not found")
	// ErrInvalidStatus is returned for unsupported alert triage states.
	ErrInvalidStatus = errors.New("storage: status must be open, ack, false_positive or escalated")
)

// StoredAlert is a persisted Hub alert with SOC responder triage state.
type StoredAlert struct {
	ID        string    `json:"id"`
	Time      time.Time `json:"time"`
	Severity  string    `json:"severity"`
	Ring      int       `json:"ring"`
	Sensor    string    `json:"sensor"`
	Kind      string    `json:"kind"`
	IP        string    `json:"ip"`
	Session   string    `json:"session,omitempty"`
	Account   string    `json:"account,omitempty"`
	Detail    string    `json:"detail"`
	Placement string    `json:"placement,omitempty"`
	Text      string    `json:"text"`
	Status    string    `json:"status"` // open | ack | false_positive | escalated
	Notes     string    `json:"notes,omitempty"`
	UpdatedBy string    `json:"updated_by,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

// StoredEvent is a persisted Hub wire event.
type StoredEvent struct {
	core.Event
	Sensor string `json:"sensor"`
	Ring   int    `json:"ring"`
}

// AuditEntry is one link in the append-only SHA-256 hash-chained Admin Audit Log.
type AuditEntry struct {
	Seq      int64     `json:"seq"`
	Time     time.Time `json:"time"`
	Actor    string    `json:"actor"`
	Role     string    `json:"role"`
	Action   string    `json:"action"`
	Target   string    `json:"target"`
	Detail   string    `json:"detail"`
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

// ComputeAuditHash computes SHA256(PrevHash|Time|Actor|Role|Action|Target|Detail).
func ComputeAuditHash(e AuditEntry) string {
	ts := e.Time.UTC().Format(time.RFC3339Nano)
	raw := e.PrevHash + "|" + ts + "|" + e.Actor + "|" + e.Role + "|" + e.Action + "|" + e.Target + "|" + e.Detail
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// VerifyAuditEntries checks that entries form an unbroken hash chain starting from anchor.
// Returns (true, -1) if valid, or (false, index) at the first tampered entry.
func VerifyAuditEntries(anchor string, entries []AuditEntry) (bool, int) {
	if anchor == "" {
		anchor = GenesisHash
	}
	prev := anchor
	for i, e := range entries {
		if e.PrevHash != prev {
			return false, i
		}
		if ComputeAuditHash(e) != e.Hash {
			return false, i
		}
		prev = e.Hash
	}
	return true, -1
}

// ValidAlertStatus reports whether status is a supported SOC triage value.
func ValidAlertStatus(status string) bool {
	switch status {
	case "open", "ack", "false_positive", "escalated":
		return true
	}
	return false
}
