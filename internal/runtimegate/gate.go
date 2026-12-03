// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package runtimegate decouples core inspection, gateway, sidecar, SIEM, and
// control packages from commercial extensions, egress gate, and
// ring-3 bait packages so Mazetrix Community Edition builds without any
// licensing or enterprise code on disk.
package runtimegate

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
)

// Gate abstracts entitlement and edition checks on request hot paths.
type Gate interface {
	IsSiteActive() bool
	IsDeceptionActive() bool
	IsPersonalEdition() bool
	IsDomainAllowed(host string) bool
	CheckFeature(feature string) bool
	EffectiveMaxSIEMSinks() int
	MaxSites() int
	MaxSensors() int
}

// BeaconRegistry abstracts Ring-3 honeytoken bait placement lookup.
type BeaconRegistry interface {
	LabelByID(id string) (string, bool)
}

// AllowAllGate is the default zero-cost Community Edition gate (always active, 0 ns).
type AllowAllGate struct{}

func (AllowAllGate) IsSiteActive() bool                 { return true }
func (AllowAllGate) IsDeceptionActive() bool            { return true }
func (AllowAllGate) IsPersonalEdition() bool            { return false }
func (AllowAllGate) IsDomainAllowed(host string) bool   { return true }
func (AllowAllGate) CheckFeature(feature string) bool   { return true }
func (AllowAllGate) EffectiveMaxSIEMSinks() int         { return 0 }
func (AllowAllGate) MaxSites() int                      { return 0 }
func (AllowAllGate) MaxSensors() int                    { return 0 }

// StaticGate evaluates a non-nil Gate, falling back to AllowAllGate when nil.
func StaticGate(g Gate) Gate {
	if g == nil {
		return AllowAllGate{}
	}
	return g
}

// DialFunc matches net.Dialer.DialContext.
type DialFunc = func(ctx context.Context, network, address string) (net.Conn, error)

// HostPortChecker matches netgate.CheckAddr.
type HostPortChecker interface {
	CheckAddr(addr string) error
}

type netHooks struct {
	wrapDial         func(DialFunc) DialFunc
	checkAddr        func(string) error
	isAirGapActive   func() bool
	recordBlockedDNS func()
}

var (
	activeNetHooks  atomic.Pointer[netHooks]
	blockedDNSHook  atomic.Pointer[func()]
)

// RegisterBlockedDNSHook registers a counter callback invoked when air-gap mode suppresses DNS resolution.
func RegisterBlockedDNSHook(fn func()) {
	if fn == nil {
		return
	}
	blockedDNSHook.Store(&fn)
}

// RecordBlockedDNS notifies the registered Enterprise air-gap counter of a suppressed DNS attempt.
func RecordBlockedDNS() {
	if p := blockedDNSHook.Load(); p != nil && *p != nil {
		(*p)()
	}
}

// RegisterNetHooks installs process-wide egress / air-gap enforcement hooks
// (registered by optional egress gate extensions).
func RegisterNetHooks(
	wrapDial func(DialFunc) DialFunc,
	checkAddr func(string) error,
	isAirGapActive func() bool,
) {
	activeNetHooks.Store(&netHooks{
		wrapDial:       wrapDial,
		checkAddr:      checkAddr,
		isAirGapActive: isAirGapActive,
	})
}

// IsAirGapActive reports whether strict sovereign air-gap mode is active.
func IsAirGapActive() bool {
	if h := activeNetHooks.Load(); h != nil && h.isAirGapActive != nil {
		return h.isAirGapActive()
	}
	return false
}

// CheckAddr enforces air-gap destination validation when active.
func CheckAddr(addr string) error {
	if h := activeNetHooks.Load(); h != nil && h.checkAddr != nil {
		return h.checkAddr(addr)
	}
	return nil
}

// WrapDialContext wraps an outbound dialer with the registered netgate hook if present.
func WrapDialContext(inner DialFunc) DialFunc {
	if h := activeNetHooks.Load(); h != nil && h.wrapDial != nil {
		return h.wrapDial(inner)
	}
	return inner
}

// HostOf strips an optional :port suffix from host headers.
func HostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return h
	}
	return raw
}
