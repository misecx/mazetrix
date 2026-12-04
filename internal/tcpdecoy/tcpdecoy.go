// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package tcpdecoy holds the non HTTP bait: an SSH port that never finishes
// its greeting, a fake device console that accepts any login and opens onto
// an endless fake internal network, and small fake FTP, MySQL, Redis and
// SMTP servers. Every decoy only ever answers on the connection it was
// given: none of them connects out, relays mail or runs a command.
package tcpdecoy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/runtimegate"
	"github.com/misecx/mazetrix/internal/token"
)

const maxLineBytes = 4096

var errLineTooLong = errors.New("line exceeds maximum length")

// readLineBounded reads a single '\n'-terminated line up to max bytes without
// allocating unbounded memory when a peer streams data without newlines.
func readLineBounded(r *bufio.Reader, max int) (string, error) {
	if max <= 0 {
		max = maxLineBytes
	}
	var out []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(out)+len(frag) > max {
			return "", errLineTooLong
		}
		out = append(out, frag...)
		if err == nil {
			return string(out), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if len(out) > 0 && errors.Is(err, io.EOF) {
			return string(out), nil
		}
		return "", err
	}
}

// ListenerStatus records the actual runtime bind state of one Ring-2 decoy listener.
type ListenerStatus struct {
	Type      string `json:"type"`
	Label     string `json:"label,omitempty"`
	Listen    string `json:"listen"`
	Listening bool   `json:"listening"`
	Error     string `json:"error,omitempty"`
}

type Decoys struct {
	cfg           *config.Config
	store         *core.Store
	tok           *token.Maker
	maze          *maze.Maze
	gate          runtimegate.Gate
	conns         atomic.Int64 // aggregate open connections across all listeners
	mysqlConnID   atomic.Uint32
	redisClientID atomic.Uint64
	allow         []*net.IPNet
	lnMu          sync.RWMutex
	listeners     []ListenerStatus

	// SSHInterval is the pause between banner lines; ShellDelay slows every
	// line of console output; ReplyDelay slows every answer of the protocol
	// decoys and AuthDelay every refused sign-in; HopDelay is how long the
	// console takes to "reach" the next fake host; SentinelHold is how long
	// a sentinel port keeps a silent connection; DumpLimit bounds synthetic
	// FTP SQL/gzip dump sizes. Tests shorten them.
	SSHInterval  time.Duration
	ShellDelay   time.Duration
	ReplyDelay   time.Duration
	AuthDelay    time.Duration
	HopDelay     time.Duration
	SentinelHold time.Duration
	MaxSession   time.Duration
	DumpLimit    int
}

func New(cfg *config.Config, store *core.Store, tok *token.Maker, mz *maze.Maze) *Decoys {
	d := &Decoys{cfg: cfg, store: store, tok: tok, maze: mz,
		SSHInterval: 10 * time.Second, ShellDelay: 350 * time.Millisecond,
		ReplyDelay: 400 * time.Millisecond, AuthDelay: 2500 * time.Millisecond,
		HopDelay:     time.Duration(cfg.Internal.LateralHoldSec) * time.Second,
		SentinelHold: 45 * time.Second, MaxSession: 20 * time.Minute,
		DumpLimit: 64 << 20}
	d.mysqlConnID.Store(1000 + uint32(rand.IntN(4000)))
	d.redisClientID.Store(10 + uint64(rand.IntN(500)))
	for _, c := range cfg.AllowCIDRs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			d.allow = append(d.allow, n)
		}
	}
	return d
}

// SetGate attaches the runtime edition gate so decoys suspend cleanly when deactivated.
func (d *Decoys) SetGate(g runtimegate.Gate) { d.gate = g }

func (d *Decoys) recordListener(kind, label, listen string, listening bool, err error) {
	if d == nil {
		return
	}
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}
	st := ListenerStatus{
		Type:      kind,
		Label:     label,
		Listen:    listen,
		Listening: listening,
		Error:     errMsg,
	}
	d.lnMu.Lock()
	defer d.lnMu.Unlock()
	for i := range d.listeners {
		if d.listeners[i].Type == kind && d.listeners[i].Label == label && d.listeners[i].Listen == listen {
			d.listeners[i] = st
			return
		}
	}
	d.listeners = append(d.listeners, st)
}

// ActiveListeners returns a snapshot of configured/bound Ring-2 TCP decoy listeners.
func (d *Decoys) ActiveListeners() []ListenerStatus {
	if d == nil {
		return nil
	}
	d.lnMu.RLock()
	defer d.lnMu.RUnlock()
	if len(d.listeners) == 0 {
		return nil
	}
	out := make([]ListenerStatus, len(d.listeners))
	copy(out, d.listeners)
	return out
}

func (d *Decoys) domain() string {
	if dom := strings.TrimSpace(d.cfg.Deception.Domain); dom != "" {
		return dom
	}
	return "internal.local"
}

func (d *Decoys) serviceAccount() string {
	if svc := strings.TrimSpace(d.cfg.Deception.ServiceAccount); svc != "" {
		return svc
	}
	return "svc-ops"
}

func (d *Decoys) today() time.Time {
	return time.Now().UTC().Truncate(24 * time.Hour)
}

func (d *Decoys) dumpLimit() int {
	if d.DumpLimit > 0 {
		return d.DumpLimit
	}
	return 64 << 20
}

// tcpUA is the pseudo user agent of every TCP decoy session: one address
// touching several decoy services is one session, so the touches add up.
const tcpUA = "tcp-decoy"

func (d *Decoys) allowed(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range d.allow {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

func ipOf(c net.Conn) string {
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return host
}

func (d *Decoys) serve(ctx context.Context, ln net.Listener, kind string, handle func(context.Context, net.Conn) string) {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	// Each TCP decoy listener enforces its own MaxConns quota so a connection
	// flood against one port cannot starve other decoy services.
	var svcConns atomic.Int64
	maxConns := int64(d.cfg.TCP.MaxConns)
	if maxConns <= 0 {
		maxConns = 500
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		// Monitoring, allow-listed addresses, and unlicensed/expired states are neither
		// scored nor held: the port closes cleanly without tainting reputation.
		if (d.gate != nil && !d.gate.IsDeceptionActive()) || svcConns.Load() >= maxConns || d.allowed(ipOf(c)) {
			c.Close()
			continue
		}
		svcConns.Add(1)
		d.conns.Add(1)
		go func() {
			defer svcConns.Add(-1)
			defer d.conns.Add(-1)
			defer c.Close()
			start := time.Now()
			cctx, cancel := context.WithTimeout(ctx, d.MaxSession)
			defer cancel()
			go func() {
				<-cctx.Done()
				c.Close()
			}()
			detail := handle(cctx, c)
			d.store.TCP(kind, ipOf(c), time.Since(start), detail)
		}()
	}
}

// ListenSSH starts the SSH tarpit on addr and returns the bound address.
func (d *Decoys) ListenSSH(ctx context.Context, addr string) (net.Addr, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		d.recordListener("ssh_tarpit", "", addr, false, err)
		return nil, err
	}
	d.recordListener("ssh_tarpit", "", ln.Addr().String(), true, nil)
	go d.serve(ctx, ln, "ssh_tarpit", d.ssh)
	return ln.Addr(), nil
}

// ssh sends banner lines forever. RFC 4253 lets a server send any lines
// before its version string, so a client waits for as long as we like.
func (d *Decoys) ssh(ctx context.Context, c net.Conn) string {
	lines := 0
	for ctx.Err() == nil {
		line := fmt.Sprintf("%x\r\n", rand.Uint64())
		c.SetWriteDeadline(time.Now().Add(15 * time.Second))
		if _, err := c.Write([]byte(line)); err != nil {
			break
		}
		lines++
		select {
		case <-ctx.Done():
		case <-time.After(d.SSHInterval):
		}
	}
	return fmt.Sprintf("held with %d banner lines", lines)
}
