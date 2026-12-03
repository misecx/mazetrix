// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package tcpdecoy

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/maze"
	"github.com/misecx/mazetrix/internal/token"
)

func setup(t *testing.T) (*Decoys, *core.Store, *token.Maker, context.Context) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = ""
	cfg.Secret = "tcp-test-secret-0001"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, _ := core.NewStore(cfg)
	tok := token.New(cfg.Secret)
	d := New(cfg, store, tok, maze.New(cfg, tok, nil))
	d.SSHInterval, d.ShellDelay = 40*time.Millisecond, time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return d, store, tok, ctx
}

func TestSSHTarpitNeverSendsAVersionString(t *testing.T) {
	d, store, _, ctx := setup(t)
	addr, err := d.ListenSSH(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	rd := bufio.NewReader(c)
	for i := 0; i < 5; i++ {
		line, err := rd.ReadString('\n')
		if err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if strings.HasPrefix(line, "SSH-") {
			t.Fatal("the tarpit finished the SSH greeting")
		}
	}
	c.Close()
	deadline := time.Now().Add(2 * time.Second)
	for store.Summary().TCPConns == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if sum := store.Summary(); sum.TCPConns != 1 || sum.TCPHeldMs < 150 {
		t.Fatalf("connections %d, held %dms", sum.TCPConns, sum.TCPHeldMs)
	}
}
