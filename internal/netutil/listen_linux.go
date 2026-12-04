// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.
//go:build linux

package netutil

import (
	"context"
	"net"
	"os"
	"strings"
	"syscall"
)

// SO_REUSEPORT value in Linux asm-generic/socket.h (stdlib syscall omits it on Linux).
const linuxSOReusePort = 0xf

// WantReusePort reports whether operator opt-in MAZETRIX_REUSEPORT is enabled.
func WantReusePort() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("MAZETRIX_REUSEPORT")))
	return v == "1" || v == "true" || v == "yes"
}

// Listen opens a listener and, when reusePort is true on TCP, configures SO_REUSEPORT.
func Listen(network, addr string, reusePort bool) (net.Listener, error) {
	if !reusePort || !strings.HasPrefix(network, "tcp") {
		return net.Listen(network, addr)
	}
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, linuxSOReusePort, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return lc.Listen(context.Background(), network, addr)
}
