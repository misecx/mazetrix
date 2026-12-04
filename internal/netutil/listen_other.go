// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.
//go:build !linux && !darwin && !freebsd

package netutil

import (
	"net"
	"os"
	"strings"
)

// WantReusePort reports whether operator opt-in MAZETRIX_REUSEPORT is enabled.
func WantReusePort() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv("MAZETRIX_REUSEPORT")))
	return v == "1" || v == "true" || v == "yes"
}

// Listen delegates directly to net.Listen on platforms without SO_REUSEPORT.
func Listen(network, addr string, _ bool) (net.Listener, error) {
	return net.Listen(network, addr)
}
