// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package gateway

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// proxyV2Sig is the 12-byte binary signature defined by the HAProxy PROXY protocol v2 spec.
var proxyV2Sig = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// ProxyV2Listener wraps a net.Listener and decodes HAProxy PROXY protocol v2
// headers ONLY from peers matching trusted CIDRs (preventing external IP spoofing).
type ProxyV2Listener struct {
	net.Listener
	trusted []*net.IPNet
}

// WrapProxyV2 wraps ln to decode PROXY protocol v2 headers from trustedCIDRs.
// If trustedCIDRs is empty, loopback peers (127.0.0.0/8, ::1/128) are trusted by default.
func WrapProxyV2(ln net.Listener, trustedCIDRs []string) *ProxyV2Listener {
	if len(trustedCIDRs) == 0 {
		trustedCIDRs = []string{"127.0.0.0/8", "::1/128"}
	}
	return &ProxyV2Listener{
		Listener: ln,
		trusted:  cidrs(trustedCIDRs),
	}
}

func addrHost(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func (l *ProxyV2Listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	peerIP := addrHost(c.RemoteAddr().String())
	if !inAny(peerIP, l.trusted) {
		// Untrusted direct peer: never parse PROXY header (prevents IP spoofing).
		return c, nil
	}
	return &proxyV2Conn{Conn: c, br: bufio.NewReaderSize(c, 512)}, nil
}

type proxyV2Conn struct {
	net.Conn
	br      *bufio.Reader
	once    sync.Once
	hdrErr  error
	srcAddr net.Addr
}

func (c *proxyV2Conn) ensureHeader() error {
	c.once.Do(func() {
		c.hdrErr = c.parseHeader()
	})
	return c.hdrErr
}

func (c *proxyV2Conn) parseHeader() error {
	_ = c.Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer c.Conn.SetReadDeadline(time.Time{})

	peek, err := c.br.Peek(len(proxyV2Sig))
	if err != nil {
		// Short read or non-PROXY traffic: fall back to raw connection bytes.
		return nil
	}
	for i := range proxyV2Sig {
		if peek[i] != proxyV2Sig[i] {
			return nil
		}
	}

	var hdr [16]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return err
	}
	verCmd := hdr[12]
	if verCmd>>4 != 0x2 {
		return errors.New("proxy v2: unsupported version")
	}
	cmd := verCmd & 0x0F
	famProto := hdr[13]
	payloadLen := int(binary.BigEndian.Uint16(hdr[14:16]))
	if payloadLen > 4096 {
		return errors.New("proxy v2: header exceeds 4096 byte limit")
	}
	payload := make([]byte, payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return err
		}
	}
	if cmd != 0x1 {
		// LOCAL (0x0) health-check command: keep original peer RemoteAddr.
		return nil
	}
	switch famProto {
	case 0x11, 0x12: // AF_INET + STREAM/DGRAM (12 bytes: 4 src IP, 4 dst IP, 2 src port, 2 dst port)
		if len(payload) >= 12 {
			ip := make(net.IP, 4)
			copy(ip, payload[0:4])
			port := int(binary.BigEndian.Uint16(payload[8:10]))
			c.srcAddr = &net.TCPAddr{IP: ip, Port: port}
		}
	case 0x21, 0x22: // AF_INET6 + STREAM/DGRAM (36 bytes: 16 src IP, 16 dst IP, 2 src port, 2 dst port)
		if len(payload) >= 36 {
			ip := make(net.IP, 16)
			copy(ip, payload[0:16])
			port := int(binary.BigEndian.Uint16(payload[32:34]))
			c.srcAddr = &net.TCPAddr{IP: ip, Port: port}
		}
	}
	return nil
}

func (c *proxyV2Conn) Read(p []byte) (int, error) {
	if err := c.ensureHeader(); err != nil {
		return 0, err
	}
	return c.br.Read(p)
}

func (c *proxyV2Conn) RemoteAddr() net.Addr {
	_ = c.ensureHeader()
	if c.srcAddr != nil {
		return c.srcAddr
	}
	return c.Conn.RemoteAddr()
}
