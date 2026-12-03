// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package gateway

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"
)

func buildProxyV2IPv4(srcIP string, srcPort uint16) []byte {
	var b bytes.Buffer
	b.Write(proxyV2Sig)
	b.WriteByte(0x21) // v2 + PROXY
	b.WriteByte(0x11) // AF_INET + STREAM
	binary.Write(&b, binary.BigEndian, uint16(12))
	b.Write(net.ParseIP(srcIP).To4())
	b.Write(net.ParseIP("127.0.0.1").To4())
	binary.Write(&b, binary.BigEndian, srcPort)
	binary.Write(&b, binary.BigEndian, uint16(8080))
	return b.Bytes()
}

func TestProxyProtocolV2TrustedAndUntrustedPeers(t *testing.T) {
	// 1. Trusted peer (127.0.0.1) sending PROXY v2 IPv4 header -> RemoteAddr becomes real client IP.
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	wrapped := WrapProxyV2(rawLn, []string{"127.0.0.1/32"})
	gotRemote := make(chan string, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRemote <- addrHost(r.RemoteAddr)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("OK"))
	})}
	go srv.Serve(wrapped)
	defer srv.Close()

	conn, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(buildProxyV2IPv4("198.51.100.77", 54321)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	respBytes, _ := io.ReadAll(conn)
	if !bytes.Contains(respBytes, []byte("200 OK")) {
		t.Fatalf("unexpected HTTP response over PROXY v2: %q", string(respBytes))
	}
	if ip := <-gotRemote; ip != "198.51.100.77" {
		t.Fatalf("PROXY v2 RemoteAddr = %q, want 198.51.100.77", ip)
	}

	// 2. Untrusted peer (not in trusted CIDRs) -> PROXY v2 header is NOT trusted/parsed.
	rawLn2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn2.Close()
	wrappedUntrusted := WrapProxyV2(rawLn2, []string{"10.20.0.0/16"})
	done := make(chan string, 1)
	go func() {
		c, err := wrappedUntrusted.Accept()
		if err != nil {
			done <- "err"
			return
		}
		defer c.Close()
		done <- addrHost(c.RemoteAddr().String())
	}()
	c2, err := net.Dial("tcp", rawLn2.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c2.Write(buildProxyV2IPv4("10.99.99.99", 1234))
	c2.Close()
	if ip := <-done; ip != "127.0.0.1" {
		t.Fatalf("untrusted peer spoofed PROXY v2 IP: got %q want 127.0.0.1", ip)
	}
}

func TestParseCSPMultiHeaderAndStyleAttrAndConnectSrc(t *testing.T) {
	// Multiple CSP headers: browser enforces intersection (most restrictive).
	pol := parseCSPs([]string{
		"default-src 'self' 'unsafe-inline'",
		"style-src-attr 'none'; connect-src 'none'",
	})
	if pol.allowInlineStyle {
		t.Fatal("expected style-src-attr 'none' in second CSP header to disable inline style")
	}
	if pol.allowSelfScript {
		t.Fatal("expected connect-src 'none' to disable sensor beacon expectation")
	}
}
