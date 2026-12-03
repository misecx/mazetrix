// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package gateway

import (
	"strings"
	"testing"
)

func FuzzCanonicalPath(f *testing.F) {
	for _, seed := range []string{
		"/",
		"/healthz/../.env",
		"/%2e%2e/%2e%2e/etc/passwd",
		"/%c0%af.git/config",
		"\\admin\\..\\login/",
		"//api///v1//orders",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got := CanonicalPath(raw)
		if got == "" || got[0] != '/' {
			t.Fatalf("CanonicalPath(%q) = %q (must start with '/')", raw, got)
		}
		if strings.Contains(got, "\\") || strings.Contains(got, "/../") || strings.HasSuffix(got, "/..") {
			t.Fatalf("CanonicalPath(%q) = %q (unnormalized traversal segment)", raw, got)
		}
	})
}
