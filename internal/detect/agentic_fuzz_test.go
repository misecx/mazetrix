// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package detect

import (
	"testing"
)

func FuzzRouteCanonicalizer(f *testing.F) {
	seeds := []string{
		"/",
		"/api/v1/orders/1001",
		"/api/v1/orders/ORD-2026-1001",
		"/api/v1/users/550e8400-e29b-41d4-a716-446655440000",
		"/2026/11/30/archive-slug",
		"/blog/2025/08",
		"//api///v2//items//999999999999999999999999999",
		"/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r/s/t/12345",
	}
	for _, s := range seeds {
		f.Add(s, "application/json")
	}
	f.Fuzz(func(t *testing.T, p, accept string) {
		if len(p) > 4096 || len(accept) > 512 {
			return
		}
		sh := CanonicalizeRoute(p, accept)
		if sh.RouteHash == 0 {
			t.Fatalf("CanonicalizeRoute(%q) returned zero RouteHash", p)
		}
		allocs := testing.AllocsPerRun(5, func() {
			_ = CanonicalizeRoute(p, accept)
		})
		if allocs != 0 {
			t.Fatalf("CanonicalizeRoute allocated %.1f allocs/op on %q", allocs, p)
		}
	})
}

func FuzzJWTStringDecodeAndInspect(f *testing.F) {
	seeds := []string{
		"Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.",
		"Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6ImEvYitjPT0ifQ.eyJzdWIiOiIxIn0.c2ln",
		"Bearer eyJhbGciOiJSUzI1NiIsImprdSI6Imh0dHBzOi8vZXZpbC5leGFtcGxlL2p3a3MuanNvbiJ9.eyJzdWIiOiIxIn0.c2ln",
		"Bearer eyJhbGciOiJIUzI1NiIsImtpZCI6Ii4uLy4uL2Rldi9udWxsIn0.eyJzdWIiOiIxIn0.c2ln",
		"eyJ==.eyJ..invalid",
		"session=eyJhbGciOiJIUzI1NiIsImtpZCI6Iid8fDF8fCcifQ.eyJhIjoxfQ.abc",
		"Bearer eyAgImFsZyI6Im5vbmUifQ.eyJzdWIiOiIxIn0.",
		"Bearer ewogImFsZyI6Ilx1MDA2ZW9uZSJ9.eyJzdWIiOiIxIn0.",
		"token=Bearer%20eyJhbGciOiJub25lIn0%2eeyJzdWIiOiIxIn0%2e",
	}
	for _, s := range seeds {
		f.Add(s, "api.acme.example")
	}
	f.Fuzz(func(t *testing.T, raw, host string) {
		if len(raw) > 4096 || len(host) > 256 {
			return
		}
		var dst [192]byte
		_, _ = decodeBase64URLString(&dst, raw)
		_, _ = InspectJWTString(raw, host)

		allocs := testing.AllocsPerRun(5, func() {
			_, _ = decodeBase64URLString(&dst, raw)
			_, _ = InspectJWTString(raw, host)
		})
		if allocs != 0 {
			t.Fatalf("JWT decode/inspect allocated %.1f allocs/op", allocs)
		}
	})
}
