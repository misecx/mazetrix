// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package demosite

import (
	"compress/gzip"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDemoSiteEndpointsAndGzip(t *testing.T) {
	h := Handler()

	paths := []struct {
		method string
		path   string
		code   int
		want   string
	}{
		{"GET", "/", 200, "Sao Việt"},
		{"GET", "/products", 200, "VPS-4"},
		{"GET", "/products/1", 200, "1TB"},
		{"GET", "/products/999", 404, "không tồn tại"},
		{"GET", "/search?q=VPS", 200, "VPS-4"},
		{"GET", "/about", 200, "2012"},
		{"GET", "/contact", 200, "Liên hệ"},
		{"POST", "/contact", 200, "Cảm ơn"},
		{"GET", "/account", 200, "Tài khoản"},
		{"POST", "/account", 200, "Sai tên đăng nhập"},
		{"GET", "/api/products", 200, "price_vnd"},
		{"GET", "/static/site.css", 200, "font:"},
		{"GET", "/robots.txt", 200, "Disallow: /account"},
		{"GET", "/news/update", 200, "Đoạn 400"},
		{"GET", "/healthz", 200, "ok"},
	}

	for _, tc := range paths {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.code {
			t.Errorf("%s %s: status=%d want %d", tc.method, tc.path, rec.Code, tc.code)
		}
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s %s: body missing %q", tc.method, tc.path, tc.want)
		}
	}

	// Verify gzip encoding works cleanly.
	req := httptest.NewRequest("GET", "/robots.txt", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip Content-Encoding")
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer zr.Close()
	raw, _ := io.ReadAll(zr)
	if !strings.Contains(string(raw), "Disallow: /account") {
		t.Fatalf("unexpected gzipped robots.txt: %q", string(raw))
	}
}
