// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package fingerprint

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHeaderIssuesWithIgnore(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	// Deliberately omit Accept-Encoding and Sec-Ch-Ua (stripped by upstream WAF/proxy).

	// Default HeaderIssues flags both.
	base := HeaderIssues(req, true)
	if len(base) != 2 {
		t.Fatalf("expected 2 issues without ignore list, got %v", base)
	}

	// Ignoring Accept-Encoding and Sec-Ch-Ua (case-insensitive) clears all issues.
	if got := HeaderIssuesWithIgnore(req, true, []string{"accept-encoding", "Sec-CH-UA"}); len(got) != 0 {
		t.Fatalf("expected 0 issues when WAF-stripped headers ignored, got %v", got)
	}

	// Ignoring only Accept-Encoding still reports missing Sec-Ch-Ua.
	partial := HeaderIssuesWithIgnore(req, true, []string{"Accept-Encoding"})
	if len(partial) != 1 || partial[0] != "no Sec-CH-UA client hint" {
		t.Fatalf("unexpected partial issues: %v", partial)
	}
}
