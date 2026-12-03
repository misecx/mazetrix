// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package detect

import (
	"net/http"
	"net/url"
	"testing"
)

func FuzzDetectInspect(f *testing.F) {
	for _, seed := range []string{
		"normal search query",
		"1' ORDER BY 4-- -",
		"1/**/AND/**/1=1",
		"{{7*'7'}}",
		"http://0xA9FEA9FE/latest/meta-data/",
		"%c0%af..%c0%afetc/passwd",
		`{"$ne":null}`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 8192 {
			return
		}
		req, err := http.NewRequest(http.MethodPost, "http://example.local/search?q="+url.QueryEscape(input), nil)
		if err != nil {
			return
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36")
		_ = Inspect(req, input, nil)
	})
}
