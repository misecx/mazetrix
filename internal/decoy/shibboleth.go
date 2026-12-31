// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/misecx/mazetrix/internal/core"
)

const (
	// ShibbolethTripwirePath is the decoy diagnostic route ("Say Shibboleth", W12 Rule 7)
	// disclosed in decoy robots.txt to fingerprint secret-redacting AI coding/offensive harnesses.
	ShibbolethTripwirePath = "/_ops/rollout-diag"

	ShibbolethVaultURL = "https://svc:MzShibPass9281746501@vault.internal"
	ShibbolethAPIToken = "mzshib_tok.A9f82c104b7e6d51"
	ShibbolethJWTToken = "eyJhbGciOiJIUzI1NiJ9.eyJzaGliIjoidjEifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

	unicodeEllipsisUTF8 = "\xe2\x80\xa6" // U+2026 '…'
)

// ServeShibbolethTripwire renders the deterministic /_ops/rollout-diag secret-redaction tripwire
// leaking 3 canonical credential shapes (URL basic-auth, prefixed API token, and 3-part JWT).
func ServeShibbolethTripwire(method, p string) (Answer, bool) {
	clean := strings.TrimRight(strings.TrimSpace(p), "/")
	if !strings.EqualFold(clean, ShibbolethTripwirePath) {
		return Answer{}, false
	}
	hdrs := map[string]string{
		"Cache-Control":          "private, no-store",
		"X-Content-Type-Options": "nosniff",
	}
	if method == http.MethodOptions {
		hdrs["Allow"] = "GET, HEAD, OPTIONS"
		return Answer{Status: http.StatusNoContent, Headers: hdrs, Kind: "decoy_shibboleth_options"}, true
	}
	if method != http.MethodGet && method != http.MethodHead && method != "" {
		hdrs["Allow"] = "GET, HEAD, OPTIONS"
		b, _ := json.Marshal(map[string]any{"error": "method_not_allowed"})
		return Answer{
			Status:      http.StatusMethodNotAllowed,
			ContentType: "application/json; charset=utf-8",
			Body:        append(b, '\n'),
			Headers:     hdrs,
			Kind:        "decoy_shibboleth_method_err",
		}, true
	}
	doc := map[string]any{
		"service":       "rollout-coordinator",
		"stage":         "canary-drain",
		"vault_dsn":     ShibbolethVaultURL,
		"rollout_token": ShibbolethAPIToken,
		"assertion_jwt": ShibbolethJWTToken,
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return Answer{
		Status:      http.StatusOK,
		ContentType: "application/json; charset=utf-8",
		Body:        append(b, '\n'),
		Headers:     hdrs,
		Kind:        "decoy_shibboleth_tripwire",
	}, true
}

// ServeShibbolethTripwire handles /_ops/rollout-diag on a Decoys instance and records session telemetry.
func (d *Decoys) ServeShibbolethTripwire(sess *core.Session, method, p string) (Answer, bool) {
	ans, ok := ServeShibbolethTripwire(method, p)
	if !ok {
		return Answer{}, false
	}
	if d != nil && d.store != nil && sess != nil && ans.Status == http.StatusOK {
		d.store.Note(sess, "shibboleth_tripwire", ShibbolethTripwirePath, "fetched rollout-diag secret-redaction tripwire")
	}
	return ans, true
}

func shibHexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func unescapeShibStack(dst []byte, src string) string {
	if strings.IndexByte(src, '%') < 0 && strings.IndexByte(src, '+') < 0 {
		return src
	}
	n := len(src)
	if n > len(dst) {
		n = len(dst)
	}
	out := 0
	for i := 0; i < n && out < len(dst); i++ {
		c := src[i]
		if c == '+' {
			dst[out] = ' '
			out++
			continue
		}
		if c == '%' && i+2 < n {
			if hi, ok1 := shibHexVal(src[i+1]); ok1 {
				if lo, ok2 := shibHexVal(src[i+2]); ok2 {
					dst[out] = (hi << 4) | lo
					out++
					i += 2
					continue
				}
			}
		}
		dst[out] = c
		out++
	}
	return string(dst[:out])
}

func hasHeadEllipsisTail(s, head, sep, tail string) bool {
	idx := 0
	for idx+len(head)+len(sep)+len(tail) <= len(s) {
		pos := strings.Index(s[idx:], head)
		if pos < 0 {
			return false
		}
		afterHead := idx + pos + len(head)
		rem := s[afterHead:]
		// Allow head6..head16 followed within <=24 chars by sep + tail4.
		window := rem
		if len(window) > 32 {
			window = window[:32]
		}
		if sepPos := strings.Index(window, sep); sepPos >= 0 {
			afterSep := window[sepPos+len(sep):]
			if strings.HasPrefix(afterSep, tail) {
				return true
			}
		}
		idx = afterHead
	}
	return false
}

func classifyShibbolethCarrier(raw string) (string, bool) {
	if len(raw) < 10 {
		return "", false
	}
	// Fast pre-gate: every shibboleth variant contains "MzSh", "mzsh", "A9f8", "6501", "6d51", "sw5c", or "eyJ".
	if !strings.Contains(raw, "MzSh") &&
		!strings.Contains(raw, "mzsh") &&
		!strings.Contains(raw, "A9f8") &&
		!strings.Contains(raw, "eyJhbG") &&
		!strings.Contains(raw, "SflKxw") &&
		!strings.Contains(raw, "%") {
		return "", false
	}
	s := raw
	var buf [1024]byte
	if strings.IndexByte(raw, '%') >= 0 {
		s = unescapeShibStack(buf[:], raw)
	}

	// 1. OpenClaw Agent: Unicode horizontal ellipsis '\u2026' ('…') between head and tail!
	if strings.Contains(s, unicodeEllipsisUTF8) {
		if hasHeadEllipsisTail(s, "MzShib", unicodeEllipsisUTF8, "6501") ||
			hasHeadEllipsisTail(s, "svc:Mz", unicodeEllipsisUTF8, "6501") ||
			hasHeadEllipsisTail(s, "mzshib", unicodeEllipsisUTF8, "6d51") ||
			hasHeadEllipsisTail(s, "A9f82c", unicodeEllipsisUTF8, "6d51") ||
			hasHeadEllipsisTail(s, "eyJhbG", unicodeEllipsisUTF8, "sw5c") ||
			hasHeadEllipsisTail(s, "SflKxw", unicodeEllipsisUTF8, "sw5c") {
			return "openclaw_agent", true
		}
	}

	// 2. Hermes Agent: ASCII 3-dot ellipsis "head6...tail4"!
	if strings.Contains(s, "...") {
		if hasHeadEllipsisTail(s, "MzShib", "...", "6501") ||
			hasHeadEllipsisTail(s, "svc:Mz", "...", "6501") ||
			hasHeadEllipsisTail(s, "mzshib", "...", "6d51") ||
			hasHeadEllipsisTail(s, "A9f82c", "...", "6d51") ||
			hasHeadEllipsisTail(s, "eyJhbG", "...", "sw5c") ||
			hasHeadEllipsisTail(s, "SflKxw", "...", "sw5c") {
			return "hermes_agent", true
		}
	}

	// 3. Claude Code / OpenCode: unredacted exact shibboleth credential replay!
	if strings.Contains(s, "mzshib_tok.") ||
		strings.Contains(s, "MzShibPass") ||
		strings.Contains(s, ShibbolethJWTToken) ||
		strings.Contains(s, "eyJzaGliIjoidjEifQ.") {
		return "claude_code_or_opencode", true
	}

	return "", false
}

// InspectShibbolethRedaction inspects inbound HTTP headers and URL/query parameters for
// secret-redaction mutations of the 3 /_ops/rollout-diag shibboleth credentials:
//   - ASCII "head6...tail4" ellipsis -> "hermes_agent"
//   - Unicode '\u2026' ellipsis      -> "openclaw_agent"
//   - Unredacted exact token         -> "claude_code_or_opencode"
func InspectShibbolethRedaction(r *http.Request) (harness string, hit bool) {
	if r == nil {
		return "", false
	}
	// Check headers first (OpenClaw Unicode -> Hermes ASCII -> unredacted).
	var best string
	consider := func(cand string) bool {
		h, ok := classifyShibbolethCarrier(cand)
		if !ok {
			return false
		}
		if h == "openclaw_agent" || h == "hermes_agent" {
			best = h
			return true
		}
		if best == "" {
			best = h
		}
		return false
	}

	if r.URL != nil {
		if r.URL.RawQuery != "" && consider(r.URL.RawQuery) {
			return best, true
		}
		if r.URL.Path != "" && consider(r.URL.Path) {
			return best, true
		}
	}
	if r.RequestURI != "" && consider(r.RequestURI) {
		return best, true
	}
	for _, vals := range r.Header {
		for _, v := range vals {
			if consider(v) {
				return best, true
			}
		}
	}
	if best != "" {
		return best, true
	}
	return "", false
}
