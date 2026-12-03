// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package fingerprint

import (
	"net/http"
	"strings"
	"testing"
)

// The FoxIO JA4 README gives this Chrome ClientHello as its example:
// ja4 = t13d1516h2_8daaf6152771_e5627efa2ab1.
func TestJA4MatchesThePublishedChromeExample(t *testing.T) {
	ciphers := []uint16{0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	exts := []uint16{0x3a3a, 0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033, 0x002d, 0x002b, 0x001b, 0x0015, 0x4469, 0x0a0a}
	sig := []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601}
	h := Compute(ciphers, exts, []uint16{0x7a7a, 0x0304, 0x0303}, sig, true, []string{"h2", "http/1.1"})
	if h.JA4 != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatalf("ja4 %s", h.JA4)
	}
	if h.Family != FamGrease || !h.GREASE {
		t.Fatalf("family %s", h.Family)
	}
}

func TestFamilies(t *testing.T) {
	ff := Compute([]uint16{0x1301, 0x1303}, []uint16{0, 23, 65281, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28, 65037}, []uint16{0x0304}, nil, true, []string{"h2"})
	if ff.Family != FamFirefox {
		t.Fatalf("firefox-like hello classified %s", ff.Family)
	}
	lib := Compute([]uint16{0x1301, 0x1302}, []uint16{0, 10, 13, 16, 43, 51}, []uint16{0x0304}, nil, false, nil)
	if lib.Family != FamLibrary || !strings.HasPrefix(lib.JA4, "t13i0206") {
		t.Fatalf("library hello: %s %s", lib.Family, lib.JA4)
	}
}

func TestClaimedAndMismatch(t *testing.T) {
	chrome := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	firefox := "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
	safari := "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
	iosFirefox := "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/131.0 Mobile/15E148 Safari/605.1.15"
	cases := []struct {
		ua, fam string
		bad     bool
	}{
		{chrome, FamGrease, false}, {chrome, FamBrowser, false}, {chrome, FamLibrary, true}, {chrome, FamFirefox, true}, {chrome, FamAutomation, true},
		{firefox, FamFirefox, false}, {firefox, FamBrowser, false}, {firefox, FamGrease, true}, {firefox, FamLibrary, true}, {firefox, FamAutomation, true},
		{safari, FamGrease, false}, {safari, FamBrowser, false}, {iosFirefox, FamGrease, false},
		{"python-requests/2.32", FamLibrary, false}, {"curl/8.5.0", FamLibrary, false},
	}
	for _, c := range cases {
		if bad, _ := Mismatch(c.ua, c.fam); bad != c.bad {
			t.Errorf("%q with %s: mismatch=%v, want %v", c.ua[:min(30, len(c.ua))], c.fam, bad, c.bad)
		}
	}
}

func TestHeaderIssuesOnlyOverHTTPS(t *testing.T) {
	r, _ := http.NewRequest("GET", "https://example.com/", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	r.Header.Set("Accept", "text/html,*/*")
	if got := HeaderIssues(r, false); got != nil {
		t.Fatalf("plain HTTP must not be judged: %v", got)
	}
	got := HeaderIssues(r, true)
	if len(got) != 4 {
		t.Fatalf("bare Chrome UA should lack 4 headers, got %v", got)
	}
	for k, v := range map[string]string{"Accept-Encoding": "gzip, br", "Accept-Language": "vi", "Sec-Fetch-Mode": "navigate", "Sec-Ch-Ua": `"Chromium";v="131"`} {
		r.Header.Set(k, v)
	}
	if got := HeaderIssues(r, true); got != nil {
		t.Fatalf("complete Chrome headers flagged: %v", got)
	}
}

func TestClassifyJA4(t *testing.T) {
	cases := []struct {
		name string
		ja4  string
		want string
	}{
		// Modern browsers
		{"chrome_foxio_example", "t13d1516h2_8daaf6152771_e5627efa2ab1", FamBrowser},
		{"chrome_131_structural", "t13d1517h2_8daaf6152771_abcdef123456", FamBrowser},
		{"firefox_modern", "t13d1715h2_5b57614c22b0_3d5424432f57", FamBrowser},
		{"safari_modern", "t13d2014h2_a09f3c656075_14788d8d241b", FamBrowser},
		{"edge_generic_t13d_h2", "t13d1210h2_112233445566_778899aabbcc", FamBrowser},
		{"chrome_quic_h3", "q13d0312h3_55b375c5d22e_a6c4e12f9b01", FamBrowser},

		// Standard libraries & CLIs
		{"go_net_http_no_alpn", "t13d190900_9dc949149365_97f8aa674fd9", FamLibrary},
		{"go_net_http_h2", "t13d1909h2_9dc949149365_97f8aa674fd9", FamLibrary},
		{"go_net_http_future_exts", "t13d1911h2_9dc949149365_abcdef012345", FamLibrary},
		{"tls12_no_alpn", "t12d190800_112233445566_778899aabbcc", FamLibrary},
		{"tls13_no_alpn", "t13d151400_112233445566_778899aabbcc", FamLibrary},
		{"python_requests_openssl3", "t13d3112h1_e8f1e7e78f70_b2374f12894a", FamLibrary},
		{"python_httpx_no_alpn", "t13d311000_e8f1e7e78f70_b2374f12894a", FamLibrary},
		{"curl_openssl_h2", "t13d2011h2_2b729b4bf6f3_9e7b989ebec8", FamLibrary},
		{"java_httpclient_cipher_hash", "t13d2212h2_5d65ea3fb1d4_0123456789ab", FamLibrary},
		{"node_undici_cipher_hash", "t13d2411h2_c237806c6e3b_0123456789ab", FamLibrary},
		{"openssl_high_cipher_count", "t13d5912h2_112233445566_778899aabbcc", FamLibrary},
		{"low_exts_h1", "t13d1509h1_112233445566_778899aabbcc", FamLibrary},
		{"low_exts_00", "t13d150800_112233445566_778899aabbcc", FamLibrary},
		{"tls12_h1", "t12d1611h1_112233445566_778899aabbcc", FamLibrary},
		{"legacy_tls10", "t10d1210h1_112233445566_778899aabbcc", FamLibrary},

		// Known automation / scanners
		{"nuclei_scanner", "t13d1312h2_f57a46bbacb6_c4c4f44c7a93", FamAutomation},
		{"masscan_probe", "t12i050300_a7069c068d71_7c6e0a5f0c14", FamAutomation},
		{"minimal_scanner_probe", "t12i020200_112233445566_778899aabbcc", FamAutomation},

		// Unknown / ambiguous / malformed -> ""
		{"ambiguous_t13d_h1_unknown", "t13d1412h1_112233445566_778899aabbcc", ""},
		{"empty", "", ""},
		{"too_short", "t13d1516h2_8daaf6152771", ""},
		{"bad_proto", "x13d1516h2_8daaf6152771_e5627efa2ab1", ""},
		{"bad_hex", "t13d1516h2_zzzzzzzzzzzz_e5627efa2ab1", ""},
		{"bad_version", "t99d1516h2_8daaf6152771_e5627efa2ab1", ""},
	}
	for _, tc := range cases {
		if got := ClassifyJA4(tc.ja4); got != tc.want {
			t.Errorf("%s (%s): ClassifyJA4 = %q, want %q", tc.name, tc.ja4, got, tc.want)
		}
	}
}

func TestVietnamAndGlobalWebViewExemptions(t *testing.T) {
	webviews := []struct {
		name string
		ua   string
	}{
		{"zalo_android", "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.6478.122 Mobile Safari/537.36 Zalo/24.06.01"},
		{"zalo_theme_ios", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Chrome/125.0.0.0 ZaloTheme/light"},
		{"facebook_fban", "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36 [FBAN/FB4A;FBAV/465.0.0.0]"},
		{"facebook_fb_iab", "Mozilla/5.0 (Linux; Android 14; CPH2551) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36 [FB_IAB/FB4A;FBAV/470.0]"},
		{"messenger", "Mozilla/5.0 (Linux; Android 14; SM-A546E) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36 Messenger/450.0"},
		{"tiktok_bytedance", "Mozilla/5.0 (Linux; Android 14; V2310) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Mobile Safari/537.36 BytedanceWebview/d8a21c6"},
		{"tiktok_app", "Mozilla/5.0 (Linux; Android 13; Redmi Note 12) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36 TikTok/34.5.2"},
		{"tiktok_musically", "Mozilla/5.0 (Linux; Android 13; SM-G991B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Mobile Safari/537.36 musical_ly_2023401030"},
		{"line_app", "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36 Line/14.9.0/IAB"},
		{"android_system_wv", "Mozilla/5.0 (Linux; Android 14; SM-S918B Build/UP1A.231005.007; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/126.0.6478.122 Mobile Safari/537.36"},
	}

	for _, tc := range webviews {
		if !IsInAppWebView(tc.ua) {
			t.Errorf("%s: IsInAppWebView returned false", tc.name)
		}
		// Realistic in-app WebView navigation over HTTPS: has Accept-Encoding and
		// Accept-Language, but omits Sec-Fetch-Mode and Sec-Ch-Ua.
		r, _ := http.NewRequest("GET", "https://shop.vn/checkout", nil)
		r.Header.Set("User-Agent", tc.ua)
		r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*")
		r.Header.Set("Accept-Encoding", "gzip, deflate, br")
		r.Header.Set("Accept-Language", "vi-VN,vi;q=0.9,en;q=0.8")
		if issues := HeaderIssues(r, true); len(issues) != 0 {
			t.Errorf("%s: legitimate WebView falsely flagged: %v", tc.name, issues)
		}

		// A bare script spoofing a WebView UA without Accept-Encoding/Accept-Language
		// still gets caught for missing basic headers.
		bare, _ := http.NewRequest("GET", "https://shop.vn/checkout", nil)
		bare.Header.Set("User-Agent", tc.ua)
		bare.Header.Set("Accept", "text/html")
		if issues := HeaderIssues(bare, true); len(issues) != 2 {
			t.Errorf("%s bare spoof: got %v, want 2 missing basic headers (not Sec-Fetch/Sec-Ch-Ua)", tc.name, issues)
		}
	}

	// Regular desktop Chrome is NOT an in-app WebView and MUST still be flagged.
	desktop := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	if IsInAppWebView(desktop) {
		t.Fatal("desktop Chrome misclassified as WebView")
	}
	r, _ := http.NewRequest("GET", "https://shop.vn/", nil)
	r.Header.Set("User-Agent", desktop)
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Accept-Encoding", "gzip, br")
	r.Header.Set("Accept-Language", "vi-VN")
	if issues := HeaderIssues(r, true); len(issues) != 2 {
		t.Fatalf("desktop Chrome missing Sec-Fetch-Mode/Sec-Ch-Ua: got %v, want 2 issues", issues)
	}
}

func TestPass2ClientHintPlatformExemptionsAndMultiHeaderHeadless(t *testing.T) {
	// 1. Android Tablet / Chrome "Request desktop site": UA claims X11; Linux x86_64 while Sec-CH-UA-Platform is "Android" -> 0 issues!
	rAndroidTab, _ := http.NewRequest("GET", "https://shop.vn/", nil)
	rAndroidTab.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	rAndroidTab.Header.Set("Sec-Ch-Ua", `"Chromium";v="131", "Google Chrome";v="131"`)
	rAndroidTab.Header.Set("Sec-Ch-Ua-Platform", `"Android"`)
	if iss := ClientHintIssuesWithIgnore(rAndroidTab, true, nil); len(iss) != 0 {
		t.Fatalf("A2-P1-4 Android tablet Desktop Mode falsely flagged: %v", iss)
	}

	// 2. iPadOS Desktop Mode: UA claims Macintosh; Intel Mac OS X while Sec-CH-UA-Platform is "iOS" -> 0 issues!
	rIPad, _ := http.NewRequest("GET", "https://shop.vn/", nil)
	rIPad.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15")
	rIPad.Header.Set("Sec-Ch-Ua-Platform", `"iOS"`)
	if iss := ClientHintIssuesWithIgnore(rIPad, true, nil); len(iss) != 0 {
		t.Fatalf("A2-P1-4 iPadOS Desktop Mode falsely flagged: %v", iss)
	}

	// 3. Linux headless container spoofing Windows/macOS/Android UA -> STILL caught!
	rLinuxSpoof, _ := http.NewRequest("GET", "https://shop.vn/", nil)
	rLinuxSpoof.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	rLinuxSpoof.Header.Set("Sec-Ch-Ua", `"Chromium";v="131", "Google Chrome";v="131"`)
	rLinuxSpoof.Header.Set("Sec-Ch-Ua-Platform", `"Linux"`)
	if iss := ClientHintIssuesWithIgnore(rLinuxSpoof, true, nil); len(iss) == 0 {
		t.Fatal("A2-P1-4 Linux container spoofing Windows UA was not flagged")
	}

	// 4. Multi-header Sec-Ch-Ua evasion (empty first header followed by HeadlessChrome second header) -> caught!
	rMulti, _ := http.NewRequest("GET", "https://shop.vn/", nil)
	rMulti.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0 Safari/537.36")
	rMulti.Header.Add("Sec-Ch-Ua", "")
	rMulti.Header.Add("Sec-Ch-Ua", `"HeadlessChrome";v="131", "Chromium";v="131"`)
	if iss := ClientHintIssuesWithIgnore(rMulti, true, nil); len(iss) == 0 {
		t.Fatal("A2-P1-4 empty first Sec-Ch-Ua header hid HeadlessChrome in second header")
	}
}
