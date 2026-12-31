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

func TestImpersonatorIssues_CurlCFFI_TLSClient_AndZeroFPR(t *testing.T) {
	chromeDesktop := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	firefoxDesktop := "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
	safariDesktop := "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
	chromeHello := Hello{JA4: "t13d1516h2_8daaf6152771_b0da82dd1658", Family: FamBrowser}
	ffHello := Hello{JA4: "t13d1715h2_5b57614c22b0_3d5424432f57", Family: FamBrowser}
	libHello := Hello{JA4: "t13d2011h2_2b729b4bf6f3_9e7b989ebec8", Family: FamLibrary}

	// 1. curl_cffi / tls-client POST JSON API with Browser JA4, Chrome 131 UA, Accept: */*, no Sec-Fetch-* or Sec-CH-UA -> caught!
	rCurlCFFI, _ := http.NewRequest(http.MethodPost, "https://api.shop.vn/api/v1/orders", nil)
	rCurlCFFI.Header.Set("User-Agent", chromeDesktop)
	rCurlCFFI.Header.Set("Accept", "*/*")
	rCurlCFFI.Header.Set("Accept-Language", "en-US,en;q=0.9")
	rCurlCFFI.Header.Set("Content-Type", "application/json")
	if iss := ImpersonatorIssues(rCurlCFFI, chromeHello, true, nil); len(iss) == 0 {
		t.Fatal("expected ImpersonatorIssues to catch curl_cffi Chrome POST without Sec-Fetch-* and Sec-CH-UA")
	}

	// 2. tls-client POST JSON API with Browser JA4, Chrome 131 UA, Accept: application/json, missing Accept-Language & Sec-Fetch-* -> caught!
	rTLSClient, _ := http.NewRequest(http.MethodPost, "https://api.shop.vn/graphql", nil)
	rTLSClient.Header.Set("User-Agent", chromeDesktop)
	rTLSClient.Header.Set("Accept", "application/json")
	rTLSClient.Header.Set("Content-Type", "application/json")
	if iss := ImpersonatorIssues(rTLSClient, Hello{Family: FamGrease}, true, nil); len(iss) == 0 {
		t.Fatal("expected ImpersonatorIssues to catch tls-client POST without Sec-Fetch-* and Accept-Language")
	}

	// 3. CycleTLS spoofing Firefox 133 UA over Browser JA4 without Sec-Fetch-* and Accept: */* -> caught!
	rCycleFF, _ := http.NewRequest(http.MethodDelete, "https://api.shop.vn/api/v1/orders/101", nil)
	rCycleFF.Header.Set("User-Agent", firefoxDesktop)
	rCycleFF.Header.Set("Accept", "*/*")
	if iss := ImpersonatorIssues(rCycleFF, ffHello, true, nil); len(iss) == 0 {
		t.Fatal("expected ImpersonatorIssues to catch CycleTLS Firefox DELETE without Sec-Fetch-*")
	}

	// 4. Cross-engine JA4 cipher contradiction: Chromium BoringSSL JA4 paired with Gecko Firefox UA (even with Sec-Fetch-*) -> caught!
	rCrossEngine, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rCrossEngine.Header.Set("User-Agent", firefoxDesktop)
	rCrossEngine.Header.Set("Sec-Fetch-Mode", "navigate")
	rCrossEngine.Header.Set("Sec-Fetch-Site", "none")
	rCrossEngine.Header.Set("Accept-Language", "en-US")
	if iss := ImpersonatorIssues(rCrossEngine, chromeHello, true, nil); len(iss) == 0 {
		t.Fatal("expected ImpersonatorIssues to catch Chromium JA4 cipher hash with Firefox UA")
	}

	// 5. Zero FPR: real Chrome 131 fetch(), real Firefox 133 fetch(), real Safari 18 fetch(), Zalo WebView, iOS CriOS, and curl FamLibrary!
	rRealChrome, _ := http.NewRequest(http.MethodPost, "https://api.shop.vn/api/v1/orders", nil)
	rRealChrome.Header.Set("User-Agent", chromeDesktop)
	rRealChrome.Header.Set("Accept", "*/*")
	rRealChrome.Header.Set("Accept-Language", "vi-VN,vi;q=0.9")
	rRealChrome.Header.Set("Sec-Fetch-Mode", "cors")
	rRealChrome.Header.Set("Sec-Fetch-Site", "same-origin")
	rRealChrome.Header.Set("Sec-Fetch-Dest", "empty")
	rRealChrome.Header.Set("Sec-Ch-Ua", `"Chromium";v="131", "Google Chrome";v="131"`)
	if iss := ImpersonatorIssues(rRealChrome, chromeHello, true, nil); len(iss) != 0 {
		t.Fatalf("real Chrome fetch() falsely flagged: %v", iss)
	}

	rRealFF, _ := http.NewRequest(http.MethodPost, "https://api.shop.vn/api/v1/orders", nil)
	rRealFF.Header.Set("User-Agent", firefoxDesktop)
	rRealFF.Header.Set("Accept", "*/*")
	rRealFF.Header.Set("Accept-Language", "en-US,en;q=0.5")
	rRealFF.Header.Set("Sec-Fetch-Mode", "cors")
	rRealFF.Header.Set("Sec-Fetch-Site", "same-origin")
	rRealFF.Header.Set("Sec-Fetch-Dest", "empty")
	if iss := ImpersonatorIssues(rRealFF, ffHello, true, nil); len(iss) != 0 {
		t.Fatalf("real Firefox fetch() falsely flagged: %v", iss)
	}

	rRealSafari, _ := http.NewRequest(http.MethodPost, "https://api.shop.vn/api/v1/orders", nil)
	rRealSafari.Header.Set("User-Agent", safariDesktop)
	rRealSafari.Header.Set("Accept", "*/*")
	if iss := ImpersonatorIssues(rRealSafari, Hello{JA4: "t13d2014h2_a09f3c656075_14788d8d241b", Family: FamBrowser}, true, nil); len(iss) != 0 {
		t.Fatalf("real Safari fetch() falsely flagged: %v", iss)
	}

	rZalo, _ := http.NewRequest(http.MethodPost, "https://api.shop.vn/api/v1/orders", nil)
	rZalo.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 Chrome/126.0.0.0 Mobile Safari/537.36 Zalo/24.06.01")
	rZalo.Header.Set("Accept", "*/*")
	if iss := ImpersonatorIssues(rZalo, chromeHello, true, nil); len(iss) != 0 {
		t.Fatalf("Zalo WebView falsely flagged: %v", iss)
	}

	rCurlHonest, _ := http.NewRequest(http.MethodPost, "https://api.shop.vn/healthz", nil)
	rCurlHonest.Header.Set("User-Agent", "curl/8.7.1")
	rCurlHonest.Header.Set("Accept", "*/*")
	if iss := ImpersonatorIssues(rCurlHonest, libHello, true, nil); len(iss) != 0 {
		t.Fatalf("honest library-JA4 curl falsely flagged: %v", iss)
	}

	// Plain HTTP or ignored Sec-Fetch-Mode must never fire.
	if iss := ImpersonatorIssues(rCurlCFFI, chromeHello, false, nil); len(iss) != 0 {
		t.Fatalf("plain HTTP falsely flagged: %v", iss)
	}
	if iss := ImpersonatorIssues(rCurlCFFI, chromeHello, true, []string{"Sec-Fetch-Mode"}); len(iss) != 0 {
		t.Fatalf("ignored Sec-Fetch-Mode falsely flagged: %v", iss)
	}
}

func TestClientHintIssues_FirefoxSafariSecCH_AndRFC8941FetchEnums(t *testing.T) {
	// 1. Pure Firefox UA leaking Sec-CH-UA or Sec-CH-UA-Platform -> caught!
	rFFCH, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rFFCH.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0")
	rFFCH.Header.Set("Sec-Ch-Ua", `"Chromium";v="131", "Not_A Brand";v="24"`)
	if iss := ClientHintIssuesWithIgnore(rFFCH, true, nil); len(iss) == 0 {
		t.Fatal("expected Firefox UA with Sec-CH-UA to be flagged")
	}

	rFFPlat, _ := http.NewRequest(http.MethodPost, "https://shop.vn/api", nil)
	rFFPlat.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0")
	rFFPlat.Header.Set("Sec-Ch-Ua-Platform", `"Linux"`)
	if iss := ClientHintIssuesWithIgnore(rFFPlat, true, nil); len(iss) == 0 {
		t.Fatal("expected Firefox UA with Sec-CH-UA-Platform to be flagged")
	}

	// 2. Pure Safari UA leaking Sec-CH-UA or macOS Sec-CH-UA-Platform -> caught!
	rSafCH, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rSafCH.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15")
	rSafCH.Header.Set("Sec-Ch-Ua", `"Chromium";v="131"`)
	if iss := ClientHintIssuesWithIgnore(rSafCH, true, nil); len(iss) == 0 {
		t.Fatal("expected Safari UA with Sec-CH-UA to be flagged")
	}

	rSafPlat, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rSafPlat.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15")
	rSafPlat.Header.Set("Sec-Ch-Ua-Platform", `"macOS"`)
	if iss := ClientHintIssuesWithIgnore(rSafPlat, true, nil); len(iss) == 0 {
		t.Fatal("expected macOS Safari UA with Sec-CH-UA-Platform: macOS to be flagged")
	}

	// 3. Invalid RFC 8941 Fetch Metadata enums & Sec-Fetch-User: ?1 on non-navigate mode -> caught!
	rBadMode, _ := http.NewRequest(http.MethodPost, "https://shop.vn/api", nil)
	rBadMode.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36")
	rBadMode.Header.Set("Sec-Fetch-Mode", "xhr")
	if iss := ClientHintIssuesWithIgnore(rBadMode, true, nil); len(iss) == 0 {
		t.Fatal("expected invalid Sec-Fetch-Mode 'xhr' to be flagged")
	}

	rBadSite, _ := http.NewRequest(http.MethodPost, "https://shop.vn/api", nil)
	rBadSite.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36")
	rBadSite.Header.Set("Sec-Fetch-Site", "external")
	if iss := ClientHintIssuesWithIgnore(rBadSite, true, nil); len(iss) == 0 {
		t.Fatal("expected invalid Sec-Fetch-Site 'external' to be flagged")
	}

	rBadUser, _ := http.NewRequest(http.MethodPost, "https://shop.vn/api", nil)
	rBadUser.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36")
	rBadUser.Header.Set("Sec-Fetch-Mode", "cors")
	rBadUser.Header.Set("Sec-Fetch-Site", "same-origin")
	rBadUser.Header.Set("Sec-Fetch-User", "?1")
	if iss := ClientHintIssuesWithIgnore(rBadUser, true, nil); len(iss) == 0 {
		t.Fatal("expected Sec-Fetch-User: ?1 with Sec-Fetch-Mode: cors to be flagged")
	}

	// Valid navigate with Sec-Fetch-User: ?1 -> 0 issues & 0 allocs!
	rValidNav, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rValidNav.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	rValidNav.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	rValidNav.Header.Set("Accept-Language", "vi-VN,vi;q=0.9")
	rValidNav.Header.Set("Accept-Encoding", "gzip, deflate, br")
	rValidNav.Header.Set("Sec-Ch-Ua", `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`)
	rValidNav.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	rValidNav.Header.Set("Sec-Fetch-Mode", "navigate")
	rValidNav.Header.Set("Sec-Fetch-Site", "same-origin")
	rValidNav.Header.Set("Sec-Fetch-Dest", "document")
	rValidNav.Header.Set("Sec-Fetch-User", "?1")
	ignore := []string{"X-Custom"}
	h := Hello{JA4: "t13d1516h2_8daaf6152771_b0da82dd1658", Family: FamBrowser}
	if iss := ClientHintIssuesWithIgnore(rValidNav, true, ignore); len(iss) != 0 {
		t.Fatalf("clean Chrome navigation flagged in ClientHintIssuesWithIgnore: %v", iss)
	}
	if allocs := testing.AllocsPerRun(200, func() {
		_ = HeaderIssuesWithIgnore(rValidNav, true, ignore)
		_ = ClientHintIssuesWithIgnore(rValidNav, true, ignore)
		_ = ImpersonatorIssues(rValidNav, h, true, ignore)
	}); allocs != 0 {
		t.Fatalf("clean HTTPS fingerprint checks allocated %.1f allocs/op, want 0", allocs)
	}
}

func BenchmarkFingerprintCleanHTTPS(b *testing.B) {
	r, _ := http.NewRequest(http.MethodGet, "https://shop.vn/products", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	r.Header.Set("Accept-Language", "vi-VN,vi;q=0.9")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br")
	r.Header.Set("Sec-Ch-Ua", `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`)
	r.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Dest", "document")
	r.Header.Set("Sec-Fetch-User", "?1")
	ignore := []string{"X-Custom"}
	h := Hello{JA4: "t13d1516h2_8daaf6152771_b0da82dd1658", Family: FamBrowser}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = HeaderIssuesWithIgnore(r, true, ignore)
		_ = ClientHintIssuesWithIgnore(r, true, ignore)
		_ = ImpersonatorIssues(r, h, true, ignore)
	}
}

func TestRound2ImpersonatorJSONPostSafariJA4AndSecCHMobile(t *testing.T) {
	chromeWin := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	firefoxLinux := "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
	safariMac := "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"

	chromeHello := Hello{JA4: "t13d1516h2_8daaf6152771_b0da82dd1658", Family: FamBrowser}
	ffHello := Hello{JA4: "t13d1715h2_5b57614c22b0_3d5424432f57", Family: FamBrowser}
	safariHello := Hello{JA4: "t13d2014h2_a09f3c656075_14788d8d241b", Family: FamBrowser}

	// 1. #15 1.2 Bypass A: curl_cffi JSON POST with Accept: application/json + Accept-Language: en-US, missing Sec-Fetch-* & Sec-CH-UA -> caught!
	rCurlJSON, _ := http.NewRequest(http.MethodPost, "https://api.shop.vn/api/v1/checkout", nil)
	rCurlJSON.Header.Set("User-Agent", chromeWin)
	rCurlJSON.Header.Set("Accept", "application/json")
	rCurlJSON.Header.Set("Accept-Language", "en-US,en;q=0.9")
	rCurlJSON.Header.Set("Content-Type", "application/json")
	if iss := ImpersonatorIssues(rCurlJSON, chromeHello, true, nil); len(iss) == 0 {
		t.Fatal("Round 2 Bypass A: curl_cffi Chrome JSON POST with Accept: application/json + Accept-Language was not caught")
	}

	// 2. #15 1.2 Bypass B: Cross-engine Safari JA4 vs Windows Chrome / Firefox UA, and Chromium/Firefox JA4 vs pure macOS Safari UA -> caught!
	rSafJA4WinChrome, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rSafJA4WinChrome.Header.Set("User-Agent", chromeWin)
	rSafJA4WinChrome.Header.Set("Sec-Ch-Ua", `"Chromium";v="131", "Google Chrome";v="131"`)
	rSafJA4WinChrome.Header.Set("Sec-Fetch-Mode", "navigate")
	if iss := ImpersonatorIssues(rSafJA4WinChrome, safariHello, true, nil); len(iss) == 0 {
		t.Fatal("Round 2 Bypass B: Safari JA4 with Windows Chrome UA was not caught")
	}

	rSafJA4FF, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rSafJA4FF.Header.Set("User-Agent", firefoxLinux)
	rSafJA4FF.Header.Set("Sec-Fetch-Mode", "navigate")
	if iss := ImpersonatorIssues(rSafJA4FF, safariHello, true, nil); len(iss) == 0 {
		t.Fatal("Round 2 Bypass B: Safari JA4 with Firefox UA was not caught")
	}

	for _, wrongHello := range []Hello{chromeHello, ffHello} {
		rWrongSaf, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
		rWrongSaf.Header.Set("User-Agent", safariMac)
		rWrongSaf.Header.Set("Sec-Fetch-Mode", "navigate")
		if iss := ImpersonatorIssues(rWrongSaf, wrongHello, true, nil); len(iss) == 0 {
			t.Fatalf("Round 2 Bypass B: pure macOS Safari UA with JA4 %s was not caught", wrongHello.JA4)
		}
	}

	// iOS CriOS (which legitimately uses Apple WebKit/SecureTransport Safari JA4 on iPhone!) MUST NOT false-positive!
	rCriOS, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rCriOS.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1")
	if iss := ImpersonatorIssues(rCriOS, safariHello, true, nil); len(iss) != 0 {
		t.Fatalf("iOS CriOS over Apple TLS Safari JA4 falsely flagged: %v", iss)
	}

	// 3. #15 1.2 Bypass C: Sec-CH-UA-Mobile contradictions & enum validation.
	rDeskMobile1, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rDeskMobile1.Header.Set("User-Agent", chromeWin)
	rDeskMobile1.Header.Set("Sec-Ch-Ua", `"Chromium";v="131", "Google Chrome";v="131"`)
	rDeskMobile1.Header.Set("Sec-Ch-Ua-Mobile", "?1")
	if iss := ClientHintIssuesWithIgnore(rDeskMobile1, true, nil); len(iss) == 0 {
		t.Fatal("Round 2 Bypass C: Sec-CH-UA-Mobile: ?1 on Windows desktop UA was not flagged")
	}

	rBadMobEnum, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rBadMobEnum.Header.Set("User-Agent", chromeWin)
	rBadMobEnum.Header.Set("Sec-Ch-Ua-Mobile", "true")
	if iss := ClientHintIssuesWithIgnore(rBadMobEnum, true, nil); len(iss) == 0 {
		t.Fatal("Round 2 Bypass C: non-RFC8941 Sec-CH-UA-Mobile: true was not flagged")
	}

	rFFMob, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rFFMob.Header.Set("User-Agent", firefoxLinux)
	rFFMob.Header.Set("Sec-Ch-Ua-Mobile", "?0")
	if iss := ClientHintIssuesWithIgnore(rFFMob, true, nil); len(iss) == 0 {
		t.Fatal("Round 2 Bypass C: Firefox UA sending Sec-CH-UA-Mobile was not flagged")
	}

	// Zero-FPR: Android Chrome "Request desktop site" sends Linux X11 UA + Sec-CH-UA-Mobile: ?1 + Sec-CH-UA-Platform: "Android" -> 0 issues!
	rAndroidDeskMode, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rAndroidDeskMode.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	rAndroidDeskMode.Header.Set("Sec-Ch-Ua", `"Chromium";v="131", "Google Chrome";v="131"`)
	rAndroidDeskMode.Header.Set("Sec-Ch-Ua-Mobile", "?1")
	rAndroidDeskMode.Header.Set("Sec-Ch-Ua-Platform", `"Android"`)
	if iss := ClientHintIssuesWithIgnore(rAndroidDeskMode, true, nil); len(iss) != 0 {
		t.Fatalf("Android Request-Desktop-Site with Sec-CH-UA-Mobile: ?1 falsely flagged: %v", iss)
	}
}

func TestRound3CurlCFFIDefaultNavProfileFirefoxGapAndElectronExemption(t *testing.T) {
	chromeWin := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	firefoxLinux := "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
	safariMac := "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"
	chromeHello := Hello{JA4: "t13d1516h2_8daaf6152771_b0da82dd1658", Family: FamBrowser}
	ffHello := Hello{JA4: "t13d1715h2_5b57614c22b0_3d5424432f57", Family: FamBrowser}

	// 1. #22 Item 1: curl_cffi(impersonate="chrome131") default navigation profile on POST/PUT/DELETE JSON API -> caught!
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		rDefaultCFFI, _ := http.NewRequest(method, "https://api.shop.vn/api/v1/orders", nil)
		rDefaultCFFI.Header.Set("User-Agent", chromeWin)
		rDefaultCFFI.Header.Set("Accept", "application/json")
		rDefaultCFFI.Header.Set("Accept-Language", "en-US,en;q=0.9")
		rDefaultCFFI.Header.Set("Content-Type", "application/json")
		rDefaultCFFI.Header.Set("Sec-Fetch-Mode", "navigate")
		rDefaultCFFI.Header.Set("Sec-Fetch-Dest", "document")
		rDefaultCFFI.Header.Set("Sec-Fetch-Site", "none")
		rDefaultCFFI.Header.Set("Sec-Fetch-User", "?1")
		rDefaultCFFI.Header.Set("Upgrade-Insecure-Requests", "1")
		rDefaultCFFI.Header.Set("Sec-Ch-Ua", `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`)
		rDefaultCFFI.Header.Set("Sec-Ch-Ua-Mobile", "?0")
		rDefaultCFFI.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
		if iss := ClientHintIssuesWithIgnore(rDefaultCFFI, true, nil); len(iss) == 0 {
			t.Fatalf("#22 Item 1: curl_cffi default navigation profile on %s JSON API was not caught", method)
		}
	}

	// Sec-Fetch-Site: none with Origin header on GET -> caught!
	rNoneOrigin, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
	rNoneOrigin.Header.Set("User-Agent", chromeWin)
	rNoneOrigin.Header.Set("Accept", "text/html")
	rNoneOrigin.Header.Set("Origin", "https://shop.vn")
	rNoneOrigin.Header.Set("Sec-Fetch-Mode", "navigate")
	rNoneOrigin.Header.Set("Sec-Fetch-Site", "none")
	rNoneOrigin.Header.Set("Sec-Fetch-Dest", "document")
	if iss := ClientHintIssuesWithIgnore(rNoneOrigin, true, nil); len(iss) == 0 {
		t.Fatal("#22 Item 1: Sec-Fetch-Site: none with Origin header was not caught")
	}

	// Upgrade-Insecure-Requests: 1 with Sec-Fetch-Mode: cors -> caught!
	rUIRCors, _ := http.NewRequest(http.MethodPost, "https://api.shop.vn/v1/orders", nil)
	rUIRCors.Header.Set("User-Agent", chromeWin)
	rUIRCors.Header.Set("Accept", "application/json")
	rUIRCors.Header.Set("Upgrade-Insecure-Requests", "1")
	rUIRCors.Header.Set("Sec-Fetch-Mode", "cors")
	rUIRCors.Header.Set("Sec-Fetch-Site", "same-origin")
	rUIRCors.Header.Set("Sec-Fetch-Dest", "empty")
	if iss := ClientHintIssuesWithIgnore(rUIRCors, true, nil); len(iss) == 0 {
		t.Fatal("#22 Item 1: Upgrade-Insecure-Requests: 1 with Sec-Fetch-Mode: cors was not caught")
	}

	// Partial Fetch-Metadata (only Sec-Fetch-Mode + Sec-Fetch-Site, missing Sec-Fetch-Dest) on Chrome/Firefox/Safari>=16.4 -> caught!
	for _, ua := range []string{chromeWin, firefoxLinux, safariMac} {
		rPartial, _ := http.NewRequest(http.MethodGet, "https://shop.vn/", nil)
		rPartial.Header.Set("User-Agent", ua)
		rPartial.Header.Set("Accept", "text/html")
		rPartial.Header.Set("Sec-Fetch-Mode", "navigate")
		rPartial.Header.Set("Sec-Fetch-Site", "same-origin")
		if iss := ClientHintIssuesWithIgnore(rPartial, true, nil); len(iss) == 0 {
			t.Fatalf("#22 Item 1: partial Fetch Metadata (missing Sec-Fetch-Dest) not caught for UA %q", ua)
		}
	}

	// Zero-FPR: real HTML <form method="POST"> navigation with application/x-www-form-urlencoded & multipart/form-data -> 0 issues!
	for _, formCT := range []string{"application/x-www-form-urlencoded", "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW", "text/plain; charset=UTF-8"} {
		rFormPost, _ := http.NewRequest(http.MethodPost, "https://shop.vn/login", nil)
		rFormPost.Header.Set("User-Agent", chromeWin)
		rFormPost.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		rFormPost.Header.Set("Content-Type", formCT)
		rFormPost.Header.Set("Origin", "https://shop.vn")
		rFormPost.Header.Set("Upgrade-Insecure-Requests", "1")
		rFormPost.Header.Set("Sec-Fetch-Mode", "navigate")
		rFormPost.Header.Set("Sec-Fetch-Site", "same-origin")
		rFormPost.Header.Set("Sec-Fetch-Dest", "document")
		rFormPost.Header.Set("Sec-Fetch-User", "?1")
		rFormPost.Header.Set("Sec-Ch-Ua", `"Google Chrome";v="131", "Chromium";v="131"`)
		rFormPost.Header.Set("Sec-Ch-Ua-Mobile", "?0")
		rFormPost.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
		if iss := ClientHintIssuesWithIgnore(rFormPost, true, nil); len(iss) != 0 {
			t.Fatalf("real HTML form POST (%s) falsely flagged: %v", formCT, iss)
		}
	}

	// 2. #22 Item 2: Firefox 133 UA + Firefox JA4 + Accept: application/json + Accept-Language, missing all Sec-Fetch-* -> caught!
	rFFJSONSpoof, _ := http.NewRequest(http.MethodPost, "https://api.shop.vn/api/v1/orders", nil)
	rFFJSONSpoof.Header.Set("User-Agent", firefoxLinux)
	rFFJSONSpoof.Header.Set("Accept", "application/json")
	rFFJSONSpoof.Header.Set("Accept-Language", "en-US,en;q=0.5")
	rFFJSONSpoof.Header.Set("Content-Type", "application/json")
	if iss := ImpersonatorIssues(rFFJSONSpoof, ffHello, true, nil); len(iss) == 0 {
		t.Fatal("#22 Item 2: Firefox 133 JA4 JSON POST missing all Sec-Fetch-* was not caught")
	}

	// 3. #22 Item 4: Electron (Slack/VSCode) and CefSharp desktop apps using main-process net.request -> 0% FPR!
	for _, embedUA := range []string{
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Slack/4.41.97 Chrome/130.0.6723.137 Electron/33.2.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 CefSharp/128.4.90",
	} {
		rEmbed, _ := http.NewRequest(http.MethodPost, "https://api.shop.vn/api/v1/sync", nil)
		rEmbed.Header.Set("User-Agent", embedUA)
		rEmbed.Header.Set("Accept", "application/json")
		rEmbed.Header.Set("Accept-Language", "en-US")
		if iss := ImpersonatorIssues(rEmbed, chromeHello, true, nil); len(iss) != 0 {
			t.Fatalf("#22 Item 4: Electron/CefSharp app falsely flagged in ImpersonatorIssues: %v", iss)
		}
	}

	// 4. #31 Item 2: Privileged WebExtensions (1Password, Bitwarden, Firefox/Safari extensions) sending POST fetch()
	//    with Sec-Fetch-Site: none, Sec-Fetch-Mode: cors, Sec-Fetch-Dest: empty, and extension Origin -> 0% FPR!
	for _, extOrigin := range []string{
		"chrome-extension://aeblfdkhhhdcdjpifhhbdiojplfjncoa",
		"moz-extension://94f1c2d3-4b5a-6789-abcd-ef0123456789",
		"safari-web-extension://12345678-ABCD-EF01-2345-6789ABCDEF01",
	} {
		rExt, _ := http.NewRequest(http.MethodPost, "https://api.shop.vn/api/v1/autofill", nil)
		rExt.Header.Set("User-Agent", chromeWin)
		rExt.Header.Set("Accept", "application/json")
		rExt.Header.Set("Content-Type", "application/json")
		rExt.Header.Set("Origin", extOrigin)
		rExt.Header.Set("Sec-Fetch-Site", "none")
		rExt.Header.Set("Sec-Fetch-Mode", "cors")
		rExt.Header.Set("Sec-Fetch-Dest", "empty")
		rExt.Header.Set("Sec-Ch-Ua", `"Google Chrome";v="131", "Chromium";v="131"`)
		rExt.Header.Set("Sec-Ch-Ua-Mobile", "?0")
		rExt.Header.Set("Sec-Ch-Ua-Platform", `"Windows"`)
		if iss := ClientHintIssuesWithIgnore(rExt, true, nil); len(iss) != 0 {
			t.Fatalf("#31 Item 2: WebExtension (%s) POST fetch() falsely flagged: %v", extOrigin, iss)
		}
	}
}

func TestRawWireFrameworkQuirksAndZeroFPRGuardrails(t *testing.T) {
	chrome131 := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	undiciHello := Hello{JA4: "t13d2411h2_c237806c6e3b_0123456789ab", Family: FamLibrary}
	browserHello := Hello{JA4: "t13d1516h2_8daaf6152771_b0da82dd1658", Family: FamBrowser, GREASE: true}

	// 1. CyberStrike BackendFetch: copied Sec-Fetch-Mode: navigate without Sec-CH-UA over Node undici TLS -> caught!
	rCS, _ := http.NewRequest(http.MethodGet, "https://app.acme.example/api/v1/users?id=1", nil)
	rCS.Header.Set("User-Agent", chrome131)
	rCS.Header.Set("Sec-Fetch-Site", "same-origin")
	rCS.Header.Set("Sec-Fetch-Mode", "navigate")
	repCS := InspectRawWire(rCS, undiciHello, true, nil)
	if !repCS.CyberStrikeBackendFetch || repCS.Stack != StackNodeUndici {
		t.Fatalf("expected CyberStrikeBackendFetch on Node undici + copied Sec-Fetch-*, got %+v", repCS)
	}

	// 1b. CyberStrike BackendFetch raw HTTP/1.1 body-bearing POST missing Host / Content-Length -> caught!
	rawPostNoCL := []byte("POST /api/v1/login HTTP/1.1\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/json\r\n\r\n{\"u\":\"admin\"}")
	if !HasRawHTTP1BodyMissingHostOrCL(rawPostNoCL) {
		t.Fatal("expected HasRawHTTP1BodyMissingHostOrCL=true when Content-Length omitted on body-bearing HTTP/1.1 POST")
	}
	rRawPost, _ := http.NewRequest(http.MethodPost, "https://app.acme.example/api/v1/login", strings.NewReader(`{"u":"a"}`))
	rRawPost.ProtoMajor = 1
	rRawPost.ContentLength = 9
	// Header["Content-Length"] omitted on wire while body bytes present
	repRaw := InspectRawWire(rRawPost, undiciHello, true, nil)
	if !repRaw.CyberStrikeBackendFetch || repRaw.Stack != StackRawSocket {
		t.Fatalf("expected CyberStrikeBackendFetch + StackRawSocket on HTTP/1.1 body POST lacking Content-Length header, got %+v", repRaw)
	}

	// 2. ARTEX go-mitmproxy: collapsed JA4_c == "ab7e3b40a677" + browser UA + strictly alphabetical HTTP/1.1 headers -> caught!
	artexJA4 := "t13d1911h1_8daaf6152771_ab7e3b40a677"
	if gotFam := ClassifyJA4(artexJA4); gotFam != FamAutomation {
		t.Fatalf("ClassifyJA4(ARTEX ab7e3b40a677) = %q, want %q", gotFam, FamAutomation)
	}
	rArtex, _ := http.NewRequest(http.MethodGet, "https://app.acme.example/dashboard", nil)
	rArtex.ProtoMajor = 1
	rArtex.Header.Set("User-Agent", chrome131)
	wireOrder := []string{"Host", "User-Agent", "Content-Length", "Accept", "Accept-Encoding", "Accept-Language", "Cookie", "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site"}
	if !IsArtexAlphabeticalHTTP1Order(wireOrder) {
		t.Fatal("expected IsArtexAlphabeticalHTTP1Order=true for ARTEX go-mitmproxy wire header sequence")
	}
	repArtex := InspectRawWireWithOrder(rArtex, Hello{JA4: artexJA4, Family: FamAutomation}, true, nil, wireOrder)
	if !repArtex.ArtexMITMProxy {
		t.Fatalf("expected ArtexMITMProxy=true, got %+v", repArtex)
	}

	// 3. Decepticon curl_cffi:
	//    (a) Chrome >=120 + Safari-only HTML Accept (missing image/webp & image/avif) + ko-KR Accept-Language
	//    (b) Truncated 2-part Chrome/124.0
	//    (c) Unexpanded Chrome/<CHROME_VER>
	rDec1, _ := http.NewRequest(http.MethodGet, "https://app.acme.example/", nil)
	rDec1.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36")
	rDec1.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	rDec1.Header.Set("Accept-Language", "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7")
	if rep := InspectRawWire(rDec1, browserHello, true, nil); !rep.DecepticonCurlCFFI {
		t.Fatalf("expected DecepticonCurlCFFI on Chrome+Safari-Accept+ko-KR mismatch, got %+v", rep)
	}
	for _, badUA := range []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/<CHROME_VER> Safari/537.36",
	} {
		rDec2, _ := http.NewRequest(http.MethodGet, "https://app.acme.example/", nil)
		rDec2.Header.Set("User-Agent", badUA)
		if rep := InspectRawWire(rDec2, browserHello, true, nil); !rep.DecepticonCurlCFFI {
			t.Fatalf("expected DecepticonCurlCFFI on UA %q, got %+v", badUA, rep)
		}
	}

	// 4. Strix Caido same-cookie Chrome/131 -> Chrome/125 downgrade helper -> caught!
	if !DetectStrixChromeDowngrade(131, 125) {
		t.Fatal("expected DetectStrixChromeDowngrade(131, 125) = true")
	}
	if DetectStrixChromeDowngrade(131, 132) || DetectStrixChromeDowngrade(124, 125) {
		t.Fatal("false positive in DetectStrixChromeDowngrade on normal upgrade")
	}

	// 5. Raw wire URI anomalies + F2-A Zero-FPR Guardrails:
	//    - Java Servlet `;jsessionid=` MUST score 0 anomalies!
	//    - Real Korean Chrome user (with image/avif,image/webp) MUST score 0 anomalies!
	//    - Next.js SSR cookie forward (Node undici without copied Sec-Fetch-*) MUST score 0 framework anomalies!
	rJava, _ := http.NewRequest(http.MethodGet, "https://erp.acme.com.vn/portal/home;jsessionid=9F2A8C11B0?tag=a&tag=b", nil)
	rJava.Header.Set("User-Agent", chrome131)
	rJava.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8")
	rJava.Header.Set("Accept-Language", "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7")
	repJava := InspectRawWire(rJava, browserHello, true, nil)
	if repJava.AnomMask != 0 || repJava.HasFrameworkAnomaly() {
		t.Fatalf("false positive on Java ;jsessionid= + real Korean Chrome + repeated key=val: %+v", repJava)
	}

	rSSR, _ := http.NewRequest(http.MethodGet, "https://api.acme.com/v1/session", nil)
	rSSR.Header.Set("User-Agent", "node")
	rSSR.Header.Set("Cookie", "session=valid_nextjs_ssr_cookie")
	rSSR.Header.Set("Accept", "application/json")
	repSSR := InspectRawWire(rSSR, undiciHello, true, nil)
	if repSSR.HasFrameworkAnomaly() || repSSR.AnomMask != 0 {
		t.Fatalf("false positive on Next.js SSR cookie forward: %+v", repSSR)
	}

	// Matrix `;admin=true`, `%2e`, `//`, and duplicate bare query key `?debug&debug` -> caught!
	rMatrix, _ := http.NewRequest(http.MethodGet, "https://api.acme.com//v1/%2e/users;admin=true?debug&debug", nil)
	rMatrix.RequestURI = "//v1/%2e/users;admin=true?debug&debug"
	repMatrix := InspectRawWire(rMatrix, undiciHello, true, nil)
	wantMask := RawAnomDoubleSlash | RawAnomDotSeg | RawAnomMatrixSemi | RawAnomDupBareKey
	if repMatrix.AnomMask&wantMask != wantMask {
		t.Fatalf("expected raw anomaly mask %08b, got %08b", wantMask, repMatrix.AnomMask)
	}

	// Zero-allocation check on clean HTTPS browser request.
	allocs := testing.AllocsPerRun(500, func() {
		_ = InspectRawWire(rJava, browserHello, true, nil)
	})
	if allocs != 0 {
		t.Fatalf("InspectRawWire allocated %.2f allocs/op, want 0", allocs)
	}
}

func TestJA4cDigestAndArtexGoMITMProxyHeaderOrderZeroFPR(t *testing.T) {
	// 1. JA4cDigest remains invariant across cipher/ALPN/SNI mutations by go-mitmproxy.
	for _, fp := range []string{
		"t13d1516h2_8daaf6152771_ab7e3b40a677",
		"t13d1911h1_9dc949149365_ab7e3b40a677",
		"t12i081100_48251071a934_ab7e3b40a677",
		"  t13d1516h2_8DAAF6152771_AB7E3B40A677  ",
	} {
		if got := JA4cDigest(fp); got != "ab7e3b40a677" {
			t.Fatalf("JA4cDigest(%q) = %q, want ab7e3b40a677", fp, got)
		}
	}
	for _, bad := range []string{
		"",
		"t13d1516h2_8daaf6152771",
		"t13d1516h2_8daaf6152771_short",
		"t13d1516h2_8daaf6152771_ab7e3b40zzzz",
		"t13d1516h2_8daaf6152771_ab7e3b40a677_extra",
	} {
		if got := JA4cDigest(bad); got != "" {
			t.Fatalf("JA4cDigest(%q) = %q, want empty", bad, got)
		}
	}

	// 2. go-mitmproxy canonical HTTP/1.1 orders (GET, POST with Content-Length, chunked Transfer-Encoding) -> true!
	mitmOrders := [][]string{
		{"Host", "User-Agent", "Accept", "Accept-Encoding", "Accept-Language", "Sec-Fetch-Mode"},
		{"Host", "User-Agent", "Content-Length", "Accept", "Accept-Encoding", "Content-Type", "Origin", "Sec-Ch-Ua"},
		{"Host", "User-Agent", "Transfer-Encoding", "Accept", "Accept-Language", "Cache-Control", "Cookie"},
	}
	for i, ord := range mitmOrders {
		if !IsArtexAlphabeticalHTTP1Order(ord) {
			t.Fatalf("mitmOrders[%d] (%v) expected true, got false", i, ord)
		}
	}

	// 3. Standard curl, Chrome, Firefox, Safari, Edge wire header orders -> false (0% FPR)!
	benignOrders := [][]string{
		// Standard curl
		{"Host", "User-Agent", "Accept"},
		{"Host", "User-Agent", "Accept", "Content-Type", "Content-Length"},
		// Real Chrome 131 HTTP/1.1 navigation
		{"Host", "Connection", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "Upgrade-Insecure-Requests", "User-Agent", "Accept", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Accept-Encoding", "Accept-Language"},
		// Real Firefox 133 HTTP/1.1 navigation (Accept-Language precedes Accept-Encoding; Upgrade-Insecure-Requests precedes Sec-Fetch-Dest)
		{"Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Connection", "Upgrade-Insecure-Requests", "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site"},
		// Real Safari 18 HTTP/1.1 navigation
		{"Host", "Accept", "Sec-Fetch-Site", "Cookie", "Sec-Fetch-Dest", "Accept-Language", "Sec-Fetch-Mode", "User-Agent", "Accept-Encoding", "Connection"},
		// Misplaced Host inside sorted tail
		{"User-Agent", "Accept", "Accept-Encoding", "Cookie", "Host", "Sec-Fetch-Mode"},
	}
	for i, ord := range benignOrders {
		if IsArtexAlphabeticalHTTP1Order(ord) {
			t.Fatalf("benignOrders[%d] (%v) triggered false positive!", i, ord)
		}
	}

	canonJA4 := "t13d1516h2_8daaf6152771_ab7e3b40a677"
	allocs := testing.AllocsPerRun(500, func() {
		_ = JA4cDigest(canonJA4)
		_ = IsArtexAlphabeticalHTTP1Order(mitmOrders[0])
		_ = IsArtexAlphabeticalHTTP1Order(benignOrders[2])
	})
	if allocs != 0 {
		t.Fatalf("JA4cDigest + IsArtexAlphabeticalHTTP1Order allocated %.2f allocs/op, want 0", allocs)
	}
}
