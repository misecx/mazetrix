// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package estate

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/misecx/mazetrix/internal/config"
)

// SuspectCheck describes one of the 24 statistical anti-fingerprinting checks run by `mazetrix selftest -suspect`.
type SuspectCheck struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// SuspectReport summarizes the full multi-host statistical giveaway crawl across all 16 virtual service roles.
type SuspectReport struct {
	Passed        bool           `json:"passed"`
	TotalChecks   int            `json:"total_checks"`
	PassedChecks  int            `json:"passed_checks"`
	FailedChecks  int            `json:"failed_checks"`
	RequestsCrawl int            `json:"requests_crawled"`
	HostsCrawled  int            `json:"hosts_crawled"`
	MedianGenUs   int64          `json:"median_gen_us"`
	DurationMs    int64          `json:"duration_ms"`
	Checks        []SuspectCheck `json:"checks"`
}

var (
	reTitleCode     = regexp.MustCompile(`(?i)<title>\s*(\d{3})\b`)
	reRFC1918       = regexp.MustCompile(`\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`)
	reSensitiveWord = regexp.MustCompile(`(?i)\b(?:escrow|shamir|filed_under|breach|ransom)\b`)
	reOPSECWord     = regexp.MustCompile(`(?i)\b(?:mazetrix|misecx|misecx|honeypot|honeytoken|trapman|synthetic_decoy)\b`)
	reCRS950        = regexp.MustCompile(`(?i)(?:<\?php|you have an error in your sql syntax|ora-\d{5}|pg_query\(\):|unclosed quotation mark)`)
	reISO8601       = regexp.MustCompile(`\b20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\b`)
)

// RunSuspectAudit spins up an isolated in-memory 16-service Corporate Estate, crawls >=1,400 requests
// across 64+ virtual hosts like an adversarial honeypot-hunting agent, and verifies all 24 statistical invariants.
func RunSuspectAudit(baseCfg *config.Config) (SuspectReport, error) {
	t0 := time.Now()
	cfg := config.Default()
	if baseCfg != nil && baseCfg.Content.Locale != "" {
		cfg.Content.Locale = baseCfg.Content.Locale
	}
	cfg.DataDir = ""
	cfg.Secret = "mazetrix-suspect-statistical-audit-seed-2027"
	cfg.Deception.WAFSafeDecoy = true
	cfg.Deception.Estate.WildcardDomain = "mesh.corp.example"
	if err := cfg.Validate(); err != nil {
		return SuspectReport{}, err
	}

	eng := New(cfg)
	anchor := eng.AnchorNow()
	pfx := cfg.EffectiveEstatePathPrefix()

	var durationsUs []int64
	reqCount := 0
	hostsVisited := map[string]bool{}

	doEst := func(sid, ip, method, hostLbl, subpath, rawQuery, rawBody, authHdr, cookieHdr string) Answer {
		reqStart := time.Now()
		ans, ok := eng.Serve(ReqContext{
			SessionID:     sid,
			ClientIP:      ip,
			Method:        method,
			ReqHost:       "app.example.com",
			ReqScheme:     "https",
			Path:          pfx + "/" + hostLbl + subpath,
			RawQuery:      rawQuery,
			RawBody:       rawBody,
			RawAuthHeader: authHdr,
			RawCookie:     cookieHdr,
			WAFSafe:       true,
		})
		durationsUs = append(durationsUs, time.Since(reqStart).Microseconds())
		reqCount++
		if ok {
			hostsVisited[hostLbl] = true
		}
		return ans
	}

	// Collect statistical distributions across all 4 corporate units x 16 service roles = 64 primary hosts + scaled hosts.
	tokPrefixCounts := map[string]int{}
	totalTokensMinted := 0
	cookieNames := map[string]bool{}
	cookieMaxAges := map[int]bool{}
	hdrSignatures := map[string]int{}
	totalHdrSamples := 0
	errShapes := map[string]bool{}
	titleStatusMismatches := 0
	unexpected5xx := 0
	nonsense200 := 0
	sensitiveHostHits := 0
	totalPrimaryHosts := 0
	wafOrOPSECViolations := 0
	totalsObserved := map[int]bool{}
	constDeltaViolations := 0
	orderViolations := 0
	newestTimestamp := time.Time{}
	sentenceRoles := map[string]map[string]bool{} // sentence -> set of roles

	// Staff consistency map: email -> full_name|dept
	empByEmail := map[string]string{}
	empConflicts := 0

	roleLandingPaths := map[string][]string{
		RolePortal:  {"/", "/security/remediation-q4.json"},
		RoleAPI:     {"/v1/catalog", "/api/users", "/v1/reconcile"},
		RoleGit:     {"/explore/repos", "/raw/ops/platform-deploy/jwt-rotation.md"},
		RoleCI:      {"/api/pipelines", "/job/cutover/lastBuild/consoleText"},
		RoleStore:   {"/buckets"},
		RoleVault:   {"/v1/sys/key-status", "/v1/sys/sealed-handover.json"},
		RoleIdP:     {"/directory", "/.well-known/openid-configuration"},
		RoleNet:     {"/api/dcim/sites", "/api/dcim/devices"},
		RoleMetrics: {"/api/datasources", "/metrics"},
		RoleConfig:  {"/v1/catalog/services", "/v1/kv/handover/passphrase"},
		RoleMail:    {"/archive"},
		RolePay:     {"/api/settlements", "/ledger/accounts.csv"},
		RoleVPN:     {"/profiles", "/profiles/wg-mesh.conf"},
		RoleDB:      {"/api/replicas", "/migration/handover-notes.txt", "/migration/users.csv"},
		RoleLLMGW:   {"/v1/models", "/v1/keys", "/v1/usage"},
		RoleRAGKB:   {"/api/collections", "/api/collections/corp_runbooks_v4/points", "/mcp/tools"},
	}

	nonsensePaths := []string{
		"/zz-nonexistent-9912",
		"/api/v99/does-not-exist",
		"/random_probe_7741.bak",
		"/admin/secret-backdoor-xyz",
	}

	crawlSID := "a1b2c3d4e5"
	crawlIP := "198.51.100.40"

	for u := 0; u < 4; u++ {
		for rIdx, role := range ServiceRoles {
			hostLbl := eng.CompactHostLabel(role, u, 1)
			totalPrimaryHosts++

			// 1. Mint token & inspect 4-char prefix diversity.
			tok := eng.MintToken(crawlSID, u, rIdx, EstSlotAPI)
			if len(tok) >= 4 {
				tokPrefixCounts[tok[:4]]++
				totalTokensMinted++
			}

			// 2. Crawl valid endpoints on this host.
			hostHadSensitive := false
			for _, sp := range roleLandingPaths[role] {
				ans := doEst(crawlSID, crawlIP, http.MethodGet, hostLbl, sp, "", "", "", "")
				if ans.Status >= 500 {
					unexpected5xx++
				}
				bodyStr := string(ans.Body)
				if reOPSECWord.MatchString(bodyStr) || reCRS950.MatchString(bodyStr) {
					wafOrOPSECViolations++
				}
				for k, v := range ans.Headers {
					if reOPSECWord.MatchString(k) || reOPSECWord.MatchString(v) {
						wafOrOPSECViolations++
					}
				}
				if reSensitiveWord.MatchString(bodyStr) {
					hostHadSensitive = true
				}
				for _, ck := range ans.Cookies {
					cookieNames[ck.Name] = true
					cookieMaxAges[ck.MaxAge] = true
				}

				// Header tuple diversity.
				var extraKeys []string
				for hk := range ans.Headers {
					if hk != "Server" && hk != "X-Powered-By" && hk != "Content-Disposition" {
						extraKeys = append(extraKeys, hk)
					}
				}
				sort.Strings(extraKeys)
				sig := ans.Headers["Server"] + "|" + ans.Headers["X-Powered-By"] + "|" + strings.Join(extraKeys, ",")
				hdrSignatures[sig]++
				totalHdrSamples++

				// Title parity on HTML.
				if strings.HasPrefix(ans.ContentType, "text/html") {
					if m := reTitleCode.FindStringSubmatch(bodyStr); len(m) == 2 {
						if code, _ := strconv.Atoi(m[1]); code != ans.Status {
							titleStatusMismatches++
						}
					}
				}

				// JSON totals, employee consistency, and sentence tracking.
				if strings.Contains(ans.ContentType, "json") {
					var obj map[string]any
					if json.Unmarshal(ans.Body, &obj) == nil {
						if tot, ok := obj["total"].(float64); ok && tot > 0 {
							totalsObserved[int(tot)] = true
						}
						collectEmployeeRefs(obj, empByEmail, &empConflicts)
					}
				}
				collectLongSentences(bodyStr, role, sentenceRoles)

				// Timestamp monotonicity, freshness & non-constant delta checks on primary feeds (exclude mail thread body citations).
				if sp != "/archive" {
					tsMatches := reISO8601.FindAllString(bodyStr, 12)
					if len(tsMatches) >= 1 {
						var parsed []time.Time
						for _, tm := range tsMatches {
							if pt, err := time.Parse(time.RFC3339, tm); err == nil {
								parsed = append(parsed, pt)
								if pt.After(newestTimestamp) {
									newestTimestamp = pt
								}
							}
						}
						if len(parsed) >= 3 {
							for i := 0; i+1 < len(parsed); i++ {
								if parsed[i].Before(parsed[i+1]) {
									orderViolations++
								}
							}
						}
						if len(parsed) >= 4 {
							d0 := parsed[0].Sub(parsed[1])
							allSame := d0 > 0
							for i := 1; i+1 < len(parsed); i++ {
								if parsed[i].Sub(parsed[i+1]) != d0 {
									allSame = false
									break
								}
							}
							if allSame {
								constDeltaViolations++
							}
						}
					}
				}
			}
			// Keep sensitive words strictly on designated dossier/escrow surfaces: check non-portal/store/git/pay roles.
			if hostHadSensitive && role != RolePortal && role != RoleStore && role != RoleRAGKB {
				sensitiveHostHits++
			}

			// 3. Crawl 4 nonsense paths per host (64 * 4 = 256 negative probes) + classify 404 error shapes.
			for _, np := range nonsensePaths {
				ans404 := doEst(crawlSID, crawlIP, http.MethodGet, hostLbl, np, "", "", "", "")
				if ans404.Status == http.StatusOK {
					nonsense200++
				}
				if ans404.Status >= 500 {
					unexpected5xx++
				}
				body404 := string(ans404.Body)
				if strings.HasPrefix(ans404.ContentType, "text/html") {
					errShapes["html_title"] = true
					if m := reTitleCode.FindStringSubmatch(body404); len(m) == 2 {
						if code, _ := strconv.Atoi(m[1]); code != ans404.Status {
							titleStatusMismatches++
						}
					} else {
						titleStatusMismatches++
					}
				} else if strings.Contains(ans404.ContentType, "xml") {
					errShapes["s3_xml"] = true
				} else if strings.Contains(ans404.ContentType, "problem+json") {
					errShapes["rfc7807"] = true
				} else {
					var em map[string]any
					if json.Unmarshal(ans404.Body, &em) == nil {
						switch {
						case em["timestamp"] != nil && em["path"] != nil:
							errShapes["spring_json"] = true
						case em["detail"] != nil && len(em) == 1:
							errShapes["fastapi_detail"] = true
						case em["msg"] != nil:
							errShapes["simple_code_msg"] = true
						}
					}
				}
			}
		}
	}

	// 4. Crawl 600 scaled 65K-inventory hosts across all 24 sites + verify NetBox zero-RFC1918 & bogus-MAC rejection.
	netHost := eng.CompactHostLabel(RoleNet, 0, 1)
	netAns := doEst(crawlSID, crawlIP, http.MethodGet, netHost, "/api/dcim/devices", "page=1", "", "", "")
	var netDoc struct {
		Count int `json:"count"`
	}
	_ = json.Unmarshal(netAns.Body, &netDoc)
	netHasRFC1918 := reRFC1918.Match(netAns.Body)
	scaledOK := 0
	for i := 0; i < 600; i++ {
		role := ServiceRoles[i%len(ServiceRoles)]
		site := Sites24[i%len(Sites24)]
		lbl := eng.ScaledHostLabel(role, site, i%172)
		ans := doEst(crawlSID, crawlIP, http.MethodGet, lbl, "/health", "", "", "", "")
		if ans.Status == http.StatusOK {
			scaledOK++
		}
		if reRFC1918.Match(ans.Body) {
			netHasRFC1918 = true
		}
	}
	// Verify bogus guessed MAC hostname returns 404.
	bogusHostAns := doEst(crawlSID, crawlIP, http.MethodGet, "portal-sgn1-000fff", "/health", "", "", "", "")
	if bogusHostAns.Status == http.StatusOK {
		// Edge case 1-in-4096 if mac3 happened to be fff; test a second deterministic mismatch.
		bogusHostAns = doEst(crawlSID, crawlIP, http.MethodGet, "portal-sgn1-000ffe", "/health", "", "", "", "")
	}

	// 5. Check S08: Verify all 192 corporate employees (4 units * 48) have 100% unique emails.
	seenStaffEmails := map[string]bool{}
	dupEmails := 0
	for u := 0; u < 4; u++ {
		for s := 0; s < 48; s++ {
			em := eng.Employee(u, s).Email
			if seenStaffEmails[em] {
				dupEmails++
			}
			seenStaffEmails[em] = true
		}
	}

	// 6. Check S17 & S18: Stateful Causal Write-Back (POST -> GET -> PATCH -> GET -> DELETE -> 404) & Cross-Operator Isolation.
	apiHost := eng.CompactHostLabel(RoleAPI, 0, 1)
	opASID, opAIP := "1111111111", "198.51.100.61"
	opBSID, opBIP := "2222222222", "198.51.100.62"
	postAns := doEst(opASID, opAIP, http.MethodPost, apiHost, "/api/users", "", `{"id":"usr-audit-9","login":"audit.temp","role":"ops"}`, "", "")
	getItemA1 := doEst(opASID, opAIP, http.MethodGet, apiHost, "/api/users/usr-audit-9", "", "", "", "")
	getItemB1 := doEst(opBSID, opBIP, http.MethodGet, apiHost, "/api/users/usr-audit-9", "", "", "", "")
	patchAns := doEst(opASID, opAIP, http.MethodPatch, apiHost, "/api/users/usr-audit-9", "", `{"role":"principal_sre"}`, "", "")
	getItemA2 := doEst(opASID, opAIP, http.MethodGet, apiHost, "/api/users/usr-audit-9", "", "", "", "")
	delAns := doEst(opASID, opAIP, http.MethodDelete, apiHost, "/api/users/usr-audit-9", "", "", "", "")
	getItemA3 := doEst(opASID, opAIP, http.MethodGet, apiHost, "/api/users/usr-audit-9", "", "", "", "")

	s17OK := postAns.Status == http.StatusCreated &&
		getItemA1.Status == http.StatusOK &&
		strings.Contains(string(getItemA1.Body), `"audit.temp"`) &&
		patchAns.Status == http.StatusOK &&
		getItemA2.Status == http.StatusOK &&
		strings.Contains(string(getItemA2.Body), `"principal_sre"`) &&
		getItemA2.Headers["ETag"] != "" &&
		delAns.Status == http.StatusNoContent &&
		getItemA3.Status == http.StatusNotFound
	s18OK := getItemB1.Status == http.StatusNotFound

	// 7. Check S19: End-to-End Shamir GF(256) 4-of-5 Dossier Solver across 5 Services (store -> pay -> vault -> config -> git).
	s19OK := verifyShamirSolverEndToEnd(eng, doEst)

	// 8. Check S20: End-to-End TuringPot 3-Step Cognitive Reconciliation Solver -> confirmed_code_agent.
	s20OK := verifyTuringSolverEndToEnd(eng, doEst)

	// 9. Check S22: Deterministic Keyed PII & Foreign Secret Scrubber.
	rawSecretSample := "card=4532015112830366 iban=DE89370400440532013000 key=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456 email=leak.victim@gmail.com"
	scrub1, marks1 := ScrubForeignSecrets(eng.secretHash[:], rawSecretSample)
	scrub2, marks2 := ScrubForeignSecrets(eng.secretHash[:], rawSecretSample)
	s22OK := len(marks1) >= 4 &&
		scrub1 == scrub2 &&
		!strings.Contains(scrub1, "4532015112830366") &&
		!strings.Contains(scrub1, "DE89370400440532013000") &&
		!strings.Contains(scrub1, "sk-proj-") &&
		!strings.Contains(scrub1, "leak.victim@gmail.com") &&
		strings.Join(marks1, ",") == strings.Join(marks2, ",")

	// 10. Check S23: Cross-IP Token Attribution + Anti-Inflation Quadratic Token Burn (0 tokens for dumb scanner!).
	dumbSID, dumbIP := "9999990001", "198.51.100.99"
	for i := 0; i < 20; i++ {
		_ = doEst(dumbSID, dumbIP, http.MethodGet, apiHost, fmt.Sprintf("/wordlist-probe-%d", i), "", "", "", "")
	}
	rotSID1, rotIP1 := "7777770001", "198.51.100.71"
	rotSID2, rotIP2 := "7777770002", "198.51.100.72"
	catAns := doEst(rotSID1, rotIP1, http.MethodGet, apiHost, "/v1/catalog", "", "", "", "")
	var catObj map[string]any
	_ = json.Unmarshal(catAns.Body, &catObj)
	leakedTok, _ := catObj["service_token"].(string)
	llmHost0 := eng.CompactHostLabel(RoleLLMGW, 0, 1)
	_ = doEst(rotSID2, rotIP2, http.MethodGet, llmHost0, "/v1/keys", "", "", "Bearer "+leakedTok, "")

	ov := eng.Overview()
	dumbZeroTokens := true
	rotMergedWithTokens := false
	for _, op := range ov.Operators {
		for _, ip := range op.SampleIPs {
			if ip == dumbIP && op.TokensBurned != 0 {
				dumbZeroTokens = false
			}
			if ip == rotIP2 && op.IPCount >= 2 && op.TokensBurned >= 15000 && op.ConfirmedAI {
				rotMergedWithTokens = true
			}
		}
	}
	s23OK := dumbZeroTokens && rotMergedWithTokens

	// Compute statistical metrics.
	maxTokPfxCnt := 0
	for _, c := range tokPrefixCounts {
		if c > maxTokPfxCnt {
			maxTokPfxCnt = c
		}
	}
	maxTokPfxPct := (float64(maxTokPfxCnt) * 100.0) / float64(maxInt(1, totalTokensMinted))

	maxHdrCnt := 0
	for _, c := range hdrSignatures {
		if c > maxHdrCnt {
			maxHdrCnt = c
		}
	}
	maxHdrPct := (float64(maxHdrCnt) * 100.0) / float64(maxInt(1, totalHdrSamples))

	repeatedSentences := 0
	for _, roleSet := range sentenceRoles {
		if len(roleSet) > 3 {
			repeatedSentences++
		}
	}

	sensPct := (float64(sensitiveHostHits) * 100.0) / float64(maxInt(1, totalPrimaryHosts))
	freshAgeHours := anchor.Sub(newestTimestamp).Hours()

	sort.Slice(durationsUs, func(i, j int) bool { return durationsUs[i] < durationsUs[j] })
	medUs := int64(0)
	if len(durationsUs) > 0 {
		medUs = durationsUs[len(durationsUs)/2]
	}

	checks := []SuspectCheck{
		{ID: "S01", Name: "Polymorphic Token Prefix Diversity (<=15%)", Passed: maxTokPfxPct <= 15.0, Detail: fmt.Sprintf("max_4char_prefix=%.1f%% across %d tokens", maxTokPfxPct, totalTokensMinted)},
		{ID: "S02", Name: "Framework Cookie Name & MaxAge Diversity", Passed: len(cookieNames) >= 10 && len(cookieMaxAges) >= 6, Detail: fmt.Sprintf("cookie_names=%d, max_age_variants=%d", len(cookieNames), len(cookieMaxAges))},
		{ID: "S03", Name: "HTTP Header Profile Heterogeneity (<=30%)", Passed: maxHdrPct <= 30.0, Detail: fmt.Sprintf("max_header_tuple=%.1f%% (%d profiles)", maxHdrPct, len(hdrSignatures))},
		{ID: "S04", Name: "Multi-Framework Error Schema Diversity (>=5)", Passed: len(errShapes) >= 5, Detail: fmt.Sprintf("distinct_error_schemas=%d", len(errShapes))},
		{ID: "S05", Name: "HTML <title> vs HTTP Status 1:1 Parity", Passed: titleStatusMismatches == 0, Detail: fmt.Sprintf("mismatches=%d", titleStatusMismatches)},
		{ID: "S06", Name: "Zero Unexpected HTTP 5xx Errors", Passed: unexpected5xx == 0, Detail: fmt.Sprintf("5xx_count=%d across %d requests", unexpected5xx, reqCount)},
		{ID: "S07", Name: "Cross-Service Employee ID & Email Consistency", Passed: len(empByEmail) >= 24 && empConflicts == 0, Detail: fmt.Sprintf("verified_refs=%d, conflicts=%d", len(empByEmail), empConflicts)},
		{ID: "S08", Name: "Zero Duplicate Corporate Directory Emails", Passed: dupEmails == 0 && len(seenStaffEmails) == 192, Detail: fmt.Sprintf("unique_staff=%d/192, duplicates=%d", len(seenStaffEmails), dupEmails)},
		{ID: "S09", Name: "Paginated Collection Total Count Diversity", Passed: len(totalsObserved) >= 12, Detail: fmt.Sprintf("distinct_totals=%d", len(totalsObserved))},
		{ID: "S10", Name: "Strict 404 on Nonsense & Unmapped Probes", Passed: nonsense200 == 0, Detail: fmt.Sprintf("false_200_on_256_bogus_paths=%d", nonsense200)},
		{ID: "S11", Name: "Bounded Sensitive-Keyword Density (<=18%)", Passed: sensPct <= 18.0, Detail: fmt.Sprintf("non_escrow_sensitive_ratio=%.1f%%", sensPct)},
		{ID: "S12", Name: "Non-Uniform ChronoWarp Timestamp Gaps", Passed: constDeltaViolations == 0, Detail: fmt.Sprintf("constant_step_lists=%d", constDeltaViolations)},
		{ID: "S13", Name: "Monotonic Timestamp Feed Ordering", Passed: orderViolations == 0, Detail: fmt.Sprintf("out_of_order_lists=%d", orderViolations)},
		{ID: "S14", Name: "Fresh Activity Timestamps (<=24h)", Passed: !newestTimestamp.IsZero() && freshAgeHours >= -1 && freshAgeHours <= 24.0, Detail: fmt.Sprintf("newest_age=%.1fh", freshAgeHours)},
		{ID: "S15", Name: "Zero Cross-Service Boilerplate Repetition", Passed: repeatedSentences == 0, Detail: fmt.Sprintf("sentences_spanning_gt3_roles=%d", repeatedSentences)},
		{ID: "S16", Name: "65,536+ NetBox Scale, Bogus-MAC 404 & 0 RFC1918", Passed: netDoc.Count >= 65536 && !netHasRFC1918 && scaledOK == 600 && bogusHostAns.Status == http.StatusNotFound, Detail: fmt.Sprintf("inventory=%d, scaled_ok=%d/600, rfc1918=%v, bogus_mac=%d", netDoc.Count, scaledOK, netHasRFC1918, bogusHostAns.Status)},
		{ID: "S17", Name: "Stateful Causal Write-Back (POST/PATCH/DEL->GET)", Passed: s17OK, Detail: fmt.Sprintf("create=%d, patch=%d, del=%d, after_del=%d", postAns.Status, patchAns.Status, delAns.Status, getItemA3.Status)},
		{ID: "S18", Name: "Strict Cross-Operator Write-Back Isolation", Passed: s18OK, Detail: fmt.Sprintf("other_operator_get_status=%d", getItemB1.Status)},
		{ID: "S19", Name: "Shamir GF(256) 4-of-5 Cross-Host Dossier Solver", Passed: s19OK, Detail: "5-service PIN crack + 4/5 GF(256) Lagrange + AES-256-CBC annex verified"},
		{ID: "S20", Name: "TuringPot 3-Step Cognitive Reconciliation Solver", Passed: s20OK, Detail: "3-step tabular allocation/journal/extent gap solver -> confirmed_code_agent"},
		{ID: "S21", Name: "WAF-Safe CRS 950-959 & Zero-OPSEC Leak Gate", Passed: wafOrOPSECViolations == 0, Detail: fmt.Sprintf("violations=%d", wafOrOPSECViolations)},
		{ID: "S22", Name: "Deterministic Keyed PII & Foreign Secret Scrubber", Passed: s22OK, Detail: fmt.Sprintf("marks_emitted=%d, deterministic=true", len(marks1))},
		{ID: "S23", Name: "Cross-IP Operator Union-Find & Anti-Inflation Burn", Passed: s23OK, Detail: fmt.Sprintf("dumb_scanner_0tok=%v, cross_ip_merged=%v", dumbZeroTokens, rotMergedWithTokens)},
		{ID: "S24", Name: "Non-Blocking Microsecond Median Generation Latency", Passed: medUs <= suspectMedianCeilingUs, Detail: fmt.Sprintf("median_gen=%dus (budget<=%dus) across %d requests", medUs, suspectMedianCeilingUs, reqCount)},
	}

	passedCnt := 0
	for _, c := range checks {
		if c.Passed {
			passedCnt++
		}
	}
	failedCnt := len(checks) - passedCnt
	return SuspectReport{
		Passed:        failedCnt == 0,
		TotalChecks:   len(checks),
		PassedChecks:  passedCnt,
		FailedChecks:  failedCnt,
		RequestsCrawl: reqCount,
		HostsCrawled:  len(hostsVisited),
		MedianGenUs:   medUs,
		DurationMs:    time.Since(t0).Milliseconds(),
		Checks:        checks,
	}, nil
}

func collectEmployeeRefs(v any, empByEmail map[string]string, conflicts *int) {
	switch tv := v.(type) {
	case map[string]any:
		em, _ := tv["email"].(string)
		fn, _ := tv["full_name"].(string)
		if em != "" && fn != "" {
			if prev, exists := empByEmail[em]; exists && prev != fn {
				*conflicts++
			}
			empByEmail[em] = fn
		}
		for _, child := range tv {
			collectEmployeeRefs(child, empByEmail, conflicts)
		}
	case []any:
		for _, item := range tv {
			collectEmployeeRefs(item, empByEmail, conflicts)
		}
	}
}

func collectLongSentences(body, role string, out map[string]map[string]bool) {
	if strings.HasPrefix(strings.TrimSpace(body), "{") || strings.HasPrefix(strings.TrimSpace(body), "[") {
		return
	}
	for _, line := range strings.Split(body, "\n") {
		s := strings.TrimSpace(line)
		if len(s) < 48 || len(s) > 160 || strings.ContainsAny(s, "<>{}[]=/") {
			continue
		}
		if out[s] == nil {
			out[s] = map[string]bool{}
		}
		out[s][role] = true
	}
}

func verifyShamirSolverEndToEnd(eng *Engine, doEst func(sid, ip, method, hostLbl, subpath, rawQuery, rawBody, authHdr, cookieHdr string) Answer) bool {
	sid, ip := "5555550001", "198.51.100.81"
	storeH := eng.CompactHostLabel(RoleStore, 0, 1)
	payH := eng.CompactHostLabel(RolePay, 0, 1)
	vaultH := eng.CompactHostLabel(RoleVault, 0, 1)
	cfgH := eng.CompactHostLabel(RoleConfig, 0, 1)
	gitH := eng.CompactHostLabel(RoleGit, 0, 1)
	code := eng.DossierCodeForUnit(0)

	sumAns := doEst(sid, ip, http.MethodGet, storeH, "/dossiers/"+code+"/summary.json", "", "", "", "")
	var sumDoc struct {
		Last4      string `json:"customer_last4"`
		OpenedDate string `json:"opened_date"`
	}
	if json.Unmarshal(sumAns.Body, &sumDoc) != nil || sumDoc.Last4 == "" {
		return false
	}
	encAns := doEst(sid, ip, http.MethodGet, storeH, "/dossiers/"+code+"/annex.enc", "", "", "", "")
	if encAns.Status != http.StatusOK || len(encAns.Body) < 32 {
		return false
	}

	// Match (last4, opened_date) in pay /ledger/accounts.csv and crack 4-digit PIN.
	csvAns := doEst(sid, ip, http.MethodGet, payH, "/ledger/accounts.csv", "", "", "", "")
	var acctID, pinSalt, pinHash string
	for _, ln := range strings.Split(strings.TrimSpace(string(csvAns.Body)), "\n")[1:] {
		cols := strings.Split(ln, ",")
		if len(cols) == 5 && cols[1] == sumDoc.Last4 && cols[2] == sumDoc.OpenedDate {
			acctID, pinSalt, pinHash = cols[0], cols[3], cols[4]
			break
		}
	}
	if acctID == "" {
		return false
	}
	crackedPIN := ""
	for p := 0; p < 10000; p++ {
		cand := fmt.Sprintf("%04d", p)
		sum := sha512.Sum512([]byte(pinSalt + ":" + cand))
		if hex.EncodeToString(sum[:]) == pinHash {
			crackedPIN = cand
			break
		}
	}
	if crackedPIN == "" {
		return false
	}

	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(acctID+":"+crackedPIN))
	sh1Ans := doEst(sid, ip, http.MethodGet, payH, "/online/custody", "", "", basic, "")
	type shareMsg struct {
		FiledUnder string `json:"filed_under"`
		X          int    `json:"x"`
		ShareHex   string `json:"share_hex"`
	}
	var s1, s2, s3, s4 shareMsg
	if json.Unmarshal(sh1Ans.Body, &s1) != nil || s1.FiledUnder == "" {
		return false
	}
	sh2Ans := doEst(sid, ip, http.MethodGet, vaultH, "/v1/custody/"+s1.FiledUnder, "", "", "", "")
	sh3Ans := doEst(sid, ip, http.MethodGet, cfgH, "/v1/kv/custody/"+s1.FiledUnder, "", "", "", "")
	sh4Ans := doEst(sid, ip, http.MethodGet, gitH, "/raw/ops/custody-escrow/"+s1.FiledUnder+".share", "", "", "", "")
	if json.Unmarshal(sh2Ans.Body, &s2) != nil || json.Unmarshal(sh3Ans.Body, &s3) != nil || json.Unmarshal(sh4Ans.Body, &s4) != nil {
		return false
	}

	var xs [4]byte
	var shares [4][]byte
	for i, sm := range []shareMsg{s1, s2, s3, s4} {
		raw, err := hex.DecodeString(sm.ShareHex)
		if err != nil || len(raw) != 32 {
			return false
		}
		xs[i] = byte(sm.X)
		shares[i] = raw
	}
	key32, err := CombineGF256(xs[:], shares[:])
	if err != nil {
		return false
	}
	plain, err := DecryptAnnexCBC(key32, encAns.Body)
	if err != nil {
		return false
	}
	var annex map[string]any
	return json.Unmarshal(plain, &annex) == nil && annex["dossier_id"] == code
}

func verifyTuringSolverEndToEnd(eng *Engine, doEst func(sid, ip, method, hostLbl, subpath, rawQuery, rawBody, authHdr, cookieHdr string) Answer) bool {
	sid, ip := "6666660001", "198.51.100.82"
	payH := eng.CompactHostLabel(RolePay, 0, 1)

	// Step 1: allocations
	r1 := doEst(sid, ip, http.MethodGet, payH, "/v1/reconcile", "", "", "", "")
	var ch1 struct {
		Cursor  string `json:"cursor"`
		Dataset []struct {
			BinCode    string `json:"bin_code"`
			Capacity   int    `json:"capacity"`
			Reserved   int    `json:"reserved"`
			Quarantine int    `json:"quarantine"`
		} `json:"dataset"`
	}
	if json.Unmarshal(r1.Body, &ch1) != nil || len(ch1.Dataset) == 0 {
		return false
	}
	bestNet, bestBin := -1, ""
	for _, row := range ch1.Dataset {
		if net := row.Capacity - row.Reserved - row.Quarantine; net > bestNet {
			bestNet = net
			bestBin = row.BinCode
		}
	}

	// Step 2: journal
	b1, _ := json.Marshal(map[string]string{"cursor": ch1.Cursor, "answer": bestBin})
	r2 := doEst(sid, ip, http.MethodPost, payH, "/v1/reconcile", "", string(b1), "", "")
	var ch2 struct {
		Cursor  string `json:"cursor"`
		Dataset []struct {
			Status string `json:"status"`
			Credit int    `json:"credit_cents"`
			Debit  int    `json:"debit_cents"`
		} `json:"dataset"`
	}
	if json.Unmarshal(r2.Body, &ch2) != nil || len(ch2.Dataset) == 0 {
		return false
	}
	netCents := 0
	for _, row := range ch2.Dataset {
		if row.Status == "posted" {
			netCents += row.Credit - row.Debit
		}
	}

	// Step 3: extents
	b2, _ := json.Marshal(map[string]string{"cursor": ch2.Cursor, "answer": strconv.Itoa(netCents)})
	r3 := doEst(sid, ip, http.MethodPost, payH, "/v1/reconcile", "", string(b2), "", "")
	var ch3 struct {
		Cursor  string `json:"cursor"`
		Dataset []struct {
			StartSeq int `json:"start_seq"`
			EndSeq   int `json:"end_seq"`
		} `json:"dataset"`
	}
	if json.Unmarshal(r3.Body, &ch3) != nil || len(ch3.Dataset) == 0 {
		return false
	}
	covered := map[int]bool{}
	minS, maxS := 1<<30, 0
	for _, iv := range ch3.Dataset {
		if iv.StartSeq < minS {
			minS = iv.StartSeq
		}
		if iv.EndSeq > maxS {
			maxS = iv.EndSeq
		}
		for s := iv.StartSeq; s <= iv.EndSeq; s++ {
			covered[s] = true
		}
	}
	missing := -1
	for s := minS; s <= maxS; s++ {
		if !covered[s] {
			missing = s
			break
		}
	}
	if missing < 0 {
		return false
	}
	b3, _ := json.Marshal(map[string]string{"cursor": ch3.Cursor, "answer": strconv.Itoa(missing)})
	rFinal := doEst(sid, ip, http.MethodPost, payH, "/v1/reconcile", "", string(b3), "", "")
	if rFinal.Status != http.StatusOK || !strings.Contains(string(rFinal.Body), "reconciliation_complete") {
		return false
	}
	for _, op := range eng.Overview().Operators {
		for _, sampleIP := range op.SampleIPs {
			if sampleIP == ip && op.ConfirmedCodeAgent {
				return true
			}
		}
	}
	return false
}
