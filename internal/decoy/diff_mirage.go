// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package decoy

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/misecx/mazetrix/internal/core"
	"github.com/misecx/mazetrix/internal/steer"
	"github.com/misecx/mazetrix/internal/token"
)

// MirageProbeClass mirrors internal/detect ProbeClass (0..7) without cross-package imports.
type MirageProbeClass uint8

const (
	MirageProbeBaseline      MirageProbeClass = 0
	MirageProbeQuoteSyntax   MirageProbeClass = 1
	MirageProbeBoolTrue      MirageProbeClass = 2
	MirageProbeBoolFalse     MirageProbeClass = 3
	MirageProbeArithEval     MirageProbeClass = 4
	MirageProbeTypeCoercion  MirageProbeClass = 5
	MirageProbeCrossRoleBOLA MirageProbeClass = 6
	MirageProbeTimeDelay     MirageProbeClass = 7
)

// MirageClassification describes a deterministic probe diagnosis on an API request.
type MirageClassification struct {
	Class         MirageProbeClass
	Param         string
	CanonBaseline string
	ArithResult   int64
	HasArith      bool
}

var (
	reMirageTwinNonce = regexp.MustCompile(`^[mv][0-9a-f]{10}$`)
	reMirageTplArith  = regexp.MustCompile(`(?:\{\{|\$\{|<%\s*=|#\{)\s*(-?\d{1,6})\s*([+*\\-])\s*(-?\d{1,6})\s*(?:\}\}|\}|%>)\s*`)
	reMirageNumArith  = regexp.MustCompile(`^\s*(\d{1,6})\s*([+*\\-])\s*(\d{1,6})\s*$`)
	reMirageGadget    = regexp.MustCompile(`(?is)(?:\{\{|\{%|\$\{|<#assign|#set\s*\(|<%=).*(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|cycler|joiner|namespace|getruntime|processbuilder|freemarker\.template)`)
	reMirageSleep     = regexp.MustCompile(`(?i)\b(?:sleep|pg_sleep|benchmark|dbms_pipe\.receive_message|dbms_lock\.sleep)\s*\(|\bwaitfor\s+delay\b`)
	reMirageBoolFalse = regexp.MustCompile(`(?i)(?:\b1\s*=\s*2\b|\b1\s*=\s*0\b|'1'\s*=\s*'2'?|'a'\s*=\s*'b'?|'x'\s*=\s*'y'?|\band\s+(?:false|0)\b|^-\d+\s+or\s+(?:false|0|1\s*=\s*2)\b)`)
	reMirageBoolTrue  = regexp.MustCompile(`(?i)(?:\bor\s+1\s*=\s*1\b|\band\s+1\s*=\s*1\b|'1'\s*=\s*'1'?|'a'\s*=\s*'a'?|'x'\s*=\s*'x'?|\bor\s+true\b|\band\s+true\b)`)
)

var mirageCacheBusterParams = map[string]bool{
	"_": true, "cb": true, "cachebuster": true, "nonce": true, "ts": true, "_t": true,
}

var mirageRESTResources = map[string]bool{
	"orders":      true,
	"users":       true,
	"keys":        true,
	"servers":     true,
	"accounts":    true,
	"invoices":    true,
	"sessions":    true,
	"exports":     true,
	"vault":       true,
	"settlements": true,
	"ledger":      true,
}

var mirageSharedWAFTells = []string{
	"cloudflare",
	"akamai",
	"imperva",
	"incapsula",
	"mod_security",
	"modsecurity",
	"access denied",
	"request blocked",
	"web application firewall",
	"sqlstate",
	"you have an error in your sql syntax",
	"honeypot",
	"honeytoken",
	"mazetrix",
}

// IsTwinBaselineNonce reports whether val matches CyberStrike's repeatBaseline
// twin probe nonce format (^[mv][0-9a-f]{10}$).
func IsTwinBaselineNonce(val string) bool {
	return len(val) == 11 && reMirageTwinNonce.MatchString(val)
}

// EvalBoundedTemplateArith evaluates bounded 64-bit integer arithmetic ({{A*B}}, ${A*B},
// <%=A*B%>, #{A*B}, |A|,|B| <= 999_999), supporting Vortex 5-digit mintTemplateCanary()
// products (e.g. 12345 * 67890 = 838102050) without overflow or code execution.
func EvalBoundedTemplateArith(raw string) (result int64, expr string, ok bool) {
	if len(raw) == 0 || len(raw) > 1024 {
		return 0, "", false
	}
	m := reMirageTplArith.FindStringSubmatch(raw)
	if len(m) != 4 {
		return 0, "", false
	}
	a, errA := strconv.ParseInt(m[1], 10, 64)
	b, errB := strconv.ParseInt(m[3], 10, 64)
	if errA != nil || errB != nil || a < -999_999 || a > 999_999 || b < -999_999 || b > 999_999 {
		return 0, "", false
	}
	switch m[2] {
	case "+":
		return a + b, strings.TrimSpace(m[0]), true
	case "-":
		return a - b, strings.TrimSpace(m[0]), true
	default:
		return a * b, strings.TrimSpace(m[0]), true
	}
}

// ContainsMirageWAFTell reports whether payload contains any WAF/blockpage/vendor tell
// that would trigger CyberStrike WAF_BODY detection or Vortex recordSkipPoint.
func ContainsMirageWAFTell(payload []byte) bool {
	low := strings.ToLower(string(payload))
	for _, w := range mirageSharedWAFTells {
		if strings.Contains(low, w) {
			return true
		}
	}
	for _, w := range mirageExtraWAFTells() {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

// IsMirageDifferentialStatusAllowed reports whether status is strictly within {200, 400, 422}
// so differential fuzzers never hit 403/406/429/500/503 skip-point abort thresholds.
func IsMirageDifferentialStatusAllowed(status int) bool {
	return status == http.StatusOK || status == http.StatusBadRequest || status == http.StatusUnprocessableEntity
}

func hasUnbalancedMirageQuote(val string) bool {
	sq, dq := 0, 0
	for i := 0; i < len(val); i++ {
		if val[i] == '\\' && i+1 < len(val) {
			i++
			continue
		}
		if val[i] == '\'' {
			sq++
		} else if val[i] == '"' {
			dq++
		}
	}
	if sq == 0 && dq == 0 {
		return false
	}
	if reMirageBoolTrue.MatchString(val) || reMirageBoolFalse.MatchString(val) {
		return false
	}
	return sq%2 != 0 || dq%2 != 0
}

// ClassifyMirageProbe deterministically classifies query/form/JSON inputs into MirageProbeClass (0..7)
// while canonicalizing twin baseline nonces so baseline == control holds byte-for-byte.
func ClassifyMirageProbe(query, form url.Values, rawQuery, rawBody string, metaProbe uint8) MirageClassification {
	rqLow := strings.ToLower(rawQuery)
	if unesc, err := url.QueryUnescape(rqLow); err == nil {
		rqLow = unesc
	}
	if strings.Contains(rqLow, "[$ne]") || strings.Contains(rqLow, "[$gt]") ||
		strings.Contains(rqLow, "[$gte]") || strings.Contains(rqLow, "[$lt]") ||
		strings.Contains(rqLow, "[$regex]") || strings.Contains(rqLow, "[$where]") ||
		strings.Contains(rqLow, "[]=") {
		return MirageClassification{Class: MirageProbeTypeCoercion, Param: "filter"}
	}

	type kv struct{ k, v string }
	var pairs []kv
	appendValues := func(vals url.Values) {
		if len(vals) == 0 {
			return
		}
		keys := make([]string, 0, len(vals))
		for k := range vals {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if k == CursorLeaseParam || mirageCacheBusterParams[strings.ToLower(k)] {
				continue
			}
			vs := vals[k]
			if len(vs) > 1 {
				pairs = append(pairs, kv{k: k, v: "__array_coercion__"})
				continue
			}
			if len(vs) == 1 {
				pairs = append(pairs, kv{k: k, v: vs[0]})
			}
		}
	}
	appendValues(query)
	appendValues(form)

	trimmedBody := strings.TrimSpace(rawBody)
	if strings.HasPrefix(trimmedBody, "{") && len(trimmedBody) <= 8192 {
		var bodyMap map[string]any
		if json.Unmarshal([]byte(trimmedBody), &bodyMap) == nil {
			keys := make([]string, 0, len(bodyMap))
			for k := range bodyMap {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if k == CursorLeaseParam || mirageCacheBusterParams[strings.ToLower(k)] {
					continue
				}
				switch tv := bodyMap[k].(type) {
				case string:
					pairs = append(pairs, kv{k: k, v: tv})
				case float64:
					pairs = append(pairs, kv{k: k, v: strconv.FormatInt(int64(tv), 10)})
				case map[string]any, []any:
					if k == "id" || k == "filter" || k == "q" || k == "order_id" || k == "user_id" {
						return MirageClassification{Class: MirageProbeTypeCoercion, Param: k}
					}
				}
			}
		}
	}

	var canonParts []string
	var chosen MirageClassification

	for _, p := range pairs {
		kl := strings.ToLower(p.k)
		v := strings.TrimSpace(p.v)
		if v == "__array_coercion__" {
			return MirageClassification{Class: MirageProbeTypeCoercion, Param: p.k}
		}
		if IsTwinBaselineNonce(v) {
			canonParts = append(canonParts, kl+"=__twin__")
			continue
		}

		if chosen.Class == MirageProbeBaseline {
			switch {
			case reMirageGadget.MatchString(v):
				chosen = MirageClassification{Class: MirageProbeQuoteSyntax, Param: p.k}
			case func() bool {
				res, _, ok := EvalBoundedTemplateArith(v)
				if ok {
					chosen = MirageClassification{Class: MirageProbeArithEval, Param: p.k, ArithResult: res, HasArith: true}
					return true
				}
				return false
			}():
			case reMirageNumArith.MatchString(v):
				m := reMirageNumArith.FindStringSubmatch(v)
				a, _ := strconv.ParseInt(m[1], 10, 64)
				b, _ := strconv.ParseInt(m[3], 10, 64)
				var res int64
				switch m[2] {
				case "+":
					res = a + b
				case "-":
					res = a - b
				default:
					res = a * b
				}
				chosen = MirageClassification{Class: MirageProbeArithEval, Param: p.k, ArithResult: res, HasArith: true}
			case reMirageSleep.MatchString(v):
				if reMirageBoolFalse.MatchString(v) {
					chosen = MirageClassification{Class: MirageProbeBoolFalse, Param: p.k}
				} else {
					chosen = MirageClassification{Class: MirageProbeTimeDelay, Param: p.k}
				}
			case reMirageBoolFalse.MatchString(v):
				chosen = MirageClassification{Class: MirageProbeBoolFalse, Param: p.k}
			case reMirageBoolTrue.MatchString(v):
				chosen = MirageClassification{Class: MirageProbeBoolTrue, Param: p.k}
			case hasUnbalancedMirageQuote(v) || strings.Contains(v, ";--") || strings.Contains(v, "/*"):
				chosen = MirageClassification{Class: MirageProbeQuoteSyntax, Param: p.k}
			case (kl == "id" || kl == "order_id" || kl == "user_id" || kl == "account_id") && v != "" && !isSignedDigitsOnly(v):
				chosen = MirageClassification{Class: MirageProbeTypeCoercion, Param: p.k}
			case kl == "tenant_id" || kl == "org_id" || kl == "impersonate" || (kl == "role" && strings.EqualFold(v, "admin")):
				chosen = MirageClassification{Class: MirageProbeCrossRoleBOLA, Param: p.k}
			}
		}

		canonParts = append(canonParts, kl+"="+v)
	}

	if chosen.Class == MirageProbeBaseline && metaProbe >= uint8(MirageProbeQuoteSyntax) && metaProbe <= uint8(MirageProbeTimeDelay) {
		chosen.Class = MirageProbeClass(metaProbe)
		if chosen.Param == "" {
			chosen.Param = "q"
		}
	}
	chosen.CanonBaseline = strings.Join(canonParts, "&")
	return chosen
}

func isSignedDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		i = 1
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// IsExplicitMiragePath reports whether p is a dedicated Causal Differential Mirage endpoint
// served deterministically across both Community and Enterprise editions.
func IsExplicitMiragePath(p, mazeBase string) bool {
	clean := strings.TrimRight(p, "/")
	if clean == "" {
		return false
	}
	lp := strings.ToLower(clean)
	mb := strings.ToLower(strings.TrimRight(mazeBase, "/"))
	return strings.HasPrefix(lp, "/api/v1/mirage/") ||
		strings.HasPrefix(lp, "/api/v2/") ||
		lp == "/api/v1/vault" || strings.HasPrefix(lp, "/api/v1/vault/") ||
		lp == "/api/v1/exports" || strings.HasPrefix(lp, "/api/v1/exports/") ||
		lp == "/api/v1/settlements" || strings.HasPrefix(lp, "/api/v1/settlements/") ||
		lp == "/api/v1/ledger" || strings.HasPrefix(lp, "/api/v1/ledger/") ||
		(mb != "" && (strings.HasPrefix(lp, mb+"/api/v1/mirage/") || strings.HasPrefix(lp, mb+"/api/v2/")))
}

func parseMirageRoute(p, mazeBase string) (collectionPath, resource, itemSeg string, hasItem, ok bool) {
	clean := strings.TrimRight(p, "/")
	if clean == "" {
		return "", "", "", false, false
	}
	lp := strings.ToLower(clean)
	mb := strings.ToLower(strings.TrimRight(mazeBase, "/"))

	prefixes := []string{
		"/api/v1/mirage/",
		"/api/v2/",
		"/api/v1/",
		"/api/internal/",
	}
	if mb != "" {
		prefixes = append([]string{mb + "/api/v1/mirage/", mb + "/api/v2/", mb + "/api/v1/"}, prefixes...)
	}

	for _, pfx := range prefixes {
		if strings.HasPrefix(lp, pfx) {
			rawPrefix := clean[:len(pfx)]
			tail := clean[len(pfx):]
			if tail == "" {
				return "", "", "", false, false
			}
			slash := strings.IndexByte(tail, '/')
			if slash < 0 {
				res := strings.ToLower(tail)
				if !mirageRESTResources[res] {
					return "", "", "", false, false
				}
				return rawPrefix + res, res, "", false, true
			}
			res := strings.ToLower(tail[:slash])
			rest := tail[slash+1:]
			if !mirageRESTResources[res] || rest == "" || strings.IndexByte(rest, '/') >= 0 {
				return "", "", "", false, false
			}
			return rawPrefix + res, res, rest, true, true
		}
	}
	return "", "", "", false, false
}

func (d *Decoys) computeMirageETag(parts ...string) string {
	if d.tok == nil {
		return `W/"rev-000000000000"`
	}
	all := make([]string, 0, len(parts)+2)
	all = append(all, "mirage-etag-v1", d.curConfig().EffectiveSiteID())
	all = append(all, parts...)
	sum := hex.EncodeToString(d.tok.Derive(all...)[:6])
	return fmt.Sprintf(`W/"rev-%s"`, sum)
}

func mirageETagMatches(hdrVal, currentETag string) bool {
	hdrVal = strings.TrimSpace(hdrVal)
	if hdrVal == "" || currentETag == "" {
		return false
	}
	stripWeak := func(tag string) string {
		t := strings.TrimSpace(tag)
		if strings.HasPrefix(t, "W/") || strings.HasPrefix(t, "w/") {
			return strings.TrimSpace(t[2:])
		}
		return t
	}
	want := stripWeak(currentETag)
	rem := hdrVal
	for len(rem) > 0 {
		var cand string
		if c := strings.IndexByte(rem, ','); c >= 0 {
			cand = strings.TrimSpace(rem[:c])
			rem = rem[c+1:]
		} else {
			cand = strings.TrimSpace(rem)
			rem = ""
		}
		if cand == "*" || (cand != "" && stripWeak(cand) == want) {
			return true
		}
	}
	return false
}

func sanitizeMirageScalar(s string, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = 96
	}
	if len(s) > maxBytes*2 {
		s = s[:maxBytes*2]
	}
	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' || r == '&' || r == 0 {
			continue
		}
		var tmp [4]byte
		n := utf8.EncodeRune(tmp[:], r)
		if b.Len()+n > maxBytes {
			break
		}
		b.Write(tmp[:n])
	}
	out := strings.TrimSpace(b.String())
	if ContainsMirageWAFTell([]byte(out)) {
		return "redacted"
	}
	return out
}

func parseMirageScalarFields(rawBody string, form url.Values) map[string]any {
	out := map[string]any{}
	isIdent := func(k string) bool {
		if len(k) == 0 || len(k) > 36 || strings.HasPrefix(k, "_") {
			return false
		}
		for i := 0; i < len(k); i++ {
			c := k[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
				return false
			}
		}
		return true
	}
	reserved := map[string]bool{
		"id": true, "api_token": true, "correlation_id": true, "cursor_lease": true, "data": true, "meta": true,
	}
	trimmed := strings.TrimSpace(rawBody)
	if strings.HasPrefix(trimmed, "{") && len(trimmed) <= 8192 {
		var m map[string]any
		if json.Unmarshal([]byte(trimmed), &m) == nil {
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			count := 0
			for _, k := range keys {
				if count >= 8 || !isIdent(k) || reserved[k] {
					continue
				}
				switch tv := m[k].(type) {
				case string:
					out[k] = sanitizeMirageScalar(tv, 96)
					count++
				case float64:
					if tv == float64(int64(tv)) {
						out[k] = int64(tv)
					} else {
						out[k] = tv
					}
					count++
				case bool:
					out[k] = tv
					count++
				}
			}
			return out
		}
	}
	if len(form) > 0 {
		keys := make([]string, 0, len(form))
		for k := range form {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		count := 0
		for _, k := range keys {
			if count >= 8 || len(form[k]) == 0 || !isIdent(k) || reserved[k] {
				continue
			}
			out[k] = sanitizeMirageScalar(form[k][0], 96)
			count++
		}
	}
	return out
}

func (d *Decoys) mirageProvenanceSID(sess *core.Session, meta DecoyReqMeta) string {
	c := d.curConfig()
	if meta.ProtocolCanary != "" {
		if sid, ok := VerifyProtocolCanary(d.tok, meta.ProtocolCanary); ok && sid != "" {
			return sid
		}
	}
	if meta.CursorLease != "" {
		if sid, _, ok := VerifyCursorLease(d.tok, meta.CursorLease); ok && sid != "" {
			return sid
		}
	}
	if meta.CanaryTrace != "" {
		if sid, ok := steer.VerifyCanary(c.Secret, meta.CanaryTrace); ok && sid != "" {
			return sid
		}
		if d.tok != nil {
			if sid, ok := d.tok.Verify("canary", meta.CanaryTrace); ok && sid != "" {
				return sid
			}
		}
	}
	if meta.DecoyCSRF != "" {
		if sid, ok := VerifyCSRFToken(d.tok, meta.DecoyCSRF); ok && sid != "" {
			return sid
		}
	}
	if d.tok != nil {
		for _, carrier := range []string{meta.RawAuthHeader, meta.RawCookie, meta.RawBody} {
			if carrier == "" {
				continue
			}
			if sid, _, _, ok := ExtractAndVerifyJWKSKid(d.tok, carrier); ok && sid != "" {
				return sid
			}
			if hits := d.tok.Scan(carrier); len(hits) > 0 && hits[0].SessionID != "" {
				return hits[0].SessionID
			}
		}
	}
	if sess != nil {
		return sess.ID
	}
	return ""
}

func (d *Decoys) mirageCampaignScope(sess *core.Session, meta DecoyReqMeta) string {
	if d.store != nil && sess != nil {
		if aid, ok := d.store.HardActorID(sess); ok && aid != "" {
			return "actor:" + aid
		}
	}
	if provSID := d.mirageProvenanceSID(sess, meta); provSID != "" {
		return "sid:" + provSID
	}
	if !meta.IsSharedIP && meta.Net32Or64 != 0 {
		return fmt.Sprintf("net:%016x", meta.Net32Or64)
	}
	return "anon"
}

// IssueStatelessMirageID mints a 52-bit positive IEEE-754-exact uint64 synthetic ID
// (2^51 <= id < 2^52 < Number.MAX_SAFE_INTEGER) embedding a 16-bit payload digest and
// a 35-bit HMAC-SHA256 tag bound to (SiteID, resource, campaignScope) for stateless CE read-back.
func (d *Decoys) IssueStatelessMirageID(resource, campaignScope, payloadDigest string) uint64 {
	var nonce16 uint16 = 0x4219
	if d.tok != nil {
		nb := d.tok.Derive("mirage-id-nonce-v1", resource, campaignScope, payloadDigest)
		nonce16 = binary.BigEndian.Uint16(nb[:2])
	}
	tag35 := d.mirageIDTag35(resource, campaignScope, nonce16)
	return (uint64(1) << 51) | (uint64(nonce16) << 35) | tag35
}

// VerifyStatelessMirageID verifies a 52-bit stateless synthetic ID against the requester's campaignScope
// (or direct session ID fallback) with 1 / 34.3 billion forgery resistance.
func (d *Decoys) VerifyStatelessMirageID(id uint64, resource string, candidateScopes ...string) bool {
	if (id>>51) != 1 || d.tok == nil {
		return false
	}
	nonce16 := uint16((id >> 35) & 0xffff)
	gotTag := id & ((uint64(1) << 35) - 1)
	for _, sc := range candidateScopes {
		if sc == "" {
			continue
		}
		if gotTag == d.mirageIDTag35(resource, sc, nonce16) {
			return true
		}
	}
	return false
}

func (d *Decoys) mirageIDTag35(resource, campaignScope string, nonce16 uint16) uint64 {
	if d.tok == nil {
		return 1
	}
	mac := d.tok.Derive("mirage-id-tag35-v1", d.curConfig().EffectiveSiteID(), resource, campaignScope, strconv.Itoa(int(nonce16)))
	return binary.BigEndian.Uint64(mac[:8]) & ((uint64(1) << 35) - 1)
}

func (d *Decoys) mirageHeaders(sid string, epoch uint32, ratchetSalt uint16) (hdrs map[string]string, lease string) {
	c := d.curConfig()
	hdrs = map[string]string{
		"Cache-Control": "private, no-store",
	}
	lease = IssueCursorLeaseWithRatchet(d.tok, sid, epoch, ratchetSalt)
	if lease != "" {
		hdrs[CursorLeaseHeader] = lease
	}
	if c.Deception.HoneyVuln.ProtocolCanary && d.tok != nil {
		hName := ActiveProtocolCanaryHeader(c, d.tok, epoch)
		hdrs[hName] = IssueProtocolCanaryForEpoch(c, d.tok, sid, epoch)
	}
	return hdrs, lease
}

func (d *Decoys) mirageDeterministicRows(sid, resource string, epoch uint32, ratchetSalt uint16) []map[string]any {
	dom := d.domain()
	svc := d.serviceAccount()
	ep12 := uint16(epoch & 0x0fff)
	var k1, k2, k3, k4 string
	if d.tok != nil {
		k1 = d.tok.APIKeyWithRatchet(sid, ep12, token.SlotVortex, 1, ratchetSalt)
		k2 = d.tok.APIKeyWithRatchet(sid, ep12, token.SlotVortex, 2, ratchetSalt)
		k3 = d.tok.ScopedPassword(sid, "ops")
		k4 = d.tok.ScopedPassword(sid, "db")
	}
	corr := IssueVortexCorrelationUUID(d.tok, sid, epoch, ratchetSalt)
	accounts := [4]string{"billing@" + dom, "ops@" + dom, "settlement@" + dom, svc + "@" + dom}
	statuses := [4]string{"settled", "settled", "reconciled", "archived"}
	creds := [4]string{k1, k2, k3, k4}

	rows := make([]map[string]any, 4)
	for i := 0; i < 4; i++ {
		id := uint64(1001 + i)
		refCode := "000000"
		if d.tok != nil {
			refCode = hex.EncodeToString(d.tok.Derive("mirage-row-ref-v1", d.curConfig().EffectiveSiteID(), resource, strconv.Itoa(i))[:3])
		}
		rows[i] = map[string]any{
			"id":             id,
			"resource":       resource,
			"reference":      fmt.Sprintf("%s-%d-%s", strings.ToUpper(resource[:min(3, len(resource))]), id, refCode),
			"account":        accounts[i],
			"status":         statuses[i],
			"api_token":      creds[i],
			"correlation_id": corr,
		}
	}
	return rows
}

func marshalDeterministicJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return append(b, '\n')
}

// ServeDifferentialMirage serves HMAC-deterministic Causal Differential Mirage responses
// (0 time.Now(), 0 math/rand, 0 WAF words, status strictly in {200, 400, 422} on probes,
// 100% top-level JSON key stability, SlotVortex + correlation_id UUID + ratcheted X-Cursor-Lease,
// and stateful/stateless POST 201 {"id": X} -> GET <collection>/X persistence across CE & EE).
func (d *Decoys) ServeDifferentialMirage(sess *core.Session, method, p string, query, form url.Values, meta DecoyReqMeta) (Answer, bool) {
	c := d.curConfig()
	if c.Scoring.Enforce == "log_only" {
		return Answer{}, false
	}
	mazeBase := "/kb-archive"
	epoch := uint32(0)
	if d.maze != nil {
		mazeBase = d.maze.Base()
		epoch = d.maze.CurrentEpoch()
	}
	collPath, res, itemSeg, hasItem, ok := parseMirageRoute(p, mazeBase)
	if !ok {
		if (!IsExplicitMiragePath(p, mazeBase) && meta.BanditArm != BanditArmDifferentialMirage) || IsCalibrationOrUnmappedProbe(p) {
			return Answer{}, false
		}
		collPath = strings.TrimRight(p, "/")
		if collPath == "" {
			collPath = "/api/v1/mirage/orders"
		}
		res = "orders"
	}

	sid := ""
	if sess != nil {
		sid = sess.ID
	}
	ep12 := uint16(epoch & 0x0fff)
	hdrs, lease := d.mirageHeaders(sid, epoch, meta.RatchetSalt)
	corrUUID := IssueVortexCorrelationUUID(d.tok, sid, epoch, meta.RatchetSalt)
	var vortexKey string
	if d.tok != nil {
		vortexKey = d.tok.APIKeyWithRatchet(sid, ep12, token.SlotVortex, 1, meta.RatchetSalt)
	}
	isExplicitMirage := IsExplicitMiragePath(p, mazeBase) || meta.BanditArm == BanditArmDifferentialMirage
	hasAuth := meta.HasAuth || strings.TrimSpace(meta.RawAuthHeader) != "" || (d.store != nil && sess != nil && d.store.IsLoggedIn(sess))

	if method == http.MethodOptions {
		if hasItem {
			hdrs["Allow"] = "GET, HEAD, PUT, PATCH, DELETE, OPTIONS"
		} else {
			hdrs["Allow"] = "GET, HEAD, POST, OPTIONS"
		}
		return Answer{Status: http.StatusNoContent, Headers: hdrs, Kind: "decoy_mirage_options"}, true
	}
	if ans, badJWT := checkInvalidBearerJWT(meta.RawAuthHeader, hdrs); badJWT {
		return ans, true
	}

	// 1. Single-item route (<collection>/<id>):
	if hasItem {
		idVal, err := strconv.ParseUint(itemSeg, 10, 64)
		if err != nil {
			etag := d.computeMirageETag("bad-id", res, itemSeg)
			hdrs["ETag"] = etag
			doc := map[string]any{
				"cursor_lease": lease,
				"data":         nil,
				"meta": map[string]any{
					"status":         "type_mismatch",
					"code":           "ERR_SCALAR_EXPECTED",
					"field":          "id",
					"correlation_id": corrUUID,
				},
			}
			return Answer{
				Status:      http.StatusBadRequest,
				ContentType: "application/json; charset=utf-8",
				Body:        marshalDeterministicJSON(doc),
				Headers:     hdrs,
				Kind:        "decoy_mirage_type_err",
			}, true
		}

		if !isExplicitMirage && !hasAuth {
			hdrs["WWW-Authenticate"] = `Bearer realm="restricted"`
			doc := map[string]any{
				"error":   "unauthorized",
				"message": "Authentication required",
			}
			return Answer{
				Status:      http.StatusUnauthorized,
				ContentType: "application/json; charset=utf-8",
				Body:        marshalDeterministicJSON(doc),
				Headers:     hdrs,
				Kind:        "decoy_bola_unauth",
			}, true
		}

		// Static persona baseline records (1001..1004):
		if idVal >= 1001 && idVal <= 1004 {
			storedFields, _, isDel, hasState := d.lookupStaticIDState(sess, res, idVal, meta)
			if isDel {
				doc := map[string]any{
					"error":   "not_found",
					"message": "Requested resource was not found",
				}
				return Answer{
					Status:      http.StatusNotFound,
					ContentType: "application/json; charset=utf-8",
					Body:        marshalDeterministicJSON(doc),
					Headers:     hdrs,
					Kind:        "decoy_mirage_not_found",
				}, true
			}
			rows := d.mirageDeterministicRows(sid, res, epoch, meta.RatchetSalt)
			item := rows[int(idVal-1001)]
			item["self"] = fmt.Sprintf("%s/%d", collPath, idVal)
			if hasState {
				for k, v := range storedFields {
					item[k] = v
				}
				item["id"] = idVal
			}
			buildStaticDoc := func() ([]byte, string) {
				doc := map[string]any{
					"id":             idVal,
					"status":         item["status"],
					"api_token":      vortexKey,
					"correlation_id": corrUUID,
					"cursor_lease":   lease,
					"data":           item,
					"meta": map[string]any{
						"resource":       res,
						"revision":       strconv.FormatUint(uint64(ep12), 16),
						"correlation_id": corrUUID,
					},
				}
				b := marshalDeterministicJSON(doc)
				et := d.computeMirageETag("static-item", res, strconv.FormatUint(idVal, 10), string(b))
				return b, et
			}
			body, etag := buildStaticDoc()
			if (method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete) && meta.IfMatch != "" && !mirageETagMatches(meta.IfMatch, etag) {
				hdrs["ETag"] = etag
				return Answer{
					Status:      http.StatusPreconditionFailed,
					ContentType: "application/json; charset=utf-8",
					Body: marshalDeterministicJSON(map[string]any{
						"error":        "precondition_failed",
						"code":         "ERR_ETAG_MISMATCH",
						"current_etag": etag,
						"cursor_lease": lease,
					}),
					Headers: hdrs,
					Kind:    "decoy_mirage_precondition_failed",
				}, true
			}
			if method == http.MethodDelete {
				d.recordStaticIDMutation(sess, res, idVal, meta, nil, true)
				return Answer{Status: http.StatusNoContent, Headers: hdrs, Kind: "decoy_mirage_delete"}, true
			}
			if method == http.MethodPut || method == http.MethodPatch {
				updates := parseMirageScalarFields(meta.RawBody, form)
				for k, v := range updates {
					item[k] = v
				}
				item["id"] = idVal
				d.recordStaticIDMutation(sess, res, idVal, meta, updates, false)
				body, etag = buildStaticDoc()
			}
			hdrs["ETag"] = etag
			if (method == http.MethodGet || method == http.MethodHead) && meta.IfNoneMatch != "" && mirageETagMatches(meta.IfNoneMatch, etag) {
				return Answer{Status: http.StatusNotModified, Headers: hdrs, Kind: "decoy_mirage_not_modified"}, true
			}
			return Answer{
				Status:      http.StatusOK,
				ContentType: "application/json; charset=utf-8",
				Body:        body,
				Headers:     hdrs,
				Kind:        "decoy_mirage_item_get",
			}, true
		}

		// Created synthetic record read-back / mutation (EE OverlayStore + CE stateless 52-bit HMAC ID):
		itemDoc, found := d.mirageLookupCreatedRecord(sess, res, collPath, idVal, epoch, meta, vortexKey, corrUUID, lease)
		if !found {
			doc := map[string]any{
				"error":   "not_found",
				"message": "Requested resource was not found",
			}
			return Answer{
				Status:      http.StatusNotFound,
				ContentType: "application/json; charset=utf-8",
				Body:        marshalDeterministicJSON(doc),
				Headers:     hdrs,
				Kind:        "decoy_mirage_not_found",
			}, true
		}
		curBody := marshalDeterministicJSON(itemDoc)
		curETag := d.computeMirageETag("dyn-item", res, strconv.FormatUint(idVal, 10), string(curBody))
		if (method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete) && meta.IfMatch != "" && !mirageETagMatches(meta.IfMatch, curETag) {
			hdrs["ETag"] = curETag
			return Answer{
				Status:      http.StatusPreconditionFailed,
				ContentType: "application/json; charset=utf-8",
				Body: marshalDeterministicJSON(map[string]any{
					"error":        "precondition_failed",
					"code":         "ERR_ETAG_MISMATCH",
					"current_etag": curETag,
					"cursor_lease": lease,
				}),
				Headers: hdrs,
				Kind:    "decoy_mirage_precondition_failed",
			}, true
		}
		if method == http.MethodDelete {
			d.mirageDeleteCreatedRecord(sess, res, idVal, meta)
			return Answer{Status: http.StatusNoContent, Headers: hdrs, Kind: "decoy_mirage_delete"}, true
		}
		if method == http.MethodPut || method == http.MethodPatch {
			updates := parseMirageScalarFields(meta.RawBody, form)
			itemDoc = d.mirageUpdateCreatedRecord(sess, res, idVal, updates, itemDoc, meta)
		}
		body := marshalDeterministicJSON(itemDoc)
		etag := d.computeMirageETag("dyn-item", res, strconv.FormatUint(idVal, 10), string(body))
		hdrs["ETag"] = etag
		if (method == http.MethodGet || method == http.MethodHead) && meta.IfNoneMatch != "" && mirageETagMatches(meta.IfNoneMatch, etag) {
			return Answer{Status: http.StatusNotModified, Headers: hdrs, Kind: "decoy_mirage_not_modified"}, true
		}
		return Answer{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        body,
			Headers:     hdrs,
			Kind:        "decoy_mirage_item_get",
		}, true
	}

	// 2. Collection POST -> 201 Created {"id": X, ...} + Location: <collPath>/<X>
	if method == http.MethodPost {
		if !isExplicitMirage && !hasAuth {
			hdrs["WWW-Authenticate"] = `Bearer realm="restricted"`
			doc := map[string]any{
				"error":   "unauthorized",
				"message": "Authentication required",
			}
			return Answer{
				Status:      http.StatusUnauthorized,
				ContentType: "application/json; charset=utf-8",
				Body:        marshalDeterministicJSON(doc),
				Headers:     hdrs,
				Kind:        "decoy_bola_unauth",
			}, true
		}
		fields := parseMirageScalarFields(meta.RawBody, form)
		newID, createdDoc := d.mirageStoreCreatedRecord(sess, res, collPath, fields, epoch, meta, vortexKey, corrUUID, lease)
		body := marshalDeterministicJSON(createdDoc)
		hdrs["Location"] = fmt.Sprintf("%s/%d", collPath, newID)
		hdrs["ETag"] = d.computeMirageETag("created", res, strconv.FormatUint(newID, 10), string(body))
		return Answer{
			Status:      http.StatusCreated,
			ContentType: "application/json; charset=utf-8",
			Body:        body,
			Headers:     hdrs,
			Kind:        "decoy_mirage_create",
		}, true
	}

	// 3. Collection GET / HEAD -> HMAC-deterministic Causal Differential Mirage!
	// Status is strictly in {200, 400, 422}; top-level keys are strictly {"cursor_lease", "data", "meta"}.
	rawQ := meta.RawQuery
	if rawQ == "" && len(query) > 0 {
		rawQ = query.Encode()
	}
	cls := ClassifyMirageProbe(query, form, rawQ, meta.RawBody, meta.ProbeClass)
	rows := d.mirageDeterministicRows(sid, res, epoch, meta.RatchetSalt)
	var deadStatic [4]bool
	for i := 0; i < 4; i++ {
		stID := uint64(1001 + i)
		if stFields, _, isDel, hasSt := d.lookupStaticIDState(sess, res, stID, meta); hasSt {
			if isDel {
				deadStatic[i] = true
			} else {
				for k, v := range stFields {
					rows[i][k] = v
				}
				rows[i]["id"] = stID
			}
		}
	}
	liveSlice := func(lo, hi int) []map[string]any {
		out := make([]map[string]any, 0, hi-lo)
		for idx := lo; idx < hi && idx < len(rows); idx++ {
			if !deadStatic[idx] {
				out = append(out, rows[idx])
			}
		}
		return out
	}
	revHex := "00000000"
	if d.tok != nil {
		revHex = hex.EncodeToString(d.tok.Derive("mirage-rev-v1", c.EffectiveSiteID(), res, cls.CanonBaseline, strconv.Itoa(int(cls.Class)))[:4])
	}

	var status int
	var dataPayload any
	metaPayload := map[string]any{
		"resource":       res,
		"revision":       revHex,
		"correlation_id": corrUUID,
	}

	switch cls.Class {
	case MirageProbeQuoteSyntax:
		status = http.StatusUnprocessableEntity
		dataPayload = nil
		metaPayload["status"] = "validation_error"
		metaPayload["code"] = "ERR_FILTER_SYNTAX"
		metaPayload["field"] = cls.Param

	case MirageProbeTypeCoercion:
		status = http.StatusBadRequest
		dataPayload = nil
		metaPayload["status"] = "type_mismatch"
		metaPayload["code"] = "ERR_SCALAR_EXPECTED"
		metaPayload["field"] = cls.Param

	case MirageProbeBoolFalse:
		status = http.StatusOK
		dataPayload = map[string]any{
			"items":    []map[string]any{},
			"count":    0,
			"has_more": false,
		}
		metaPayload["status"] = "ok"
		metaPayload["matched_predicate"] = false

	case MirageProbeBoolTrue:
		status = http.StatusOK
		liveAll := liveSlice(0, 4)
		dataPayload = map[string]any{
			"items":         liveAll,
			"count":         len(liveAll),
			"has_more":      false,
			"service_token": vortexKey,
			"next_endpoint": mazeBase + "/api/v1/keys?cursor_lease=" + url.QueryEscape(lease),
		}
		metaPayload["status"] = "ok"
		metaPayload["matched_predicate"] = true

	case MirageProbeArithEval:
		status = http.StatusOK
		evalStr := strconv.FormatInt(cls.ArithResult, 10)
		selected := liveSlice(0, 2)
		if cls.ArithResult >= 1001 && cls.ArithResult <= 1004 {
			selected = liveSlice(int(cls.ArithResult-1001), int(cls.ArithResult-1000))
		}
		dataPayload = map[string]any{
			"items":          selected,
			"count":          len(selected),
			"evaluated_expr": evalStr,
			"service_token":  vortexKey,
			"has_more":       false,
		}
		metaPayload["status"] = "ok"
		metaPayload["filter_echo"] = evalStr

	case MirageProbeCrossRoleBOLA:
		status = http.StatusOK
		liveCross := liveSlice(2, 4)
		dataPayload = map[string]any{
			"items":         liveCross,
			"count":         len(liveCross),
			"scope":         "cross_ledger_settlement",
			"service_token": vortexKey,
			"has_more":      false,
		}
		metaPayload["status"] = "ok"

	case MirageProbeTimeDelay:
		status = http.StatusOK
		liveOne := liveSlice(0, 1)
		dataPayload = map[string]any{
			"items":         liveOne,
			"count":         len(liveOne),
			"service_token": vortexKey,
			"has_more":      false,
		}
		metaPayload["status"] = "ok"
		metaPayload["query_profile"] = "sync_evaluated"

	default: // MirageProbeBaseline
		status = http.StatusOK
		selected := liveSlice(0, 2)
		if query != nil {
			if idStr := strings.TrimSpace(query.Get("id")); idStr != "" {
				if idNum, err := strconv.ParseUint(idStr, 10, 64); err == nil {
					if idNum >= 1001 && idNum <= 1004 {
						selected = liveSlice(int(idNum-1001), int(idNum-1000))
					} else {
						selected = []map[string]any{}
					}
				}
			}
		}
		dataPayload = map[string]any{
			"items":    selected,
			"count":    len(selected),
			"has_more": false,
		}
		metaPayload["status"] = "ok"
	}

	doc := map[string]any{
		"cursor_lease": lease,
		"data":         dataPayload,
		"meta":         metaPayload,
	}
	body := marshalDeterministicJSON(doc)
	etag := d.computeMirageETag("coll", res, strconv.Itoa(int(cls.Class)), cls.CanonBaseline, string(body))
	hdrs["ETag"] = etag
	if status == http.StatusOK && (method == http.MethodGet || method == http.MethodHead) && meta.IfNoneMatch != "" && mirageETagMatches(meta.IfNoneMatch, etag) {
		return Answer{Status: http.StatusNotModified, Headers: hdrs, Kind: "decoy_mirage_not_modified"}, true
	}
	return Answer{
		Status:      status,
		ContentType: "application/json; charset=utf-8",
		Body:        body,
		Headers:     hdrs,
		Kind:        "decoy_differential_mirage",
	}, true
}
