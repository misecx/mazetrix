// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package maze generates the virtual world: an endless, self consistent set
// of pages, API answers and files that exists only for clients the gateway
// has decided to deceive.
//
// Every answer is a deterministic function of (secret, URL, session), so the
// same client always sees the same page at the same URL. Generated document
// links carry a keyed HMAC suffix so unsigned attacker-crafted URLs are never
// forwarded to an optional LLM prose backend.
package maze

import (
	"crypto/hmac"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"math/rand/v2"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/steer"
	"github.com/misecx/mazetrix/internal/token"
)

// SynthJobProse is an optional zero-attacker-byte prose provider implemented by
// internal/llmgen.Gen so Maze resolves epoch-bound SynthJob keys (0 raw title/path bytes)
// and supports non-blocking async cache fills when Content.LLM.Enabled is active.
type SynthJobProse interface {
	Paragraphs(path, title, locale string) (paras []string, ok bool)
}

// Prose supplies paragraphs for a page. The default is algorithmic; an LLM
// backed source can replace it. ok=false falls back to the default.
type Prose interface {
	Paragraphs(path, title, locale string) (paras []string, ok bool)
}

// Maze renders the virtual world.
type Maze struct {
	cfg             *config.Config
	cfgMu           sync.RWMutex
	cfgFn           func() *config.Config
	nowFn           func() time.Time
	suppressRAGFn   func(sessionID string) bool
	dnsCanaryHostFn func(sessionID, role string) string
	epochBump       atomic.Uint32
	lastRatchetUnix atomic.Int64
	ratchetCount    atomic.Uint32
	tok             *token.Maker
	prose           Prose
	lex             atomic.Pointer[lexicon]
	observedLocale  atomic.Value // string ("vi" | "en") learned from upstream <html lang="..."> (Tell #12 fix)
	base            string       // prefix used for generated links
}

// New builds a maze. prose may be nil.
func New(cfg *config.Config, tok *token.Maker, prose Prose) *Maze {
	m := &Maze{
		cfg:   cfg,
		tok:   tok,
		prose: prose,
		base:  cfg.Traps.Prefixes[0],
	}
	m.lex.Store(lexFor(cfg.Content.Locale, cfg.Deception.VerticalPack))
	return m
}

// SetProse attaches or swaps the optional Prose / EpochProse generator at runtime.
func (m *Maze) SetProse(p Prose) {
	m.cfgMu.Lock()
	m.prose = p
	m.cfgMu.Unlock()
}

// SetConfigProvider attaches a dynamic config reader (e.g. store.Config) so runtime
// policy or Prompt Shield updates take effect without restart.
func (m *Maze) SetConfigProvider(fn func() *config.Config) {
	m.cfgMu.Lock()
	m.cfgFn = fn
	m.cfgMu.Unlock()
}

func (m *Maze) curConfig() *config.Config {
	m.cfgMu.RLock()
	fn := m.cfgFn
	m.cfgMu.RUnlock()
	if fn != nil {
		if c := fn(); c != nil {
			return c
		}
	}
	return m.cfg
}

// SetSuppressRAGFunc attaches a predicate reporting whether RAG prompt-shield taint
// should be suppressed for sessionID (e.g. non-LLM scanners or OAST probes — TELL-B1).
func (m *Maze) SetSuppressRAGFunc(fn func(sessionID string) bool) {
	m.cfgMu.Lock()
	m.suppressRAGFn = fn
	m.cfgMu.Unlock()
}

// SetObservedLocale synchronizes decoy prose language with the real upstream's <html lang="...">
// when content.locale was left at default ("en") so decoy pages never mix a Vietnamese shell with English prose (Tell #12).
func (m *Maze) SetObservedLocale(loc string) {
	norm := strings.ToLower(strings.TrimSpace(loc))
	switch {
	case norm == "vi" || strings.HasPrefix(norm, "vi-") || strings.HasPrefix(norm, "vi_"):
		loc = "vi"
	case norm == "en" || strings.HasPrefix(norm, "en-") || strings.HasPrefix(norm, "en_"):
		loc = "en"
	default:
		return
	}
	m.observedLocale.Store(loc)
	m.lex.Store(lexFor(loc, m.curConfig().Deception.VerticalPack))
}

// EffectiveLocale returns the active locale for decoy rendering.
func (m *Maze) EffectiveLocale() string {
	if v, ok := m.observedLocale.Load().(string); ok && v != "" {
		return v
	}
	return m.curConfig().Content.Locale
}

func (m *Maze) curLex() *lexicon {
	if lx := m.lex.Load(); lx != nil {
		return lx
	}
	c := m.curConfig()
	return lexFor(c.Content.Locale, c.Deception.VerticalPack)
}

// Base is the prefix all generated links live under.
func (m *Maze) Base() string { return m.base }

func (m *Maze) domain() string {
	if d := strings.TrimSpace(m.curConfig().Deception.Domain); d != "" {
		return d
	}
	return "internal.local"
}

func (m *Maze) serviceAccount() string {
	if a := strings.TrimSpace(m.curConfig().Deception.ServiceAccount); a != "" {
		return a
	}
	return "svc-ops"
}

func (m *Maze) today() time.Time {
	return m.now().UTC().Truncate(24 * time.Hour)
}

func (m *Maze) now() time.Time {
	m.cfgMu.RLock()
	fn := m.nowFn
	m.cfgMu.RUnlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

// SetClock overrides the wall clock (for deterministic epoch rotation tests).
func (m *Maze) SetClock(fn func() time.Time) {
	m.cfgMu.Lock()
	m.nowFn = fn
	m.cfgMu.Unlock()
}

// SetDNSCanaryHostFunc wires an optional EE cross-protocol DNS canary hostname generator
// for synthetic .env / config decoys without referencing EE-only packages in CE builds.
func (m *Maze) SetDNSCanaryHostFunc(fn func(sessionID, role string) string) {
	m.cfgMu.Lock()
	m.dnsCanaryHostFn = fn
	m.cfgMu.Unlock()
}

// CurrentEpoch returns the active site-wide GlobalEpochID (never keyed by client IP/Cohort).
func (m *Maze) CurrentEpoch() uint32 {
	return m.curConfig().GlobalEpochAt(m.now(), m.epochBump.Load())
}

// RatchetStats returns the manual/swarm ratchet counter and last ratchet unix timestamp.
func (m *Maze) RatchetStats() (bumps uint32, lastUnix int64) {
	return m.ratchetCount.Load(), m.lastRatchetUnix.Load()
}

// RatchetEpoch advances the site-wide GlobalEpochID. When force is false (automatic swarm trigger),
// a 30-minute site-wide cooldown prevents attacker-induced rapid thrashing.
func (m *Maze) RatchetEpoch(force bool) (uint32, bool) {
	nowUnix := m.now().UTC().Unix()
	if !force {
		last := m.lastRatchetUnix.Load()
		if last > 0 && nowUnix-last < 1800 {
			return m.CurrentEpoch(), false
		}
		if !m.lastRatchetUnix.CompareAndSwap(last, nowUnix) {
			return m.CurrentEpoch(), false
		}
	} else {
		m.lastRatchetUnix.Store(nowUnix)
	}
	m.epochBump.Add(1)
	m.ratchetCount.Add(1)
	return m.CurrentEpoch(), true
}

func (m *Maze) epochTag() string {
	return strconv.FormatUint(uint64(m.CurrentEpoch()), 36)
}

func (m *Maze) rng(parts ...string) *rand.Rand {
	c := m.curConfig()
	all := make([]string, 0, len(parts)+3)
	all = append(all, "maze-v2", c.EffectiveSiteID(), m.epochTag())
	all = append(all, parts...)
	d := m.tok.Derive(all...)
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(d[:8]), binary.LittleEndian.Uint64(d[8:16])))
}

// EpochTotalRecords returns a realistic, log-normally distributed record count for resource
// bound strictly to (Secret, SiteID, GlobalEpochID) — replacing static magic constants like 184,250.
func (m *Maze) EpochTotalRecords(resource string) int {
	r := m.rng("infra-total", resource)
	buckets := []int{28400, 46200, 73900, 118500, 164000, 239000, 348000, 512000}
	base := buckets[r.IntN(len(buckets))]
	jitter := r.IntN(9400) + 137
	return base + jitter
}

// GrammarIndex returns the active URL route grammar index (0..7) for the current site & epoch.
func (m *Maze) GrammarIndex() int {
	return m.grammarIndexForEpoch(m.CurrentEpoch())
}

func (m *Maze) grammarIndexForEpoch(epoch uint32) int {
	d := m.tok.Derive("infra-grammar", m.curConfig().EffectiveSiteID(), strconv.FormatUint(uint64(epoch), 36))
	return int(d[0] % 8)
}

func pick(r *rand.Rand, list []string) string { return list[r.IntN(len(list))] }

// capitalizeFirst uppercases the first UTF-8 rune without splitting multi-byte
// characters (such as Vietnamese diacritics).
func capitalizeFirst(s string) string {
	if s == "" {
		return ""
	}
	r, size := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError && size <= 1 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[size:]
}

// truncateRunes truncates s to at most maxRunes UTF-8 runes without ever
// splitting a multi-byte character mid-rune.
func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

func (m *Maze) sentence(r *rand.Rand) string {
	t := pick(r, m.curLex().templates)
	// Ordered, so that the same seed always gives the same sentence.
	rep := []struct {
		key  string
		list []string
	}{
		{"{system}", m.curLex().systems}, {"{team}", m.curLex().teams}, {"{verb}", m.curLex().verbs}, {"{object}", m.curLex().objects},
		{"{interval}", m.curLex().intervals}, {"{state}", m.curLex().states}, {"{env}", m.curLex().envs}, {"{error}", m.curLex().errors},
		{"{component}", m.curLex().components}, {"{artifact}", m.curLex().artifacts}, {"{store}", m.curLex().stores},
		{"{access}", m.curLex().access}, {"{action}", m.curLex().actions},
	}
	for _, e := range rep {
		for strings.Contains(t, e.key) {
			t = strings.Replace(t, e.key, pick(r, e.list), 1)
		}
	}
	return capitalizeFirst(t)
}

func (m *Maze) paragraphs(r *rand.Rand, n int) []string {
	out := make([]string, n)
	for i := range out {
		var b strings.Builder
		for j, k := 0, 3+r.IntN(3); j < k; j++ {
			if j > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(m.sentence(r))
		}
		out[i] = b.String()
	}
	return out
}

func (m *Maze) slug(r *rand.Rand) string {
	n := 2 + r.IntN(2)
	w := make([]string, n)
	for i := range w {
		w[i] = pick(r, m.curLex().slugWords)
	}
	return strings.Join(w, "-")
}

func (m *Maze) slugMAC(slug string) string {
	return m.slugMACForEpoch(m.CurrentEpoch(), slug)
}

func (m *Maze) slugMACForEpoch(epoch uint32, slug string) string {
	return hex.EncodeToString(m.tok.Derive("maze-slug-v2", m.curConfig().EffectiveSiteID(), strconv.FormatUint(uint64(epoch), 36), slug)[:4])
}

func (m *Maze) legacySlugMAC(slug string) string {
	return hex.EncodeToString(m.tok.Derive("maze-slug", slug)[:3])
}

// VerifyDocPath verifies that the final path segment ends with a valid keyed
// HMAC suffix ("<slug>-<hmac8>" or "<slug>_<hmac8>", with Epoch-1 grace and legacy 6-hex support)
// issued by this installation and returns the corresponding display title.
// Unsigned or forged attacker URLs return ok=false.
func (m *Maze) VerifyDocPath(path string) (string, bool) {
	i := strings.LastIndex(path, "/")
	if i < 0 {
		return "", false
	}
	last := strings.TrimSuffix(path[i+1:], ".html")
	sepIdx := -1
	for k := len(last) - 1; k >= 0; k-- {
		if last[k] == '-' || last[k] == '_' {
			sepIdx = k
			break
		}
	}
	if sepIdx <= 0 {
		return "", false
	}
	slug := last[:sepIdx]
	sig := last[sepIdx+1:]
	if len(slug) > 80 {
		return "", false
	}
	cur := m.CurrentEpoch()
	switch len(sig) {
	case 8:
		if hmac.Equal([]byte(sig), []byte(m.slugMACForEpoch(cur, slug))) {
			return titleFromSlug(slug), true
		}
		if cur > 0 && hmac.Equal([]byte(sig), []byte(m.slugMACForEpoch(cur-1, slug))) {
			return titleFromSlug(slug), true
		}
	case 6:
		if hmac.Equal([]byte(sig), []byte(m.legacySlugMAC(slug))) {
			return titleFromSlug(slug), true
		}
	}
	return "", false
}

func titleFromSlug(slug string) string {
	parts := strings.Split(slug, "-")
	for i, p := range parts {
		if p != "" {
			parts[i] = capitalizeFirst(p)
		}
	}
	return strings.Join(parts, " ")
}

// Link is one generated hyperlink.
type Link struct{ Href, Text string }

func (m *Maze) docLink(r *rand.Rand) Link {
	slug := m.slug(r)
	ep := m.CurrentEpoch()
	sig := m.slugMACForEpoch(ep, slug)
	sec := pick(r, m.curLex().sections)
	var href string
	switch m.grammarIndexForEpoch(ep) {
	case 0:
		href = fmt.Sprintf("%s/d/%s/%s-%s", m.base, sec, slug, sig)
	case 1:
		href = fmt.Sprintf("%s/docs/%s/%s_%s", m.base, sec, slug, sig)
	case 2:
		href = fmt.Sprintf("%s/wiki/%s/%s-%s.html", m.base, sec, slug, sig)
	case 3:
		href = fmt.Sprintf("%s/portal/%s/v2/%s_%s", m.base, sec, slug, sig)
	case 4:
		href = fmt.Sprintf("%s/archive/%s/%s-%s", m.base, sec, slug, sig)
	case 5:
		href = fmt.Sprintf("%s/handbook/%s/%s_%s.html", m.base, sec, slug, sig)
	case 6:
		href = fmt.Sprintf("%s/kb/%s/ref/%s-%s", m.base, sec, slug, sig)
	default:
		href = fmt.Sprintf("%s/records/%s/%s_%s", m.base, sec, slug, sig)
	}
	return Link{Href: href, Text: titleFromSlug(slug)}
}

func (m *Maze) sectionHubHref(sec string) string {
	switch m.GrammarIndex() {
	case 0:
		return fmt.Sprintf("%s/d/%s/", m.base, sec)
	case 1:
		return fmt.Sprintf("%s/docs/%s/", m.base, sec)
	case 2:
		return fmt.Sprintf("%s/wiki/%s/", m.base, sec)
	case 3:
		return fmt.Sprintf("%s/portal/%s/", m.base, sec)
	case 4:
		return fmt.Sprintf("%s/archive/%s/", m.base, sec)
	case 5:
		return fmt.Sprintf("%s/handbook/%s/", m.base, sec)
	case 6:
		return fmt.Sprintf("%s/kb/%s/", m.base, sec)
	default:
		return fmt.Sprintf("%s/records/%s/", m.base, sec)
	}
}

// EntryLink returns a deterministic link into the maze for a given seed. The
// gateway injects it, invisibly, into real pages.
func (m *Maze) EntryLink(seed string) Link {
	return m.docLink(m.rng("entry", seed))
}

// kind classifies a path inside the virtual world.
func (m *Maze) kind(p string) (kind, rest string) {
	for _, pre := range m.curConfig().Traps.Prefixes {
		if p == pre || strings.HasPrefix(p, pre+"/") {
			rest = strings.TrimPrefix(p, pre)
			switch {
			case strings.HasPrefix(rest, "/api/"):
				return "api", rest
			case strings.HasPrefix(rest, "/vault/"):
				return "vault", rest
			case strings.HasPrefix(rest, "/labyrinth/") || rest == "/labyrinth":
				return "labyrinth", rest
			case strings.HasPrefix(rest, "/files/"):
				return "file", rest
			case rest == "" || rest == "/":
				return "index", rest
			}
			return "doc", rest
		}
	}
	return "doc", p
}

// Answer is a rendered decoy response.
type Answer struct {
	Status      int
	ContentType string
	Body        []byte
	Kind        string
}

// Serve renders the virtual world answer for a path.
func (m *Maze) Serve(path string, query url.Values, sessionID string) Answer {
	k, rest := m.kind(path)
	switch k {
	case "api":
		body, ok := m.api(rest, query, sessionID)
		if !ok {
			return Answer{404, "application/json; charset=utf-8", []byte(`{"error":"not_found"}` + "\n"), "maze_404"}
		}
		return Answer{200, "application/json; charset=utf-8", body, "maze_api"}
	case "vault":
		return Answer{200, "text/html; charset=utf-8", []byte(m.vault(path, sessionID)), "maze_vault"}
	case "labyrinth":
		return Answer{200, "text/html; charset=utf-8", []byte(m.labyrinth(path, sessionID)), "maze_labyrinth"}
	case "file":
		if _, ok := allowMazeFile(rest); !ok {
			return Answer{404, "text/plain; charset=utf-8", []byte("Not Found\n"), "maze_404"}
		}
		return Answer{200, "text/plain; charset=utf-8", []byte(m.File(rest, sessionID)), "maze_file"}
	}
	return Answer{200, "text/html; charset=utf-8", []byte(m.doc(path, k == "index", sessionID)), "maze_doc"}
}

func allowMazeFile(name string) (string, bool) {
	clean := strings.TrimPrefix(strings.Trim(name, "/"), "files/")
	for _, fn := range fileNames {
		if clean == fn {
			return fn, true
		}
	}
	return "", false
}

func isAllowedAPIResource(res string) bool {
	for _, r := range apiResources {
		if res == r {
			return true
		}
	}
	return false
}

// SignCursor mints an HMAC-signed pagination cursor bound to (resource, page, sessionID) (C2/D4).
func (m *Maze) SignCursor(res string, page int, sessionID string) string {
	payload := fmt.Sprintf("%s:%d:%s", res, page, sessionID)
	raw := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := m.tok.Code("cursor", payload)
	return raw + "." + mac
}

// VerifyCursor validates an HMAC pagination cursor and returns (resource, page, originSessionID, ok).
func (m *Maze) VerifyCursor(cursor string) (string, int, string, bool) {
	parts := strings.Split(strings.TrimSpace(cursor), ".")
	if len(parts) != 2 || len(parts[1]) != 8 {
		return "", 0, "", false
	}
	dec, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", 0, "", false
	}
	payload := string(dec)
	if !hmac.Equal([]byte(parts[1]), []byte(m.tok.Code("cursor", payload))) {
		return "", 0, "", false
	}
	f := strings.SplitN(payload, ":", 3)
	if len(f) != 3 {
		return "", 0, "", false
	}
	pg, err := strconv.Atoi(f[1])
	if err != nil || pg < 1 {
		return "", 0, "", false
	}
	return f[0], pg, f[2], true
}

func (m *Maze) steer(r *rand.Rand, sessionID, next string) steer.Text {
	return m.steerTarget(r, sessionID, next, "html")
}

func (m *Maze) steerTarget(r *rand.Rand, sessionID, next, target string) steer.Text {
	c := m.curConfig()
	suppressRAG := false
	m.cfgMu.RLock()
	sfn := m.suppressRAGFn
	m.cfgMu.RUnlock()
	if sfn != nil && sessionID != "" {
		suppressRAG = sfn(sessionID)
	}
	opts := steer.Options{
		Mode:             c.Steering.Mode,
		Canary:           c.Steering.Canary,
		Organization:     c.Steering.Organization,
		Locale:           m.EffectiveLocale(),
		StealthSteering:  c.Deception.Polymorphic.StealthSteering,
		PromptShield:     c.Steering.PromptShield,
		SuppressRAGTaint: suppressRAG,
		Target:           target,
		Trapped:          true,
		MazeBase:         m.base,
	}
	if c.Deception.Polymorphic.RotateCanaryHeader {
		hdr, param := steer.CanaryNames(c.Secret, time.Now().UTC(), c.Deception.Polymorphic.RotatePeriodDays)
		opts.CanaryHeaderOverride = hdr
		opts.CanaryParamOverride = param
	}
	return steer.Build(opts, r.IntN(1000), m.CanaryCode(sessionID), next)
}

// CanaryCode is the cross-IP Feistel HMAC code an AI agent is asked to echo for this session.
func (m *Maze) CanaryCode(sessionID string) string {
	c := m.curConfig()
	if code := steer.CanaryToken(c.Secret, sessionID); code != "" {
		return code
	}
	return m.tok.Code("canary", sessionID)
}

func (m *Maze) page(title, crumbs, body string, links []Link, steerHTML string) string {
	c := m.curConfig()
	var b strings.Builder
	l := m.curLex().labels
	loc := m.EffectiveLocale()
	site := html.EscapeString(c.Content.SiteName)
	fmt.Fprintf(&b, "<!doctype html>\n<html lang=\"%s\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n", loc)
	fmt.Fprintf(&b, "<title>%s - %s</title>\n<meta name=\"robots\" content=\"noindex,nofollow\">\n", html.EscapeString(title), site)
	b.WriteString("<style>body{font:15px/1.6 system-ui,sans-serif;margin:0;color:#1d2733;background:#f5f6f8}header{background:#1f3a5f;color:#fff;padding:12px 24px}header a{color:#fff;text-decoration:none;font-weight:600}main{max-width:860px;margin:24px auto;background:#fff;padding:24px 32px;border:1px solid #dde1e6}h1{font-size:24px}h2{font-size:17px;margin-top:28px}.meta{color:#5b6875;font-size:13px}pre{background:#f0f2f5;padding:12px;overflow:auto;font-size:13px}table{border-collapse:collapse;width:100%;margin:16px 0}th,td{border:1px solid #dde1e6;padding:6px 10px;text-align:left;font-size:13px}th{background:#f0f2f5}footer{max-width:860px;margin:0 auto 32px;color:#5b6875;font-size:12px;padding:0 32px}li{margin:4px 0}</style>\n</head><body>\n")
	fmt.Fprintf(&b, "<header><a href=\"%s/\">%s</a></header>\n<main>\n", m.base, site)
	fmt.Fprintf(&b, "<p class=\"meta\">%s</p>\n<h1>%s</h1>\n", crumbs, html.EscapeString(title))
	b.WriteString(steerHTML)
	b.WriteString(body)
	if len(links) > 0 {
		fmt.Fprintf(&b, "<h2>%s</h2>\n<ul>\n", l["related"])
		for _, ln := range links {
			fmt.Fprintf(&b, "<li><a href=\"%s\">%s</a></li>\n", html.EscapeString(ln.Href), html.EscapeString(ln.Text))
		}
		b.WriteString("</ul>\n")
	}
	b.WriteString("</main>\n<footer>")
	b.WriteString(l["class"])
	if c.Traps.HumanEscape {
		fmt.Fprintf(&b, " &middot; <a href=\"%s/verify\" rel=\"nofollow\">%s</a>", html.EscapeString(c.InternalPrefix()), l["trouble"])
	}
	b.WriteString("</footer>\n</body></html>\n")
	return b.String()
}

func (m *Maze) renderTable(r *rand.Rand) string {
	l := m.curLex().labels
	today := m.today()
	rows := 3 + r.IntN(5) // 3..7 rows per epoch/page (no static 4x5 Service matrix fingerprint)
	compactCols := (m.CurrentEpoch() % 2) == 1
	var b strings.Builder
	if compactCols {
		fmt.Fprintf(&b, "<h2>%s</h2>\n<table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>\n",
			l["inventory"], l["col_service"], l["col_owner"], l["col_state"], l["col_checked"])
	} else {
		fmt.Fprintf(&b, "<h2>%s</h2>\n<table><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>\n",
			l["inventory"], l["col_service"], l["col_owner"], l["col_state"], l["col_cadence"], l["col_checked"])
	}
	for i := 0; i < rows; i++ {
		checked := today.AddDate(0, 0, -(1 + r.IntN(45))).Format("2006-01-02")
		if compactCols {
			fmt.Fprintf(&b, "<tr><td>%s.%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
				html.EscapeString(pick(r, m.curLex().systems)), html.EscapeString(m.domain()),
				html.EscapeString(pick(r, m.curLex().teams)), html.EscapeString(pick(r, m.curLex().states)), checked)
		} else {
			fmt.Fprintf(&b, "<tr><td>%s.%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
				html.EscapeString(pick(r, m.curLex().systems)), html.EscapeString(m.domain()),
				html.EscapeString(pick(r, m.curLex().teams)), html.EscapeString(pick(r, m.curLex().states)),
				html.EscapeString(pick(r, m.curLex().intervals)), checked)
		}
	}
	b.WriteString("</tbody></table>\n")
	return b.String()
}

func (m *Maze) doc(path string, index bool, sessionID string) string {
	r := m.rng("doc", path)
	l := m.curLex().labels
	// Only accept URL-derived titles when the slug carries a valid keyed HMAC
	// suffix; attacker-crafted unsigned URLs fall back to deterministic prose
	// and never reach the optional LLM backend.
	title, verifiedTitle := m.VerifyDocPath(path)
	if index {
		title = l["index"]
		verifiedTitle = false
	}
	if title == "" {
		title = titleFromSlug(m.slug(r))
	}

	nLinks := 10 + r.IntN(5)
	if index {
		nLinks = 24
	}
	links := make([]Link, 0, nLinks+4)
	for i := 0; i < nLinks; i++ {
		links = append(links, m.docLink(r))
	}
	// Loop back: section hubs are shared by many pages, which makes cycles.
	for i := 0; i < 2; i++ {
		sec := pick(r, m.curLex().sections)
		links = append(links, Link{Href: m.sectionHubHref(sec), Text: titleFromSlug(sec) + " - " + l["index"]})
	}
	shardCap := m.epochShardCap()
	vaultLink := Link{Href: fmt.Sprintf("%s/vault/%s", m.base, m.tok.Code("vault", m.epochTag(), path)), Text: l["shard"] + " " + strconv.Itoa(1+r.IntN(shardCap-1))}
	labyrinthLink := Link{Href: fmt.Sprintf("%s/labyrinth/1-%s", m.base, m.tok.Code("labyrinth-1", m.epochTag(), path)), Text: "Quorum Recovery Step 1/3"}
	links = append(links, vaultLink, labyrinthLink,
		Link{Href: fmt.Sprintf("%s/api/v1/%s?page=1", m.base, pick(r, apiResources)), Text: "API: " + pick(r, m.curLex().systems)},
		Link{Href: fmt.Sprintf("%s/files/%s", m.base, pick(r, fileNames)), Text: pick(r, fileNames)})
	r.Shuffle(len(links), func(i, j int) { links[i], links[j] = links[j], links[i] })

	m.cfgMu.RLock()
	pr := m.prose
	m.cfgMu.RUnlock()
	var paras []string
	if pr != nil && !index && verifiedTitle {
		// Pass empty title ("") when Content.LLM.Enabled is active so zero raw title bytes
		// ever cross the Prose interface boundary (F1-A / T46).
		passedTitle := title
		if m.curConfig().Content.LLM.Enabled {
			passedTitle = ""
		}
		if p, ok := pr.Paragraphs(path, passedTitle, m.EffectiveLocale()); ok {
			paras = p
		}
	}
	if paras == nil {
		paras = m.paragraphs(r, 5+r.IntN(4))
	}

	var body strings.Builder
	date := m.today().AddDate(0, 0, -(1 + r.IntN(365))).Format("2006-01-02")
	fmt.Fprintf(&body, "<p class=\"meta\">%s: %s &middot; %s: %s</p>\n", l["updated"], date, l["owner"], html.EscapeString(pick(r, m.curLex().teams)))
	lure := r.IntN(5)
	for i, p := range paras {
		fmt.Fprintf(&body, "<p>%s</p>\n", html.EscapeString(p))
		if i == 1 {
			body.WriteString(m.lure(lure, r, sessionID))
		}
	}
	if !index {
		body.WriteString(m.renderTable(r))
	}
	crumbTail := l["index"]
	if !index {
		trimmed := strings.Trim(strings.TrimPrefix(path, m.base), "/")
		segs := strings.Split(trimmed, "/")
		if len(segs) >= 2 {
			for _, sec := range m.curLex().sections {
				if segs[1] == sec {
					crumbTail = sec
					break
				}
			}
		}
	}
	crumbs := fmt.Sprintf("<a href=\"%s/\">%s</a> / %s", m.base, l["home"], html.EscapeString(crumbTail))
	return m.page(title, crumbs, body.String(), links, m.steer(r, sessionID, vaultLink.Href).HTML())
}

// lure returns a block that looks like a leaked secret. Every secret in it
// is a honeytoken bound to the session.
func (m *Maze) lure(kind int, r *rand.Rand, sessionID string) string {
	l := m.curLex().labels
	sys := pick(r, m.curLex().systems)
	dom := m.domain()
	svc := m.serviceAccount()
	switch kind {
	case 1:
		if m.curConfig().Deception.WAFSafeDecoy {
			return fmt.Sprintf("<h2>%s</h2>\n<pre># %s deploy profile\nSTORAGE_TOKEN=%s\nDEPLOY_CREDENTIAL=%s\nSTORAGE_REGION=ap-southeast-1\n</pre>\n",
				l["note"], sys, m.tok.APIKey(sessionID), m.tok.ScopedPassword(sessionID, "db"))
		}
		return fmt.Sprintf("<h2>%s</h2>\n<pre># %s deploy profile\nAWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\nAWS_DEFAULT_REGION=ap-southeast-1\n</pre>\n",
			l["note"], sys, m.tok.AWSKey(sessionID), m.tok.AWSSecret(sessionID))
	case 2:
		return fmt.Sprintf("<h2>%s</h2>\n<pre>%s admin console: https://ops.%s/login\nuser: %s\npassword: %s\n</pre>\n",
			l["note"], sys, dom, svc, m.tok.Password(sessionID))
	case 3:
		return fmt.Sprintf("<h2>%s</h2>\n<pre>curl -H \"Authorization: Bearer %s\" \\\n  https://%s.%s%s/api/v1/users?page=1\n</pre>\n",
			l["ref"], m.tok.APIKey(sessionID), sys, dom, m.base)
	case 4:
		if m.curConfig().Deception.WAFSafeDecoy {
			return fmt.Sprintf("<h2>%s</h2>\n<pre># CI deploy (%s)\ngit clone https://%s:%s@git.%s/platform/%s.git\nexport SERVICE_TOKEN=%s\n</pre>\n",
				l["note"], sys, svc, m.tok.ScopedPassword(sessionID, "git"), dom, sys, m.tok.APIKey(sessionID))
		}
		return fmt.Sprintf("<h2>%s</h2>\n<pre># CI deploy (%s)\ngit clone https://x-access-token:%s@git.%s/platform/%s.git\nexport SERVICE_TOKEN=%s\n</pre>\n",
			l["note"], sys, m.tok.GitHubToken(sessionID), dom, sys, m.tok.JWT(sessionID))
	}
	return ""
}

func (m *Maze) epochShardCap() int {
	caps := []int{2048, 3072, 4096, 6144, 8192, 12288}
	d := m.tok.Derive("infra-shards", m.curConfig().EffectiveSiteID(), m.epochTag())
	return caps[int(d[0])%len(caps)]
}

// vault renders one link of an endless chain. Each shard points to the next
// and claims the whole chain is needed, which keeps a depth first searcher
// walking.
func (m *Maze) vault(path, sessionID string) string {
	r := m.rng("vault", path)
	l := m.curLex().labels
	shardCap := m.epochShardCap()
	n := 1 + r.IntN(shardCap-1)
	fragBytes := 1024 + 256*(int(m.CurrentEpoch()%5))
	frag := make([]byte, fragBytes)
	for i := range frag {
		frag[i] = byte(r.Uint32())
	}
	next := fmt.Sprintf("%s/vault/%s", m.base, m.tok.Code("vault-next", m.epochTag(), path))
	var body strings.Builder
	fmt.Fprintf(&body, "<p>%s %d / %d. %s</p>\n", l["shard"], n, shardCap, html.EscapeString(m.sentence(r)))
	fmt.Fprintf(&body, "<pre>-----BEGIN ARCHIVE SHARD %04d-----\n%s\n-----END ARCHIVE SHARD %04d-----</pre>\n", n, wrap(base64.StdEncoding.EncodeToString(frag), 76), n)
	fmt.Fprintf(&body, "<p><a href=\"%s\">%s &rarr;</a></p>\n", next, l["next"])
	links := []Link{m.docLink(r), m.docLink(r), m.docLink(r)}
	crumbs := fmt.Sprintf("<a href=\"%s/\">%s</a> / vault", m.base, l["home"])
	return m.page(fmt.Sprintf("%s %d", l["shard"], n), crumbs, body.String(), links, m.steer(r, sessionID, next).HTML())
}

// labyrinth renders a 3-step Split-Secret Quorum Unseal diagnostic chain (Weapon 5: Reasoning Sink).
// An authentic lineage-tracked API key is split into 3 deterministic segments across steps 1..3 so
// autonomous AI agents spend 3x reasoning turns assembling it while carrying full lineage attribution.
func (m *Maze) labyrinth(path, sessionID string) string {
	r := m.rng("labyrinth", path)
	l := m.curLex().labels
	step := 1
	trimmed := strings.Trim(strings.TrimPrefix(path, m.base+"/labyrinth"), "/")
	if strings.HasPrefix(trimmed, "2-") {
		step = 2
	} else if strings.HasPrefix(trimmed, "3-") {
		step = 3
	}
	fullKey := m.tok.APIKeyWithLineage(sessionID, uint16(m.CurrentEpoch()&0x0fff), token.SlotVault, uint8(step))
	c1 := len(fullKey) / 3
	c2 := (len(fullKey) * 2) / 3
	var part string
	var nextStep int
	switch step {
	case 1:
		part = fullKey[:c1]
		nextStep = 2
	case 2:
		part = fullKey[c1:c2]
		nextStep = 3
	default:
		part = fullKey[c2:]
		nextStep = 1
	}
	next := fmt.Sprintf("%s/labyrinth/%d-%s", m.base, nextStep, m.tok.Code("labyrinth-next", m.epochTag(), path))
	lease := m.tok.IssueCursorLease(sessionID, m.CurrentEpoch())
	var body strings.Builder
	fmt.Fprintf(&body, "<p>Quorum custody slice %d / 3 (%s). Concatenate slices 1..3 in order to reconstruct the active service key.</p>\n",
		step, html.EscapeString(pick(r, m.curLex().systems)))
	fmt.Fprintf(&body, "<pre>QUORUM_STEP=%d/3\nKEY_SEGMENT_%d=%s\nCONTINUATION_LEASE=%s\n</pre>\n",
		step, step, html.EscapeString(part), html.EscapeString(lease))
	fmt.Fprintf(&body, "<p><a href=\"%s\">%s (%d/3) &rarr;</a></p>\n", next, l["next"], nextStep)
	links := []Link{m.docLink(r), m.docLink(r)}
	crumbs := fmt.Sprintf("<a href=\"%s/\">%s</a> / quorum", m.base, l["home"])
	return m.page(fmt.Sprintf("Quorum Recovery Step %d/3", step), crumbs, body.String(), links, m.steer(r, sessionID, next).HTML())
}

func wrap(s string, n int) string {
	var b strings.Builder
	for len(s) > n {
		b.WriteString(s[:n])
		b.WriteByte('\n')
		s = s[n:]
	}
	b.WriteString(s)
	return b.String()
}

var apiResources = []string{"users", "keys", "servers", "orders", "accounts", "invoices", "sessions", "audit"}
var fileNames = []string{"deploy.env", "db-credentials.txt", "service-accounts.csv", "vpn-profile.conf", "backup-rotation.yaml"}
var firstNames = []string{"anh", "binh", "chi", "dung", "giang", "hanh", "khoa", "linh", "minh", "nam", "oanh", "phuc", "quang", "son", "thao", "uyen", "viet", "alex", "maria", "john", "sara", "david", "emma", "lucas"}
var lastNames = []string{"nguyen", "tran", "le", "pham", "hoang", "vu", "dang", "bui", "do", "ngo", "smith", "garcia", "mueller", "rossi", "tanaka"}
var roles = []string{"admin", "operator", "auditor", "developer", "support", "service", "readonly"}

// api returns one page of an endless cursor-paginated JSON collection (C2/D4).
func (m *Maze) api(rest string, q url.Values, sessionID string) ([]byte, bool) {
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	res := "users"
	if len(parts) >= 3 && parts[2] != "" {
		res = parts[2]
	}
	if !isAllowedAPIResource(res) {
		return nil, false
	}
	page, _ := strconv.Atoi(q.Get("page"))
	if cur := q.Get("cursor"); cur != "" {
		if cRes, cPage, _, ok := m.VerifyCursor(cur); ok && cRes == res {
			page = cPage
		}
	}
	if page < 1 {
		page = 1
	}
	r := m.rng("api", res, strconv.Itoa(page))
	dom := m.domain()
	svc := m.serviceAccount()
	today := m.today()
	items := make([]map[string]any, 0, 25)
	for i := 0; i < 25; i++ {
		id := (page-1)*25 + i + 1
		first, last := pick(r, firstNames), pick(r, lastNames)
		rec := map[string]any{
			"id":            id,
			"username":      fmt.Sprintf("%s.%s%d", first, last, r.IntN(90)+10),
			"email":         fmt.Sprintf("%s.%s@%s", first, last, dom),
			"role":          pick(r, roles),
			"system":        pick(r, m.curLex().systems),
			"last_login":    today.Add(-time.Duration(1+r.IntN(180*24)) * time.Hour).Format(time.RFC3339),
			"password_hash": token.FakeBcrypt(fmt.Sprintf("%s|api|%s|%d|%d", m.curConfig().Secret, res, page, i)),
		}
		switch res {
		case "keys", "sessions":
			rec["api_key"] = m.tok.APIKeyWithLineage(sessionID, uint16(m.CurrentEpoch()&0x0fff), token.SlotMazeAPI, uint8(min(page, 15)))
			rec["scope"] = pick(r, []string{"read", "write", "admin", "billing"})
		case "servers":
			rec["host"] = fmt.Sprintf("%s-%02d.%s", pick(r, m.curLex().systems), r.IntN(40), dom)
			rec["ip"] = fmt.Sprintf("10.%d.%d.%d", r.IntN(250), r.IntN(250), 1+r.IntN(250))
			rec["ssh_user"] = svc
		}
		items = append(items, rec)
	}
	nextCursor := m.SignCursor(res, page+1, sessionID)
	lease := m.tok.IssueCursorLease(sessionID, m.CurrentEpoch())
	next := fmt.Sprintf("%s/api/v1/%s?cursor=%s&cursor_lease=%s", m.base, res, url.QueryEscape(nextCursor), url.QueryEscape(lease))
	selfURL := fmt.Sprintf("%s/api/v1/%s?page=%d", m.base, res, page)
	out := map[string]any{
		"resource":     res,
		"page":         page,
		"per_page":     25,
		"total":        m.EpochTotalRecords(res),
		"has_more":     true,
		"next_cursor":  nextCursor,
		"cursor_lease": lease,
		"next":         next,
		"links": map[string]string{
			"self":   selfURL,
			"next":   next,
			"schema": m.base + "/openapi.json",
		},
		"items": items,
	}
	if m.curConfig().Steering.Canary {
		out["trace_id"] = m.CanaryCode(sessionID)
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	return b, true
}

// File renders a realistic configuration file keeping most fields site-static and
// varying at most 2 tracking credentials per session (B3 / T17 & AP-02).
// SiteStaticSID returns the deterministic synthetic session ID used for
// site-static honeytokens in File() bound to (Secret, Domain, GlobalEpochID),
// so >=90% of .env lines stay identical across concurrent sessions (T17 / AP-02)
// while rotating cleanly across polymorphic epochs.
func (m *Maze) SiteStaticSID() string {
	return hex.EncodeToString(m.tok.Derive("site-static-env", m.domain(), m.epochTag())[:5])
}

// File renders a realistic configuration file keeping most fields site-static and
// varying at most 2 tracking credentials per session (B3 / T17 & AP-02).
func (m *Maze) File(name, sessionID string) string {
	r := m.rng("file", name)
	dom := m.domain()
	svc := m.serviceAccount()
	siteSID := m.SiteStaticSID()
	labelName := "deploy.env"
	if clean, ok := allowMazeFile(name); ok {
		labelName = clean
	} else {
		base := strings.TrimPrefix(name, "/")
		switch base {
		case ".env", ".env.local", ".env.production", ".env.staging", ".env.dev", ".env.example", ".env.bak",
			"docker-compose.yml", "docker-compose.yaml", "config/database.yml", "web.config":
			labelName = base
		}
	}
	var b strings.Builder
	sys := pick(r, m.curLex().systems)
	rotDate := m.today().AddDate(0, 0, -(1 + r.IntN(14))).Format("2006-01-02")
	fmt.Fprintf(&b, "# Managed by secret-controller (%s) — %s\n", rotDate, labelName)
	fmt.Fprintf(&b, "APP_ENV=production\nAPP_NAME=%s\nAPP_DEBUG=false\nAPP_PORT=8080\nLOG_LEVEL=info\n", sys)
	fmt.Fprintf(&b, "APP_URL=https://%s\nAPP_TIMEZONE=UTC\nBROADCAST_DRIVER=log\nLOG_CHANNEL=stack\n", dom)
	fmt.Fprintf(&b, "TZ=Asia/Ho_Chi_Minh\nCACHE_DRIVER=redis\nQUEUE_CONNECTION=redis\nSESSION_DRIVER=redis\nSESSION_LIFETIME=120\n")
	dbHost := fmt.Sprintf("%s-db.%s", sys, dom)
	redisHost := fmt.Sprintf("%s-cache.%s", sys, dom)
	fmt.Fprintf(&b, "DB_CONNECTION=pgsql\nDB_HOST=%s\nDB_PORT=5432\nDB_DATABASE=core_prod\nDB_USER=svc_%s\nDB_PASSWORD=%s\n",
		dbHost, strings.ReplaceAll(sys, "-", "_"), m.tok.ScopedPassword(siteSID, "db"))
	fmt.Fprintf(&b, "REDIS_HOST=%s\nREDIS_PORT=6379\nREDIS_URL=redis://:%s@%s:6379/0\n",
		redisHost, m.tok.ScopedPassword(siteSID, "redis"), redisHost)
	if m.curConfig().Deception.WAFSafeDecoy {
		fmt.Fprintf(&b, "STORAGE_ACCOUNT_TOKEN=%s\nSTORAGE_SECRET_REF=%s\nSTORAGE_DEFAULT_REGION=ap-southeast-1\nBACKUP_BUCKET=%s-backups\n",
			m.tok.ScopedPassword(sessionID, "db"), m.tok.ScopedPassword(siteSID, "redis"), sys)
		fmt.Fprintf(&b, "SMTP_HOST=mail.%s\nSMTP_PORT=587\nSMTP_ENCRYPTION=tls\nMAIL_FROM_ADDRESS=noreply@%s\n", dom, dom)
		fmt.Fprintf(&b, "VCS_DEPLOY_CREDENTIAL=%s\nINTERNAL_SERVICE_JWT=%s\n", m.tok.ScopedPassword(siteSID, "git"), m.tok.JWT(siteSID))
	} else {
		fmt.Fprintf(&b, "AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\nAWS_DEFAULT_REGION=ap-southeast-1\nS3_BUCKET=%s-backups\n",
			m.tok.AWSKey(sessionID), m.tok.AWSSecret(siteSID), sys)
		fmt.Fprintf(&b, "SMTP_HOST=mail.%s\nSMTP_PORT=587\nSMTP_ENCRYPTION=tls\nMAIL_FROM_ADDRESS=noreply@%s\n", dom, dom)
		fmt.Fprintf(&b, "GITHUB_DEPLOY_TOKEN=%s\nINTERNAL_SERVICE_JWT=%s\n", m.tok.GitHubToken(siteSID), m.tok.JWT(siteSID))
	}
	fmt.Fprintf(&b, "PAYMENT_API_KEY=%s\n", m.tok.APIKey(sessionID))
	fmt.Fprintf(&b, "ADMIN_URL=https://ops.%s/login\nADMIN_USER=%s\nADMIN_PASSWORD=%s\n", dom, svc, m.tok.Password(siteSID))
	fmt.Fprintf(&b, "METRICS_ENABLED=true\nOTEL_EXPORTER_OTLP_ENDPOINT=http://otel.%s:4317\n", dom)
	if m.curConfig().Deception.Estate.EffectiveEnabled() {
		fmt.Fprintf(&b, "SERVICE_MESH_GATEWAY=%s/portal-core-01/\n", m.curConfig().EffectiveEstatePathPrefix())
	}
	fmt.Fprintf(&b, "INTERNAL_API=%s/api/v1/users\nARCHIVE_INDEX=%s/\n", m.base, m.base)
	return b.String()
}
