// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package botauth verifies signed automated clients: HTTP Message
// Signatures (RFC 9421) with Ed25519 keys, in the profile used by Web Bot
// Auth (tag "web-bot-auth", components "@authority" and optionally
// "signature-agent"). A verified agent is one whose operator you trust
// enough to list its key; the gateway can then let it through.
//
// Only what the profile needs is implemented: the "@authority",
// "@method", "@path", "@target-uri" derived components and plain header
// fields, sf-string parameters, and the ed25519 algorithm.
package botauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Verifier holds trusted keys by key id and a bounded replay cache.
type Verifier struct {
	keys map[string]ed25519.PublicKey

	mu         sync.Mutex
	now        func() time.Time
	replay     map[string]time.Time
	replayRing []string
	replayHead int
}

// Thumbprint returns the RFC 7638 JWK thumbprint of an Ed25519 public key,
// the key id Web Bot Auth uses.
func Thumbprint(pub ed25519.PublicKey) string {
	x := base64.RawURLEncoding.EncodeToString(pub)
	sum := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// New builds a verifier from key id -> base64url public key. Key ids that
// are empty are replaced by the key's thumbprint.
func New(keys map[string]string) (*Verifier, error) {
	v := &Verifier{
		keys:   map[string]ed25519.PublicKey{},
		now:    time.Now,
		replay: map[string]time.Time{},
	}
	for id, k := range keys {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(k, "="))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("key %q: not a base64url Ed25519 public key", id)
		}
		pub := ed25519.PublicKey(raw)
		if id == "" || id == "auto" {
			id = Thumbprint(pub)
		}
		v.keys[id] = pub
	}
	return v, nil
}

// SetClock replaces the clock (tests).
func (v *Verifier) SetClock(f func() time.Time) {
	v.mu.Lock()
	v.now = f
	v.mu.Unlock()
}

func (v *Verifier) currentTime() time.Time {
	v.mu.Lock()
	fn := v.now
	v.mu.Unlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

// Result of a verification.
type Result struct {
	KeyID string
	Agent string // Signature-Agent value, if signed
}

const (
	// MaxValidity is the longest signature lifetime accepted, in seconds.
	MaxValidity = 600
	// MaxClockSkew is the maximum allowed age/skew of created timestamps (5m).
	MaxClockSkew = 300
	// MaxReplayEntries bounds the in-memory replay cache.
	MaxReplayEntries = 50000
	// ReplayTTL is how long a verified signature stays in the replay cache.
	ReplayTTL = 10 * time.Minute
)

var (
	ErrNoSignature = errors.New("no signature")
	ErrReplay      = errors.New("signature replay detected")
	errBad         = errors.New("bad signature")
)

type sigParams struct {
	components []string
	raw        string // the inner list with parameters, as sent
	created    int64
	expires    int64
	keyid      string
	alg        string
	tag        string
	nonce      string
}

// parseInput reads one entry of Signature-Input: label=("a" "b");k=v;...
func parseInput(v string) (label string, p sigParams, err error) {
	eq := strings.IndexByte(v, '=')
	if eq < 1 {
		return "", p, errBad
	}
	label = strings.TrimSpace(v[:eq])
	p.raw = strings.TrimSpace(v[eq+1:])
	if !strings.HasPrefix(p.raw, "(") {
		return "", p, errBad
	}
	end := strings.IndexByte(p.raw, ')')
	if end < 0 {
		return "", p, errBad
	}
	for _, c := range strings.Fields(p.raw[1:end]) {
		p.components = append(p.components, strings.Trim(c, `"`))
	}
	for _, kv := range strings.Split(p.raw[end+1:], ";") {
		kv = strings.TrimSpace(kv)
		if kv == "" {
			continue
		}
		k, val, _ := strings.Cut(kv, "=")
		val = strings.Trim(val, `"`)
		switch k {
		case "created":
			p.created, _ = strconv.ParseInt(val, 10, 64)
		case "expires":
			p.expires, _ = strconv.ParseInt(val, 10, 64)
		case "keyid":
			p.keyid = val
		case "alg":
			p.alg = val
		case "tag":
			p.tag = val
		case "nonce":
			p.nonce = val
		}
	}
	return label, p, nil
}

// splitTop splits a structured field dictionary on commas outside
// parentheses and quotes.
func splitTop(s string) []string {
	var out []string
	depth, quoted, start := 0, false, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			quoted = !quoted
		case '(':
			if !quoted {
				depth++
			}
		case ')':
			if !quoted {
				depth--
			}
		case ',':
			if !quoted && depth == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}

func component(r *http.Request, name string) (string, bool) {
	switch name {
	case "@authority":
		return strings.ToLower(r.Host), true
	case "@method":
		return r.Method, true
	case "@path":
		p := r.URL.EscapedPath()
		if p == "" {
			p = "/"
		}
		return p, true
	case "@target-uri":
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		return scheme + "://" + r.Host + r.URL.RequestURI(), true
	}
	if strings.HasPrefix(name, "@") {
		return "", false
	}
	vals := r.Header.Values(name)
	if len(vals) == 0 {
		return "", false
	}
	out := make([]string, len(vals))
	for i := range vals {
		out[i] = strings.TrimSpace(vals[i])
	}
	return strings.Join(out, ", "), true
}

// Base builds the RFC 9421 signature base for the given parameters.
func Base(r *http.Request, components []string, paramsRaw string) (string, error) {
	var b strings.Builder
	for _, c := range components {
		v, ok := component(r, c)
		if !ok {
			return "", fmt.Errorf("component %s missing", c)
		}
		fmt.Fprintf(&b, "%q: %s\n", c, v)
	}
	fmt.Fprintf(&b, "\"@signature-params\": %s", paramsRaw)
	return b.String(), nil
}

// recordReplay checks if replayKey has already been seen within ReplayTTL;
// if not, it records it and returns true. Returns false on replay.
func (v *Verifier) recordReplay(replayKey string, now time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.replay == nil {
		v.replay = map[string]time.Time{}
	}
	if exp, exists := v.replay[replayKey]; exists && now.Before(exp) {
		return false
	}
	if len(v.replay) >= MaxReplayEntries {
		// Sweep expired entries first.
		for k, exp := range v.replay {
			if !now.Before(exp) {
				delete(v.replay, k)
			}
		}
		// Compact ring if needed, or evict oldest active entries to stay bounded.
		if len(v.replay) >= MaxReplayEntries {
			for len(v.replay) >= MaxReplayEntries && len(v.replayRing) > 0 {
				oldest := v.replayRing[v.replayHead]
				v.replayRing[v.replayHead] = ""
				v.replayHead++
				if v.replayHead >= len(v.replayRing) {
					v.replayRing = v.replayRing[:0]
					v.replayHead = 0
				}
				delete(v.replay, oldest)
			}
			// Fallback if map still at cap.
			if len(v.replay) >= MaxReplayEntries {
				v.replay = map[string]time.Time{}
				v.replayRing = v.replayRing[:0]
				v.replayHead = 0
			}
		} else if v.replayHead > MaxReplayEntries/2 {
			// Compact dead prefix of ring.
			rem := make([]string, 0, len(v.replay))
			for _, k := range v.replayRing[v.replayHead:] {
				if _, ok := v.replay[k]; ok {
					rem = append(rem, k)
				}
			}
			v.replayRing = rem
			v.replayHead = 0
		}
	}
	v.replay[replayKey] = now.Add(ReplayTTL)
	v.replayRing = append(v.replayRing, replayKey)
	return true
}

func (v *Verifier) replaySize() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.replay)
}

// Verify checks the request's Web Bot Auth signatures. It returns
// ErrNoSignature when the request carries no Web Bot Auth signature (including
// when a partner API uses generic RFC 9421 signatures without tag="web-bot-auth"
// or Signature-Agent), and a non-nil error when a Web Bot Auth signature is
// present but fails validation or replay checks.
func (v *Verifier) Verify(r *http.Request) (Result, error) {
	in := r.Header.Get("Signature-Input")
	sig := r.Header.Get("Signature")
	hasAgentHeader := strings.TrimSpace(r.Header.Get("Signature-Agent")) != ""
	if in == "" {
		return Result{}, ErrNoSignature
	}
	sigs := map[string][]byte{}
	if sig != "" {
		for _, e := range splitTop(sig) {
			label, val, ok := strings.Cut(e, "=")
			if !ok {
				continue
			}
			val = strings.TrimSpace(val)
			if len(val) < 2 || val[0] != ':' || val[len(val)-1] != ':' {
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(val[1 : len(val)-1])
			if err != nil {
				continue
			}
			sigs[strings.TrimSpace(label)] = raw
		}
	}

	nowTime := v.currentTime()
	now := nowTime.Unix()
	attemptedWBA := hasAgentHeader
	lastErr := errBad

	for _, e := range splitTop(in) {
		label, p, err := parseInput(e)
		if err != nil {
			if strings.Contains(e, `tag="web-bot-auth"`) {
				attemptedWBA = true
			}
			continue
		}
		if p.tag != "web-bot-auth" {
			if hasAgentHeader {
				lastErr = fmt.Errorf("tag %q is not web-bot-auth", p.tag)
			}
			continue
		}
		attemptedWBA = true
		if sig == "" {
			lastErr = errBad
			continue
		}
		if p.alg != "" && p.alg != "ed25519" {
			lastErr = fmt.Errorf("algorithm %q not supported", p.alg)
			continue
		}
		// Both times are required and the window is short: a signature
		// copied off one request must not open the door for long.
		if p.created <= 0 || p.expires <= 0 {
			lastErr = errors.New("signature lacks created or expires")
			continue
		}
		if p.expires <= p.created {
			lastErr = errors.New("signature expires before created")
			continue
		}
		if p.expires-p.created > MaxValidity {
			lastErr = fmt.Errorf("signature valid for %ds, more than %ds", p.expires-p.created, MaxValidity)
			continue
		}
		if now > p.expires {
			lastErr = errors.New("signature expired")
			continue
		}
		if p.created > now+60 {
			lastErr = errors.New("signature created in the future")
			continue
		}
		if now-p.created > MaxClockSkew {
			lastErr = errors.New("signature created timestamp exceeds 5m skew")
			continue
		}
		hasAuth := false
		hasAgentComp := false
		for _, c := range p.components {
			if c == "@authority" {
				hasAuth = true
			}
			if strings.EqualFold(c, "signature-agent") {
				hasAgentComp = true
			}
		}
		if !hasAuth {
			lastErr = errors.New("@authority is not signed")
			continue
		}
		if hasAgentHeader && !hasAgentComp {
			lastErr = errors.New("signature-agent header is not covered by signature")
			continue
		}
		pub, ok := v.keys[p.keyid]
		if !ok {
			lastErr = fmt.Errorf("key %q is not trusted", p.keyid)
			continue
		}
		s, ok := sigs[label]
		if !ok {
			lastErr = errBad
			continue
		}
		base, err := Base(r, p.components, p.raw)
		if err != nil {
			lastErr = err
			continue
		}
		if !ed25519.Verify(pub, []byte(base), s) {
			lastErr = errBad
			continue
		}
		// Prevent signature replay (including replay across different methods/paths).
		replayKey := p.keyid + "|" + strconv.FormatInt(p.created, 10) + "|" + base64.RawURLEncoding.EncodeToString(s)
		if !v.recordReplay(replayKey, nowTime) {
			lastErr = ErrReplay
			continue
		}
		agent := ""
		if hasAgentHeader && hasAgentComp {
			agent = strings.Trim(r.Header.Get("Signature-Agent"), `"`)
		}
		return Result{KeyID: p.keyid, Agent: agent}, nil
	}
	if !attemptedWBA {
		return Result{}, ErrNoSignature
	}
	return Result{}, lastErr
}

func randomNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// Sign adds a Web Bot Auth signature with a fresh random nonce to r (used by
// tests and by the simulator to play a well behaved agent).
func Sign(r *http.Request, priv ed25519.PrivateKey, keyid, agent string, ttl time.Duration) {
	if agent != "" {
		r.Header.Set("Signature-Agent", `"`+agent+`"`)
	}
	now := time.Now().Unix()
	comps := `("@authority")`
	if agent != "" {
		comps = `("@authority" "signature-agent")`
	}
	params := fmt.Sprintf(`%s;created=%d;expires=%d;keyid="%s";alg="ed25519";nonce="%s";tag="web-bot-auth"`,
		comps, now, now+int64(ttl.Seconds()), keyid, randomNonce())
	var list []string
	if agent != "" {
		list = []string{"@authority", "signature-agent"}
	} else {
		list = []string{"@authority"}
	}
	base, _ := Base(r, list, params)
	sig := ed25519.Sign(priv, []byte(base))
	r.Header.Set("Signature-Input", "sig1="+params)
	r.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")
}
