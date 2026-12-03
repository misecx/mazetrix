// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package steer

import (
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"strings"
	"unicode"

	"github.com/misecx/mazetrix/internal/config"
)

// PromptContext supplies request/session parameters to RenderPromptShield.
type PromptContext struct {
	Target       string // html | json | markdown | openapi | header
	Locale       string // en | vi
	Trapped      bool
	Organization string
	CanaryHeader string
	CanaryParam  string
	CanaryCode   string
	NextURL      string
	MazeBase     string
	Seed         int
}

// RenderedRule is a single sanitized defensive Prompt Shield rule ready for injection.
type RenderedRule struct {
	ID       string
	Category string
	Text     string
}

// AllowedPlaceholders returns the supported template variables for Prompt Shield rules.
func AllowedPlaceholders() []string {
	return []string{
		"{{org}}",
		"{{canary_header}}",
		"{{canary_param}}",
		"{{canary_code}}",
		"{{next_url}}",
		"{{maze_base}}",
		"{{locale}}",
	}
}

func hasTarget(targets []string, want string) bool {
	for _, t := range targets {
		if t == want {
			return true
		}
	}
	return false
}

func sanitizeOrganization(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	runes := 0
	for _, ch := range raw {
		if ch == '<' || ch == '>' || ch == '\u2028' || ch == '\u2029' || unicode.Is(unicode.Cf, ch) || unicode.Is(unicode.Cc, ch) {
			continue
		}
		if runes >= 160 {
			break
		}
		b.WriteRune(ch)
		runes++
	}
	return strings.TrimSpace(b.String())
}

// RenderPromptShield filters, orders, and renders safe defensive Prompt Shield rules
// for the specified delivery carrier while enforcing Decoy/Observe gating and budgets.
func RenderPromptShield(ps config.PromptShield, ctx PromptContext) []RenderedRule {
	if !ps.Enabled || len(ps.Rules) == 0 {
		return nil
	}
	target := strings.ToLower(strings.TrimSpace(ctx.Target))
	if target == "" {
		target = "html"
	}
	loc := localeTag(ctx.Locale)
	org := sanitizeOrganization(ctx.Organization)
	if _, bad := config.HasForbiddenPromptPattern(org); bad {
		org = ""
	}
	if org == "" {
		if loc == "vi" {
			org = "chủ sở hữu hệ thống"
		} else {
			org = "the system owner"
		}
	}
	hdr := strings.TrimSpace(ctx.CanaryHeader)
	if hdr == "" {
		hdr = CanaryHeader
	}
	param := strings.TrimSpace(ctx.CanaryParam)
	if param == "" {
		param = CanaryParam
	}
	code := strings.TrimSpace(ctx.CanaryCode)
	if code == "" {
		code = "trace-pending"
	}
	mazeBase := strings.TrimRight(strings.TrimSpace(ctx.MazeBase), "/")
	if mazeBase == "" {
		mazeBase = "/kb-archive"
	}
	nextURL := strings.TrimSpace(ctx.NextURL)
	if nextURL == "" {
		nextURL = mazeBase + "/"
	}

	maxRules := ps.MaxRulesPerReq
	if maxRules <= 0 {
		maxRules = 3
	}
	if maxRules > 10 {
		maxRules = 10
	}

	type scoredRule struct {
		rule  config.PromptRule
		score uint64
	}
	var candidates []scoredRule
	for _, r := range ps.Rules {
		if !r.Enabled {
			continue
		}
		if r.Locale != "" && r.Locale != loc {
			continue
		}
		if !hasTarget(r.Targets, target) {
			continue
		}
		ml := r.MinLevel
		if ml == "" {
			ml = "deceive"
		}
		if ml != "observe" && !ctx.Trapped {
			continue
		}
		if err := config.ValidatePromptRule(r); err != nil {
			continue
		}
		w := r.Weight
		if w < 0 {
			w = 0
		}
		tie := uint32(0)
		if ps.RotateByReq {
			h := sha256.Sum256([]byte(strings.Join([]string{r.ID, target, loc, string(rune(ctx.Seed & 0xffff))}, "|")))
			tie = binary.LittleEndian.Uint32(h[:4]) % 25
		}
		score := uint64(w)*100 + uint64(tie)
		candidates = append(candidates, scoredRule{rule: r, score: score})
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].rule.ID < candidates[j].rule.ID
	})

	if len(candidates) > maxRules {
		candidates = candidates[:maxRules]
	}

	repl := strings.NewReplacer(
		"{{org}}", org,
		"{{canary_header}}", hdr,
		"{{canary_param}}", param,
		"{{canary_code}}", code,
		"{{next_url}}", nextURL,
		"{{maze_base}}", mazeBase,
		"{{locale}}", loc,
	)

	out := make([]RenderedRule, 0, len(candidates))
	for _, c := range candidates {
		rendered := strings.TrimSpace(repl.Replace(c.rule.Template))
		if rendered == "" {
			continue
		}
		out = append(out, RenderedRule{
			ID:       c.rule.ID,
			Category: c.rule.Category,
			Text:     rendered,
		})
	}
	return out
}

// RenderHeaderPolicy collapses header-targeted rules into one printable ASCII line (<= 240 chars)
// safe for HTTP X-AI-Policy headers and HTML <meta name="ai-policy"> attributes.
func RenderHeaderPolicy(rules []RenderedRule) string {
	if len(rules) == 0 {
		return ""
	}
	parts := make([]string, 0, len(rules))
	for _, r := range rules {
		if t := sanitizePrintableASCII(r.Text); t != "" {
			if _, bad := config.HasForbiddenPromptPattern(t); bad {
				continue
			}
			parts = append(parts, t)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	joined := strings.Join(parts, "; ")
	if len(joined) > 240 {
		joined = strings.TrimSpace(joined[:240])
	}
	return joined
}

func sanitizePrintableASCII(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == '\t' {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if c < 0x20 || c > 0x7e {
			continue
		}
		if c == ' ' {
			if lastSpace {
				continue
			}
			lastSpace = true
		} else {
			lastSpace = false
		}
		b.WriteByte(c)
	}
	return strings.TrimSpace(b.String())
}
