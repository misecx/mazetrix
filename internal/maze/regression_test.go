// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package maze

import (
	"sync/atomic"
	"testing"

	"github.com/misecx/mazetrix/internal/config"
	"github.com/misecx/mazetrix/internal/token"
)

type localeCaptureProse struct {
	lastLocale atomic.Value
}

func (p *localeCaptureProse) Paragraphs(path, title, locale string) ([]string, bool) {
	p.lastLocale.Store(locale)
	return []string{"Paragraph one.", "Paragraph two."}, true
}

func TestMazeCurConfigLiveUpdateP207(t *testing.T) {
	cfg := config.Default()
	cfg.Secret = "maze-p207-secret-0123456789"
	cfg.Content.Locale = "en"
	tok := token.New(cfg.Secret)
	prose := &localeCaptureProse{}
	mz := New(cfg, tok, prose)

	var active atomic.Pointer[config.Config]
	active.Store(cfg)
	mz.SetConfigProvider(func() *config.Config { return active.Load() })

	// Update config live: add a new trap prefix and switch locale to "vi".
	next := *cfg
	next.Traps.Prefixes = []string{"/kb-archive", "/live-docs"}
	next.Content.Locale = "vi"
	active.Store(&next)

	if k, _ := mz.kind("/live-docs/api/v1/users"); k != "api" {
		t.Fatalf("mz.kind on live-added prefix = %q, want api", k)
	}

	ln := mz.EntryLink("live-locale-seed")
	mz.Serve(ln.Href, nil, "sess-p207")
	if got, _ := prose.lastLocale.Load().(string); got != "vi" {
		t.Fatalf("Prose.Paragraphs received locale %q after live config switch, want vi", got)
	}
}
