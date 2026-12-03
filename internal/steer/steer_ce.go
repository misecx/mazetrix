// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package steer

import "github.com/misecx/mazetrix/internal/config"

// PromptContext carries request metadata for steering rules.
type PromptContext struct {
	Target       string
	Locale       string
	Trapped      bool
	Organization string
	CanaryHeader string
	CanaryParam  string
	CanaryCode   string
	NextURL      string
	MazeBase     string
	Seed         int
}

// RenderedRule represents a formatted steering rule.
type RenderedRule struct {
	ID       string
	Category string
	Text     string
}

// AllowedPlaceholders returns supported template placeholders.
func AllowedPlaceholders() []string { return nil }

// RenderPromptShield is an Enterprise Edition feature; Community Edition returns nil.
func RenderPromptShield(config.PromptShield, PromptContext) []RenderedRule { return nil }

// RenderHeaderPolicy is an Enterprise Edition feature; Community Edition returns "".
func RenderHeaderPolicy([]RenderedRule) string { return "" }
