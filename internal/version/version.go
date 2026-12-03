// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package version holds product branding and copyright metadata for Mazetrix.
// OPSEC RULE: Metadata from this package must NEVER be emitted on attacker-facing
// or end-user deception/challenge surfaces (HTTP headers, PoW pages, decoys, TCP banners).
package version

import "fmt"

const (
	ShortName = "Mazetrix"
	Version   = "1.2.0"
)

// IsCommunity reports whether this binary was built as Community Edition.
func IsCommunity() bool {
	return EditionBuild == "community"
}

// Banner returns the concise CLI version line.
func Banner() string {
	return fmt.Sprintf("%s %s\n%s", Product, Version, Copyright)
}
