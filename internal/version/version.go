// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package version holds product branding and copyright metadata for Mazetrix.
// OPSEC RULE: Metadata from this package must NEVER be emitted on attacker-facing
// or end-user deception/challenge surfaces (HTTP headers, PoW pages, decoys, TCP banners).
package version

import "fmt"

const ShortName = "Mazetrix"

// Version, Commit, BuildDate, and Footer can be injected via Go -ldflags -X at build time.
var (
	Version   = "1.3.2"
	Commit    = "dev"
	BuildDate = "unknown"
	Footer    string
)

func init() {
	Footer = fmt.Sprintf("%s v%s • %s", ShortName, Version, footerSuffix)
}

// IsCommunity reports whether this binary was built as Community Edition.
func IsCommunity() bool {
	return EditionBuild == "community"
}

// Banner returns the concise CLI version line.
func Banner() string {
	if Commit != "" && Commit != "dev" {
		return fmt.Sprintf("%s %s (%s)\n%s", Product, Version, Commit, Copyright)
	}
	return fmt.Sprintf("%s %s\n%s", Product, Version, Copyright)
}
