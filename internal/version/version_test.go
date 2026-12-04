// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package version

import (
	"regexp"
	"strings"
	"testing"
)

var semverPattern = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)

func TestVersionMetadata(t *testing.T) {
	if !semverPattern.MatchString(Version) {
		t.Fatalf("Version %q is not valid SemVer", Version)
	}
	b := Banner()
	if !strings.Contains(b, ShortName) || !strings.Contains(b, "PhuongNA") || !strings.Contains(b, Version) {
		t.Fatalf("unexpected banner: %q", b)
	}
	if !strings.Contains(Footer, ShortName) || !strings.Contains(Footer, Version) || (!strings.Contains(Footer, "PhuongNA") && !strings.Contains(Footer, "@misecx")) {
		t.Fatalf("unexpected footer: %q", Footer)
	}
}
