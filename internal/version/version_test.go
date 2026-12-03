// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package version

import (
	"strings"
	"testing"
)

func TestVersionMetadata(t *testing.T) {
	b := Banner()
	if !strings.Contains(b, "Mazetrix") || !strings.Contains(b, "PhuongNA") || !strings.Contains(b, "1.2.0") {
		t.Fatalf("unexpected banner: %q", b)
	}
	if !strings.Contains(Footer, "Mazetrix") || (!strings.Contains(Footer, "PhuongNA") && !strings.Contains(Footer, "@misecx")) {
		t.Fatalf("unexpected footer: %q", Footer)
	}
}
