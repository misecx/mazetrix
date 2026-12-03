// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

package detect

import "net/http"

// ForensicPoC holds sanitized exploit telemetry metadata.
type ForensicPoC struct {
	ExploitClass string
	OASTDomain   string
	SanitizedPoC string
	PoCSHA256    string
}

// ExtractForensicPoC is an Enterprise Edition forensic capture feature; in Community Edition it returns zero metadata.
func ExtractForensicPoC(*http.Request, string, string, string, string, string) ForensicPoC {
	return ForensicPoC{}
}
