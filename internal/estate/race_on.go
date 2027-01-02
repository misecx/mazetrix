// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

//go:build race

package estate

// suspectMedianCeilingUs accounts for ~10-15x ThreadSanitizer (-race) instrumentation
// and multi-package parallel test contention during `go test -race ./...`.
const suspectMedianCeilingUs int64 = 1000
