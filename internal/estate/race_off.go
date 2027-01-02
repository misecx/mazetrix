// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

//go:build !race

package estate

// suspectMedianCeilingUs enforces non-blocking sub-200us median Estate generation
// (typical native PGO median is 3-5us; 200us absorbs 2-vCPU CI VM hypervisor jitter
// while staying >40x below blocking KDF tarpits).
const suspectMedianCeilingUs int64 = 200
