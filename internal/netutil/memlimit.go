// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

// Package netutil provides pure-stdlib OS tuning helpers (Linux cgroup v2/v1 auto
// GOMEMLIMIT and optional cross-platform SO_REUSEPORT listener support).
package netutil

import (
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// ApplyAutoMemLimit sets Go's soft memory limit (debug.SetMemoryLimit) to 85%
// of the container's cgroup memory ceiling on Linux when GOMEMLIMIT is not
// already explicitly configured in the environment. Safe no-op on non-Linux
// hosts or unlimited cgroups.
func ApplyAutoMemLimit() (int64, bool) {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) != "" {
		return 0, false
	}
	limitBytes := readCgroupMemoryLimit()
	if limitBytes <= 0 {
		return 0, false
	}
	target := int64(float64(limitBytes) * 0.85)
	if target < 32<<20 {
		return 0, false
	}
	debug.SetMemoryLimit(target)
	return target, true
}

func readCgroupMemoryLimit() int64 {
	// cgroup v2 unified hierarchy
	if b, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		s := strings.TrimSpace(string(b))
		if s != "" && s != "max" {
			if v, perr := strconv.ParseInt(s, 10, 64); perr == nil && v > 0 && v < (1<<50) {
				return v
			}
		}
	}
	// cgroup v1 legacy hierarchy
	if b, err := os.ReadFile("/sys/fs/cgroup/memory/memory.limit_in_bytes"); err == nil {
		s := strings.TrimSpace(string(b))
		if s != "" {
			if v, perr := strconv.ParseInt(s, 10, 64); perr == nil && v > 0 && v < (1<<50) {
				return v
			}
		}
	}
	return 0
}
