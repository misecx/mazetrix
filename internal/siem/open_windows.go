// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

//go:build windows

package siem

import (
	"fmt"
	"os"
)

func openFileNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return nil, fmt.Errorf("refusing non-regular or symlink file sink %q", path)
	}
	return os.OpenFile(path, flag, perm)
}
