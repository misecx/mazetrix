// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

//go:build !windows

package siem

import (
	"os"
	"syscall"
)

func openFileNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag|syscall.O_NOFOLLOW, perm)
}
