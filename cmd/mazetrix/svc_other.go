// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

//go:build !windows

package main

import (
	"context"
	"os/signal"
	"syscall"
)

func runServiceOrConsole(fn func(ctx context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return fn(ctx)
}
