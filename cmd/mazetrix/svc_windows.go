// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.

//go:build windows

package main

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	winServiceOwnProcess     = 0x00000010
	winServiceStopped        = 0x00000001
	winServiceStartPending   = 0x00000002
	winServiceStopPending    = 0x00000003
	winServiceRunning        = 0x00000004
	winServiceAcceptStop     = 0x00000001
	winServiceAcceptShutdown = 0x00000004
	winServiceControlStop    = 0x00000001
	winServiceControlShut    = 0x00000005
)

type winServiceTableEntry struct {
	serviceName *uint16
	serviceProc uintptr
}

type winServiceStatus struct {
	serviceType             uint32
	currentState            uint32
	controlsAccepted        uint32
	win32ExitCode           uint32
	serviceSpecificExitCode uint32
	checkPoint              uint32
	waitHint                uint32
}

var (
	modAdvapi32                    = syscall.NewLazyDLL("advapi32.dll")
	procStartServiceCtrlDispatcher = modAdvapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandler = modAdvapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus           = modAdvapi32.NewProc("SetServiceStatus")

	winSvcMu       sync.Mutex
	winSvcFn       func(context.Context) error
	winSvcCancel   context.CancelFunc
	winSvcHandle   uintptr
	winSvcErr      error
	winSvcMainDone atomic.Bool
)

func setWinServiceState(handle uintptr, state, accepted, exitCode, checkPoint, waitHint uint32) {
	if handle == 0 {
		return
	}
	st := winServiceStatus{
		serviceType:      winServiceOwnProcess,
		currentState:     state,
		controlsAccepted: accepted,
		win32ExitCode:    exitCode,
		checkPoint:       checkPoint,
		waitHint:         waitHint,
	}
	_, _, _ = procSetServiceStatus.Call(handle, uintptr(unsafe.Pointer(&st)))
}

func winServiceCtrlHandler(control, eventType uint32, eventData, contextPtr uintptr) uintptr {
	switch control {
	case winServiceControlStop, winServiceControlShut:
		setWinServiceState(winSvcHandle, winServiceStopPending, 0, 0, 1, 10000)
		if winSvcCancel != nil {
			winSvcCancel()
		}
		return 0
	default:
		return 0
	}
}

func winServiceMain(argc uint32, argv **uint16) uintptr {
	winSvcMainDone.Store(true)
	namePtr, _ := syscall.UTF16PtrFromString("MazetrixAgent")
	h, _, _ := procRegisterServiceCtrlHandler.Call(
		uintptr(unsafe.Pointer(namePtr)),
		syscall.NewCallback(winServiceCtrlHandler),
		0,
	)
	if h == 0 {
		return 0
	}
	winSvcHandle = h
	setWinServiceState(h, winServiceStartPending, 0, 0, 1, 5000)

	ctx, cancel := context.WithCancel(context.Background())
	winSvcCancel = cancel

	fn := winSvcFn
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- fn(ctx)
	}()

	setWinServiceState(h, winServiceRunning, winServiceAcceptStop|winServiceAcceptShutdown, 0, 0, 0)

	var exitCode uint32
	select {
	case err := <-doneCh:
		if err != nil {
			winSvcErr = err
			exitCode = 1
		}
	case <-ctx.Done():
		select {
		case err := <-doneCh:
			if err != nil {
				winSvcErr = err
				exitCode = 1
			}
		case <-time.After(10 * time.Second):
		}
	}

	setWinServiceState(h, winServiceStopped, 0, exitCode, 0, 0)
	return 0
}

// runServiceOrConsole attaches cleanly to the Windows Service Control Manager (SCM) when
// launched via Start-Service/sc.exe, and falls back to interactive console signals otherwise.
func runServiceOrConsole(fn func(ctx context.Context) error) error {
	winSvcMu.Lock()
	winSvcFn = fn
	winSvcErr = nil
	winSvcHandle = 0
	winSvcCancel = nil
	winSvcMainDone.Store(false)
	winSvcMu.Unlock()

	svcNamePtr, err := syscall.UTF16PtrFromString("MazetrixAgent")
	if err == nil {
		table := [2]winServiceTableEntry{
			{
				serviceName: svcNamePtr,
				serviceProc: syscall.NewCallback(winServiceMain),
			},
			{},
		}
		r1, _, _ := procStartServiceCtrlDispatcher.Call(uintptr(unsafe.Pointer(&table[0])))
		if r1 != 0 || winSvcMainDone.Load() {
			return winSvcErr
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return fn(ctx)
}
