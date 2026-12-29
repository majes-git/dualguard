package main

import (
	"context"

	"github.com/majes-git/dualguard/internal/fido"
	"golang.org/x/sys/windows"
)

// throughWindows leaves the PIN and the touch to a dialog of Windows, in front of
// the terminal.
type throughWindows struct{}

func (throughWindows) Create(ctx context.Context, c *fido.Creation) (*fido.Attestation, error) {
	return fido.Create(ctx, uintptr(windows.GetForegroundWindow()), c)
}

func (throughWindows) Login(ctx context.Context, r *fido.Request) (*fido.Assertion, error) {
	return fido.Login(ctx, uintptr(windows.GetForegroundWindow()), r)
}

func withSecurityKey(use func(securityKey) error) error { return use(throughWindows{}) }
