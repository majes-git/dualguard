//go:build !linux && !(darwin && cgo)

package fido

import "errors"

// On Windows, see webauthn_windows.go. On macOS, this needs cgo.
func list() ([]string, error)     { return nil, errors.ErrUnsupported }
func open(string) (Device, error) { return nil, errors.ErrUnsupported }
