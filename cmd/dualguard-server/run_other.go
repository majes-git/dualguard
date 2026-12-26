//go:build !linux

package main

import "errors"

// The administration commands work everywhere, which is useful for tests.
func serve() error { return errors.New("the server runs on Linux only") }
