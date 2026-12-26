//go:build !unix

package main

// lockConfig does nothing, because the server only runs on Linux.
func lockConfig() (unlock func(), err error) { return func() {}, nil }
