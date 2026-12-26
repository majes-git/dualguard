//go:build !linux

package about

func kernelVersion() string { return "" }
