//go:build !windows && !darwin

package lang

func system() string { return fromEnvironment() }
