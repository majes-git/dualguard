//go:build tools

package android

import (
	_ "github.com/majes-git/dualguard/mobile"
	_ "golang.org/x/mobile/bind"
	_ "golang.org/x/mobile/cmd/gobind"
	_ "golang.org/x/mobile/cmd/gomobile"
)
