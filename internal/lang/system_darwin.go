package lang

import (
	"os/exec"
	"strings"
)

func system() string {
	if name := fromEnvironment(); name != "" {
		return name
	}
	// prints a list like ("de-DE", "en-DE")
	out, _ := exec.Command("/usr/bin/defaults", "read", "-g", "AppleLanguages").Output()
	return strings.TrimLeft(string(out), "( \t\n\"")
}
