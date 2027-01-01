package conf

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// Commands are what an administrator wants to run when a profile connects and
// disconnects, every list in its order. They are never part of a profile,
// because everybody who may use the client may also change the profiles.
type Commands struct {
	PreUp, PostUp, PreDown, PostDown []string
}

// CommandsTemplate is the content of a new file with commands.
const CommandsTemplate = `# Commands that DualGuard runs with system privileges when a profile connects
# or disconnects. Only administrators may change this file. The name in brackets
# is the name of the profile. A setting may be repeated.
#
#[office]
#PreUp =
#PostUp =
#PreDown =
#PostDown =
`

// ParseCommands returns the commands for one profile. Mistakes in the sections
// of other profiles are errors, too. Unlike in other files, only whole lines
// are comments, because commands may contain the character #.
func ParseCommands(data []byte, profile string) (*Commands, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("the file must have the encoding UTF-8")
	}
	wanted := &Commands{}
	var cur *Commands
	seen := map[string]bool{}
	for n, line := range strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '[' && line[len(line)-1] == ']' {
			name := ProfileName(line[1 : len(line)-1])
			if err := CheckProfileName(name); err != nil {
				return nil, fmt.Errorf("line %d: %w", n+1, err)
			}
			if seen[name] {
				return nil, fmt.Errorf("line %d: the profile %s appears twice", n+1, name)
			}
			seen[name] = true
			if cur = (&Commands{}); name == profile {
				cur = wanted
			}
			continue
		}
		key, command, ok := strings.Cut(line, "=")
		if !ok || cur == nil {
			return nil, fmt.Errorf("line %d: expected a [Section] or Key = Value", n+1)
		}
		var list *[]string
		switch key = strings.TrimSpace(key); strings.ToLower(key) {
		case "preup":
			list = &cur.PreUp
		case "postup":
			list = &cur.PostUp
		case "predown":
			list = &cur.PreDown
		case "postdown":
			list = &cur.PostDown
		default:
			return nil, fmt.Errorf("line %d: unknown key %q", n+1, key)
		}
		if command = strings.TrimSpace(command); command != "" {
			*list = append(*list, command)
		}
	}
	return wanted, nil
}
