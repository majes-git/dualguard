package conf

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Two servers with the same users exchange their configurations. Each of them
// can change, so both take over what differs from the last common state, the
// base. Both must come to the same result.

// ErrDifferentServers means that two servers have users but not the same keys.
var ErrDifferentServers = errors.New("both servers have users, but different keys")

// winner decides between two versions of the same thing. The zero value means
// that it does not exist.
func winner[T any](base, a, b T, same func(a, b T) bool, exists func(T) bool, order func(a, b T) int) T {
	switch {
	case same(a, b), same(b, base):
		return a
	case same(a, base):
		return b
	case !exists(a), !exists(b): // whoever was removed must not come back
		var none T
		return none
	case order(a, b) > 0:
		return a
	}
	return b
}

type block struct {
	*section
	text string
}

func (b *block) same(o *block) bool {
	return b == o || b != nil && o != nil && maps.Equal(b.keys, o.keys)
}

func (b *block) order(o *block) int { return cmp.Compare(b.canonical(), o.canonical()) }

func (b *block) canonical() string {
	var lines []string
	for _, k := range slices.Sorted(maps.Keys(b.keys)) {
		lines = append(lines, k+"="+b.keys[k])
	}
	return strings.Join(lines, "\n")
}

// blocks returns the sections by kind and name, and their names in order.
func blocks(data []byte) (map[string]*block, []string, error) {
	sections, err := parseSections(data)
	if err != nil {
		return nil, nil, err
	}
	lines := strings.SplitAfter(string(data), "\n")
	found, order := map[string]*block{}, []string{}
	for _, s := range sections {
		id := s.name + " " + s.keys["name"]
		if found[id] != nil {
			return nil, nil, fmt.Errorf("line %d: [%s] exists twice", s.first+1, id)
		}
		text := strings.TrimRight(strings.Join(lines[s.first:s.last], ""), "\n") + "\n"
		found[id] = &block{section: s, text: text}
		order = append(order, id)
	}
	return found, order, nil
}

// Merge applies to mine what theirs has changed since base. It returns mine
// without a change if there is nothing to do. Empty data stands for a server
// without a configuration.
func Merge(base, mine, theirs []byte) ([]byte, error) {
	if len(theirs) == 0 {
		return mine, nil
	}
	if len(mine) == 0 {
		return theirs, nil
	}
	b, _, err := blocks(base)
	if err != nil {
		return nil, err
	}
	m, _, err := blocks(mine)
	if err != nil {
		return nil, err
	}
	t, order, err := blocks(theirs)
	if err != nil {
		return nil, err
	}
	const server = "server "
	if m[server] == nil || t[server] == nil {
		return nil, errors.New("the [Server] section is missing")
	}
	if b[server] == nil && m[server].keys["privatekey"] != t[server].keys["privatekey"] {
		// They have never met. Profiles only work with the key they were made for.
		mineUsed, theirsUsed := hasUsers(m), hasUsers(t)
		if mineUsed && theirsUsed {
			return nil, ErrDifferentServers
		}
		// Without users, the one with tokens or a password for the management UI.
		if mineUsed == theirsUsed {
			mineUsed, theirsUsed = len(m) > 1, len(t) > 1
		}
		if theirsUsed && !mineUsed || mineUsed == theirsUsed && m[server].order(t[server]) < 0 {
			return theirs, nil
		}
		return mine, nil
	}
	result := mine
	for id := range m {
		if !slices.Contains(order, id) {
			order = append(order, id)
		}
	}
	for _, id := range order {
		// If both have changed a user, new keys win, because the old ones may
		// be on a lost device.
		order := func(x, y *block) int {
			if old := b[id]; old != nil && x.keys["publickey"] != y.keys["publickey"] {
				switch old.keys["publickey"] {
				case x.keys["publickey"]:
					return -1
				case y.keys["publickey"]:
					return 1
				}
			}
			return x.order(y)
		}
		next := winner(b[id], m[id], t[id], (*block).same, func(b *block) bool { return b != nil }, order)
		if next.same(m[id]) {
			continue
		}
		if id == server {
			if next == nil {
				continue
			}
			lines := strings.SplitAfter(string(result), "\n")
			sections, err := parseSections(result)
			if err != nil {
				return nil, err
			}
			for _, s := range sections {
				if s.name == "server" {
					result = []byte(strings.Join(lines[:s.first], "") + next.text + strings.Join(lines[s.last:], ""))
				}
			}
			continue
		}
		if old := m[id]; old != nil {
			if result, err = removeSection(result, old.name, old.keys["name"]); err != nil {
				return nil, err
			}
		}
		if next != nil {
			result = append(slices.Clip(result), "\n"+next.text...)
		}
	}
	return result, nil
}

func hasUsers(b map[string]*block) bool {
	for _, s := range b {
		if s.name == "user" {
			return true
		}
	}
	return false
}

// MergeMaps does the same for a JSON object, key by key.
func MergeMaps(base, mine, theirs map[string]json.RawMessage) map[string]json.RawMessage {
	result := map[string]json.RawMessage{}
	same := func(a, b json.RawMessage) bool { return string(a) == string(b) }
	exists := func(a json.RawMessage) bool { return a != nil }
	order := func(a, b json.RawMessage) int { return cmp.Compare(string(a), string(b)) }
	for _, m := range []map[string]json.RawMessage{mine, theirs} {
		for id := range m {
			if next := winner(base[id], mine[id], theirs[id], same, exists, order); next != nil {
				result[id] = next
			}
		}
	}
	return result
}
