// Command lmo turns a translation for LuCI into the format that LuCI reads, like
// its own po2lmo. It fails if a text of the sources is missing in the translation.
// Usage: lmo INPUT.po OUTPUT.lmo SOURCE...
package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	texts  = regexp.MustCompile(`_\('((?:[^'\\]|\\.)*)'`) // in JavaScript
	titles = regexp.MustCompile(`"title": ("[^"]*")`)     // in the menu
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 4 {
		log.Fatal("usage: lmo INPUT.po OUTPUT.lmo SOURCE...")
	}
	po, err := os.ReadFile(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	translations, err := parse(string(po))
	if err != nil {
		log.Fatal(err)
	}
	used := map[string]bool{}
	for _, path := range os.Args[3:] {
		data, err := os.ReadFile(path)
		if err != nil {
			log.Fatal(err)
		}
		for _, m := range texts.FindAllStringSubmatch(string(data), -1) {
			used[strings.ReplaceAll(m[1], `\'`, "'")] = true
		}
		for _, m := range titles.FindAllStringSubmatch(string(data), -1) {
			title, _ := strconv.Unquote(m[1])
			used[title] = true
		}
	}
	failed := false
	for _, text := range slices.Sorted(maps.Keys(used)) {
		if translations[text] == "" {
			log.Printf("%s: missing: %q", os.Args[1], text)
			failed = true
		}
	}
	for text := range translations {
		if !used[text] {
			log.Printf("%s: not used: %q", os.Args[1], text)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[2], format(translations), 0o644); err != nil {
		log.Fatal(err)
	}
}

// parse reads pairs of msgid and msgstr, each on one line.
func parse(po string) (map[string]string, error) {
	translations := map[string]string{}
	id, n := "", 0
	for line := range strings.Lines(po) {
		n++
		line = strings.TrimSpace(line)
		key, value, _ := strings.Cut(line, " ")
		if line == "" || line[0] == '#' || line[0] == '"' { // the last one is the header
			continue
		}
		text, err := strconv.Unquote(value)
		switch {
		case err != nil || key != "msgid" && key != "msgstr":
			return nil, fmt.Errorf("line %d: expected msgid or msgstr with a text", n)
		case key == "msgid":
			id = text
		case id != "":
			translations[id] = text
		}
	}
	return translations, nil
}

func format(translations map[string]string) []byte {
	type entry struct{ key, offset, length uint32 }
	var out []byte
	var index []entry
	for _, id := range slices.Sorted(maps.Keys(translations)) {
		text := translations[id]
		if hash(id) == hash(text) { // LuCI shows the original
			continue
		}
		index = append(index, entry{hash(id), uint32(len(out)), uint32(len(text))})
		out = append(out, text...)
		for len(out)%4 != 0 {
			out = append(out, 0)
		}
	}
	slices.SortFunc(index, func(a, b entry) int { return int(int64(a.key) - int64(b.key)) })
	start := uint32(len(out))
	for _, e := range index {
		for _, n := range []uint32{e.key, 1, e.offset, e.length} { // 1 is the number of plural forms
			out = binary.BigEndian.AppendUint32(out, n)
		}
	}
	return binary.BigEndian.AppendUint32(out, start)
}

// hash is SuperFastHash by Paul Hsieh.
func hash(s string) uint32 {
	h := uint32(len(s))
	for ; len(s) >= 4; s = s[4:] {
		h += uint32(s[0]) | uint32(s[1])<<8
		h = h<<16 ^ (uint32(s[2])|uint32(s[3])<<8)<<11 ^ h
		h += h >> 11
	}
	signed := func(b byte) uint32 { return uint32(int32(int8(b))) }
	switch len(s) {
	case 3:
		h += uint32(s[0]) | uint32(s[1])<<8
		h ^= h << 16
		h ^= signed(s[2]) << 18
		h += h >> 11
	case 2:
		h += uint32(s[0]) | uint32(s[1])<<8
		h ^= h << 11
		h += h >> 17
	case 1:
		h += signed(s[0])
		h ^= h << 10
		h += h >> 1
	}
	h ^= h << 3
	h += h >> 5
	h ^= h << 4
	h += h >> 17
	h ^= h << 25
	h += h >> 6
	return h
}
