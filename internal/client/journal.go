package client

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/majes-git/dualguard/internal/ipc"
	"github.com/majes-git/dualguard/internal/lang"
)

const (
	journalSize   = 500  // entries
	journalLine   = 500  // characters of an entry
	journalOutput = 50   // lines of one command
	journalAnswer = 90e3 // bytes, less than a message of package ipc may have
)

// journal keeps the last steps for the user interface, in memory only. All
// local users may read it, so it hides secrets, and the output of commands is
// only for administrators.
type journal struct {
	mu      sync.Mutex
	entries []ipc.LogEntry
	last    int64
}

// newJournal starts with a number that is higher than those of an earlier
// service, so that a user interface notices the difference.
func newJournal() *journal { return &journal{last: time.Now().UnixMilli()} }

func (j *journal) add(profile, level, text string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.last++
	j.entries = append(j.entries, ipc.LogEntry{
		ID: j.last, Time: time.Now().UnixMilli(), Profile: profile, Level: level, Text: hideSecrets(text),
	})
	if n := len(j.entries) - journalSize; n > 0 {
		j.entries = append([]ipc.LogEntry(nil), j.entries[n:]...)
	}
}

func (j *journal) lastID() int64 {
	if j == nil {
		return 0
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.last
}

// after returns the entries that are newer than the given one, or the newest of
// them if there are too many.
func (j *journal) after(id int64, admin bool, language string) []ipc.LogEntry {
	list := []ipc.LogEntry{}
	if j == nil {
		return list
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	hidden := false
	for _, e := range j.entries {
		if e.Level == ipc.LogOutput && !admin {
			if hidden {
				continue // one line for all of them
			}
			hidden = true
			e.Level, e.Text = "", "the output of this command is only visible to administrators"
		} else {
			hidden = false
		}
		if e.ID <= id {
			continue
		}
		if e.Level != ipc.LogOutput {
			e.Text = lang.Translate(language, e.Text)
		}
		list = append(list, e)
	}
	size := 0
	for i := len(list) - 1; i >= 0; i-- {
		// A character may need six bytes in JSON.
		for _, r := range list[i].Text {
			if size++; r > unicode.MaxASCII || r < ' ' || strings.ContainsRune(`"\<>&`, r) {
				size += 5
			}
		}
		if size += 200; size > journalAnswer {
			return list[i+1:]
		}
	}
	return list
}

// steps writes what happens with one profile to the journal and to the log of
// the service. Without a journal, only the log gets it.
type steps struct {
	journal *journal
	profile string
}

func (s steps) add(level, format string, args ...any) {
	text := fmt.Sprintf(format, args...)
	if s.profile == "" {
		log.Print(text)
	} else {
		log.Printf("%s: %s", s.profile, text)
	}
	if s.journal != nil {
		s.journal.add(s.profile, level, text)
	}
}

func (m *Manager) steps(profile string) steps { return steps{m.journal, profile} }

func (s steps) info(format string, args ...any) { s.add("", format, args...) }
func (s steps) warn(format string, args ...any) { s.add(ipc.LogWarning, format, args...) }
func (s steps) fail(err error)                  { s.add(ipc.LogError, "%s", err.Error()) }

// output takes over what a command has printed.
func (s steps) output(command, text string) {
	lines, key := 0, false
	for _, line := range strings.Split(text, "\n") {
		if line = cleanLine(line); line == "" {
			continue
		}
		log.Printf("%s: %s", command, line)
		begins, ends := strings.Contains(line, "-----BEGIN "), strings.Contains(line, "-----END ")
		if key = (key || begins) && !ends; key && !begins || ends {
			continue // the first line of it says that something is hidden
		}
		if lines++; s.journal != nil && lines <= journalOutput {
			s.journal.add(s.profile, ipc.LogOutput, line)
		}
	}
	if more := lines - journalOutput; more > 0 && s.journal != nil {
		s.journal.add(s.profile, ipc.LogWarning, fmt.Sprintf("%s: %d more lines are in the log of the service", command, more))
	}
}

type stepsKey struct{}

func withSteps(ctx context.Context, s steps) context.Context {
	return context.WithValue(ctx, stepsKey{}, s)
}

// stepsOf returns what withSteps has stored. Without it, nothing is reported.
func stepsOf(ctx context.Context) reporter {
	if s, ok := ctx.Value(stepsKey{}).(steps); ok {
		return s
	}
	return silent{}
}

type reporter interface {
	info(format string, args ...any)
	warn(format string, args ...any)
}

type silent struct{}

func (silent) info(string, ...any) {}
func (silent) warn(string, ...any) {}

var escapeSequence = regexp.MustCompile(`\x1b(\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[@-Z\\-_])`)

// cleanLine removes colors and other control characters.
func cleanLine(line string) string {
	line = escapeSequence.ReplaceAllString(line, "")
	line = strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(line, "\uFFFD"))
	return strings.TrimSpace(line)
}

const secretNames = `(?:pass(?:word|wd|phrase|code|wort)|pwd|kennwort|secret|token|api[-_ ]?key|(?:private|preshared|secret|access)[-_ ]?key|psk|credentials?|authorization|cookie)`

// secrets are texts that look like one. This cannot find all of them, which is
// why the output of commands is only for administrators as well.
var secrets = []struct {
	pattern *regexp.Regexp
	with    string
}{
	{regexp.MustCompile(`(?s)-----BEGIN .*`), "(hidden)"},
	{regexp.MustCompile(`[A-Za-z0-9+/]{43}=`), "(hidden)"}, // a WireGuard key
	{regexp.MustCompile(`\b[0-9a-fA-F]{64,}\b`), "(hidden)"},
	{regexp.MustCompile(`[A-Za-z0-9+/]{60,}={0,2}`), "(hidden)"},
	{regexp.MustCompile(`\beyJ[\w-]+\.[\w-]+\.[\w-]*`), "(hidden)"}, // a JSON web token
	{regexp.MustCompile(`(://[^\s:/@]*:)[^\s/@]+@`), "${1}(hidden)@"},
	{regexp.MustCompile(`(?i)\b((?:bearer|basic)\s+)[\w.~+/=-]{8,}`), "${1}(hidden)"},
	{regexp.MustCompile(`(?i)((?:--?|/)[\w-]*` + secretNames + `\s+)\S+`), "${1}(hidden)"},
	{regexp.MustCompile(`(?i)(` + secretNames + `[\w-]*["']?\s*[:=]\s*)\S.*`), "${1}(hidden)"},
}

func hideSecrets(text string) string {
	for _, s := range secrets {
		text = s.pattern.ReplaceAllString(text, s.with)
	}
	if r := []rune(text); len(r) > journalLine {
		text = string(r[:journalLine]) + "…"
	}
	return text
}
