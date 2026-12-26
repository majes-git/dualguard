// Package lang translates the clients to German. Their English texts are in the
// code, next to the German ones or as errors that Translate knows.
package lang

import (
	"os"
	"strings"
	"sync"
)

const (
	English = "en"
	German  = "de"
)

// Current returns the language of the user.
var Current = sync.OnceValue(func() string {
	name := os.Getenv("LC_ALL")
	if name == "" {
		name = system()
	}
	if strings.HasPrefix(strings.ToLower(name), "de") {
		return German
	}
	return English
})

// Tr returns the text in the language of the user.
func Tr(english, german string) string {
	if Current() == German {
		return german
	}
	return english
}

// fromEnvironment returns the language that the terminal asks for.
func fromEnvironment() string {
	for _, name := range []string{"LC_MESSAGES", "LANG"} {
		if value := os.Getenv(name); value != "" {
			return value
		}
	}
	return ""
}
