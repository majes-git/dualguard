package lang

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestTranslate(t *testing.T) {
	for english, want := range map[string]string{
		"the code is wrong":                                              "der Code ist falsch",
		`a profile named "a" already exists`:                             `ein Profil namens "a" gibt es schon`,
		"too many wrong codes, try again in 1m0s":                        "zu viele falsche Codes, neuer Versuch in 1m0s möglich",
		"[profile] line 1: endpoint: must be host:port":                  "Abschnitt [profile] ab Zeile 1: endpoint: erwartet wird Host:Port",
		"[profile] line 1: endpoint is missing":                          "Abschnitt [profile] ab Zeile 1: endpoint fehlt",
		"[profile] line 1: unknown key \"x\"":                            "Abschnitt [profile] ab Zeile 1: unbekannter Schlüssel \"x\"",
		"the server does not respond: no handshake with 192.0.2.1:51820": "der Server antwortet nicht: kein Handshake mit 192.0.2.1:51820",
		"setting up the tunnel: ip link add: exit status 2: denied":      "der Tunnel lässt sich nicht einrichten: ip link add: exit status 2: denied",
		"[profile] line 1: dns: ParseAddr(\"x\"): unable to parse IP":    "Abschnitt [profile] ab Zeile 1: dns: \"x\" ist keine gültige Adresse",
		"PostUp: command 1 failed with exit code 1, see the log":         "PostUp: Befehl 1 ist mit Rückgabewert 1 fehlgeschlagen, siehe Protokoll",
		"disconnected automatically: the session has expired":            "automatisch getrennt: die Sitzung ist abgelaufen",
		"commands.conf: only root may own and change this file":          "commands.conf: die Datei muss root gehören, und nur root darf sie ändern können",
		"commands.conf: line 2: unknown key \"x\"":                       "commands.conf: Zeile 2: unbekannter Schlüssel \"x\"",
		"permission denied":                                              "permission denied",
	} {
		if got := Translate(German, english); got != want {
			t.Errorf("%s: got %q", english, got)
		}
		if got := Translate(English, english); got != english {
			t.Errorf("%s: got %q in English", english, got)
		}
	}
	if got := TranslateComments(German, "[Profile]\n# Windows: Devices with private addresses stay reachable beside the tunnel.\nLocalNetwork = yes\n"); !strings.Contains(got, "Geräte") || !strings.HasSuffix(got, "\nLocalNetwork = yes\n") {
		t.Errorf("got %q", got)
	}
}

// TestComplete looks for errors in the code of the client that have no
// translation. If it fails, add them to messages.
func TestComplete(t *testing.T) {
	files, _ := filepath.Glob("../client/*.go")
	hardware, _ := filepath.Glob("../hwkey/*.go")
	files = append(files, hardware...)
	files = append(files, "../conf/wireguard.go", "../conf/commands.go", "../aeszip/aeszip.go")
	verb := regexp.MustCompile(`%[-+#0-9.\[\]]*[a-z]`)
	letters := regexp.MustCompile(`[a-z]{2}`)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") || strings.HasSuffix(file, "localnet_windows.go") || strings.HasSuffix(file, "virtual.go") { // only logs its errors
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := parser.ParseFile(token.NewFileSet(), file, source, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(tree, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			f, ok := call.Fun.(*ast.SelectorExpr)
			text, ok2 := call.Args[len(call.Args)-1].(*ast.BasicLit)
			if !ok || f.Sel.Name != "disconnect" { // the reason comes last
				text, ok2 = call.Args[0].(*ast.BasicLit)
			}
			if !ok || !ok2 || text.Kind != token.STRING || !slices.Contains([]string{"Errorf", "New", "info", "warn", "disconnect"}, f.Sel.Name) {
				return true
			}
			english, _ := strconv.Unquote(text.Value)
			// a wrapped error keeps its own translation
			english = strings.ReplaceAll(english, "%w: ", "the server does not respond: ")
			english = strings.ReplaceAll(english, "%w over", "the server does not respond over")
			english = verb.ReplaceAllString(english, "1")
			if letters.MatchString(english) && Translate(German, english) == english {
				t.Errorf("%s: no German text for %q", file, english)
			}
			return true
		})
	}
}
