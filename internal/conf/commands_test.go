package conf

import (
	"reflect"
	"testing"
)

func TestCommands(t *testing.T) {
	text := "\ufeff# comment\r\n[office]\r\nPostUp = powershell -Command \"$a=1; echo #$a\"\r\npostup = echo a, b = c\r\nPreDown =\r\n[home]\nPreUp = one\nPostDown = two\n[Bu\u0308ro Berlin]\nPreUp = three\n"
	for name, want := range map[string]Commands{
		"office":      {PostUp: []string{`powershell -Command "$a=1; echo #$a"`, "echo a, b = c"}},
		"home":        {PreUp: []string{"one"}, PostDown: []string{"two"}},
		"Büro Berlin": {PreUp: []string{"three"}},
		"Office":      {},
	} {
		if got, err := ParseCommands([]byte(text), name); err != nil || !reflect.DeepEqual(*got, want) {
			t.Errorf("%s: got %+v, %v", name, got, err)
		}
	}
	if got, err := ParseCommands([]byte(CommandsTemplate), "office"); err != nil || !reflect.DeepEqual(*got, Commands{}) {
		t.Errorf("template: got %+v, %v", got, err)
	}
	for name, bad := range map[string]string{
		"no section":    "PostUp = x",
		"unknown key":   "[a]\nPostUpp = x",
		"section twice": "[a]\n[b]\n[a]",
		"bad name":      "[a  b]",
		"no value":      "[a]\nPostUp",
		"UTF-16":        "[\x00a\x00]\x00",
	} {
		if _, err := ParseCommands([]byte(bad), "a"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
