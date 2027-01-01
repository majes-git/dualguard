package conf

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
)

func mergeText(key string, users ...string) []byte {
	text := "# comment\n[Server]\nPrivateKey = " + key + "\nPort = 1\n"
	for _, u := range users {
		name, value, _ := strings.Cut(u, "=")
		text += "\n[User]\nName = " + name + "\nTOTP = " + value + "\n"
	}
	return []byte(text)
}

func TestMerge(t *testing.T) {
	for _, test := range []struct {
		name               string
		base, mine, theirs []string
		want               string
	}{
		{"both add", nil, []string{"a=1"}, []string{"b=1"}, "a=1 b=1"},
		{"they remove", []string{"a=1", "b=1"}, []string{"a=1", "b=1"}, []string{"a=1"}, "a=1"},
		{"I remove", []string{"a=1", "b=1"}, []string{"a=1"}, []string{"a=1", "b=1"}, "a=1"},
		{"they change", []string{"a=1"}, []string{"a=1"}, []string{"a=2"}, "a=2"},
		{"I change", []string{"a=1"}, []string{"a=2"}, []string{"a=1"}, "a=2"},
		{"both change", []string{"a=1"}, []string{"a=2"}, []string{"a=3"}, "a=3"},
		{"removed and changed", []string{"a=1"}, nil, []string{"a=3"}, ""},
		{"different users", []string{"a=1", "b=1"}, []string{"a=2", "b=1"}, []string{"a=1", "c=1"}, "a=2 c=1"},
	} {
		base := mergeText("k", test.base...)
		for i, sides := range [][2][]string{{test.mine, test.theirs}, {test.theirs, test.mine}} {
			data, err := Merge(base, mergeText("k", sides[0]...), mergeText("k", sides[1]...))
			if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			found, _, err := blocks(data)
			if err != nil {
				t.Fatalf("%s: %v\n%s", test.name, err, data)
			}
			var got []string
			for _, id := range slices.Sorted(maps.Keys(found)) {
				if found[id].name == "user" {
					got = append(got, found[id].keys["name"]+"="+found[id].keys["totp"])
				}
			}
			if strings.Join(got, " ") != test.want {
				t.Errorf("%s, side %d: got %v, want %s", test.name, i, got, test.want)
			}
		}
	}
}

// Whoever has the old keys must stay out, whatever else has changed.
func TestMergeNewKeys(t *testing.T) {
	user := func(lines string) []byte { return []byte("[Server]\nPrivateKey = k\n\n[User]\nName = a\n" + lines) }
	base, reset := user("PublicKey = m\n"), ""
	for _, key := range []string{"b", "z"} { // before and after the old one
		reset = "PublicKey = " + key + "\n"
		for _, other := range []string{"PublicKey = m\nDisabled = yes\n", "PublicKey = m\nTOTP = 2\n"} {
			for i, sides := range [][2]string{{reset, other}, {other, reset}} {
				got, err := Merge(base, user(sides[0]), user(sides[1]))
				if err != nil || !strings.Contains(string(got), reset) || strings.Contains(string(got), "= m") {
					t.Errorf("side %d: got %s, %v", i, got, err)
				}
			}
		}
	}
}

func TestMergeUnrelated(t *testing.T) {
	empty, used := mergeText("x"), mergeText("k", "a=1")
	for _, pair := range [][2][]byte{{nil, used}, {used, nil}, {empty, used}, {used, empty}} {
		if got, err := Merge(nil, pair[0], pair[1]); err != nil || string(got) != string(used) {
			t.Errorf("got %s, %v", got, err)
		}
	}
	if _, err := Merge(nil, mergeText("x", "b=1"), used); !errors.Is(err, ErrDifferentServers) {
		t.Errorf("got %v", err)
	}
	token := []byte(string(empty) + "\n[Token]\nName = tool\nHash = h\n")
	for _, other := range []string{"a", "z"} {
		for _, pair := range [][2][]byte{{token, mergeText(other)}, {mergeText(other), token}} {
			if got, err := Merge(nil, pair[0], pair[1]); err != nil || string(got) != string(token) {
				t.Errorf("the token is lost: %s, %v", got, err)
			}
		}
	}
	a, _ := Merge(nil, empty, mergeText("y"))
	b, _ := Merge(nil, mergeText("y"), empty)
	if string(a) != string(b) {
		t.Error("the sides disagree about the key")
	}
}

func TestMergeServerSection(t *testing.T) {
	base := mergeText("k", "a=1")
	changed, err := SetServerKey(base, "TunnelKey", "t")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Merge(base, base, changed)
	if err != nil || !strings.Contains(string(got), "TunnelKey = t") || !strings.HasPrefix(string(got), "# comment\n[Server]") || !strings.Contains(string(got), "Name = a") {
		t.Errorf("got %s, %v", got, err)
	}
	if got, _ := Merge(changed, changed, changed); string(got) != string(changed) {
		t.Error("changed without a reason")
	}
}

func TestMergeMaps(t *testing.T) {
	type m = map[string]json.RawMessage
	raw := func(s string) json.RawMessage { return json.RawMessage(s) }
	got := MergeMaps(m{"a": raw("1"), "b": raw("1")}, m{"a": raw("1"), "b": raw("2"), "c": raw("1")}, m{"b": raw("1")})
	if len(got) != 2 || string(got["b"]) != "2" || string(got["c"]) != "1" {
		t.Errorf("got %v", got)
	}
}
