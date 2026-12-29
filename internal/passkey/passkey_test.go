package passkey

import (
	"os"
	"path/filepath"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// The other server gets the file, so a change has to be there when it is told.
func TestChangedAfterSave(t *testing.T) {
	user, file := wgtypes.Key{2}, filepath.Join(t.TempDir(), "passkeys.json")
	if err := os.WriteFile(file, []byte(`{"`+user.String()+`": [{}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	open := func() *Service {
		s, err := New("https://vpn.example.org", "Test", file)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s, told := open(), false
	s.Changed = func() {
		told = true
		if n := open().Count(user); n != 0 {
			t.Errorf("the file still has %d passkeys", n)
		}
	}
	if err := s.Remove(user); err != nil {
		t.Fatal(err)
	}
	if !told {
		t.Error("nobody was told")
	}
}
