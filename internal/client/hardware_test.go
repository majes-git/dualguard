package client

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestHardwareKeysOfProfiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), hardwareFile)
	// a file from before the keys were in it
	if err := os.WriteFile(path, []byte(`{"profile":"office","key":"tpm"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := loadHardware(path)
	check := func(want map[string][]string) {
		t.Helper()
		if got := loadHardware(path).settings.Keys; len(got)+len(want) > 0 && !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	check(map[string][]string{"office": {"tpm"}})
	h.knows("office", "esp32:1", true)
	h.knows("office", "esp32:1", true)
	h.knows("home", "tpm", true)
	check(map[string][]string{"office": {"tpm", "esp32:1"}, "home": {"tpm"}})
	h.rename("office", "work")
	check(map[string][]string{"work": {"tpm", "esp32:1"}, "home": {"tpm"}})
	if h.settings.Profile != "work" || h.settings.Key != "tpm" {
		t.Errorf("wrong settings: %+v", h.settings)
	}
	h.yield(true)
	h.replaced("tpm")
	check(map[string][]string{"work": {"esp32:1"}})
	if !h.paused {
		t.Error("a new key must not connect again")
	}
	if err := h.keep("", ""); err != nil { // turned off, but the server still knows the key
		t.Fatal(err)
	}
	check(map[string][]string{"work": {"esp32:1"}})
	h.knows("work", "esp32:1", false)
	check(nil)
	h.knows("work", "tpm", true)
	h.rename("work", "")
	check(nil)
}
