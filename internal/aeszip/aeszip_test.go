package aeszip

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func all(string) bool { return true }

func TestRoundTrip(t *testing.T) {
	files := []File{{"a.dualguard", []byte("secret text\n")}, {"b.conf", bytes.Repeat([]byte("0123456789"), 999)}, {"empty", nil}}
	var b bytes.Buffer
	if err := Write(&b, "päss wörd", files); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b.Bytes(), []byte("secret")) {
		t.Error("not encrypted")
	}
	if needed, err := NeedsPassword(b.Bytes()); err != nil || !needed {
		t.Errorf("needs password: %v, %v", needed, err)
	}
	got, err := Read(b.Bytes(), "päss wörd", 1<<16, all)
	if err != nil || len(got) != 3 {
		t.Fatalf("%d files, %v", len(got), err)
	}
	for i := range files {
		if got[i].Name != files[i].Name || !bytes.Equal(got[i].Data, files[i].Data) {
			t.Errorf("file %d: %s", i, got[i].Name)
		}
	}
	if _, err := Read(b.Bytes(), "other", 1<<16, all); !errors.Is(err, ErrPassword) {
		t.Errorf("wrong password: %v", err)
	}
	if _, err := Read(b.Bytes(), "päss wörd", 5000, all); !errors.Is(err, ErrTooLarge) {
		t.Errorf("too large: %v", err)
	}
	changed := bytes.Clone(b.Bytes())
	changed[30+len("a.dualguard")+11+16+2+1] ^= 1 // header, name, extra, salt, check
	if _, err := Read(changed, "päss wörd", 1<<16, all); !errors.Is(err, ErrDamaged) {
		t.Errorf("changed: %v", err)
	}
	for i := range b.Len() { // must not panic
		Read(b.Bytes()[:i], "x", 100, all)
		changed := bytes.Clone(b.Bytes())
		changed[i] ^= 0xff
		Read(changed, "päss wörd", 100, all)
	}
	if err := Write(&b, "", files); err == nil {
		t.Error("no password")
	}
}

func TestPlain(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("wg0.conf")
	w.Write([]byte("[Interface]"))
	z.Close()
	needed, err := NeedsPassword(b.Bytes())
	files, err2 := Read(b.Bytes(), "", 100, all)
	if needed || err != nil || err2 != nil || len(files) != 1 || string(files[0].Data) != "[Interface]" {
		t.Errorf("%v %v %v %v", needed, err, err2, files)
	}
	if _, err := Read([]byte("no archive"), "", 100, all); !errors.Is(err, ErrDamaged) {
		t.Errorf("got %v", err)
	}
}

// Test7z compares with another program, if it is there.
func Test7z(t *testing.T) {
	program, err := exec.LookPath("7z")
	if err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	ours, theirs, text := filepath.Join(dir, "ours.zip"), filepath.Join(dir, "theirs.zip"), strings.Repeat("some text ", 50)
	var b bytes.Buffer
	if err := Write(&b, "secret", []File{{"a.txt", []byte(text)}}); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(ours, b.Bytes(), 0o600)
	if out, err := exec.Command(program, "e", "-so", "-psecret", ours).Output(); err != nil || string(out) != text {
		t.Errorf("7z reads %q: %v", out, err)
	}
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte(text), 0o600)
	for _, bits := range []string{"128", "256"} {
		os.Remove(theirs)
		if out, err := exec.Command(program, "a", "-tzip", "-mem=AES"+bits, "-psecret", theirs, filepath.Join(dir, "a.txt")).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		data, _ := os.ReadFile(theirs)
		if files, err := Read(data, "secret", 1<<16, all); err != nil || len(files) != 1 || string(files[0].Data) != text {
			t.Errorf("AES-%s: %v", bits, err)
		}
	}
}
