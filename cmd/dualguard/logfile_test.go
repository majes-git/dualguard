//go:build !linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service.log")
	files := 0
	l := &logFile{path: path, max: 100, uses: func(*os.File) { files++ }}
	t.Cleanup(func() { l.file.Close() })
	write := func(line string) {
		t.Helper()
		if _, err := l.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(path, want string) {
		t.Helper()
		if got, _ := os.ReadFile(path); string(got) != want {
			t.Errorf("%s: %q, want %q", filepath.Base(path), got, want)
		}
	}
	a, b, c := strings.Repeat("a", 60), strings.Repeat("b", 60), strings.Repeat("c", 200)
	write(a)
	check(path, a)
	write(b)
	check(path, b)
	check(path+".old", a)
	write(c) // longer than a whole file
	write(a)
	check(path, a)
	check(path+".old", c)
	if files != 4 {
		t.Errorf("%d files, want 4", files)
	}

	// Without the chance to rename it, nothing of the log gets lost.
	os.Remove(path + ".old")
	if err := os.MkdirAll(filepath.Join(path+".old", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(b)
	check(path, a+b)
}
