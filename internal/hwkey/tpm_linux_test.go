package hwkey

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crypto"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// startTPM runs swtpm, which behaves like a new TPM.
func startTPM(t *testing.T) *tpm {
	if _, err := exec.LookPath("swtpm"); err != nil {
		t.Skip("swtpm is not installed")
	}
	directory := t.TempDir()
	socket := filepath.Join(directory, "s")
	cmd := exec.Command("swtpm", "socket", "--tpm2", "--tpmstate", "dir="+directory, "--server", "type=unixio,path="+socket, "--flags", "not-need-init,startup-clear")
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for range 100 {
		if c, err := net.Dial("unix", socket); err == nil {
			chip := &tpm{transport.FromReadWriteCloser(c)}
			t.Cleanup(func() { chip.Close() })
			return chip
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("swtpm does not start")
	return nil
}

func TestTPM(t *testing.T) {
	chip := startTPM(t)
	if name, err := chip.name(); err != nil || !strings.HasPrefix(name, "TPM 2.0 (") {
		t.Fatal(name, err)
	}
	if _, err := chip.Key(); err != ErrNoKey {
		t.Fatal(err)
	}
	public := func(s crypto.Signer) string {
		data, err := x509.MarshalPKIXPublicKey(s.Public())
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	first, err := chip.Generate(context.Background(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	for range 5 { // signatures with short numbers too
		hash := sha256.Sum256([]byte("message"))
		signature, err := first.Sign(rand.Reader, hash[:], crypto.SHA256)
		if err != nil || !ecdsa.VerifyASN1(first.Public().(*ecdsa.PublicKey), hash[:], signature) {
			t.Fatal("wrong signature", err)
		}
	}
	if _, err := chip.Generate(context.Background(), Options{}); err != ErrOccupied {
		t.Fatal(err)
	}
	if key, err := chip.Key(); err != nil || public(key) != public(first) {
		t.Fatal("the key has changed", err)
	}
	second, err := chip.Generate(context.Background(), Options{Replace: true})
	if err != nil || public(second) == public(first) {
		t.Fatal("no new key", err)
	}

	// the key of another program at the same place
	other, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(chip)
	if err != nil {
		t.Fatal(err)
	}
	old, _ := tpm2.ReadPublic{ObjectHandle: tpmHandle}.Execute(chip)
	for _, h := range []tpm2.NamedHandle{{Handle: tpmHandle, Name: old.Name}, {Handle: other.ObjectHandle, Name: other.Name}} {
		if _, err := (tpm2.EvictControl{Auth: tpm2.TPMRHOwner, ObjectHandle: &h, PersistentHandle: tpmHandle}).Execute(chip); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := chip.Key(); err != ErrOccupied {
		t.Fatal(err)
	}
	if _, err := chip.Generate(context.Background(), Options{Replace: true}); err != nil {
		t.Fatal(err)
	}

	if _, err := (tpm2.HierarchyChangeAuth{AuthHandle: tpm2.TPMRHOwner, NewAuth: tpm2.TPM2BAuth{Buffer: []byte("secret")}}).Execute(chip); err != nil {
		t.Fatal(err)
	}
	if _, err := chip.Generate(context.Background(), Options{Replace: true}); err == nil || !strings.Contains(err.Error(), "owner password") {
		t.Fatal(err)
	}
	if _, err := chip.Key(); err != nil {
		t.Fatal(err) // still there
	}
}

func TestMissingDriver(t *testing.T) {
	directory := t.TempDir()
	d := tpms{class: filepath.Join(directory, "class"), nodes: directory, table: filepath.Join(directory, "TPM2")}
	if list, err := d.List(); err != nil || len(list) != 0 {
		t.Fatal(list, err)
	}
	table := make([]byte, 52)
	binary.LittleEndian.PutUint32(table[48:], 7)
	if err := os.WriteFile(d.table, table, 0o600); err != nil {
		t.Fatal(err)
	}
	if list, err := d.List(); err != nil || len(list) != 1 || !strings.Contains(list[0].Error, "driver") {
		t.Fatal(list, err)
	}
	if _, err := d.Open("tpm0"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}
