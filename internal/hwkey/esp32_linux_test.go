package hwkey

import (
	"bufio"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeESP32 answers like the firmware.
type fakeESP32 struct {
	key   *rsa.PrivateKey
	slots int
	drop  int // requests that get lost, as if the chip was starting
	wrong bool
}

func (f *fakeESP32) serve(port io.ReadWriter) {
	fmt.Fprint(port, "ESP-ROM:esp32c3-api1-20210207\r\nDG1 old OK key=1\n")
	lines := bufio.NewScanner(port)
	for lines.Scan() {
		w := strings.Fields(lines.Text())
		if len(w) < 3 || w[0] != "DG1" {
			continue
		}
		if f.drop > 0 {
			f.drop--
			continue
		}
		answer := func(text string) { fmt.Fprintf(port, "DG1 %s %s\n", w[1], text) }
		bits := 0
		if f.key != nil {
			bits = f.key.N.BitLen()
		}
		switch command := strings.Join(w[2:], " "); {
		case command == "INFO":
			answer(fmt.Sprintf("OK version=1.0.0 chip=esp32c3 serial=0123456789ab key=%d slots=%d storage=ok", bits, f.slots))
		case strings.HasPrefix(command, "GENERATE 3072 BURN-EFUSE"):
			if f.key != nil && w[len(w)-1] != "REPLACE" {
				answer("ERR exists")
			} else if f.slots == 0 {
				answer("ERR no-slots")
			} else {
				answer("WAIT")
				f.key, _ = rsa.GenerateKey(rand.Reader, 3072)
				f.slots--
				answer("WAIT")
				answer("OK key=3072")
			}
		case f.key == nil:
			answer("ERR no-key")
		case command == "PUBKEY":
			answer("OK modulus=" + base64.StdEncoding.EncodeToString(f.key.N.Bytes()))
		case w[2] == "SIGN":
			hash, _ := hex.DecodeString(w[3])
			if f.wrong {
				hash[0]++
			}
			signature, _ := rsa.SignPKCS1v15(nil, f.key, crypto.SHA256, hash)
			answer("OK signature=" + base64.StdEncoding.EncodeToString(signature))
		}
	}
}

// plugIn connects a stick with a pseudo terminal, so that the driver finds it.
func plugIn(t *testing.T) (esp32s, *os.File) {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skip(err)
	}
	stick := os.NewFile(uintptr(fd), "stick")
	t.Cleanup(func() { stick.Close() })
	number, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err == nil {
		err = unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0)
	}
	if err != nil {
		t.Fatal(err)
	}
	// without a second reader, the terminal reports an error between two openings
	keep, err := unix.Open(fmt.Sprint("/dev/pts/", number), unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(keep) })
	devices := t.TempDir()
	for name, text := range map[string]string{
		"1-2/idVendor": "303a", "1-2/idProduct": "1001", "1-2/serial": "01:23:45:67:89:AB",
		fmt.Sprintf("1-2/1-2:1.0/tty/%d/dev", number): "", "1-3/idVendor": "1050",
	} {
		path := filepath.Join(devices, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(text+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return esp32s{devices: devices, nodes: "/dev/pts", processes: t.TempDir()}, stick
}

func checkESP32(t *testing.T, driver esp32s, free int) {
	t.Helper()
	list, err := driver.List()
	if err != nil || len(list) != 1 || list[0].Error != "" {
		t.Fatal(list, err)
	}
	d := list[0]
	if d.Ready || len(d.Serial) != 12 || !strings.HasPrefix(d.Name, "ESP32-C3 (") || !strings.HasSuffix(d.Warning, fmt.Sprint(": ", free)) {
		t.Fatalf("%+v", d)
	}
	token, err := driver.Open(d.Path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := token.Key(); err != ErrNoKey {
		t.Fatal(err)
	}
	if _, err := driver.Open(d.Path); err == nil || !strings.Contains(err.Error(), "another program") {
		t.Fatal(err)
	}
	key, err := token.Generate(context.Background(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := token.Generate(context.Background(), Options{}); err != ErrOccupied {
		t.Fatal(err)
	}
	public := key.Public().(*rsa.PublicKey)
	for i := range 3 {
		hash := sha256.Sum256([]byte{byte(i)})
		signature, err := key.Sign(rand.Reader, hash[:], crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		if err := rsa.VerifyPKCS1v15(public, crypto.SHA256, hash[:], signature); err != nil {
			t.Fatal(err)
		}
	}
	token.Close()
	if list, _ = driver.List(); len(list) != 1 || !list[0].Ready || !strings.HasSuffix(list[0].Warning, fmt.Sprint(": ", free-1)) {
		t.Fatal(list)
	}
	token, err = driver.Open(d.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if again, err := token.Key(); err != nil || !public.Equal(again.Public()) {
		t.Fatal(err)
	}
	if other, err := token.Generate(context.Background(), Options{Replace: true}); err != nil || public.Equal(other.Public()) {
		t.Fatal(err)
	}
}

func TestESP32(t *testing.T) {
	driver, stick := plugIn(t)
	f := &fakeESP32{slots: 2, drop: 2}
	go f.serve(stick)
	checkESP32(t, driver, 2)

	token, err := driver.Open("1-2")
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if _, err := token.Generate(context.Background(), Options{Replace: true}); err != errSlots {
		t.Fatal(err)
	}
	key, err := token.Key()
	if err != nil {
		t.Fatal(err)
	}
	f.wrong = true
	if _, err := key.Sign(rand.Reader, make([]byte, 32), crypto.SHA256); err == nil {
		t.Fatal("accepts a wrong signature")
	}
}

func TestESP32WithOtherFirmware(t *testing.T) {
	driver, stick := plugIn(t)
	go io.Copy(io.Discard, stick)
	if list, err := driver.List(); err != nil || len(list) != 1 || list[0].Error != errNoFirmware.Error() || list[0].Serial != "0123456789ab" {
		t.Fatal(list, err)
	}

	// a program that uses the port gets no text from us
	tty, _ := filepath.Glob(filepath.Join(driver.devices, "1-2", "1-2:1.0", "tty", "*"))
	driver.processes = "/proc"
	f, err := os.OpenFile(filepath.Join("/dev/pts", filepath.Base(tty[0])), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if list, _ := driver.List(); len(list) != 1 || !strings.Contains(list[0].Error, "another program") {
		t.Fatal(list)
	}
}

func TestESP32Cancel(t *testing.T) {
	here, there := net.Pipe()
	defer here.Close()
	go io.Copy(io.Discard, there)
	e := &esp32{port: here, reader: bufio.NewReader(here)}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := e.call(ctx, time.Minute, "INFO"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

// TestESP32Firmware uses the real firmware in the emulator, see test/esp32.sh.
func TestESP32Firmware(t *testing.T) {
	address := os.Getenv("ESP32_QEMU")
	if address == "" {
		t.Skip("ESP32_QEMU is not set")
	}
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	driver, stick := plugIn(t)
	go io.Copy(conn, stick)
	go io.Copy(stick, conn)
	checkESP32(t, driver, 6)
}
