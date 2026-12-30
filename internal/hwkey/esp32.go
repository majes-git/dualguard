package hwkey

import (
	"bufio"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// ESP32 is the kind of an ESP32-C3 with the firmware of DualGuard, see
// firmware/esp32c3. It has an RSA key and speaks lines of text over USB.
const ESP32 = "esp32"

// esp32Bits is the length of new keys, the longest that the chip can use.
const esp32Bits = 3072

var (
	errNoFirmware = errors.New("this ESP32 does not have the firmware of DualGuard")
	errSlots      = errors.New("this ESP32 cannot store another key, all of its places for secrets are used up")
)

// serialPort is a tty, or a connection in tests.
type serialPort interface {
	io.ReadWriteCloser
	SetReadDeadline(time.Time) error
}

type esp32 struct {
	port    serialPort
	reader  *bufio.Reader
	silence time.Duration // how long the stick may be silent before it counts as gone
	info    map[string]string
}

// openESP32 takes over the port, it closes it also after an error.
func openESP32(port serialPort) (*esp32, error) {
	e := &esp32{port: port, reader: bufio.NewReaderSize(port, 4096), silence: 5 * time.Second}
	// The stick may still be starting, and then it misses the first requests.
	var err error
	for range 4 {
		if e.info, err = e.call(context.Background(), 700*time.Millisecond, "INFO"); err == nil {
			break
		}
		if !errors.Is(err, errSilent) {
			break
		}
	}
	if errors.Is(err, errSilent) {
		err = errNoFirmware
	}
	if err == nil && e.info["storage"] != "ok" {
		err = errors.New("the ESP32 cannot use its flash memory")
	}
	if err != nil {
		port.Close()
		return nil, err
	}
	return e, nil
}

var errSilent = errors.New("the ESP32 does not answer")

// call sends a request and waits for its answer. A long operation sends WAIT in between.
func (e *esp32) call(ctx context.Context, silence time.Duration, request string) (map[string]string, error) {
	// The ID keeps answers apart from those to a program that did not wait for them.
	id := rand.Text()[:12]
	// The line break in front ends what such a program may have left behind.
	if _, err := fmt.Fprintf(e.port, "\nDG1 %s %s\n", id, request); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { e.port.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()
	deadline := time.Now().Add(silence)
	for {
		e.port.SetReadDeadline(deadline)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		line, err := e.reader.ReadString('\n')
		var timeout interface{ Timeout() bool }
		if ctx.Err() != nil {
			return nil, ctx.Err()
		} else if errors.As(err, &timeout) && timeout.Timeout() {
			return nil, errSilent
		} else if err != nil {
			return nil, fmt.Errorf("the connection to the ESP32 broke: %w", err)
		}
		words := strings.Fields(line)
		if len(words) < 3 || words[0] != "DG1" || words[1] != id {
			continue // for example what the chip prints when it starts
		}
		switch words[2] {
		case "WAIT":
			deadline = time.Now().Add(silence)
		case "OK":
			values := map[string]string{}
			for _, w := range words[3:] {
				name, value, _ := strings.Cut(w, "=")
				values[name] = value
			}
			return values, nil
		case "ERR":
			switch code := strings.Join(words[3:], " "); code {
			case "no-key":
				return nil, ErrNoKey
			case "exists":
				return nil, ErrOccupied
			case "no-slots":
				return nil, errSlots
			default:
				return nil, fmt.Errorf("the ESP32 reports an error: %s", code)
			}
		}
	}
}

// slots is the number of keys that the chip can still create.
func (e *esp32) slots() int {
	n, _ := strconv.Atoi(e.info["slots"])
	return n
}

func (e *esp32) ready() bool { return e.info["key"] != "0" }

// warning is what the user has to know before Generate.
func (e *esp32) warning() string {
	if e.slots() == 0 {
		return errSlots.Error()
	}
	return fmt.Sprintf("Every new key uses up one of the 6 places for secrets (eFuses) in this ESP32 for good. Free places: %d", e.slots())
}

func (e *esp32) Key() (crypto.Signer, error) {
	answer, err := e.call(context.Background(), e.silence, "PUBKEY")
	if err != nil {
		return nil, err
	}
	modulus, err := base64.StdEncoding.DecodeString(answer["modulus"])
	key := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537}
	if n := key.N.BitLen(); err != nil || n != 2048 && n != 3072 {
		return nil, errors.New("the ESP32 sent an invalid key")
	}
	return &esp32Key{e, key}, nil
}

func (e *esp32) Generate(ctx context.Context, o Options) (crypto.Signer, error) {
	request := fmt.Sprintf("GENERATE %d BURN-EFUSE", esp32Bits)
	if o.Replace {
		request += " REPLACE"
	}
	if _, err := e.call(ctx, 30*time.Second, request); err != nil {
		return nil, err
	}
	return e.Key()
}

// Attestation is empty: nothing in the chip proves where a key comes from.
func (e *esp32) Attestation() ([][]byte, error) { return nil, nil }

func (e *esp32) Close() error { return e.port.Close() }

type esp32Key struct {
	device *esp32
	public *rsa.PublicKey
}

func (k *esp32Key) Public() crypto.PublicKey { return k.public }

func (k *esp32Key) Sign(_ io.Reader, hash []byte, o crypto.SignerOpts) ([]byte, error) {
	if _, pss := o.(*rsa.PSSOptions); pss || o.HashFunc() != crypto.SHA256 || len(hash) != 32 {
		return nil, errors.New("the ESP32 signs only SHA-256 with PKCS #1 v1.5")
	}
	answer, err := k.device.call(context.Background(), k.device.silence, "SIGN "+hex.EncodeToString(hash))
	if err != nil {
		return nil, err
	}
	signature, err := base64.StdEncoding.DecodeString(answer["signature"])
	if err != nil || rsa.VerifyPKCS1v15(k.public, crypto.SHA256, hash, signature) != nil {
		return nil, errors.New("the ESP32 sent a wrong signature")
	}
	return signature, nil
}
