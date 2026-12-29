package fido

import (
	"context"
	"errors"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The sizes that a C compiler gives those of webauthn.h on 64-bit Windows.
func TestLayout(t *testing.T) {
	for name, sizes := range map[string][2]uintptr{
		"client data":        {unsafe.Sizeof(winClientData{}), 24},
		"credential":         {unsafe.Sizeof(winCredential{}), 24},
		"rp":                 {unsafe.Sizeof(winRP{}), 32},
		"user":               {unsafe.Sizeof(winUser{}), 40},
		"parameter":          {unsafe.Sizeof(winParameter{}), 24},
		"creation":           {unsafe.Sizeof(winCreateOptions{}), 72},
		"login":              {unsafe.Sizeof(winLoginOptions{}), 80},
		"login, cancel":      {unsafe.Offsetof(winLoginOptions{}.cancellation), 72},
		"attestation object": {unsafe.Offsetof(winAttestation{}.object), 72},
		"assertion user":     {unsafe.Offsetof(winAssertion{}.user), 64},
	} {
		if sizes[0] != sizes[1] {
			t.Errorf("%s: %d instead of %d", name, sizes[0], sizes[1])
		}
	}
	if Version() == 0 {
		t.Skip("no webauthn.dll")
	}
	t.Log("version", Version())
}

// Without a key, Windows waits for one if it accepts the request, also with an RP
// ID that is no domain.
func TestRequest(t *testing.T) {
	if Version() == 0 {
		t.Skip("no webauthn.dll")
	}
	window := uintptr(windows.GetForegroundWindow())
	for name, call := range map[string]func(context.Context) error{
		"create": func(ctx context.Context) error {
			_, err := Create(ctx, window, NewCreation("anna", [][]byte{random()}))
			return err
		},
		"login": func(ctx context.Context) error {
			_, err := Login(ctx, window, &Request{RPID: RPID, Challenge: random(), Allow: [][]byte{random()}})
			return err
		},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := call(ctx); !errors.Is(err, ErrCancelled) || ctx.Err() == nil {
			t.Errorf("%s: %v", name, err)
		}
		cancel()
	}
}
