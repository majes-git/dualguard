package totp

import (
	"errors"
	"testing"
	"time"
)

// RFC 6238, appendix B, SHA-1, last six digits.
func TestRFC6238(t *testing.T) {
	for unix, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037", 20000000000: "353130",
	} {
		if got := Code([]byte("12345678901234567890"), time.Unix(unix, 0)); got != want {
			t.Errorf("Code(%d) = %s, want %s", unix, got, want)
		}
	}
}

func TestVerifier(t *testing.T) {
	secret, err := ParseSecret(NewSecret())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	v := NewVerifier(secret)
	if err := v.Verify(Code(secret, now.Add(-2*Period)), now); !errors.Is(err, ErrWrongCode) {
		t.Errorf("outdated code: %v", err)
	}
	if err := v.Verify(Code(secret, now.Add(-Period)), now); err != nil {
		t.Errorf("previous code: %v", err)
	}
	if err := v.Verify(Code(secret, now), now); err != nil {
		t.Errorf("current code: %v", err)
	}
	if err := v.Verify(Code(secret, now), now); !errors.Is(err, ErrReused) {
		t.Errorf("replayed code: %v", err)
	}
}

func TestFindOffset(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1_800_000_000, 0)
	v := NewVerifier(secret)
	for _, want := range []time.Duration{-time.Hour, 5 * time.Minute} {
		if got, found := v.FindOffset(Code(secret, now.Add(want)), now); !found || got != want {
			t.Errorf("FindOffset = %v, %v, want %v", got, found, want)
		}
	}
	if _, found := v.FindOffset("x", now); found {
		t.Error("found an offset for an invalid code")
	}
}

func TestLockout(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1_800_000_000, 0)
	v := NewVerifier(secret)
	var locked *LockedError
	for i := 1; i <= freeAttempts; i++ {
		if err := v.Verify("x", now); errors.As(err, &locked) != (i == freeAttempts) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if err := v.Verify(Code(secret, now), now); !errors.As(err, &locked) {
		t.Errorf("correct code during lockout: %v", err)
	}
	now = now.Add(firstLockout)
	if err := v.Verify("x", now); !errors.As(err, &locked) || locked.RetryAfter != 2*firstLockout {
		t.Errorf("lockout does not double: %v", err)
	}
	now = now.Add(2 * firstLockout)
	if err := v.Verify(Code(secret, now), now); err != nil {
		t.Errorf("correct code after lockout: %v", err)
	}
}
