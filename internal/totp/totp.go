// Package totp implements RFC 6238 time-based one-time passwords and the
// limits that protect them against guessing.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	Digits = 6
	Period = 30 * time.Second

	freeAttempts = 5 // wrong codes in a row before the first lockout
	firstLockout = time.Minute
	maxLockout   = time.Hour
)

var (
	ErrWrongCode = errors.New("wrong code")
	ErrReused    = errors.New("code was already used")
)

// LockedError is returned while an account refuses every code.
type LockedError struct{ RetryAfter time.Duration }

func (e *LockedError) Error() string {
	return fmt.Sprintf("too many wrong codes, retry in %v", e.RetryAfter.Round(time.Second))
}

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random 160 bit secret in base32.
func NewSecret() string {
	b := make([]byte, 20)
	rand.Read(b)
	return FormatSecret(b)
}

// FormatSecret returns a secret in base32.
func FormatSecret(b []byte) string { return encoding.EncodeToString(b) }

// ParseSecret decodes a base32 secret. Spaces, padding and case do not matter.
func ParseSecret(s string) ([]byte, error) {
	s = strings.ToUpper(strings.NewReplacer(" ", "", "=", "").Replace(s))
	b, err := encoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("invalid TOTP secret")
	}
	if len(b) < 16 {
		return nil, errors.New("TOTP secret is shorter than 128 bits")
	}
	return b, nil
}

// URL returns the otpauth URL that authenticator apps read from a QR code.
func URL(issuer, account, secret string) string {
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) +
		"?secret=" + secret + "&issuer=" + url.QueryEscape(issuer)
}

// Code returns the code of the time step that contains t.
func Code(secret []byte, t time.Time) string {
	return codeAt(secret, step(t))
}

func step(t time.Time) uint64 { return uint64(t.Unix()) / uint64(Period/time.Second) }

func codeAt(secret []byte, step uint64) string {
	mac := hmac.New(sha1.New, secret)
	mac.Write(binary.BigEndian.AppendUint64(nil, step))
	sum := mac.Sum(nil)
	v := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&15:]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, v%1_000_000)
}

// FindOffset looks for a code within a day around now. It returns how far the
// clock that produced the code is ahead of now. This only serves to explain a
// refused code.
func (v *Verifier) FindOffset(code string, now time.Time) (offset time.Duration, found bool) {
	for n := uint64(0); n <= uint64(24*time.Hour/Period); n++ {
		if codeAt(v.secret, step(now)+n) == code {
			return time.Duration(n) * Period, true
		}
		if codeAt(v.secret, step(now)-n) == code {
			return -time.Duration(n) * Period, true
		}
	}
	return 0, false
}

// Verifier checks the codes of one account. It is not safe for concurrent use.
type Verifier struct {
	secret      []byte
	nextStep    uint64 // steps before this one are used up
	failures    int
	lockedUntil time.Time
}

func NewVerifier(secret []byte) *Verifier { return &Verifier{secret: secret} }

// NextStep returns the first time step whose code is not used up.
func (v *Verifier) NextStep() uint64 { return v.nextStep }

// Skip uses up the codes before a time step, because another server has
// accepted one of them.
func (v *Verifier) Skip(step uint64) { v.nextStep = max(v.nextStep, step) }

// Verify accepts the codes of the current, the previous and the next time
// step, and each of them only once.
func (v *Verifier) Verify(code string, now time.Time) error {
	if wait := v.lockedUntil.Sub(now); wait > 0 {
		return &LockedError{wait}
	}
	matched, current := uint64(0), step(now)
	for s := current - 1; s <= current+1; s++ {
		if subtle.ConstantTimeCompare([]byte(codeAt(v.secret, s)), []byte(code)) == 1 {
			matched = s
		}
	}
	if matched != 0 && matched < v.nextStep {
		return ErrReused
	}
	if matched != 0 {
		v.nextStep = matched + 1
		v.failures = 0
		return nil
	}
	v.failures++
	if n := v.failures - freeAttempts; n >= 0 {
		lockout := maxLockout
		if n < 6 {
			lockout = firstLockout << n
		}
		v.lockedUntil = now.Add(lockout)
		return &LockedError{lockout}
	}
	return ErrWrongCode
}
