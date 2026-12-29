// Package hello uses keys that Windows Hello protects. Windows asks for the
// face, the finger or the PIN before it signs with one.
//
// The keys belong to the Windows account and are in the TPM if there is one.
//
// It calls the Windows Runtime directly: KeyCredentialManager in the namespace
// Windows.Security.Credentials.
package hello

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Status is a KeyCredentialStatus.
type Status int32

const (
	Success Status = iota
	UnknownError
	NotFound
	Canceled
	PrefersPassword
	AlreadyExists
	DeviceLocked
)

func (s Status) Error() string {
	names := []string{"success", "unknown error", "there is no key", "cancelled", "the user prefers a password", "the key already exists", "the security device is locked"}
	if s < 0 || int(s) >= len(names) {
		return fmt.Sprintf("status %d", int32(s))
	}
	return "Windows Hello: " + names[s]
}

// AttestationStatus is a KeyCredentialAttestationStatus.
type AttestationStatus int32

const (
	Attested AttestationStatus = iota
	AttestationUnknownError
	AttestationNotSupported
	AttestationTemporaryFailure
)

func (s AttestationStatus) Error() string {
	names := []string{"success", "unknown error", "not supported", "temporary failure"}
	if s < 0 || int(s) >= len(names) {
		return fmt.Sprintf("attestation: status %d", int32(s))
	}
	return "attestation: " + names[s]
}

// Attestation shows that a key is in the TPM, see package biometric.
type Attestation struct {
	Statement []byte
	Chain     []byte
}

var (
	combase                    = windows.NewLazySystemDLL("combase.dll")
	procRoInitialize           = combase.NewProc("RoInitialize")
	procRoUninitialize         = combase.NewProc("RoUninitialize")
	procRoGetActivationFactory = combase.NewProc("RoGetActivationFactory")
	procWindowsCreateString    = combase.NewProc("WindowsCreateString")
	procWindowsDeleteString    = combase.NewProc("WindowsDeleteString")

	iidManager = windows.GUID{Data1: 0x6aac468b, Data2: 0x0ef1, Data3: 0x4ce0, Data4: [8]byte{0x82, 0x90, 0x41, 0x06, 0xda, 0x6a, 0x63, 0xb5}}
	// Both are new in Windows 11 24H2 (build 26100).
	iidManagerWithWindow = windows.GUID{Data1: 0x30b1b9c9, Data2: 0x61ef, Data3: 0x43e8, Data4: [8]byte{0x88, 0xac, 0xcc, 0x43, 0x3b, 0x38, 0xd1, 0xa6}}
	iidKeyWithWindow     = windows.GUID{Data1: 0x050deb3b, Data2: 0xb19c, Data3: 0x4635, Data4: [8]byte{0x9d, 0xf6, 0x56, 0x50, 0xd6, 0x6c, 0x62, 0xb1}}

	iidBuffers    = windows.GUID{Data1: 0x320b7e22, Data2: 0x3cb0, Data3: 0x4cdf, Data4: [8]byte{0x86, 0x63, 0x1d, 0x28, 0x91, 0x00, 0x65, 0xeb}}
	iidAsyncInfo  = windows.GUID{Data1: 0x00000036, Data4: [8]byte{0xc0, 0, 0, 0, 0, 0, 0, 0x46}}
	iidByteAccess = windows.GUID{Data1: 0x905a0fef, Data2: 0xbc53, Data3: 0x11df, Data4: [8]byte{0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda}}
)

// object is a COM object. The numbers of the methods count from IUnknown, so
// those of a class in the Windows Runtime begin at 6.
type object struct {
	methods *[32]uintptr
}

// The directives keep what the arguments point to, like for syscall.SyscallN.
//
//go:uintptrescapes
func (o *object) call(method int, args ...uintptr) error {
	r, _, _ := syscall.SyscallN(o.methods[method], append([]uintptr{uintptr(unsafe.Pointer(o))}, args...)...)
	if int32(r) < 0 {
		return syscall.Errno(uint32(r))
	}
	return nil
}

// get calls a method whose last parameter returns an object.
//
//go:uintptrescapes
func (o *object) get(method int, args ...uintptr) (*object, error) {
	var result *object
	var err error
	switch len(args) {
	case 0:
		err = o.call(method, uintptr(unsafe.Pointer(&result)))
	case 1:
		err = o.call(method, args[0], uintptr(unsafe.Pointer(&result)))
	case 2:
		err = o.call(method, args[0], args[1], uintptr(unsafe.Pointer(&result)))
	case 3:
		err = o.call(method, args[0], args[1], args[2], uintptr(unsafe.Pointer(&result)))
	default:
		panic("too many arguments")
	}
	if err == nil && result == nil {
		err = errors.New("no result")
	}
	return result, err
}

func (o *object) number(method int) (n int32, err error) {
	err = o.call(method, uintptr(unsafe.Pointer(&n)))
	return n, err
}

func (o *object) query(iid *windows.GUID) (*object, error) {
	return o.get(0, uintptr(unsafe.Pointer(iid)))
}

func (o *object) release() {
	if o != nil {
		syscall.SyscallN(o.methods[2], uintptr(unsafe.Pointer(o)))
	}
}

// wait returns when an asynchronous operation has ended.
func (o *object) wait() error {
	info, err := o.query(&iidAsyncInfo)
	if err != nil {
		return err
	}
	defer info.release()
	for {
		status, err := info.number(7)
		if err != nil {
			return err
		}
		switch status {
		case 0: // started
			time.Sleep(20 * time.Millisecond)
			continue
		case 1: // completed
			return nil
		case 2:
			return Canceled
		}
		code, err := info.number(8)
		if err != nil {
			return err
		}
		return syscall.Errno(uint32(code))
	}
}

// await starts an operation and returns its result.
//
//go:uintptrescapes
func (o *object) await(method int, args ...uintptr) (*object, error) {
	operation, err := o.get(method, args...)
	if err != nil {
		return nil, err
	}
	defer operation.release()
	if err := operation.wait(); err != nil {
		return nil, err
	}
	return operation.get(8)
}

type hstring uintptr

func newString(s string) (h hstring, err error) {
	text, err := windows.UTF16FromString(s)
	if err != nil {
		return 0, err
	}
	r, _, _ := procWindowsCreateString.Call(uintptr(unsafe.Pointer(&text[0])), uintptr(len(text)-1), uintptr(unsafe.Pointer(&h)))
	if int32(r) < 0 {
		return 0, syscall.Errno(uint32(r))
	}
	return h, nil
}

func (h hstring) release() { procWindowsDeleteString.Call(uintptr(h)) }

func factory(class string, iid *windows.GUID) (*object, error) {
	name, err := newString(class)
	if err != nil {
		return nil, err
	}
	defer name.release()
	var f *object
	r, _, _ := procRoGetActivationFactory.Call(uintptr(name), uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&f)))
	if int32(r) < 0 {
		return nil, fmt.Errorf("%s: %w", class, syscall.Errno(uint32(r)))
	}
	return f, nil
}

// buffer converts an IBuffer and releases it.
func (o *object) buffer() ([]byte, error) {
	defer o.release()
	n, err := o.number(7)
	if err != nil || n == 0 {
		return nil, err
	}
	access, err := o.query(&iidByteAccess)
	if err != nil {
		return nil, err
	}
	defer access.release()
	var data *byte
	if err := access.call(3, uintptr(unsafe.Pointer(&data))); err != nil {
		return nil, err
	}
	return append([]byte(nil), unsafe.Slice(data, n)...), nil
}

// session runs f on a thread that has the Windows Runtime.
func session(f func(manager *object) error) error {
	if err := procRoGetActivationFactory.Find(); err != nil {
		return err
	}
	done := make(chan error)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		done <- func() error {
			if r, _, _ := procRoInitialize.Call(1); int32(r) < 0 {
				return syscall.Errno(uint32(r))
			}
			defer procRoUninitialize.Call()
			manager, err := factory("Windows.Security.Credentials.KeyCredentialManager", &iidManager)
			if err != nil {
				return err
			}
			defer manager.release()
			return f(manager)
		}()
	}()
	return <-done
}

// Supported reports whether the user has set up Windows Hello.
func Supported() (supported bool, err error) {
	err = session(func(manager *object) error {
		operation, err := manager.get(6)
		if err != nil {
			return err
		}
		defer operation.release()
		if err := operation.wait(); err != nil {
			return err
		}
		return operation.call(8, uintptr(unsafe.Pointer(&supported)))
	})
	return supported, err
}

// withKey opens or creates a key.
func withKey(window uintptr, name string, create bool, f func(key *object) error) error {
	return session(func(manager *object) error {
		text, err := newString(name)
		if err != nil {
			return err
		}
		defer text.release()
		var result *object
		if create {
			stop := bringToFront()
			result, err = createKey(manager, window, text)
			stop()
		} else {
			result, err = manager.await(9, uintptr(text))
		}
		if err != nil {
			return err
		}
		defer result.release()
		if status, err := result.number(7); err != nil {
			return err
		} else if Status(status) != Success {
			return Status(status)
		}
		key, err := result.get(6)
		if err != nil {
			return err
		}
		defer key.release()
		return f(key)
	})
}

// createKey replaces an old key. Windows refuses the face or the finger if its
// question was not in front, so it should know the window that it belongs to.
func createKey(manager *object, window uintptr, name hstring) (*object, error) {
	if window != 0 {
		if m, err := manager.query(&iidManagerWithWindow); err == nil {
			defer m.release()
			return m.await(6, window, uintptr(name), 0)
		}
	}
	return manager.await(8, uintptr(name), 0)
}

func signWithKey(key *object, window uintptr, data *object) (*object, error) {
	if window != 0 {
		if k, err := key.query(&iidKeyWithWindow); err == nil {
			defer k.release()
			return k.await(6, window, uintptr(unsafe.Pointer(data)))
		}
	}
	return key.await(9, uintptr(unsafe.Pointer(data)))
}

func publicKey(key *object) ([]byte, error) {
	b, err := key.get(8, 0) // SubjectPublicKeyInfo
	if err != nil {
		return nil, err
	}
	return b.buffer()
}

// Create replaces the key of this name and returns the public one. Windows
// asks the user in front of the window, which may be 0.
func Create(window uintptr, name string) (public []byte, err error) {
	err = withKey(window, name, true, func(key *object) (err error) {
		public, err = publicKey(key)
		return err
	})
	return public, err
}

// PublicKey returns NotFound if there is no key. It does not ask the user.
func PublicKey(name string) (public []byte, err error) {
	err = withKey(0, name, false, func(key *object) (err error) {
		public, err = publicKey(key)
		return err
	})
	return public, err
}

// Sign returns a signature with RSA, PKCS #1 v1.5 and SHA-256. Windows asks the
// user.
func Sign(window uintptr, name string, message []byte) (signature []byte, err error) {
	err = withKey(0, name, false, func(key *object) error {
		buffers, err := factory("Windows.Security.Cryptography.CryptographicBuffer", &iidBuffers)
		if err != nil {
			return err
		}
		defer buffers.release()
		data, err := buffers.get(9, uintptr(len(message)), uintptr(unsafe.Pointer(&message[0])))
		if err != nil {
			return err
		}
		defer data.release()
		stop := bringToFront()
		result, err := signWithKey(key, window, data)
		stop()
		if err != nil {
			return err
		}
		defer result.release()
		if status, err := result.number(7); err != nil {
			return err
		} else if Status(status) != Success {
			return Status(status)
		}
		b, err := result.get(6)
		if err != nil {
			return err
		}
		signature, err = b.buffer()
		return err
	})
	return signature, err
}

// Attest returns the proof from the TPM that it has the key. That needs the
// Internet the first time, and without a TPM there is none.
func Attest(name string) (a *Attestation, err error) {
	for try := 1; ; try++ {
		a, err = attest(name)
		if err != AttestationTemporaryFailure || try == 3 {
			return a, err
		}
		time.Sleep(5 * time.Second)
	}
}

func attest(name string) (a *Attestation, err error) {
	err = withKey(0, name, false, func(key *object) error {
		result, err := key.await(10)
		if err != nil {
			return err
		}
		defer result.release()
		if status, err := result.number(8); err != nil {
			return err
		} else if AttestationStatus(status) != Attested {
			return AttestationStatus(status)
		}
		got := &Attestation{}
		for method, to := range map[int]*[]byte{6: &got.Chain, 7: &got.Statement} {
			b, err := result.get(method)
			if err != nil {
				return err
			}
			if *to, err = b.buffer(); err != nil {
				return err
			}
		}
		a = got
		return nil
	})
	return a, err
}
