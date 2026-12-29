package fido

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The structures are those of webauthn.h. Windows reads no further than their
// version says.

type winClientData struct {
	version uint32
	size    uint32
	json    *byte
	hash    *uint16
}

type winCredential struct {
	version uint32
	size    uint32
	id      *byte
	kind    *uint16
}

type winCredentials struct {
	count uint32
	list  *winCredential
}

type winExtensions struct {
	count uint32
	list  uintptr
}

type winRP struct {
	version        uint32
	id, name, icon *uint16
}

type winUser struct {
	version                 uint32
	size                    uint32
	id                      *byte
	name, icon, displayName *uint16
}

type winParameter struct {
	version   uint32
	kind      *uint16
	algorithm int32
}

type winParameters struct {
	count uint32
	list  *winParameter
}

type winCreateOptions struct { // version 2
	version            uint32
	timeout            uint32 // milliseconds
	exclude            winCredentials
	extensions         winExtensions
	attachment         uint32
	requireResidentKey int32
	userVerification   uint32
	attestation        uint32
	flags              uint32
	cancellation       *windows.GUID
}

type winLoginOptions struct { // version 3
	version          uint32
	timeout          uint32
	allow            winCredentials
	extensions       winExtensions
	attachment       uint32
	userVerification uint32
	flags            uint32
	u2fAppID         *uint16
	u2fAppIDUsed     *int32
	cancellation     *windows.GUID
}

type winAttestation struct { // the beginning, which all versions have
	version        uint32
	format         *uint16
	authDataSize   uint32
	authData       *byte
	statementSize  uint32
	statement      *byte
	decodedType    uint32
	decoded        uintptr
	objectSize     uint32
	object         *byte
	credentialSize uint32
	credential     *byte
}

type winAssertion struct { // the beginning, which all versions have
	version       uint32
	authDataSize  uint32
	authData      *byte
	signatureSize uint32
	signature     *byte
	credential    winCredential
	userSize      uint32
	user          *byte
}

const (
	crossPlatform        = 2 // a security key, not Windows Hello
	verificationRequired = 1
	attestationNone      = 1
	dialogTimeout        = 120_000
)

var (
	webauthnDLL         = windows.NewLazySystemDLL("webauthn.dll")
	procVersion         = webauthnDLL.NewProc("WebAuthNGetApiVersionNumber")
	procCreate          = webauthnDLL.NewProc("WebAuthNAuthenticatorMakeCredential")
	procLogin           = webauthnDLL.NewProc("WebAuthNAuthenticatorGetAssertion")
	procFreeAttestation = webauthnDLL.NewProc("WebAuthNFreeCredentialAttestation")
	procFreeAssertion   = webauthnDLL.NewProc("WebAuthNFreeAssertion")
	procCancellationID  = webauthnDLL.NewProc("WebAuthNGetCancellationId")
	procCancel          = webauthnDLL.NewProc("WebAuthNCancelCurrentOperation")

	sha256Name    = windows.StringToUTF16Ptr("SHA-256")
	publicKeyName = windows.StringToUTF16Ptr("public-key")
)

// WindowsStatus is an HRESULT.
type WindowsStatus uint32

func (s WindowsStatus) Error() string {
	if err := s.known(); err != nil {
		return err.Error()
	}
	return fmt.Sprintf("Windows reports error 0x%08x for the security key", uint32(s))
}

func (s WindowsStatus) Unwrap() error { return s.known() }

// known returns the error that callers and translations know, or nil.
func (s WindowsStatus) known() error {
	switch s {
	case 0x80090036, 0x800704c7: // NTE_USER_CANCELLED, ERROR_CANCELLED
		return ErrCancelled
	case 0x80090011: // NTE_NOT_FOUND
		return ErrNoCredential
	case 0x80090035: // NTE_DEVICE_NOT_FOUND
		return ErrNoKey
	case 0x8009000f: // NTE_EXISTS
		return ErrAlreadyExists
	case 0x80090029: // NTE_NOT_SUPPORTED
		return ErrNotSupported
	case 0x800705b4: // ERROR_TIMEOUT
		return ErrTimeout
	}
	return nil
}

// Version returns the version of the interface, or 0 on Windows before 10 1903.
func Version() uint32 {
	if procVersion.Find() != nil {
		return 0
	}
	v, _, _ := procVersion.Call()
	return uint32(v)
}

func text(s string) (*uint16, error) { return windows.UTF16PtrFromString(s) }

func winCredentialList(ids [][]byte) winCredentials {
	list := []winCredential{}
	for _, id := range ids {
		if len(id) > 0 {
			list = append(list, winCredential{1, uint32(len(id)), &id[0], publicKeyName})
		}
	}
	if len(list) == 0 {
		return winCredentials{}
	}
	return winCredentials{uint32(len(list)), &list[0]}
}

func copied(p *byte, size uint32) []byte {
	if p == nil {
		return nil
	}
	return append([]byte(nil), unsafe.Slice(p, size)...)
}

// cancellable closes the dialog of Windows when the context ends.
func cancellable(ctx context.Context) (id *windows.GUID, stop func()) {
	id = new(windows.GUID)
	if procCancellationID.Find() != nil {
		return nil, func() {}
	}
	if r, _, _ := procCancellationID.Call(uintptr(unsafe.Pointer(id))); int32(r) < 0 {
		return nil, func() {}
	}
	remove := context.AfterFunc(ctx, func() { procCancel.Call(uintptr(unsafe.Pointer(id))) })
	return id, func() { remove() }
}

func result(ctx context.Context, r uintptr) error {
	if uint32(r) == 0 {
		return nil
	}
	if ctx.Err() != nil {
		return ErrCancelled
	}
	return WindowsStatus(r)
}

// Create sets a security key up for later logins. The dialog of Windows belongs
// to the window.
func Create(ctx context.Context, window uintptr, c *Creation) (*Attestation, error) {
	if err := procCreate.Find(); err != nil {
		return nil, ErrNotSupported
	}
	if len(c.UserID) == 0 {
		return nil, errors.New("the user has no ID")
	}
	rp := &winRP{version: 1}
	user := &winUser{version: 1, size: uint32(len(c.UserID)), id: &c.UserID[0]}
	var err error
	for s, p := range map[*string]**uint16{&c.RPID: &rp.id, &c.RPName: &rp.name, &c.UserName: &user.name} {
		if *p, err = text(*s); err != nil {
			return nil, err
		}
	}
	user.displayName = user.name
	parameters := &winParameters{1, &winParameter{1, publicKeyName, -7}}
	json := clientData(typeCreate, c.RPID, c.Challenge)
	data := &winClientData{1, uint32(len(json)), &json[0], sha256Name}
	options := &winCreateOptions{
		version: 2, timeout: dialogTimeout, exclude: winCredentialList(c.Exclude), attachment: crossPlatform,
		userVerification: verificationRequired, attestation: attestationNone,
	}
	if c.Discoverable {
		options.requireResidentKey = 1
	}
	var stop func()
	options.cancellation, stop = cancellable(ctx)
	defer stop()
	var a *winAttestation
	r, _, _ := procCreate.Call(window, uintptr(unsafe.Pointer(rp)), uintptr(unsafe.Pointer(user)), uintptr(unsafe.Pointer(parameters)),
		uintptr(unsafe.Pointer(data)), uintptr(unsafe.Pointer(options)), uintptr(unsafe.Pointer(&a)))
	runtime.KeepAlive(c)
	if err := result(ctx, r); err != nil {
		return nil, err
	}
	if a == nil {
		return nil, errors.New("no result from Windows")
	}
	defer procFreeAttestation.Call(uintptr(unsafe.Pointer(a)))
	return &Attestation{json, copied(a.object, a.objectSize)}, nil
}

// Login lets a security key sign the challenge.
func Login(ctx context.Context, window uintptr, request *Request) (*Assertion, error) {
	if err := procLogin.Find(); err != nil {
		return nil, ErrNotSupported
	}
	rp, err := text(request.RPID)
	if err != nil {
		return nil, err
	}
	json := clientData(typeLogin, request.RPID, request.Challenge)
	data := &winClientData{1, uint32(len(json)), &json[0], sha256Name}
	options := &winLoginOptions{
		version: 3, timeout: dialogTimeout, allow: winCredentialList(request.Allow), attachment: crossPlatform,
		userVerification: verificationRequired,
	}
	var stop func()
	options.cancellation, stop = cancellable(ctx)
	defer stop()
	var a *winAssertion
	r, _, _ := procLogin.Call(window, uintptr(unsafe.Pointer(rp)), uintptr(unsafe.Pointer(data)), uintptr(unsafe.Pointer(options)),
		uintptr(unsafe.Pointer(&a)))
	runtime.KeepAlive(request)
	if err := result(ctx, r); err != nil {
		return nil, err
	}
	if a == nil {
		return nil, errors.New("no result from Windows")
	}
	defer procFreeAssertion.Call(uintptr(unsafe.Pointer(a)))
	return &Assertion{
		Credential: copied(a.credential.id, a.credential.size), ClientData: json, AuthData: copied(a.authData, a.authDataSize),
		Signature: copied(a.signature, a.signatureSize), UserID: copied(a.user, a.userSize),
	}, nil
}
