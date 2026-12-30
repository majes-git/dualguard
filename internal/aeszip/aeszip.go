// Package aeszip writes and reads ZIP files with the AES encryption of WinZip
// (AE-2 with 256 bits), which 7-Zip and others know. The encryption of the
// original format is broken. The names of the files stay readable.
//
// See https://www.winzip.com/en/support/aes-encryption/.
package aeszip

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"time"
)

var (
	ErrPassword = errors.New("the password is wrong")
	ErrDamaged  = errors.New("the ZIP file is damaged")
	ErrTooLarge = errors.New("the ZIP file is too large")
)

const (
	method     = 99
	extraID    = 0x9901
	encrypted  = 1 // flag
	keySize    = 32
	macSize    = 10
	checkSize  = 2
	iterations = 1000 // fixed by the format
)

type File struct {
	Name string
	Data []byte
}

// keys derives the keys for encryption and authentication, and the bytes that
// tell a wrong password early.
func keys(password string, salt []byte, size int) (key, mac, check []byte, err error) {
	all, err := pbkdf2.Key(sha1.New, password, salt, iterations, 2*size+checkSize)
	if err != nil {
		return nil, nil, nil, err
	}
	return all[:size], all[size : 2*size], all[2*size:], nil
}

// crypt is CTR with a counter that starts at 1 and has its lowest byte first,
// unlike cipher.NewCTR.
func crypt(b cipher.Block, data []byte) {
	var counter, stream [aes.BlockSize]byte
	for n := uint64(1); len(data) > 0; n++ {
		binary.LittleEndian.PutUint64(counter[:], n)
		b.Encrypt(stream[:], counter[:])
		data = data[subtle.XORBytes(data, data, stream[:]):]
	}
}

func authenticate(key, data []byte) []byte {
	h := hmac.New(sha1.New, key)
	h.Write(data)
	return h.Sum(nil)[:macSize]
}

func Write(w io.Writer, password string, files []File) error {
	if password == "" {
		return errors.New("a password is missing")
	}
	z := zip.NewWriter(w)
	for _, f := range files {
		var packed bytes.Buffer
		d, err := flate.NewWriter(&packed, flate.BestCompression)
		if err != nil {
			return err
		}
		d.Write(f.Data)
		if err := d.Close(); err != nil {
			return err
		}
		salt := make([]byte, keySize/2)
		rand.Read(salt)
		key, mac, check, err := keys(password, salt, keySize)
		if err != nil {
			return err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return err
		}
		data := packed.Bytes()
		crypt(block, data)
		body := append(append(salt, check...), data...)
		body = append(body, authenticate(mac, data)...)
		h := &zip.FileHeader{
			Name: f.Name, Method: method, Flags: encrypted, Modified: time.Now(),
			CompressedSize64: uint64(len(body)), UncompressedSize64: uint64(len(f.Data)),
			// ID, size, version, vendor, 256 bits, compression
			Extra: append(binary.LittleEndian.AppendUint16(nil, extraID), 7, 0, 2, 0, 'A', 'E', keySize/8-1, byte(zip.Deflate), 0),
		}
		out, err := z.CreateRaw(h)
		if err != nil {
			return err
		}
		if _, err := out.Write(body); err != nil {
			return err
		}
	}
	return z.Close()
}

// NeedsPassword reports whether a file in the archive is encrypted.
func NeedsPassword(archive []byte) (bool, error) {
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return false, ErrDamaged
	}
	for _, f := range z.File {
		if f.Flags&encrypted != 0 {
			return true, nil
		}
	}
	return false, nil
}

// Read returns the files that the function wants, encrypted or not. None may be
// larger than the limit.
func Read(archive []byte, password string, limit int, want func(name string) bool) ([]File, error) {
	z, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, ErrDamaged
	}
	var files []File
	for _, f := range z.File {
		if f.FileInfo().IsDir() || !want(f.Name) {
			continue
		}
		data, err := read(f, password, limit)
		if err != nil {
			return nil, err
		}
		files = append(files, File{f.Name, data})
	}
	return files, nil
}

func read(f *zip.File, password string, limit int) ([]byte, error) {
	raw, err := f.OpenRaw()
	if err != nil {
		return nil, ErrDamaged
	}
	body, err := io.ReadAll(raw) // cannot be more than the archive
	if err != nil {
		return nil, ErrDamaged
	}
	compression, checksum := f.Method, true
	if f.Flags&encrypted != 0 {
		if f.Method != method {
			return nil, fmt.Errorf("the encryption of %s is not supported, only AES is", f.Name)
		}
		if body, compression, checksum, err = decrypt(f.Extra, body, password); err != nil {
			return nil, err
		}
	}
	var plain io.Reader = bytes.NewReader(body)
	switch compression {
	case zip.Store:
	case zip.Deflate:
		plain = flate.NewReader(plain)
	default:
		return nil, fmt.Errorf("the compression of %s is not supported", f.Name)
	}
	data, err := io.ReadAll(io.LimitReader(plain, int64(limit)+1))
	if err != nil {
		return nil, ErrDamaged
	}
	if len(data) > limit {
		return nil, ErrTooLarge
	}
	if checksum && crc32.ChecksumIEEE(data) != f.CRC32 {
		return nil, ErrDamaged
	}
	return data, nil
}

func decrypt(extra, body []byte, password string) (data []byte, compression uint16, checksum bool, err error) {
	for len(extra) >= 4 {
		id, size := binary.LittleEndian.Uint16(extra), int(binary.LittleEndian.Uint16(extra[2:]))
		if extra = extra[4:]; size > len(extra) {
			break
		}
		field := extra[:size]
		extra = extra[size:]
		if id != extraID || size < 7 || field[4] < 1 || field[4] > 3 {
			continue
		}
		keySize := 8 + 8*int(field[4])
		saltSize := keySize / 2
		if len(body) < saltSize+checkSize+macSize {
			return nil, 0, false, ErrDamaged
		}
		key, mac, check, err := keys(password, body[:saltSize], keySize)
		if err != nil {
			return nil, 0, false, err
		}
		if !hmac.Equal(check, body[saltSize:saltSize+checkSize]) {
			return nil, 0, false, ErrPassword
		}
		data, sum := body[saltSize+checkSize:len(body)-macSize], body[len(body)-macSize:]
		if !hmac.Equal(sum, authenticate(mac, data)) {
			return nil, 0, false, ErrDamaged
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, 0, false, err
		}
		data = bytes.Clone(data)
		crypt(block, data)
		return data, binary.LittleEndian.Uint16(field[5:]), field[0] == 1, nil // AE-2 has no checksum
	}
	return nil, 0, false, ErrDamaged
}
