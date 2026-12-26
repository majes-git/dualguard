package conf

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/argon2"
)

// passwordPrefix names the parameters in the usual format of Argon2 hashes.
const passwordPrefix = "$argon2id$v=19$m=19456,t=2,p=1$"

func derive(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 2, 19456, 1, 32)
}

// HashPassword returns what the configuration stores for a password.
func HashPassword(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	b64 := base64.RawStdEncoding
	return passwordPrefix + b64.EncodeToString(salt) + "$" + b64.EncodeToString(derive(password, salt))
}

// CheckPassword needs 19 MB of memory for a moment.
func CheckPassword(hash, password string) bool {
	salt, want, err := splitPasswordHash(hash)
	return err == nil && subtle.ConstantTimeCompare(derive(password, salt), want) == 1
}

func checkPasswordHash(hash string) error {
	_, _, err := splitPasswordHash(hash)
	return err
}

func splitPasswordHash(hash string) (salt, sum []byte, err error) {
	rest, ok := strings.CutPrefix(hash, passwordPrefix)
	first, second, _ := strings.Cut(rest, "$")
	salt, err1 := base64.RawStdEncoding.DecodeString(first)
	sum, err2 := base64.RawStdEncoding.DecodeString(second)
	if !ok || err1 != nil || err2 != nil || len(salt) < 16 || len(sum) != 32 {
		return nil, nil, errors.New(`must come from "dualguard-server ui setup"`)
	}
	return salt, sum, nil
}
