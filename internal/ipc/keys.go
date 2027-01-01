package ipc

import (
	"strings"

	"github.com/majes-git/dualguard/internal/lang"
)

// KeyNames makes a text from the kinds of keys in a Status, see internal/biometric.
func KeyNames(kinds []string) string {
	var names []string
	for _, kind := range kinds {
		switch kind {
		case "touch_id":
			kind = "Touch ID"
		case "windows_hello":
			kind = "Windows Hello"
		case "android_biometrics":
			kind = lang.Tr("Android biometrics", "Android-Biometrie")
		case "security_key":
			kind = lang.Tr("security keys", "Sicherheitsschlüssel")
		case "hardware_key":
			kind = lang.Tr("hardware keys", "Hardware-Schlüssel")
		}
		names = append(names, kind)
	}
	return strings.Join(names, ", ")
}
