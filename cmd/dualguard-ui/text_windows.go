package main

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/majes-git/dualguard/internal/ipc"
	"github.com/majes-git/dualguard/internal/lang"
)

func tr(en, de string) string { return lang.Tr(en, de) }

func stateText(state string) string {
	switch state {
	case ipc.Connected:
		return tr("Connected", "Verbunden")
	case ipc.Connecting:
		return tr("Connecting…", "Verbindung wird aufgebaut…")
	case ipc.Browser:
		return tr("Waiting for the browser…", "Warte auf den Browser…")
	case ipc.LoginRequired:
		return tr("Login required", "Anmeldung erforderlich")
	case ipc.Interrupted:
		return tr("Interrupted", "Unterbrochen")
	case ipc.Disconnected:
		return tr("Disconnected", "Getrennt")
	}
	return tr("Service is not running", "Dienst läuft nicht")
}

func errorText(e *ipc.Error) string {
	if e.Forbidden { // the texts below would tell the user to set it up
		return sentence(e.Message)
	}
	switch e.Code {
	case "wrong_code":
		return tr("The code is wrong.", "Der Code ist falsch.")
	case "clock":
		return tr("The server refused the code. Its clock differs from the one of this computer. Ask your administrator to check the time on the server.",
			"Der Server hat den Code abgelehnt. Seine Uhr weicht von der dieses Computers ab. Bitte den Administrator, die Uhrzeit des Servers zu prüfen.")
	case "code_reused":
		return tr("This code was already used. Wait for the next one.", "Dieser Code wurde schon benutzt. Warte auf den nächsten.")
	case "locked":
		wait := (time.Duration(e.RetryAfter) * time.Second).String()
		return fmt.Sprintf(tr("Too many wrong codes. Try again in %s.", "Zu viele falsche Codes. Neuer Versuch in %s möglich."), wait)
	case "no_passkey":
		return tr("There is no passkey for this profile. Connect with a code to set one up, or ask your administrator.",
			"Für dieses Profil gibt es keinen Passkey. Verbinde dich mit einem Code, um einen einzurichten, oder frage den Administrator.")
	case "no_biometric":
		return tr("The server does not know Windows Hello on this computer for this profile.", "Der Server kennt Windows Hello auf diesem Computer für dieses Profil nicht.")
	case "no_security_key":
		return tr("The server does not know this security key for this profile. Connect with a code to set it up.",
			"Der Server kennt diesen Sicherheitsschlüssel für dieses Profil nicht. Verbinde dich mit einem Code, um ihn einzurichten.")
	case "no_tpm":
		return tr("Windows Hello was not set up: This server only accepts keys from a TPM, and this computer could not prove that. You can still use a code or a passkey.",
			"Windows Hello wurde nicht eingerichtet: Dieser Server lässt nur Schlüssel aus einem TPM zu, und dieser Computer konnte das nicht nachweisen. Code und Passkey gehen weiterhin.")
	case "no_code":
		return tr("This profile needs a passkey instead of a code.", "Dieses Profil braucht einen Passkey statt eines Codes.")
	case ipc.ErrTimeout:
		return tr("The login in the browser took too long.", "Die Anmeldung im Browser hat zu lange gedauert.")
	case "version":
		return tr("Client and server versions do not match.", "Die Versionen von Client und Server passen nicht zusammen.")
	case "no_session":
		return tr("The server has ended the session.", "Der Server hat die Sitzung beendet.")
	case ipc.ErrUnreachable:
		return tr("The server does not respond. Check the Internet connection, or ask your administrator whether the profile is still valid.",
			"Der Server antwortet nicht. Prüfe die Internetverbindung oder frage den Administrator, ob das Profil noch gültig ist.")
	case ipc.ErrExpired:
		return tr("The session has expired.", "Die Sitzung ist abgelaufen.")
	case ipc.ErrInterrupted:
		return tr("The connection is interrupted.", "Die Verbindung ist unterbrochen.")
	}
	return sentence(e.Message)
}

// sentence turns a message of the service into one for a dialog.
func sentence(message string) string {
	if message == "" {
		return tr("Unknown error.", "Unbekannter Fehler.")
	}
	first, size := utf8.DecodeRuneInString(message)
	if message = string(unicode.ToUpper(first)) + message[size:]; !strings.HasSuffix(message, ".") {
		message += "."
	}
	return message
}

func bytesText(n uint64) string {
	v, unit := float64(n), "B"
	for _, next := range []string{"KiB", "MiB", "GiB", "TiB"} {
		if v < 1024 {
			break
		}
		v, unit = v/1024, next
	}
	if unit == "B" {
		return fmt.Sprintf("%d B", n)
	}
	return fmt.Sprintf("%.1f %s", v, unit)
}
