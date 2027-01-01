package lang

import (
	"regexp"
	"strconv"
	"strings"
)

// messages holds the errors of the client service and of its profiles. Each *
// stands for a part that varies. It may be an error itself and gets translated,
// too. In German $1 is the first such part. The first match counts.
var messages = []struct{ english, german string }{
	// login
	{"the code is wrong", "der Code ist falsch"},
	{"the server refused the code, and its clock differs from the one of this computer: check the time on the server",
		"der Server hat den Code abgelehnt, und seine Uhr weicht von der dieses Computers ab: Prüfe die Uhrzeit des Servers"},
	{"the code was already used, wait for the next one", "der Code wurde schon benutzt, warte auf den nächsten"},
	{"too many wrong codes, try again in *", "zu viele falsche Codes, neuer Versuch in $1 möglich"},
	{"the server has no passkey for this profile, or does not support them",
		"der Server hat keinen Passkey für dieses Profil oder unterstützt keine Passkeys"},
	{"the administrator does not allow this second factor for this profile",
		"der Administrator erlaubt diesen zweiten Faktor für dieses Profil nicht"},
	{"the server does not know the biometrics of this computer for this profile",
		"der Server kennt Touch ID oder Windows Hello dieses Computers für dieses Profil nicht"},
	{"the server does not let this profile log in with the biometrics of this computer",
		"der Server lässt für dieses Profil keine Anmeldung mit Touch ID oder Windows Hello zu"},
	{"the server does not know this security key for this profile", "der Server kennt diesen Sicherheitsschlüssel für dieses Profil nicht"},
	{"the server does not let this profile log in with a security key", "der Server lässt für dieses Profil keine Anmeldung mit einem Sicherheitsschlüssel zu"},
	{"the server did not accept the proof from the TPM of this computer", "der Server hat den Nachweis vom TPM dieses Computers nicht anerkannt"},
	{"the server does not know this hardware key for this profile, set it up first",
		"der Server kennt diesen Hardware-Schlüssel für dieses Profil nicht, richte ihn zuerst ein"},
	{"the server accepts only hardware keys that prove to be in a YubiKey", "der Server nimmt nur Hardware-Schlüssel an, die nachweislich in einem YubiKey liegen"},
	{"the server does not allow hardware keys for this user, its administrator has to turn them on: dualguard-server user 2fa NAME --allow hardware_key",
		"der Server erlaubt diesem Benutzer keine Hardware-Schlüssel, sein Administrator muss sie einschalten: dualguard-server user 2fa NAME --allow hardware_key"},
	{"the server knows no hardware keys, it needs version 1.4.4 or newer",
		"der Server kennt keine Hardware-Schlüssel, er braucht Version 1.4.4 oder neuer"},
	{"the connection has changed meanwhile", "die Verbindung hat sich inzwischen geändert"},
	{"the hardware key * can log in from now on", "der Hardware-Schlüssel $1 kann sich ab jetzt anmelden"},
	{"login with the hardware key *", "Anmeldung mit dem Hardware-Schlüssel $1"},
	{"the hardware key is not set up yet", "der Hardware-Schlüssel ist noch nicht eingerichtet"},
	{"no hardware key is plugged in", "es steckt kein Hardware-Schlüssel"},
	{"there is already another key in this place of the hardware key, it has to be replaced explicitly",
		"an dieser Stelle des Hardware-Schlüssels liegt schon ein anderer Schlüssel, er muss ausdrücklich ersetzt werden"},
	{"Another program has a key in this place of the YubiKey (PIV slot 95). A new key replaces it for good.",
		"Ein anderes Programm hat an dieser Stelle des YubiKeys (PIV-Slot 95) einen Schlüssel. Ein neuer Schlüssel ersetzt ihn endgültig."},
	{"the tunnel is not for all traffic, and there are no domains for them in the settings",
		"der Tunnel ist nicht für den ganzen Verkehr, und in den Einstellungen stehen keine Domains dafür"},
	{"dnsmasq is not running", "dnsmasq läuft nicht"},
	{"this ESP32 does not have the firmware of DualGuard", "auf diesem ESP32 ist die Firmware von DualGuard nicht installiert"},
	{"this ESP32 cannot store another key, all of its places for secrets are used up",
		"dieser ESP32 kann keinen weiteren Schlüssel speichern, alle Plätze für Geheimnisse sind verbraucht"},
	{"Every new key uses up one of the 6 places for secrets (eFuses) in this ESP32 for good. Free places: *",
		"Jeder neue Schlüssel verbraucht in diesem ESP32 endgültig einen der 6 Plätze für Geheimnisse (eFuses). Freie Plätze: $1"},
	{"the ESP32 cannot use its flash memory", "der ESP32 kann seinen Flash-Speicher nicht benutzen"},
	{"the ESP32 does not answer", "der ESP32 antwortet nicht"},
	{"the connection to the ESP32 broke: *", "die Verbindung zum ESP32 ist abgebrochen: $1"},
	{"the ESP32 reports an error: *", "der ESP32 meldet einen Fehler: $1"},
	{"the ESP32 sent an invalid key", "der ESP32 hat einen ungültigen Schlüssel geschickt"},
	{"the ESP32 sent a wrong signature", "der ESP32 hat eine falsche Unterschrift geschickt"},
	{"the ESP32 signs only SHA-256 with PKCS #1 v1.5", "der ESP32 unterschreibt nur SHA-256 mit PKCS #1 v1.5"},
	{"the ESP32 has no serial port, the kernel module cdc-acm is missing (package kmod-usb-acm)",
		"der ESP32 hat keine serielle Schnittstelle, das Kernelmodul cdc-acm fehlt (Paket kmod-usb-acm)"},
	{"another program uses this ESP32", "ein anderes Programm benutzt diesen ESP32"},
	{"the TPM signs only SHA-256", "das TPM unterschreibt nur SHA-256"},
	{"the TPM reports an error: *", "das TPM meldet einen Fehler: $1"},
	{"the TPM is turned off in the setup of the BIOS", "das TPM ist im BIOS-Setup abgeschaltet"},
	{"another system has set an owner password in the TPM, clear the TPM in the setup of the BIOS",
		"ein anderes System hat im TPM ein Besitzer-Passwort gesetzt, lösche das TPM im BIOS-Setup"},
	{"this TPM is too old, version 2.0 is needed", "dieses TPM ist zu alt, nötig ist Version 2.0"},
	{"the kernel has no driver for this TPM", "der Kernel hat keinen Treiber für dieses TPM"},
	{"the driver for this TPM is missing (package * for kernel *)", "der Treiber für dieses TPM fehlt (Paket $1 für Kernel $2)"},
	{"Another program has a key in this place of the TPM (handle 81006447). A new key replaces it for good.",
		"Ein anderes Programm hat an dieser Stelle des TPMs (Handle 81006447) einen Schlüssel. Ein neuer Schlüssel ersetzt ihn endgültig."},
	{"the hardware key does not accept the management key", "der Hardware-Schlüssel nimmt den Management-Key nicht an"},
	{"the hardware key was exchanged", "der Hardware-Schlüssel wurde ausgetauscht"},
	{"another program uses the smart card function, for example pcscd", "ein anderes Programm benutzt die Smartcard-Funktion, zum Beispiel pcscd"},
	{"the smart card function (CCID) is turned off in this YubiKey", "die Smartcard-Funktion (CCID) ist in diesem YubiKey abgeschaltet"},
	{"the YubiKey has version *, but 4.3 or newer is needed", "der YubiKey hat die Version $1, nötig ist 4.3 oder neuer"},
	{"no PIV applet: *", "keine PIV-Funktion: $1"},
	{"this is no YubiKey", "das ist kein YubiKey"},
	{"making the key: *", "Schlüssel erzeugen: $1"},
	{"signing with the YubiKey: *", "Unterschrift mit dem YubiKey: $1"},
	{"certificate for attestations: *", "Zertifikat für Nachweise: $1"},
	{"asking for the kind of the management key: *", "Art des Management-Keys abfragen: $1"},
	{"turning on the smart card: *", "Smartcard einschalten: $1"},
	{"the smart card answers *", "die Smartcard antwortet mit $1"},
	{"the smart card reader reports error *", "der Smartcard-Leser meldet den Fehler $1"},
	{"the smart card reader sent an incomplete answer", "der Smartcard-Leser hat eine unvollständige Antwort geschickt"},
	{"the smart card does not answer", "die Smartcard antwortet nicht"},
	{"the answer of the smart card is too short", "die Antwort der Smartcard ist zu kurz"},
	{"the answer of the smart card is not valid", "die Antwort der Smartcard ist ungültig"},
	{"the answer of the smart card has the wrong length", "die Antwort der Smartcard hat die falsche Länge"},
	{"the command is too long", "der Befehl ist zu lang"},
	{"the USB device took only a part of the data", "das USB-Gerät hat nur einen Teil der Daten angenommen"},
	{"this profile has no second factor, connect without one", "dieses Profil hat keinen zweiten Faktor, verbinde dich ohne"},
	{"the one-time code was already used, ask your administrator for a new one", "der Einmal-Code wurde schon benutzt, bitte den Administrator um einen neuen"},
	{"the one-time code has expired, ask your administrator for a new one", "der Einmal-Code ist abgelaufen, bitte den Administrator um einen neuen"},
	{"*, or the one-time code is not valid anymore", "$1, oder der Einmal-Code gilt nicht mehr"},
	{"wrong length of the one-time code", "der Einmal-Code hat die falsche Länge"},
	{"is incomplete or has a typing error", "ist unvollständig oder hat einen Tippfehler"},
	{"no login waits for this signature", "keine Anmeldung wartet auf diese Signatur"},
	{"no reset waits for this signature", "kein Zurücksetzen wartet auf diese Signatur"},
	{"the server that answers now is too old to reset the second factor, all servers need the same version",
		"der Server, der gerade antwortet, ist zu alt zum Zurücksetzen der 2FA, alle Server brauchen dieselbe Version"},
	{"the server does not let this profile reset its second factor, ask your administrator",
		"der Server lässt dieses Profil sein 2FA nicht zurücksetzen, bitte den Administrator darum"},
	{"Touch ID, Windows Hello and security keys are removed from the server for this profile",
		"Touch ID, Windows Hello und Sicherheitsschlüssel sind für dieses Profil vom Server entfernt"},
	{"this profile needs a passkey instead of a code", "dieses Profil braucht einen Passkey statt eines Codes"},
	{"the session has ended", "die Sitzung ist beendet"},
	{"the administrator has ended the session", "der Administrator hat die Sitzung beendet"},
	{"client and server versions do not match", "die Versionen von Client und Server passen nicht zusammen"},
	{"the server refused the request (*)", "der Server hat die Anfrage abgelehnt ($1)"},
	{"the server does not respond", "der Server antwortet nicht"},
	{"the server does not respond: *", "der Server antwortet nicht: $1"},
	{"the server does not respond over TLS: *", "der Server antwortet nicht über TLS: $1"},
	{"no handshake with *", "kein Handshake mit $1"},
	{"invalid response from the server", "ungültige Antwort vom Server"},
	{"invalid page from the server", "ungültige Seite vom Server"},
	{"the server does not let this profile add a passkey, ask your administrator for a link",
		"der Server lässt dieses Profil keinen Passkey einrichten, bitte den Administrator um einen Link"},
	{"the login in the browser took too long", "die Anmeldung im Browser hat zu lange gedauert"},
	{"connect with a code first", "verbinde dich zuerst mit einem Code"},

	// on demand
	{"on Linux there is no app that could ask for the second factor, so only profiles without one can connect on demand",
		"unter Linux gibt es keine App, die nach dem zweiten Faktor fragen könnte, deshalb gehen dort nur Profile ohne zweiten Faktor On-Demand"},
	{"on demand: connects by itself in networks that are not trusted, from the next one on",
		"On-Demand: verbindet sich in nicht vertrauten Netzen von selbst, ab dem nächsten Netz"},
	{"on demand: connects by itself in the chosen networks, from the next time on",
		"On-Demand: verbindet sich in den ausgewählten Netzen von selbst, ab dem nächsten Mal"},
	{"on demand: the network * is a chosen one", "On-Demand: Das Netz $1 ist ausgewählt"},
	{"on demand: the network * is not a chosen one", "On-Demand: Das Netz $1 ist nicht ausgewählt"},
	{"on demand: off", "On-Demand: aus"},
	{"on demand: the network * is trusted", "On-Demand: Das Netz $1 ist vertraut"},
	{"on demand: the network * is not trusted", "On-Demand: Das Netz $1 ist nicht vertraut"},
	{"on demand: asking for the login", "On-Demand: fragt nach der Anmeldung"},
	{"on demand: connecting", "On-Demand: verbindet"},
	{"the computer is not in this network anymore", "der Computer ist nicht mehr in diesem Netz"},
	{"the router of this network cannot be recognized again", "der Router dieses Netzes lässt sich nicht wiedererkennen"},
	{"the name is too long", "der Name ist zu lang"},
	{"there are too many networks", "es sind zu viele Netze"},
	{"this network is not in the list", "dieses Netz steht nicht in der Liste"},

	// security keys, see package fido
	{"there is no security key", "es ist kein Sicherheitsschlüssel angeschlossen"},
	{"the security key is not set up for this", "dieser Sicherheitsschlüssel ist für dieses Profil nicht eingerichtet"},
	{"the security key is already set up for this", "dieser Sicherheitsschlüssel ist für dieses Profil schon eingerichtet"},
	{"the PIN is wrong", "die PIN ist falsch"},
	{"the PIN is wrong, tries left: *", "die PIN ist falsch, verbleibende Versuche: $1"},
	{"too many wrong PINs: unplug the security key and plug it in again", "zu viele falsche PINs: Zieh den Sicherheitsschlüssel ab und steck ihn wieder ein"},
	{"the PIN is blocked, only a reset of the security key helps", "die PIN ist gesperrt, nur ein Zurücksetzen des Sicherheitsschlüssels hilft"},
	{"the security key has no PIN yet", "der Sicherheitsschlüssel hat noch keine FIDO2-PIN, lege sie zuerst fest (bei einem YubiKey mit dem Yubico Authenticator)"},
	{"nobody has touched the security key", "der Sicherheitsschlüssel wurde nicht berührt"},
	{"the security key does not support this", "der Sicherheitsschlüssel unterstützt das nicht"},
	{"another program is using the security key", "ein anderes Programm benutzt den Sicherheitsschlüssel gerade"},
	{"the security key does not answer", "der Sicherheitsschlüssel antwortet nicht"},
	{"no permission to use the security key, try sudo", "keine Berechtigung für den Sicherheitsschlüssel, versuche es mit sudo"},
	{"the security key reports error *", "der Sicherheitsschlüssel meldet den Fehler $1"},
	{"Windows reports error * for the security key", "Windows meldet für den Sicherheitsschlüssel den Fehler $1"},
	{"macOS does not open the security key (*)", "macOS öffnet den Sicherheitsschlüssel nicht ($1)"},
	{"cancelled", "abgebrochen"},

	// tunnel
	{"the session has expired", "die Sitzung ist abgelaufen"},
	{"the connection is interrupted", "die Verbindung ist unterbrochen"},
	{"another operation is in progress", "ein anderer Vorgang läuft noch"},
	{"setting up the tunnel: *", "der Tunnel lässt sich nicht einrichten: $1"},
	{"the tunnel service stopped with error *, see log.bin", "der Tunneldienst wurde mit Fehler $1 beendet, siehe log.bin"},
	{"the tunnel service did not start in time", "der Tunneldienst ist nicht rechtzeitig gestartet"},
	{"the old tunnel service does not stop", "der alte Tunneldienst lässt sich nicht beenden"},
	{"the tunnel is gone: *", "der Tunnel ist verschwunden: $1"},
	{"the tunnel has lost its peer", "der Tunnel hat seine Gegenstelle verloren"},
	{"neither systemd-resolved nor resolvconf is available", "weder systemd-resolved noch resolvconf ist verfügbar"},
	{"reading the routes: *", "die Routen lassen sich nicht lesen: $1"},
	{"route to the server: *", "Route zum Server: $1"},
	{"no route to the server", "keine Route zum Server"},
	{"the socket cannot be bound to an interface", "der Socket lässt sich nicht an eine Schnittstelle binden"},
	{"changing the endpoint: *", "die Gegenstelle lässt sich nicht ändern: $1"},
	{"* does not offer the VPN over TLS (*)", "$1 bietet das VPN nicht über TLS an ($2)"},
	{"unknown command", "unbekannter Befehl"},

	// commands
	{"*: command * took too long", "$1: Befehl $2 hat zu lange gedauert"},
	{"*: command * failed with exit code *, see the log", "$1: Befehl $2 ist mit Rückgabewert $3 fehlgeschlagen, siehe Protokoll"},
	{"*: command * failed (*), see the log", "$1: Befehl $2 ist fehlgeschlagen ($3), siehe Protokoll"},
	{"commands.conf: *", "commands.conf: $1"},
	{"*: macOS chooses the name of the interface later, so it cannot be used here", "$1: macOS legt den Namen der Schnittstelle erst später fest, er ist hier nicht verwendbar"},
	{"macOS chooses the name of the interface later, so it cannot be used here", "macOS legt den Namen der Schnittstelle erst später fest, er ist hier nicht verwendbar"},
	{"only root may own and change this file", "die Datei muss root gehören, und nur root darf sie ändern können"},
	{"only administrators may own and change this file", "die Datei muss den Administratoren gehören, und nur sie dürfen sie ändern können"},
	{"* is not possible in a profile, an administrator can add it to commands.conf", "$1 ist im Profil nicht möglich, ein Administrator kann es in commands.conf eintragen"},
	{"the file must have the encoding UTF-8", "die Datei muss als UTF-8 gespeichert sein"},
	{"line *: the profile * appears twice", "Zeile $1: das Profil $2 kommt doppelt vor"},
	{"line *: unknown key *", "Zeile $1: unbekannter Schlüssel $2"},

	// steps in the log
	{"DNS: * has the address *", "DNS: $1 hat die Adresse $2"},
	{"contacting the server at *", "Server wird kontaktiert: $1"},
	{"key exchange with the login port of the server is complete", "Schlüsseltausch mit dem Anmeldeport des Servers abgeschlossen"},
	{"no answer over UDP, trying TLS to *", "keine Antwort über UDP, Versuch über TLS zu $1"},
	{"waiting for the login with a passkey in the browser", "warte auf die Anmeldung mit Passkey im Browser"},
	{"waiting for the confirmation at this computer", "warte auf die Bestätigung an diesem Computer"},
	{"the login was canceled", "die Anmeldung wurde abgebrochen"},
	{"login with a security key", "Anmeldung mit Sicherheitsschlüssel"},
	{"login with Touch ID", "Anmeldung mit Touch ID"},
	{"login with Windows Hello", "Anmeldung mit Windows Hello"},
	{"login with the biometrics of this computer", "Anmeldung mit der Biometrie dieses Computers"},
	{"login with a passkey", "Anmeldung mit Passkey"},
	{"login with a code from the authenticator app (TOTP)", "Anmeldung mit einem Code aus der Authenticator-App (TOTP)"},
	{"the server has accepted the login, the session ends at *", "der Server hat die Anmeldung angenommen, die Sitzung endet am $1"},
	{"the server does not allow the commands in *, they do not run", "der Server erlaubt die Befehle in $1 nicht, sie laufen nicht"},
	{"the tunnel is up: interface *, networks *", "der Tunnel steht: Schnittstelle $1, Netze $2"},
	{"DNS servers of the VPN: *", "DNS-Server des VPN: $1"},
	{"only names in these domains go there: *", "nur Namen aus diesen Domains gehen dorthin: $1"},
	{"DNSDomains has no effect, because all traffic goes through the VPN", "DNSDomains bleibt ohne Wirkung, weil der gesamte Verkehr durch das VPN geht"},
	{"all names go to the DNS servers of the VPN, because DNSDomains needs systemd-resolved", "alle Namen gehen an die DNS-Server des VPN, denn DNSDomains braucht systemd-resolved"},
	{"all names go to the DNS servers of the VPN, because a group policy has DNS rules of its own (NRPT) and Windows ignores others", "alle Namen gehen an die DNS-Server des VPN, denn eine Gruppenrichtlinie enthält eigene DNS-Regeln (NRPT) und Windows ignoriert andere"},
	{"the metric of the tunnel is *, chosen automatically", "Metrik des Tunnels: $1, automatisch gewählt"},
	{"the metric of the tunnel is *, set by the server", "Metrik des Tunnels: $1, vom Server vorgegeben"},
	{"the metric of the tunnel is *, set in the profile", "Metrik des Tunnels: $1, im Profil eingestellt"},
	{"setting the metric: *", "die Metrik lässt sich nicht setzen: $1"},
	{"DNS servers of the VPN are not in use: *", "die DNS-Server des VPN werden nicht benutzt: $1"},
	{"IPv6 is not available: *", "IPv6 ist nicht verfügbar: $1"},
	{"nft is not installed, continuing without the anti-spoofing rules", "nft ist nicht installiert, es geht ohne die Regeln gegen gefälschte Absender weiter"},
	{"the VPN over TLS is not available: *", "das VPN über TLS ist nicht verfügbar: $1"},
	{"key exchange with the server is complete: *", "Schlüsseltausch mit dem Server abgeschlossen: $1"},
	{"turning off the keepalive: *", "Keepalive lässt sich nicht abschalten: $1"},
	{"*: command * returned 0", "$1: Befehl $2 beendet, Rückgabewert 0"},
	{"*: * more lines are in the log of the service", "$1: $2 weitere Zeilen stehen im Protokoll des Dienstes"},
	{"the output of this command is only visible to administrators", "die Ausgabe dieses Befehls sehen nur Administratoren"},
	{"connected", "verbunden"},
	{"UDP is blocked, using TLS to *", "UDP ist gesperrt, weiter über TLS zu $1"},
	{"UDP works again", "UDP funktioniert wieder"},
	{"renewing the key: *", "der Schlüssel lässt sich nicht erneuern: $1"},
	{"the connection works again", "die Verbindung funktioniert wieder"},
	{"disconnected automatically: *", "automatisch getrennt: $1"},
	{"disconnecting", "Verbindung wird getrennt"},
	{"disconnecting, because a new login starts", "Verbindung wird getrennt, weil eine neue Anmeldung beginnt"},
	{"disconnecting, because the server does not answer", "Verbindung wird getrennt, weil der Server nicht antwortet"},
	{"disconnecting, because a command has failed", "Verbindung wird getrennt, weil ein Befehl fehlgeschlagen ist"},
	{"disconnecting, because this network is trusted", "Verbindung wird getrennt, weil dieses Netz vertraut ist"},
	{"disconnecting, because this network is not a chosen one", "Verbindung wird getrennt, weil dieses Netz nicht ausgewählt ist"},
	{"disconnecting, because the service stops", "Verbindung wird getrennt, weil der Dienst beendet wird"},
	{"logout: *", "Abmeldung: $1"},
	{"removing the tunnel: *", "der Tunnel lässt sich nicht entfernen: $1"},
	{"the tunnel is down", "der Tunnel ist abgebaut"},

	// export and import
	{"the profiles were exported", "die Profile wurden exportiert"},
	{"an administrator has to allow the export", "ein Administrator muss den Export erlauben"},
	{"invalid ticket", "ungültiges Ticket"},
	{"the password needs at least * characters", "das Passwort braucht mindestens $1 Zeichen"},
	{"a password is missing", "es fehlt ein Passwort"},
	{"there are no profiles", "es gibt keine Profile"},
	{"there are too many profiles for one file", "es sind zu viele Profile für eine Datei"},
	{"the ZIP file needs a password", "die ZIP-Datei braucht ein Passwort"},
	{"the password is wrong", "das Passwort ist falsch"},
	{"the ZIP file is damaged", "die ZIP-Datei ist beschädigt"},
	{"the ZIP file is too large", "die ZIP-Datei ist zu groß"},
	{"the ZIP file has no profiles", "die ZIP-Datei enthält keine Profile"},
	{"*.conf: *", "$1.conf: $2"},
	{"*.dgconf: *", "$1.dgconf: $2"},
	{"the encryption of * is not supported, only AES is", "die Verschlüsselung von $1 wird nicht unterstützt, nur AES"},
	{"the compression of * is not supported", "die Komprimierung von $1 wird nicht unterstützt"},

	// profiles
	{"a profile named * already exists", "ein Profil namens $1 gibt es schon"},
	{"there is no profile *", "es gibt kein Profil $1"},
	{"invalid name *: use up to 48 letters, digits, single spaces and _.@-", "ungültiger Name $1: Erlaubt sind bis zu 48 Buchstaben, Ziffern, einzelne Leerzeichen und _.@-"},
	{"invalid name *: use up to 48 letters, digits and _.@-", "ungültiger Name $1: Erlaubt sind bis zu 48 Buchstaben (ohne Umlaute), Ziffern und _.@-"},
	{"neither a DualGuard profile nor a WireGuard configuration", "weder ein DualGuard-Profil noch eine WireGuard-Konfiguration"},
	{"Name is missing", "Name fehlt"},
	{"line *: * is set twice", "Zeile $1: $2 ist doppelt gesetzt"},
	{"line *: expected a [Section] or Key = Value", "Zeile $1: erwartet wird [Abschnitt] oder Schlüssel = Wert"},
	{"line *: unknown section *", "Zeile $1: unbekannter Abschnitt $2"},
	{"line *: *", "Zeile $1: $2"},
	{"[*] line *: unknown key *", "Abschnitt [$1] ab Zeile $2: unbekannter Schlüssel $3"},
	{"[*] line *: * is missing", "Abschnitt [$1] ab Zeile $2: $3 fehlt"},
	{"[*] line *: enter the PresharedKey for the new PublicKey", "Abschnitt [$1] ab Zeile $2: gib den PresharedKey zum neuen PublicKey ein"},
	{"[*] line *: this PublicKey is used twice", "Abschnitt [$1] ab Zeile $2: dieser PublicKey kommt doppelt vor"},
	{"[*] line *: *: *", "Abschnitt [$1] ab Zeile $2: $3: $4"},
	{"there must be exactly one [Interface] section", "es muss genau einen Abschnitt [Interface] geben"},
	{"the [Peer] section is missing", "der Abschnitt [Peer] fehlt"},
	{"* is not supported", "$1 wird nicht unterstützt"},
	{"* is neither an address nor a domain", "$1 ist weder eine Adresse noch eine Domain"},
	{"only auto is supported, AllowedIPs decides what goes through the tunnel", "nur auto ist möglich, AllowedIPs bestimmt, was durch den Tunnel geht"},
	{"invalid port", "ungültiger Port"},
	{"must be yes or no", "erlaubt sind yes oder no"},
	{"must be host:port", "erwartet wird Host:Port"},
	{"must be like *", "erwartet wird etwas wie $1"},
	{"must be between * and *", "der Wert muss zwischen $1 und $2 liegen"},
	{"* is not a domain", "$1 ist keine Domain"},
	{"must be off, or up to 65535 seconds", "erlaubt sind off oder bis zu 65535 Sekunden"},

	// the standard library and wgctrl
	{"ParseAddr(*): *", "$1 ist keine gültige Adresse"},
	{"netip.ParsePrefix(*): *", "$1 ist kein gültiges Netz"},
	{"wgtypes: failed to parse base64-encoded key: *", "kein gültiger Schlüssel"},
	{"wgtypes: incorrect key size: *", "der Schlüssel hat die falsche Länge"},

	// comments in a profile that the user edits
	{`# These replace the values from the server. "DNS = none" keeps the DNS servers of this computer.`,
		`# Diese Zeilen ersetzen die Werte vom Server. "DNS = none" behält die DNS-Server dieses Computers.`},
	{`# Only names in these domains go to the DNS servers of the VPN. "all" sends every name there.`,
		`# Nur Namen aus diesen Domains gehen an die DNS-Server des VPN. "all" schickt alle dorthin.`},
	{"# Only names in these domains go to the DNS servers above.",
		"# Nur Namen aus diesen Domains gehen an die DNS-Server darüber."},
	{"# Windows: Devices with private addresses stay reachable beside the tunnel.",
		"# Windows: Geräte mit privaten Adressen bleiben neben dem Tunnel erreichbar."},
	{"# Windows: Networks with a smaller number come first, for example for DNS.",
		"# Windows: Netze mit einer kleineren Zahl haben Vorrang, zum Beispiel bei DNS."},
	{`# For networks that block the VPN. It comes from the server, "off" disables it.`,
		`# Für Netze, die das VPN blockieren. Die Adresse kommt vom Server, "off" schaltet das ab.`},
}

var patterns = func() []*regexp.Regexp {
	list := make([]*regexp.Regexp, len(messages))
	for i, m := range messages {
		list[i] = regexp.MustCompile(`(?s)^` + strings.ReplaceAll(regexp.QuoteMeta(m.english), `\*`, `(.+?)`) + `$`)
	}
	return list
}()

// Translate returns an error message in the given language. Messages without a
// translation, for example from the operating system, stay as they are.
func Translate(language, message string) string {
	if language != German {
		return message
	}
	for i, pattern := range patterns {
		match := pattern.FindStringSubmatch(message)
		if match == nil {
			continue
		}
		var pairs []string
		for n, part := range match[1:] {
			pairs = append(pairs, "$"+strconv.Itoa(n+1), Translate(language, part))
		}
		return strings.NewReplacer(pairs...).Replace(messages[i].german)
	}
	return message
}

// TranslateComments translates the comments in a profile.
func TranslateComments(language, profile string) string {
	lines := strings.Split(profile, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "# ") {
			lines[i] = Translate(language, line)
		}
	}
	return strings.Join(lines, "\n")
}
