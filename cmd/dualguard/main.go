// Command dualguard is the VPN client: the privileged service and the command
// line that controls it.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/majes-git/dualguard/internal/about"
	"github.com/majes-git/dualguard/internal/ipc"
	"github.com/majes-git/dualguard/internal/lang"
	"golang.org/x/term"
)

var usage = lang.Tr(`Usage: dualguard COMMAND

  status                 show the connection
  list                   list the profiles
  import FILE [NAME]     add a profile, or a WireGuard configuration (.conf)
  import FILE.zip        add the profiles from an export, asks for its password
  export FILE.zip        save all profiles with their keys, encrypted with a password
  edit NAME              change a profile in $EDITOR
  remove NAME            delete a profile
  up [NAME] [--code N]   connect, asks for the code if it is needed and not given
  up [NAME] --passkey    connect, asks for the passkey in the browser
  up [NAME] --security-key
                         connect with a security key like a YubiKey
  up [NAME] --hardware-key
                         connect with the hardware key of this computer
  passkey [--code N]     add a passkey for the connected profile
  security-key [--code N]
                         add a security key for the connected profile
  reset-2fa [--code N]   remove Touch ID, Windows Hello and all security keys of the
                         connected profile from the server, passkeys stay
  reset-2fa --security-key
                         the same, confirmed with a security key instead of a code
  hardware-key           list the keys in hardware that log in without a person,
                         for example in a YubiKey or the TPM of a router
  hardware-key create [--key ID] [--replace] [--management-key HEX]
                         make a new key in this hardware
  hardware-key add [--key ID] [--code N]
                         add it for the connected profile, which then stays connected
  hardware-key auto NAME|off
                         keep a profile connected with it
  down                   disconnect
  on-demand NAME|off     connect by itself in networks that are not trusted
  on-demand NAME --selected
                         connect by itself only in selected networks
  on-demand              show the networks
  trust [NAME]           trust the current network
  select [NAME]          select the current network
  forget NAME            remove a trusted or selected network
  version                show the version
  service                run the service (done by the system)
`, `Aufruf: dualguard BEFEHL

  status                 zeigt die Verbindung
  list                   listet die Profile auf
  import DATEI [NAME]    fügt ein Profil oder eine WireGuard-Konfiguration (.conf) hinzu
  import DATEI.zip       fügt die Profile aus einem Export hinzu, fragt nach dem Passwort
  export DATEI.zip       speichert alle Profile samt Schlüsseln, verschlüsselt mit einem Passwort
  edit NAME              ändert ein Profil in $EDITOR
  remove NAME            löscht ein Profil
  up [NAME] [--code N]   verbindet, fragt nach dem Code, wenn er nötig ist und fehlt
  up [NAME] --passkey    verbindet, fragt im Browser nach dem Passkey
  up [NAME] --security-key
                         verbindet mit einem Sicherheitsschlüssel wie einem YubiKey
  up [NAME] --hardware-key
                         verbindet mit dem Hardware-Schlüssel dieses Computers
  passkey [--code N]     richtet einen Passkey für das verbundene Profil ein
  security-key [--code N]
                         richtet einen Sicherheitsschlüssel für das verbundene Profil ein
  reset-2fa [--code N]   entfernt Touch ID, Windows Hello und alle Sicherheitsschlüssel
                         des verbundenen Profils vom Server, Passkeys bleiben
  reset-2fa --security-key
                         dasselbe, bestätigt mit einem Sicherheitsschlüssel statt Code
  hardware-key           listet Schlüssel in Hardware auf, die sich ohne Mensch
                         anmelden, zum Beispiel in einem YubiKey oder im TPM
  hardware-key create [--key ID] [--replace] [--management-key HEX]
                         erzeugt in dieser Hardware einen neuen Schlüssel
  hardware-key add [--key ID] [--code N]
                         richtet ihn für das verbundene Profil ein, das dann verbunden bleibt
  hardware-key auto NAME|off
                         hält ein Profil damit verbunden
  down                   trennt die Verbindung
  on-demand NAME|off     verbindet sich in nicht vertrauten Netzen von selbst
  on-demand NAME --selected
                         verbindet sich nur in ausgewählten Netzen von selbst
  on-demand              zeigt die Netze
  trust [NAME]           vertraut dem aktuellen Netz
  select [NAME]          wählt das aktuelle Netz aus
  forget NAME            entfernt ein vertrautes oder ausgewähltes Netz
  version                zeigt die Version
  service                startet den Dienst (macht das System)
`)

func tr(english, german string) string { return lang.Tr(english, german) }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := command(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "dualguard:", err)
		os.Exit(1)
	}
}

func call(req *ipc.Request) (*ipc.Status, error) {
	st, err := ipc.Call(req)
	return st, explain(err)
}

func explain(err error) error {
	var reported *ipc.Error
	if err == nil || errors.As(err, &reported) {
		return err
	}
	if errors.Is(err, os.ErrPermission) {
		return errors.New(tr("no permission to use the service, try sudo", "keine Berechtigung für den Dienst, versuche es mit sudo"))
	}
	return fmt.Errorf(tr("the service is not running: %w", "der Dienst läuft nicht: %w"), err)
}

func command(name string, args []string) error {
	if done, err := systemCommand(name, args); done {
		return err
	}
	switch name {
	case "version", "--version":
		fmt.Printf("dualguard %s\nWireGuard: %s\n%s\n\n%s\n%s\n",
			about.Version, about.WireGuard(), about.Repository, about.Copyright, tr("MIT License", "MIT-Lizenz"))
		return nil
	case "status":
		st, err := call(&ipc.Request{Command: ipc.CmdStatus})
		if err == nil {
			printStatus(st)
		}
		return err
	case "list":
		st, err := call(&ipc.Request{Command: ipc.CmdStatus})
		if err == nil {
			for _, p := range st.Profiles {
				fmt.Println(p)
			}
		}
		return err
	case "import":
		if len(args) < 1 || len(args) > 2 {
			return errors.New(tr("usage: dualguard import FILE [NAME]", "Aufruf: dualguard import DATEI [NAME]"))
		}
		if len(args) == 1 && strings.EqualFold(filepath.Ext(args[0]), ".zip") {
			return importArchive(args[0])
		}
		data, err := os.ReadFile(args[0])
		if err != nil {
			return err
		}
		name := ""
		if len(args) == 2 {
			name = args[1]
		}
		resp, err := ipc.Import(filepath.Base(args[0]), name, string(data))
		if err != nil {
			return explain(err)
		}
		fmt.Printf(tr("Imported %s. You can delete %s now.\n", "%s ist importiert. Du kannst %s jetzt löschen.\n"), resp.Name, args[0])
		if len(resp.Ignored) > 0 {
			fmt.Printf(tr("These settings are ignored: %s. DualGuard runs no commands from profiles.\n",
				"Diese Einstellungen werden ignoriert: %s. DualGuard führt keine Befehle aus Profilen aus.\n"), strings.Join(resp.Ignored, ", "))
		}
		return nil
	case "export":
		return export(args)
	case "allow-export":
		return allowExport(args)
	case "edit":
		if len(args) != 1 {
			return errors.New(tr("usage: dualguard edit NAME", "Aufruf: dualguard edit NAME"))
		}
		return edit(args[0])
	case "remove":
		if len(args) != 1 {
			return errors.New(tr("usage: dualguard remove NAME", "Aufruf: dualguard remove NAME"))
		}
		_, err := call(&ipc.Request{Command: ipc.CmdRemove, Name: args[0]})
		return err
	case "up":
		return up(args)
	case "passkey":
		return addPasskey(args)
	case "security-key":
		return addSecurityKey(args)
	case "hardware-key":
		return hardwareKey(args)
	case "api":
		return passThrough(args)
	case "reset-2fa":
		return resetTwoFactor(args)
	case "on-demand", "trust", "select", "forget":
		return onDemand(name, args)
	case "down":
		_, err := call(&ipc.Request{Command: ipc.CmdDisconnect})
		return err
	}
	fmt.Fprint(os.Stderr, usage)
	return fmt.Errorf(tr("unknown command %q", "unbekannter Befehl %q"), name)
}

// edit opens a profile in an editor until it is valid or the user gives up.
func edit(name string) error {
	text, err := ipc.Profile(name)
	if err != nil {
		return explain(err)
	}
	f, err := os.CreateTemp("", "dualguard-*.txt") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(text)
	if err2 := f.Close(); err == nil {
		err = err2
	}
	if err != nil {
		return err
	}
	command := strings.Fields(os.Getenv("EDITOR"))
	for _, name := range []string{"editor", "nano", "vi", "notepad"} {
		if _, err := exec.LookPath(name); len(command) == 0 && err == nil {
			command = []string{name}
		}
	}
	if len(command) == 0 {
		return errors.New(tr("set EDITOR to your text editor", "trage deinen Texteditor in EDITOR ein"))
	}
	command = append(command, f.Name())
	for {
		editor := exec.Command(command[0], command[1:]...)
		editor.Stdin, editor.Stdout, editor.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := editor.Run(); err != nil {
			return fmt.Errorf("editor: %w", err)
		}
		data, err := os.ReadFile(f.Name())
		if err != nil {
			return err
		}
		if string(data) == text {
			fmt.Println(tr("Nothing changed.", "Nichts geändert."))
			return nil
		}
		st, err := call(&ipc.Request{Command: ipc.CmdEdit, Name: name, Profile: string(data)})
		if err == nil {
			fmt.Println(tr("Saved.", "Gespeichert."))
			if st.Server != "" {
				fmt.Println(tr("A connected tunnel uses the changes the next time it connects.", "Ein verbundener Tunnel übernimmt die Änderungen bei der nächsten Verbindung."))
			}
			return nil
		}
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return err
		}
		fmt.Fprintf(os.Stderr, tr("Not saved: %v\nEdit again? [Y/n] ", "Nicht gespeichert: %v\nNoch einmal bearbeiten? [J/n] "), err)
		answer, readErr := bufio.NewReader(os.Stdin).ReadString('\n')
		if readErr != nil || strings.HasPrefix(strings.ToLower(strings.TrimSpace(answer)), "n") {
			return err
		}
	}
}

func parseFlags(flags *flag.FlagSet, args []string) error {
	flags.SetOutput(io.Discard) // its own messages are only English
	err := flags.Parse(args)
	if err == nil && flags.NArg() == 0 {
		return nil
	}
	fmt.Fprint(os.Stderr, usage)
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	return fmt.Errorf(tr("unknown arguments: %s", "unbekannte Angaben: %s"), strings.Join(args, " "))
}

func up(args []string) error {
	name := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	flags := flag.NewFlagSet("up", flag.ContinueOnError)
	code := flags.String("code", "", "")
	passkey := flags.Bool("passkey", false, "")
	securityKey := flags.Bool("security-key", false, "")
	hardware := flags.Bool("hardware-key", false, "")
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	st, err := call(&ipc.Request{Command: ipc.CmdStatus})
	if err != nil {
		return err
	}
	if name == "" {
		if len(st.Profiles) != 1 {
			return fmt.Errorf(tr("choose a profile: %s", "wähle ein Profil: %s"), strings.Join(st.Profiles, ", "))
		}
		name = st.Profiles[0]
	}
	if *passkey {
		return upWithPasskey(name)
	}
	if *securityKey {
		return upWithSecurityKey(name)
	}
	if *hardware {
		st, err := call(&ipc.Request{Command: ipc.CmdConnect, Mode: ipc.WithHardware, Name: name})
		if err == nil {
			printStatus(st)
		}
		return err
	}
	connect := func(code string) error {
		st, err := call(&ipc.Request{Command: ipc.CmdConnect, Name: name, Code: code})
		if err == nil {
			printStatus(st)
		}
		return err
	}
	if slices.Contains(st.WireGuard, name) {
		return connect("")
	}
	return withCode(tr("Code for ", "Code für ")+name, *code, connect)
}

// withCode asks for the code if it is not given, and again if it is not right.
func withCode(prompt, code string, use func(code string) error) error {
	interactive := code == "" && term.IsTerminal(int(os.Stdin.Fd()))
	for {
		if code == "" {
			if interactive {
				fmt.Fprintf(os.Stderr, "%s: ", prompt)
			}
			line, err := bufio.NewReader(os.Stdin).ReadString('\n')
			if code = strings.TrimSpace(line); code == "" {
				if err != nil {
					return err
				}
				continue
			}
		}
		err := use(code)
		var reported *ipc.Error
		if errors.As(err, &reported) && interactive && (reported.Code == "wrong_code" || reported.Code == "code_reused") {
			fmt.Fprintln(os.Stderr, tr("Not accepted:", "Nicht angenommen:"), reported.Message)
			code = ""
			continue
		}
		return err
	}
}

// addPasskey needs a connection. The code of the login does not work again.
func addPasskey(args []string) error {
	flags := flag.NewFlagSet("passkey", flag.ContinueOnError)
	code := flags.String("code", "", "")
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	st, err := call(&ipc.Request{Command: ipc.CmdStatus})
	if err != nil {
		return err
	}
	if st.State != ipc.Connected {
		return errors.New(tr("connect with a code first", "verbinde dich zuerst mit einem Code"))
	}
	return withCode(tr("New code for ", "Neuer Code für ")+st.Active, *code, func(code string) error {
		page, err := ipc.Register(code)
		if err == nil {
			fmt.Printf(tr("Add the passkey in a browser within ten minutes:\n\n  %s\n\n", "Richte den Passkey innerhalb von zehn Minuten im Browser ein:\n\n  %s\n\n"), page)
			openBrowser(page)
		}
		return explain(err)
	})
}

func upWithPasskey(name string) error {
	st, err := call(&ipc.Request{Command: ipc.CmdPasskey, Name: name})
	if err != nil {
		return err
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)
	fmt.Printf(tr("Confirm the login in a browser on this computer:\n\n  %s\n\n", "Bestätige die Anmeldung in einem Browser auf diesem Computer:\n\n  %s\n\n"), st.LoginURL)
	openBrowser(st.LoginURL)
	for {
		select {
		case <-signals:
			_, err := call(&ipc.Request{Command: ipc.CmdDisconnect})
			return errors.Join(errors.New(tr("canceled", "abgebrochen")), err)
		case <-time.After(500 * time.Millisecond):
		}
		if st, err = call(&ipc.Request{Command: ipc.CmdStatus}); err != nil {
			return err
		}
		switch {
		case st.State == ipc.Browser || st.State == ipc.Connecting:
		case st.State == ipc.Connected:
			printStatus(st)
			return nil
		case st.Notice != nil:
			return st.Notice
		default:
			return errors.New(tr("the login was canceled", "die Anmeldung wurde abgebrochen"))
		}
	}
}

// openBrowser does nothing for root, whose browser would be the wrong one.
func openBrowser(url string) {
	switch {
	case runtime.GOOS == "windows":
		exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case os.Getuid() == 0:
	case runtime.GOOS == "darwin":
		exec.Command("open", url).Start()
	case os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "":
		exec.Command("xdg-open", url).Start()
	}
}

func stateText(state string) string {
	if lang.Current() == lang.German {
		switch state {
		case ipc.Disconnected:
			return "getrennt"
		case ipc.Connecting:
			return "Verbindung wird aufgebaut"
		case ipc.Browser:
			return "wartet auf den Browser"
		case ipc.Connected:
			return "verbunden"
		case ipc.LoginRequired:
			return "Anmeldung erforderlich"
		case ipc.Interrupted:
			return "unterbrochen"
		}
	}
	return strings.ReplaceAll(state, "_", " ")
}

func printStatus(st *ipc.Status) {
	line := func(english, german, value string) {
		fmt.Printf("%-16s %s\n", tr(english, german)+":", value)
	}
	line("State", "Zustand", stateText(st.State))
	if st.Active != "" {
		line("Profile", "Profil", st.Active)
	}
	if st.Notice != nil {
		line("Reason", "Grund", st.Notice.Message)
	}
	if st.Server == "" {
		return
	}
	line("Server", "Server", st.Server)
	line("Address", "Adresse", strings.Join(st.Addresses, ", "))
	line("Routes", "Netze", strings.Join(st.Routes, ", "))
	if len(st.DNSDomains) > 0 {
		line("DNS", "DNS", strings.Join(st.DNS, ", ")+tr(", only for ", ", nur für ")+strings.Join(st.DNSDomains, ", "))
	}
	line("Key exchange", "Schlüsseltausch", st.KeyExchange)
	if st.LastHandshake > 0 {
		ago := time.Since(time.Unix(st.LastHandshake, 0)).Round(time.Second)
		line("Last handshake", "Handshake", fmt.Sprintf(tr("%s ago", "vor %s"), ago))
	}
	line("Received, sent", "Übertragen", fmt.Sprintf(tr("%d, %d bytes", "%d empfangen, %d gesendet (Bytes)"), st.Rx, st.Tx))
	if st.Expires > 0 {
		line("Session ends", "Sitzung endet", time.Unix(st.Expires, 0).Format(tr(time.DateTime, "02.01.2006, 15:04:05")))
	}
}
