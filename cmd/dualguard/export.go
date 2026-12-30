package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/majes-git/dualguard/internal/ipc"
	"golang.org/x/term"
)

var pipe = bufio.NewReader(os.Stdin)

// askPassword uses the terminal, or takes a line from a pipe.
func askPassword(prompt string) (string, error) {
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt+": ")
		password, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return string(password), err
	}
	line, err := pipe.ReadString('\n')
	if errors.Is(err, io.EOF) && line != "" {
		err = nil
	}
	return strings.TrimRight(line, "\r\n"), err
}

// allowExport is what the apps run with system privileges, see ipc.Export.
func allowExport(args []string) error {
	if len(args) != 1 {
		return errors.New(tr("the apps use this command", "diesen Befehl benutzen die Apps"))
	}
	hash, err := hex.DecodeString(args[0])
	if err != nil {
		return err
	}
	return explain(ipc.AllowExport(hash))
}

func export(args []string) error {
	if len(args) != 1 {
		return errors.New(tr("usage: dualguard export FILE.zip", "Aufruf: dualguard export DATEI.zip"))
	}
	password, err := askPassword(tr("New password for the file", "Neues Passwort für die Datei"))
	if err != nil {
		return err
	}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		if again, err := askPassword(tr("Repeat the password", "Passwort wiederholen")); err != nil {
			return err
		} else if again != password {
			return errors.New(tr("the passwords are not the same", "die Passwörter stimmen nicht überein"))
		}
	}
	archive, err := ipc.Export(password, ipc.AllowExport)
	if err != nil {
		return explain(err)
	}
	f, err := os.OpenFile(args[0], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(archive)
	return errors.Join(err, f.Close())
}

func importArchive(file string) error {
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	password := ""
	for {
		resp, err := ipc.ImportArchive(data, password)
		var reported *ipc.Error
		if errors.As(err, &reported) && reported.Code == ipc.ErrPassword {
			if password != "" {
				if !term.IsTerminal(int(os.Stdin.Fd())) {
					return err
				}
				fmt.Fprintln(os.Stderr, reported.Message)
			}
			if password, err = askPassword(tr("Password of the file", "Passwort der Datei")); err != nil || password == "" {
				return errors.Join(reported, err)
			}
			continue
		}
		if err != nil {
			return explain(err)
		}
		fmt.Printf(tr("Imported: %s\n", "Importiert: %s\n"), strings.Join(resp.Names, ", "))
		if resp.Skipped > 0 {
			fmt.Printf(tr("Already there: %d\n", "Schon vorhanden: %d\n"), resp.Skipped)
		}
		if len(resp.Ignored) > 0 {
			fmt.Printf(tr("These settings are ignored: %s\n", "Diese Einstellungen werden ignoriert: %s\n"), strings.Join(resp.Ignored, ", "))
		}
		return nil
	}
}
