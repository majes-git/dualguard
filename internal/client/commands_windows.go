package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

// checkProtected makes sure that only the system and administrators could write
// the commands. A file that was moved here keeps its old permissions.
func checkProtected(f *os.File) error {
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	trusted := func(sid *windows.SID) bool {
		return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
	}
	refused := errors.New("only administrators may own and change this file")
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !trusted(owner) {
		return refused
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil { // everybody may do everything
		return refused
	}
	const write = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.DELETE | windows.WRITE_DAC |
		windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			ace.Mask&write != 0 && !trusted((*windows.SID)(unsafe.Pointer(&ace.SidStart))) {
			return refused
		}
	}
	return nil
}

// shellCommand works like the official client: cmd.exe gets the command as it
// is, and the name of the tunnel is in the environment.
func shellCommand(ctx context.Context, command, device string) (*exec.Cmd, error) {
	system32, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, filepath.Join(system32, "cmd.exe"))
	cmd.Dir = system32
	cmd.Env = append(os.Environ(), "WIREGUARD_TUNNEL_NAME="+device)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CmdLine: "cmd /c " + command}
	cmd.Cancel = func() error { // with everything that it has started
		return exec.Command(filepath.Join(system32, "taskkill.exe"), "/t", "/f", "/pid", fmt.Sprint(cmd.Process.Pid)).Run()
	}
	return cmd, nil
}

// consoleText converts the output of older programs, which use the code page of
// the console.
func consoleText(output []byte) string {
	if utf8.Valid(output) || len(output) == 0 {
		return string(output)
	}
	const codePage = 1 // CP_OEMCP
	n, err := windows.MultiByteToWideChar(codePage, 0, &output[0], int32(len(output)), nil, 0)
	if err != nil || n == 0 {
		return string(output)
	}
	text := make([]uint16, n)
	if _, err = windows.MultiByteToWideChar(codePage, 0, &output[0], int32(len(output)), &text[0], n); err != nil {
		return string(output)
	}
	return string(utf16.Decode(text))
}
