package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/majes-git/dualguard/internal/about"
	"github.com/majes-git/dualguard/internal/conf"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	unit            = "dualguard-server" // of systemd
	expiresSoon     = 14 * 24 * time.Hour
	logDays         = 30
	defaultLogLines = 20
)

// checkState is what the running server knows about itself.
type checkState struct {
	Version      string
	Started      time.Time
	Certificates []certificateState
	Peer         *peerState // nil without another server
	Problems     []string
}

type certificateState struct {
	Path    string
	Expires time.Time
}

type peerState struct {
	Address string
	Up      bool
	Error   string // the last one, if it still exists
}

func (d *daemon) check() *checkState {
	state := &checkState{Version: about.Version, Started: d.started, Problems: slices.Clone(d.failures)}
	problem := func(format string, args ...any) {
		state.Problems = append(state.Problems, fmt.Sprintf(format, args...))
	}

	// Linux says so after an update has replaced the file.
	if path, err := os.Readlink("/proc/self/exe"); err == nil && strings.HasSuffix(path, " (deleted)") {
		problem("The program was replaced, but the old one is still running. Restart the server.")
	}
	running := d.config.Load()
	if next, err := load(); err != nil {
		problem("The configuration has an error, so changes do not apply: %v", err)
	} else if needsRestart(running, next) {
		problem("Changed settings only apply after a restart of the server.")
	}

	for _, path := range certificatePaths(running) {
		cert, err := tls.LoadX509KeyPair(path[0], path[1])
		if err != nil {
			problem("The certificate cannot be used: %v", err)
			continue
		}
		expires := cert.Leaf.NotAfter
		state.Certificates = append(state.Certificates, certificateState{path[0], expires})
		if left := time.Until(expires); left <= 0 {
			problem("The certificate %s has expired.", path[0])
		} else if left < expiresSoon {
			problem("The certificate %s expires soon.", path[0])
		}
	}
	if d.peer != nil {
		state.Peer = d.peer()
		if !state.Peer.Up {
			problem("There is no connection to the other server. Changes and sessions reach it later.")
		}
		if strings.Contains(state.Peer.Error, conf.ErrDifferentServers.Error()) {
			problem("Both servers were set up separately and have users, so they do not exchange anything. Decide which users stay. On the other server, delete %s and restart the server. It then gets everything from this one.", configPath)
		} else if state.Peer.Up && state.Peer.Error != "" {
			problem("The servers do not exchange changes: %s", state.Peer.Error)
		}
	}
	return state
}

func needsRestart(running, next *conf.Server) bool {
	after := reloaded(running, next)
	c := *next
	if c.TunnelKey == (wgtypes.Key{}) { // a reload keeps the old one
		c.TunnelKey = after.TunnelKey
	}
	return !bytes.Equal(after.Format(true), c.Format(true))
}

// certificatePaths returns the files with a certificate and its key that the
// server uses. It takes care of other certificates itself.
func certificatePaths(c *conf.Server) (paths [][2]string) {
	for _, use := range []struct {
		used bool
		mode string
	}{{c.WebURL != "" || c.Fallback, c.WebTLS}, {c.APIListen != "", c.APITLS}, {c.UIListen != "", c.UITLS}} {
		if files := strings.Fields(use.mode); use.used && len(files) == 2 {
			if pair := [2]string(files); !slices.Contains(paths, pair) {
				paths = append(paths, pair)
			}
		}
	}
	return paths
}

// check shows whether the server works, and what the administrator should do.
func check() error {
	resp, err := admin(adminRequest{Command: "check"})
	if errors.Is(err, errNotRunning) {
		fmt.Printf("Installed version: %s\n\nThe server is not running, or it waits for the other server. Its last messages:\n\n", about.Version)
		if err := printLog("", 5); err != nil {
			fmt.Println(err)
		}
		return errNotRunning
	}
	if err != nil {
		return err
	}
	if resp.Check == nil {
		return errors.New("the running server is older than this program. Restart it")
	}
	users, err := admin(adminRequest{Command: "status"})
	if err != nil {
		return err
	}
	return printCheck(os.Stdout, resp.Check, len(users.Users), connected(users))
}

func connected(resp *adminResponse) (n int) {
	for _, u := range resp.Users {
		if u.Connected {
			n++
		}
	}
	return n
}

func printCheck(out io.Writer, state *checkState, users, connected int) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "Version:\t%s\n", state.Version)
	fmt.Fprintf(w, "Running since:\t%s\n", state.Started.Local().Format(time.DateTime))
	fmt.Fprintf(w, "Users:\t%d, %d connected\n", users, connected)
	for _, c := range state.Certificates {
		fmt.Fprintf(w, "Certificate:\t%s, valid until %s\n", c.Path, c.Expires.Local().Format(time.DateTime))
	}
	if p := state.Peer; p != nil {
		text := "connected"
		if !p.Up {
			text = "not connected"
			if p.Error != "" {
				text += ": " + p.Error
			}
		} else if p.Error != "" {
			text += ", but with an error: " + p.Error
		}
		fmt.Fprintf(w, "Other server:\t%s, %s\n", p.Address, text)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if len(state.Problems) == 0 {
		fmt.Fprintln(out, "\nNo problems found.")
		return nil
	}
	fmt.Fprintln(out, "\nProblems:")
	for _, p := range state.Problems {
		fmt.Fprintf(out, "- %s\n", p)
	}
	return errors.New("there are problems")
}

// userLog shows logins, refused attempts and the end of sessions.
func userLog(name string, args []string) error {
	flags := flag.NewFlagSet("user log", flag.ExitOnError)
	lines := flags.Int("lines", defaultLogLines, "number of messages")
	flags.Parse(args)
	if flags.NArg() > 0 || *lines < 1 {
		return errors.New("usage: dualguard-server user log NAME [--lines NUMBER]")
	}
	c, err := load()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(c.Users, func(u *conf.User) bool { return u.Name == name }) {
		return fmt.Errorf("user %q: %w", name, conf.ErrNotFound)
	}
	return printLog(name, *lines)
}

// printLog shows the last messages of the server, or only those about a user.
func printLog(user string, lines int) error {
	if _, err := exec.LookPath("journalctl"); err != nil {
		if path, err := exec.LookPath("logread"); err == nil {
			return printSyslog(path, user, lines)
		}
	}
	cmd := exec.Command("journalctl", "--unit="+unit, "--output=json", "--output-fields=MESSAGE", "--reverse", "--quiet", "--no-pager",
		"--since=-"+strconv.Itoa(logDays)+"d")
	var problems bytes.Buffer
	cmd.Stderr = &problems
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	entries, err := readLog(pipe, user, lines)
	if len(entries) == lines {
		cmd.Process.Kill() // it would read the whole journal
		cmd.Wait()
	} else if waitErr := cmd.Wait(); waitErr != nil {
		return fmt.Errorf("journalctl: %w: %s", waitErr, bytes.TrimSpace(problems.Bytes()))
	}
	if err != nil {
		return fmt.Errorf("journalctl: %w", err)
	}
	if len(entries) == 0 {
		fmt.Printf("There are no messages from the last %d days.\n", logDays)
	}
	for _, entry := range slices.Backward(entries) { // the newest is the last one
		fmt.Println(entry)
	}
	return nil
}

// printSyslog does the same on OpenWrt, whose log is in memory.
func printSyslog(logread, user string, lines int) error {
	out, err := exec.Command(logread, "-e", unit+`\[`).Output()
	if err != nil {
		return fmt.Errorf("logread: %w", err)
	}
	entries := filterSyslog(string(out), user, lines)
	if len(entries) == 0 {
		fmt.Println("There are no messages in the system log.")
	}
	for _, entry := range entries {
		fmt.Println(entry)
	}
	return nil
}

// filterSyslog returns the last max messages of lines such as
// "Wed Dec 30 08:19:03 2026 daemon.err dualguard-server[1234]: max: logged in".
func filterSyslog(log, user string, max int) (entries []string) {
	for line := range strings.Lines(log) {
		head, text, ok := strings.Cut(strings.TrimSpace(line), "]: ")
		if len(head) < len(time.ANSIC) || !ok {
			continue
		}
		at, err := time.Parse(time.ANSIC, head[:len(time.ANSIC)])
		if err != nil || !strings.Contains(head, " "+unit+"[") {
			continue
		}
		if user != "" {
			if text, ok = strings.CutPrefix(text, user+": "); !ok {
				continue
			}
		}
		entries = append(entries, at.Format(time.DateTime)+"  "+text)
	}
	return entries[len(entries)-min(len(entries), max):]
}

// readLog returns at most max messages in the order of the journal.
func readLog(r io.Reader, user string, max int) (entries []string, err error) {
	for d := json.NewDecoder(r); len(entries) < max; {
		var line struct {
			Time    string `json:"__REALTIME_TIMESTAMP"` // in microseconds
			Message any    `json:"MESSAGE"`              // no string if it is not printable
		}
		if err := d.Decode(&line); err == io.EOF {
			break
		} else if err != nil {
			return entries, err
		}
		text, ok := line.Message.(string)
		if !ok {
			continue
		}
		if user != "" {
			if text, ok = strings.CutPrefix(text, user+": "); !ok {
				continue
			}
		}
		µs, err := strconv.ParseInt(line.Time, 10, 64)
		if err != nil {
			return entries, err
		}
		entries = append(entries, time.UnixMicro(µs).Format(time.DateTime)+"  "+text)
	}
	return entries, nil
}
