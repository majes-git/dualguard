package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
)

const (
	commandsFile = "commands.conf"
	// commandTimeout is for all commands of one kind together, so that a hanging
	// one does not block the client.
	commandTimeout = 30 * time.Second
)

// commandsPath is next to the directory with the profiles. Nobody can change
// the file through the service.
func (m *Manager) commandsPath() string { return filepath.Join(filepath.Dir(m.dir), commandsFile) }

// createCommandsFile makes the file with its protection, so that an
// administrator only has to edit it.
func (m *Manager) createCommandsFile() {
	f, err := os.OpenFile(m.commandsPath(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = f.WriteString(conf.CommandsTemplate)
		err = errors.Join(err, f.Close())
	}
	if err != nil && !os.IsExist(err) {
		log.Printf("%s: %v", commandsFile, err)
	}
}

// hooks are the commands of one connection. They are read when it starts, so
// that the last ones match the first ones.
type hooks struct {
	commands *conf.Commands
	device   string // empty if it is not known yet
	postUp   bool   // PostUp was started
	steps    steps
}

func (m *Manager) loadHooks(profile string) (*hooks, error) {
	h := &hooks{commands: &conf.Commands{}, device: plannedDevice, steps: m.steps(profile)}
	f, err := os.Open(m.commandsPath())
	if os.IsNotExist(err) {
		return h, nil
	} else if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	if err := checkProtected(f); err != nil {
		return nil, fmt.Errorf("%s: %w", commandsFile, err)
	}
	if h.commands, err = conf.ParseCommands(data, profile); err != nil {
		return nil, fmt.Errorf("%s: %w", commandsFile, err)
	}
	return h, nil
}

// forbid is for servers that do not allow the commands.
func (h *hooks) forbid() {
	if c := h.commands; len(c.PreUp)+len(c.PostUp)+len(c.PreDown)+len(c.PostDown) > 0 {
		h.steps.warn("the server does not allow the commands in %s, they do not run", commandsFile)
	}
	h.commands = &conf.Commands{}
}

func (h *hooks) preUp() error { return h.run("PreUp", h.commands.PreUp) }

func (h *hooks) afterUp(device string) error {
	h.device, h.postUp = device, true
	return h.run("PostUp", h.commands.PostUp)
}

// beforeDown and afterDown only log errors, because the tunnel has to go.
func (h *hooks) beforeDown() {
	if h.postUp {
		if err := h.run("PreDown", h.commands.PreDown); err != nil {
			h.steps.fail(err)
		}
	}
}

func (h *hooks) afterDown() {
	if err := h.run("PostDown", h.commands.PostDown); err != nil {
		h.steps.fail(err)
	}
}

// run stops at the first command that fails.
func (h *hooks) run(kind string, commands []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	for i, command := range commands {
		cmd, err := shellCommand(ctx, command, h.device)
		if err != nil {
			return fmt.Errorf("%s: %w", kind, err)
		}
		// Programs that keep running in the background hold the output open.
		cmd.WaitDelay = time.Second
		out, err := cmd.CombinedOutput()
		h.steps.output(fmt.Sprintf("%s %d", kind, i+1), consoleText(out))
		if ctx.Err() != nil {
			return fmt.Errorf("%s: command %d took too long", kind, i+1)
		} else if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
			var exit *exec.ExitError
			if errors.As(err, &exit) && exit.ExitCode() >= 0 {
				return fmt.Errorf("%s: command %d failed with exit code %d, see the log", kind, i+1, exit.ExitCode())
			}
			return fmt.Errorf("%s: command %d failed (%v), see the log", kind, i+1, err)
		}
		h.steps.info("%s: command %d returned 0", kind, i+1)
	}
	return nil
}
