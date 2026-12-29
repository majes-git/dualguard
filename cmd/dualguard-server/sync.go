package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
)

// synchronize copies the configuration, the passkeys and the biometric
// keys of another server.
// local.conf stays, so it holds what differs between the two.
func synchronize() error {
	local, err := os.ReadFile(localPath())
	if err != nil {
		return err
	}
	from, err := conf.ParseSync(local)
	if err != nil {
		return fmt.Errorf("%s: %w", localPath(), err)
	}
	if _, err := admin(adminRequest{Command: "status"}); !errors.Is(err, errNotRunning) {
		if err != nil {
			return err
		}
		// After a failover the other server has the old state.
		fmt.Println("Nothing copied, because the server is running here.")
		return nil
	}
	state, err := fetch(from)
	if err != nil {
		return err
	}
	c, err := parse([]byte(state.Config))
	if err != nil {
		return fmt.Errorf("configuration of %s: %w", from.From, err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	unlock, err := lockConfig()
	if err != nil {
		return err
	}
	defer unlock()
	changed := false
	for path, data := range map[string][]byte{passkeysPath(): state.Passkeys, biometricsPath(): state.Biometrics} {
		if len(data) == 0 {
			data = []byte("{}")
		}
		fileChanged, err := replace(path, data)
		if err != nil {
			return err
		}
		changed = changed || fileChanged
	}
	configChanged, err := replace(configPath, []byte(state.Config))
	if err != nil {
		return err
	}
	if changed || configChanged {
		fmt.Printf("Copied %d users from %s.\n", len(c.Users), from.From)
	}
	return nil
}

func fetch(from *conf.Sync) (*syncState, error) {
	req, err := http.NewRequest(http.MethodGet, from.From+"/v1/sync", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+from.Token)
	client := http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s: %s", from.From, resp.Status, bytes.TrimSpace(body[:min(len(body), 200)]))
	}
	var state syncState
	if err := json.Unmarshal(body, &state); err != nil {
		return nil, fmt.Errorf("%s: %w", from.From, err)
	}
	return &state, nil
}

// replace writes a file if its content differs.
func replace(path string, data []byte) (changed bool, err error) {
	old, err := os.ReadFile(path)
	if err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	return true, conf.WriteFile(path, data)
}
