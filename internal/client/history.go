package client

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
)

const historyFile = "history.json"

// history remembers when the profiles were connected last. It is a file next
// to the directory with the profiles, so that it survives a restart.
type history struct {
	mu    sync.Mutex
	path  string
	times map[string]connectionTimes
}

// connectionTimes are in seconds since 1970, 0 if unknown.
type connectionTimes struct {
	Connected    int64 `json:"connected,omitempty"`
	Disconnected int64 `json:"disconnected,omitempty"`
}

func loadHistory(path string) *history {
	h := &history{path: path, times: map[string]connectionTimes{}}
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &h.times)
	}
	if err != nil && !os.IsNotExist(err) {
		log.Printf("%s: %v", historyFile, err)
	}
	if h.times == nil {
		h.times = map[string]connectionTimes{}
	}
	for name, t := range h.times {
		if t.Disconnected < t.Connected { // the service was killed, so nobody knows
			t.Disconnected = 0
			h.times[name] = t
		}
	}
	return h
}

func (m *Manager) historyPath() string { return filepath.Join(filepath.Dir(m.dir), historyFile) }

func (h *history) of(name string) connectionTimes {
	if h == nil {
		return connectionTimes{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.times[name]
}

func (h *history) change(f func(map[string]connectionTimes)) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	f(h.times)
	data, err := json.Marshal(h.times)
	if err == nil {
		err = conf.WriteFile(h.path, data)
	}
	if err != nil {
		log.Printf("%s: %v", historyFile, err)
	}
}

func (h *history) connected(name string) {
	h.change(func(times map[string]connectionTimes) {
		t := times[name]
		t.Connected = time.Now().Unix()
		times[name] = t
	})
}

func (h *history) disconnected(name string) {
	h.change(func(times map[string]connectionTimes) {
		t := times[name]
		t.Disconnected = time.Now().Unix()
		times[name] = t
	})
}

func (h *history) rename(old, name string) {
	h.change(func(times map[string]connectionTimes) {
		if t, ok := times[old]; ok {
			times[name] = t
			delete(times, old)
		}
	})
}

func (h *history) remove(name string) {
	h.change(func(times map[string]connectionTimes) { delete(times, name) })
}
