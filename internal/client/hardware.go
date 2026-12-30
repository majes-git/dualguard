package client

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/hwkey"
	"github.com/majes-git/dualguard/internal/ipc"
	"github.com/majes-git/dualguard/internal/proto"
)

const (
	hardwareFile     = "hardware.json"
	hardwareInterval = 2 * time.Second
	hardwareRetry    = 5 * time.Second
	hardwareMaxRetry = time.Minute
	// A login that the server refuses, or without the key, needs somebody to change
	// something. It is still tried, because that may happen at the server.
	hardwareRefusedRetry = 5 * time.Minute

	errNoHardwareKey = "no_hardware_key" // in place of proto.ErrNoBiometric
)

// hardware logs in without a person, with a key from package hwkey.
type hardware struct {
	mu       sync.Mutex
	path     string
	settings hardwareSettings
	paused   bool // the user has disconnected
	retryAt  time.Time
	delay    time.Duration
	cancel   context.CancelFunc // of the login that is under way, may be nil
	job      *ipc.HardwareJob   // the last one, may be nil
}

// hardwareSettings are the content of hardwareFile.
type hardwareSettings struct {
	Profile string `json:"profile,omitempty"` // stays connected
	Key     string `json:"key,omitempty"`     // hwkey.Device.ID, empty for the first one
	// Keys are those that the server knows for a profile, as far as this computer has
	// noticed. They are only for display.
	Keys map[string][]string `json:"keys,omitempty"`
}

func loadHardware(path string) *hardware {
	h := &hardware{path: path}
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &h.settings)
	}
	if err != nil && !os.IsNotExist(err) {
		log.Printf("%s: %v", hardwareFile, err)
	}
	if s := &h.settings; s.Keys == nil && s.Profile != "" && s.Key != "" { // from before 1.4.6
		s.Keys = map[string][]string{s.Profile: {s.Key}}
	}
	return h
}

func (m *Manager) hardwarePath() string { return filepath.Join(filepath.Dir(m.dir), hardwareFile) }

// keep stores which profile stays connected with which key, and starts again at once.
func (h *hardware) keep(profile, key string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.settings
	s.Profile, s.Key = profile, key
	err := h.store(s)
	if err == nil {
		h.paused, h.retryAt, h.delay = false, time.Time{}, 0
	}
	return err
}

// store is for callers that hold h.mu.
func (h *hardware) store(s hardwareSettings) error {
	data, err := json.Marshal(s)
	if err == nil {
		err = conf.WriteFile(h.path, data)
	}
	if err == nil {
		h.settings = s
	}
	return err
}

// changeKeys changes a copy of hardwareSettings.Keys.
func (h *hardware) changeKeys(change func(map[string][]string)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.settings
	s.Keys = map[string][]string{}
	for name, keys := range h.settings.Keys {
		s.Keys[name] = slices.Clone(keys)
	}
	change(s.Keys)
	maps.DeleteFunc(s.Keys, func(_ string, keys []string) bool { return len(keys) == 0 })
	if maps.EqualFunc(s.Keys, h.settings.Keys, slices.Equal) {
		return
	}
	if err := h.store(s); err != nil {
		log.Printf("%s: %v", hardwareFile, err)
	}
}

// knows remembers whether the server knows the key for this profile.
func (h *hardware) knows(profile, key string, known bool) {
	h.changeKeys(func(keys map[string][]string) {
		if !known {
			keys[profile] = without(keys[profile], key)
		} else if !slices.Contains(keys[profile], key) {
			keys[profile] = append(keys[profile], key)
		}
	})
}

// replaced forgets a key that the hardware does not have any more.
func (h *hardware) replaced(key string) {
	h.changeKeys(func(keys map[string][]string) {
		for name := range keys {
			keys[name] = without(keys[name], key)
		}
	})
}

func without(keys []string, key string) []string {
	return slices.DeleteFunc(keys, func(k string) bool { return k == key })
}

// rename is also for profiles that are gone, then without a new name.
func (h *hardware) rename(old, name string) {
	if h == nil {
		return
	}
	h.changeKeys(func(keys map[string][]string) {
		if name != "" {
			keys[name] = keys[old]
		}
		delete(keys, old)
	})
	h.mu.Lock()
	s := h.settings
	h.mu.Unlock()
	if s.Profile != old {
		return
	}
	if err := h.keep(name, s.Key); err != nil {
		log.Printf("%s: %v", hardwareFile, err)
	}
}

// yield stops a login that is under way, because the user wants something else. With
// pause, the profile stays disconnected until the user connects.
func (h *hardware) yield(pause bool) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.paused = pause
	if h.cancel != nil {
		h.cancel()
	}
}

// lock is for an operation that the user starts. It waits only for a login that has
// started by itself.
func (m *Manager) lock() bool {
	if m.op.TryLock() {
		return true
	}
	h := m.hardware
	if h == nil {
		return false
	}
	h.mu.Lock()
	busy := h.cancel != nil
	h.mu.Unlock()
	if !busy {
		return false
	}
	h.yield(false)
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if m.op.TryLock() {
			return true
		}
	}
	return false
}

// wanted returns the settings if it is time for a login.
func (h *hardware) wanted(now time.Time) (hardwareSettings, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.settings, h.settings.Profile != "" && !h.paused && !now.Before(h.retryAt)
}

func (h *hardware) failed(now time.Time, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.delay = min(max(2*h.delay, hardwareRetry), hardwareMaxRetry)
	var refused *ServerError
	if errors.As(err, &refused) && refused.Code != proto.ErrServerFault {
		h.delay = hardwareRefusedRetry
	}
	h.retryAt = now.Add(h.delay)
}

func (h *hardware) worked() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.retryAt, h.delay = time.Time{}, 0
}

// runHardware keeps the profile connected.
func (m *Manager) runHardware(ctx context.Context) {
	tick := time.NewTicker(hardwareInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			m.connectHardware(ctx)
		}
	}
}

func (m *Manager) connectHardware(ctx context.Context) {
	h := m.hardware
	s, due := h.wanted(time.Now())
	if !due || !m.op.TryLock() {
		return
	}
	defer m.op.Unlock()
	m.mu.Lock()
	state := m.state
	m.mu.Unlock()
	if state != ipc.Disconnected && state != ipc.LoginRequired {
		return
	}
	err := m.loginWithHardware(ctx, s.Profile, s.Key)
	if err == nil {
		h.worked()
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	h.failed(time.Now(), err)
	m.steps(s.Profile).fail(err)
	m.set(func() { m.name, m.notice = s.Profile, toIPC(err) })
}

// loginWithHardware connects a profile. The caller holds m.op.
func (m *Manager) loginWithHardware(ctx context.Context, name, id string) error {
	p, err := m.load(name)
	if err != nil {
		return err
	}
	if p.WireGuard != nil {
		return errors.New("a WireGuard server knows no hardware keys, connect without one")
	}
	h := m.hardware
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	h.mu.Lock()
	h.cancel = cancel
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		h.cancel = nil
		h.mu.Unlock()
	}()
	// Before the old tunnel goes, because without the key nothing would replace it.
	key, err := hwkey.Find(id)
	if err != nil {
		return err
	}
	m.disconnect(true, newLogin)
	m.onDemand.connects(name, false)
	m.set(func() { m.state, m.name = ipc.Connecting, name })
	login, err := StartBiometricLogin(withSteps(ctx, m.steps(name)), p, key.Key)
	var signature []byte
	if err == nil {
		signature, err = key.Sign(login.Message)
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		m.set(func() { m.state = ipc.Disconnected })
	} else {
		err = m.establish(p, name, Credential{Biometric: login, Signature: signature, Hardware: key.Device.Name})
	}
	err = hardwareError(err)
	var refused *ServerError
	if err == nil {
		h.knows(name, key.Device.ID(), true)
	} else if errors.As(err, &refused) && refused.Code == errNoHardwareKey {
		h.knows(name, key.Device.ID(), false)
	}
	return err
}

// hardwareError replaces what the server says about unknown keys of any kind.
func hardwareError(err error) error {
	var refused *ServerError
	if errors.As(err, &refused) && refused.Code == proto.ErrNoBiometric && !refused.Forbidden {
		refused.Code = errNoHardwareKey
	}
	return err
}

// connectWithHardware is for a click of the user.
func (m *Manager) connectWithHardware(name, id string) error {
	if !m.lock() {
		return errBusy
	}
	defer m.op.Unlock()
	m.hardware.yield(false)
	return m.loginWithHardware(context.Background(), name, id)
}

// registerHardware adds the key to the user on the server and keeps the profile
// connected from now on.
func (m *Manager) registerHardware(req *ipc.Request) error {
	session, err := m.loggedIn()
	if err != nil {
		return err
	}
	key, err := hwkey.Find(req.Hardware)
	if err != nil {
		return err
	}
	register := &ipc.Request{KeyKind: biometric.HardwareKey, Key: key.Key, Code: req.Code, Device: req.Device}
	if register.Device == "" {
		register.Device, _ = os.Hostname()
	}
	register.Device += ", " + key.Device.Name
	if len(key.Attestation) >= 2 {
		register.Attestation, register.AttestationChain = key.Attestation[0], key.Attestation[1]
	}
	if err := m.registerBiometric(register); err != nil {
		return err
	}
	m.mu.Lock()
	name, same := m.name, m.session == session
	m.mu.Unlock()
	if !same {
		return errors.New("the connection has changed meanwhile")
	}
	m.steps(name).info("the hardware key %s can log in from now on", key.Device.Name)
	m.hardware.knows(name, key.Device.ID(), true)
	return m.hardware.keep(name, key.Device.ID())
}

// setHardware keeps a profile connected, or none.
func (m *Manager) setHardware(name, id string) error {
	if name != "" {
		p, err := m.load(name)
		if err != nil {
			return err
		}
		if p.WireGuard != nil {
			return errors.New("a WireGuard server knows no hardware keys, connect without one")
		}
	}
	m.hardware.yield(false)
	return m.hardware.keep(name, id)
}

// generateHardware makes a key in the background, because some hardware takes minutes.
func (m *Manager) generateHardware(req *ipc.Request) error {
	h := m.hardware
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.job != nil && h.job.Running {
		return errBusy
	}
	job := &ipc.HardwareJob{Hardware: req.Hardware, Running: true, Started: time.Now().Unix()}
	h.job = job
	options := hwkey.Options{Replace: req.Allow, ManagementKey: req.Key}
	go func() {
		key, err := hwkey.Generate(context.Background(), req.Hardware, options)
		if err == nil {
			h.replaced(key.Device.ID())
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		done := *job
		done.Running = false
		if err != nil {
			done.Error = toIPC(err)
			log.Printf("new hardware key: %v", err)
		} else {
			log.Printf("new hardware key in %s", key.Device.Name)
		}
		h.job = &done
	}()
	return nil
}

func (m *Manager) hardwareStatus(language string) *ipc.Hardware {
	h := m.hardware
	h.mu.Lock()
	s := &ipc.Hardware{Profile: h.settings.Profile, Key: h.settings.Key, Keys: h.settings.Keys, Paused: h.paused}
	if h.job != nil {
		job := *h.job
		job.Error = translate(language, job.Error)
		s.Job = &job
	}
	h.mu.Unlock()
	if s.Job != nil && s.Job.Running {
		return s // the device is busy
	}
	for _, d := range hwkey.List() {
		s.Devices = append(s.Devices, ipc.HardwareDevice{
			ID: d.ID(), Kind: d.Kind, Name: d.Name, Serial: d.Serial, Ready: d.Ready,
			Error: translateText(language, d.Error), Warning: translateText(language, d.Warning),
		})
	}
	return s
}

func translateText(language, text string) string {
	if text == "" {
		return ""
	}
	return translate(language, &ipc.Error{Message: text}).Message
}

var errBusy = errors.New("another operation is in progress")
