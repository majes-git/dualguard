package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/passkey"
	"github.com/majes-git/dualguard/internal/server"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// link connects the two servers of a pair. Both serve the users, and each has
// the configuration, the passkeys and the sessions of both.
//
// One of them, the leader, exchanges everything with the other one: after each
// change and every few seconds. It merges three versions, its own, the other
// one and the base, which is the result of the last exchange. The base is
// always older than both, because the other server stores the result first.
type link struct {
	peer   *conf.Peer
	leader bool
	tls    *tls.Config // for both directions
	client *http.Client
	wake   chan struct{}
	// The running server has to start again, because it has got other keys.
	restart chan struct{}

	exchanging sync.Mutex
	up         atomic.Bool
	seen       atomic.Int64           // time of the last message from the leader
	reported   atomic.Pointer[string] // the last error
	running    atomic.Pointer[running]
	traffic    atomic.Pointer[[]server.PeerStats] // of the other server, before this one runs
}

// running is what exists after the server has started.
type running struct {
	daemon     *daemon
	server     *server.Server
	passkeys   *passkey.Service // may be nil
	biometrics *biometric.Service
}

const (
	exchangeInterval = 5 * time.Second
	peerTimeout      = 3 * time.Second
	aloneAfter       = 30 * time.Second // without an answer at the first start
)

// pairFiles is what both servers have on disk.
type pairFiles struct {
	Config     string                     `json:"config"` // empty before the first start
	Passkeys   map[string]json.RawMessage `json:"passkeys"`
	Biometrics map[string]json.RawMessage `json:"biometric_keys"` // nil from a server that does not know them
}

type exchange struct {
	Base     *pairFiles             `json:"base,omitempty"` // only in the request
	Files    pairFiles              `json:"files"`
	Sessions []server.SharedSession `json:"sessions"`
	Stats    []server.PeerStats     `json:"stats"`
}

var errDifferentKey = errors.New("the certificate of the other server has a different key, but both need the same")

type redeemRequest struct {
	User  wgtypes.Key
	Proof []byte
}

func basePath() string { return filepath.Join(stateDir, "pair.json") }

// alonePath is a file that exists while this server has keys that it has made
// without the other one. What the other one remembers as the base then does not
// belong to this configuration.
func alonePath() string { return filepath.Join(stateDir, "alone") }

// waitingPath has the process ID of a server that waits for the other one.
func waitingPath() string { return filepath.Join(runtimeDir, "waiting") }

// startLink returns nil without a [Peer] section in local.conf.
func startLink() (*link, error) {
	local, err := os.ReadFile(localPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	peer, err := conf.ParsePeer(local)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", localPath(), err)
	}
	if peer == nil {
		return nil, nil
	}
	l := &link{peer: peer, leader: peer.Listen.Compare(peer.Address) < 0, wake: make(chan struct{}, 1), restart: make(chan struct{}, 1)}
	files := &certificateFiles{certificate: peer.TLS[0], key: peer.TLS[1]}
	if _, err := files.get(nil); err != nil {
		return nil, err
	}
	l.tls = &tls.Config{
		MinVersion: tls.VersionTLS13, GetCertificate: files.get, ClientAuth: tls.RequireAnyClientCert,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return files.get(nil) },
		// The names do not matter, because only the other server has the key.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			own, err := files.get(nil)
			if err != nil {
				return err
			}
			if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].RawSubjectPublicKeyInfo, own.Leaf.RawSubjectPublicKeyInfo) {
				return errDifferentKey
			}
			return nil
		},
	}
	l.client = &http.Client{Timeout: peerTimeout, Transport: &http.Transport{
		TLSClientConfig: l.tls, IdleConnTimeout: time.Minute, ForceAttemptHTTP2: false,
		DialContext: func(ctx context.Context, network, address string) (c net.Conn, err error) {
			dialer := net.Dialer{Timeout: 2 * time.Second}
			nsErr := inHostNetwork(func() { c, err = dialer.DialContext(ctx, network, address) })
			return c, errors.Join(nsErr, err)
		},
	}}
	go l.listen()
	return l, nil
}

// inHostNetwork runs f in the network namespace of the computer. The VPN can be
// in another one, but the servers reach each other there.
func inHostNetwork(f func()) error {
	runtime.LockOSThread()
	own, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		return err
	}
	defer own.Close()
	host, err := os.Open(env("DUALGUARD_HOST_NETWORK", "/proc/1/ns/net"))
	if err != nil {
		return err
	}
	defer host.Close()
	if err := unix.Setns(int(host.Fd()), unix.CLONE_NEWNET); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("network namespace of the computer: %w", err)
	}
	f()
	if err := unix.Setns(int(own.Fd()), unix.CLONE_NEWNET); err != nil {
		return err // Go ends the locked thread together with this goroutine
	}
	runtime.UnlockOSThread()
	return nil
}

// listen waits for the address, which can appear later than this server.
func (l *link) listen() {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/exchange", func(w http.ResponseWriter, r *http.Request) {
		var req exchange
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, apiError(err.Error()))
			return
		}
		answer, err := l.receive(&req)
		if err != nil {
			l.report(err)
			writeJSON(w, http.StatusConflict, apiError(err.Error()))
			return
		}
		l.report(nil)
		writeJSON(w, http.StatusOK, answer)
	})
	// The follower has a change.
	mux.HandleFunc("POST /v1/notify", func(w http.ResponseWriter, r *http.Request) {
		if !l.leader {
			writeJSON(w, http.StatusConflict, apiError("both servers have the same role"))
			return
		}
		if err := l.exchange(); err != nil {
			writeJSON(w, http.StatusConflict, apiError(err.Error()))
			return
		}
		writeJSON(w, http.StatusOK, struct{}{})
	})
	mux.HandleFunc("POST /v1/redeem", func(w http.ResponseWriter, r *http.Request) {
		var req redeemRequest
		run := l.running.Load()
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req) != nil || run == nil || run.passkeys == nil ||
			!run.passkeys.RedeemLocal(req.User, req.Proof) {
			writeJSON(w, http.StatusForbidden, apiError("invalid proof"))
			return
		}
		writeJSON(w, http.StatusOK, struct{}{})
	})
	mux.HandleFunc("/passkey/", func(w http.ResponseWriter, r *http.Request) {
		if run := l.running.Load(); run != nil && run.passkeys != nil {
			http.StripPrefix("/passkey", run.passkeys.LocalHandler()).ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
	web := &http.Server{
		Handler: mux, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 2 * time.Minute, ErrorLog: log.New(peerLog{l}, "", 0),
	}
	for {
		var listener net.Listener
		var err error
		if nsErr := inHostNetwork(func() { listener, err = net.Listen("tcp", l.peer.Listen.String()) }); nsErr != nil {
			err = nsErr
		}
		if err == nil {
			err = web.Serve(tls.NewListener(listener, l.tls))
		}
		l.report(err)
		time.Sleep(exchangeInterval)
	}
}

// peerLog shows why a connection of the other server fails.
type peerLog struct{ *link }

func (p peerLog) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte(errDifferentKey.Error())) {
		p.report(errDifferentKey)
	}
	return len(b), nil
}

// report logs an error only once.
func (l *link) report(err error) {
	text := ""
	if err != nil {
		text = err.Error()
	}
	if old := l.reported.Swap(&text); text != "" && (old == nil || *old != text) {
		log.Printf("other server: %s", text)
	}
}

func (l *link) state() *peerState {
	s := &peerState{Address: l.peer.Address.String(), Up: l.up.Load()}
	if text := l.reported.Load(); text != nil {
		s.Error = *text
	}
	return s
}

func (l *link) setUp(up bool) {
	if old := l.up.Swap(up); up && !old {
		log.Printf("other server: connected to %s", l.peer.Address)
	} else if old && !up {
		log.Print("other server: connection lost, this one goes on alone")
	}
}

func (l *link) post(path string, body io.Reader) (*http.Response, error) {
	return l.client.Post("https://"+l.peer.Address.String()+path, "application/json", body)
}

// call sends a request and decodes the answer.
func (l *link) call(path string, request, answer any) error {
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	resp, err := l.post(path, bytes.NewReader(data))
	if err != nil {
		l.setUp(false)
		var wrapped interface{ Unwrap() error }
		if errors.As(err, &wrapped) { // without the address and the path
			err = wrapped.Unwrap()
		}
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		l.setUp(false)
		return err
	}
	l.setUp(true)
	if resp.StatusCode != http.StatusOK {
		var problem struct{ Error string }
		json.Unmarshal(body, &problem)
		return errors.New(problem.Error)
	}
	return json.Unmarshal(body, answer)
}

// Forward and Redeem implement passkey.Peer.

func (l *link) Forward(w http.ResponseWriter, r *http.Request) {
	resp, err := l.post("/passkey"+r.URL.EscapedPath(), http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, apiError("expired"))
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, io.LimitReader(resp.Body, 1<<20))
}

func (l *link) Redeem(user wgtypes.Key, proof []byte) bool {
	return l.call("/v1/redeem", redeemRequest{user, proof}, &struct{}{}) == nil
}

// notice reports a change without waiting.
func (l *link) notice() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// run keeps the servers in step.
func (l *link) run() {
	tick := time.NewTicker(exchangeInterval)
	for {
		select {
		case <-tick.C:
			if !l.leader && l.up.Load() && time.Since(time.Unix(l.seen.Load(), 0)) < 3*exchangeInterval {
				continue // the leader asks
			}
		case <-l.wake:
		}
		l.sync()
	}
}

// sync makes sure that the other server has the current state.
func (l *link) sync() {
	var err error
	if l.leader {
		err = l.exchange()
	} else {
		err = l.call("/v1/notify", struct{}{}, &struct{}{})
	}
	l.report(err)
}

// changed waits until the other server has a change of the users, unless it is
// gone anyway.
func (l *link) changed() {
	if l.up.Load() {
		l.sync()
	} else {
		l.notice()
	}
}

// exchange is only for the leader.
func (l *link) exchange() error {
	l.exchanging.Lock()
	defer l.exchanging.Unlock()
	var base *pairFiles
	if data, err := os.ReadFile(basePath()); err == nil {
		if err := json.Unmarshal(data, &base); err != nil {
			return err
		}
	}
	mine, err := readFiles()
	if err != nil {
		return err
	}
	if mine.Config == "" {
		base = nil
	}
	request := exchange{Base: base, Files: *mine}
	if run := l.running.Load(); run != nil {
		if request.Sessions, request.Stats, err = run.server.Shared(); err != nil {
			return err
		}
	}
	var answer exchange
	if err := l.call("/v1/exchange", request, &answer); err != nil {
		return err
	}
	if answer.Files.Config == "" {
		return nil
	}
	if _, err := l.apply(mine, &answer, base == nil); err != nil {
		return err
	}
	data, err := json.Marshal(answer.Files)
	if err != nil {
		return err
	}
	_, err = replace(basePath(), data)
	return err
}

// receive merges the state of the leader and returns the result.
func (l *link) receive(req *exchange) (*exchange, error) {
	if l.leader {
		return nil, errors.New("both servers have the same role")
	}
	files, err := l.apply(req.Base, req, false)
	if err != nil {
		return nil, err
	}
	l.setUp(true)
	l.seen.Store(time.Now().Unix())
	answer := &exchange{Files: *files}
	if run := l.running.Load(); run != nil {
		answer.Sessions, answer.Stats, err = run.server.Shared()
	}
	return answer, err
}

func readFiles() (*pairFiles, error) {
	files := &pairFiles{}
	data, err := os.ReadFile(configPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	files.Config = string(data)
	if files.Passkeys, err = readMap(passkeysPath()); err != nil {
		return nil, err
	}
	files.Biometrics, err = readMap(biometricsPath())
	return files, err
}

func readMap(path string) (map[string]json.RawMessage, error) {
	values := map[string]json.RawMessage{}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return values, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &values)
	}
	return values, compactAll(values, err)
}

// compactAll removes the indentation of the file, so that values are comparable.
func compactAll(values map[string]json.RawMessage, err error) error {
	for id, value := range values {
		var b bytes.Buffer
		err = errors.Join(err, json.Compact(&b, value))
		values[id] = b.Bytes()
	}
	return err
}

// apply merges what the other server has changed since base. In the first exchange,
// this server can get the keys of the other one.
func (l *link) apply(base *pairFiles, other *exchange, first bool) (*pairFiles, error) {
	if base == nil {
		base = &pairFiles{}
	}
	alone := exists(alonePath())
	if alone && !l.leader { // the leader has no base then
		base = &pairFiles{}
	}
	first = first || base.Config == ""
	files, changed, err := l.applyFiles(base, &other.Files)
	if err != nil {
		return nil, err
	}
	if run := l.running.Load(); run != nil {
		if first && changed && l.otherKeys(run.daemon.config.Load()) {
			return files, nil
		}
		if changed {
			if err := run.daemon.apply(); err != nil {
				return nil, err
			}
		}
		// After the users, because each session needs one.
		run.server.Merge(other.Sessions, other.Stats)
	} else {
		l.traffic.Store(&other.Stats)
	}
	return files, nil
}

// otherKeys reports whether the configuration has other keys than the running
// server c, and starts the server again in this case. Nobody can have a session
// with the old keys, because only a server without users takes over others.
func (l *link) otherKeys(c *conf.Server) bool {
	next, err := load()
	if err != nil || next.PrivateKey == c.PrivateKey && next.TunnelKey == c.TunnelKey {
		return false
	}
	select {
	case l.restart <- struct{}{}:
	default:
	}
	return true
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (l *link) applyFiles(base, other *pairFiles) (files *pairFiles, changed bool, err error) {
	unlock, err := lockConfig()
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	files, err = readFiles()
	if err != nil {
		return nil, false, err
	}
	if files.Config == "" {
		base = &pairFiles{} // nobody has removed passkeys or biometric keys, everything is new here
	}
	merged, err := conf.Merge([]byte(base.Config), []byte(files.Config), []byte(other.Config))
	if err != nil {
		return nil, false, err
	}
	if changed = string(merged) != files.Config; changed {
		if _, err := parse(merged); err != nil {
			return nil, false, fmt.Errorf("the changes of both servers do not fit together: %w", err)
		}
		if err := conf.WriteFile(configPath, merged); err != nil {
			return nil, false, err
		}
		files.Config = string(merged)
	}
	mergePasskeys := func(mine map[string]json.RawMessage) map[string]json.RawMessage {
		files.Passkeys = conf.MergeMaps(base.Passkeys, mine, other.Passkeys)
		return files.Passkeys
	}
	mergeBiometrics := func(mine map[string]json.RawMessage) map[string]json.RawMessage {
		files.Biometrics = mine
		if other.Biometrics != nil {
			files.Biometrics = conf.MergeMaps(base.Biometrics, mine, other.Biometrics)
		}
		return files.Biometrics
	}
	run := l.running.Load()
	if run != nil && run.passkeys != nil {
		err = run.passkeys.Update(mergePasskeys)
	} else {
		err = writeMap(passkeysPath(), mergePasskeys(files.Passkeys))
	}
	if err != nil {
		return nil, false, err
	}
	if run != nil {
		err = run.biometrics.Update(mergeBiometrics)
	} else {
		err = writeMap(biometricsPath(), mergeBiometrics(files.Biometrics))
	}
	if err == nil {
		os.Remove(alonePath()) // from now on, the base fits
	}
	return files, changed, err
}

func writeMap(path string, values map[string]json.RawMessage) error {
	if len(values) == 0 {
		return nil
	}
	data, err := json.MarshalIndent(values, "", "  ")
	if err == nil {
		_, err = replace(path, data)
	}
	return err
}

// create makes new keys. alone means that the other server does not know about it.
func (l *link) create(alone bool) error {
	if l.peer.Endpoint == "" {
		return errors.New("Endpoint is missing in the local settings")
	}
	unlock, err := lockConfig() // the other server can appear at this moment
	if err != nil {
		return err
	}
	defer unlock()
	if exists(configPath) {
		return nil
	}
	if alone {
		if err := os.Remove(basePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, err := replace(alonePath(), nil); err != nil {
			return err
		}
	}
	return initialize([]string{"--endpoint", l.peer.Endpoint})
}

// prepare makes sure that there is a configuration before the server starts,
// and that both have the same one.
func (l *link) prepare() error {
	answered := time.Now()
	for first := true; !exists(configPath); first = false {
		err := error(nil)
		if l.leader {
			// Without an answer, the other server may have keys that the
			// profiles of the users need.
			if err = l.exchange(); err == nil && !exists(configPath) {
				if err := l.create(false); err != nil {
					return err
				}
				break
			}
		} else {
			err = l.call("/v1/notify", struct{}{}, &struct{}{})
		}
		l.report(err)
		if exists(configPath) {
			break
		}
		if first {
			log.Printf("waiting for the other server for up to %.0f seconds, because there is no configuration here yet", aloneAfter.Seconds())
			if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(waitingPath(), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
				return err
			}
			defer os.Remove(waitingPath())
		}
		// A server that answers will send its configuration, or needs the right
		// certificate. Clients are better off with that one.
		if l.up.Load() || errors.Is(err, errDifferentKey) {
			answered = time.Now()
		} else if time.Since(answered) >= aloneAfter {
			log.Print("the other server does not answer, so this one starts alone with new keys")
			if err := l.create(true); err != nil {
				return err
			}
			break
		}
		time.Sleep(time.Second)
	}
	// Clients continue with the other server, so both need the same key.
	if err := changeConfig(func(data []byte) ([]byte, error) {
		c, err := parse(data)
		if err != nil || c.TunnelKey != (wgtypes.Key{}) {
			return data, err
		}
		key := server.SavedKey(sessionsPath())
		if key == (wgtypes.Key{}) {
			if key, err = wgtypes.GeneratePrivateKey(); err != nil {
				return nil, err
			}
		}
		return conf.SetServerKey(data, "TunnelKey", key.String())
	}); err != nil {
		return err
	}
	l.sync()
	if traffic := l.traffic.Load(); traffic != nil {
		return server.ForgetMoved(sessionsPath(), *traffic)
	}
	return nil
}
