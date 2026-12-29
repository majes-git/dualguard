package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/majes-git/dualguard/internal/wg"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	wgconf "golang.zx2c4.com/wireguard/windows/conf"
	"golang.zx2c4.com/wireguard/windows/driver"
	wgtunnel "golang.zx2c4.com/wireguard/windows/tunnel"
)

const (
	tunnelName        = "dualguard"
	plannedDevice     = tunnelName
	tunnelServiceName = "WireGuardTunnel$" + tunnelName // expected by package tunnel
	serviceTimeout    = 40 * time.Second
	localNetworkFile  = "local-network" // exists while the local network is allowed
	pathFile          = "path.json"     // for the tunnel service, exists if it may use TLS
)

// DataDir returns the directory for profiles, logs and the tunnel
// configuration. Only the system and administrators have access.
func DataDir() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "dualguard")
	dir16, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	sd, err := windows.SecurityDescriptorFromString("O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return "", err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	err = windows.CreateDirectory(dir16, sa)
	if err == windows.ERROR_ALREADY_EXISTS {
		// Users may create directories in ProgramData, so take it over.
		owner, _, err := sd.Owner()
		if err != nil {
			return "", err
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			return "", err
		}
		const what = windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
		return dir, windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, what, owner, nil, dacl, nil)
	}
	return dir, err
}

// RunTunnelService runs the tunnel in its own service process. This is the
// code of the official WireGuard client for Windows: it sets up addresses,
// routes and DNS, and blocks traffic outside of a full tunnel.
func RunTunnelService(configPath string) error {
	wgconf.PresetRootDirectory(filepath.Dir(configPath))
	wgtunnel.UseFixedGUIDInsteadOfDeterministic = true
	dir := filepath.Dir(configPath)
	go watchLocalNetwork(filepath.Join(dir, localNetworkFile))
	// The filters of the tunnel only let this process reach the server.
	if data, err := os.ReadFile(filepath.Join(dir, pathFile)); err == nil {
		var w struct {
			Path path
			Peer wgtypes.Key
		}
		if err := json.Unmarshal(data, &w); err != nil {
			return err
		}
		way, endpoint := w.Path.start(context.Background())
		if endpoint != w.Path.Endpoint {
			c, err := wgconf.LoadFromPath(configPath)
			if err != nil {
				return err
			}
			c.Peers[0].Endpoint = wgconf.Endpoint{Host: endpoint.Addr().String(), Port: endpoint.Port()}
			if err := os.WriteFile(configPath, []byte(c.ToWgQuick()), 0o600); err != nil {
				return err
			}
		}
		go way.run(context.Background(), windowsPath{&windowsTunnel{peer: w.Peer}})
	}
	return wgtunnel.Run(configPath)
}

type windowsTunnel struct {
	configPath string
	peer       wgtypes.Key // the only one of a Session
	stopMetric context.CancelFunc
}

func cleanUp() {
	if err := removeTunnelService(); err != nil {
		log.Printf("removing the old tunnel: %v", err)
	}
	if dir, err := DataDir(); err == nil {
		os.Remove(filepath.Join(dir, tunnelName+".conf"))
		os.Remove(filepath.Join(dir, pathFile))
	}
}

func newTunnel(c *tunnelConfig) (_ tunnel, err error) {
	dir, err := DataDir()
	if err != nil {
		return nil, err
	}
	t := &windowsTunnel{configPath: filepath.Join(dir, tunnelName+".conf"), peer: c.Peers[0].PublicKey}
	config := &wgconf.Config{
		Name: tunnelName,
		Interface: wgconf.Interface{
			PrivateKey: wgconf.Key(c.PrivateKey), ListenPort: c.ListenPort, Addresses: c.Addresses,
			MTU: uint16(c.MTU), DNS: c.DNS, DNSSearch: c.SearchDomains,
		},
	}
	for _, p := range c.Peers {
		peer := wgconf.Peer{
			PublicKey: wgconf.Key(p.PublicKey), PresharedKey: wgconf.Key(p.PresharedKey), AllowedIPs: c.routesOf(p),
			PersistentKeepalive: uint16(p.Keepalive / time.Second),
		}
		if p.Endpoint.IsValid() {
			peer.Endpoint = wgconf.Endpoint{Host: p.Endpoint.Addr().String(), Port: p.Endpoint.Port()}
		}
		config.Peers = append(config.Peers, peer)
	}
	if err := os.WriteFile(t.configPath, []byte(config.ToWgQuick()), 0o600); err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			t.Close()
		}
	}()
	if err := removeTunnelService(); err != nil {
		return nil, err
	}
	if err := t.allowLocalNetwork(c.LocalNetwork); err != nil {
		return nil, err
	}
	if c.Path != nil {
		data, err := json.Marshal(map[string]any{"Path": c.Path, "Peer": t.peer})
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, pathFile), data, 0o600); err != nil {
			return nil, err
		}
	}
	if err := startTunnelService(t.configPath); err != nil {
		return nil, err
	}
	if c.Metric != 0 {
		var ctx context.Context
		ctx, t.stopMetric = context.WithCancel(context.Background())
		go keepMetric(ctx, uint32(c.Metric))
	}
	return t, nil
}

// allowLocalNetwork tells the tunnel service, see watchLocalNetwork.
func (t *windowsTunnel) allowLocalNetwork(allow bool) error {
	file := filepath.Join(filepath.Dir(t.configPath), localNetworkFile)
	if allow {
		return os.WriteFile(file, nil, 0o600)
	}
	if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func startTunnelService(configPath string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	service, err := m.CreateService(tunnelServiceName, exe, mgr.Config{
		ServiceType:  windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:    mgr.StartManual, // a session does not survive a reboot
		ErrorControl: mgr.ErrorNormal,
		Dependencies: []string{"Nsi", "TcpIp"},
		DisplayName:  "DualGuard Tunnel",
		SidType:      windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, "tunnel-service", configPath)
	if err != nil {
		return err
	}
	defer service.Close()
	if err := service.Start(); err != nil {
		return err
	}
	for deadline := time.Now().Add(serviceTimeout); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		status, err := service.Query()
		if err != nil {
			return err
		}
		switch status.State {
		case svc.Running:
			return nil
		case svc.Stopped:
			return fmt.Errorf("the tunnel service stopped with error %d/%d, see log.bin", status.Win32ExitCode, status.ServiceSpecificExitCode)
		}
	}
	return errors.New("the tunnel service did not start in time")
}

func removeTunnelService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	service, err := m.OpenService(tunnelServiceName)
	if err == windows.ERROR_SERVICE_DOES_NOT_EXIST {
		return nil
	} else if err != nil {
		return err
	}
	deadline := time.Now().Add(serviceTimeout)
	service.Control(svc.Stop)
	for time.Now().Before(deadline) {
		if status, err := service.Query(); err != nil || status.State == svc.Stopped {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	err = service.Delete()
	service.Close()
	if err != nil && err != windows.ERROR_SERVICE_MARKED_FOR_DELETE {
		return err
	}
	for time.Now().Before(deadline) {
		if service, err = m.OpenService(tunnelServiceName); err == windows.ERROR_SERVICE_DOES_NOT_EXIST {
			return nil
		} else if err == nil {
			service.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("the old tunnel service does not stop")
}

func (t *windowsTunnel) Stats() (wg.Stats, error) {
	adapter, err := driver.OpenAdapter(tunnelName)
	if err != nil {
		return wg.Stats{}, fmt.Errorf("the tunnel is gone: %w", err)
	}
	defer adapter.Close()
	c, err := adapter.Configuration()
	if err != nil {
		return wg.Stats{}, err
	}
	if c.PeerCount == 0 {
		return wg.Stats{}, errors.New("the tunnel has lost its peer")
	}
	peers := map[wgtypes.Key]wg.Stats{}
	p := c.FirstPeer()
	for i := uint32(0); i < c.PeerCount; i, p = i+1, p.NextPeer() {
		s := wg.Stats{Endpoint: p.Endpoint.AddrPort(), Rx: p.RxBytes, Tx: p.TxBytes}
		if p.LastHandshake != 0 { // 100 ns since 1601
			s.LastHandshake = time.Unix(0, int64(p.LastHandshake-116444736000000000)*100)
		}
		peers[wgtypes.Key(p.PublicKey)] = s
	}
	return total(peers), nil
}

func (t *windowsTunnel) SetPresharedKey(psk wgtypes.Key) error {
	return updatePeer(&driver.Peer{Flags: driver.PeerHasPresharedKey, PublicKey: t.peer, PresharedKey: psk})
}

func (t *windowsTunnel) SetKeepalive(peer wgtypes.Key, interval time.Duration) error {
	return updatePeer(&driver.Peer{
		Flags: driver.PeerHasPersistentKeepalive, PublicKey: peer, PersistentKeepalive: uint16(interval / time.Second),
	})
}

// updatePeer changes the values of an existing peer that the flags name.
func updatePeer(p *driver.Peer) error {
	adapter, err := driver.OpenAdapter(tunnelName)
	if err != nil {
		return err
	}
	defer adapter.Close()
	p.Flags |= driver.PeerHasPublicKey | driver.PeerUpdateOnly
	var b driver.ConfigBuilder
	b.AppendInterface(&driver.Interface{PeerCount: 1})
	b.AppendPeer(p)
	return adapter.SetConfiguration(b.Interface())
}

// windowsPath is the tunnel inside of its own service.
type windowsPath struct{ *windowsTunnel }

func (t windowsPath) setEndpoint(e netip.AddrPort) error {
	p := &driver.Peer{Flags: driver.PeerHasEndpoint, PublicKey: t.peer}
	if err := p.Endpoint.SetAddrPort(e); err != nil {
		return err
	}
	if err := updatePeer(p); err != nil {
		return err
	}
	if err := t.SetKeepalive(t.peer, 0); err != nil {
		return err
	}
	return t.SetKeepalive(t.peer, keepalive) // sends the first one
}

func (t *windowsTunnel) Name() string { return tunnelName }

func (t *windowsTunnel) Close() error {
	if t.stopMetric != nil {
		t.stopMetric()
	}
	err := removeTunnelService()
	os.Remove(t.configPath)
	os.Remove(filepath.Join(filepath.Dir(t.configPath), pathFile))
	return err
}
