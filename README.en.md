# DualGuard

[Deutsch](README.md) | **English**

WireGuard VPN with two-factor login (TOTP) and post-quantum keys.

| Part | Platform | Used through |
| --- | --- | --- |
| `dualguard-server` | Linux | Command line, optionally also in the browser |
| `dualguard` | Linux | Command line |
| DualGuard | Windows 10/11 | Taskbar icon and window, plus `dualguard.exe` |
| DualGuard | macOS 12 or later | Menu bar icon and window, plus `dualguard` |

The apps follow the language of the system, German or English.

All packages are under [Releases](https://github.com/majes-git/dualguard/releases/latest).

## How it works

The WireGuard protocol stays unchanged. Only ordinary WireGuard packets are visible on the wire.

1. **Login tunnel** (UDP 51821): It uses the private key and the pre-shared key from the profile. It ends inside the server process, not at a network interface. Someone who only has the profile can therefore reach nothing but the login.
2. **Login:** The client sends the TOTP code, a new WireGuard key and a new ML-KEM-1024 key. If the code is correct, the server admits the client for this session.
3. **Data tunnel** (UDP 51820): Both sides derive the pre-shared key of this tunnel from ML-KEM. The tunnel is thus protected by both X25519 and ML-KEM-1024. Every ten minutes they negotiate a new key.

The server uses WireGuard in the Linux kernel if available, otherwise wireguard-go. Windows uses the official WireGuardNT driver and the tunnel code of the official client, macOS uses wireguard-go.

**Post-quantum cryptography:** There is no specification for WireGuard v2 yet (as of December 2026). Until then, the pre-shared key is the intended place for a post-quantum key, and that is exactly where DualGuard puts it. The protocol carries a version number so that it can change later.

## Setting up the server

```sh
sudo apt install ./dualguard-server_*_amd64.deb
sudo dualguard-server init --endpoint vpn.example.com --routes "0.0.0.0/0, ::/0" --dns 10.99.0.1
sudo nano /etc/dualguard/server.conf        # PostUp and PostDown, see below
sudo systemctl restart dualguard-server
sudo dualguard-server user add max --address auto  # writes max.dgconf and shows the QR code
```

On RHEL, AlmaLinux and Rocky Linux, the first step is `sudo dnf install ./dualguard-server-*.x86_64.rpm`. The rpm packages do not start the service on their own, so run `sudo systemctl enable --now dualguard-server` after `init`. The same applies to the client with `dualguard`. The server package requires the `wireguard` kernel module. The standard kernel of EL9 includes it. On Session Smart Routers, the package `kmod-wireguard` provides it.

The firewall must allow UDP 51820 and 51821, and TCP 51821 on the interface `dg0`. Passkeys and the [VPN over TLS](#vpn-over-tls) also need TCP 443.

If clients should reach other networks, the server needs two things:

- `net.ipv4.ip_forward=1`, and `net.ipv6.conf.all.forwarding=1` for IPv6. If the server gets its own IPv6 address through router advertisements, it then also needs `net.ipv6.conf.eth0.accept_ra=2`, otherwise it loses its route to the Internet
- Firewall rules in `PostUp` and `PostDown`. The generated `server.conf` contains them as comments. Replace `eth0` with the network interface that leads to these networks. The rules with `-t nat` are NAT, for IPv4 and for IPv6. The others let the traffic pass if the `FORWARD` chain drops everything else. This is the case, for example, when Docker runs on the server. A separate nft table with `accept` does not help then, because the packet is still dropped by Docker's chain.

The server's clock must be correct, otherwise it refuses valid codes. In that case, the log shows the deviation (`journalctl -u dualguard-server`).

Send the profile and the QR code through separate channels. The profile leaves out the TOTP secret on purpose. Every device needs its own user, for example `max-laptop`, because a new login ends the old session.

More commands: `status`, `kick NAME`, `user list`, `user address NAME LIST`, `user disable NAME`, `user enable NAME`, `user reset NAME`, `user remove NAME`, `reload`.

`check` shows the version, the time of the start, the certificates and the connection to the other server of a pair. Below, it lists problems, for example an expired certificate, a change that still needs a restart, or an old program that is still running after an update. If there are any, the exit code is 1.

**Ending a session:** When `kick`, `user disable`, `user reset` or `user remove` ends a session, the server tells the client through the tunnel before it locks it out. The client then shows at once that a new login is required. If that message is lost, the client asks at the login port after about 30 seconds. This needs a server and a client newer than version 1.4.6, otherwise it takes more than three minutes. After `kick`, the user can log in again, and a router with a [hardware key](packaging/openwrt/README.en.md) does so by itself. `user disable` locks the user out for good.

`user log NAME` shows the last logins, refused attempts and ended sessions of a user from the journal, at most 30 days old. `--lines 50` shows more than the usual 20 lines. Each server of a pair only has its own messages.

`user disable` locks a user out: the session ends and new ones are refused. The profile, TOTP, passkeys, Touch ID, Windows Hello and security keys stay and work again after `user enable`. In `server.conf`, this is the line `Disabled = yes` of the user.

**Lost device:** `user reset max` makes all credentials of a user invalid. The session ends at once. The old profile, TOTP, passkeys, Touch ID, Windows Hello and security keys no longer work. The command writes a new profile (`--out FILE` changes the name) and shows a new QR code for the authenticator app. The name, the address and a lock from `user disable` stay. A [WireGuard device](#wireguard-app-without-a-second-factor) gets a new profile, and a user without TOTP then needs a link from `user passkey`. The [standby server](#standby-server) takes over the change with its next sync.

### Addresses of the users

Every new user needs an address, with `--address` in the CLI and `addresses` in the REST API. There are three kinds, and a list with commas can mix them:

| Value | Effect |
| --- | --- |
| `auto` | The next free address from the networks in `Address`, one for IPv4 and one for IPv6. Next to other values, `auto` only adds the missing IP version |
| `10.10.21.11` | Exactly this address |
| `10.10.21.0/24` | The next free address in this network |

`Address` under `[Server]` decides which addresses are allowed, separately for IPv4 and IPv6:

- **Network**, for example `10.99.0.1/24`: The addresses must be in one of the networks, and `auto` is possible.
- **Single address**, for example `10.10.20.1/32` or `fd12::1/128`: Users can have any address, and there is no `auto` for them. This way, each department can have a network of its own. The server adds a route on `dg0` for each user.

```sh
sudo dualguard-server init --endpoint vpn.example.com --address 10.10.20.1/32
sudo dualguard-server user add anna --address 10.10.21.0/24     # sales, next free address
sudo dualguard-server user add ben --address 10.10.22.11        # engineering, fixed address
sudo dualguard-server user address ben 10.10.21.0/24            # moves to another department
```

`user address` ends the session, and the profile stays valid. Only [WireGuard devices](#wireguard-app-without-a-second-factor) also need the new address in their profile. If the current address fits the new value, the user keeps it.

**Firewall rules by department:** A firewall behind the server only sees the addresses of the users without NAT. For this, leave out the rules with `-t nat` in `PostUp` and `PostDown`, and add a route to the networks of the users through the server in the network behind it. With a single address, the generated `server.conf` has no NAT for this IP version. If you need it for access to the Internet, add a line like `iptables -t nat -A POSTROUTING -s 10.10.21.0/24 -o eth0 -j MASQUERADE` for each network.

A change of `Address` needs a restart. If the first address changes, everyone has to log in again.

### IPv4 and IPv6

`init` creates two networks for the VPN: `10.99.0.1/24` and a random private IPv6 network. For your own networks, use `--address "10.1.0.1/24, fd12:3456:789a::1/64"`. With `--address auto`, a new user gets the next free address from both networks and can use IPv4 and IPv6 in the tunnel at the same time. If the server itself has no IPv6, there is only IPv4.

**Existing servers** keep their networks. This adds IPv6:

1. In `server.conf` under `[Server]`, append an IPv6 network to `Address`, for example `Address = 10.99.0.1/24, fd12:3456:789a::1/64`. `Routes` must contain the IPv6 networks you want, such as `::/0`.
2. Give each existing user an address from this network: `user address NAME auto` keeps the IPv4 address and adds IPv6.
3. Set up forwarding and the firewall rules for IPv6 as above and restart the server.

The users then log in again. Their profiles stay the same. Only [WireGuard devices](#wireguard-app-without-a-second-factor) also need the new address in their profile.

**Reaching the server:** `Endpoint` may be a name with an IPv4 and an IPv6 address. The client tries IPv4 first. If nobody answers there within four seconds, it tries IPv6. In a network without IPv4, it uses IPv6 right away. The same applies to the [VPN over TLS](#vpn-over-tls). An existing session keeps its address, so after moving to a network that only has the other IP version, you have to connect again.

| Setting in `[Server]` | Default | Meaning |
| --- | --- | --- |
| `SessionLifetime` | `12h` | After this time, a new code is required |
| `KeyRenewal` | `10m` | Interval of the ML-KEM renewal |
| `Port`, `LoginPort` | 51820, 51821 | UDP ports |
| `Routes`, `DNS`, `MTU` | | Sent to the client at login. If `DNS` is set, it answers all queries |
| `DNSDomains` | | [DNS only for some domains](#dns-only-for-some-domains): Only names in these domains go to the servers in `DNS` |
| `WebURL`, `WebListen`, `WebTLS` | | See [Passkeys](#passkeys) |
| `RequireTPM` | `yes` | See [Touch ID and Windows Hello without a browser](#touch-id-and-windows-hello-without-a-browser) |
| `RequireYubiKey` | `no` | See [Hardware keys without a user](#hardware-keys-without-a-user) |
| `Forbid2FA` | | See [Forbidding second factors](#forbidding-second-factors) |
| `Fallback` | `no` | See [VPN over TLS](#vpn-over-tls) |
| `ClientCommands` | `no` | `yes` lets the clients run their own scripts, see [Scripts when connecting](#scripts-when-connecting) |
| `ClientMetric` | | Metric of the tunnel on Windows clients, 1 to 9999, see [Metric on Windows](#metric-on-windows) |
| `APIListen`, `APITLS` | | See [REST API](#rest-api) |
| `UIListen`, `UITLS` | | See [Management UI](#management-ui) |
| `PostUp`, `PostDown` | | Shell commands, `%i` is the interface |

`reload` only applies users, API tokens, the access to the management UI, `RequireTPM`, `RequireYubiKey` and `Forbid2FA`. Other changes need a restart.

`config` shows the configuration that the running server uses, in the format of `server.conf`. It includes the settings from `local.conf` and all default values. Changes that still need a restart do not appear yet. Keys, TOTP secrets and hashes are shown as `(hidden)`, `config --secrets` shows them too.

**Restart and upgrade:** Existing sessions continue, even while a new package is installed. The new process takes over the session keys from `/run/dualguard-server/sessions.json` and contacts the clients on its own. They only notice a short interruption. They receive new `Routes`, `DNS` and `MTU` values at the next login. Users have to log in again after a reboot of the machine, when `Port` or the first address in `Address` changes, and when their own entry was changed. `kick NAME` ends a single session. To end all of them:

```sh
sudo systemctl stop dualguard-server
sudo rm /run/dualguard-server/sessions.json
sudo systemctl start dualguard-server
```

For Session Smart Routers there is a [plugin](ssr/README.en.md), for OpenWrt there are [packages for server and client with pages in LuCI](packaging/openwrt/README.en.md).

## Passkeys

Instead of a TOTP code, a passkey can confirm the login, for example with Touch ID, Windows Hello or a phone. The client opens a page of the server in the browser for this. The server needs a domain with a TLS certificate:

```ini
[Server]
WebURL = https://vpn.example.com
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `WebURL` | | Public address of the login page. Without it, there are no passkeys |
| `WebListen` | `:443` | Address and port on which the server listens |
| `WebTLS` | `auto` | `auto` gets a certificate from Let's Encrypt and accepts their terms of service. TCP 443 of the domain must lead to this server for that. `off` is for a reverse proxy on the same machine. Two paths stand for certificate and key |
| `WebPort` | as in `WebListen` | Public port, if a router forwards another port to `WebListen`. It is then part of the address for the [VPN over TLS](#vpn-over-tls) |

Behind a reverse proxy, use `WebListen = 127.0.0.1:8443` and `WebTLS = off`.

The server needs a restart afterwards. Users set up their passkeys themselves:

1. Connect with the TOTP code.
2. Choose “Set up two-factor login” → “Passkey…” in the app, or run `dualguard passkey` on Linux.
3. Confirm with a new code. The code used for the login is not accepted a second time, so wait for the next one.
4. The browser opens the page of the server where the passkey is created. The link is valid for ten minutes and only once.

| Add a passkey | Log in |
| --- | --- |
| ![Page of the server: add a passkey](docs/en/passkey-register.png) | ![Page of the server: log in to the VPN](docs/en/passkey-login.png) |

For users without TOTP, the administrator creates a link with `sudo dualguard-server user passkey max`. It is valid for 24 hours and only once. `--remove` deletes all passkeys of the user. Removing the `TOTP` line of a user from the configuration leaves this user only passkeys and [Touch ID, Windows Hello](#touch-id-and-windows-hello-without-a-browser) or [security keys](#security-keys-without-a-browser), if they are already set up.

A passkey is tied to the domain. If the domain changes, all users must set up new passkeys.

## Touch ID and Windows Hello without a browser

On a Mac with Touch ID and a PC with Windows Hello, the login also works directly in the app, without a browser, a domain and `WebURL`. The server only needs at least the same version as the app. Users set it up themselves:

1. Connect with the TOTP code.
2. Choose “Set up two-factor login” → “Touch ID…” or “Windows Hello…” in the app and confirm with a new code.

The next time, the computer asks for the finger right away, and Windows also for the face or the PIN, depending on its settings. Whoever cancels gets the usual question for the code or the passkey. The same happens if the lid of the Mac is closed or the server does not know this computer.

- **Key:** The private key stays in the security chip, which is the Secure Enclave of the Mac or the TPM of the PC. In `biometrics.json`, the server only stores the public one, with the name of the computer and the date. For every login, the computer signs a new random number.
- **New fingerprint:** If a finger is added or removed on the Mac, the key stops working. Then connect with the code and set up Touch ID again. On Windows the key stays valid, because the PIN is always enough there.
- **Reset:** Users remove their keys themselves with “Reset 2FA…” in the app. The button appears while connected, as soon as Touch ID, Windows Hello or a security key is set up. It removes all of them, also those of other computers, and needs a confirmation with Touch ID, Windows Hello, the security key or a new TOTP code. Passkeys, TOTP and the running session stay. Users without TOTP do not see the button, because they could not set up anything new afterwards.
- **Removing by the administrator:** `sudo dualguard-server user biometrics max` lists the computers of a user, `--remove ID` deletes one and `--remove all` all of them. This also works in the management UI and through the REST API. It does not end a running session, use `kick` for that.
- **Without TOTP:** Setting it up takes a TOTP code. Users who only have passkeys therefore cannot set up Touch ID and Windows Hello.

**TPM required for Windows Hello:** Without a TPM, Windows keeps the key in software. So the server asks for a proof during the setup: the TPM confirms that the key was made inside it and cannot leave it, and a certificate from Microsoft confirms the TPM. The first time, Windows fetches this certificate from the Internet. Without the proof, for example on a PC without a TPM or in some virtual machines, only the setup fails. The code and the passkey still work.

```ini
[Server]
RequireTPM = no
```

also admits keys without a proof, `reload` applies the change. The management UI and `user biometrics` mark them. They stop working when the setting is `yes` again.

- **What the proof does not say:** It shows where the key is, but not that Windows asks for the face, the finger or the PIN before each signature. As with any app, you have to trust the computer for that.
- **Revocation:** The server refuses TPMs whose issuer Microsoft has revoked. Windows sends the revocation list along, so the server needs no Internet for this. There is no list for single TPMs.

## Security keys without a browser

A FIDO2 security key like a YubiKey can also confirm the login, without a browser, a domain and `WebURL`. It needs a FIDO2 PIN or a fingerprint reader. Once set up, it works at every computer where the same profile is imported, on Windows, macOS and Linux.

1. Connect with the TOTP code.
2. Choose “Set up two-factor login” → “Security key…” in the app, or run `dualguard security-key` on Linux.
3. Enter the PIN of the key and touch it, then confirm with a new code.

To log in, choose “Use Security Key” where the app asks for the code. The app remembers this for the profile and asks for the key right away the next time. Whoever cancels gets the question for the code again. If Touch ID or Windows Hello is set up on the computer as well, that comes first. On the command line:

```sh
dualguard up max-laptop --security-key
```

- **Key:** The private key never leaves the security key. In `biometrics.json`, the server stores the public one, the ID, the name of the computer used for the setup and the date. DualGuard takes none of the limited places for passkeys on the key.
- **PIN:** The clients do not create a PIN. Use the Windows settings or the program of the manufacturer for that, for YubiKeys the Yubico Authenticator. A key locks itself after eight wrong attempts. Then only a reset helps, which deletes everything it gives access to.
- **Several:** A user can set up several keys, for example one as a spare.
- **Removing:** As for Touch ID and Windows Hello, with “Reset 2FA…” in the app, or `dualguard reset-2fa` on Linux. The administrator removes keys with `user biometrics`, in the management UI or through the REST API.
- **Passkeys:** A passkey that was created on the security key in the browser is not valid here. The key has to be set up in the app once.
- **Manufacturer:** The server does not check who made the key. Every signature says that the key has checked the PIN or the finger.
- **Linux:** The user logged in at the screen can usually use the key directly. Otherwise, for example over SSH, it takes `sudo`.

## Hardware keys without a user

A router or server has nobody who enters a code or touches a button. A key logs it in that is in a YubiKey (PIV), an [ESP32-C3](firmware/esp32c3/README.en.md) or the TPM 2.0 of the device and cannot leave it. The client for Linux and [OpenWrt](packaging/openwrt/README.en.md#setting-up-the-client) supports that. A copy of the profile is then not enough for a login.

Because no person agrees to such a login, the server has to allow it for every single user:

```sh
sudo dualguard-server user 2fa router --allow hardware_key
```

On the client, after a login with a code:

```sh
dualguard hardware-key create   # makes the key in the hardware
dualguard hardware-key add      # adds it on the server, with a new code
```

From then on, the client keeps the profile connected, also after a reboot. `dualguard hardware-key auto off` turns that off. `RequireYubiKey = yes` in `[Server]` only accepts keys that were made in a YubiKey according to the certificate of Yubico. An ESP32-C3 or TPM cannot prove that. `dualguard-server user biometrics NAME` shows the keys of a user and deletes them.

## Forbidding second factors

Every second factor except TOTP can be forbidden, for all users or for single ones:

```ini
[Server]
Forbid2FA = passkey, touch_id

[User]
Name = max-laptop
Allow2FA = passkey
Forbid2FA = security_key
```

The names are `passkey`, `touch_id`, `windows_hello`, `android_biometrics` (fingerprint or face in the app for Android) and `security_key`. `hardware_key` is always forbidden and needs `Allow2FA`, see [Hardware keys without a user](#hardware-keys-without-a-user). The setting of a user goes first: `Allow2FA` is an exception from the rule for all, `Forbid2FA` forbids more. Everything else follows `[Server]`. In this example, all users lose passkeys and Touch ID. `max-laptop` keeps passkeys but cannot use security keys.

After a change in the file, `sudo dualguard-server reload` applies it. For a single user there is also a command, which without options shows what applies. `none` removes a rule:

```sh
sudo dualguard-server user 2fa max-laptop --forbid security_key --allow passkey
```

The [REST API](#rest-api) changes both as well. The management UI only shows what is forbidden for a user.

- **Effect:** The server refuses the login and the setup, whatever the version of the app. It cannot confirm “Reset 2FA…” anymore either, but a code still can. The app then asks for the code. Links for passkeys that are still open end.
- **Nothing is deleted:** Passkeys and keys that are already set up work again as soon as the rule is gone.
- **Running sessions** continue until they expire. `kick NAME` ends one early.
- **TOTP** cannot be forbidden, because setting up the others takes a code. Users without TOTP need passkeys. The command and the API therefore refuse to forbid passkeys for them. After a change in the file, the log names these users.
- **Passkeys on other devices:** `passkey` stands for every login in the browser, also if the browser uses Touch ID, Windows Hello or a security key for it. The other four names only stand for the login in the app without a browser.

## VPN over TLS

Guest networks and public Wi-Fi often block everything except web pages. For this case, the server can also offer the VPN over TCP 443:

```ini
[Server]
Fallback = yes
```

The server needs a restart afterwards. This path shares the port with the passkey page and uses its settings `WebListen` and `WebTLS`. A domain is not required: without `WebURL`, the address from `Endpoint` applies and the server creates a certificate itself.

**UDP remains the normal case.** The client only uses TLS when the server does not answer over UDP for four seconds during the login, or when UDP fails during a session. The change within a running session takes about 20 seconds and needs no new code. After a few minutes at the latest, the client checks whether UDP works again and changes back. The suffix `(TLS)` after the server address shows that TLS is in use, both in the client and in `dualguard-server status`.

**Profiles:** New profiles contain the address as `Fallback`. Existing profiles receive it at the next login over UDP. Clients from before this feature cannot import new profiles, so update them first. `Fallback = off` in the profile turns this path off for that client.

**Security:** The TLS connection carries the same WireGuard packets that UDP carries otherwise. Encrypting them and verifying the server remain the job of WireGuard. The client therefore does not check the TLS certificate. The server only answers requests that know its public key from the profile.

**Reverse proxy:** It must pass WebSocket and must not end quiet connections early. For nginx:

```nginx
location /tunnel/ {
    proxy_pass http://127.0.0.1:8443;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_read_timeout 1h;
}
```

**Limits:** With packet loss, TLS is much slower than UDP. In networks with a login page, you have to log in there first. Networks that only allow a configured HTTP proxy do not work.

## WireGuard app without a second factor

A smartphone or another device can also connect with the ordinary WireGuard app. For this, add it explicitly as a WireGuard device:

```sh
sudo dualguard-server user add max-phone --address auto --wireguard    # writes max-phone.conf and shows the QR code
```

Scan the QR code with the app, or import the `.conf` there. In the management UI, choose the mode WireGuard when you add a user. The REST API has the field `wireguard`.

- **No second factor:** Whoever has the file, the QR code or the unlocked device gets into the VPN. The device stays admitted until you disable it with `user disable` or remove it with `user remove`. There is no `kick`, no TOTP and no passkey for it. All other users still need their second factor.
- **Keys:** The pre-shared key is fixed. DualGuard does not negotiate new ML-KEM keys with the device. Whoever knows the `.conf` also knows this key, which then no longer protects against quantum computers.
- **`TunnelKey`:** With the first device, the data tunnel gets a permanent key in `server.conf`. Existing sessions continue. Removing or changing this line makes all `.conf` files invalid.
- **Settings of the server:** `Endpoint`, `Port`, `Routes`, `DNS` and `MTU` are fixed in the `.conf`. For addresses, reachable destinations, routes and DNS, the [settings for devices without a second factor](#settings-for-devices-without-a-second-factor) apply if they are set. If they change on the server, you have to update them on the device. If the server has not stored the private key, add the device again instead.
- **Standby server:** The devices work there without a new setup as soon as the hostname points to it. The app only looks up the name when it connects, so it has to be switched off and on once. Both servers need a version that knows WireGuard devices.

For devices, `status` shows `never (WireGuard device)` instead of the end of the session.

## Basic mode without a second factor

Every profile has one of three modes:

| Mode | Client | Second factor | Settings |
| --- | --- | --- | --- |
| WireGuard | the ordinary WireGuard app | none | fixed in the `.conf` |
| Basic | DualGuard 2.0 or newer | none, the connection never expires | come from the server with every connection |
| Strong | DualGuard | with every login | come from the server with every login |

Basic suits services that would also be safe enough without a VPN, such as email. Every device gets its own user:

```sh
sudo dualguard-server user add max-phone --address auto --basic    # writes max-phone.dgconf
```

Whoever has the profile or the unlocked device gets into the VPN, until you disable the user with `user disable` or remove it with `user remove`. As with WireGuard devices, the pre-shared key is fixed and there is a `TunnelKey` in `server.conf`. After an [import with a one-time code](#import-with-a-one-time-code), the pre-shared key comes from an exchange with ML-KEM.

### Settings for devices without a second factor

These settings in `[Server]` apply to the modes Basic and WireGuard. All of them are optional and take effect after a restart:

```ini
[Server]
BasicAddress = 10.99.1.0/24
BasicAllow = 10.20.0.15, 10.20.0.16
BasicRoutes = 10.20.0.0/24
BasicDNS = 10.20.0.53
BasicDNSDomains = mail.example.com
```

| Setting | Effect |
| --- | --- |
| `BasicAddress` | Networks from which `auto` takes the addresses for these devices. Other users get no address from them with `auto`. A network outside of `Address` is possible, too. Without this line, the addresses come from `Address`. By hand, you can choose any free address in both |
| `BasicAllow` | Addresses and networks that these devices reach through the VPN. The server drops everything else, even if somebody changes the routes in the client. Port 53 of the DNS servers is always allowed as well. Without this line, DualGuard restricts nothing |
| `BasicRoutes` | Replaces `Routes`. Without this line, the destinations in `BasicAllow` are used, or else `Routes`. The DNS servers are added automatically |
| `BasicDNS` | Replaces `DNS`. With `none`, the device keeps its own DNS servers |
| `BasicDNSDomains` | Replaces [`DNSDomains`](#dns-only-for-some-domains). `all` sends every name into the VPN. Only works in Basic mode, because the WireGuard app does not know it |

**WireGuard devices:** `BasicRoutes` and `BasicDNS` go into the `.conf` when you add the device or use `user reset`. Later changes only take effect there with a new file. `BasicAllow` is enforced by the server, also for devices that exist already. They keep their address.

**Restriction only on the firewall:** Without `BasicAllow`, a network of its own in `BasicAddress` is enough for the firewall behind the server to recognize the devices. The server must not hide their addresses with NAT then, so there must be no `MASQUERADE` rule in `PostUp`. With NAT, a network outside of `Address` needs its own rule there.

**`BasicAllow` needs `nft`** from the package `nftables`. The rules are in a table of their own, `dualguard-dg0`, and only drop packets, so other rules on the server still apply. If they cannot be set, the server does not start.

### Import with a one-time code

A profile contains the private key. With `--code`, that key never leaves the device. This works with Basic and Strong:

```sh
sudo dualguard-server user add max-phone --address auto --basic --code    # shows a text and a QR code
sudo dualguard-server user reset max-phone --code                         # new code, the old access ends
```

In the [management UI](#management-ui), the button “One-time code with QR code…” of the user does the same. Scan the QR code with DualGuard on the phone.

Save the text as a file with the extension `.dgconf` (or use `--out FILE`) and import it like a profile. The client then makes its keys and exchanges the code for them on the server.

- The code works **once and for 24 hours**. Until the import, anybody who sees it can use it, afterwards it is worthless. If somebody was faster, the client reports that the code was already used. Then use `user reset`.
- For the import, the login port of the server or the [VPN over TLS](#vpn-over-tls) has to be reachable.
- The server cannot show the code or the profile again later, not even in the management UI.
- For Strong, scan the TOTP code separately with the authenticator app as before. A link for a passkey only works after the import.
- Older clients know neither one-time codes nor Basic and refuse both when importing.

## Management UI

The users can also be managed in the browser: add and remove them, download profiles, show QR codes, create links for passkeys and end sessions. The management UI is off until `UIListen` is set:

```ini
[Server]
UIListen = :8445
UITLS = /etc/ssl/vpn.pem /etc/ssl/vpn.key
```

```sh
sudo dualguard-server ui setup                  # asks for a password and shows the QR code
sudo systemctl restart dualguard-server         # only needed after changes in [Server]
```

After that, log in at `https://vpn.example.com:8445` with the password and a code from the authenticator app.

| Command | Effect |
| --- | --- |
| `ui setup` | Sets a new password and TOTP secret and shows the QR code. Existing logins end |
| `ui totp` | Shows the QR code and the TOTP secret again |
| `ui remove` | Removes the access and all stored private keys |

![List of users in the management UI](docs/en/ui-users.png)

![A user with profile and QR code](docs/en/ui-user.png)

**Language:** The page is in German or English, depending on the browser. The button “Deutsch” or “English” at the top right switches, and the browser remembers the choice. The comments in profiles that you download there are in the same language. The command line of the server is in English, including the profiles from `user add`. For the REST API, the field `language` decides.

**Private keys:** As long as `UIListen` is set, the server stores the private keys of new users in `server.conf`, even if they are added on the command line or through the REST API. Only then can it hand out a profile again later. Whoever takes over the server or the UI therefore also has the access of all these users. The key is missing for users from before that time. For them, “New profile…” creates new keys once. The old profile, the passkeys, Touch ID, Windows Hello and the security keys of the user then stop working, and the authenticator app stays set up.

**Reachability:** `UITLS` takes the same values as `WebTLS` and uses that setting if it is missing. The port should not be reachable from the whole Internet. With the VPN address of the server, for example `UIListen = 10.99.0.1:8445`, the UI is only reachable through the tunnel. With `UIListen = 127.0.0.1:8445` and `UITLS = off`, you reach it through an SSH tunnel (`ssh -L 8445:127.0.0.1:8445 SERVER`) or a reverse proxy on the same machine. The proxy must set `X-Forwarded-For` and `X-Forwarded-Proto`.

The login ends after 30 minutes without input, after 12 hours and when the server restarts. After five failed attempts, the address they came from has to wait one minute, then twice as long each time, up to one hour.

## REST API

Another program can manage the users over HTTPS. The API is off until `APIListen` is set:

```ini
[Server]
APIListen = :8444
APITLS = /etc/ssl/vpn.pem /etc/ssl/vpn.key
```

`APITLS` takes the same values as `WebTLS` and uses that setting if it is missing. Without TLS (`off`), the API only listens on `127.0.0.1`. The port should only be open to the management program and the standby server.

```sh
sudo dualguard-server token add management      # shows the token once
sudo systemctl restart dualguard-server         # only needed after changes in [Server]

curl -H "Authorization: Bearer $TOKEN" -d '{"name": "max-laptop", "addresses": ["auto"]}' https://vpn.example.com:8444/v1/users
```

| Request | Effect |
| --- | --- |
| `GET /v1/users` | All users with address, number of passkeys, Touch ID, Windows Hello and security keys (`biometric_keys`) and connection. `connected` means that the client was there within the last three minutes or so. `logged_in` means that a session is open, even if the client is not reachable at the moment. `enabled` is `false` for disabled ones. `forbidden_2fa` lists the second factors that the user may not use, with the rules for all |
| `GET /v1/users/NAME` | One user |
| `POST /v1/users` | Creates a user. `name` and `addresses` are required. `addresses` is a list of [addresses, networks and `auto`](#addresses-of-the-users), and `"addresses": "auto"` also works for a single value. `"totp": false` allows only passkeys. `"wireguard": true` adds a [WireGuard device](#wireguard-app-without-a-second-factor) without a second factor, and so does `"mode": "wireguard"`. `"mode": "basic"` adds a device in [Basic mode](#basic-mode-without-a-second-factor). With `"import_code": true`, the response has a [one-time code](#import-with-a-one-time-code) in `import` instead of `profile`. `"language": "de"` writes the comments in the profile in German, otherwise they are in English. `forbid_2fa` and `allow_2fa` work as with `PATCH` |
| `PATCH /v1/users/NAME` | `{"enabled": false}` locks the user out and ends their session, `{"enabled": true}` lets them in again. Keys, TOTP, passkeys, Touch ID, Windows Hello and security keys stay. `addresses` changes the addresses as in `POST`, and ends the session if they are then different. `forbid_2fa` and `allow_2fa` are lists of [second factors](#forbidding-second-factors) and replace the ones of the user, for example `{"forbid_2fa": ["passkey"], "allow_2fa": []}` |
| `DELETE /v1/users/NAME` | Removes the user and ends their session |
| `POST /v1/users/NAME/reset` | For a lost device: ends the session, replaces the keys and the TOTP secret, and deletes passkeys, Touch ID, Windows Hello and security keys. The response contains `profile` and `totp_url` as for a new user. `"language": "de"` and `"import_code": true` are possible |
| `POST /v1/users/NAME/totp` | New TOTP secret, ends the session |
| `POST /v1/users/NAME/passkey-link` | Link for setting up a passkey, valid for 24 hours. While the user still waits for the import (`import_until`), the response is 409 |
| `DELETE /v1/users/NAME/passkeys` | Deletes all passkeys of the user |
| `DELETE /v1/users/NAME/biometric-keys/ID` | Deletes Touch ID or Windows Hello of one computer, or a security key. Without `/ID`, it deletes all of the user |
| `DELETE /v1/users/NAME/session` | Ends the session |
| `GET /v1/settings` | The second factors that are forbidden for all, as `forbid_2fa` |
| `PATCH /v1/settings` | Changes them, for example `{"forbid_2fa": ["passkey"]}`. An empty list allows everything. If `local.conf` has `Forbid2FA`, that one applies and the answer is 409 |

When a user is created, the response contains the content of the profile file in `profile` (for WireGuard devices that of the `.conf` and the QR code) and the content of the QR code in `totp_url`. The API hands out both only this once. The server stores the private key only for the management UI. Errors come with a matching HTTP status as `{"error": "…"}`, for example 409 for a name that already exists.

Changes apply immediately and are written to `server.conf`. The command line and the API can therefore be used side by side. More commands: `token list`, `token remove NAME`.

## Standby server

A second server fetches configuration, users, passkeys and keys for Touch ID, Windows Hello and security keys from the first one every minute. It stays off until it has to take over. Because it has the same keys, profiles, TOTP, passkeys, Touch ID, Windows Hello and security keys remain valid there, and so does the access to the management UI. Both servers need the same version of DualGuard.

The REST API must be running on the first server. It needs a separate token for the standby server:

```sh
sudo dualguard-server token add standby --sync
```

This token gives access to all secret keys of the server, including stored private keys of the users. Treat it like a root password.

On the standby server, the token goes into `/etc/dualguard/local.conf`:

```ini
[Sync]
From = https://vpn1.example.com:8444
Token = …

# These values replace the ones from the copied server.conf.
[Server]
PostUp = …
```

```sh
sudo apt install ./dualguard-server_*_amd64.deb
sudo systemctl disable --now dualguard-server
sudo chmod 600 /etc/dualguard/local.conf
sudo dualguard-server sync                                   # as a test
sudo systemctl enable --now dualguard-server-sync.timer
```

`local.conf` is never copied. Its `[Server]` section is the place for everything that differs between the servers, such as `PostUp` with another network interface. DualGuard does not copy TLS certificates from your own files. The address in `From` must be a name that belongs to the first server itself, and its certificate must be valid for that name.

**Taking over:** DualGuard does not switch on its own. The first server must be off. Then point the hostname from the profiles, or its IP address, to the standby server and start it:

```sh
sudo systemctl disable --now dualguard-server-sync.timer
sudo systemctl enable --now dualguard-server
```

All users have to log in once more afterwards, except for WireGuard devices. Up to one minute of changes can be missing.

**Switching back:** The old server now has the older data. First set it up as a standby server itself, then swap the roles.

## Client on Linux

```sh
sudo apt install ./dualguard_*_amd64.deb
sudo dualguard import max.dgconf
sudo dualguard up          # asks for the code
sudo dualguard up --passkey  # shows a link for the browser on this computer
sudo dualguard passkey       # sets up a passkey while connected
sudo dualguard security-key  # sets up a security key while connected
sudo dualguard reset-2fa     # removes Touch ID, Windows Hello and security keys of the connected profile
sudo dualguard status
sudo dualguard down
sudo dualguard on-demand NAME  # a profile without a second factor connects by itself in other networks
```

Names of profiles may have up to 48 characters: letters (also umlauts), digits, single spaces and `_.@-`. On the command line, names with spaces need quotes: `sudo dualguard up "Büro Berlin"`. Names of users on the server stay without spaces and umlauts.

The interface of the client is named `dg1`, that of a server on the same computer `dg0`.

Members of the group `dualguard` can use the client without `sudo` if the group exists when the service starts.

## Backing up and moving profiles

“Export…” in the main window (the symbol with the arrow on macOS) and `sudo dualguard export FILE.zip` save all profiles in a ZIP file. It has their secret keys, too. So an administrator has to confirm the export, and the file is encrypted with AES-256. The password needs at least 12 characters. The names of the profiles stay readable without it.

The client imports this file again, and ZIP files from the WireGuard apps as well. It leaves out what is already there. If another profile has the same name, the new one gets a number. To unpack the file by hand, use 7-Zip for example. The tools that come with Windows and macOS may not know AES in ZIP files.

Touch ID and Windows Hello belong to the device and are not part of the export, and neither is `commands.conf`.

## Client on Windows and macOS

Install the package and import the profile (`.dgconf` or `.conf`) through the icon. When connecting, the app asks for the code or opens the browser for the passkey. Without a browser, [Touch ID, Windows Hello](#touch-id-and-windows-hello-without-a-browser) or a [security key](#security-keys-without-a-browser) works, too.

**macOS**

![Window on macOS with an active connection](docs/en/macos-connected.png)

| Menu bar | Connect | Add a passkey |
| --- | --- | --- |
| ![Menu in the menu bar](docs/en/macos-menu.png) | ![Prompt for the code on macOS](docs/en/macos-code.png) | ![Confirmation with a new code on macOS](docs/en/macos-register.png) |

**Windows**

![Window on Windows with an active connection](docs/en/windows-connected.png)

![Prompt for the code on Windows](docs/en/windows-code.png)

**Main window:** For every profile it shows the state (green: active, grey: inactive, orange: connecting, interrupted or login required), the public keys of this computer and of the server, the endpoint, and when it was last connected and disconnected. While it is connected, the DNS servers, the time since the last handshake and more are there as well. “Set up two-factor login” has the passkey, Touch ID or Windows Hello, and the security key, as far as the server and the computer support them. “Reset 2FA…” [removes these keys again](#touch-id-and-windows-hello-without-a-browser), but no passkeys.

**On demand:** A profile can connect without a click as soon as the computer is in another network, either everywhere but in trusted networks or only in selected ones. The setting is off at first, and only one profile can have it.

- If the profile needs a second factor, the app asks for it, for example with Touch ID or Windows Hello. **Until you confirm, the traffic does not go through the VPN.** Common WireGuard profiles connect without a question.
- With “In other networks”, nothing happens in trusted networks, such as at home or in the office. Use “Trust the current network” for them.
- With “Only in selected networks”, the profile only connects where you have ticked “Connect in the current network”. **Everywhere else, the traffic does not go through the VPN.**
- You set both while the computer is in the network. It applies from the next time on.
- When the computer comes to a trusted network or leaves the selected ones, the client ends a connection that has started on demand, and logs out of the server. A connection that you have started yourself stays, and so does any connection in networks whose router it cannot recognize.
- The question only comes when the server is reachable, so in guest networks often after their login page. If you cancel it or disconnect, the client stays quiet until the next network. When a session ends, the app asks again.
- The client recognizes a network by the IP and hardware address of its router, not by the name of the WLAN. So it needs no access to your location, another WLAN with the same name counts as another network, and it also works with a cable. With a new router or at another site, you have to add the network again. Somebody who knows the hardware address of the router can imitate it.
- Networks without an IPv4 router do not start a connection.
- `dualguard on-demand` shows the networks, `dualguard forget NAME` removes one. `dualguard on-demand NAME --selected`, `trust` and `select` are the settings of the window. On Linux, on demand only works with WireGuard profiles and in Basic mode, because there is no app that asks for the second factor.

**Log:** It is hidden at first, and the bottom of the window lets you show it. “Clear” only removes the lines so far from the window, until the app starts again. The log file stays as it is. It has the steps of connecting and disconnecting, for example the kind of login, DNS, key exchange, exit codes of [scripts](#scripts-when-connecting), automatic disconnections and errors. This list is only in the memory of the service and starts anew with it. All users of the client can see it, but the output of scripts is only for members of the administrators group. The client replaces keys, passwords and the like with `(hidden)`. It does not recognize every secret, so scripts should not print any.

“About DualGuard…” in the menu of the apps and, on Linux, `dualguard version` and `dualguard-server version` show the version, the WireGuard version in use and the link to this repository.

## Language

All clients speak English and German. The apps follow the system language, the command-line client on Linux follows the locale (`LC_ALL`, `LC_MESSAGES`, `LANG`). Commands, options and the names of the settings are always English. Scripts that read the output should set `LC_ALL=C`. The command line of the server is English, its web pages follow the language of the browser.

## Editing profiles

Use “Edit…” in the app or `dualguard edit NAME` on Linux. The secret keys appear as `(hidden)` and are kept as long as you do not change these lines. These settings add to or replace the values from the server:

| Setting in `[Profile]` | Meaning |
| --- | --- |
| `Routes` | Only these networks go through the tunnel |
| `DNS` | Your own DNS servers. `none` keeps the DNS servers of the computer |
| `DNSDomains` | [Only names in these domains](#dns-only-for-some-domains) go to the DNS servers of the VPN. `all` sends every name there |
| `Fallback` | Address for the VPN over TLS. It comes from the server, `off` turns this path off |
| `Metric` | Metric of the tunnel on Windows, 1 to 9999. `auto` ignores the one from the server |

Changes apply from the next connection.

### DNS only for some domains

Normally the DNS servers of the VPN answer all queries. With `DNSDomains` on the server or in the profile, they only get names in the listed domains and their subdomains. All other queries go to the DNS servers of the network that the computer is in:

```ini
DNS = 10.10.20.1
DNSDomains = corp.local, internal.example.com
```

- **Full tunnel:** If all traffic goes through the VPN, the setting has no effect. The leak protection on Windows blocks other DNS servers then.
- **Short names:** `DNSDomains` does not complete them. Enter `server.corp.local` instead of `server`.
- **Linux:** This needs `systemd-resolved`. Without it, all queries go to the VPN, with a warning in the log.
- **Windows:** The client adds the domains to the Name Resolution Policy Table (NRPT) and removes them when it disconnects. If a group policy has rules of its own there, Windows ignores those of the client. All queries then go to the VPN, with a warning in the log. `nslookup` never follows these rules, use `Resolve-DnsName` in PowerShell for checks.
- **Own resolvers:** Programs with their own DNS, such as browsers with “secure DNS”, bypass this setting.
- **Older clients:** Before 1.6.0 they ignore the setting of the server and ask the VPN for everything. They refuse a profile with this line.

### Local network on Windows

If all traffic goes through the tunnel, Windows blocks everything else, including the local network. Printers, network drives and RDP from a computer nearby then stop working. The checkbox “Allow the local network” in the app lifts the block for private addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fc00::/7`, `fe80::/10`). It takes effect immediately, even while connected, and is stored in the profile as `LocalNetwork = yes`.

Everything else stays blocked, including DNS servers in the local network as long as the VPN sets its own DNS server. Only devices in the same subnet are reachable, because the other private addresses go through the tunnel. Leave the checkbox off in Wi-Fi networks you do not trust.

### Metric on Windows

The metric decides which network connection Windows prefers, above all [which DNS server it asks first](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/vpn/vpn-name-resolution). The smaller number wins. Without a setting, a full tunnel (`0.0.0.0/0`) has the metric 0, otherwise Windows chooses it. With `ClientMetric = 100` on the server or `Metric = 100` in the profile, the normal network usually comes first. The profile takes precedence over the server. After connecting, the log of the main window has the metric in use and where it comes from.

The full tunnel and its leak protection stay in place. If the VPN sets a DNS server, other DNS servers remain blocked with a full tunnel. Resolving names may then take a little longer. macOS and Linux ignore the metric.

### Scripts when connecting

The client can run commands when it connects and disconnects. They run with system privileges. That is why they are not in the profile but in a file that only administrators can change:

| System | File |
| --- | --- |
| Windows | `C:\ProgramData\dualguard\commands.conf` (start the editor as administrator) |
| macOS | `/Library/Application Support/dualguard/commands.conf` |
| Linux | `/etc/dualguard/commands.conf` |

The service creates it without commands when it starts. The name of the profile is in brackets:

```ini
[office]
PostUp = powershell -File C:\Scripts\up.ps1
PreDown = powershell -File C:\Scripts\down.ps1
```

**Permission:** With a DualGuard server, the commands only run if it has `ClientCommands = yes`. Otherwise the client connects without them and notes this in its log. With common WireGuard servers, the file is enough.

| Setting | When |
| --- | --- |
| `PreUp` | After the login, before the tunnel exists |
| `PostUp` | As soon as the server has answered through the tunnel |
| `PreDown` | Before disconnecting, while the tunnel still exists |
| `PostDown` | After the tunnel is removed |

- Every setting may be repeated. The commands run one after the other and have 30 seconds in total per setting.
- If `PreUp` or `PostUp` fails, the client gives up the connection. Errors in `PreDown` and `PostDown` are only logged.
- On Windows, `cmd` runs the commands, and `WIREGUARD_TUNNEL_NAME` has the name of the interface. On macOS and Linux it is `sh`, and `%i` is the interface, but on macOS not in `PreUp`.
- Exit codes and output are in the main window of the app, with at most 50 lines of each command. All of it goes unfiltered to the log of the service, which only administrators can read: `C:\ProgramData\dualguard\service.log`, `/var/log/dualguard.log` or `journalctl -u dualguard`. On Windows and macOS, the service starts a new file after 1 MB and keeps only the one before it, with the ending `.old`.
- Whoever may use the client can trigger the commands by connecting, but cannot change them. Scripts that a command calls should therefore be writable for administrators only, too.
- If the service crashes, `PreDown` and `PostDown` do not run.

![Editing a profile on macOS](docs/en/macos-editor.png)

![Editing a profile on Windows](docs/en/windows-editor.png)

The packages are not signed yet. Windows SmartScreen and macOS Gatekeeper therefore show a warning. To sign them on macOS, set `APP_IDENTITY` and `PKG_IDENTITY` for `packaging/macos/build.sh`.

## Common WireGuard servers

The client also connects to ordinary WireGuard servers. Import their configuration (`.conf`) like any other profile, on Linux with `dualguard import wg0.conf [NAME]`. Without `NAME`, the profile is named after the file. The client does not ask for a code when connecting, because these servers have **no second factor** and no post-quantum key from DualGuard either. Only one profile is connected at a time.

| Setting | Behavior |
| --- | --- |
| `PrivateKey`, `Address`, `DNS`, `MTU`, `ListenPort` | As in WireGuard, including search domains in `DNS` |
| `PublicKey`, `PresharedKey`, `Endpoint`, `AllowedIPs`, `PersistentKeepalive` | As in WireGuard, including several `[Peer]` sections |
| `PreUp`, `PostUp`, `PreDown`, `PostDown` | Removed on import, because the service does not execute commands from files of others. An administrator can [add them to `commands.conf`](#scripts-when-connecting) |
| `SaveConfig`, `FwMark` | Removed on import |
| `Table` | Only `auto`, otherwise the client rejects the file |
| `Name`, `DNSDomains`, `LocalNetwork`, `Metric` | Additions by DualGuard, shown when editing |

The client reports a connection only after a server has responded. It resolves hostnames only when connecting. If a name has IPv4 and IPv6 addresses, it uses IPv4, but IPv6 in a network without IPv4. If the server gets a new address, you have to reconnect. As in the official client, the leak protection on Windows requires a single `[Peer]` with `0.0.0.0/0` or `::/0`.

## Behavior during interruptions

If the connection drops or the session expires, the tunnel stays up until you log in again or disconnect. This way, no traffic leaves the VPN unnoticed. After a change of network or after waking up, WireGuard reconnects on its own within the session. If the new network blocks UDP, the client changes to TLS, provided the server offers it.

## Limitations

- Someone who steals a profile can block the login of this user for up to an hour with wrong codes. After five wrong codes, the block lasts one minute and then doubles each time.
- Sessions and blocks are kept only in the memory of the server.
- On Windows and macOS, all locally logged-in users may control the client.
- There has been no independent security audit yet.

## Development

```sh
go test ./...
go build -o bin/ ./cmd/dualguard ./cmd/dualguard-server
sudo test/e2e.sh bin                    # client, server and LAN in network namespaces
sudo test/fallback.sh bin               # VPN over TLS where UDP is blocked
sudo test/wireguard.sh bin              # client with ordinary WireGuard servers
sudo test/device.sh bin                 # server with an ordinary WireGuard client
sudo test/basic.sh bin                  # Basic mode and import with a one-time code
packaging/linux/build.sh 0.1.0 amd64
packaging/windows/build.sh 0.1.0        # on Linux, needs mingw-w64 and nsis
packaging/macos/build.sh 0.1.0          # on a Mac
```

“WireGuard” is a registered trademark of Jason A. Donenfeld. This project is not affiliated with it.

## License

[MIT](LICENSE)
