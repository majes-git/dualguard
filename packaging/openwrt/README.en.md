# DualGuard for OpenWrt

[Deutsch](README.md) | **English**

The server and the client of DualGuard also run on a router with OpenWrt (x86_64) 25.12 and newer, and LuCI can manage them:

| Package | Content |
| --- | --- |
| `dualguard-server` | Server, service, settings in `/etc/config/dualguard` and firewall zone |
| `luci-app-dualguard` | Pages in LuCI under VPN → DualGuard |
| `luci-i18n-dualguard-de` | German translation of these pages |
| `dualguard` | Client, service, settings in `/etc/config/dualguard-client` and firewall zone |
| `luci-app-dualguard-client` | Pages in LuCI under VPN → DualGuard client |
| `luci-i18n-dualguard-client-de` | German translation of these pages |
| `kmod-dualguard-tpm-crb` | Driver for a [TPM](#tpm-in-the-router) with the interface CRB, which OpenWrt does not have |
| `dualguard-updates` | Updates from the [repository](REPOSITORY.en.md), and the packages again after an upgrade of OpenWrt |

Server and client can run on the same router.

## Installation

The [repository](REPOSITORY.en.md) is the easiest way and also brings updates. Without it, copy the files to the router, for example with `scp -O *.apk root@192.168.1.1:/tmp/`. The router needs Internet access, because it downloads the kernel modules `kmod-wireguard` and `kmod-usb-acm` itself.

```sh
apk update
# server
apk add --allow-untrusted /tmp/dualguard-server-*.apk /tmp/luci-app-dualguard-[0-9]*.apk
# client
apk add --allow-untrusted /tmp/dualguard-[0-9]*.apk /tmp/luci-app-dualguard-client-*.apk
```

`--allow-untrusted` is necessary because single files are not signed. For the same reason, “Upload Package” in LuCI does not accept them. Then log out of LuCI and in again, so that the new menu entry appears. For German pages, also install `luci-i18n-dualguard-de` or `luci-i18n-dualguard-client-de`.

## Setting up the server

1. Under VPN → DualGuard → Settings, enter the public address of the router, tick “Turn on the server” and save.
2. Under Users, add a user for every device. The page shows the profile together with the QR code for the authenticator app only at that moment. The QR code is available again later, the profile is not.

Without LuCI:

```sh
uci set dualguard.server.endpoint=vpn.example.com
uci set dualguard.server.enabled=1
uci commit dualguard
/etc/init.d/dualguard-server restart
dualguard-server user add max-laptop --address auto
```

**Devices without a second factor:** When you add a user, there are also the modes Basic and WireGuard. Their own networks, allowed destinations, routes and DNS are in the settings under “Devices without a second factor”, [explanation](../../README.en.md#settings-for-devices-without-a-second-factor).

**Private IPv6 addresses:** The package only sets up NAT to the Internet for the networks of the VPN. If the server has a single address with `/128` instead, the networks of the users need a rule of their own in LuCI under Network → Firewall → NAT Rules. For IPv4, the zone `wan` does this.

All other commands from the [README](../../README.en.md) work as well. `logread -e dualguard-server` shows the log.

## Setting up the client

1. On the server, add a user for the router and allow hardware keys for it: in LuCI under “Rules for second factors” of the user, or with `dualguard-server user 2fa NAME --allow hardware_key`.
2. On the router, add the profile under VPN → DualGuard client and connect once with a TOTP code.
3. Plug in the YubiKey or prepare the [TPM](#tpm-in-the-router), and choose “Create key…”. The key is made in this hardware and does not leave it.
4. Choose “Set up for the profile…” and confirm with a new code. The code used for the login is not accepted a second time.

From then on, the router logs in by itself, also after a reboot and after the end of a session. Nobody has to enter anything or touch the YubiKey. “Disconnect” pauses that until you connect again. Without a hardware key, only the login with a code works.

- **YubiKey:** It needs the PIV function and firmware 4.3 or newer. DualGuard uses the PIV slot 95 (retired 20) and leaves the common slots 9a to 9e alone. OTP and FIDO continue to work.
- **ESP32-C3:** Such a board is a cheap replacement, and the page “ESP32-C3” writes the firmware. The [description of the firmware](../../firmware/esp32c3/README.en.md) has more about it.
- **Unplugging:** A running session continues without the key until it expires. There is no new one until the key is back.
- **Network behind the router:** At first, the zone `vpn` lets `lan` into the VPN. The server only knows the address of the router, so the traffic gets NAT, and nobody in the VPN reaches the router or its network. If there is another zone with this name already, it is called `dgclient`.
- **DNS:** If all traffic goes through the VPN, the router asks the DNS servers of the VPN. Otherwise it asks them only for the domains in the settings and those in `DNSDomains` of the server.

Without LuCI:

```sh
dualguard import router.dgconf
dualguard up router
dualguard hardware-key create
dualguard hardware-key add
```

`dualguard hardware-key` shows the available keys and their profiles, `logread -e dualguard` the log.

## TPM in the router

A TPM 2.0 in the router replaces the YubiKey. It has to be turned on in the setup of the BIOS, where Intel often calls it “PTT”. It also needs a driver, and VPN → DualGuard client says at the TPM which one:

```sh
apk update
apk add --allow-untrusted /tmp/kmod-dualguard-tpm-crb-*.apk   # CRB, mostly a TPM in the processor
apk add kmod-tpm-tis                                          # TIS, mostly a separate chip
```

From the [repository](REPOSITORY.en.md), `apk add kmod-dualguard-tpm-crb` is enough. After a few seconds, you can create a key on the page.

- **What it protects against:** A copy of the profile or the backup is not enough for a login, and neither is the disk without the router. Whoever takes the whole router also has the key. Then block the user on the server.
- **What stays:** The key is in the TPM at the handle 0x81006447. It survives reboots, upgrades and a new installation of OpenWrt.
- **What deletes it:** Clearing the TPM in the setup of the BIOS, and sometimes an update of the BIOS. Then connect once with a code and set up a new key.
- **Owner password:** If another system has set one in the TPM, DualGuard cannot create a key. Only clearing the TPM in the setup of the BIOS helps. That also deletes the keys of other systems, for example for BitLocker.
- **New versions of OpenWrt:** `kmod-dualguard-tpm-crb` has the driver for every kernel of OpenWrt 25.12 up to the version in the name of the package. A newer kernel needs a newer package. So only upgrade OpenWrt once the package with that version exists. Otherwise the TPM is missing until the package is updated, and until then only the login with a code works.

## Firewall of the server

- **Incoming:** While the server runs, UDP 51820 and 51821 are open from the zone `wan`, and TCP 443 if passkeys or the VPN over TLS are on. The rules follow the settings. “Open the ports in the firewall” turns them off.
- **TCP 443:** LuCI has this port. The server therefore listens on 8446, and the firewall forwards port 443 of the public address to it. LuCI stays available at the address in the LAN. If a port forward of your own already leads from 443 to another computer, only one of them works.
- **What VPN users reach:** That is up to the zone `dualguard` under Network → Firewall. At first, it is `lan` and `wan`, and only the DNS server of the router itself. For LuCI and SSH through the VPN, set “Input” of this zone to “accept”.
- **IPv6:** Private IPv6 addresses of the VPN get NAT on their way to the Internet.

## Files

| File | Content |
| --- | --- |
| `/etc/config/dualguard` | Settings. At each start, the service writes them to the section `[Server]` of `local.conf` |
| `/etc/dualguard/server.conf` | Keys and users. Settings that LuCI does not have, such as `PostUp`, belong in its section `[Server]` |
| `/etc/dualguard/local.conf` | Made from the settings. Other sections such as `[Sync]` stay |
| `/etc/dualguard/state` | Passkeys, Touch ID, Windows Hello, security keys, hardware keys and certificates |
| `/etc/config/dualguard-client` | Settings of the client |
| `/etc/dualguard/profiles` | Profiles of the client |
| `/etc/dualguard/hardware.json` | Profile that stays connected with the hardware key |

All these files are part of the backup of LuCI and survive an update of OpenWrt. **The packages themselves are missing after an update of OpenWrt.** `dualguard-updates` gets them back from the [repository](REPOSITORY.en.md), otherwise you have to install them again.

Removing the packages removes the service and the firewall zone. The files in `/etc/config` and `/etc/dualguard` stay.

## Limits

- The packages only exist for x86_64.
- `luci-app-dualguard` has no page for a [standby server](../../README.en.md#standby-server). `dualguard-server sync` copies everything by hand, the package does not schedule it.
- After a reboot of the router, all users have to log in again, after a restart of the service they do not.

## Building and testing

```sh
packaging/openwrt/build.sh 1.4.0                     # needs Docker and Go
DIST=/tmp/next packaging/openwrt/build.sh 1.4.1
sudo test/openwrt.sh openwrt/rootfs:x86-64-25.12.6 bin dist /tmp/next
```

`test/openwrt-client.sh` runs OpenWrt in QEMU with an imitated YubiKey at the USB. With `TPM=crb` or `TPM=tis`, it uses an imitated TPM instead. With `TPM=tis`, it also runs on GitHub for every pull request. `packaging/openwrt/tpm-crb/build.sh` builds `kmod-dualguard-tpm-crb` and downloads the SDK of every version of OpenWrt 25.12 for that.
