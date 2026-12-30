# DualGuard for OpenWrt

[Deutsch](README.md) | **English**

The DualGuard server also runs on a router with OpenWrt (x86_64), and LuCI can manage it. There are three packages:

| Package | Content |
| --- | --- |
| `dualguard-server` | Server, service, settings in `/etc/config/dualguard` and firewall zone |
| `luci-app-dualguard` | Pages in LuCI under VPN → DualGuard |
| `luci-i18n-dualguard-de` | German translation of these pages |

OpenWrt 25.12 and newer needs the files that end in `.apk`, OpenWrt 24.10 those that end in `.ipk`.

## Installation

Copy the files to the router, for example with `scp -O *.apk root@192.168.1.1:/tmp/`. The router needs Internet access, because it downloads the kernel module `kmod-wireguard` itself.

```sh
# OpenWrt 25.12
apk update
apk add --allow-untrusted /tmp/dualguard-server-*.apk /tmp/luci-app-dualguard-*.apk

# OpenWrt 24.10
opkg update
opkg install /tmp/dualguard-server_*.ipk /tmp/luci-app-dualguard_*.ipk
```

`--allow-untrusted` is necessary because the packages are not signed. Then log out of LuCI and in again, so that the new menu entry appears. For German pages, also install `luci-i18n-dualguard-de`.

## Setup

1. Under VPN → DualGuard → Settings, enter the public address of the router, tick “Turn on the server” and save.
2. Under Users, add a user for every device. The page shows the profile together with the QR code for the authenticator app only at that moment. The QR code is available again later, the profile is not.

Without LuCI:

```sh
uci set dualguard.server.endpoint=vpn.example.com
uci set dualguard.server.enabled=1
uci commit dualguard
/etc/init.d/dualguard-server restart
dualguard-server user add max-laptop
```

All other commands from the [README](../../README.en.md) work as well. `logread -e dualguard-server` shows the log.

## Firewall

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
| `/etc/dualguard/state` | Passkeys, Touch ID, Windows Hello, security keys and certificates |

Both places are part of the backup of LuCI and survive an update of OpenWrt. **The packages themselves have to be installed again after an update of OpenWrt**, because no package feed has them.

Removing the packages removes the service and the firewall zone. `/etc/config/dualguard` and `/etc/dualguard` stay.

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
