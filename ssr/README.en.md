# DualGuard on the Session Smart Router

[Deutsch](README.md) | **English**

The plugin `128T-dualguard` runs the DualGuard server on Session Smart Routers (SSR). You configure it on the conductor like any other part of the router. The conductor then creates the interface, services and service routes, and installs the server on the router.

**What has been tested:** The data model fits SSR 7.2.5. Installation, operation, the failure of a node and removal were tested on Oracle Linux 9 with a simulated SSR, also with Juniper's original network scripts. It also runs on a real HA router.

## Setup

**1. Install the plugin on the conductor.** The package `128T-dualguard-VERSION-BUILD.x86_64.rpm` is under [Releases](https://github.com/majes-git/dualguard/releases/latest). With two conductor nodes, install it on both. The restart interrupts the conductor, not the routers.

```sh
dnf install ./128T-dualguard-*.x86_64.rpm
systemctl restart 128T
```

The package contains the server. The routers get it from the conductor and need no Internet access for it.

**2. Only for passkeys: put the certificate and its key on the router.** Without passkeys you can skip this, and the [conductor makes a certificate](#certificate-of-the-rest-api) for the REST API. On an HA router, the same files go on both nodes.

```sh
mkdir -p /etc/tls
cp vpn.pem /etc/tls/cert.pem
install -m 600 vpn.key /etc/tls/key.pem
```

Only the path belongs in the configuration, because every router can read the data that the conductor hands out for plugins. A new certificate takes effect without a restart.

**3. Configure the router and commit.** Adapt names, addresses and tenants.

```
config
    authority
        router  vpn-router
            dualguard
                endpoint         vpn.example.com
                tunnel-subnet    10.0.0.0/24
                tunnel-tenant    vpn.corp
                passkey          true
                tls-cert         /etc/tls/cert.pem
                tls-key          /etc/tls/key.pem

                advanced
                    additional-route  10.1.0.0/16
                    dns-server        10.1.1.53
                    issuer            Example
                    api-access        netadmin
                exit
            exit
        exit
    exit
exit
```

The tenants must exist. In the GUI, the settings are on the page of the router behind the button “DualGuard Settings”, and the advanced ones there behind “Advanced Settings”. After the commit, the conductor applies the state to the router.

**4. Create a token for the management program**, on the router:

```sh
dualguard-server token add management
```

Everything else is then done through the [REST API](../README.en.md#rest-api) on TCP port 8444 of the public address. The conductor does not know the users and does not change them.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | `false` removes the server from the router. Keys and users stay |
| `endpoint` | required | Public name or address of the server, for the profiles and the [service addresses](#service-addresses) |
| `port`, `login-port` | `51820`, `51821` | UDP ports |
| `tunnel-subnet` | required | Network of the users in the VPN. The server gets the first address, and the clients reach the network through the VPN. With a single address like `10.0.0.1/32`, the users come from the networks in `tenant-mapping` |
| `tunnel-tenant` | | Tenant of the users in `tunnel-subnet`. Required without `tenant-mapping` |
| `loopback-address` | `169.254.141.4/30` | Internal network between SSR and server. The second node uses the next network of the same size |
| `passkey` | `false` | Allow [passkeys](../README.en.md#passkeys). Opens TCP 443 |
| `tls-cert`, `tls-key` | `tls.certificate` and `tls.key` in `/etc/128technology/dualguard` | Files with the certificate and its key on the router. If they are missing and passkeys are off, the [certificate from the conductor](#certificate-of-the-rest-api) is used |

In the GUI behind "Advanced Settings", in the PCLI directly below `dualguard`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `service-address` | | Additional [service addresses](#service-addresses) with prefix, like `203.0.113.10/32` |

Below `advanced`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `tenant-mapping` | | [Tenants for networks of the users](#tenants-by-department) |
| `additional-route` | | More networks that the clients reach through the VPN. `0.0.0.0/0` sends all traffic there |
| `dns-server` | | DNS servers for the clients |
| `dns-domain` | | [Only names in these domains](../README.en.md#dns-only-for-some-domains) go to `dns-server`. Without an entry or with a full tunnel, all of them do |
| `api-access` | | Tenants that may reach the REST API. Without an entry, nobody can |
| `issuer` | `VPN` | Name in the authenticator app |
| `mtu` | `1420` | MTU of the VPN |
| `client-scripts` | `false` | Allow the clients to run [their own scripts](../README.en.md#scripts-when-connecting). The commands themselves are on the clients |
| `client-metric` | | [Metric of the tunnel](../README.en.md#metric-on-windows) on Windows clients |
| `forbidden-factor` | | [Second factors](../README.en.md#forbidding-second-factors) that are forbidden for all: `passkey`, `touch-id`, `windows-hello`, `security-key`. The REST API sets exceptions for single users. Without `passkey true`, there are no passkeys at all |
| `basic-subnet` | | [Separate networks for devices without a second factor](#devices-without-a-second-factor) |
| `basic-route` | | Networks that devices without a second factor reach through the VPN, instead of `tunnel-subnet` and `additional-route` |
| `basic-dns-server` | | DNS servers for these devices, instead of `dns-server` |
| `basic-dns-domain` | | Domains for these DNS servers, only in Basic mode, instead of `dns-domain` |
| `session-lifetime` | `12` | Hours until the next login |
| `web-url` | `https://ENDPOINT` | Address of the page for passkeys |

A change restarts the server. Existing sessions continue after a short interruption. Everyone has to log in again only when `port` or `tunnel-subnet` changes and after a reboot of a router with a single node.

The generated `device-interface`, its `network-interface` and its network namespace are named `dualguard` on every node. The services are named `dualguard-ROUTER` and `dualguard-ROUTER-api`. The first service is public. To change a generated element, set `override-generated true` on it.

## Service addresses

On every commit, the conductor determines the IPv4 addresses of `endpoint`, with DNS if it is a name. Together with the entries in `service-address`, they become the address of the generated services.

- **The address changes in DNS:** It applies from the next commit with a change. Without a commit, the service keeps the old one.
- **DNS does not answer:** The conductor uses the addresses from the last commit and writes a warning to its log. If it does not know any yet and `service-address` is missing, it rejects the commit with a message.
- **The conductor sees other addresses in DNS than the clients**, for example internal ones: Enter the public ones in `service-address`.
- **IPv6:** The plugin does not use AAAA records, because the network between the SSR and the server only supports IPv4.

## Tenants by department

`tenant-mapping` gives networks of the users their own tenants. This way, the SSR can have different rules for each department:

```
dualguard
    endpoint         vpn.example.com
    tunnel-subnet    10.10.20.1/32

    advanced
        tenant-mapping  10.10.21.0/24
            tenant  sales.corp
        exit

        tenant-mapping  10.10.22.0/24
            tenant  tech.corp
        exit
    exit
exit
```

- **Single address in `tunnel-subnet`**, as here: It only belongs to the server. Each new user gets an address or a network, for example `10.10.21.0/24` for the next free address in it. `auto` is not possible. Enter every network that you use here. A user with another address can log in, but the SSR has no tenant for them. See [Addresses of the users](../README.en.md#addresses-of-the-users).
- **Network in `tunnel-subnet`**, for example `10.10.0.0/16`: The entries must be inside of it. All other addresses belong to `tunnel-tenant`. Without it, users with these addresses have no tenant.
- **Networks inside of each other:** The tenant of the smaller network applies. The plugin takes it out of the larger one, so the generated `network-interface` often has several small networks.
- **Traffic between users:** The clients only send `tunnel-subnet` and `additional-route` through the VPN. If they should reach other departments, add those networks to `additional-route`, too.

Existing users stay valid. Before you change from a network to a single address, their networks need an entry. If the address of the server stays the same, as from `10.0.0.0/24` to `10.0.0.1/32`, they do not have to log in again. For the way back, all users must have addresses from `tunnel-subnet` again, otherwise the server does not start.

## Devices without a second factor

Devices in [Basic mode](../README.en.md#basic-mode-without-a-second-factor) and with the WireGuard app log in without a second factor. With `basic-subnet`, they get their own addresses and so their own tenant:

```
dualguard
    endpoint         vpn.example.com
    tunnel-subnet    10.10.20.0/24
    tunnel-tenant    vpn.corp

    advanced
        basic-subnet    10.10.30.0/24
        basic-route     10.20.0.0/24

        tenant-mapping  10.10.30.0/24
            tenant  phones.corp
        exit
    exit
exit
```

The services for this tenant in the SSR decide what the devices reach. `basic-route` only determines what the clients send into the tunnel. The plugin does not offer `BasicAllow`, the list of allowed destinations in the server itself. If `basic-subnet` is in `tunnel-subnet`, the tenant in `tunnel-tenant` applies without an entry in `tenant-mapping`.

## Certificate of the REST API

If passkeys are off and neither `tls-cert` nor `tls-key` is set, the conductor makes a certificate for each router on a commit and hands it out to all of its nodes. It is valid for `endpoint` and all [service addresses](#service-addresses). If there already are files in the default place on the router, it keeps using those. Passkeys always need a certificate of your own, because browsers do not trust the one from the conductor.

**Trusting the certificate:** Copy `/etc/128technology/dualguard-certificates/ROUTER.pem` from the conductor to the management tool and add the file there as a trusted certificate (CA). It is not secret. With `curl`, this looks like this:

```sh
curl --cacert vpn-router.pem -H "Authorization: Bearer TOKEN" https://203.0.113.10:8444/v1/users
```

- **Key:** It is in `ROUTER.key` next to the certificate, and only root can read it. It is encrypted on its way to the nodes. Only the node itself can read it, with its Salt key.
- **Validity:** The certificate is valid for ten years. In the last year, the next commit renews it. A different address or `endpoint` also leads to a new certificate, which you have to copy again. The key stays the same.
- **New key:** Delete `ROUTER.pem` and `ROUTER.key` on the conductor, change something in the configuration and commit.
- **Two conductor nodes:** Both need the same key. After the first commit, copy the directory `/etc/128technology/dualguard-certificates` from one to the other and commit another change. Otherwise the nodes get different certificates depending on the conductor and do not recognize each other.

## State

- PCLI: `show plugins state router ROUTER detail name 128T-dualguard` lists the users. `connected` means that the client was there within the last three minutes or so, `logged in` that its session is still open but the client is not reachable, for example while the computer sleeps. `show device-interface router ROUTER name dg` shows the state.
- Router: `dualguard-server status` and `journalctl -u dualguard-server`. The line with `ready` shows whether WireGuard in the kernel or the built-in wireguard-go is in use. `dualguard-server version` shows the installed version.
- Router, on each node: `dualguard-server check` shows the state and problems, `dualguard-server user log NAME` the last logins of a user.
- Conductor: `/var/log/128technology/plugins/dualguard.log`
- Settings that have arrived on the router: `dualguard-server config` shows the configuration that the running server uses.

### Commands

These commands are in the PCLI of the conductor and in its GUI, under “Plugins” in the tab “Commands”. The router, the node, the user name and, for `dualguard-add` and `dualguard-add-basic`, the address are input fields, in the PCLI for example `dualguard-kick router ROUTER node NODE max`.

| Command | Effect |
|---|---|
| `dualguard-check` | Version, certificate, connection to the other node and problems, like `dualguard-server check` |
| `dualguard-add` | Adds a user and shows the profile and the TOTP secret once, also as a QR code. The address is required: an IP, a network or `auto`, see [Addresses of the users](../README.en.md#addresses-of-the-users) |
| `dualguard-add-basic` | Adds a device in [Basic mode](../README.en.md#basic-mode-without-a-second-factor) and shows its [one-time code](../README.en.md#import-with-a-one-time-code) once, also as a QR code. The address is required, as for `dualguard-add` |
| `dualguard-log` | Last logins, refused attempts and ended sessions of a user on this node |
| `dualguard-kick` | Ends the session. The user can log in again |
| `dualguard-disable`, `dualguard-enable` | Locks a user out and ends the session, or lets the user in again |
| `dualguard-2fa` | Lists Touch ID, Windows Hello and security keys of a user with their IDs |
| `dualguard-2fa-remove` | Removes one of them by its ID, or all with `all` |

With two nodes, any of them will do for a change, the other one takes it over. Only `dualguard-log` and `dualguard-check` are about a single node. Showing something needs `config-read` for the router, the other commands need `config-write`. New commands appear after a restart of `128T` on the conductor.

`dualguard-add` shows everything as text, because the commands offer no download:

- **Profile:** Copy it into a file whose name ends with `.dgconf`. It contains the private key, which the server does not keep. If the output is lost, only `dualguard-server user reset NAME` on the router helps.
- **TOTP:** The secret can be typed into any authenticator app. The whole QR code has to fit on the screen, so zoom out in the browser. On a dark background it is inverted, which not all apps can read.
- **Handing over:** Send the profile and the TOTP over separate channels.

## HA router

If the router has two nodes, the server runs on both. There is no setting for this. Both servers have the same keys, users, passkeys and sessions and exchange changes at once. So it does not matter on which node you change something and to which one the SSR sends a client. If a node fails, the client continues with the other one after about 15 seconds, without a new login.

- Your own files for `tls-cert` and `tls-key` must be the same on both nodes. The servers recognize each other by the key of the certificate. So replace the key on both shortly after one another.
- The nodes reach each other through the interface that they also use otherwise (`forwarding false`, type `fabric` or `shared`), on TCP port 8446. The plugin opens the port in firewalld for the other node.
- At its first start, a node without a configuration waits up to 30 seconds for the other one, which may already have keys and users. The state is `starting` until then. If the other one cannot be reached, the node starts alone with new keys. With a configuration, it always starts at once.
- If both nodes have started alone, they synchronize as soon as they reach each other. The keys come from the node that already has users, and the other one restarts once for that. So add users on one node only until then. If both already have their own users, they go on separately, and `dualguard-check` explains how to take over one of them.
- A new or replaced node gets everything from the other one.
- After `user reset`, the old credentials stop working on both nodes at once. If the nodes are disconnected, the other one still accepts them until the connection is back.

## Upgrades and removal

- **New version:** Install the new package on the conductor and restart `128T`. The routers get the new server from the conductor. They restart it, and existing sessions continue. In 1.4 the `device-interface` and the `network-interface` were named `dg`, and the `network-interface` on the second node `dg-2`. The next commit replaces them, which interrupts the VPN for a moment. Before that commit, wait until the state with the new version has been applied on all nodes, and change your own entries that refer to the old name, such as service routes. That includes generated elements with `override-generated true`. The way back is the older package and another commit.
- **Image upgrade of the SSR:** The plugin registers its files so that the upgrade keeps them, including keys and users on the routers. This has not been tested. Back up `/etc/128technology/dualguard` and `/var/lib/128technology/dualguard` on the routers first and export the configuration. After an upgrade of the conductor, install the package again.
- **Removal:** Delete `dualguard` from all routers and commit. Only when the state has been applied everywhere, run `dnf remove 128T-dualguard` on the conductor and restart `128T`. The extension of the configuration goes away with the package. If `dualguard` was still configured at that time, it stays, so that the conductor can still read its configuration. In that case, delete `dualguard` from all routers, commit, remove `/var/model/plugins/dualguard.*`, `/var/nodejs/data/presentation/edit/plugins/dualguard*.json` and `/var/plugins/.dualguard.cache`, and restart `128T`. `/etc/128technology/dualguard` and `/var/lib/128technology/dualguard` stay on the routers, `/etc/128technology/dualguard-certificates` on the conductor.

## Migrating from TunSafe

TunSafe clients cannot connect to DualGuard. Every user needs the new app, a new profile and a new QR code. Both servers can run side by side, though:

1. If DualGuard uses the same public address, it needs a different port, for example `port 51822`. It must also have a VPN network of its own.
2. Create the users through the REST API. `"addresses": ["10.0.1.11"]` gives a user a fixed address, for example for a tenant of their own.
3. Once everyone has migrated, remove `ssr-tunsafe` and `update-tunsafe-config` from `/srv/salt/top.sls` and delete the `tunsafe` interface and its service from the SSR configuration.
4. On the router:

```sh
systemctl disable --now ssr-tunsafe
crontab -l | grep -v update-tunsafe-config | crontab -
rm -rf /etc/systemd/system/ssr-tunsafe.service /etc/128technology/plugins/network-scripts/host/tunsafe \
  /var/lib/128technology/kni/host/tunsafe.conf /usr/local/sbin/tunsafe /usr/local/sbin/update-tunsafe-config.bash /var/lib/tunsafe
systemctl daemon-reload
```

`/etc/128technology/tunsafe` stays in case you want to go back.

## Development

`packaging/ssr/build.sh VERSION` builds the package. `test/ssr/plugin_test.py` tests the scripts of the conductor, `test/ssr.sh` everything together in containers. `conductor/` runs on the conductor, `router/` is the Salt state for the routers.
