# DualGuard on the Session Smart Router

[Deutsch](README.md) | **English**

The plugin `128T-dualguard` runs the DualGuard server on Session Smart Routers (SSR). You configure it on the conductor like any other part of the router. The conductor then creates the interface, services and service routes, and installs the server on the router.

**What has been tested:** The data model fits SSR 7.2.5. Installation, operation, standby and removal were tested on Oracle Linux 9 with a simulated SSR, also with Juniper's original network scripts. The plugin has not run on a real conductor yet, so try it with a test router first.

## Setup

**1. Install the plugin on the conductor.** The package `128T-dualguard-VERSION-1.x86_64.rpm` is in the [build](https://github.com/majes-git/dualguard/actions/workflows/build.yml), at the bottom under “Artifacts”. With two conductor nodes, install it on both. The restart interrupts the conductor, not the routers.

```sh
dnf install ./128T-dualguard-*.x86_64.rpm
systemctl restart 128T
```

The package contains the server. The routers get it from the conductor and need no Internet access for it.

**2. Put the certificate on the router**, for passkeys, REST API and management UI:

```sh
mkdir -p -m 700 /etc/128technology/dualguard
cp vpn.pem /etc/128technology/dualguard/tls.certificate
cp vpn.key /etc/128technology/dualguard/tls.key
chmod 600 /etc/128technology/dualguard/tls.*
```

It does not belong in the configuration, because every router can read the data that the conductor hands out for plugins. A new certificate takes effect without a restart. Without these files, the server gets one from Let's Encrypt if `web-url` is set. The namespace of the server then needs access to the Internet.

**3. Configure the router and commit.** Adapt names, addresses and tenants.

```
config
    authority
        router  vpn-router
            dualguard
                endpoint           vpn.example.com
                service-address    203.0.113.10/32
                address            10.0.0.1/24
                dns-server         10.1.1.53
                issuer             Example
                web-url            https://vpn.example.com
                tls-fallback       true
                api-port           8444

                management-access  netadmin
                    source  netadmin
                exit

                tenant-prefixes    vpn.corp
                    tenant          vpn.corp
                    source-address  10.0.0.0/24
                exit
            exit
        exit
    exit
exit
```

The tenants must exist. After the commit, the conductor applies the state to the router.

**4. Create a token for the management program**, on the router:

```sh
dualguard-server token add management
```

Everything else is then done through the [REST API](../README.en.md#rest-api) or the [management UI](../README.en.md#management-ui). The conductor does not know the users and does not change them.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | `false` removes the server from the router. Keys and users stay |
| `node-name` | | Node that runs the server, only needed with more than one node |
| `endpoint` | required | Public name or address of the server, for the profiles |
| `service-address` | required | Public addresses with prefix. They become the address of the service |
| `address` | required | Address of the server in the VPN with the network of the users |
| `port`, `login-port` | `51820`, `51821` | UDP ports |
| `route` | everything | Networks that the clients reach through the VPN |
| `dns-server` | | DNS servers for the clients |
| `issuer` | `VPN` | Name in the authenticator app |
| `mtu` | `1420` | MTU of the VPN |
| `session-lifetime` | `12` | Hours until the next login |
| `web-url` | | Address for [passkeys](../README.en.md#passkeys). Opens TCP 443 |
| `tls-fallback` | `false` | [VPN over TLS](../README.en.md#vpn-over-tls). Opens TCP 443 |
| `api-port`, `ui-port` | | Ports of the REST API and the management UI. Without a port, they are off |
| `management-access` | | Who may reach these two ports |
| `tenant-prefixes` | | Tenants of the users by their address, also several |
| `neighborhood` | | Alternative: the tenants result from their members in this neighborhood |
| `loopback-address` | `169.254.141.4/30` | Internal network between SSR and server |
| `role`, `sync-from` | `active` | See [Second router](#second-router-cold-standby) |

A change restarts the server. Existing sessions continue after a short interruption. Everyone has to log in again only when `port` or the first `address` changes and after a reboot of the router.

The generated elements are named `dualguard`, `dualguard-ROUTER` and `dualguard-ROUTER-management`. The first service is public. To change a generated element, set `override-generated true` on it.

## State

- PCLI: `show plugins state router ROUTER detail name 128T-dualguard` lists the users, `show device-interface router ROUTER name dualguard` shows the state.
- Router: `dualguard-server status` and `journalctl -u dualguard-server`. The line with `ready` shows whether WireGuard in the kernel or the built-in wireguard-go is in use.
- Conductor: `/var/log/128technology/plugins/dualguard.log`

## Second router (cold standby)

1. Set up the first router as described above, with `api-port` and without `sync-from`.
2. Create a token there: `dualguard-server token add standby --sync`. It gives access to all secret keys. Store it on both routers in `/etc/128technology/dualguard/sync.token` (`chmod 600`).
3. Configure the second router the same way, with `role standby`. On both, `sync-from` is the REST API of the other one, for example `https://vpn2.example.com:8444`. The certificates must be valid for these names, and `management-access` must allow the other router. Commit.

The second router fetches the data of the first one every minute through its normal network access. While it is on standby, its interface `dualguard` is `down`.

**Switching over:** Swap `role` on both routers and commit. All users have to log in once more. If the old router had failed, it boots with its old role until the conductor reaches it. Do not switch by hand with `systemctl`, because the conductor reverts that.

If `sync-from` is set and `server.conf` is missing, the state fails on the active router on purpose. New keys would make all profiles unusable.

## Upgrades and removal

- **New version:** Install the new package on the conductor and restart `128T`. The routers get the new server from the conductor.
- **Image upgrade of the SSR:** The plugin registers its files so that the upgrade keeps them, including keys and users on the routers. This has not been tested. Back up `/etc/128technology/dualguard` and `/var/lib/128technology/dualguard` on the routers first and export the configuration. After an upgrade of the conductor, install the package again.
- **Removal:** Delete `dualguard` from all routers and commit. Only when the state has been applied everywhere, run `dnf remove 128T-dualguard` on the conductor and restart `128T`. `/etc/128technology/dualguard` and `/var/lib/128technology/dualguard` stay on the routers.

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
