# DualGuard on the Session Smart Router

[Deutsch](README.md) | **English**

These Salt states run `dualguard-server` on a Session Smart Router (SSR). They replace [ssr-tunsafe](https://github.com/majes-git/ssr-tunsafe) and work the same way: The server runs in the namespace of a host interface, which is called `dualguard` here.

| State | Effect |
| --- | --- |
| `dualguard` | Installs and starts the server, or sets up the standby router |
| `dualguard.remove-tunsafe` | Removes TunSafe. `/etc/128technology/tunsafe` is kept in case you want to go back |

**What has been tested:** Tested with Salt 3006 on Oracle Linux 9 (the base of SSR 7.x) and AlmaLinux 9 with a simulated SSR, not yet on a real one. The server is a static program without dependencies. It uses WireGuard in the kernel if available, otherwise the built-in wireguard-go. The line with `ready` in `journalctl -u dualguard-server` shows which one is running.

## Setup

All commands run on the conductor. `ROUTER` is the minion ID of the router.

**1. Put the files in place.** The server is in the archive `dualguard-server_VERSION_linux_amd64.tar.gz` from the [build](https://github.com/majes-git/dualguard/actions/workflows/build.yml), at the bottom under “Artifacts”. For ARM routers there is `arm64`, the file is then called `dualguard-server-arm64`.

```sh
cp -r salt/dualguard /srv/salt/
tar -xzOf dualguard-server_*_linux_amd64.tar.gz ./usr/bin/dualguard-server > /srv/salt/dualguard/dualguard-server-amd64
cp salt/pillar.example.sls /srv/pillar/dualguard.sls     # and adapt it
chmod 600 /srv/pillar/dualguard.sls                      # contains the key of the certificate
```

In `/srv/pillar/top.sls`, assign `dualguard` to the router. Add it to `/srv/salt/top.sls` only after the first successful run. From then on, the conductor also restores the server after an upgrade of the router.

**2. Configure the SSR.** The example is derived from the configuration of [128t-tunsafe](https://github.com/majes-git/128t-tunsafe). Adapt names, addresses and tenants.

```
config
    authority
        service  dualguard
            name                  dualguard
            scope                 public
            transport             udp
                port-range  51820
                    end-port  51821
                exit
            exit
            transport             tcp
                port-range  443
                exit
            exit
            address               203.0.113.10
            share-service-routes  false
        exit

        router   vpn-router
            node           node1
                device-interface  dualguard
                    type               host
                    network-namespace  dualguard
                    network-interface  dualguard
                        name             dualguard
                        tenant-prefixes  vpn.corp
                            source-address  10.0.0.0/24
                        exit
                        address          169.254.141.5
                            prefix-length  30
                            gateway        169.254.141.6
                        exit
                    exit
                exit
            exit

            service-route  dualguard
                service-name  dualguard
                nat-target    169.254.141.6
                next-hop      node1 dualguard
                exit
            exit
        exit
    exit
exit
```

- TCP 443 is only needed for passkeys and the VPN over TLS (`Fallback`).
- The REST API (TCP 8444) needs a service of its own that only the management program and the second router may use.
- The SSR takes care of NAT and firewall. `PostUp` and `PostDown` are not needed.
- `tenant-prefixes` must match `Address` in the pillar.

**3. Apply.**

```sh
salt ROUTER state.apply dualguard
```

**4. Create a token for the management program**, on the router, so that it does not end up in Salt's log:

```sh
dualguard-server token add management
```

Everything else is then done through the [REST API](../README.en.md#rest-api). On the router, `dualguard-server status` and `journalctl -u dualguard-server` show the state.

## What Salt manages

The REST API writes users and tokens to `server.conf`. Salt creates this file only once and never changes it. The settings from the pillar are in `local.conf` and take precedence.

A change under `server` in the pillar or a new program restarts the server. Existing sessions continue after a short interruption. Everyone has to log in again only when `Port` or the first address in `Address` changes and after a reboot of the router. The conductor also applies the states on its own when a router connects. A new certificate takes effect without a restart.

`server.conf` and the passkeys are stored in `/etc/128technology/dualguard` and `/var/lib/128technology/dualguard`. Whether an image upgrade of the SSR keeps both directories has not been tested. Back them up first.

## Second router (cold standby)

1. Create a token on the first router: `dualguard-server token add standby --sync`. It gives access to all secret keys.
2. Add `sync` to the pillar of both routers, with `from` set to the REST API of the other one. The token is the same on both. The second router gets `role: standby`, everything else is identical.
3. Set up the first router with `state.apply dualguard`, then the second.

The second router fetches the data of the first one every minute. This runs outside the namespace, so it uses the normal network access of the router. While it is on standby, it reports its `dualguard` interface to the SSR as `down`.

**Switching over:** Swap `role` in both pillars. Then apply the states to the old router first, if it is still running, and to the new one afterwards. Do not switch by hand with `systemctl`, because the next Salt run reverts that. If the old router had failed, it boots with its old role until the conductor reaches it.

After switching over, all users have to log in once more.

If `sync` is set and `server.conf` is missing, the state fails on the active router on purpose. New keys would make all profiles unusable.

## Migrating from TunSafe

TunSafe clients cannot connect to DualGuard. Every user needs the new app, a new profile and a new QR code. Both servers can run side by side, though:

1. Set up DualGuard as described above. If it uses the same public address as TunSafe, it needs a different port, for example `Port: 51822` in the pillar. The service in the SSR must then allow UDP 51821 to 51822.
2. Choose a separate VPN network for DualGuard while both are running. Otherwise the return path to the clients is ambiguous. New addresses also belong in the `tenant-prefixes`.
3. Create the users through the REST API. `"addresses": ["10.0.1.11"]` gives a user a fixed address, for example for a tenant of their own.
4. Once everyone has migrated, remove `ssr-tunsafe` and `update-tunsafe-config` from `/srv/salt/top.sls` and delete the `tunsafe` interface and its service from the SSR configuration.
5. `salt ROUTER state.apply dualguard.remove-tunsafe`

DualGuard does not need the nightly synchronization of users (`update-tunsafe-config`), because changes through the REST API apply immediately.
