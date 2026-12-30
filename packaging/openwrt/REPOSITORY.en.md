# Repository for OpenWrt

[Deutsch](REPOSITORY.md) | **English**

The DualGuard packages for OpenWrt 25.12 are in their own signed repository on GitHub Pages. Every release updates it. On the router, the package `dualguard-updates` takes care of updates and brings the packages back after an upgrade of OpenWrt.

## Setup on the router

Once, over SSH:

```sh
wget -O /etc/apk/keys/dualguard.pem https://majes-git.github.io/dualguard/openwrt/dualguard.pem
echo https://majes-git.github.io/dualguard/openwrt/x86_64/packages.adb >>/etc/apk/repositories
apk update
apk add dualguard-updates dualguard-server luci-app-dualguard
```

For the client, the packages are `dualguard` and `luci-app-dualguard-client`. The same command takes over packages that were installed from a file. Settings and users stay.

The address is not in `/etc/apk/repositories.d/customfeeds.list` on purpose: `owut` sends what is there to the server of OpenWrt, which refuses foreign repositories.

## Updates

In LuCI, VPN → DualGuard updates shows the installed and the available versions. “Install updates automatically” looks for new versions every day at the chosen time. It is off at first, because an update restarts the VPN. Only the DualGuard packages are updated. Without LuCI:

```sh
uci set dualguard-updates.updates.auto=1
uci set dualguard-updates.updates.time=04:00
uci commit dualguard-updates
reload_config

/usr/libexec/dualguard-updates update   # right now
```

`logread -e dualguard-updates` shows the log.

## Upgrade of OpenWrt

A new image does not have the packages. If the upgrade keeps the settings, the first start installs them from the repository, and tries until it works. For this, the router needs Internet access without DualGuard. Until it is done, the VPN does not run.

`owut` and “Attended Sysupgrade” in LuCI order the image from a server of OpenWrt that does not know these packages. They therefore have to be taken out of the order, and come back as described above:

- **owut:** `owut upgrade --remove "$(/usr/libexec/dualguard-updates packages | tr '\n' ' ')"`
- **Attended Sysupgrade:** turn on the advanced mode under “Configuration” and delete the packages with `dualguard` in their name from the list.

## Setup on GitHub

Once, for the owner of the repository:

1. Make the key that signs the repository. It does not belong in the Git repository. If it is lost, every router needs the new public key, so keep a copy in a safe place:

   ```sh
   openssl ecparam -name prime256v1 -genkey -noout -out dualguard-apk.key
   ```

2. Under [Settings → Pages](https://github.com/majes-git/dualguard/settings/pages), choose “GitHub Actions” as the source.
3. Under [Settings → Environments](https://github.com/majes-git/dualguard/settings/environments), open or create the environment `github-pages`. Limit “Deployment branches and tags” to the branch `main`, and add the environment secret `APK_SIGNING_KEY` with the whole content of the file.

From then on, the workflow [openwrt-repository](../../.github/workflows/openwrt-repository.yml) publishes the packages after every release. It can also be started by hand under “Actions”.

Once a day, it also checks whether there is a new version of OpenWrt 25.12. Then it builds and publishes `kmod-dualguard-tpm-crb` with the driver for the new kernel, even without a new release of DualGuard. GitHub turns off such schedules if nothing happens in a repository for 60 days, and sends a mail before that.

## Testing

```sh
packaging/openwrt/build.sh 1.4.0
DIST=/tmp/next packaging/openwrt/build.sh 1.4.1
sudo test/openwrt-updates.sh openwrt/rootfs:x86-64-25.12.6 dist /tmp/next
```
