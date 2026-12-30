# Paketquelle für OpenWrt

**Deutsch** | [English](REPOSITORY.en.md)

Die Pakete von DualGuard für OpenWrt 25.12 liegen in einer eigenen, signierten Paketquelle auf GitHub Pages. Jedes Release aktualisiert sie. Das Paket `dualguard-updates` sorgt auf dem Router für Updates und holt die Pakete nach einem Upgrade von OpenWrt zurück.

## Auf dem Router einrichten

Einmalig, per SSH:

```sh
wget -O /etc/apk/keys/dualguard.pem https://majes-git.github.io/dualguard/openwrt/dualguard.pem
echo https://majes-git.github.io/dualguard/openwrt/x86_64/packages.adb >>/etc/apk/repositories
apk update
apk add dualguard-updates dualguard-server luci-app-dualguard luci-i18n-dualguard-de
```

Für den Client heißen die Pakete `dualguard`, `luci-app-dualguard-client` und `luci-i18n-dualguard-client-de`. Pakete, die schon aus einer Datei installiert sind, übernimmt derselbe Befehl. Einstellungen und Benutzer bleiben dabei.

Die Adresse steht mit Absicht nicht in `/etc/apk/repositories.d/customfeeds.list`: Was dort steht, schickt `owut` an den Server von OpenWrt, und der lehnt fremde Paketquellen ab.

## Updates

In LuCI unter VPN → DualGuard-Updates stehen die installierten und die verfügbaren Versionen. „Updates automatisch installieren“ sucht jeden Tag zur gewählten Uhrzeit nach neuen Versionen. Anfangs ist das aus, weil ein Update das VPN neu startet. Aktualisiert werden nur die Pakete von DualGuard. Ohne LuCI:

```sh
uci set dualguard-updates.updates.auto=1
uci set dualguard-updates.updates.time=04:00
uci commit dualguard-updates
reload_config

/usr/libexec/dualguard-updates update   # sofort
```

Das Protokoll zeigt `logread -e dualguard-updates`.

## Upgrade von OpenWrt

Ein neues Image enthält die Pakete nicht. Behält das Upgrade die Einstellungen, installiert der erste Start sie aus der Paketquelle nach und versucht es so lange, bis es klappt. Der Router muss dafür ohne DualGuard ins Internet kommen. Bis es fertig ist, läuft das VPN nicht.

`owut` und „Attended Sysupgrade“ in LuCI bestellen das Image bei einem Server von OpenWrt, der diese Pakete nicht kennt. Sie müssen deshalb aus der Bestellung heraus und kommen danach wie oben zurück:

- **owut:** `owut upgrade --remove "$(/usr/libexec/dualguard-updates packages | tr '\n' ' ')"`
- **Attended Sysupgrade:** unter „Konfiguration“ den erweiterten Modus einschalten und die Pakete mit `dualguard` im Namen aus der Liste löschen.

## Auf GitHub einrichten

Einmalig, für den Besitzer des Repos:

1. Den Schlüssel erzeugen, mit dem die Paketquelle signiert wird. Er gehört nicht ins Repo. Geht er verloren, muss jeder Router den neuen öffentlichen Schlüssel bekommen, also eine Kopie sicher aufheben:

   ```sh
   openssl ecparam -name prime256v1 -genkey -noout -out dualguard-apk.key
   ```

2. Unter [Settings → Pages](https://github.com/majes-git/dualguard/settings/pages) als „Source“ „GitHub Actions“ wählen.
3. Unter [Settings → Environments](https://github.com/majes-git/dualguard/settings/environments) die Umgebung `github-pages` öffnen oder anlegen. „Deployment branches and tags“ auf den Branch `main` beschränken und unter „Environment secrets“ das Secret `APK_SIGNING_KEY` mit dem ganzen Inhalt der Datei anlegen.

Danach veröffentlicht der Workflow [openwrt-repository](../../.github/workflows/openwrt-repository.yml) nach jedem Release die Pakete. Unter „Actions“ lässt er sich auch von Hand starten.

Einmal am Tag prüft er außerdem, ob es eine neue Version von OpenWrt 25.12 gibt. Dann baut und veröffentlicht er `kmod-dualguard-tpm-crb` mit dem Treiber für den neuen Kernel, auch ohne neues Release von DualGuard. GitHub schaltet solche Zeitpläne ab, wenn sich im Repo 60 Tage lang nichts tut, und schreibt vorher eine Mail.

## Testen

```sh
packaging/openwrt/build.sh 1.4.0
DIST=/tmp/next packaging/openwrt/build.sh 1.4.1
sudo test/openwrt-updates.sh openwrt/rootfs:x86-64-25.12.6 dist /tmp/next
```
