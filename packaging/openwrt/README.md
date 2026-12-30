# DualGuard für OpenWrt

**Deutsch** | [English](README.en.md)

Der DualGuard-Server läuft auch auf einem Router mit OpenWrt (x86_64) und lässt sich in LuCI bedienen. Es gibt drei Pakete:

| Paket | Inhalt |
| --- | --- |
| `dualguard-server` | Server, Dienst, Einstellungen in `/etc/config/dualguard` und Firewall-Zone |
| `luci-app-dualguard` | Seiten in LuCI unter VPN → DualGuard |
| `luci-i18n-dualguard-de` | Deutsche Übersetzung dieser Seiten |

OpenWrt 25.12 und neuer braucht die Dateien mit der Endung `.apk`, OpenWrt 24.10 die mit `.ipk`.

## Installieren

Kopiere die Dateien auf den Router, zum Beispiel mit `scp -O *.apk root@192.168.1.1:/tmp/`. Der Router braucht Internet, denn er lädt das Kernelmodul `kmod-wireguard` selbst nach.

```sh
# OpenWrt 25.12
apk update
apk add --allow-untrusted /tmp/dualguard-server-*.apk /tmp/luci-app-dualguard-*.apk /tmp/luci-i18n-dualguard-de-*.apk

# OpenWrt 24.10
opkg update
opkg install /tmp/dualguard-server_*.ipk /tmp/luci-app-dualguard_*.ipk /tmp/luci-i18n-dualguard-de_*.ipk
```

`--allow-untrusted` ist nötig, weil die Pakete nicht signiert sind. Melde dich danach in LuCI einmal ab und wieder an, damit der neue Menüpunkt erscheint. Die Seiten sind deutsch, wenn LuCI unter System → System → Sprache und Aussehen auf Deutsch oder „auto“ steht. Die übrigen Seiten von LuCI übersetzt das Paket `luci-i18n-base-de`.

## Einrichten

1. Unter VPN → DualGuard → Einstellungen die öffentliche Adresse des Routers eintragen, „Server einschalten“ anhaken und speichern.
2. Unter Benutzer einen Benutzer für jedes Gerät anlegen. Das Profil und den QR-Code für die Authenticator-App zeigt die Seite nur in diesem Moment zusammen. Den QR-Code gibt es später noch einmal, das Profil nicht.

Ohne LuCI:

```sh
uci set dualguard.server.endpoint=vpn.example.com
uci set dualguard.server.enabled=1
uci commit dualguard
/etc/init.d/dualguard-server restart
dualguard-server user add max-laptop
```

Alle anderen Befehle aus der [README](../../README.md) gehen auch, das Protokoll zeigt `logread -e dualguard-server`.

## Firewall

- **Eingang:** Solange der Server läuft, sind UDP 51820 und 51821 aus der Zone `wan` offen, dazu TCP 443, wenn Passkeys oder VPN über TLS eingeschaltet sind. Die Regeln folgen den Einstellungen. „Ports in der Firewall öffnen“ schaltet sie ab.
- **TCP 443:** Diesen Port belegt LuCI. Der Server lauscht deshalb auf 8446, und die Firewall leitet Port 443 der öffentlichen Adresse dorthin um. LuCI bleibt unter der Adresse im LAN erreichbar. Führt schon eine eigene Portweiterleitung von 443 zu einem anderen Rechner, geht nur eines von beiden.
- **Was VPN-Benutzer erreichen:** Das bestimmt die Zone `dualguard` unter Netzwerk → Firewall. Anfangs sind es `lan` und `wan`, vom Router selbst nur der DNS-Server. Damit auch LuCI und SSH durch das VPN gehen, stellt man „Eingehend“ dieser Zone auf „annehmen“.
- **IPv6:** Private IPv6-Adressen des VPN bekommen auf dem Weg ins Internet NAT.

## Dateien

| Datei | Inhalt |
| --- | --- |
| `/etc/config/dualguard` | Einstellungen. Der Dienst schreibt sie bei jedem Start in den Abschnitt `[Server]` von `local.conf` |
| `/etc/dualguard/server.conf` | Schlüssel und Benutzer. Einstellungen, die es in LuCI nicht gibt, zum Beispiel `PostUp`, gehören hier in den Abschnitt `[Server]` |
| `/etc/dualguard/local.conf` | Aus den Einstellungen erzeugt. Andere Abschnitte wie `[Sync]` bleiben erhalten |
| `/etc/dualguard/state` | Passkeys, Touch ID, Windows Hello, Sicherheitsschlüssel und Zertifikate |

Beide Orte sind in der Sicherung von LuCI enthalten und überstehen ein Update von OpenWrt. **Die Pakete selbst muss man nach einem Update von OpenWrt neu installieren**, sie stehen in keiner Paketquelle.

Beim Entfernen der Pakete verschwinden Dienst und Firewall-Zone. `/etc/config/dualguard` und `/etc/dualguard` bleiben.

## Grenzen

- Die Pakete gibt es nur für x86_64.
- `luci-app-dualguard` hat keine Seite für einen [Standby-Server](../../README.md#standby-server). Von Hand geht die Übernahme mit `dualguard-server sync`, einen Zeitplan dafür legt das Paket nicht an.
- Nach einem Neustart des Routers müssen sich alle Benutzer neu anmelden, nach einem Neustart des Dienstes nicht.

## Bauen und testen

```sh
packaging/openwrt/build.sh 1.4.0                     # braucht Docker und Go
DIST=/tmp/next packaging/openwrt/build.sh 1.4.1
sudo test/openwrt.sh openwrt/rootfs:x86-64-25.12.6 bin dist /tmp/next
```
