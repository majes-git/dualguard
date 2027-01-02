# DualGuard für OpenWrt

**Deutsch** | [English](README.en.md)

Server und Client von DualGuard laufen auch auf einem Router mit OpenWrt (x86_64) ab Version 25.12 und lassen sich in LuCI bedienen:

| Paket | Inhalt |
| --- | --- |
| `dualguard-server` | Server, Dienst, Einstellungen in `/etc/config/dualguard` und Firewall-Zone |
| `luci-app-dualguard` | Seiten in LuCI unter VPN → DualGuard |
| `luci-i18n-dualguard-de` | Deutsche Übersetzung dieser Seiten |
| `dualguard` | Client, Dienst, Einstellungen in `/etc/config/dualguard-client` und Firewall-Zone |
| `luci-app-dualguard-client` | Seiten in LuCI unter VPN → DualGuard-Client |
| `luci-i18n-dualguard-client-de` | Deutsche Übersetzung dieser Seiten |
| `kmod-dualguard-tpm-crb` | Treiber für ein [TPM](#tpm-im-router) mit CRB-Schnittstelle, den OpenWrt nicht mitbringt |
| `dualguard-updates` | Updates aus der [Paketquelle](REPOSITORY.md) und Nachinstallation nach einem Upgrade von OpenWrt |

Server und Client können auf demselben Router laufen.

## Installieren

Am einfachsten geht es über die [Paketquelle](REPOSITORY.md), dann gibt es auch Updates. Ohne sie kopiert man die Dateien auf den Router, zum Beispiel mit `scp -O *.apk root@192.168.1.1:/tmp/`. Der Router braucht Internet, denn er lädt die Kernelmodule `kmod-wireguard` und `kmod-usb-acm` selbst nach.

```sh
apk update
# Server
apk add --allow-untrusted /tmp/dualguard-server-*.apk /tmp/luci-app-dualguard-[0-9]*.apk /tmp/luci-i18n-dualguard-de-*.apk
# Client
apk add --allow-untrusted /tmp/dualguard-[0-9]*.apk /tmp/luci-app-dualguard-client-*.apk /tmp/luci-i18n-dualguard-client-de-*.apk
```

`--allow-untrusted` ist nötig, weil einzelne Dateien nicht signiert sind. Über „Paket hochladen“ in LuCI gehen sie deshalb nicht. Melde dich danach in LuCI einmal ab und wieder an, damit der neue Menüpunkt erscheint. Die Seiten sind deutsch, wenn LuCI unter System → System → Sprache und Aussehen auf Deutsch oder „auto“ steht. Die übrigen Seiten von LuCI übersetzt das Paket `luci-i18n-base-de`.

## Server einrichten

1. Unter VPN → DualGuard → Einstellungen die öffentliche Adresse des Routers eintragen, „Server einschalten“ anhaken und speichern.
2. Unter Benutzer einen Benutzer für jedes Gerät anlegen. Das Profil und den QR-Code für die Authenticator-App zeigt die Seite nur in diesem Moment zusammen. Den QR-Code gibt es später noch einmal, das Profil nicht.

Ohne LuCI:

```sh
uci set dualguard.server.endpoint=vpn.example.com
uci set dualguard.server.enabled=1
uci commit dualguard
/etc/init.d/dualguard-server restart
dualguard-server user add max-laptop --address auto
```

**Geräte ohne zweiten Faktor:** Beim Anlegen eines Benutzers gibt es auch die Modi Basic und WireGuard. Eigene Netze, erlaubte Ziele, Routen und DNS dafür stehen in den Einstellungen unter „Geräte ohne zweiten Faktor“, [Erklärung](../../README.md#einstellungen-für-geräte-ohne-zweiten-faktor).

**Private IPv6-Adressen:** Das NAT ins Internet richtet das Paket nur für die Netze des VPN ein. Hat der Server stattdessen eine einzelne Adresse mit `/128`, brauchen die Netze der Benutzer in LuCI unter Netzwerk → Firewall → NAT-Regeln eine eigene Regel. Bei IPv4 übernimmt das die Zone `wan`.

Alle anderen Befehle aus der [README](../../README.md) gehen auch, das Protokoll zeigt `logread -e dualguard-server`.

## Client einrichten

1. Am Server einen Benutzer für den Router anlegen und ihm Hardware-Schlüssel erlauben: in LuCI beim Benutzer unter „Regeln für zweite Faktoren“, sonst mit `dualguard-server user 2fa NAME --allow hardware_key`.
2. Am Router unter VPN → DualGuard-Client das Profil hinzufügen und einmal mit einem TOTP-Code verbinden.
3. Den YubiKey anstecken oder das [TPM](#tpm-im-router) vorbereiten und „Schlüssel erzeugen…“ wählen. Der Schlüssel entsteht in dieser Hardware und verlässt sie nicht.
4. „Für das Profil einrichten…“ wählen und mit einem neuen Code bestätigen. Der Code der Anmeldung gilt kein zweites Mal.

Danach meldet sich der Router selbst an, auch nach einem Neustart und nach dem Ende einer Sitzung. Niemand muss dafür etwas eingeben oder den YubiKey berühren. „Trennen“ hält das an, bis man wieder verbindet. Ohne Hardware-Schlüssel geht nur die Anmeldung mit einem Code.

- **YubiKey:** Nötig ist die PIV-Funktion und Firmware 4.3 oder neuer. DualGuard benutzt den PIV-Platz 95 (retired 20), die üblichen Plätze 9a bis 9e bleiben unberührt. OTP und FIDO funktionieren weiter.
- **ESP32-C3:** Ein solches Board geht als günstiger Ersatz, die Firmware schreibt die Seite „ESP32-C3“. Mehr dazu steht in der [Beschreibung der Firmware](../../firmware/esp32c3/README.md).
- **Abziehen:** Eine laufende Sitzung geht ohne den Schlüssel weiter, bis sie abläuft. Eine neue gibt es erst, wenn er wieder steckt.
- **Netz hinter dem Router:** Die Zone `vpn` lässt anfangs `lan` ins VPN. Der Server kennt nur die Adresse des Routers, deshalb bekommt der Verkehr NAT, und aus dem VPN kommt niemand auf den Router oder in sein Netz. Gibt es schon eine andere Zone mit diesem Namen, heißt sie `dgclient`.
- **DNS:** Geht der ganze Verkehr durch das VPN, fragt der Router die DNS-Server des VPN. Sonst fragt er sie nur nach den Domains aus den Einstellungen und denen aus `DNSDomains` des Servers.

Ohne LuCI:

```sh
dualguard import router.dgconf
dualguard up router
dualguard hardware-key create
dualguard hardware-key add
```

`dualguard hardware-key` zeigt die vorhandenen Schlüssel und ihre Profile, `logread -e dualguard` das Protokoll.

## TPM im Router

Ein TPM 2.0 im Router ersetzt den YubiKey. Es muss im BIOS-Setup eingeschaltet sein, bei Intel heißt es oft „PTT“. Außerdem braucht es einen Treiber, und welcher das ist, steht unter VPN → DualGuard-Client beim TPM:

```sh
apk update
apk add --allow-untrusted /tmp/kmod-dualguard-tpm-crb-*.apk   # CRB, meist ein TPM im Prozessor
apk add kmod-tpm-tis                                          # TIS, meist ein eigener Chip
```

Aus der [Paketquelle](REPOSITORY.md) genügt `apk add kmod-dualguard-tpm-crb`. Nach wenigen Sekunden lässt sich auf der Seite ein Schlüssel erzeugen.

- **Wovor es schützt:** Eine Kopie des Profils oder der Sicherung reicht nicht für eine Anmeldung, auch nicht der ausgebaute Datenträger. Wer den ganzen Router mitnimmt, hat auch den Schlüssel. Dann muss man den Benutzer am Server sperren.
- **Was bleibt:** Der Schlüssel liegt im TPM unter dem Handle 0x81006447. Er übersteht Neustarts, Upgrades und eine Neuinstallation von OpenWrt.
- **Was ihn löscht:** Das Löschen des TPM im BIOS-Setup, manchmal auch ein BIOS-Update. Danach verbindet man sich einmal mit einem Code und richtet einen neuen Schlüssel ein.
- **Besitzer-Passwort:** Hat ein anderes System im TPM eines gesetzt, kann DualGuard keinen Schlüssel anlegen. Dann hilft nur, das TPM im BIOS-Setup zu löschen. Das löscht auch die Schlüssel anderer Systeme, zum Beispiel für BitLocker.
- **Neue Versionen von OpenWrt:** `kmod-dualguard-tpm-crb` enthält den Treiber für jeden Kernel von OpenWrt 25.12 bis zu der Version, die im Namen des Pakets steht. Für einen neueren Kernel braucht es ein neueres Paket. Mach ein Upgrade von OpenWrt deshalb erst, wenn es das Paket mit dieser Version gibt. Sonst fehlt das TPM, bis das Paket aktualisiert ist, und solange geht nur die Anmeldung mit einem Code.

## Firewall des Servers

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
| `/etc/dualguard/state` | Passkeys, Touch ID, Windows Hello, Sicherheitsschlüssel, Hardware-Schlüssel und Zertifikate |
| `/etc/config/dualguard-client` | Einstellungen des Clients |
| `/etc/dualguard/profiles` | Profile des Clients |
| `/etc/dualguard/hardware.json` | Profil, das mit dem Hardware-Schlüssel verbunden bleibt |

Alle diese Dateien sind in der Sicherung von LuCI enthalten und überstehen ein Update von OpenWrt. **Die Pakete selbst fehlen nach einem Update von OpenWrt.** `dualguard-updates` holt sie aus der [Paketquelle](REPOSITORY.md) zurück, sonst muss man sie neu installieren.

Beim Entfernen der Pakete verschwinden Dienst und Firewall-Zone. Die Dateien in `/etc/config` und `/etc/dualguard` bleiben.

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

`test/openwrt-client.sh` startet OpenWrt in QEMU mit einem nachgebildeten YubiKey am USB. Mit `TPM=crb` oder `TPM=tis` nimmt es stattdessen ein nachgebildetes TPM, mit `TPM=tis` läuft es auch auf GitHub bei jedem Pull Request. `packaging/openwrt/tpm-crb/build.sh` baut `kmod-dualguard-tpm-crb` und lädt dafür von jeder Version von OpenWrt 25.12 das SDK.
