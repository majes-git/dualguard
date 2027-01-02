# DualGuard

**Deutsch** | [English](README.en.md)

WireGuard-VPN mit Zwei-Faktor-Anmeldung (TOTP) und Post-Quanten-Schlüsseln.

| Teil | Plattform | Bedienung |
| --- | --- | --- |
| `dualguard-server` | Linux | Kommandozeile, auf Wunsch auch im Browser |
| `dualguard` | Linux | Kommandozeile |
| DualGuard | Windows 10/11 | Symbol in der Taskleiste und Fenster, dazu `dualguard.exe` |
| DualGuard | macOS 12 oder neuer | Symbol in der Menüleiste und Fenster, dazu `dualguard` |

Alle Pakete stehen unter [Releases](https://github.com/majes-git/dualguard/releases/latest).

## Funktionsweise

Das WireGuard-Protokoll bleibt unverändert. Auf der Leitung sind nur normale WireGuard-Pakete zu sehen.

1. **Login-Tunnel** (UDP 51821): Er benutzt den privaten Schlüssel und den Pre-Shared Key aus dem Profil. Er endet im Serverprozess und nicht in einer Netzwerkkarte. Wer nur das Profil hat, erreicht darum nichts außer der Anmeldung.
2. **Anmeldung:** Der Client schickt den TOTP-Code, einen neuen WireGuard-Schlüssel und einen neuen ML-KEM-1024-Schlüssel. Stimmt der Code, trägt der Server den Client für diese Sitzung ein.
3. **Daten-Tunnel** (UDP 51820): Beide Seiten leiten aus ML-KEM den Pre-Shared Key dieses Tunnels ab. Er ist damit durch X25519 und ML-KEM-1024 geschützt. Alle zehn Minuten handeln sie einen neuen Schlüssel aus.

Der Server nutzt WireGuard im Linux-Kernel, falls vorhanden, sonst wireguard-go. Windows nutzt den offiziellen Treiber WireGuardNT und den Tunnel-Code des offiziellen Clients, macOS nutzt wireguard-go.

**Post-Quanten-Kryptografie:** Für WireGuard v2 gibt es noch keine Spezifikation (Stand Dezember 2026). Bis dahin ist der Pre-Shared Key der vorgesehene Platz für einen Post-Quanten-Schlüssel, und genau dort setzt DualGuard an. Das Protokoll trägt eine Versionsnummer, damit ein späterer Wechsel möglich ist.

## Server einrichten

```sh
sudo apt install ./dualguard-server_*_amd64.deb
sudo dualguard-server init --endpoint vpn.example.com --routes "0.0.0.0/0, ::/0" --dns 10.99.0.1
sudo nano /etc/dualguard/server.conf        # PostUp und PostDown, siehe unten
sudo systemctl restart dualguard-server
sudo dualguard-server user add max --address auto  # schreibt max.dgconf und zeigt den QR-Code
```

Unter RHEL, AlmaLinux und Rocky Linux heißt der erste Schritt `sudo dnf install ./dualguard-server-*.x86_64.rpm`. rpm-Pakete starten den Dienst nicht von selbst, nach `init` folgt deshalb `sudo systemctl enable --now dualguard-server`. Für den Client gilt dasselbe mit `dualguard`. Das Server-Paket setzt das Kernelmodul `wireguard` voraus. Der Standard-Kernel von EL9 bringt es mit, auf Session Smart Routern liefert es das Paket `kmod-wireguard`.

Die Firewall muss UDP 51820 und 51821 durchlassen, dazu TCP 51821 auf der Schnittstelle `dg0`. Für Passkeys und das [VPN über TLS](#vpn-über-tls) kommt TCP 443 dazu.

Sollen Clients andere Netze erreichen, braucht der Server zwei Dinge:

- `net.ipv4.ip_forward=1` und für IPv6 `net.ipv6.conf.all.forwarding=1`. Bekommt der Server seine eigene IPv6-Adresse per Router Advertisement, braucht er dann auch `net.ipv6.conf.eth0.accept_ra=2`, sonst verliert er seine Route ins Internet
- Firewall-Regeln in `PostUp` und `PostDown`. Die angelegte `server.conf` enthält sie auskommentiert. Ersetze darin `eth0` durch die Netzwerkkarte zu diesen Netzen. Die Regeln mit `-t nat` sind NAT, für IPv4 und für IPv6. Die anderen lassen den Verkehr durch, wenn die Kette `FORWARD` sonst alles verwirft. Das ist zum Beispiel so, wenn Docker auf dem Server läuft. Eine eigene nft-Tabelle mit `accept` hilft dann nicht, weil das Paket trotzdem an der Kette von Docker scheitert.

Die Uhr des Servers muss stimmen, sonst lehnt er richtige Codes ab. In diesem Fall steht die Abweichung im Protokoll (`journalctl -u dualguard-server`).

Schicke das Profil und den QR-Code auf getrennten Wegen. Das Profil enthält das TOTP-Geheimnis absichtlich nicht. Jedes Gerät braucht einen eigenen Benutzer, zum Beispiel `max-laptop`, denn eine neue Anmeldung beendet die alte Sitzung.

Weitere Befehle: `status`, `kick NAME`, `user list`, `user address NAME LISTE`, `user disable NAME`, `user enable NAME`, `user reset NAME`, `user remove NAME`, `reload`.

`check` zeigt Version, Laufzeit, Zertifikate und die Verbindung zum anderen Server eines Paars. Darunter stehen Probleme, zum Beispiel ein abgelaufenes Zertifikat, eine Änderung, die noch einen Neustart braucht, oder ein altes Programm, das nach einem Update weiterläuft. Gibt es welche, ist der Exit-Code 1.

**Sitzung beenden:** Beendet `kick`, `user disable`, `user reset` oder `user remove` eine Sitzung, meldet der Server das dem Client durch den Tunnel, bevor er ihn sperrt. Der Client zeigt dann sofort, dass eine neue Anmeldung nötig ist. Geht die Meldung verloren, fragt der Client nach rund 30 Sekunden am Anmeldeport nach. Dafür müssen Server und Client neuer als Version 1.4.6 sein, sonst dauert es gut drei Minuten. Nach `kick` darf sich der Benutzer neu anmelden, ein Router mit [Hardware-Schlüssel](packaging/openwrt/README.md) tut das von selbst. `user disable` sperrt ihn dauerhaft.

`user log NAME` zeigt die letzten Anmeldungen, abgelehnten Versuche und beendeten Sitzungen eines Benutzers aus dem Journal, höchstens 30 Tage alt. `--lines 50` zeigt mehr als die üblichen 20 Zeilen. Jeder Server eines Paars kennt nur seine eigenen Meldungen.

`user disable` sperrt einen Benutzer: Seine Sitzung endet, und er kommt nicht mehr ins VPN. Profil, TOTP, Passkeys, Touch ID, Windows Hello und Sicherheitsschlüssel bleiben erhalten und gelten nach `user enable` wieder. In `server.conf` steht dafür `Disabled = yes` beim Benutzer.

**Gerät verloren:** `user reset max` macht alle Zugangsdaten eines Benutzers ungültig. Seine Sitzung endet sofort. Das alte Profil, TOTP, Passkeys, Touch ID, Windows Hello und Sicherheitsschlüssel gelten nicht mehr. Der Befehl schreibt ein neues Profil (`--out DATEI` ändert den Namen) und zeigt einen neuen QR-Code für die Authenticator-App. Name, Adresse und eine Sperre mit `user disable` bleiben. Ein [WireGuard-Gerät](#wireguard-app-ohne-zweiten-faktor) bekommt ein neues Profil, ein Benutzer ohne TOTP braucht danach einen Link von `user passkey`. Der [Standby-Server](#standby-server) übernimmt die Änderung beim nächsten Abgleich.

### Adressen der Benutzer

Beim Anlegen braucht jeder Benutzer eine Angabe zur Adresse, in der CLI mit `--address`, in der REST-API mit `addresses`. Möglich sind drei Arten, auch gemischt mit Komma getrennt:

| Angabe | Wirkung |
| --- | --- |
| `auto` | Die nächste freie Adresse aus den Netzen in `Address`, je eine für IPv4 und IPv6. Neben anderen Angaben ergänzt `auto` nur die fehlende IP-Version |
| `10.10.21.11` | Genau diese Adresse |
| `10.10.21.0/24` | Die nächste freie Adresse aus diesem Netz |

`Address` unter `[Server]` bestimmt, welche Adressen erlaubt sind, für IPv4 und IPv6 getrennt:

- **Netz**, zum Beispiel `10.99.0.1/24`: Die Adressen müssen in einem der Netze liegen, und `auto` ist möglich.
- **Einzelne Adresse**, zum Beispiel `10.10.20.1/32` oder `fd12::1/128`: Benutzer können beliebige Adressen haben, und `auto` gibt es dafür nicht. So bekommt zum Beispiel jede Abteilung ihr eigenes Netz. Der Server legt für jeden Benutzer eine Route auf `dg0` an.

```sh
sudo dualguard-server init --endpoint vpn.example.com --address 10.10.20.1/32
sudo dualguard-server user add anna --address 10.10.21.0/24     # Vertrieb, nächste freie Adresse
sudo dualguard-server user add ben --address 10.10.22.11        # Technik, feste Adresse
sudo dualguard-server user address ben 10.10.21.0/24            # wechselt die Abteilung
```

`user address` beendet die Sitzung, das Profil bleibt gültig. Nur [WireGuard-Geräte](#wireguard-app-ohne-zweiten-faktor) brauchen die neue Adresse auch in ihrem Profil. Passt die bisherige Adresse zur neuen Angabe, behält sie der Benutzer.

**Firewall-Regeln nach Abteilung:** Eine Firewall hinter dem Server sieht die Adressen der Benutzer nur ohne NAT. Lass dafür in `PostUp` und `PostDown` die Regeln mit `-t nat` weg und richte im Netz dahinter eine Route zu den Netzen der Benutzer über den Server ein. Mit einer einzelnen Adresse enthält die angelegte `server.conf` für diese IP-Version kein NAT. Wer es für den Weg ins Internet braucht, ergänzt für jedes Netz eine Zeile wie `iptables -t nat -A POSTROUTING -s 10.10.21.0/24 -o eth0 -j MASQUERADE`.

Eine Änderung an `Address` braucht einen Neustart. Ändert sich dabei die erste Adresse, müssen sich alle neu anmelden.

### IPv4 und IPv6

`init` legt für das VPN zwei Netze an: `10.99.0.1/24` und ein zufälliges privates IPv6-Netz. Eigene Netze gibt man mit `--address "10.1.0.1/24, fd12:3456:789a::1/64"` an. Mit `--address auto` bekommt ein neuer Benutzer die nächste freie Adresse aus beiden Netzen und kann im Tunnel IPv4 und IPv6 gleichzeitig benutzen. Hat der Server selbst kein IPv6, bleibt es bei IPv4.

**Bestehende Server** behalten ihre Netze. IPv6 kommt so dazu:

1. In `server.conf` unter `[Server]` ein IPv6-Netz hinten an `Address` anhängen, zum Beispiel `Address = 10.99.0.1/24, fd12:3456:789a::1/64`. `Routes` muss die gewünschten IPv6-Netze enthalten, etwa `::/0`.
2. Jedem vorhandenen Benutzer eine Adresse aus diesem Netz geben: `user address NAME auto` behält die IPv4-Adresse und ergänzt IPv6.
3. Forwarding und Firewall-Regeln für IPv6 wie oben einrichten und den Server neu starten.

Die Benutzer melden sich danach neu an, ihre Profile bleiben gleich. Nur [WireGuard-Geräte](#wireguard-app-ohne-zweiten-faktor) brauchen die neue Adresse auch in ihrem Profil.

**Erreichbarkeit des Servers:** `Endpoint` darf ein Name mit IPv4- und IPv6-Adresse sein. Der Client nimmt zuerst IPv4. Antwortet dort nach vier Sekunden niemand, versucht er IPv6. In einem Netz ohne IPv4 nimmt er gleich IPv6. Das gilt auch für das [VPN über TLS](#vpn-über-tls). Eine bestehende Sitzung bleibt bei ihrer Adresse, nach einem Wechsel in ein Netz mit nur der anderen IP-Version muss man sich also neu verbinden.

| Einstellung in `[Server]` | Vorgabe | Bedeutung |
| --- | --- | --- |
| `SessionLifetime` | `12h` | Danach ist ein neuer Code nötig |
| `KeyRenewal` | `10m` | Abstand der ML-KEM-Erneuerung |
| `Port`, `LoginPort` | 51820, 51821 | UDP-Ports |
| `Routes`, `DNS`, `MTU` | | Erhält der Client bei der Anmeldung. Ist `DNS` gesetzt, beantwortet es alle Anfragen |
| `DNSDomains` | | [DNS nur für bestimmte Domains](#dns-nur-für-bestimmte-domains): Nur Namen aus diesen Domains gehen an die Server aus `DNS` |
| `WebURL`, `WebListen`, `WebTLS` | | Siehe „Passkeys“ |
| `RequireTPM` | `yes` | Siehe „Touch ID und Windows Hello ohne Browser“ |
| `RequireYubiKey` | `no` | Siehe [Hardware-Schlüssel ohne Benutzer](#hardware-schlüssel-ohne-benutzer) |
| `Forbid2FA` | | Siehe „Zweite Faktoren verbieten“ |
| `Fallback` | `no` | Siehe „VPN über TLS“ |
| `ClientCommands` | `no` | `yes` erlaubt den Clients eigene Skripte, siehe [Skripte beim Verbinden](#skripte-beim-verbinden) |
| `ClientMetric` | | Metrik des Tunnels auf Windows-Clients, 1 bis 9999, siehe [Metrik unter Windows](#metrik-unter-windows) |
| `APIListen`, `APITLS` | | Siehe „REST-API“ |
| `UIListen`, `UITLS` | | Siehe „Management-UI“ |
| `PostUp`, `PostDown` | | Shell-Befehle, `%i` ist die Schnittstelle |

`reload` übernimmt nur Benutzer, API-Tokens, den Zugang zur Management-UI, `RequireTPM`, `RequireYubiKey` und `Forbid2FA`. Andere Änderungen brauchen einen Neustart.

`config` zeigt die Konfiguration, mit der der laufende Server arbeitet, im Format der `server.conf`. Darin stehen auch die Einstellungen aus `local.conf` und alle Vorgaben. Änderungen, die noch einen Neustart brauchen, erscheinen noch nicht. Statt der Schlüssel, TOTP-Geheimnisse und Hashes steht dort `(hidden)`, `config --secrets` zeigt auch sie.

**Neustart und Upgrade:** Bestehende Sitzungen laufen weiter, auch beim Einspielen eines neuen Pakets. Der neue Prozess übernimmt die Schlüssel der Sitzungen aus `/run/dualguard-server/sessions.json` und meldet sich von selbst bei den Clients. Diese merken nur eine kurze Unterbrechung. Neue `Routes`, `DNS` und `MTU` erhalten sie erst bei der nächsten Anmeldung. Neu anmelden muss man sich nach einem Neustart des Rechners, wenn sich `Port` oder die erste Adresse in `Address` ändert und wenn der eigene Eintrag geändert wurde. Einzelne Sitzungen beendet `kick NAME`, alle zusammen dieser Weg:

```sh
sudo systemctl stop dualguard-server
sudo rm /run/dualguard-server/sessions.json
sudo systemctl start dualguard-server
```

Für Session Smart Router gibt es ein [Plugin](ssr/README.md), für OpenWrt [Pakete für Server und Client mit Seiten in LuCI](packaging/openwrt/README.md).

## Passkeys

Statt eines TOTP-Codes kann ein Passkey die Anmeldung bestätigen, zum Beispiel per Touch ID, Windows Hello oder Handy. Dafür öffnet der Client eine Seite des Servers im Browser. Der Server braucht eine Domain mit TLS-Zertifikat:

```ini
[Server]
WebURL = https://vpn.example.com
```

| Einstellung | Vorgabe | Bedeutung |
| --- | --- | --- |
| `WebURL` | | Öffentliche Adresse der Anmeldeseite. Ohne sie gibt es keine Passkeys |
| `WebListen` | `:443` | Adresse und Port, auf denen der Server lauscht |
| `WebTLS` | `auto` | `auto` holt ein Zertifikat von Let's Encrypt und stimmt deren Nutzungsbedingungen zu. Dafür muss TCP 443 der Domain zu diesem Server führen. `off` ist für einen Reverse Proxy auf demselben Rechner. Zwei Pfade stehen für Zertifikat und Schlüssel |
| `WebPort` | wie `WebListen` | Öffentlicher Port, falls ein Router einen anderen Port auf `WebListen` umleitet. Er steht dann in der Adresse für das [VPN über TLS](#vpn-über-tls) |

Hinter einem Reverse Proxy sieht das so aus: `WebListen = 127.0.0.1:8443` und `WebTLS = off`.

Danach braucht der Server einen Neustart. Die Benutzer richten ihre Passkeys selbst ein:

1. Mit dem TOTP-Code verbinden.
2. In der App „2FA einrichten“ → „Passkey…“ wählen, unter Linux `dualguard passkey`.
3. Mit einem neuen Code bestätigen. Der Code der Anmeldung gilt kein zweites Mal, also auf den nächsten warten.
4. Der Browser öffnet die Seite des Servers, auf der man den Passkey anlegt. Der Link gilt zehn Minuten und nur einmal.

| Passkey einrichten | Anmelden |
| --- | --- |
| ![Seite des Servers: Passkey einrichten](docs/de/passkey-register.png) | ![Seite des Servers: Am VPN anmelden](docs/de/passkey-login.png) |

Für Benutzer ohne TOTP erzeugt der Administrator mit `sudo dualguard-server user passkey max` einen Link. Er gilt 24 Stunden und nur einmal. `--remove` löscht alle Passkeys des Benutzers. Wer die Zeile `TOTP` eines Benutzers aus der Konfiguration entfernt, lässt für ihn nur noch Passkeys und bereits eingerichtetes [Touch ID, Windows Hello](#touch-id-und-windows-hello-ohne-browser) oder [Sicherheitsschlüssel](#sicherheitsschlüssel-ohne-browser) zu.

Ein Passkey gehört fest zur Domain. Ändert sie sich, müssen alle Benutzer neue Passkeys einrichten.

## Touch ID und Windows Hello ohne Browser

Auf einem Mac mit Touch ID und einem PC mit Windows Hello geht die Anmeldung auch direkt in der App, ohne Browser, Domain und `WebURL`. Der Server braucht dafür nur mindestens dieselbe Version wie die App. Die Benutzer richten es selbst ein:

1. Mit dem TOTP-Code verbinden.
2. In der App „2FA einrichten“ → „Touch ID…“ oder „Windows Hello…“ wählen und mit einem neuen Code bestätigen.

Beim nächsten Verbinden fragt der Computer sofort nach dem Finger, unter Windows je nach Einrichtung auch nach Gesicht oder PIN. Wer das abbricht, bekommt die gewohnte Abfrage mit Code und Passkey. Dasselbe passiert, wenn der Deckel des Macs zu ist oder der Server diesen Computer nicht kennt.

- **Schlüssel:** Der private Schlüssel bleibt im Sicherheitschip, also in der Secure Enclave des Macs oder im TPM des PCs. Der Server speichert in `biometrics.json` nur den öffentlichen, dazu den Namen des Computers und das Datum. Bei jeder Anmeldung unterschreibt der Computer eine neue Zufallszahl.
- **Neuer Fingerabdruck:** Kommt auf dem Mac ein Finger dazu oder fällt einer weg, gilt der Schlüssel nicht mehr. Dann verbindet man sich mit dem Code und richtet Touch ID neu ein. Unter Windows bleibt der Schlüssel gültig, dort genügt immer auch die PIN.
- **Zurücksetzen:** Benutzer entfernen ihre Schlüssel in der App mit „2FA zurücksetzen…“ selbst. Der Knopf erscheint bei bestehender Verbindung, sobald Touch ID, Windows Hello oder ein Sicherheitsschlüssel eingerichtet ist. Er entfernt alle davon, auch die anderer Computer, und verlangt eine Bestätigung mit Touch ID, Windows Hello, dem Sicherheitsschlüssel oder einem neuen TOTP-Code. Passkeys, TOTP und die laufende Sitzung bleiben. Benutzer ohne TOTP sehen den Knopf nicht, weil sie danach nichts neu einrichten könnten.
- **Entfernen durch den Administrator:** `sudo dualguard-server user biometrics max` listet die Computer eines Benutzers, `--remove ID` löscht einen und `--remove all` alle. Das geht auch in der Management-UI und über die REST-API. Eine laufende Sitzung endet dadurch nicht, dafür gibt es `kick`.
- **Ohne TOTP:** Zum Einrichten braucht es einen TOTP-Code. Benutzer, die nur Passkeys haben, können Touch ID und Windows Hello deshalb nicht einrichten.

**TPM-Pflicht für Windows Hello:** Windows legt den Schlüssel notfalls auch ohne TPM in Software ab. Deshalb verlangt der Server beim Einrichten einen Nachweis: Der TPM bestätigt, dass der Schlüssel in ihm entstanden ist und ihn nicht verlassen kann, und ein Zertifikat von Microsoft bestätigt den TPM. Beim ersten Mal holt Windows dieses Zertifikat aus dem Internet. Fehlt der Nachweis, etwa auf einem PC ohne TPM oder in mancher virtuellen Maschine, scheitert nur das Einrichten. Code und Passkey gehen weiter.

```ini
[Server]
RequireTPM = no
```

lässt auch Schlüssel ohne Nachweis zu, `reload` übernimmt die Änderung. Die Management-UI und `user biometrics` kennzeichnen sie. Steht die Einstellung wieder auf `yes`, gelten sie nicht mehr.

- **Was der Nachweis nicht sagt:** Er belegt, wo der Schlüssel liegt, aber nicht, dass Windows vor jeder Unterschrift nach Gesicht, Finger oder PIN fragt. Darauf muss man sich wie bei jeder App auf den Computer verlassen.
- **Widerruf:** Der Server lehnt TPMs ab, deren Aussteller Microsoft gesperrt hat. Die Sperrliste schickt Windows mit, der Server braucht dafür kein Internet. Eine Liste für einzelne TPMs gibt es nicht.

## Sicherheitsschlüssel ohne Browser

Auch ein FIDO2-Sicherheitsschlüssel wie ein YubiKey kann die Anmeldung bestätigen, ohne Browser, Domain und `WebURL`. Er braucht eine FIDO2-PIN oder einen Fingerabdrucksensor. Einmal eingerichtet, funktioniert er an jedem Computer, auf dem dasselbe Profil importiert ist, unter Windows, macOS und Linux.

1. Mit dem TOTP-Code verbinden.
2. In der App „2FA einrichten“ → „Sicherheitsschlüssel…“ wählen, unter Linux `dualguard security-key`.
3. Die PIN des Schlüssels eingeben und ihn berühren, dann mit einem neuen Code bestätigen.

Zum Anmelden wählt man in der Abfrage des Codes „Sicherheitsschlüssel verwenden“. Danach merkt sich die App das für dieses Profil und fragt beim nächsten Mal sofort danach. Wer abbricht, bekommt wieder die Abfrage des Codes. Ist auf dem Computer auch Touch ID oder Windows Hello eingerichtet, kommt das zuerst. Auf der Kommandozeile:

```sh
dualguard up max-laptop --security-key
```

- **Schlüssel:** Der private Schlüssel verlässt den Sicherheitsschlüssel nie. Der Server speichert in `biometrics.json` den öffentlichen, die Kennung, den Namen des Computers beim Einrichten und das Datum. DualGuard belegt keinen der begrenzten Plätze für Passkeys auf dem Schlüssel.
- **PIN:** Die Clients legen selbst keine PIN an. Das geht in den Windows-Einstellungen oder mit dem Programm des Herstellers, bei YubiKeys etwa mit dem Yubico Authenticator. Nach acht falschen Eingaben sperrt sich ein Schlüssel. Dann hilft nur, ihn zurückzusetzen, wobei alle seine Zugänge verloren gehen.
- **Mehrere:** Ein Benutzer kann mehrere Schlüssel einrichten, zum Beispiel einen als Reserve.
- **Entfernen:** Wie bei Touch ID und Windows Hello mit „2FA zurücksetzen…“ in der App, unter Linux mit `dualguard reset-2fa`. Der Administrator entfernt Schlüssel mit `user biometrics`, in der Management-UI oder über die REST-API.
- **Passkeys:** Ein Passkey, der im Browser auf dem Sicherheitsschlüssel angelegt wurde, gilt hier nicht. Der Schlüssel muss einmal in der App eingerichtet werden.
- **Hersteller:** Der Server prüft nicht, von welchem Hersteller der Schlüssel stammt. Dass er PIN oder Finger geprüft hat, steht in jeder Unterschrift.
- **Linux:** Der angemeldete Benutzer am Bildschirm darf den Schlüssel in der Regel direkt verwenden. Sonst, etwa über SSH, braucht es `sudo`.

## Hardware-Schlüssel ohne Benutzer

Ein Router oder Server hat niemanden, der einen Code eingibt oder einen Knopf drückt. Ihn meldet ein Schlüssel an, der in einem YubiKey (PIV), einem [ESP32-C3](firmware/esp32c3/README.md) oder dem TPM 2.0 des Geräts steckt und ihn nicht verlassen kann. Der Client für Linux und [OpenWrt](packaging/openwrt/README.md#client-einrichten) unterstützt das. Eine Kopie des Profils reicht dann nicht für die Anmeldung.

Weil dabei kein Mensch zustimmt, muss man es am Server für jeden Benutzer einzeln erlauben:

```sh
sudo dualguard-server user 2fa router --allow hardware_key
```

Auf dem Client folgt nach der Anmeldung mit einem Code:

```sh
dualguard hardware-key create   # erzeugt den Schlüssel in der Hardware
dualguard hardware-key add      # trägt ihn am Server ein, mit einem neuen Code
```

Danach hält der Client das Profil verbunden, auch nach einem Neustart. `dualguard hardware-key auto off` schaltet das ab. `RequireYubiKey = yes` in `[Server]` nimmt nur Schlüssel an, die laut Zertifikat von Yubico in einem YubiKey entstanden sind. Ein ESP32-C3 oder TPM kann das nicht nachweisen. `dualguard-server user biometrics NAME` zeigt die Schlüssel eines Benutzers und löscht sie.

## Zweite Faktoren verbieten

Jeder zweite Faktor außer TOTP lässt sich verbieten, für alle Benutzer oder für einzelne:

```ini
[Server]
Forbid2FA = passkey, touch_id

[User]
Name = max-laptop
Allow2FA = passkey
Forbid2FA = security_key
```

Die Namen sind `passkey`, `touch_id`, `windows_hello`, `android_biometrics` (Fingerabdruck oder Gesicht in der App für Android) und `security_key`. `hardware_key` ist immer verboten und braucht `Allow2FA`, siehe [Hardware-Schlüssel ohne Benutzer](#hardware-schlüssel-ohne-benutzer). Die Einstellung am Benutzer geht vor: `Allow2FA` ist eine Ausnahme von der Regel für alle, `Forbid2FA` verbietet zusätzlich etwas. Alles andere richtet sich nach `[Server]`. Im Beispiel verlieren alle Benutzer Passkeys und Touch ID. `max-laptop` behält Passkeys, darf aber keine Sicherheitsschlüssel benutzen.

Nach einer Änderung in der Datei übernimmt `sudo dualguard-server reload` sie. Für einzelne Benutzer gibt es auch einen Befehl. Ohne Optionen zeigt er, was gilt. `none` entfernt eine Regel:

```sh
sudo dualguard-server user 2fa max-laptop --forbid security_key --allow passkey
```

Auch die [REST-API](#rest-api) ändert beides. Die Management-UI zeigt nur an, was für einen Benutzer verboten ist.

- **Wirkung:** Der Server lehnt Anmeldung und Einrichtung ab, egal welche Version die App hat. Auch „2FA zurücksetzen…“ lässt sich damit nicht mehr bestätigen, mit einem Code aber schon. Die App fragt dann nach dem Code. Noch offene Links für Passkeys enden.
- **Gelöscht wird nichts:** Schon eingerichtete Passkeys und Schlüssel funktionieren wieder, sobald die Regel weg ist.
- **Laufende Sitzungen** gehen weiter, bis sie ablaufen. `kick NAME` beendet eine vorzeitig.
- **TOTP** lässt sich nicht verbieten, weil die Einrichtung der anderen einen Code braucht. Benutzer ohne TOTP brauchen Passkeys. Der Befehl und die API lehnen es deshalb ab, ihnen Passkeys zu verbieten. Nach einer Änderung in der Datei nennt das Protokoll diese Benutzer.
- **Passkeys auf anderen Geräten:** `passkey` steht für jede Anmeldung im Browser, auch wenn der Browser dafür Touch ID, Windows Hello oder einen Sicherheitsschlüssel benutzt. Die anderen vier Namen stehen nur für die Anmeldung in der App ohne Browser.

## VPN über TLS

Gastnetze und öffentliche WLANs sperren oft alles außer Webseiten. Für diesen Fall kann der Server das VPN zusätzlich über TCP 443 anbieten:

```ini
[Server]
Fallback = yes
```

Danach braucht der Server einen Neustart. Der Weg teilt sich den Port mit der Passkey-Seite und benutzt deren Einstellungen `WebListen` und `WebTLS`. Eine Domain ist nicht nötig: Ohne `WebURL` gilt die Adresse aus `Endpoint`, und der Server erzeugt sich selbst ein Zertifikat.

**UDP bleibt der Normalfall.** Der Client nimmt TLS nur, wenn der Server bei der Anmeldung vier Sekunden lang nicht über UDP antwortet oder wenn UDP während einer Sitzung ausfällt. Der Wechsel in einer laufenden Sitzung dauert etwa 20 Sekunden und braucht keinen neuen Code. Spätestens nach einigen Minuten prüft der Client, ob UDP wieder geht, und wechselt zurück. Ob TLS in Gebrauch ist, zeigt der Zusatz `(TLS)` hinter der Serveradresse, im Client und in `dualguard-server status`.

**Profile:** Neue Profile enthalten die Adresse als `Fallback`. Bestehende Profile erhalten sie bei der nächsten Anmeldung über UDP. Clients vor dieser Funktion können neue Profile nicht importieren, bitte zuerst aktualisieren. `Fallback = off` im Profil schaltet den Weg für diesen Client ab.

**Sicherheit:** In der TLS-Verbindung stecken dieselben WireGuard-Pakete wie sonst in UDP. Verschlüsselung und Prüfung des Servers bleiben Aufgabe von WireGuard. Deshalb prüft der Client das TLS-Zertifikat nicht. Der Server beantwortet Anfragen nur, wenn sie seinen öffentlichen Schlüssel aus dem Profil kennen.

**Reverse Proxy:** Er muss WebSocket durchlassen und darf ruhige Verbindungen nicht vorzeitig beenden. Für nginx:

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

**Grenzen:** TLS ist bei Paketverlust deutlich langsamer als UDP. In Netzen mit Anmeldeseite muss man sich dort zuerst anmelden. Netze, die nur einen eingetragenen HTTP-Proxy zulassen, funktionieren nicht.

## WireGuard-App ohne zweiten Faktor

Ein Smartphone oder ein anderes Gerät kann sich auch mit der normalen WireGuard-App verbinden. Dafür legt man es ausdrücklich als WireGuard-Gerät an:

```sh
sudo dualguard-server user add max-phone --address auto --wireguard    # schreibt max-phone.conf und zeigt den QR-Code
```

Den QR-Code scannt man mit der App, oder man importiert dort die `.conf`. In der Management-UI wählt man beim Anlegen den Modus WireGuard, in der REST-API gibt es das Feld `wireguard`.

- **Kein zweiter Faktor:** Wer die Datei, den QR-Code oder das entsperrte Gerät hat, kommt ins VPN. Das Gerät bleibt zugelassen, bis man es mit `user disable` sperrt oder mit `user remove` entfernt. `kick`, TOTP und Passkeys gibt es dafür nicht. Alle anderen Benutzer brauchen weiterhin ihren zweiten Faktor.
- **Schlüssel:** Der Pre-Shared Key ist fest. DualGuard handelt mit dem Gerät keinen neuen ML-KEM-Schlüssel aus. Wer die `.conf` kennt, kennt auch diesen Schlüssel, gegen Quantencomputer schützt er dann nicht mehr.
- **`TunnelKey`:** Mit dem ersten Gerät bekommt der Daten-Tunnel einen dauerhaften Schlüssel in `server.conf`. Bestehende Sitzungen laufen dabei weiter. Wer die Zeile entfernt oder ändert, macht alle `.conf`-Dateien ungültig.
- **Vorgaben des Servers:** `Endpoint`, `Port`, `Routes`, `DNS` und `MTU` stehen fest in der `.conf`. Für Adressen, erreichbare Ziele, Routen und DNS gelten die [Einstellungen für Geräte ohne zweiten Faktor](#einstellungen-für-geräte-ohne-zweiten-faktor), falls sie gesetzt sind. Ändern sie sich auf dem Server, muss man das im Gerät nachtragen. Ohne gespeicherten privaten Schlüssel legt man das Gerät dafür neu an.
- **Standby-Server:** Die Geräte funktionieren dort ohne neue Einrichtung, sobald der Hostname auf ihn zeigt. Die App löst den Namen nur beim Verbinden auf, man muss also einmal aus- und wieder einschalten. Beide Server brauchen eine Version, die WireGuard-Geräte kennt.

`status` zeigt für Geräte statt des Sitzungsendes `never (WireGuard device)`.

## Modus Basic ohne zweiten Faktor

Jedes Profil hat einen von drei Modi:

| Modus | Client | Zweiter Faktor | Einstellungen |
| --- | --- | --- | --- |
| WireGuard | die normale WireGuard-App | keiner | stehen fest in der `.conf` |
| Basic | DualGuard ab 2.0 | keiner, die Verbindung läuft nicht ab | kommen bei jedem Verbinden vom Server |
| Strong | DualGuard | bei jeder Anmeldung | kommen bei jeder Anmeldung vom Server |

Basic passt zu Diensten, die auch ohne VPN sicher genug wären, zum Beispiel E-Mail. Jedes Gerät bekommt einen eigenen Benutzer:

```sh
sudo dualguard-server user add max-phone --address auto --basic    # schreibt max-phone.dgconf
```

Wer das Profil oder das entsperrte Gerät hat, kommt ins VPN, bis man den Benutzer mit `user disable` sperrt oder mit `user remove` entfernt. Wie bei WireGuard-Geräten ist der Pre-Shared Key fest und steht ein `TunnelKey` in `server.conf`. Nach einem [Import per Einmal-Code](#import-per-einmal-code) stammt der Pre-Shared Key aus einem Austausch mit ML-KEM.

### Einstellungen für Geräte ohne zweiten Faktor

Diese Einstellungen in `[Server]` gelten für die Modi Basic und WireGuard. Alle sind optional und gelten nach einem Neustart:

```ini
[Server]
BasicAddress = 10.99.1.0/24
BasicAllow = 10.20.0.15, 10.20.0.16
BasicRoutes = 10.20.0.0/24
BasicDNS = 10.20.0.53
BasicDNSDomains = mail.example.com
```

| Einstellung | Wirkung |
| --- | --- |
| `BasicAddress` | Netze, aus denen `auto` die Adressen für diese Geräte nimmt. Andere Benutzer bekommen mit `auto` keine Adresse daraus. Ein Netz außerhalb von `Address` geht auch. Ohne diese Zeile kommen die Adressen aus `Address`. Von Hand geht jede freie Adresse aus beiden |
| `BasicAllow` | Adressen und Netze, die diese Geräte durch das VPN erreichen. Alles andere verwirft der Server, auch wenn jemand die Routen im Client ändert. Zu den DNS-Servern geht außerdem immer Port 53. Ohne diese Zeile schränkt DualGuard nichts ein |
| `BasicRoutes` | Ersetzt `Routes`. Ohne diese Zeile sind es die Ziele aus `BasicAllow`, sonst `Routes`. Die DNS-Server kommen von selbst dazu |
| `BasicDNS` | Ersetzt `DNS`. `none` lässt dem Gerät seine eigenen DNS-Server |
| `BasicDNSDomains` | Ersetzt [`DNSDomains`](#dns-nur-für-bestimmte-domains). `all` schickt alle Namen ins VPN. Wirkt nur im Modus Basic, denn die WireGuard-App kennt das nicht |

**WireGuard-Geräte:** `BasicRoutes` und `BasicDNS` landen beim Anlegen oder mit `user reset` in der `.conf`. Spätere Änderungen wirken dort erst mit einer neuen Datei. `BasicAllow` setzt dagegen der Server durch, auch für Geräte, die es schon gibt. Ihre Adresse behalten sie.

**Einschränkung nur auf der Firewall:** Ohne `BasicAllow` reicht ein eigenes Netz in `BasicAddress`, an dem die Firewall dahinter die Geräte erkennt. Der Server darf ihre Adressen dann nicht mit NAT verstecken, also keine `MASQUERADE`-Regel in `PostUp`. Mit NAT braucht ein Netz außerhalb von `Address` dort eine eigene Regel.

**`BasicAllow` braucht `nft`** aus dem Paket `nftables`. Die Regeln stehen in einer eigenen Tabelle `dualguard-dg0` und verwerfen nur, andere Regeln auf dem Server gelten weiter. Lassen sie sich nicht setzen, startet der Server nicht.

### Import per Einmal-Code

Ein Profil enthält den privaten Schlüssel. Mit `--code` verlässt dieser nie das Gerät. Das geht mit Basic und Strong:

```sh
sudo dualguard-server user add max-phone --address auto --basic --code    # zeigt Text und QR-Code
sudo dualguard-server user reset max-phone --code                         # neuer Code, der alte Zugang endet
```

In der [Management-UI](#management-ui) macht das der Knopf „Einmal-Code mit QR-Code…“ beim Benutzer. Den QR-Code scannt man mit DualGuard auf dem Smartphone.

Den Text speichert man als Datei mit der Endung `.dgconf` (oder gleich mit `--out DATEI`) und importiert sie wie ein Profil. Der Client erzeugt dabei seine Schlüssel und tauscht sie beim Server gegen den Code.

- Der Code gilt **einmal und 24 Stunden lang**. Bis zum Import kann ihn jeder benutzen, der ihn sieht, danach ist er wertlos. War jemand schneller, meldet der Client, dass der Code schon benutzt wurde. Dann hilft `user reset`.
- Beim Import muss der Login-Port des Servers oder das [VPN über TLS](#vpn-über-tls) erreichbar sein.
- Der Server kann den Code und das Profil später nicht noch einmal anzeigen, auch nicht in der Management-UI.
- Den TOTP-Code für Strong scannt man wie bisher getrennt mit der Authenticator-App. Ein Link für einen Passkey geht erst nach dem Import.
- Ältere Clients kennen weder Einmal-Codes noch Basic und lehnen beides beim Import ab.

## Management-UI

Die Benutzer lassen sich auch im Browser verwalten: anlegen und entfernen, Profil herunterladen, QR-Code anzeigen, Link für einen Passkey erzeugen, Sitzung beenden. Die Management-UI ist aus, bis `UIListen` gesetzt ist:

```ini
[Server]
UIListen = :8445
UITLS = /etc/ssl/vpn.pem /etc/ssl/vpn.key
```

```sh
sudo dualguard-server ui setup                  # fragt nach einem Passwort und zeigt den QR-Code
sudo systemctl restart dualguard-server         # nur nach Änderungen in [Server] nötig
```

Danach meldet man sich unter `https://vpn.example.com:8445` mit dem Passwort und einem Code aus der Authenticator-App an.

| Befehl | Wirkung |
| --- | --- |
| `ui setup` | Setzt Passwort und TOTP-Geheimnis neu und zeigt den QR-Code. Bestehende Anmeldungen enden |
| `ui totp` | Zeigt QR-Code und TOTP-Geheimnis noch einmal |
| `ui remove` | Entfernt den Zugang und alle gespeicherten privaten Schlüssel |

![Liste der Benutzer in der Management-UI](docs/de/ui-users.png)

![Ein Benutzer mit Profil und QR-Code](docs/de/ui-user.png)

**Sprache:** Die Seite ist auf Deutsch oder Englisch, je nach Browser. Der Knopf „English“ oder „Deutsch“ oben rechts schaltet um, und der Browser merkt sich die Wahl. In derselben Sprache stehen die Kommentare in den Profilen, die man dort herunterlädt. Die Kommandozeile des Servers ist englisch, auch in den Profilen von `user add`. Bei der REST-API entscheidet das Feld `language`.

**Private Schlüssel:** Solange `UIListen` gesetzt ist, speichert der Server die privaten Schlüssel neuer Benutzer in `server.conf`, auch wenn sie über Kommandozeile oder REST-API angelegt werden. Nur so kann er ein Profil später noch einmal ausgeben. Wer den Server oder die UI übernimmt, hat damit auch die Zugänge aller dieser Benutzer. Für Benutzer aus der Zeit davor fehlt der Schlüssel. Bei ihnen erstellt „Neues Profil…“ einmalig neue Schlüssel. Das alte Profil, die Passkeys, Touch ID, Windows Hello und Sicherheitsschlüssel des Benutzers gelten dann nicht mehr, die Authenticator-App bleibt eingerichtet.

**Erreichbarkeit:** `UITLS` hat dieselben Werte wie `WebTLS` und übernimmt dessen Einstellung, wenn es fehlt. Der Port sollte nicht aus dem ganzen Internet erreichbar sein. Mit der VPN-Adresse des Servers, zum Beispiel `UIListen = 10.99.0.1:8445`, ist die UI nur durch den Tunnel erreichbar. Mit `UIListen = 127.0.0.1:8445` und `UITLS = off` kommt man über einen SSH-Tunnel (`ssh -L 8445:127.0.0.1:8445 SERVER`) oder einen Reverse Proxy auf demselben Rechner heran. Der Proxy muss `X-Forwarded-For` und `X-Forwarded-Proto` setzen.

Nach 30 Minuten ohne Eingabe, nach 12 Stunden und bei einem Neustart des Servers endet die Anmeldung. Nach fünf Fehlversuchen muss die Adresse, von der sie kamen, eine Minute warten, danach jedes Mal doppelt so lange bis zu einer Stunde.

## REST-API

Ein anderes Programm kann die Benutzer über HTTPS verwalten. Die API ist aus, bis `APIListen` gesetzt ist:

```ini
[Server]
APIListen = :8444
APITLS = /etc/ssl/vpn.pem /etc/ssl/vpn.key
```

`APITLS` hat dieselben Werte wie `WebTLS` und übernimmt dessen Einstellung, wenn es fehlt. Ohne TLS (`off`) lauscht die API nur auf `127.0.0.1`. Der Port sollte nur für das Verwaltungsprogramm und den Standby-Server offen sein.

```sh
sudo dualguard-server token add verwaltung      # zeigt das Token einmal an
sudo systemctl restart dualguard-server         # nur nach Änderungen in [Server] nötig

curl -H "Authorization: Bearer $TOKEN" -d '{"name": "max-laptop", "addresses": ["auto"]}' https://vpn.example.com:8444/v1/users
```

| Anfrage | Wirkung |
| --- | --- |
| `GET /v1/users` | Alle Benutzer mit Adresse, Zahl der Passkeys, Touch ID, Windows Hello und Sicherheitsschlüssel (`biometric_keys`) und Verbindung. `connected` heißt, dass der Client in den letzten gut drei Minuten da war. `logged_in` heißt, dass eine Sitzung offen ist, auch wenn der Client gerade nicht erreichbar ist. `enabled` ist bei gesperrten `false`. `forbidden_2fa` nennt die zweiten Faktoren, die der Benutzer nicht benutzen darf, die Regeln für alle eingerechnet |
| `GET /v1/users/NAME` | Ein Benutzer |
| `POST /v1/users` | Legt einen Benutzer an. `name` und `addresses` sind Pflicht. `addresses` ist eine Liste aus [Adressen, Netzen und `auto`](#adressen-der-benutzer), bei nur einer Angabe geht auch `"addresses": "auto"`. `"totp": false` lässt nur Passkeys zu. `"wireguard": true` legt ein [WireGuard-Gerät](#wireguard-app-ohne-zweiten-faktor) ohne zweiten Faktor an, ebenso `"mode": "wireguard"`. `"mode": "basic"` legt ein Gerät im [Modus Basic](#modus-basic-ohne-zweiten-faktor) an. Mit `"import_code": true` enthält die Antwort statt `profile` unter `import` einen [Einmal-Code](#import-per-einmal-code). `"language": "de"` schreibt die Kommentare im Profil auf Deutsch, sonst sind sie englisch. `forbid_2fa` und `allow_2fa` gehen wie bei `PATCH` |
| `PATCH /v1/users/NAME` | `{"enabled": false}` sperrt den Benutzer und beendet seine Sitzung, `{"enabled": true}` lässt ihn wieder zu. Schlüssel, TOTP, Passkeys, Touch ID, Windows Hello und Sicherheitsschlüssel bleiben erhalten. `addresses` ändert die Adressen wie beim Anlegen und beendet die Sitzung, wenn sie danach andere sind. `forbid_2fa` und `allow_2fa` sind Listen [zweiter Faktoren](#zweite-faktoren-verbieten) und ersetzen die des Benutzers, zum Beispiel `{"forbid_2fa": ["passkey"], "allow_2fa": []}` |
| `DELETE /v1/users/NAME` | Entfernt den Benutzer und beendet seine Sitzung |
| `POST /v1/users/NAME/reset` | Für ein verlorenes Gerät: beendet die Sitzung, ersetzt Schlüssel und TOTP-Geheimnis und löscht Passkeys, Touch ID, Windows Hello und Sicherheitsschlüssel. Die Antwort enthält `profile` und `totp_url` wie beim Anlegen. `"language": "de"` und `"import_code": true` sind möglich |
| `POST /v1/users/NAME/totp` | Neues TOTP-Geheimnis, beendet die Sitzung |
| `POST /v1/users/NAME/passkey-link` | Link zum Einrichten eines Passkeys, gilt 24 Stunden. Wartet der Benutzer noch auf seinen Import (`import_until`), ist die Antwort 409 |
| `DELETE /v1/users/NAME/passkeys` | Löscht alle Passkeys des Benutzers |
| `DELETE /v1/users/NAME/biometric-keys/ID` | Löscht Touch ID oder Windows Hello eines Computers oder einen Sicherheitsschlüssel. Ohne `/ID` löscht es alle des Benutzers |
| `DELETE /v1/users/NAME/session` | Beendet die Sitzung |
| `GET /v1/settings` | Die für alle verbotenen zweiten Faktoren als `forbid_2fa` |
| `PATCH /v1/settings` | Ändert sie, zum Beispiel `{"forbid_2fa": ["passkey"]}`. Eine leere Liste erlaubt alles. Steht `Forbid2FA` in `local.conf`, gilt das von dort, und die Antwort ist 409 |

Die Antwort beim Anlegen enthält unter `profile` den Inhalt der Profildatei, bei WireGuard-Geräten den der `.conf` und des QR-Codes, und unter `totp_url` den Inhalt des QR-Codes. Beides gibt die API nur dieses eine Mal heraus. Den privaten Schlüssel speichert der Server nur für die Management-UI. Fehler kommen mit passendem HTTP-Status als `{"error": "…"}`, zum Beispiel 409 für einen vorhandenen Namen.

Änderungen gelten sofort und stehen in `server.conf`. Kommandozeile und API lassen sich darum gemischt verwenden. Weitere Befehle: `token list`, `token remove NAME`.

## Standby-Server

Ein zweiter Server holt sich jede Minute Konfiguration, Benutzer, Passkeys und Schlüssel für Touch ID, Windows Hello und Sicherheitsschlüssel vom ersten. Er bleibt aus, bis er übernehmen soll. Weil er dieselben Schlüssel hat, gelten Profile, TOTP, Passkeys, Touch ID, Windows Hello und Sicherheitsschlüssel dort weiter, ebenso der Zugang zur Management-UI. Beide Server brauchen dieselbe Version von DualGuard.

Auf dem ersten Server muss die REST-API laufen. Er braucht ein eigenes Token für den Standby-Server:

```sh
sudo dualguard-server token add standby --sync
```

Dieses Token gibt alle geheimen Schlüssel des Servers heraus, auch gespeicherte private Schlüssel der Benutzer. Behandle es wie ein Root-Passwort.

Auf dem Standby-Server gehört das Token in `/etc/dualguard/local.conf`:

```ini
[Sync]
From = https://vpn1.example.com:8444
Token = …

# Diese Werte ersetzen die aus der kopierten server.conf.
[Server]
PostUp = …
```

```sh
sudo apt install ./dualguard-server_*_amd64.deb
sudo systemctl disable --now dualguard-server
sudo chmod 600 /etc/dualguard/local.conf
sudo dualguard-server sync                                   # zur Probe
sudo systemctl enable --now dualguard-server-sync.timer
```

`local.conf` wird nie kopiert. In den Abschnitt `[Server]` gehört, was sich zwischen den Servern unterscheidet, etwa `PostUp` mit einer anderen Netzwerkkarte. TLS-Zertifikate aus eigenen Dateien kopiert DualGuard nicht. Die Adresse in `From` muss der erste Server unter eigenem Namen haben, und sein Zertifikat muss dafür gelten.

**Übernahme:** DualGuard schaltet nicht selbst um. Der erste Server muss aus sein. Dann leitet man den Hostnamen aus den Profilen oder dessen IP-Adresse auf den Standby-Server um und startet ihn:

```sh
sudo systemctl disable --now dualguard-server-sync.timer
sudo systemctl enable --now dualguard-server
```

Alle Benutzer melden sich danach einmal neu an, nur WireGuard-Geräte nicht. Bis zu einer Minute an Änderungen kann fehlen.

**Zurück:** Der alte Server hat jetzt den älteren Stand. Richte ihn zuerst selbst als Standby-Server ein und tausche dann die Rollen.

## Client unter Linux

```sh
sudo apt install ./dualguard_*_amd64.deb
sudo dualguard import max.dgconf
sudo dualguard up          # fragt nach dem Code
sudo dualguard up --passkey  # zeigt einen Link für den Browser auf diesem Rechner
sudo dualguard passkey       # richtet einen Passkey ein, wenn man verbunden ist
sudo dualguard security-key  # richtet einen Sicherheitsschlüssel ein, wenn man verbunden ist
sudo dualguard reset-2fa     # entfernt Touch ID, Windows Hello und Sicherheitsschlüssel des verbundenen Profils
sudo dualguard status
sudo dualguard down
sudo dualguard on-demand NAME  # verbindet ein Profil ohne zweiten Faktor in fremden Netzen von selbst
```

Namen von Profilen dürfen bis zu 48 Zeichen haben: Buchstaben (auch Umlaute), Ziffern, einzelne Leerzeichen und `_.@-`. In der Befehlszeile gehören Namen mit Leerzeichen in Anführungszeichen: `sudo dualguard up "Büro Berlin"`. Benutzernamen auf dem Server bleiben ohne Leerzeichen und Umlaute.

Die Schnittstelle des Clients heißt `dg1`, die eines Servers auf demselben Rechner `dg0`.

Mitglieder der Gruppe `dualguard` können den Client ohne `sudo` bedienen, wenn es die Gruppe beim Start des Dienstes gibt.

## Profile sichern und übertragen

„Exportieren…“ im Hauptfenster (unter macOS das Symbol mit dem Pfeil) und `sudo dualguard export DATEI.zip` speichern alle Profile in einer ZIP-Datei. Darin stehen auch die geheimen Schlüssel. Deshalb muss ein Administrator den Export bestätigen, und die Datei ist mit AES-256 verschlüsselt. Das Passwort braucht mindestens 12 Zeichen. Die Namen der Profile bleiben ohne Passwort lesbar.

Beim Importieren nimmt der Client diese Datei wieder an, ebenso ZIP-Dateien aus den WireGuard-Apps. Was schon vorhanden ist, lässt er aus. Hat ein anderes Profil denselben Namen, bekommt das neue eine Nummer. Zum Entpacken von Hand eignet sich zum Beispiel 7-Zip, die Bordmittel von Windows und macOS kennen AES in ZIP-Dateien nicht unbedingt.

Einrichtungen von Touch ID und Windows Hello gehören zum Gerät und sind nicht enthalten, `commands.conf` auch nicht.

## Client unter Windows und macOS

Installiere das Paket und importiere das Profil (`.dgconf` oder `.conf`) über das Symbol. Beim Verbinden fragt die App nach dem Code oder öffnet den Browser für den Passkey. Ohne Browser geht es auch mit [Touch ID, Windows Hello](#touch-id-und-windows-hello-ohne-browser) oder einem [Sicherheitsschlüssel](#sicherheitsschlüssel-ohne-browser).

**macOS**

![Fenster unter macOS mit bestehender Verbindung](docs/de/macos-connected.png)

| Menüleiste | Verbinden | Passkey einrichten |
| --- | --- | --- |
| ![Menü in der Menüleiste](docs/de/macos-menu.png) | ![Abfrage des Codes unter macOS](docs/de/macos-code.png) | ![Bestätigung mit einem neuen Code unter macOS](docs/de/macos-register.png) |

**Windows**

![Fenster unter Windows mit bestehender Verbindung](docs/de/windows-connected.png)

![Abfrage des Codes unter Windows](docs/de/windows-code.png)

**Hauptfenster:** Zu jedem Profil zeigt es den Zustand (grün: aktiv, grau: inaktiv, orange: im Aufbau, unterbrochen oder Anmeldung nötig), den Public Key dieses Computers und des Servers, den Endpoint und wann es zuletzt verbunden und getrennt wurde. Bei bestehender Verbindung kommen unter anderem DNS-Server und die Zeit seit dem letzten Handshake dazu. „2FA einrichten“ enthält Passkey, Touch ID oder Windows Hello und Sicherheitsschlüssel, soweit Server und Computer sie unterstützen. „2FA zurücksetzen…“ entfernt [diese Schlüssel wieder](#touch-id-und-windows-hello-ohne-browser), Passkeys aber nicht.

**On-Demand:** Ein Profil kann die Verbindung ohne Klick starten, sobald der Computer in ein anderes Netz kommt, entweder überall außer in vertrauten Netzen oder nur in ausgewählten Netzen. Die Einstellung ist anfangs aus und gilt immer nur für ein Profil.

- Braucht das Profil einen zweiten Faktor, fragt die App danach, zum Beispiel mit Touch ID oder Windows Hello. **Bis zur Bestätigung geht der Verkehr am VPN vorbei.** Herkömmliche WireGuard-Profile verbinden sich ohne Frage.
- Mit „In fremden Netzen“ passiert in vertrauten Netzen wie zu Hause oder im Büro nichts. Dafür gibt es „Dem aktuellen Netz vertrauen“.
- Mit „Nur in ausgewählten Netzen“ verbindet sich das Profil nur dort, wo du „Im aktuellen Netz verbinden“ angehakt hast. **Überall sonst bleibt der Verkehr ohne VPN.**
- Beides stellst du ein, während der Computer in dem Netz ist. Es gilt ab dem nächsten Mal.
- Kommt der Computer in ein vertrautes Netz oder verlässt er die ausgewählten Netze, trennt der Client eine Verbindung wieder, die On-Demand gestartet hat, und meldet sie am Server ab. Eine von Hand gestartete Verbindung bleibt bestehen, ebenso jede Verbindung in Netzen, deren Router er nicht erkennt.
- Gefragt wird erst, wenn der Server erreichbar ist, in Gastnetzen also oft erst nach deren Anmeldeseite. Wer die Frage abbricht oder die Verbindung trennt, hat bis zum nächsten Netz Ruhe. Läuft eine Sitzung ab, fragt die App erneut.
- Ein Netz erkennt der Client an IP- und Hardware-Adresse des Routers, nicht am WLAN-Namen. So braucht er keine Ortungsfreigabe, ein fremdes WLAN mit gleichem Namen gilt als anderes Netz, und es klappt auch mit Kabel. Mit einem neuen Router oder an einem anderen Standort musst du das Netz neu hinzufügen. Wer die Hardware-Adresse des Routers kennt, kann sie nachahmen.
- Netze ohne IPv4-Router lösen keine Verbindung aus.
- `dualguard on-demand` zeigt die Netze, `dualguard forget NAME` entfernt eines. `dualguard on-demand NAME --selected`, `trust` und `select` entsprechen den Einstellungen im Fenster. Unter Linux geht On-Demand nur mit WireGuard-Profilen und im Modus Basic, weil dort keine App nach dem zweiten Faktor fragt.

**Protokoll:** Es ist anfangs ausgeblendet, unten im Fenster lässt es sich einblenden. „Leeren“ entfernt die bisherigen Zeilen nur aus dem Fenster, bis die App neu startet. Die Logdatei bleibt unverändert. Dort stehen die Schritte beim Verbinden und Trennen, zum Beispiel die Art der Anmeldung, DNS, Schlüsseltausch, Rückgabewerte von [Skripten](#skripte-beim-verbinden), automatische Trennungen und Fehler. Diese Liste liegt nur im Speicher des Dienstes und beginnt bei jedem Start neu. Alle Benutzer des Clients können sie sehen, die Ausgabe von Skripten aber nur Mitglieder der Administratorengruppe. Schlüssel, Passwörter und Ähnliches ersetzt der Client durch `(hidden)`. Das erkennt nicht jedes Geheimnis, darum sollten Skripte keine ausgeben.

„Über DualGuard…“ im Menü der Apps sowie unter Linux `dualguard version` und `dualguard-server version` zeigen die Version, die verwendete WireGuard-Version und den Link zu diesem Repo.

## Sprache

Alle Clients sprechen Deutsch und Englisch. Die Apps richten sich nach der Systemsprache, der Kommandozeilen-Client unter Linux nach der Locale (`LC_ALL`, `LC_MESSAGES`, `LANG`). Befehle, Optionen und die Namen der Einstellungen sind immer englisch. Skripte, die Ausgaben auswerten, setzen am besten `LC_ALL=C`. Die Kommandozeile des Servers ist englisch, seine Webseiten folgen der Sprache des Browsers.

## Profile bearbeiten

In der App geht das über „Bearbeiten…“, unter Linux mit `dualguard edit NAME`. Die geheimen Schlüssel erscheinen als `(hidden)` und bleiben erhalten, solange man diese Zeilen nicht ändert. Diese Einstellungen ergänzen oder ersetzen die Vorgaben des Servers:

| Einstellung in `[Profile]` | Bedeutung |
| --- | --- |
| `Routes` | Nur diese Netze gehen durch den Tunnel |
| `DNS` | Eigene DNS-Server. `none` behält die DNS-Server des Computers |
| `DNSDomains` | [Nur Namen aus diesen Domains](#dns-nur-für-bestimmte-domains) gehen an die DNS-Server des VPN. `all` schickt alle dorthin |
| `Fallback` | Adresse für das VPN über TLS. Sie kommt vom Server, `off` schaltet den Weg ab |
| `Metric` | Metrik des Tunnels unter Windows, 1 bis 9999. `auto` ignoriert die Vorgabe des Servers |

Änderungen gelten ab der nächsten Verbindung.

### DNS nur für bestimmte Domains

Normalerweise beantworten die DNS-Server des VPN alle Anfragen. Mit `DNSDomains` am Server oder im Profil bekommen sie nur Namen aus den genannten Domains und deren Unterdomains. Alle anderen Anfragen gehen an die DNS-Server des Netzes, in dem der Computer steht:

```ini
DNS = 10.10.20.1
DNSDomains = firma.local, intern.firma.de
```

- **Voller Tunnel:** Geht der gesamte Verkehr durch das VPN, bleibt die Einstellung ohne Wirkung. Der Leckschutz unter Windows sperrt dann andere DNS-Server.
- **Kurze Namen:** `DNSDomains` ergänzt sie nicht. Statt `server` muss man `server.firma.local` eingeben.
- **Linux:** Nötig ist `systemd-resolved`. Ohne es gehen alle Anfragen an das VPN, und im Protokoll steht eine Warnung.
- **Windows:** Der Client trägt die Domains in die Namensauflösungs-Richtlinientabelle (NRPT) ein und entfernt sie beim Trennen. Enthält eine Gruppenrichtlinie eigene Regeln dafür, ignoriert Windows die des Clients. Dann gehen alle Anfragen an das VPN, mit einer Warnung im Protokoll. `nslookup` beachtet diese Regeln nie, zum Prüfen eignet sich `Resolve-DnsName` in der PowerShell.
- **Eigener Resolver:** Programme mit eigenem DNS, etwa Browser mit „Sicherem DNS“, fragen an dieser Einstellung vorbei.
- **Ältere Clients:** Vor 1.6.0 ignorieren sie die Vorgabe des Servers und fragen alles über das VPN. Ein Profil mit dieser Zeile lehnen sie ab.

### Lokales Netz unter Windows

Geht der gesamte Verkehr durch den Tunnel, sperrt Windows alles andere, auch das lokale Netz. Drucker, Netzlaufwerke und RDP von einem Rechner nebenan funktionieren dann nicht. Das Kästchen „Lokales Netz erlauben“ in der App hebt die Sperre für private Adressen auf (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fc00::/7`, `fe80::/10`). Es wirkt sofort, auch bei bestehender Verbindung, und steht im Profil als `LocalNetwork = yes`.

Alles andere bleibt gesperrt, auch DNS-Server im lokalen Netz, solange das VPN einen eigenen DNS-Server vorgibt. Erreichbar sind nur Geräte im selben Subnetz, denn die übrigen privaten Adressen gehen durch den Tunnel. In einem fremden WLAN sollte das Kästchen aus sein.

### Metrik unter Windows

Die Metrik legt fest, welche Netzwerkverbindung Windows bevorzugt, vor allem [welchen DNS-Server es zuerst fragt](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/vpn/vpn-name-resolution). Die kleinere Zahl gewinnt. Ohne Vorgabe hat ein voller Tunnel (`0.0.0.0/0`) die Metrik 0, sonst wählt Windows sie selbst. Mit `ClientMetric = 100` am Server oder `Metric = 100` im Profil kommt das normale Netz in der Regel zuerst. Das Profil hat Vorrang vor dem Server. Welche Metrik gilt und woher sie kommt, steht nach dem Verbinden im Protokoll des Hauptfensters.

Der volle Tunnel und sein Leckschutz bleiben dabei bestehen. Gibt das VPN einen DNS-Server vor, sind andere DNS-Server bei vollem Tunnel weiter gesperrt. Namen aufzulösen kann dann etwas länger dauern. macOS und Linux ignorieren die Metrik.

### Skripte beim Verbinden

Der Client kann beim Verbinden und Trennen Befehle ausführen. Sie laufen mit Systemrechten und stehen deshalb nicht im Profil, sondern in einer Datei, die nur Administratoren ändern können:

| System | Datei |
| --- | --- |
| Windows | `C:\ProgramData\dualguard\commands.conf` (Editor als Administrator starten) |
| macOS | `/Library/Application Support/dualguard/commands.conf` |
| Linux | `/etc/dualguard/commands.conf` |

Der Dienst legt sie beim Start leer an. In Klammern steht der Name des Profils:

```ini
[office]
PostUp = powershell -File C:\Scripts\up.ps1
PreDown = powershell -File C:\Scripts\down.ps1
```

**Erlaubnis:** Bei einem DualGuard-Server laufen die Befehle nur, wenn dort `ClientCommands = yes` steht. Sonst verbindet sich der Client ohne sie und vermerkt das im Protokoll. Bei herkömmlichen WireGuard-Servern reicht die Datei.

| Einstellung | Zeitpunkt |
| --- | --- |
| `PreUp` | Nach der Anmeldung, bevor der Tunnel entsteht |
| `PostUp` | Sobald der Server durch den Tunnel geantwortet hat |
| `PreDown` | Vor dem Trennen, der Tunnel steht noch |
| `PostDown` | Nachdem der Tunnel entfernt ist |

- Jede Einstellung darf mehrfach vorkommen. Die Befehle laufen nacheinander und haben pro Einstellung zusammen 30 Sekunden Zeit.
- Schlägt `PreUp` oder `PostUp` fehl, bricht der Client die Verbindung ab. Fehler in `PreDown` und `PostDown` stehen nur im Protokoll.
- Unter Windows führt `cmd` die Befehle aus, der Name der Schnittstelle steht in `WIREGUARD_TUNNEL_NAME`. Unter macOS und Linux ist es `sh`, und `%i` ist die Schnittstelle, unter macOS aber nicht in `PreUp`.
- Rückgabewerte und Ausgaben stehen im Hauptfenster der App, von jedem Befehl höchstens 50 Zeilen. Vollständig und ungefiltert landen sie im Protokoll des Dienstes, das nur Administratoren lesen können: `C:\ProgramData\dualguard\service.log`, `/var/log/dualguard.log` oder `journalctl -u dualguard`. Unter Windows und macOS beginnt der Dienst nach 1 MB eine neue Datei und behält nur die vorige, mit der Endung `.old`.
- Wer den Client bedienen darf, kann die Befehle durch Verbinden auslösen, aber nicht ändern. Auch Skripte, die ein Befehl aufruft, sollten deshalb nur Administratoren ändern können.
- Stürzt der Dienst ab, laufen `PreDown` und `PostDown` nicht.

![Profil bearbeiten unter macOS](docs/de/macos-editor.png)

![Profil bearbeiten unter Windows](docs/de/windows-editor.png)

Die Pakete sind noch nicht signiert. Windows SmartScreen und macOS Gatekeeper warnen deshalb. Zum Signieren unter macOS setzt man `APP_IDENTITY` und `PKG_IDENTITY` für `packaging/macos/build.sh`.

## Herkömmliche WireGuard-Server

Der Client verbindet sich auch mit normalen WireGuard-Servern. Importiere dazu deren Konfiguration (`.conf`) wie ein anderes Profil, unter Linux mit `dualguard import wg0.conf [NAME]`. Ohne `NAME` heißt das Profil wie die Datei. Beim Verbinden fragt der Client nach keinem Code, denn diese Server kennen **keine zweite Anmeldung** und auch keinen Post-Quanten-Schlüssel von DualGuard. Es ist immer nur ein Profil verbunden.

| Einstellung | Verhalten |
| --- | --- |
| `PrivateKey`, `Address`, `DNS`, `MTU`, `ListenPort` | Wie bei WireGuard, auch mit Suchdomains in `DNS` |
| `PublicKey`, `PresharedKey`, `Endpoint`, `AllowedIPs`, `PersistentKeepalive` | Wie bei WireGuard, auch mit mehreren `[Peer]` |
| `PreUp`, `PostUp`, `PreDown`, `PostDown` | Werden beim Import entfernt, denn der Dienst führt keine Befehle aus fremden Dateien aus. Ein Administrator kann sie [in `commands.conf` eintragen](#skripte-beim-verbinden) |
| `SaveConfig`, `FwMark` | Werden beim Import entfernt |
| `Table` | Nur `auto`, sonst lehnt der Client die Datei ab |
| `Name`, `DNSDomains`, `LocalNetwork`, `Metric` | Ergänzungen von DualGuard, erscheinen beim Bearbeiten |

Der Client meldet eine Verbindung erst, wenn ein Server geantwortet hat. Hostnamen löst er nur beim Verbinden auf. Hat ein Name IPv4- und IPv6-Adressen, nimmt er IPv4, in einem Netz ohne IPv4 dagegen IPv6. Bekommt der Server eine neue Adresse, muss man sich neu verbinden. Den Leckschutz unter Windows gibt es wie beim offiziellen Client nur mit einem einzigen `[Peer]` und `0.0.0.0/0` oder `::/0`.

## Verhalten bei Unterbrechungen

Bricht die Verbindung ab oder läuft die Sitzung ab, bleibt der Tunnel bestehen, bis man sich neu anmeldet oder trennt. So verlässt kein Verkehr unbemerkt das VPN. Nach einem Netzwechsel oder dem Aufwachen verbindet sich WireGuard innerhalb der Sitzung von selbst. Sperrt das neue Netz UDP, wechselt der Client zu TLS, wenn der Server das anbietet.

## Grenzen

- Wer ein Profil stiehlt, kann die Anmeldung dieses Benutzers durch falsche Codes bis zu einer Stunde sperren. Nach fünf falschen Codes dauert die Sperre eine Minute und verdoppelt sich danach.
- Sitzungen und Sperren liegen nur im Speicher des Servers.
- Unter Windows und macOS dürfen alle lokal angemeldeten Benutzer den Client bedienen.
- Es hat noch keine unabhängige Sicherheitsprüfung stattgefunden.

## Entwicklung

```sh
go test ./...
go build -o bin/ ./cmd/dualguard ./cmd/dualguard-server
sudo test/e2e.sh bin                    # Client, Server und LAN in Netzwerk-Namespaces
sudo test/fallback.sh bin               # VPN über TLS, wenn UDP gesperrt ist
sudo test/wireguard.sh bin              # Client mit normalen WireGuard-Servern
sudo test/device.sh bin                 # Server mit einem normalen WireGuard-Client
sudo test/basic.sh bin                  # Modus Basic und Import per Einmal-Code
packaging/linux/build.sh 0.1.0 amd64
packaging/windows/build.sh 0.1.0        # auf Linux, braucht mingw-w64 und nsis
packaging/macos/build.sh 0.1.0          # auf einem Mac
```

„WireGuard“ ist eine eingetragene Marke von Jason A. Donenfeld. Dieses Projekt gehört nicht dazu.

## Lizenz

[MIT](LICENSE)
