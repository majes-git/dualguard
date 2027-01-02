# DualGuard auf dem Session Smart Router

**Deutsch** | [English](README.en.md)

Das Plugin `128T-dualguard` betreibt den DualGuard-Server auf Session Smart Routern (SSR). Du konfigurierst ihn auf dem Conductor wie jeden anderen Teil des Routers. Der Conductor legt dann Interface, Services und Service-Routen an und installiert den Server auf dem Router.

**Was geprüft ist:** Das Datenmodell passt zu SSR 7.2.5. Installation, Betrieb, der Ausfall eines Nodes und das Entfernen sind unter Oracle Linux 9 mit einem nachgestellten SSR getestet, auch mit den originalen Netzwerk-Skripten von Juniper. Auf einem echten HA-Router läuft das Plugin ebenfalls.

## Einrichtung

**1. Plugin auf dem Conductor installieren.** Das Paket `128T-dualguard-VERSION-BUILD.x86_64.rpm` liegt unter [Releases](https://github.com/majes-git/dualguard/releases/latest). Bei zwei Conductor-Knoten kommt es auf beide. Der Neustart unterbricht den Conductor, nicht die Router.

```sh
dnf install ./128T-dualguard-*.x86_64.rpm
systemctl restart 128T
```

Das Paket enthält den Server. Die Router bekommen ihn vom Conductor und brauchen dafür kein Internet.

**2. Nur für Passkeys: Zertifikat und Schlüssel auf den Router legen.** Ohne Passkeys kannst du das überspringen, dann [erzeugt der Conductor ein Zertifikat](#zertifikat-der-rest-api) für die REST-API. Bei einem HA-Router kommen dieselben Dateien auf beide Nodes.

```sh
mkdir -p /etc/tls
cp vpn.pem /etc/tls/cert.pem
install -m 600 vpn.key /etc/tls/key.pem
```

In die Konfiguration gehört nur der Pfad, weil jeder Router die Daten lesen kann, die der Conductor für Plugins verteilt. Ein neues Zertifikat gilt ohne Neustart.

**3. Router konfigurieren und Commit ausführen.** Passe Namen, Adressen und Tenants an.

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

Die Tenants müssen vorhanden sein. In der GUI stehen die Einstellungen auf der Seite des Routers hinter der Schaltfläche „DualGuard Settings“, die erweiterten dort hinter „Advanced Settings“. Nach dem Commit wendet der Conductor den State auf den Router an.

**4. Token für das Verwaltungsprogramm anlegen**, auf dem Router:

```sh
dualguard-server token add management
```

Alles Weitere läuft über die [REST-API](../README.md#rest-api) auf TCP-Port 8444 der öffentlichen Adresse. Der Conductor kennt die Benutzer nicht und ändert sie nicht.

## Einstellungen

| Einstellung | Standard | Bedeutung |
| --- | --- | --- |
| `enabled` | `true` | `false` entfernt den Server vom Router. Schlüssel und Benutzer bleiben |
| `endpoint` | erforderlich | Öffentlicher Name oder Adresse des Servers, für die Profile und die [Service-Adressen](#service-adressen) |
| `port`, `login-port` | `51820`, `51821` | UDP-Ports |
| `tunnel-subnet` | erforderlich | Netz der Benutzer im VPN. Der Server bekommt die erste Adresse, die Clients erreichen das Netz durch das VPN. Mit einer einzelnen Adresse wie `10.0.0.1/32` kommen die Benutzer aus den Netzen in `tenant-mapping` |
| `tunnel-tenant` | | Tenant der Benutzer in `tunnel-subnet`. Ohne `tenant-mapping` erforderlich |
| `loopback-address` | `169.254.141.4/30` | Internes Netz zwischen SSR und Server. Der zweite Node benutzt das nächste Netz gleicher Größe |
| `passkey` | `false` | [Passkeys](../README.md#passkeys) erlauben. Öffnet TCP 443 |
| `tls-cert`, `tls-key` | `tls.certificate` und `tls.key` in `/etc/128technology/dualguard` | Dateien mit Zertifikat und Schlüssel auf dem Router. Fehlen sie, gilt ohne Passkeys das [Zertifikat vom Conductor](#zertifikat-der-rest-api) |

In der GUI hinter „Advanced Settings“, in der PCLI direkt unter `dualguard`:

| Einstellung | Standard | Bedeutung |
| --- | --- | --- |
| `service-address` | | Zusätzliche [Service-Adressen](#service-adressen) mit Präfix, etwa `203.0.113.10/32` |

Unter `advanced`:

| Einstellung | Standard | Bedeutung |
| --- | --- | --- |
| `tenant-mapping` | | [Tenants für einzelne Netze der Benutzer](#tenants-pro-abteilung) |
| `additional-route` | | Weitere Netze, die die Clients durch das VPN erreichen. `0.0.0.0/0` leitet den gesamten Verkehr hinein |
| `dns-server` | | DNS-Server für die Clients |
| `dns-domain` | | [Nur Namen aus diesen Domains](../README.md#dns-nur-für-bestimmte-domains) gehen an `dns-server`. Ohne Eintrag oder bei vollem Tunnel gehen alle dorthin |
| `api-access` | | Tenants, die die REST-API erreichen dürfen. Ohne Eintrag erreicht sie niemand |
| `issuer` | `VPN` | Name in der Authenticator-App |
| `mtu` | `1420` | MTU des VPN |
| `client-scripts` | `false` | Den Clients [eigene Skripte](../README.md#skripte-beim-verbinden) erlauben. Die Befehle selbst stehen auf den Clients |
| `client-metric` | | [Metrik des Tunnels](../README.md#metrik-unter-windows) auf Windows-Clients |
| `forbidden-factor` | | [Zweite Faktoren](../README.md#zweite-faktoren-verbieten), die für alle verboten sind: `passkey`, `touch-id`, `windows-hello`, `security-key`. Ausnahmen für einzelne Benutzer setzt die REST-API. Ohne `passkey true` gibt es gar keine Passkeys |
| `basic-subnet` | | [Eigene Netze für Geräte ohne zweiten Faktor](#geräte-ohne-zweiten-faktor) |
| `basic-route` | | Netze, die Geräte ohne zweiten Faktor durch das VPN erreichen, statt `tunnel-subnet` und `additional-route` |
| `basic-dns-server` | | DNS-Server für diese Geräte, statt `dns-server` |
| `basic-dns-domain` | | Domains für diese DNS-Server, nur im Modus Basic, statt `dns-domain` |
| `session-lifetime` | `12` | Stunden bis zur nächsten Anmeldung |
| `web-url` | `https://ENDPOINT` | Adresse der Seite für Passkeys |

Eine Änderung startet den Server neu. Bestehende Sitzungen laufen nach einer kurzen Unterbrechung weiter. Neu anmelden müssen sich alle nur, wenn sich `port` oder `tunnel-subnet` ändert, und nach einem Neustart eines Routers mit nur einem Node.

Das erzeugte `device-interface`, sein `network-interface` und sein Network-Namespace heißen auf jedem Node `dualguard`. Die Services heißen `dualguard-ROUTER` und `dualguard-ROUTER-api`. Der erste Service ist öffentlich. Um ein erzeugtes Element zu ändern, setze darin `override-generated true`.

## Service-Adressen

Der Conductor ermittelt bei jedem Commit die IPv4-Adressen von `endpoint`, bei einem Namen per DNS. Zusammen mit den Einträgen in `service-address` werden sie zur Adresse der erzeugten Services.

- **Die Adresse ändert sich im DNS:** Sie gilt ab dem nächsten Commit mit einer Änderung. Ohne Commit bleibt der Service bei der alten.
- **DNS antwortet nicht:** Der Conductor nimmt die Adressen vom letzten Commit und schreibt eine Warnung in sein Log. Kennt er noch keine und fehlt `service-address`, lehnt er den Commit mit einer Meldung ab.
- **Der Conductor sieht im DNS andere Adressen als die Clients**, zum Beispiel interne: Trage die öffentlichen in `service-address` ein.
- **IPv6:** AAAA-Einträge benutzt das Plugin nicht, weil das Netz zwischen SSR und Server nur IPv4 kann.

## Tenants pro Abteilung

`tenant-mapping` ordnet Netzen der Benutzer eigene Tenants zu. So gelten im SSR für jede Abteilung eigene Regeln:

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

- **Einzelne Adresse in `tunnel-subnet`**, wie hier: Sie gehört nur dem Server. Beim Anlegen bekommt jeder Benutzer eine Adresse oder ein Netz, zum Beispiel `10.10.21.0/24` für die nächste freie Adresse daraus. `auto` ist nicht möglich. Trage hier jedes Netz ein, das du vergibst. Ein Benutzer mit einer anderen Adresse kann sich anmelden, der SSR kennt aber keinen Tenant für ihn. Mehr dazu unter [Adressen der Benutzer](../README.md#adressen-der-benutzer).
- **Netz in `tunnel-subnet`**, zum Beispiel `10.10.0.0/16`: Die Einträge müssen darin liegen. Alle übrigen Adressen gehören zu `tunnel-tenant`. Fehlt er, haben Benutzer mit diesen Adressen keinen Tenant.
- **Netze ineinander:** Es gilt der Tenant des kleineren Netzes. Das Plugin rechnet es aus dem größeren heraus, deshalb stehen im erzeugten `network-interface` oft mehrere kleine Netze.
- **Verkehr zwischen den Benutzern:** Die Clients schicken nur `tunnel-subnet` und `additional-route` durch das VPN. Sollen sie andere Abteilungen erreichen, gehören deren Netze auch in `additional-route`.

Vorhandene Benutzer bleiben gültig. Vor dem Wechsel von einem Netz zu einer einzelnen Adresse brauchen ihre Netze einen Eintrag. Bleibt die Adresse des Servers gleich, etwa von `10.0.0.0/24` zu `10.0.0.1/32`, müssen sie sich nicht neu anmelden. Für den Weg zurück müssen alle Benutzer wieder Adressen aus `tunnel-subnet` haben, sonst startet der Server nicht.

## Geräte ohne zweiten Faktor

Geräte im [Modus Basic](../README.md#modus-basic-ohne-zweiten-faktor) und mit der WireGuard-App melden sich ohne zweiten Faktor an. Mit `basic-subnet` bekommen sie eigene Adressen und damit einen eigenen Tenant:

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

Was die Geräte erreichen, legen im SSR die Services für diesen Tenant fest. `basic-route` bestimmt nur, was die Clients in den Tunnel schicken. `BasicAllow`, die Liste erlaubter Ziele im Server selbst, bietet das Plugin nicht an. Liegt `basic-subnet` in `tunnel-subnet`, gilt ohne Eintrag in `tenant-mapping` der Tenant aus `tunnel-tenant`.

## Zertifikat der REST-API

Sind Passkeys aus und weder `tls-cert` noch `tls-key` gesetzt, erzeugt der Conductor beim Commit für jeden Router ein eigenes Zertifikat und verteilt es an alle Nodes. Es gilt für `endpoint` und alle [Service-Adressen](#service-adressen). Liegen auf dem Router schon Dateien am Standardort, benutzt er weiter diese. Passkeys brauchen immer ein eigenes Zertifikat, weil die Browser dem vom Conductor nicht vertrauen.

**Dem Zertifikat vertrauen:** Kopiere `/etc/128technology/dualguard-certificates/ROUTER.pem` vom Conductor zum Verwaltungsprogramm und trage die Datei dort als vertrauenswürdiges Zertifikat (CA) ein. Sie ist nicht geheim. Mit `curl` sieht das so aus:

```sh
curl --cacert vpn-router.pem -H "Authorization: Bearer TOKEN" https://203.0.113.10:8444/v1/users
```

- **Schlüssel:** Er liegt in `ROUTER.key` neben dem Zertifikat, nur für root lesbar. Zu den Nodes kommt er verschlüsselt. Lesen kann ihn nur der jeweilige Node mit seinem Salt-Schlüssel.
- **Laufzeit:** Das Zertifikat gilt zehn Jahre. Im letzten Jahr erneuert es der nächste Commit. Auch eine andere Adresse oder ein anderer `endpoint` führt zu einem neuen Zertifikat, das du wieder kopieren musst. Der Schlüssel bleibt dabei gleich.
- **Neuer Schlüssel:** Lösche auf dem Conductor `ROUTER.pem` und `ROUTER.key`, ändere etwas an der Konfiguration und führe den Commit aus.
- **Zwei Conductor-Knoten:** Beide brauchen denselben Schlüssel. Kopiere nach dem ersten Commit das Verzeichnis `/etc/128technology/dualguard-certificates` vom einen auf den anderen und führe noch einen Commit mit einer Änderung aus. Sonst bekommen die Nodes je nach Conductor verschiedene Zertifikate und erkennen einander nicht.

## Zustand

- PCLI: `show plugins state router ROUTER detail name 128T-dualguard` listet die Benutzer auf. `connected` heißt, dass der Client in den letzten gut drei Minuten da war, `logged in`, dass seine Sitzung noch offen, er aber nicht erreichbar ist, etwa im Ruhezustand. `show device-interface router ROUTER name dg` zeigt den Zustand.
- Router: `dualguard-server status` und `journalctl -u dualguard-server`. In der Zeile mit `ready` steht, ob WireGuard im Kernel oder das eingebaute wireguard-go läuft. `dualguard-server version` zeigt die installierte Version.
- Router, auf jedem Node: `dualguard-server check` zeigt Zustand und Probleme, `dualguard-server user log NAME` die letzten Anmeldungen eines Benutzers.
- Conductor: `/var/log/128technology/plugins/dualguard.log`
- Einstellungen, die auf dem Router angekommen sind: `dualguard-server config` zeigt die Konfiguration, mit der der laufende Server arbeitet.

### Commands

Diese Befehle gibt es im PCLI des Conductors und in seiner GUI unter „Plugins“ im Reiter „Commands“. Router, Node, Benutzername und bei `dualguard-add` und `dualguard-add-basic` die Adresse sind Eingabefelder, im PCLI zum Beispiel `dualguard-kick router ROUTER node NODE max`.

| Befehl | Wirkung |
|---|---|
| `dualguard-check` | Version, Zertifikat, Verbindung zum anderen Node und Probleme, wie `dualguard-server check` |
| `dualguard-add` | Legt einen Benutzer an und zeigt einmalig sein Profil und das TOTP-Secret, auch als QR-Code. Die Adresse ist Pflicht: eine IP, ein Netz oder `auto`, siehe [Adressen der Benutzer](../README.md#adressen-der-benutzer) |
| `dualguard-add-basic` | Legt ein Gerät im [Modus Basic](../README.md#modus-basic-ohne-zweiten-faktor) an und zeigt einmalig seinen [Einmal-Code](../README.md#import-per-einmal-code), auch als QR-Code. Die Adresse ist wie bei `dualguard-add` Pflicht |
| `dualguard-log` | Letzte Anmeldungen, abgelehnte Versuche und beendete Sitzungen eines Benutzers auf diesem Node |
| `dualguard-kick` | Beendet die Sitzung. Der Benutzer kann sich neu anmelden |
| `dualguard-disable`, `dualguard-enable` | Sperrt einen Benutzer und beendet seine Sitzung, oder lässt ihn wieder zu |
| `dualguard-2fa` | Listet Touch ID, Windows Hello und Sicherheitsschlüssel eines Benutzers mit ihrer ID auf |
| `dualguard-2fa-remove` | Entfernt einen davon anhand der ID, oder mit `all` alle |

Bei zwei Nodes reicht für Änderungen ein beliebiger, der andere übernimmt sie. Nur `dualguard-log` und `dualguard-check` gelten je Node. Ansehen darf die Zustände, wer für den Router `config-read` hat, für die übrigen Befehle braucht es `config-write`. Neue Befehle erscheinen nach dem Neustart von `128T` auf dem Conductor.

`dualguard-add` gibt alles als Text aus, denn einen Download bieten die Commands nicht:

- **Profil:** Kopiere es in eine Datei mit der Endung `.dgconf`. Es enthält den privaten Schlüssel, den der Server nicht aufbewahrt. Geht die Ausgabe verloren, hilft nur `dualguard-server user reset NAME` auf dem Router.
- **TOTP:** Das Secret lässt sich in jeder Authenticator-App von Hand eintragen. Der QR-Code muss ganz auf den Bildschirm passen, verkleinere dafür die Ansicht im Browser. Auf dunklem Hintergrund ist er invertiert, das lesen nicht alle Apps.
- **Weitergabe:** Schicke Profil und TOTP über getrennte Wege.

## HA-Router

Hat der Router zwei Nodes, läuft der Server auf beiden. Dafür gibt es keine Einstellung. Beide Server haben dieselben Schlüssel, Benutzer, Passkeys und Sitzungen und tauschen Änderungen sofort aus. Es ist deshalb egal, auf welchem Node du etwas änderst und zu welchem der SSR einen Client leitet. Fällt ein Node aus, macht der Client nach etwa 15 Sekunden mit dem anderen weiter, ohne neue Anmeldung.

- Eigene Dateien für `tls-cert` und `tls-key` müssen auf beiden Nodes gleich sein. Die Server erkennen einander am Schlüssel des Zertifikats. Tausche den Schlüssel deshalb auf beiden kurz nacheinander.
- Die Nodes erreichen sich über das Interface, über das sie auch sonst miteinander sprechen (`forwarding false`, Typ `fabric` oder `shared`), auf TCP-Port 8446. In firewalld gibt das Plugin den Port für den anderen Node frei.
- Ein Node ohne Konfiguration wartet beim ersten Start bis zu 30 Sekunden auf den anderen, weil dieser schon Schlüssel und Benutzer haben kann. So lange ist der Zustand `starting`. Ist der andere nicht erreichbar, startet der Node allein mit neuen Schlüsseln. Mit einer Konfiguration startet er immer sofort.
- Sind beide Nodes allein gestartet, gleichen sie sich ab, sobald sie sich erreichen. Die Schlüssel kommen von dem Node, der schon Benutzer hat, der andere startet dafür einmal neu. Lege Benutzer deshalb zuerst nur auf einem Node an. Haben beide schon eigene Benutzer, laufen sie getrennt weiter, und `dualguard-check` erklärt, wie du einen davon übernimmst.
- Ein neuer oder ausgetauschter Node bekommt alles vom anderen.
- Nach `user reset` gelten die alten Zugangsdaten auf beiden Nodes sofort nicht mehr. Haben die Nodes gerade keine Verbindung, nimmt der andere sie noch an, bis die Verbindung wieder steht.

## Upgrades und Entfernen

- **Neue Version:** Installiere das neue Paket auf dem Conductor und starte `128T` neu. Die Router bekommen den neuen Server vom Conductor. Sie starten ihn dabei neu, bestehende Sitzungen laufen weiter. In 1.4 hießen `device-interface` und `network-interface` noch `dg`, das `network-interface` auf dem zweiten Node `dg-2`. Der nächste Commit ersetzt sie und unterbricht das VPN dabei kurz. Warte vor diesem Commit, bis der State mit der neuen Version auf allen Nodes angewendet ist, und passe eigene Einträge an, die den alten Namen nennen, zum Beispiel Service-Routen. Das gilt auch für erzeugte Elemente mit `override-generated true`. Zurück geht es mit dem älteren Paket und einem weiteren Commit.
- **Image-Upgrade des SSR:** Das Plugin meldet seine Dateien an, damit das Upgrade sie übernimmt, auf den Routern auch Schlüssel und Benutzer. Das ist nicht getestet. Sichere vorher auf den Routern `/etc/128technology/dualguard` und `/var/lib/128technology/dualguard` und exportiere die Konfiguration. Nach einem Upgrade des Conductors installierst du das Paket erneut.
- **Entfernen:** Lösche `dualguard` aus allen Routern und führe den Commit aus. Erst wenn der State überall angewendet ist, folgen auf dem Conductor `dnf remove 128T-dualguard` und ein Neustart von `128T`. Mit dem Paket verschwindet auch die Erweiterung der Konfiguration. War `dualguard` beim Entfernen noch konfiguriert, bleibt sie, damit der Conductor seine Konfiguration weiter lesen kann. Lösche es dann aus allen Routern, führe den Commit aus, entferne `/var/model/plugins/dualguard.*`, `/var/nodejs/data/presentation/edit/plugins/dualguard*.json` und `/var/plugins/.dualguard.cache` und starte `128T` neu. `/etc/128technology/dualguard` und `/var/lib/128technology/dualguard` bleiben auf den Routern liegen, `/etc/128technology/dualguard-certificates` auf dem Conductor.

## Umstieg von TunSafe

TunSafe-Clients können sich nicht mit DualGuard verbinden. Jeder Benutzer braucht die neue App, ein neues Profil und einen neuen QR-Code. Beide Server können aber nebeneinander laufen:

1. Nutzt DualGuard dieselbe öffentliche Adresse, braucht es einen anderen Port, zum Beispiel `port 51822`. Auch das VPN-Netz muss ein eigenes sein.
2. Lege die Benutzer über die REST-API an. `"addresses": ["10.0.1.11"]` gibt einem Benutzer eine feste Adresse, zum Beispiel für einen eigenen Tenant.
3. Sind alle umgestiegen, entferne `ssr-tunsafe` und `update-tunsafe-config` aus `/srv/salt/top.sls` und lösche das Interface `tunsafe` und seinen Service aus der SSR-Konfiguration.
4. Auf dem Router:

```sh
systemctl disable --now ssr-tunsafe
crontab -l | grep -v update-tunsafe-config | crontab -
rm -rf /etc/systemd/system/ssr-tunsafe.service /etc/128technology/plugins/network-scripts/host/tunsafe \
  /var/lib/128technology/kni/host/tunsafe.conf /usr/local/sbin/tunsafe /usr/local/sbin/update-tunsafe-config.bash /var/lib/tunsafe
systemctl daemon-reload
```

`/etc/128technology/tunsafe` bleibt für einen Rückweg liegen.

## Entwicklung

`packaging/ssr/build.sh VERSION` baut das Paket. `test/ssr/plugin_test.py` testet die Skripte des Conductors, `test/ssr.sh` alles zusammen in Containern. `conductor/` läuft auf dem Conductor, `router/` ist der Salt State für die Router.
