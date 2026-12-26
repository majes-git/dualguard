# DualGuard auf dem Session Smart Router

**Deutsch** | [English](README.en.md)

Das Plugin `128T-dualguard` betreibt den DualGuard-Server auf Session Smart Routern (SSR). Du konfigurierst ihn auf dem Conductor wie jeden anderen Teil des Routers. Der Conductor legt dann Interface, Services und Service-Routen an und installiert den Server auf dem Router.

**Was geprüft ist:** Das Datenmodell passt zu SSR 7.2.5. Installation, Betrieb, Standby und Entfernen sind unter Oracle Linux 9 mit einem nachgestellten SSR getestet, auch mit den originalen Netzwerk-Skripten von Juniper. Auf einem echten Conductor lief das Plugin noch nicht, probiere es also zuerst mit einem Testrouter.

## Einrichtung

**1. Plugin auf dem Conductor installieren.** Das Paket `128T-dualguard-VERSION-1.x86_64.rpm` liegt im [Build](https://github.com/majes-git/dualguard/actions/workflows/build.yml) unten unter „Artifacts“. Bei zwei Conductor-Knoten kommt es auf beide. Der Neustart unterbricht den Conductor, nicht die Router.

```sh
dnf install ./128T-dualguard-*.x86_64.rpm
systemctl restart 128T
```

Das Paket enthält den Server. Die Router bekommen ihn vom Conductor und brauchen dafür kein Internet.

**2. Zertifikat auf den Router legen**, für Passkeys, REST-API und Management-UI:

```sh
mkdir -p -m 700 /etc/128technology/dualguard
cp vpn.pem /etc/128technology/dualguard/tls.certificate
cp vpn.key /etc/128technology/dualguard/tls.key
chmod 600 /etc/128technology/dualguard/tls.*
```

In die Konfiguration gehört es nicht, weil jeder Router die Daten lesen kann, die der Conductor für Plugins verteilt. Ein neues Zertifikat gilt ohne Neustart. Ohne diese Dateien holt sich der Server eines von Let's Encrypt, wenn `web-url` gesetzt ist. Der Namespace des Servers braucht dann Zugang zum Internet.

**3. Router konfigurieren und Commit ausführen.** Passe Namen, Adressen und Tenants an.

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

Die Tenants müssen vorhanden sein. Nach dem Commit wendet der Conductor den State auf den Router an.

**4. Token für das Verwaltungsprogramm anlegen**, auf dem Router:

```sh
dualguard-server token add management
```

Alles Weitere läuft über die [REST-API](../README.md#rest-api) oder die [Management-UI](../README.md#management-ui). Der Conductor kennt die Benutzer nicht und ändert sie nicht.

## Einstellungen

| Einstellung | Standard | Bedeutung |
| --- | --- | --- |
| `enabled` | `true` | `false` entfernt den Server vom Router. Schlüssel und Benutzer bleiben |
| `node-name` | | Knoten, auf dem der Server läuft, nur bei mehreren Knoten nötig |
| `endpoint` | erforderlich | Öffentlicher Name oder Adresse des Servers, für die Profile |
| `service-address` | erforderlich | Öffentliche Adressen mit Präfix. Sie werden zur Adresse des Service |
| `address` | erforderlich | Adresse des Servers im VPN mit dem Netz der Benutzer |
| `port`, `login-port` | `51820`, `51821` | UDP-Ports |
| `route` | alles | Netze, die die Clients durch das VPN erreichen |
| `dns-server` | | DNS-Server für die Clients |
| `issuer` | `VPN` | Name in der Authenticator-App |
| `mtu` | `1420` | MTU des VPN |
| `session-lifetime` | `12` | Stunden bis zur nächsten Anmeldung |
| `web-url` | | Adresse für [Passkeys](../README.md#passkeys). Öffnet TCP 443 |
| `tls-fallback` | `false` | [VPN über TLS](../README.md#vpn-über-tls). Öffnet TCP 443 |
| `api-port`, `ui-port` | | Ports von REST-API und Management-UI. Ohne Port sind sie aus |
| `management-access` | | Wer diese beiden Ports erreichen darf |
| `tenant-prefixes` | | Tenants der Benutzer nach ihrer Adresse, auch mehrere |
| `neighborhood` | | Alternative: Die Tenants ergeben sich aus ihren Mitgliedern in dieser Neighborhood |
| `loopback-address` | `169.254.141.4/30` | Internes Netz zwischen SSR und Server |
| `role`, `sync-from` | `active` | Siehe [Zweiter Router](#zweiter-router-cold-standby) |

Eine Änderung startet den Server neu. Bestehende Sitzungen laufen nach einer kurzen Unterbrechung weiter. Neu anmelden müssen sich alle nur, wenn sich `port` oder die erste `address` ändert, und nach einem Neustart des Routers.

Die erzeugten Elemente heißen `dualguard`, `dualguard-ROUTER` und `dualguard-ROUTER-management`. Der erste Service ist öffentlich. Um ein erzeugtes Element zu ändern, setze darin `override-generated true`.

## Zustand

- PCLI: `show plugins state router ROUTER detail name 128T-dualguard` listet die Benutzer auf, `show device-interface router ROUTER name dualguard` zeigt den Zustand.
- Router: `dualguard-server status` und `journalctl -u dualguard-server`. In der Zeile mit `ready` steht, ob WireGuard im Kernel oder das eingebaute wireguard-go läuft.
- Conductor: `/var/log/128technology/plugins/dualguard.log`

## Zweiter Router (Cold-Standby)

1. Richte den ersten Router wie oben ein, mit `api-port` und ohne `sync-from`.
2. Lege dort ein Token an: `dualguard-server token add standby --sync`. Es gibt Zugriff auf alle geheimen Schlüssel. Speichere es auf beiden Routern in `/etc/128technology/dualguard/sync.token` (`chmod 600`).
3. Konfiguriere den zweiten Router genauso, mit `role standby`. `sync-from` ist auf beiden die REST-API des jeweils anderen, zum Beispiel `https://vpn2.example.com:8444`. Die Zertifikate müssen für diese Namen gelten, und `management-access` muss den anderen Router zulassen. Führe den Commit aus.

Der zweite Router holt die Daten des ersten jede Minute über seinen normalen Netzzugang. Solange er im Standby ist, steht sein Interface `dualguard` auf `down`.

**Umschalten:** Tausche `role` auf beiden Routern und führe den Commit aus. Alle Benutzer müssen sich einmal neu anmelden. War der alte Router ausgefallen, startet er mit seiner alten Rolle, bis der Conductor ihn erreicht. Schalte nicht von Hand mit `systemctl` um, denn der Conductor macht das rückgängig.

Ist `sync-from` gesetzt und `server.conf` fehlt, schlägt der State auf dem aktiven Router absichtlich fehl. Neue Schlüssel würden alle Profile unbrauchbar machen.

## Upgrades und Entfernen

- **Neue Version:** Installiere das neue Paket auf dem Conductor und starte `128T` neu. Die Router bekommen den neuen Server vom Conductor.
- **Image-Upgrade des SSR:** Das Plugin meldet seine Dateien an, damit das Upgrade sie übernimmt, auf den Routern auch Schlüssel und Benutzer. Das ist nicht getestet. Sichere vorher auf den Routern `/etc/128technology/dualguard` und `/var/lib/128technology/dualguard` und exportiere die Konfiguration. Nach einem Upgrade des Conductors installierst du das Paket erneut.
- **Entfernen:** Lösche `dualguard` aus allen Routern und führe den Commit aus. Erst wenn der State überall angewendet ist, folgen auf dem Conductor `dnf remove 128T-dualguard` und ein Neustart von `128T`. `/etc/128technology/dualguard` und `/var/lib/128technology/dualguard` bleiben auf den Routern liegen.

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
