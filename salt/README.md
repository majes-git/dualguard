# DualGuard auf dem Session Smart Router

**Deutsch** | [English](README.en.md)

Diese Salt States betreiben `dualguard-server` auf einem Session Smart Router (SSR). Sie ersetzen [ssr-tunsafe](https://github.com/majes-git/ssr-tunsafe) und funktionieren genauso: Der Server läuft im Namespace einer Host-Schnittstelle, die hier `dualguard` heißt.

| State | Wirkung |
| --- | --- |
| `dualguard` | Installiert und startet den Server oder richtet den Standby-Router ein |
| `dualguard.remove-tunsafe` | Entfernt TunSafe. `/etc/128technology/tunsafe` bleibt für einen Rückweg liegen |

**Stand der Prüfung:** Getestet mit Salt 3006 unter Oracle Linux 9 (Basis von SSR 7.x) und AlmaLinux 9 mit einem nachgestellten SSR, noch nicht auf einem echten. Der Server ist ein statisches Programm ohne Abhängigkeiten. Er nutzt WireGuard im Kernel, falls vorhanden, sonst das eingebaute wireguard-go. Welches läuft, steht in `journalctl -u dualguard-server` in der Zeile mit `ready`.

## Einrichten

Alle Befehle laufen auf dem Conductor. `ROUTER` ist die Minion-ID des Routers.

**1. Dateien ablegen.** Der Server steckt im Archiv `dualguard-server_VERSION_linux_amd64.tar.gz` aus dem [Build](https://github.com/majes-git/dualguard/actions/workflows/build.yml), unten bei „Artifacts“. Für ARM-Router gibt es `arm64`, dann heißt die Datei `dualguard-server-arm64`.

```sh
cp -r salt/dualguard /srv/salt/
tar -xzOf dualguard-server_*_linux_amd64.tar.gz ./usr/bin/dualguard-server > /srv/salt/dualguard/dualguard-server-amd64
cp salt/pillar.example.sls /srv/pillar/dualguard.sls     # und anpassen
chmod 600 /srv/pillar/dualguard.sls                      # enthält den Schlüssel des Zertifikats
```

In `/srv/pillar/top.sls` gehört `dualguard` zum Router. Trage es in `/srv/salt/top.sls` erst nach dem ersten erfolgreichen Lauf ein. Danach stellt der Conductor den Server auch nach einem Upgrade des Routers wieder her.

**2. SSR konfigurieren.** Das Beispiel ist aus der Konfiguration von [128t-tunsafe](https://github.com/majes-git/128t-tunsafe) abgeleitet. Namen, Adressen und Tenants sind anzupassen.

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

- TCP 443 ist nur für Passkeys und das VPN über TLS (`Fallback`) nötig.
- Die REST-API (TCP 8444) braucht einen eigenen Service, den nur das Verwaltungsprogramm und der zweite Router benutzen dürfen.
- NAT und Firewall übernimmt der SSR. `PostUp` und `PostDown` sind nicht nötig.
- `tenant-prefixes` muss zu `Address` im Pillar passen.

**3. Anwenden.**

```sh
salt ROUTER state.apply dualguard
```

**4. Token für das Verwaltungsprogramm anlegen**, auf dem Router, damit es nicht im Protokoll von Salt landet:

```sh
dualguard-server token add verwaltung
```

Danach geht alles Weitere über die [REST-API](../README.md#rest-api). Auf dem Router zeigen `dualguard-server status` und `journalctl -u dualguard-server` den Zustand.

## Was Salt verwaltet

Die REST-API schreibt Benutzer und Tokens in `server.conf`. Salt legt diese Datei nur einmal an und ändert sie nie. Die Einstellungen aus dem Pillar stehen in `local.conf` und haben Vorrang.

Eine Änderung unter `server` im Pillar oder ein neues Programm startet den Server neu. Bestehende Sitzungen laufen dabei nach einer kurzen Unterbrechung weiter. Neu anmelden müssen sich alle nur, wenn sich `Port` oder die erste Adresse in `Address` ändert und nach einem Neustart des Routers. Der Conductor wendet die States auch von selbst an, wenn sich ein Router verbindet. Ein neues Zertifikat gilt ohne Neustart.

`server.conf` und die Passkeys liegen unter `/etc/128technology/dualguard` und `/var/lib/128technology/dualguard`. Ob ein Image-Upgrade des SSR beide Ordner übernimmt, ist nicht geprüft. Sichere sie vorher.

## Zweiter Router (Cold-Standby)

1. Auf dem ersten Router ein Token erzeugen: `dualguard-server token add standby --sync`. Es gibt alle geheimen Schlüssel heraus.
2. Im Pillar beider Router `sync` eintragen, `from` ist jeweils die REST-API des anderen. Das Token ist auf beiden dasselbe. Der zweite Router bekommt `role: standby`, der Rest ist gleich.
3. Zuerst den ersten, dann den zweiten Router mit `state.apply dualguard` einrichten.

Der zweite Router holt sich jede Minute den Stand des ersten. Das läuft außerhalb des Namespace, also über den normalen Netzzugang des Routers. Solange er Standby ist, meldet er seine Schnittstelle `dualguard` dem SSR als `down`.

**Umschalten:** `role` in beiden Pillars tauschen. Dann zuerst den alten Router anwenden, falls er noch läuft, danach den neuen. Schalte nicht von Hand mit `systemctl` um, denn der nächste Lauf von Salt macht das rückgängig. War der alte Router ausgefallen, startet er beim Booten mit seiner alten Rolle, bis der Conductor ihn erreicht.

Nach dem Umschalten melden sich alle Benutzer einmal neu an.

Ist `sync` gesetzt und fehlt `server.conf`, schlägt der State beim aktiven Router absichtlich fehl. Neue Schlüssel würden alle Profile unbrauchbar machen.

## Umstieg von TunSafe

TunSafe-Clients können sich nicht mit DualGuard verbinden. Jeder Benutzer braucht die neue App, ein neues Profil und einen neuen QR-Code. Beide Server können aber nebeneinander laufen:

1. DualGuard wie oben einrichten. Benutzt es dieselbe öffentliche Adresse wie TunSafe, braucht es einen anderen Port, zum Beispiel `Port: 51822` im Pillar. Der Service im SSR muss dann UDP 51821 bis 51822 durchlassen.
2. Für DualGuard ein eigenes VPN-Netz wählen, solange beide laufen. Sonst ist der Rückweg zu den Clients nicht eindeutig. Neue Adressen gehören auch in die `tenant-prefixes`.
3. Benutzer über die REST-API anlegen. Mit `"addresses": ["10.0.1.11"]` bekommt ein Benutzer eine feste Adresse, etwa für einen eigenen Tenant.
4. Wenn alle umgestiegen sind: `ssr-tunsafe` und `update-tunsafe-config` aus `/srv/salt/top.sls` nehmen und die Schnittstelle `tunsafe` samt Service aus der SSR-Konfiguration löschen.
5. `salt ROUTER state.apply dualguard.remove-tunsafe`

Den nächtlichen Abgleich der Benutzer (`update-tunsafe-config`) braucht DualGuard nicht, weil Änderungen über die REST-API sofort gelten.
