# DualGuard für Android (Prototyp)

Der Prototyp klärt die zwei offenen Fragen für 2.0.0: Laufen mehrere Tunnel gleichzeitig, obwohl Android nur ein VPN erlaubt? Und bekommt jeder DNS-Server nur die Namen aus seinen Domains, obwohl Android das nicht kennt?

## Aufbau

- `mobile` ist die Schnittstelle für die App und später auch für iOS. `core.sh` macht daraus mit gomobile die Bibliothek `app/libs/core.aar`.
- `internal/mux` verteilt die Pakete der einen VPN-Schnittstelle auf beliebig viele WireGuard-Tunnel. Die längste passende Route gewinnt.
- Die Schnittstelle hat immer die Adresse `198.18.53.1`. Jedes Paket bekommt die Adresse, die das Gerät in seinem Tunnel hat. Deshalb dürfen zwei Server auch dieselbe Adresse vergeben, und die Adresse bleibt gleich, wenn ein Tunnel dazukommt oder endet.
- Der DNS-Verteiler hat die Adresse `198.18.53.2`. Er schickt jeden Namen an den DNS-Server des Tunnels mit der längsten passenden Domain. Alle anderen Namen beantwortet Android mit den Servern des Netzes, auch mit „Privates DNS“.

## Bauen und testen

```sh
ANDROID_HOME=… android/core.sh
cd android && gradle :app:assembleDebug
go build -o bin/ ./cmd/dualguard-server
test/android.sh android/app/build/outputs/apk/debug/app-debug.apk bin    # mit laufendem Emulator
```

## Was noch fehlt

- Modus Strong mit zweitem Faktor, VPN über TLS und On-Demand
- Reaktion auf einen Wechsel zwischen WLAN und Mobilfunk
- QR-Code mit der Kamera und die richtige Oberfläche
- „Durchgehend aktives VPN“ von Android

Ist in Android unter „Privates DNS“ ein fester Anbieter eingetragen, können Namen aus dem VPN fehlen. Das ist nicht getestet.
