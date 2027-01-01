# DualGuard für Android

Die App kann die Modi WireGuard, Basic und Strong und lässt mehrere Tunnel gleichzeitig laufen. Sie ist für 2.0.0 in Arbeit und noch in keinem Store.

- **Hinzufügen:** QR-Code mit der Kamera scannen, eine Datei oder ein Bild des QR-Codes öffnen oder den Text einfügen. Das gilt für Einmal-Codes, `.dgconf` und die `.conf` von WireGuard.
- **Strong:** Die App fragt beim Verbinden nach dem Code aus der Authenticator-App. Endet die Sitzung, kommt eine Benachrichtigung. Bis zur neuen Anmeldung bleiben die Netze dahinter gesperrt, andere Tunnel laufen weiter.
- **Mehrere Tunnel:** Wollen zwei Tunnel genau dasselbe Netz oder dieselbe DNS-Domain, verbindet sich der zweite nicht, und die Meldung nennt beide. Sonst gewinnt der genauere Eintrag.
- **Netzwechsel und gesperrtes UDP:** Die Tunnel überstehen einen Wechsel zwischen WLAN und Mobilfunk. Ist UDP gesperrt, nutzt die App TLS, wenn der Server es anbietet.

## Aufbau

- `mobile` ist die Schnittstelle für die App und später auch für iOS. `core.sh` macht daraus mit gomobile die Bibliothek `app/libs/core.aar`.
- `internal/mux` verteilt die Pakete der einen VPN-Schnittstelle auf beliebig viele WireGuard-Tunnel, denn Android erlaubt nur ein VPN. Die längste passende Route gewinnt.
- Die Schnittstelle hat immer die Adresse `198.18.53.1`. Jedes Paket bekommt die Adresse, die das Gerät in seinem Tunnel hat. Deshalb dürfen zwei Server auch dieselbe Adresse vergeben, und die Adresse bleibt gleich, wenn ein Tunnel dazukommt oder endet.
- Der DNS-Verteiler hat die Adresse `198.18.53.2`. Er schickt jeden Namen an den DNS-Server des Tunnels mit der längsten passenden Domain. Alle anderen Namen beantwortet Android mit den Servern des Netzes, auch mit „Privates DNS“.
- Die App selbst bleibt außerhalb ihres VPN. Anfragen an den Server durch den Tunnel, zum Beispiel für neue Schlüssel, stellt deshalb `internal/mux` selbst.
- Die Oberfläche ist Java ohne weitere Bibliotheken, nur die QR-Codes liest ZXing.

## Bauen und testen

```sh
ANDROID_HOME=… android/core.sh
cd android && gradle :app:assembleDebug
go build -o bin/ ./cmd/dualguard-server
test/android.sh android/app/build/outputs/apk/debug/app-debug.apk bin    # mit laufendem Emulator
```

## Was noch fehlt

- On-Demand für WireGuard und Basic, „Durchgehend aktives VPN“ und der Start nach einem Neustart
- Fingerabdruck, Passkey und YubiKey als zweiter Faktor
- Gespeicherte Einstellungen bei Basic. Zum Verbinden muss der Login-Port erreichbar sein
- Signatur und Verteilung über Google Play oder als APK

Ist in Android unter „Privates DNS“ ein fester Anbieter eingetragen, können Namen aus dem VPN fehlen. Das ist nicht getestet.
