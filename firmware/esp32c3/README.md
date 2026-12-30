# ESP32-C3 als Hardware-Schlüssel

[English](README.en.md)

Die Firmware macht aus einem Board mit ESP32-C3 einen Schlüssel für Router und andere Computer ohne Person davor. Er unterschreibt ohne Taste und PIN. Das Board braucht den USB-Anschluss des Chips selbst (`303a:1001`) und mindestens 2 MB Flash. Boards mit einem eigenen USB-Chip wie CH340 gehen nicht.

## Schreiben

In LuCI unter VPN → DualGuard-Client → ESP32-C3, mit Chrome oder Edge über HTTPS. Oder mit [esptool](https://github.com/espressif/esptool):

```sh
esptool --chip esp32c3 write-flash 0x0 dualguard-key-esp32c3-1.0.0.bin
```

Ein Update geht genauso und behält den Schlüssel. Nur das Löschen des ganzen Flash (`erase-flash`) entfernt ihn endgültig.

## Sicherheit

- Der Chip erzeugt einen RSA-Schlüssel mit 3072 Bit. Im Flash liegt er nur verschlüsselt für die Signatureinheit (Digital Signature). Das Geheimnis dafür steht in einem eFuse-Block, den keine Software lesen kann, auch keine andere Firmware auf demselben Chip.
- **Jeder neue Schlüssel verbraucht einen der 6 eFuse-Blöcke, unwiderruflich.** Das Schreiben der Firmware ändert keine eFuses. Secure Boot und Flash-Verschlüsselung bleiben aus, das Board lässt sich also weiter für anderes benutzen.
- Wer das Board oder den Router in der Hand hat, kann damit unterschreiben. Gegen Labormittel ist der Chip nicht geschützt, siehe [AR2023-007 von Espressif](https://documentation.espressif.com/AR2023-007%20Security%20Advisory%20Concerning%20Bypassing%20Secure%20Boot%20and%20Flash%20Encryption%20using%20CPA%20and%20FI%20attack%20on%20ESP32-C3%20and%20ESP32-C6%20EN.html).
- Der Server kann nicht prüfen, ob ein Schlüssel aus einem solchen Chip stammt.
- WLAN und Bluetooth bleiben aus.

## Protokoll

Textzeilen über die serielle Schnittstelle. Die Kennung (höchstens 16 Zeichen) wählt der Computer, die Antwort wiederholt sie. Andere Zeilen, etwa die Meldungen beim Start des Chips, überliest er.

| Anfrage | Antwort |
| --- | --- |
| `DG1 ID INFO` | `DG1 ID OK version=1.0.0 chip=esp32c3 serial=… key=3072 slots=5 storage=ok` (`key=0`: noch kein Schlüssel, `slots`: freie eFuse-Blöcke) |
| `DG1 ID PUBKEY` | `DG1 ID OK modulus=BASE64`, der Exponent ist 65537 |
| `DG1 ID GENERATE 3072 BURN-EFUSE [REPLACE]` | alle paar Sekunden `DG1 ID WAIT`, dann `DG1 ID OK key=3072 slots=4`. Auch 2048 geht |
| `DG1 ID SIGN HASH` | `DG1 ID OK signature=BASE64`, RSA PKCS #1 v1.5 für einen SHA-256-Hash in 64 Hexziffern |

Fehler: `DG1 ID ERR` mit `bad-request`, `unknown-command`, `not-confirmed`, `exists`, `no-key`, `no-slots`, `storage` oder `failed`.

## Bauen und testen

`firmware/esp32c3/build.sh` baut das Image mit Docker und ESP-IDF 5.5 nach `dist/`. `test/esp32.sh` prüft die Firmware im Emulator zusammen mit dem Treiber des Clients, auch bei Stromausfall. Der Emulator hat kein USB, dieser Weg braucht ein echtes Board.

Das Image enthält ESP-IDF (Apache 2.0) samt FreeRTOS (MIT) und Mbed TLS (Apache 2.0).
