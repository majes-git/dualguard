# DualGuard für Android

Die App kann die Modi WireGuard, Basic und Strong und lässt mehrere Tunnel gleichzeitig laufen. Sie ist für 2.0.0 in Arbeit und noch in keinem Store.

- **Hinzufügen:** QR-Code mit der Kamera scannen, eine Datei oder ein Bild des QR-Codes öffnen oder den Text einfügen. Das gilt für Einmal-Codes, `.dgconf` und die `.conf` von WireGuard.
- **Strong:** Die App fragt beim Verbinden nach dem Code aus der Authenticator-App. Endet die Sitzung, kommt eine Benachrichtigung. Bis zur neuen Anmeldung bleiben die Netze dahinter gesperrt, andere Tunnel laufen weiter.
- **Fingerabdruck oder Gesicht:** Ersetzt auf Wunsch den Code. Auf der Seite des verbundenen Profils einschalten und mit einem neuen Code bestätigen. Abbrechen, zu viele Versuche oder geänderte Fingerabdrücke führen zurück zum Code.
- **Passkey:** „Passkey verwenden“ in der Frage nach dem Code öffnet die Seite des Servers im Browser. Nach der Bestätigung kommt die App von selbst zurück und verbindet sich. Auf der Seite des verbundenen Profils lässt sich ein Passkey hinzufügen.
- **Sicherheitsschlüssel:** „Sicherheitsschlüssel verwenden“ in der Frage nach dem Code nimmt einen FIDO2-Schlüssel wie einen YubiKey, per NFC oder USB-C. Nach der PIN den Schlüssel an das Smartphone halten, oder anstecken und berühren. Ein am Computer eingerichteter Schlüssel geht auch hier. Auf der Seite des verbundenen Profils lässt sich einer hinzufügen. **An einem echten Smartphone ist das noch nicht getestet.**
- **Basic ohne Login-Port:** Die App speichert die Einstellungen vom Server und verbindet sich beim nächsten Mal sofort damit, auch wenn der Login-Port gerade nicht antwortet. Danach und einmal am Tag fragt sie nach neuen und übernimmt sie in die laufende Verbindung.
- **Mehrere Tunnel:** Wollen zwei Tunnel genau dasselbe Netz oder dieselbe DNS-Domain, verbindet sich der zweite nicht, und die Meldung nennt beide. Sonst gewinnt der genauere Eintrag.
- **On-Demand:** Profile für WireGuard und Basic verbinden sich auf Wunsch von selbst, getrennt einstellbar für mobile Daten und WLANs: in allen, in allen außer den genannten oder nur in den genannten. Das gilt pro Profil und auch nach einem Neustart.
- **Durchgehend aktives VPN:** Ist DualGuard in den Einstellungen von Android so eingetragen, kommen nach einem Neustart auch die Tunnel ohne On-Demand zurück, die vorher liefen. Strong braucht dafür eine neue Anmeldung.
- **Netzwechsel und gesperrtes UDP:** Die Tunnel überstehen einen Wechsel zwischen WLAN und Mobilfunk. Ist UDP gesperrt, nutzt die App TLS, wenn der Server es anbietet.

## Aufbau

- `mobile` ist die Schnittstelle für die App und später auch für iOS. `core.sh` macht daraus mit gomobile die Bibliothek `app/libs/core.aar`.
- `internal/mux` verteilt die Pakete der einen VPN-Schnittstelle auf beliebig viele WireGuard-Tunnel, denn Android erlaubt nur ein VPN. Die längste passende Route gewinnt.
- Die Schnittstelle hat immer die Adresse `198.18.53.1`. Jedes Paket bekommt die Adresse, die das Gerät in seinem Tunnel hat. Deshalb dürfen zwei Server auch dieselbe Adresse vergeben, und die Adresse bleibt gleich, wenn ein Tunnel dazukommt oder endet.
- Der DNS-Verteiler hat die Adresse `198.18.53.2`. Er schickt jeden Namen an den DNS-Server des Tunnels mit der längsten passenden Domain. Alle anderen Namen beantwortet Android mit den Servern des Netzes, auch mit „Privates DNS“.
- Die App selbst bleibt außerhalb ihres VPN. Anfragen an den Server durch den Tunnel, zum Beispiel für neue Schlüssel, stellt deshalb `internal/mux` selbst.
- Die Oberfläche ist Java ohne weitere Bibliotheken, nur die QR-Codes liest ZXing.

## On-Demand

- Wann sich ein Profil verbindet, entscheidet `mobile/ondemand.go`. `TunnelService` beobachtet die Netze und führt es aus.
- On-Demand trennt nur Verbindungen, die es selbst gestartet hat. Wer von Hand trennt, hat bis zum nächsten Netz Ruhe. Klappt das Verbinden nicht, versucht es die App nach 15 Sekunden wieder, danach in wachsenden Abständen bis 5 Minuten.
- Android verrät den Namen eines WLANs nur mit „Standort immer zulassen“ und eingeschaltetem Standort. Die App fragt danach erst, wenn eine Regel Namen braucht. Ohne Namen gilt ein WLAN als fremd: „In allen außer diesen“ verbindet dann, „Nur in diesen“ nicht. Namen kann jeder nachahmen.
- Solange ein Profil On-Demand nutzt, läuft der Dienst mit einer stillen Benachrichtigung, weil Android ihn sonst beendet.
- Ist eine andere App das VPN, verdrängt On-Demand sie nicht. Übernimmt eine andere App, ruht On-Demand, bis der Benutzer DualGuard öffnet.
- „Verbindungen ohne VPN blockieren“ ist nicht getestet.

## Fingerabdruck

- Jedes Profil hat einen eigenen Schlüssel (P-256) in der sicheren Hardware des Smartphones, im StrongBox-Chip, wenn es einen gibt. Jede Unterschrift braucht einen Finger oder ein Gesicht der stärksten Klasse. Android löscht ihn, sobald sich die Fingerabdrücke ändern.
- Der Server kennt diese Schlüssel als `android_biometrics` und kann sie mit `Forbid2FA` verbieten. Er prüft nicht, ob der Schlüssel wirklich in Hardware liegt.
- Wer den Schalter ausschaltet oder das Profil entfernt, löscht den Schlüssel auf dem Smartphone. Der unbrauchbare öffentliche Teil bleibt am Server, bis ihn der Administrator mit `dualguard-server user biometrics NAME --remove ID` entfernt.

## Passkey

- Die Seite öffnet sich als Tab über der App. Der Browser meldet die Bestätigung an einen Port auf dem Smartphone, den nur die App kennt, wie bei den Programmen für macOS, Windows und Linux. Am Server ändert sich nichts.
- Solange die App wartet, läuft ihr Dienst mit einer stillen Benachrichtigung. Sonst könnte Android sie anhalten, und der Browser käme nicht zurück. Wer den Tab schließt, landet wieder bei der Frage nach dem Code.

## Sicherheitsschlüssel

- Die App spricht selbst FIDO2 mit dem Schlüssel (`internal/fido`), ohne Browser und ohne Google-Dienste, wie die Programme für macOS und Linux. Am Server ändert sich nichts.
- Die PIN kommt zuerst, weil ein angesteckter YubiKey als Tastatur gilt und Android dann oft keine Tastatur auf dem Bildschirm zeigt. Reißt die Verbindung über NFC ab, wartet die App weiter. Eine falsche PIN zählt der Schlüssel wie am Computer.
- `test/android.sh` hält mit `test/androidkey` einen nachgebildeten Schlüssel an die App. Das prüft alles außer den Aufrufen von Android für NFC und USB, denn der Emulator hat beides nicht. Der Zugang dafür (`TestKey`) ist nur in der Debug-Version.

## Bauen und testen

```sh
ANDROID_HOME=… android/core.sh
cd android && gradle :app:assembleDebug
go build -o bin/ ./cmd/dualguard-server ./test/androidkey
test/android.sh android/app/build/outputs/apk/debug/app-debug.apk bin    # mit laufendem Emulator
```

## Was noch fehlt

- Test mit einem echten YubiKey über NFC und USB-C
- Signatur und Verteilung über Google Play oder als APK

Ist in Android unter „Privates DNS“ ein fester Anbieter eingetragen, können Namen aus dem VPN fehlen. Das ist nicht getestet.
