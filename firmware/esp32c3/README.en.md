# ESP32-C3 as a hardware key

[Deutsch](README.md)

This firmware turns a board with an ESP32-C3 into a key for routers and other computers without a person in front of them. It signs without a button or a PIN. The board needs the USB port of the chip itself (`303a:1001`) and at least 2 MB of flash. Boards with a separate USB chip such as a CH340 do not work.

## Writing it

In LuCI under VPN → DualGuard client → ESP32-C3, with Chrome or Edge over HTTPS. Or with [esptool](https://github.com/espressif/esptool):

```sh
esptool --chip esp32c3 write-flash 0x0 dualguard-key-esp32c3-1.0.0.bin
```

An update works the same way and keeps the key. Only erasing the whole flash (`erase-flash`) removes it for good.

## Security

- The chip creates an RSA key with 3072 bits. The flash holds it only encrypted for the signature unit (Digital Signature). The secret for that is in an eFuse block that no software can read, not even another firmware on the same chip.
- **Every new key uses up one of the 6 eFuse blocks for good.** Writing the firmware changes no eFuses. Secure Boot and flash encryption stay off, so the board remains usable for other things.
- Whoever holds the board or the router can sign with it. The chip is not protected against laboratory equipment, see [AR2023-007 by Espressif](https://documentation.espressif.com/AR2023-007%20Security%20Advisory%20Concerning%20Bypassing%20Secure%20Boot%20and%20Flash%20Encryption%20using%20CPA%20and%20FI%20attack%20on%20ESP32-C3%20and%20ESP32-C6%20EN.html).
- The server cannot check that a key comes from such a chip.
- Wi-Fi and Bluetooth stay off.

## Protocol

Lines of text over the serial port. The computer chooses the ID (at most 16 characters), and the answer repeats it. It skips other lines, such as what the chip prints when it starts.

| Request | Answer |
| --- | --- |
| `DG1 ID INFO` | `DG1 ID OK version=1.0.0 chip=esp32c3 serial=… key=3072 slots=5 storage=ok` (`key=0`: no key yet, `slots`: free eFuse blocks) |
| `DG1 ID PUBKEY` | `DG1 ID OK modulus=BASE64`, the exponent is 65537 |
| `DG1 ID GENERATE 3072 BURN-EFUSE [REPLACE]` | `DG1 ID WAIT` every few seconds, then `DG1 ID OK key=3072 slots=4`. 2048 works as well |
| `DG1 ID SIGN HASH` | `DG1 ID OK signature=BASE64`, RSA PKCS #1 v1.5 for a SHA-256 hash in 64 hex digits |

Errors: `DG1 ID ERR` with `bad-request`, `unknown-command`, `not-confirmed`, `exists`, `no-key`, `no-slots`, `storage` or `failed`.

## Building and testing

`firmware/esp32c3/build.sh` builds the image with Docker and ESP-IDF 5.5 into `dist/`. `test/esp32.sh` tests the firmware in the emulator together with the driver of the client, including a loss of power. The emulator has no USB, that part needs a real board.

The image contains ESP-IDF (Apache 2.0) with FreeRTOS (MIT) and Mbed TLS (Apache 2.0).
