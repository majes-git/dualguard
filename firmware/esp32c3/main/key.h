#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

#define KEY_MAX_BYTES (3072 / 8)
#define KEY_EXPONENT 65537

// Reads the stored key and finishes a creation that lost power.
esp_err_t key_load(void);

// The length of the key in bits, 0 without a key.
int key_bits(void);

// The modulus, key_bits() / 8 bytes, big-endian.
const uint8_t *key_modulus(void);

// How many keys this chip can still create.
int key_free_slots(void);

// Creates a key and replaces the old one. Uses up one of the six key blocks of
// the eFuses. It calls busy again and again, as it can take minutes.
esp_err_t key_create(int bits, void (*busy)(void));

// Signs a SHA-256 hash with RSA PKCS #1 v1.5. The signature has key_bits() / 8
// bytes, big-endian.
esp_err_t key_sign(const uint8_t hash[32], uint8_t *signature);
