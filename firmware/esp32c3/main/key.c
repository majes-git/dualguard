// The private key exists in the clear only while it is created, in RAM. After
// that there is only a copy in flash, encrypted for the Digital Signature
// peripheral. That one derives the AES key with HMAC from a secret in an eFuse
// block that software cannot read, not even another firmware on this chip.

#include "key.h"

#include <string.h>

#include "bootloader_random.h"
#include "esp_ds.h"
#include "esp_efuse.h"
#include "esp_efuse_table.h"
#include "esp_random.h"
#include "mbedtls/bignum.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/rsa.h"
#include "nvs.h"
#include "nvs_flash.h"

#define SLOTS 6
#define VERSION 1
#define CHECK(call) do { if ((call) != 0) goto done; } while (0)

typedef struct {
    uint32_t version;
    uint32_t slot; // key block of the eFuses
    uint32_t bits;
    uint8_t modulus[KEY_MAX_BYTES];
    esp_ds_data_t secret;
} stored_t;

static nvs_handle_t storage;
static stored_t current; // bits is 0 without a key

static esp_efuse_block_t block(uint32_t slot) { return EFUSE_BLK_KEY0 + slot; }

int key_bits(void) { return current.bits; }

const uint8_t *key_modulus(void) { return current.modulus; }

int key_free_slots(void)
{
    int n = 0;
    for (int i = 0; i < SLOTS; i++)
        n += esp_efuse_key_block_unused(block(i));
    return n;
}

static bool read_stored(const char *name, stored_t *key)
{
    size_t size = sizeof *key;
    return nvs_get_blob(storage, name, key, &size) == ESP_OK && size == sizeof *key && key->version == VERSION &&
           key->slot < SLOTS && (key->bits == 2048 || key->bits == 3072);
}

static esp_err_t write_stored(const char *name, const stored_t *key)
{
    esp_err_t err = nvs_set_blob(storage, name, key, sizeof *key);
    return err == ESP_OK ? nvs_commit(storage) : err;
}

// Encodes the hash as in RFC 8017, section 9.2.
static void encode(const uint8_t hash[32], uint8_t *message, size_t size)
{
    static const uint8_t prefix[] = {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                     0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
    size_t text = size - sizeof prefix - 32;
    memset(message, 0xff, size);
    message[0] = 0;
    message[1] = 1;
    message[text - 1] = 0;
    memcpy(message + text, prefix, sizeof prefix);
    memcpy(message + size - 32, hash, 32);
}

static void reverse(uint8_t *to, const uint8_t *from, size_t size)
{
    for (size_t i = 0; i < size; i++)
        to[i] = from[size - 1 - i];
}

static esp_err_t sign_with(const stored_t *key, const uint8_t hash[32], uint8_t *signature)
{
    size_t size = key->bits / 8;
    uint8_t message[KEY_MAX_BYTES], check[KEY_MAX_BYTES];
    static uint32_t in[KEY_MAX_BYTES / 4], out[KEY_MAX_BYTES / 4];
    encode(hash, message, size);
    reverse((uint8_t *)in, message, size);
    esp_err_t err = esp_ds_sign(in, &key->secret, (hmac_key_id_t)key->slot, out);
    if (err != ESP_OK)
        return err;
    reverse(signature, (uint8_t *)out, size);

    // a wrong signature must not leave the chip
    mbedtls_rsa_context rsa;
    mbedtls_rsa_init(&rsa);
    uint32_t e = __builtin_bswap32(KEY_EXPONENT);
    err = ESP_FAIL;
    CHECK(mbedtls_rsa_import_raw(&rsa, key->modulus, size, NULL, 0, NULL, 0, NULL, 0, (uint8_t *)&e, sizeof e));
    CHECK(mbedtls_rsa_complete(&rsa));
    CHECK(mbedtls_rsa_public(&rsa, signature, check));
    if (memcmp(message, check, size) == 0)
        err = ESP_OK;
done:
    mbedtls_rsa_free(&rsa);
    if (err != ESP_OK)
        memset(signature, 0, size);
    return err;
}

esp_err_t key_sign(const uint8_t hash[32], uint8_t *signature)
{
    return current.bits ? sign_with(&current, hash, signature) : ESP_ERR_NOT_FOUND;
}

static bool works(const stored_t *key)
{
    uint8_t hash[32], signature[KEY_MAX_BYTES];
    esp_fill_random(hash, sizeof hash);
    return sign_with(key, hash, signature) == ESP_OK;
}

// Makes the new key the current one, but only if it can sign.
static esp_err_t adopt(const stored_t *key)
{
    esp_err_t err = works(key) ? write_stored("key", key) : ESP_FAIL;
    if (err == ESP_OK)
        current = *key;
    if (err == ESP_OK || err == ESP_FAIL) {
        nvs_erase_key(storage, "new");
        nvs_commit(storage);
    }
    return err;
}

esp_err_t key_load(void)
{
    static stored_t new;
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        // another program was on this chip
        if ((err = nvs_flash_erase()) == ESP_OK)
            err = nvs_flash_init();
    }
    if (err == ESP_OK)
        err = nvs_open("dualguard", NVS_READWRITE, &storage);
    if (err != ESP_OK)
        return err;
    if (!read_stored("key", &current))
        memset(&current, 0, sizeof current);
    if (read_stored("new", &new))
        adopt(&new);
    return ESP_OK;
}

typedef struct {
    void (*busy)(void);
} progress_t;

static int random_bytes(void *context, unsigned char *output, size_t size)
{
    ((progress_t *)context)->busy();
    esp_fill_random(output, size);
    return 0;
}

// Fills in what the peripheral needs: d, n, R^2 mod n and -1/n mod 2^32.
static int parameters(const mbedtls_rsa_context *rsa, int bits, esp_ds_p_data_t *p)
{
    mbedtls_mpi n, d, r;
    mbedtls_mpi_init(&n);
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&r);
    int err;
    if ((err = mbedtls_rsa_export(rsa, &n, NULL, NULL, &d, NULL)) != 0 ||
        (err = mbedtls_mpi_lset(&r, 1)) != 0 ||
        (err = mbedtls_mpi_shift_l(&r, 2 * bits)) != 0 ||
        (err = mbedtls_mpi_mod_mpi(&r, &r, &n)) != 0 ||
        (err = mbedtls_mpi_write_binary_le(&d, (uint8_t *)p->Y, sizeof p->Y)) != 0 ||
        (err = mbedtls_mpi_write_binary_le(&n, (uint8_t *)p->M, sizeof p->M)) != 0 ||
        (err = mbedtls_mpi_write_binary_le(&r, (uint8_t *)p->Rb, sizeof p->Rb)) != 0)
        goto done;
    uint32_t inverse = 1; // Newton's method, every step doubles the correct bits
    for (int i = 0; i < 5; i++)
        inverse *= 2 - p->M[0] * inverse;
    p->M_prime = -inverse;
    p->length = bits / 32 - 1;
done:
    mbedtls_mpi_free(&n);
    mbedtls_mpi_free(&d);
    mbedtls_mpi_free(&r);
    return err;
}

esp_err_t key_create(int bits, void (*busy)(void))
{
    static stored_t new;
    static esp_ds_p_data_t plain;
    uint8_t secret[32], iv[ESP_DS_IV_LEN];
    progress_t progress = {busy};
    mbedtls_rsa_context rsa;
    esp_err_t err = ESP_FAIL;

    int slot = 0;
    while (slot < SLOTS && !esp_efuse_key_block_unused(block(slot)))
        slot++;
    if (slot == SLOTS)
        return ESP_ERR_NOT_FOUND;

    // without radio the generator needs this source to be random
    bootloader_random_enable();
    mbedtls_rsa_init(&rsa);
    memset(&new, 0, sizeof new);
    new.version = VERSION;
    new.slot = slot;
    new.bits = bits;
    CHECK(mbedtls_rsa_gen_key(&rsa, random_bytes, &progress, bits, KEY_EXPONENT));
    CHECK(mbedtls_rsa_export_raw(&rsa, new.modulus, bits / 8, NULL, 0, NULL, 0, NULL, 0, NULL, 0));
    CHECK(parameters(&rsa, bits, &plain));
    esp_fill_random(secret, sizeof secret);
    esp_fill_random(iv, sizeof iv);
    new.secret.rsa_length = bits / 32 - 1;
    CHECK(esp_ds_encrypt_params(&new.secret, iv, &plain, secret));

    // Stored first: if power fails after the eFuses, key_load finds the key.
    CHECK(write_stored("new", &new));
    CHECK(esp_efuse_write_key(block(slot), ESP_EFUSE_KEY_PURPOSE_HMAC_DOWN_DIGITAL_SIGNATURE, secret, sizeof secret));
    err = adopt(&new);
done:
    mbedtls_rsa_free(&rsa);
    mbedtls_platform_zeroize(&plain, sizeof plain);
    mbedtls_platform_zeroize(secret, sizeof secret);
    bootloader_random_disable();
    return err;
}
