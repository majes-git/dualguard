// DualGuard key: an ESP32-C3 that keeps an RSA key and signs with it over USB.
// The protocol is described in ../README.md.

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_mac.h"
#include "esp_timer.h"
#include "key.h"
#include "mbedtls/base64.h"
#include "port.h"

#define MAX_WORDS 6

static char id[17];         // of the request that is being answered
static int64_t last_answer; // in microseconds
static bool broken;         // the storage does not work

static void answer(const char *format, ...)
{
    static char line[1024];
    int n = snprintf(line, sizeof line, "DG1 %s ", id);
    va_list args;
    va_start(args, format);
    n += vsnprintf(line + n, sizeof line - n, format, args);
    va_end(args);
    if (n > (int)sizeof line - 2)
        n = sizeof line - 2;
    line[n++] = '\n';
    port_write(line, n);
    last_answer = esp_timer_get_time();
}

static void answer_base64(const char *name, const uint8_t *data, size_t size)
{
    static char text[(KEY_MAX_BYTES + 2) / 3 * 4 + 1];
    size_t n;
    if (mbedtls_base64_encode((uint8_t *)text, sizeof text, &n, data, size) == 0)
        answer("OK %s=%s", name, text);
    else
        answer("ERR failed");
}

static void busy(void)
{
    if (esp_timer_get_time() - last_answer > 2000000)
        answer("WAIT");
}

static void info(void)
{
    uint8_t mac[8] = {0};
    esp_efuse_mac_get_default(mac);
    answer("OK version=%s chip=esp32c3 serial=%02x%02x%02x%02x%02x%02x key=%d slots=%d storage=%s",
           esp_app_get_description()->version, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
           key_bits(), key_free_slots(), broken ? "broken" : "ok");
}

// GENERATE 2048|3072 BURN-EFUSE [REPLACE]
static void generate(char **words, int n)
{
    int bits = n > 1 ? atoi(words[1]) : 0;
    bool replace = n > 3 && strcmp(words[3], "REPLACE") == 0;
    if ((bits != 2048 && bits != 3072) || n > 4 || (n > 3 && !replace))
        answer("ERR bad-request");
    else if (n < 3 || strcmp(words[2], "BURN-EFUSE") != 0)
        answer("ERR not-confirmed");
    else if (broken)
        answer("ERR storage");
    else if (key_bits() && !replace)
        answer("ERR exists");
    else if (key_free_slots() == 0)
        answer("ERR no-slots");
    else {
        answer("WAIT");
        if (key_create(bits, busy) == ESP_OK)
            answer("OK key=%d slots=%d", key_bits(), key_free_slots());
        else
            answer("ERR failed");
    }
}

static int digit(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

// SIGN HASH, 64 hex digits
static void sign(char **words, int n)
{
    static uint8_t signature[KEY_MAX_BYTES];
    uint8_t hash[32];
    if (n != 2 || strlen(words[1]) != 64) {
        answer("ERR bad-request");
        return;
    }
    for (int i = 0; i < 32; i++) {
        int high = digit(words[1][2 * i]), low = digit(words[1][2 * i + 1]);
        if (high < 0 || low < 0) {
            answer("ERR bad-request");
            return;
        }
        hash[i] = high << 4 | low;
    }
    if (!key_bits())
        answer("ERR no-key");
    else if (key_sign(hash, signature) != ESP_OK)
        answer("ERR failed");
    else
        answer_base64("signature", signature, key_bits() / 8);
}

static void handle(char *line)
{
    char *words[MAX_WORDS], *rest;
    int n = 0;
    for (char *w = strtok_r(line, " ", &rest); w && n < MAX_WORDS; w = strtok_r(NULL, " ", &rest))
        words[n++] = w;
    // What is not for us gets no answer: some systems send text to every new modem.
    if (n < 3 || strcmp(words[0], "DG1") != 0 || strlen(words[1]) >= sizeof id)
        return;
    strcpy(id, words[1]);
    char **command = words + 2;
    n -= 2;
    if (strcmp(command[0], "INFO") == 0)
        info();
    else if (strcmp(command[0], "PUBKEY") == 0) {
        if (key_bits())
            answer_base64("modulus", key_modulus(), key_bits() / 8);
        else
            answer("ERR no-key");
    } else if (strcmp(command[0], "GENERATE") == 0)
        generate(command, n);
    else if (strcmp(command[0], "SIGN") == 0)
        sign(command, n);
    else
        answer("ERR unknown-command");
}

void app_main(void)
{
    static char line[256], part[64];
    size_t length = 0;
    bool skip = false; // the line is too long

    broken = key_load() != ESP_OK;
    port_open();
    for (;;) {
        size_t n = port_read(part, sizeof part);
        for (size_t i = 0; i < n; i++) {
            if (part[i] == '\n' || part[i] == '\r') {
                line[length] = 0;
                if (!skip)
                    handle(line);
                length = 0;
                skip = false;
            } else if (length < sizeof line - 1)
                line[length++] = part[i];
            else
                skip = true;
        }
    }
}
