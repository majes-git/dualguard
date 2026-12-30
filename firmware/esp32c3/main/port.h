#pragma once
#include <stddef.h>

// The serial line to the computer.
void port_open(void);
// Waits for at least one byte.
size_t port_read(char *buffer, size_t size);
void port_write(const char *data, size_t size);
