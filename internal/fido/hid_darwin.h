#include <stdint.h>

typedef struct fido_device fido_device;

// fido_list writes the registry IDs of all security keys and returns their number.
int fido_list(uint64_t *ids, int max);
fido_device *fido_open(uint64_t id, int *error);
int fido_write(fido_device *d, const uint8_t *report, int size);
// fido_read returns the size of the report, 0 after the timeout, or -1 if the
// key is gone. It belongs on the thread that opened the key.
int fido_read(fido_device *d, uint8_t *report, double timeout);
void fido_close(fido_device *d);
