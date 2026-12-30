#include "port.h"

#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "sdkconfig.h"

// Holds the longest answer, so that a computer that does not read does not block the stick.
#define BUFFER 2048

#if CONFIG_KEY_UART

#include "driver/uart.h"

void port_open(void)
{
    ESP_ERROR_CHECK(uart_driver_install(UART_NUM_0, BUFFER, BUFFER, 0, NULL, 0));
}

size_t port_read(char *buffer, size_t size)
{
    int n = uart_read_bytes(UART_NUM_0, buffer, 1, portMAX_DELAY);
    return n > 0 ? n : 0;
}

void port_write(const char *data, size_t size)
{
    uart_write_bytes(UART_NUM_0, data, size);
}

#else

#include "driver/usb_serial_jtag.h"

void port_open(void)
{
    usb_serial_jtag_driver_config_t config = {.tx_buffer_size = BUFFER, .rx_buffer_size = BUFFER};
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&config));
}

size_t port_read(char *buffer, size_t size)
{
    int n = usb_serial_jtag_read_bytes(buffer, size, portMAX_DELAY);
    return n > 0 ? n : 0;
}

void port_write(const char *data, size_t size)
{
    while (size > 0) {
        size_t part = size < 256 ? size : 256;
        int n = usb_serial_jtag_write_bytes(data, part, pdMS_TO_TICKS(1000));
        if (n <= 0)
            return; // nobody reads
        data += n;
        size -= n;
    }
}

#endif
