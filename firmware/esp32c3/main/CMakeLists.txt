idf_component_register(SRCS "main.c" "key.c" "port.c"
    PRIV_REQUIRES bootloader_support efuse esp_app_format esp_driver_uart esp_driver_usb_serial_jtag
                  esp_hw_support esp_security esp_timer mbedtls nvs_flash)
