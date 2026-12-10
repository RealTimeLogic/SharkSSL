# Add CertCheck to an ESP-IDF project

Start with an ESP-IDF application that already connects the board to Wi-Fi or Ethernet and synchronizes its UTC clock. The ESP32-S3 uses SharkSSL's FreeRTOS target configuration and the lwIP Netconn socket port. CertCheck uses the compiled-in CA list and prints its trust decision for each peer.

In the application's `main/CMakeLists.txt`, add the sources to the component that contains your board startup. This example assumes the source is named `board.c`. Set `SHARKSSL_ROOT` to the SharkSSL Amalgamated checkout when configuring the build.

~~~cmake
idf_component_register(
  SRCS "board.c"
       "${SHARKSSL_ROOT}/src/SharkSSL.c"
       "${SHARKSSL_ROOT}/src/selib.c"
       "${SHARKSSL_ROOT}/src/arch/lwIP/seLwIP.c"
       "${SHARKSSL_ROOT}/examples/CertCheck.c"
  INCLUDE_DIRS "${SHARKSSL_ROOT}/inc/arch/FreeRTOS"
               "${SHARKSSL_ROOT}/src/arch/lwIP"
               "${SHARKSSL_ROOT}/inc" "${SHARKSSL_ROOT}/examples"
  REQUIRES lwip esp_timer)
target_compile_definitions(${COMPONENT_LIB} PRIVATE SHARKSSL_CHECK_DATE=1 XPRINTF=1)
target_compile_options(${COMPONENT_LIB} PRIVATE -fno-strict-aliasing)
~~~

In `board.c`, include `selib.h`. Implement `U32 baGetUnixTime(void)` with synchronized `time(NULL)` in seconds, `U32 getMilliSec(void)` with `esp_timer_get_time() / 1000`, and `void _xprintf(const char *fmt, ...)` with the board's console. In an assertion-enabled build implement `void sharkAssert(const char *file, int line)` or instantiate it from the target header once. After the interface has an address, DNS works and the time is valid, call `mainTask(NULL)` in a task sized for TLS. Supply platform entropy in place of the native demo seed before deploying this client.

From the SharkSSL root in an activated ESP-IDF shell, save `export SHARKSSL_ROOT="$PWD"`. Then change to your **ESP-IDF application root**. Build in a fresh directory for the ESP32-S3.

~~~sh
# Pass the checkout as a CMake cache path for the component.
idf.py -B build-certcheck -DIDF_TARGET=esp32s3 -DSHARKSSL_ROOT="$SHARKSSL_ROOT" build
~~~

The final link produces the application ELF and binary under `build-certcheck/`. On a running board, inspect the per-server trust result and HTTP response. The [port table](ports.md) explains the FreeRTOS mutex configuration for applications that use TLS concurrently.
