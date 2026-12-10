---
name: port-sharkssl-examples
description: Compile a native SharkSSL Amalgamated example in an RTOS board project or bare-metal event loop. Select the target configuration, TCP/IP port, startup hooks and sources. Includes an executable Zephyr CertCheck project.
---

# Build a SharkSSL example for a device

**For an NXP FRDM-RW612**, start with the [native CertCheck application](references/zephyr.md). It builds an image that checks real HTTPS servers using Zephyr sockets and the board's PSA Crypto service. The same guide links to the complete Paho publisher if the developer wants MQTT through Paho.

**For ESP32 with ESP-IDF**, use the [FreeRTOS/lwIP component recipe](references/esp-idf.md) to add CertCheck to a networked ESP32 application.

**For an existing board project**, start from its working network example and keep its compiler, CPU/ABI flags, startup, linker script, RTOS and network stack. Identify the board and TCP/IP stack as well as the OS. FreeRTOS+TCP and FreeRTOS with lwIP need different files. If the developer only needs cryptography, start with the [local examples](../build-sharkssl-examples/references/examples.md#local-cryptography-and-certificates).

1. Select the program in the [example catalog](../build-sharkssl-examples/references/examples.md). Build one example per firmware target. Several examples export the same `mainTask` symbol.
2. Select the OS and socket directories and any extra implementation file in the [port table](references/ports.md). A native network application needs `src/SharkSSL.c`, `src/selib.c`, the port source if listed, the example source, and its protocol library. Add `inc`, `examples` and exactly one directory containing each of `TargConfig.h` and `selibplat.h`. The core alone only requires the OS configuration and `inc`.
3. Apply feature defines to **all** units sharing SharkSSL types. Use `SHARKSSL_CHECK_DATE=1` for certificate date checks and enable the algorithms, role and protocol features that the example uses. With GCC use `-fno-strict-aliasing` as in the [host Makefile](../../build/Makefile). Headers and included `.ch` files stay on the include path. Build a separate object directory for each board and feature configuration.
4. Initialize the allocator, clock and mutexes used by the selected `TargConfig.h`. Bring up the interface, addressing, DNS and any socket-port state. Provide an advancing UTC clock for certificate validation. A millisecond uptime counter measures durations and has a separate role. For console output enable `XPRINTF=1` and provide `_xprintf` if the socket port does not supply it.
5. Call `mainTask(NULL)` from a task that may block on network I/O, after initialization. Follow the catalog for examples with another entry point. The event-driven ports use [SeCtx and a network poll loop](references/ports.md#bare-metal-event-loops). Size the task stack and heap with the intended peer chain and number of concurrent connections.

Native examples that use [ExampleRng.h](../../examples/ExampleRng.h) seed with predictable demonstration data. For deployment, replace that branch with the platform cryptographic random source, check the return value, and seed before starting TLS or worker tasks. On a PSA build initialize the selected provider and its entropy source. Keep the trusted CA and expected server name in the application when adapting a client.

## Add the files to a board build

For example, in an **existing CMake firmware target** named `app` using FreeRTOS and lwIP Netconn, add the following to its build. Set `SHARKSSL_ROOT` to the absolute path of the developer's SharkSSL checkout when configuring CMake. Make or IDE projects use the same source list, include order and definitions.

~~~cmake
# Compile the native HTTPS certificate checker into the board application.
target_sources(app PRIVATE
  "${SHARKSSL_ROOT}/src/SharkSSL.c"
  "${SHARKSSL_ROOT}/src/selib.c"
  "${SHARKSSL_ROOT}/src/arch/lwIP/seLwIP.c"
  "${SHARKSSL_ROOT}/examples/CertCheck.c")
target_include_directories(app BEFORE PRIVATE
  "${SHARKSSL_ROOT}/inc/arch/FreeRTOS" "${SHARKSSL_ROOT}/src/arch/lwIP"
  "${SHARKSSL_ROOT}/inc" "${SHARKSSL_ROOT}/examples")
target_compile_definitions(app PRIVATE SHARKSSL_CHECK_DATE=1 XPRINTF=1)
~~~

Supply `baGetUnixTime`, `getMilliSec` and `_xprintf` from the board. In an assertion-enabled build also supply the FreeRTOS port's `sharkAssert` or compile its implementation once as described in the [port table](references/ports.md). Build with the board project's usual command. To select Chat-MQTT, replace `CertCheck.c` with `Chat-MQTT.c`, add `src/SharkMQTT.c` and the device identity and input hooks in the catalog.

Check the final link for the selected network implementation and unresolved board hooks. On the target, verify the operation the developer requested, for example a trusted response from CertCheck or receipt by a second MQTT client. If only the toolchain is available, identify the linked image and reserve runtime claims for a board or simulator run.
