# Match the OS and TCP/IP stack

First identify the TCP/IP stack in the board's working network project. The OS directory supplies `TargConfig.h` and the socket directory supplies `selibplat.h`. Select one of each for a native network example. All socket rows below compile `src/selib.c`. A C file named in the table is **additional** to it. The [example catalog](../../build-sharkssl-examples/references/examples.md) supplies the remaining application sources and hooks.

| Board environment | OS directory under `inc/arch/` | Socket directory under `src/arch/` | Add to the board project |
| --- | --- | --- | --- |
| FreeRTOS + FreeRTOS-Plus-TCP | `FreeRTOS` | `FreeRTOS-TCP` | Include the kernel, TCP stack and board configuration headers. Enable `configUSE_MUTEXES`. The socket implementation is included by `selib.c`. Check that the FreeRTOS TCP version provides the socket address and DNS API used in its header, and that `ipconfigBYTE_ORDER` agrees with the CPU. For an IPv4 stack with scalar `sin_addr` that omits BSD constants, supply `INADDR_ANY=0` and a `SOMAXCONN` backlog (e.g. 4) when compiling `selib.c`. |
| FreeRTOS + lwIP Netconn | `FreeRTOS` | `lwIP` | Compile `seLwIP.c` from this socket directory. Enable the threaded Netconn API, TCP, DNS and `LWIP_SO_RCVTIMEO=1`. Start lwIP and wait for a usable address and DNS server before starting the task. [ESP-IDF component recipe](esp-idf.md) |
| Zephyr sockets | `Zephyr` | `Zephyr` | Compile `seZephyr.c`. Enable Zephyr networking, sockets, TCP and DNS for clients. This port supplies `_xprintf` and `getMilliSec`. Supply the UTC clock. [Complete CertCheck board build](zephyr.md) |
| ThreadX + NetX or NetX Duo | `ThreadX` | `NetX` | Compile `seNetX.c`, link the NetX DNS add-on, and initialize the allocator, UTC and NetX objects in the order below. Check the IPv4/IPv6 configuration against the actual stack. |
| MQX + RTCS | `MQX` | `MQX` | Include MQX, BSP, mutex and RTCS headers. Enable `RTCSCFG_ENABLE_DNS=1` in RTCS. `selib.c` picks up the socket adaptations from the header. Initialize MQX system time for date checks. |
| Keil MDK networking | `MDK` | `MDK` | Supply CMSIS-RTOS v1 (`cmsis_os.h`) and the networking pack that provides `rl_net.h`. The target header selects the [UMM allocator](../../../examples/malloc/README.md), so include its directory, compile `umm_malloc.c`, and configure its heap and locking. The port uses IPv4 for connect. Its accept read-timeout helper is a stub. Check listener behavior before choosing a server example. |
| Green Hills INTEGRITY | `INTEGRITY` | `INTEGRITY` | Use the BSP's INTEGRITY and POSIX socket headers/libraries. The socket header sets `HOST_PLATFORM=1`. Inspect the selected example's host branch for console, filesystem and startup calls, and replace or exclude that entry point as the application requires. |
| SEGGER embOS | `embOS` | Match the board's TCP/IP stack | The OS header supplies embOS locking and allocation. A board using lwIP Netconn can select the `lwIP` row. For embOS/IP, supply the native selib socket operations or drive the TLS core with the application's own I/O. The separately bundled BAS embOS/IP dispatcher is for adapter applications. |
| POSIX sockets on a POSIX host or RTOS | `Posix` or the board's own OS header | `Posix` | Use the target compiler/sysroot, BSD sockets and the pthread/time services required by the chosen OS header. For QNX or a VxWorks POSIX application, use the BSP's link libraries and resolve host-example facilities such as terminal input separately. For QNX SDP see the [direct cross-build below](#cross-compile-certcheck-with-qnx-sdp). |
| Windows host | `Windows` | `Windows` | Use the [Visual Studio projects](../../../build/VS/SharkSSL.sln), Winsock initialization and `ws2_32.lib`. |
| Bare metal | `BareMetal` | `lwIP-raw`, `Harmony` or `uip` | Compile `src/SeCtx.c` and the chosen port implementation, configure allocation and drive the event loop as described below. |

For a new environment, start with [the OS template](../../../inc/arch/_template/TargConfig.h) and [the socket contract](../../../inc/selib.h). Supply the allocator, mutexes, platform integer types and clock for the OS layer. A crypto-only application does not need a socket implementation. For native network examples, build the socket operations used by that client or server. Check `BA_BYTE_ORDER` against the compiler and network stack when using legacy ports. The [endian configuration](../../../inc/SharkSslConfigEndian.h) rejects the old `B_LITTLE_ENDIAN` and `B_BIG_ENDIAN` flags.

## Cross-compile CertCheck with QNX SDP

In a QNX SDP 8 environment with `qcc` on the path, run this from the SharkSSL root to build the x86-64 target executable. Use the compiler variant for the actual target when selecting another architecture.

~~~sh
# The QNX socket library provides the network calls used by selib.
qcc -Vgcc_ntox86_64 -O2 -fno-strict-aliasing -D_QNX_SOURCE -DSHARKSSL_CHECK_DATE=1 -Iinc/arch/Posix -Isrc/arch/Posix -Iinc -Iexamples src/SharkSSL.c src/selib.c examples/CertCheck.c -lsocket -o CertCheck-qnx
~~~

Run `./CertCheck-qnx` on a compatible QNX target with DNS and synchronized UTC. Check the per-server trust output.

## Platform services that must be compiled once

Some OS headers place service **definitions** under `_SHARKSSL_C_`. The amalgamation includes its public headers early. If a board project needs these supplied definitions (for example ThreadX allocation/time, MDK mutexes, or MQX time), add one board-owned C file such as the following. Keep the macro local to that file. If the board implements the services itself, link those implementations instead.

~~~c
/* Instantiate the selected target header's platform services once. */
#include <string.h>
#define _SHARKSSL_C_
#include "TargConfig.h"
~~~

With the shipped FreeRTOS target header the mutex operations are empty even though the header checks `configUSE_MUTEXES`. A single-task example can use this configuration. For concurrent TLS users, supply working mutex operations in the application's target configuration or serialize access. ThreadX's debug assertion declaration and definition also differ in return type in the shipped header. If enabling that port's assertions, use a board-owned consistent declaration/definition and route failures to the board's diagnostics.

## ThreadX and NetX Duo

Start from a vendor application that already has a working NetX IP instance, packet pool, TCP and DNS. Add the ThreadX kernel, NetX and DNS add-on include paths for the **same** port, CPU and library configuration. For native CertCheck, the SharkSSL sources are `src/SharkSSL.c`, `src/selib.c`, `src/arch/NetX/seNetX.c`, `examples/CertCheck.c`, and the one platform-services file above. Enable `SHARKSSL_CHECK_DATE=1`. For visible output also enable `XPRINTF=1` and implement `_xprintf`. Provide `getMilliSec` from an elapsed-time clock.

The supplied native socket header includes `nx_dns.h`. Some NetX Duo releases ship the IPv4-compatible `nx_dns_host_by_name_get` API in `nxd_dns.h`. With such a release, put an application include directory containing a one-line `nx_dns.h` that includes `<nxd_dns.h>` ahead of the vendor paths, and link the matching DNS implementation.

The socket-name helper in the shipped `seNetX.c` cannot compile its `FEATURE_NX_IPV6` branch with current NetX Duo headers. For an **IPv4 project** using that NetX Duo configuration, build NetX Duo, the DNS add-on and the application consistently with `NX_DISABLE_IPV6`. A dual-stack project requires an adapted socket-name helper. Changing only the application's stack defines can change the layout of NetX objects relative to the linked library.

After creating the byte pool and configuring the network, initialize the port from the application task with the board's actual objects and synchronized UTC.

~~~c
/* pool, ip and dns are initialized board-owned objects. */
baSetTxBytePool(pool);
baInitTxUnixTime(utcSeconds, TX_TIMER_TICKS_PER_SECOND);
seNetX_init(ip, dns);
mainTask(NULL);
~~~

The native port's `VRSP` handler calls `time2Reboot` on unexpected NetX failures. Its default prints and spins. Adapt that handler to the board's recovery policy before deployment.

NetX turns a listening socket into a connected socket during accept. The [NetX port notes](../../../src/arch/NetX/README.txt) describe the pointer swap in `se_accept`. A multi-worker server such as `MultiWsLedServer` needs socket storage that remains owned by each worker while the listener accepts the next connection.

## Bare-metal event loops

Select `inc/arch/BareMetal`, `inc`, `examples` and the chosen `src/arch` directory. Configure an allocator and an advancing UTC clock. Provide the example-specific I/O callbacks and size the saved stack for the actual call depth. With a static stack buffer, initialize the context with `SeCtx_constructor(&ctx, mainTask, stackBuffer, sizeof(stackBuffer))`. The [context header](../../../inc/SeCtx.h) also describes the dynamic-buffer configuration.

| Network stack | C source under `src/arch/` | How to drive it |
| --- | --- | --- |
| lwIP raw TCP | `lwIP-raw/seLwIP.c` | Service packets and `sys_check_timeouts()`, then call `SeCtx_run(&ctx)`. Keep callback-referenced socket storage valid while the sequential task is suspended. Match the port's raw TCP, DNS and address types to the lwIP version. [Port notes](../../../src/arch/lwIP-raw/README.txt) |
| Microchip Harmony TCP/IP | `Harmony/seHarmony.c` | Service the Harmony stack and call `SeCtx_run` from its main loop. Use the port's allocator setup. This is a client socket port. [Port notes](../../../src/arch/Harmony/README.txt) |
| uIP | `uip/seuip.c` | Provide DHCP, DNS and the millisecond tick. Run `SeCtx_run` directly after `uip_input` and during idle processing for timeouts. This is a client socket port. [Application callbacks and port setup](../../../src/arch/uip/README.txt) |

Some per-port notes use an older `examples/arch` layout. The socket directories for this distribution are under `src/arch`. Keep the matching `inc/arch/<OS>` include directory when building these ports so relative includes can resolve the exported headers.
