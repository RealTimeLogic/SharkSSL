# SharkSSL Amalgamated

SharkSSL is a compact C library that brings Transport Layer Security (TLS) 1.3 and 1.2 to embedded clients and servers. The TLS core comes in one source file and works with your existing networking code on bare metal (no operating system), a real-time operating system (RTOS), or embedded Linux.

- **[Post-quantum cryptography (PQC)](#post-quantum-cryptography)** lets a TLS 1.3 connection establish its keys using both classical cryptography and ML-KEM, an algorithm designed to resist attacks by future quantum computers. Your device can also verify post-quantum signatures on firmware updates.
- **[Platform Security Architecture (PSA)](#platform-managed-cryptography-with-psa)** lets SharkSSL use your device's cryptography service. On hardware with an isolated key store, the service can sign a TLS handshake while the private key stays out of application memory.

The included publisher runs the **unmodified [Eclipse Paho MQTT C](https://eclipse.dev/paho/clients/c/)** library, which lets applications publish and subscribe to messages. It runs on NXP's [FRDM-RW612](https://docs.zephyrproject.org/latest/boards/nxp/frdm_rw612/doc/index.html) development board under the [Zephyr](https://docs.zephyrproject.org/latest/introduction/index.html) real-time operating system. SharkSSL's [OpenSSL adapter](#openssl-adapter-api) supplies the TLS calls Paho already uses, and the board's PSA service handles the cryptography. You can also run the publisher on Windows or Linux and watch its messages arrive with the included [Python subscriber](compat/openssl/integrations/paho-mqtt/README.md#watch-the-messages-with-python). [Build the Paho MQTT example](compat/openssl/integrations/paho-mqtt/README.md)

The package also includes cryptographic functions you can use independently of TLS and **five protocol libraries** for messaging, web connections, and email. [Included protocol libraries](#included-protocol-libraries) · [SharkSSL product overview](https://realtimelogic.com/products/sharkssl/) · [Integration guides](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslGuides.html)

## Understand the TLS Essentials

A TLS connection starts with a **handshake**: the two sides agree on settings and establish secret keys to protect the data they exchange. In a typical connection, the server also proves its identity using a certificate and a private key.

The [certificate management guide](https://realtimelogic.com/ba/doc/en/C/shark/certmanagement.html) explains the pieces:

- A **certificate** associates an identity, such as a server name, with a **public key**. Others can use that public key to check digital signatures made with the matching **private key**, which must remain secret.
- A **certificate authority (CA)** signs certificates. Your application decides which authorities to trust. A **certificate chain** links the server's certificate through its issuers to a trusted authority.
- **Mutual TLS (mTLS)** adds a client certificate so the server can verify the client's identity too.

For new device and CA certificates, we recommend **P-384**. Pair it with SHA-384 when signing a request or certificate. Ask your CA which chain it supplies so you can check that your clients trust every issuer. See [choosing a signing key](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslIssuance.html#shark_issuance_keys).

To give a device its own identity, use SharkSSL to create a certificate signing request (CSR) for the device's public key. The issuer approves the requested names and uses SharkSSL's optional signing API to issue a TLS client or server certificate. The device can then check the key, names, issuer, and validity dates before installing the certificate. [Certificate request and issuance example](examples/CSR.c)

**An encrypted connection still needs an identity check.** Before sending sensitive data, a client must check certificate trust and the expected server name. Certificate validity checks also require the correct device time and date to be enabled. See the [certificate tutorial](https://realtimelogic.com/articles/Certificate-Management-for-Embedded-Systems) for an introduction, and the management guide for SharkSSL's configuration and trust-checking functions.

## Using AI to Fast-Track Your Learning

SharkSSL is a complex product with many features, and finding the right compile-time flags and other settings can take time. We've included AI skills to help you get an example running sooner. You can use them to build and test the included examples and protocols on your host computer or your embedded device.

After installing an AI coding agent on your computer, open your local copy of SharkSSL and ask the agent to read [AGENTS.md](AGENTS.md). Then tell it which example or protocol you'd like to try and where you want to run it.

The two prompts below show how to build a [SharkMQTT](https://realtimelogic.com/products/sharkmqtt/) client on Zephyr and watch its messages arrive in a browser. Copy either prompt into your agent. You can adapt it for your own development board and RTOS, or ask the agent to build the publisher as a native application for Windows or Linux.

### Use native SharkSSL for a hybrid PQC handshake

Choose this prompt to combine classical elliptic-curve key exchange (ECDHE) with the post-quantum ML-KEM algorithm in one TLS 1.3 handshake. Replace `<west-board>` with the board target you pass to `west build -b`. Your board needs network access, a source of cryptographically secure randomness, and enough memory for the handshake. See [Board-independent prompt](skills/port-sharkssl-examples/references/zephyr-hybrid-mqtt-prompt.md) for details.

> **Note that this prompt requires a broker that supports PQC.**

```text
Use the SharkSSL skills and native cryptography to build a SharkMQTT publisher
for Zephyr board <west-board>. Connect anonymously to broker.emqx.io:8883.
Before every MQTT CONNECT, require TLS 1.3 with hybrid ECDHE + ML-KEM, log
the negotiated group, and verify the hostname, the chain to EMQX's published
CA, and the certificate dates against synchronized UTC on that connection.

After an accepted CONNACK, publish the client ID and an increasing sequence
number every two seconds to sharkssl/examples/<west-board>/status (QoS 0,
non-retained). Reconnect and repeat all checks after a disconnect. Give me
the build and flash commands. Verify five consecutive messages in MQTTX Web.
Test that an untrusted issuer, a TLS-1.2-only peer, and a classical-only
TLS 1.3 peer each receive zero MQTT bytes.
```

### Use the Board's PSA Crypto Service

We used the FRDM-RW612, but you can use any board that provides a PSA API; just make sure to change the prompt instructions below.

Choose this prompt to use the board's Trusted Firmware-M (TF-M) service through the PSA Crypto API. A PSA provider can use software or hardware acceleration. The provider in the NXP (we used nxp-v4.4.1.1) workspace lacks ML-KEM, so this example uses conventional TLS 1.3 key exchange, not hybrid PQC. However, the prompt above uses hybrid PQC key exchange using software ciphers.

For this example, prepare the NXP Zephyr workspace, connect the board to Ethernet, and plug the debug USB cable into your computer. See [Workspace setup](compat/openssl/integrations/paho-mqtt/README.md#prepare-the-zephyr-workspace) for details.

```text
Use the SharkSSL skills to build a SharkMQTT publisher for Zephyr target
frdm_rw612/rw612/ns using TF-M PSA Crypto. Connect anonymously to
broker.emqx.io:8883. Before every MQTT CONNECT, require TLS 1.3 and verify
the hostname, the chain to EMQX's published CA, and the certificate dates
against synchronized UTC on that connection.

After an accepted CONNACK, publish the client ID and an increasing sequence
number every two seconds to sharkssl/examples/frdm-rw612/status (QoS 0,
non-retained). Reconnect and repeat all checks after a disconnect. Give me
the build and flash commands. Verify five consecutive messages in MQTTX Web.
Test that an untrusted issuer and a TLS-1.2-only peer receive zero MQTT bytes.
```

**Additional Details:**
- [FRDM-RW612 integration guide](skills/port-sharkssl-examples/references/zephyr.md)
- [Full PSA prompt](skills/port-sharkssl-examples/references/zephyr-mqtt-prompt.md)

### Watch your board publish

1. Flash the generated firmware using the command for your board and open its serial console (or ask the AI agent to do it). Look for a verified TLS 1.3 connection followed by **CONNACK**, the broker's acknowledgment that it accepted the MQTT connection. For the hybrid prompt, also look for the negotiated group, such as `X25519MLKEM768`.
2. Open [MQTTX Web](https://mqttx.app/web-client) and select **Try public broker**.
3. Select **New Subscription**, enter the exact topic you gave the publisher, leave the quality of service (**QoS**) at **0**, and select **Confirm**. Match the client ID in the messages to your board's serial console. Look for consecutive sequence numbers arriving about two seconds apart.

TLS authenticates EMQX to the board and encrypts the connection. However, anyone can subscribe to the topic or publish to it, and anyone can copy the client ID in a message.


> Note that using a public broker, including the [EMQX public broker](https://www.emqx.com/en/mqtt/public-mqtt5-broker), that does not require client authentication can never be trusted, as explained in the tutorial [How Hackers Can Easily Penetrate Your MQTT Solution](https://realtimelogic.com/articles/How-Hackers-Can-Easily-Penetrate-Your-MQTT-Solution)

## Build the Included Examples

The [example catalog](skills/build-sharkssl-examples/references/examples.md) lists the build target, inputs, and expected result for each program. Developers and AI agents can follow the [host build](skills/build-sharkssl-examples/SKILL.md), [RTOS porting](skills/port-sharkssl-examples/SKILL.md), or [OpenSSL adapter](skills/use-sharkssl-openssl/SKILL.md) skill directly from this checkout.

Use the steps below for the native SharkSSL examples on Linux or Windows. For the complete Paho application on Zephyr, Windows or Linux, follow the [Paho build guide](compat/openssl/integrations/paho-mqtt/README.md), which builds its required components for you.

The [LED-JSON example](examples/LED-JSON.c) exchanges LED commands and state over TLS. It is the only example that needs the separate [Real Time Logic JSON library](https://github.com/RealTimeLogic/JSON) to read and write JSON, a text format for structured data. To build all 15 standard examples, use [Git](https://git-scm.com/) to clone the two repositories side by side. You can skip the JSON checkout if you do not need that example.

```sh
git clone https://github.com/RealTimeLogic/SharkSSL.git
# Optional: needed only for the LED-JSON example.
git clone https://github.com/RealTimeLogic/JSON.git
cd SharkSSL
```

### Linux

Install Git, the [GNU Make](https://www.gnu.org/software/make/) build tool, and the [GCC](https://gcc.gnu.org/) C/C++ compilers. From the repository root, build the examples and run [`RayCrypto-ECDSA`](examples/RayCrypto-ECDSA.c). It signs data with a private key and verifies the signature with the matching public key using the [Elliptic Curve Digital Signature Algorithm (ECDSA)](https://realtimelogic.com/ba/doc/en/C/shark/group__ECDSA.html). It runs locally with demonstration keys and needs no server or account.

```sh
make -C build -j4
# Sign and verify data locally; this example does not open a TLS connection.
./build/RayCrypto-ECDSA
```

The program should report successful signature verification. The [example guide](https://realtimelogic.com/ba/doc/en/C/shark/group__SharkExamples.html) explains the other programs and their setup. The build writes the examples, three [certificate and key conversion tools](https://realtimelogic.com/ba/doc/en/C/shark/certmanagement.html#CertificateTools), and the libraries they use to `build/`. Without the JSON checkout, it builds the other 14 examples.

To generate a fresh P-384 key and sign a certificate request with SHA-384,
enable ECC key generation for both the library and [the CSR example](examples/CSR.c).
The default Linux build uses the bundled P-256 key for its ECC requests.
Run these commands from the repository root with test data only. The example
can print private keys.

```sh
make -B -C build -j4 XCFLAGS=-DSHARKSSL_ENABLE_ECCKEY_CREATE=1 CSR
./build/CSR
```

Look for `CSR with dynamic ECC key successfully created`. The bundled CA
signs the resulting certificate with its own P-256 key. To restore the
default build settings, run `make -B -C build -j4 CSR`.

### Windows

Install Git and [Visual Studio](https://visualstudio.microsoft.com/vs/), Microsoft's development environment, with **Desktop development with C++** and the [Windows Software Development Kit (SDK)](https://developer.microsoft.com/en-us/windows/downloads/windows-sdk/). Open [SharkSSL.sln](build/VS/SharkSSL.sln), select Debug or Release and x64 (64-bit) or Win32 (32-bit), then choose **Build Solution**. If you skipped the JSON checkout, unload LED-JSON in Solution Explorer first.

To try the same local signature example, right-click **RayCrypto-ECDSA**, select **Set as Startup Project**, and run it. Executables go to `build/VS/bin/<platform>/<configuration>/`. To build from a Visual Studio Developer Command Prompt, run [MSBuild](https://learn.microsoft.com/en-us/visualstudio/msbuild/msbuild), the build tool that comes with Visual Studio.

```bat
msbuild build\VS\SharkSSL.sln /m /p:Configuration=Release /p:Platform=x64
```

If your JSON checkout is elsewhere, pass `JSON_ROOT=/path/to/JSON` to Make or `/p:JsonRoot=C:\path\to\JSON` to MSBuild. Before running a network example, follow its [setup instructions](https://realtimelogic.com/ba/doc/en/C/shark/group__SharkExamples.html); email and cloud examples need your service address and credentials.

## Core source and porting layers

When you are ready to integrate SharkSSL, choose an **application programming interface (API)**, the functions your code calls. The [API selection guide](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslApiMap.html) distinguishes TLS connections, individual cryptographic operations, and the protocol libraries.

For TLS, choose how SharkSSL connects to your networking code:

- **Your application already handles network data:** use the [transport-independent API](https://realtimelogic.com/ba/doc/en/C/shark/index.html#SharkTransportAgnosticIntro). SharkSSL processes TLS data; your code sends and receives the bytes through a reliable, ordered connection.
- **Your platform has sockets:** use [the socket example library, `selib`](https://realtimelogic.com/ba/doc/en/C/shark/group__selib.html), with the matching platform port. A socket is the application's interface to a network connection. The normal `selib` calls are blocking: they wait for an operation to complete or time out.
- **Using our IoT protocols, but your device has no operating system:** see the [bare metal integration guide](https://realtimelogic.com/ba/doc/en/C/shark/group__BareMetal.html). The optional [`SeCtx` socket context manager](src/SeCtx.c) supports the documented ports for event-driven networking, where incoming data triggers processing.

The main files are:

| File or directory | Purpose |
| --- | --- |
| [`src/SharkSSL.c`](src/SharkSSL.c) | Combined, platform-independent TLS and cryptography implementation. |
| [`inc/SharkSSL.h`](inc/SharkSSL.h) | Public SharkSSL API declarations. |
| `inc/arch/<platform>/TargConfig.h` | Target settings and adaptation to the operating system and processor. |
| [`src/selib.c`](src/selib.c) | Socket helpers used by the protocol examples. |
| [`src/arch/`](src/arch/) | Network-specific support for `selib` where required. |
| [`src/SeCtx.c`](src/SeCtx.c) | Socket context manager for supported bare metal ports. |

For example, on Linux you can use the POSIX port, which targets standard Unix-style operating-system interfaces, to build a static library (compiled code that you link into your application):

```sh
# Compile the core, then package the object file into a library.
gcc -c src/SharkSSL.c -Iinc -Iinc/arch/Posix
ar rcs libsharkssl.a SharkSSL.o
```

For firmware, use the matching platform port and cross compiler, which builds code for your device rather than your development computer. Follow [Configure SharkSSL for Your Build](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslBuild.html) for feature settings, memory, device time, and a source of unpredictable data for generating cryptographic keys. Example keys and demonstration random-number inputs must be replaced for a product.

## OpenSSL Adapter API

[OpenSSL](https://openssl-library.org/) is another TLS and cryptography library with its own API. If your application already uses it, the [OpenSSL adapter](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSsl.html) lets you retain supported calls such as `SSL_connect` and `SSL_read_ex` while SharkSSL does the work underneath. It supports a [documented subset of OpenSSL interfaces](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSslScope.html). Recompile your application with the adapter headers and the matching SharkSSL build. The supplied examples select the sources and settings for their target.

### Choose the files for your own application

The desktop projects build a library for you. When using that library, apply [its configuration header](build/SharkSSLOpenSSLConfig.h) to your callers and link the library once. For a smaller custom build, choose these settings in your own project.

1. Put `compat/openssl/include` ahead of system OpenSSL headers. Compile [SharkSslOpenSSL.c](compat/openssl/SharkSslOpenSSL.c) as C.
2. Define `SHARKSSL_OSSL_COMPONENTS` for the adapter and all callers. Choose `0x05` for memory buffers, `0x13` for hashes, `0x25` for TLS with credentials in memory or `0x65` for TLS with file loading. The default `0xFF` includes the socket dispatcher. See the [component bits and dependencies](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSslBuild.html#SharkSslOpenSslBuild_choose_components).
3. For crypto or TLS, add [src/SharkSSL.c](src/SharkSSL.c) once, with the matching platform headers and native settings. Memory buffers alone need no native library. For TLS over a connected socket, also define `SHARKSSL_OSSL_ENABLE_SOCKET=1`. Follow the [TLS example](examples/openssl/SharkSslOsslTlsExample.c) for startup and peer verification.
4. Rebuild all objects after changing the mask. If you use the dispatcher, keep the separate compile settings in the [Makefile](build/Makefile) for its platform code.

### The Paho MQTT C Example

The [Paho MQTT C example](compat/openssl/integrations/paho-mqtt/README.md) runs the **unmodified Eclipse Paho MQTT C client** on Windows, Linux and Zephyr. Windows and Linux use SharkSSL's native cryptography. On NXP's FRDM-RW612, [Trusted Firmware-M (TF-M)](https://www.trustedfirmware.org/projects/tf-m/) provides the PSA Crypto service. The chip's Arm TrustZone hardware isolates that service from Zephyr. The FRDM-RW612 example was tested with [Zephyr SDK 1.0.0](https://github.com/zephyrproject-rtos/sdk-ng/releases/tag/v1.0.0) and the TF-M 2.2.2 revision pinned by [NXP's `nxp-v4.4.1.1` workspace](https://github.com/nxp-zephyr/nxp-zsdk/releases/tag/nxp-v4.4.1.1). The example includes the adapter settings and platform integration. Follow the instructions for your target, then use the supplied Python subscriber to watch the publisher's numbered messages.

### Cryptography and in-memory TLS

To explore individual adapter APIs, start with the [crypto example](examples/openssl/SharkSslOsslCryptoExample.c). Using fixed demonstration inputs, it shows three operations described in the adapter guide: SHA-256 hashing (making a fixed-size fingerprint of data), HMAC (detecting message changes using a shared secret), and HKDF (deriving keys from an input secret).

```sh
make -C build SharkSslOsslCryptoExample
./build/SharkSslOsslCryptoExample
```

The [TLS example](examples/openssl/SharkSslOsslTlsExample.c) runs a client and server in one process. It passes encrypted bytes through **memory BIOs**, OpenSSL-style input/output buffers, instead of a network connection. The client verifies the server's certificate and hostname before exchanging messages.

Supply your server certificate chain, its matching unencrypted private key, and the trusted CA certificate in [PEM format](https://realtimelogic.com/ba/doc/en/C/shark/certmanagement.html), a text encoding used for certificates and keys. The final argument is the server name to verify. These files are inputs you provide; use `localhost` below only if your certificate covers that name.

```sh
make -C build SharkSslOsslTlsExample
./build/SharkSslOsslTlsExample server.pem key.pem ca.pem localhost
```

### SoDisp

The [Barracuda Embedded Web Server](https://realtimelogic.com/products/barracuda-web-server/) is a C/C++ library for adding a web server to a device. SharkSSL's optional dispatcher integration uses two of its components. [SoDisp](https://realtimelogic.com/ba/doc/en/C/reference/html/structSoDisp.html) watches sockets for events, and [BaTimer](https://realtimelogic.com/ba/doc/en/C/reference/html/structBaTimer.html) schedules work and timeouts. The OpenSSL adapter does not use selib, the socket library used by SharkSSL's native examples.

SoDisp provides socket and event interfaces across supported operating systems, including RTOSs. The HTTPS client helper opens a TCP connection and attaches it to TLS through a dispatcher BIO. When TLS needs more data or room to send, SoDisp reports socket readiness so the application's callback can continue. BaTimer schedules buffered work and checks timeouts even when the peer is silent. Multiple TLS connections can share one dispatcher and timer manager.

Use SoDisp when the same application needs to run on several platforms. Applications that already manage their own sockets, such as Paho, can use the adapter's [direct socket integration](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSslTransport.html) instead. The [dispatcher HTTPS client example](examples/openssl/SharkSslOsslDispatcherExample.c) shows the SoDisp path: it verifies the server's certificate and hostname, sends a request and prints the response.

To try it locally, start an HTTPS server in one terminal using the certificate and key from the previous example. The [OpenSSL `s_server` command](https://docs.openssl.org/3.5/man1/openssl-s_server/) runs the test server.

```sh
openssl s_server -accept 9443 -cert server.pem -key key.pem -www
```

In a second terminal, build and run the client. You can also supply your own server's DNS name, port, and trusted CA file.

```sh
make -C build SharkSslOsslDispatcherExample
./build/SharkSslOsslDispatcherExample localhost 9443 ca.pem
```

On Windows, build and run the projects with the same names in the solution. For your own desktop application using native cryptography, add `compat/openssl/include` to its header search path and apply the [adapter build configuration](build/SharkSSLOpenSSLConfig.h) when compiling each source file that uses the adapter. These builds include the native SharkSSL core in `libSharkSSLOpenSSL.a` on Linux and `SharkSSLOpenSSL.lib` on Windows. For a dispatcher-based application, also link `libSharkSSLDispatcher.a` or `SharkSSLDispatcher.lib`. The Paho builds use their own configuration supplied with the integration.

The [bundled dispatcher](compat/openssl/transport/bas/) includes the shared connection code and the OS and network porting layers. The Makefile pairs POSIX threads with the `select` dispatcher on Linux. The Visual Studio project pairs Windows threads with Winsock. For firmware, choose the thread and socket ports for your RTOS and TCP/IP stack and provide the corresponding vendor SDK. See the [adapter build guide](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSslBuild.html).

## Choose a cryptography configuration

The default build uses SharkSSL's native C cryptography. Apply the same feature settings to the library and the application that includes its headers; the defaults are in [`inc/SharkSSL_cfg.h`](inc/SharkSSL_cfg.h).

### Constant-time cryptography and assembly acceleration

This package provides **AES (Advanced Encryption Standard)**, an encryption algorithm, and **AES-GCM**, which combines AES encryption with checks for altered data. Their portable C implementations are **constant-time** with respect to secret values: secret keys and data do not select branches or memory-access patterns in these implementations. This reduces exposure to attacks that try to infer secrets from execution timing; it does not mean every message takes the same time to process. See [constant-time cryptography and acceleration](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslAcceleration.html) for the scope of these protections.

The **full SharkSSL SDK** adds processor-specific, **assembler-optimized cryptography** across many platforms. Those assembly sources are supplied separately from this amalgamated package. For example, supported x86/x64 and 64-bit Arm implementations use dedicated processor instructions to encrypt TLS data faster through the same API. The acceleration guide lists platforms, algorithms, and build requirements.

### Post-quantum cryptography

SharkSSL supports two families of post-quantum algorithms. **ML-KEM** helps two peers establish a shared secret. **ML-DSA** creates and verifies digital signatures. You can enable the features your product needs.

- **Protect a TLS connection.** Enable `SHARKSSL_ENABLE_PQC` for TLS 1.3 hybrid PQC key exchange. For example, X25519MLKEM768 combines conventional elliptic-curve key exchange with ML-KEM-768. You can allow conventional connections as a fallback or require a hybrid connection.
- **Authenticate a TLS peer.** Enable `SHARKSSL_ENABLE_MLDSA_CERT` to verify ML-DSA signatures on certificates and in TLS 1.3 handshakes. Add `SHARKSSL_ENABLE_MLDSA_SIGN` to sign with a native ML-DSA private key. SharkSSL supports ML-DSA-44, ML-DSA-65, and ML-DSA-87.
- **Verify a firmware update.** With `SHARKSSL_USE_MLDSA` enabled, an updater can read the image in chunks and verify its signature with a trusted public key before accepting it. Only a chunk of the image needs to fit in RAM at a time. This works independently of TLS.

These features are disabled by default. The PQC guide covers compatible peers, configuration, and how much extra memory and network traffic to budget for during a handshake. [Post-quantum integration guide](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslPqc.html)

### Platform-managed cryptography with PSA

The **Platform Security Architecture (PSA) Crypto API** gives SharkSSL a standard way to request cryptographic operations from your platform's **provider**, the software that performs them and manages keys. Key protection, hardware acceleration, and available algorithms depend on the provider and the device.

On the NXP FRDM-RW612, Arm TrustZone isolates the PSA service in Trusted Firmware-M (TF-M) from the Zephyr application. The Paho example uses that service to encrypt its connection to the broker. It connects anonymously and has no client credentials to store. See [Paho on Zephyr](compat/openssl/integrations/paho-mqtt/README.md) for details.

[Xedge for Zephyr](https://github.com/RealTimeLogic/Xedge4Zephyr/blob/main/doc/frdm-rw612.md) is a Lua application server that runs on the same board and uses PSA to protect stored secrets. When a browser connects over HTTPS, TF-M signs the handshake and keeps the private key in its secure environment. Xedge stores its user database in a configuration file encrypted with a key derived from a device-specific secret in TF-M. Copying the file to another board leaves the database encrypted.

To use your own platform's provider, select a supported `SHARKSSL_PSA_CONSUMER` configuration and link the provider with its matching headers and settings. [PSA consumer integration guide](https://realtimelogic.com/ba/doc/en/C/shark/SharkSslPsaConsumerGuide.html)

## Included protocol libraries

TLS protects a connection; an **application protocol** defines the messages sent over it. These five libraries are included free of charge and work with SharkSSL when encryption is required. Their use remains subject to the [SharkSSL Amalgamated license terms](#license).

| Library and documentation | What you can build | Source |
| --- | --- | --- |
| [SharkMQ](https://realtimelogic.com/ba/doc/en/C/shark/group__SMQLib.html) | A secure client for [SMQ](https://realtimelogic.com/ba/doc/en/SMQ.html), a messaging protocol for devices and browsers. A broker routes published messages to subscribers. | `src/SharkMQ.c` |
| [SharkMQTT](https://realtimelogic.com/ba/doc/en/C/shark/group__MQTTLib.html) | A compact MQTT client. MQTT is a messaging protocol in which a broker forwards published messages to clients subscribed to the matching topics. | `src/SharkMQTT.c` |
| [WebSocket Client Lib](https://realtimelogic.com/ba/doc/en/C/shark/group__WsClientLib.html) | A WebSocket client for a persistent connection that lets either side send messages without waiting for a request. | `src/WsClientLib.c` |
| [SMTP client](https://realtimelogic.com/ba/doc/en/C/shark/group__SMTP.html) | An email sender using the Simple Mail Transfer Protocol. It supports TLS from the start (SMTPS) or upgrading a connection to TLS (STARTTLS). | `src/SMTP/SMTP.c` |
| [Minnow Server](https://realtimelogic.com/ba/doc/en/C/shark/group__MSLib.html) | A small web and WebSocket server. It serves HTTP, the web's request/response protocol, or HTTPS, which protects HTTP with TLS. | `src/MinnowServer/MSLib.c` |

The optional `src/SMTP/BufPrint.c` and `src/MinnowServer/ZipFileSystem.c` files support the SMTP and Minnow Server libraries.

To run the full browser example over HTTPS and secure WebSockets, put `MinnowServer` and `JSON` alongside `SharkSSL`. Follow [Build with SharkSSL](https://github.com/RealTimeLogic/MinnowServer#build-with-sharkssl).

To compile the [MQTT chat example](examples/Chat-MQTT.c) directly on Linux, add its protocol source and the POSIX socket layer:

```sh
gcc -pthread -Iinc -Iinc/arch/Posix -Isrc/arch/Posix -o Chat-MQTT \
    src/SharkSSL.c src/SharkMQTT.c src/selib.c examples/Chat-MQTT.c
```

## Memory configuration

SharkSSL lets you select the algorithms and features your application needs to fit your device's memory budget. **Program storage (flash or ROM)** holds the compiled code and embedded certificate data. **RAM (working memory)** is needed for active connections, TLS buffers, certificate handling, and temporary calculations during a handshake. The amount required depends on your platform and configuration, including whether you enable post-quantum cryptography.

#### Suggestions:

Measure program size and peak RAM use on your target device with the certificates and number of simultaneous connections your product will use. Include both connection handshakes and normal data transfers. The [guide to reducing code and memory use](https://realtimelogic.com/ba/doc/en/C/shark/minimalbuild.html) explains how to reduce the build while preserving the security checks and compatibility your application needs.

SharkSSL's **memory allocator**, the code that reserves and releases working memory, is configurable. Use the allocator in [`examples/malloc`](examples/malloc/) or provide your own. Select it and other target-specific options in `inc/arch/<platform>/TargConfig.h`.

## Examples and tools

The `examples` directory includes, among others:

- [`LED-SMQ.c`](examples/LED-SMQ.c) exchanges LED commands and state between a device and a browser over SMQ.
- [`Chat-MQTT.c`](examples/Chat-MQTT.c): Sends and receives MQTT chat messages.
- [`AWS-MQTT.c`](examples/AWS-MQTT.c) connects to [AWS IoT Core](https://docs.aws.amazon.com/iot/latest/developerguide/what-is-aws-iot.html), Amazon's cloud service for exchanging messages with devices over MQTT. Supply your service address and device credentials before running it.
- [`WsEchoClient.c`](examples/WsEchoClient.c): Connects to a WebSocket service that sends received messages back to the client.
- [`SMTP-example.c`](examples/SMTP-example.c): Sends email using SMTP. Configure your email account first.
- [SharkTrust](https://realtimelogic.com/services/SharkTrust/) is a service that issues and renews HTTPS certificates for embedded web servers. [`SharkTrust.c`](examples/SharkTrust.c) shows how to use it with Minnow Server.

See the [official example documentation](https://realtimelogic.com/ba/doc/en/C/shark/group__SharkExamples.html) for setup and API details. The [`tools`](tools/) directory contains three command-line utilities for preparing credentials for firmware.

- [`SharkSSLParseCAList`](https://realtimelogic.com/ba/doc/en/C/shark/certmanagement.html#SharkSSLParseCAList) converts the CA certificates your device trusts into a SharkSSL CA list.
- [`SharkSSLParseCert`](https://realtimelogic.com/ba/doc/en/C/shark/certmanagement.html#SharkSslParseCert) combines an identity certificate and its private key in SharkSSL's certificate format.
- [`SharkSSLParseKey`](https://realtimelogic.com/ba/doc/en/C/shark/certmanagement.html#SharkSslParseKey) converts a standalone key into SharkSSL's key format.

For a guided device setup, see the [SharkSSL development environment for ESP32](https://realtimelogic.com/downloads/sharkssl/ESP32/), an educational package using the [FreeRTOS](https://www.freertos.org/) real-time operating system.

For an embedded SSH server, see the separate [SharkSSH repository](https://github.com/RealTimeLogic/SharkSSH).

## License

SharkSSL Amalgamated is licensed under either GPLv2 or a standard commercial license. See [LICENSE](LICENSE) for the GPLv2 terms.

If GPLv2 is not suitable for your product, a [commercial license](https://realtimelogic.com/contactus/license/) is available. A free commercial license may be available to qualifying small companies; see the [startup license](https://realtimelogic.com/startuplic/) for details.

## Export restrictions

This distribution includes cryptographic software. The country in which you reside may restrict the import, possession, use, or re-export of encryption software. Before using this software, check the applicable laws, regulations, and policies. See the [Wassenaar Arrangement](https://www.wassenaar.org/) for more information.

The U.S. Government Department of Commerce, Bureau of Industry and Security (BIS), has classified this software under Export Commodity Control Number (ECCN) 5D002.C.1. This classification includes information-security software that uses or performs cryptographic functions with asymmetric algorithms. The form and manner of this distribution make it eligible for export under the License Exception ENC Technology Software Unrestricted (TSU) exception. See Section 740.13 of the BIS Export Administration Regulations for the applicable requirements.
