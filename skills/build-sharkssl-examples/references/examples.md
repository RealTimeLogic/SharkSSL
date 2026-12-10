# Choose an example

Use this index for the packaged examples. Some source comments refer to additional example pages in the full SDK.

The name in the first column is the Make target, Visual Studio project, and executable unless the row gives two names. Follow the [host commands](../SKILL.md) to build just that target. For firmware, add the sources in the row to the [OS and network port recipe](../../port-sharkssl-examples/SKILL.md). Links point to the actual entry points.

## Local cryptography and certificates

| Target and source | Run it and check the result | Use it on a device |
| --- | --- | --- |
| [RayCrypto-ECDSA](../../../examples/RayCrypto-ECDSA.c) | No arguments or files. Signs a digest and verifies the signature for the enabled curves. Look for verification success. | `src/SharkSSL.c` plus the example. Its `selib.h` include needs a socket-port include directory even though the example uses no network. Call `mainTask(NULL)` on a conventional RTOS. Use native ECDSA and enable at least one of P-256 or P-521. `SHARKSSL_ECDSA_ONLY_VERIFY` selects the embedded verification vectors. |
| [CSR](../../../examples/CSR.c) | No arguments prints demonstration certificate requests and keys. For a short issuance check, run `CSR --issued-identity-test` with the standard host settings. Expect `ISSUED_IDENTITY_SUMMARY 8 8`. | `src/SharkSSL.c` plus the example. Enable `SHARKSSL_ENABLE_CSR_CREATION` or `SHARKSSL_ENABLE_CSR_SIGNING` as needed. The issuance check uses both, RSA and ECC. Call the required routines from the task or rename the example's `main` for this file only. Allow space for key generation and diagnostic output. |
| [SharkAESCrypt](../../../examples/SharkAESCrypt.c) | The `TEST` driver reads `Readme.txt.aes` in the working directory, using password `apples`, and writes `out.txt`. Supply a compatible AES Crypt v0, v1 or v2 file in a scratch directory. Expect `SUCCESS!` and compare the plaintext. | `src/SharkSSL.c` plus the example. Omit `TEST` to use its streaming decryptor with application read/write callbacks. Release the resulting plaintext only after decryption and authentication succeed. |

## Network clients

These native clients use `src/SharkSSL.c`, `src/selib.c` and the selected socket port. Add the protocol sources in the last column. On normal RTOS socket ports, the application entry point is `mainTask(NULL)`. On event-driven ports use the port's `SeCtx` startup. `examples/ExampleRng.h` has a predictable native demonstration seed. Replace it with platform entropy for deployment. See the [device startup instructions](../../port-sharkssl-examples/SKILL.md).

| Target and source | Peer, inputs and expected result | Additional sources and device hooks |
| --- | --- | --- |
| [CertCheck](../../../examples/CertCheck.c) | No arguments. Checks the `servers[]` list on HTTPS using the bundled `CA-list.h`. For a matching peer, look for `Certificate trusted` and the HTTP response. Different peers can have different results in one run. | No additional protocol source. Enable CA lists and `SHARKSSL_CHECK_DATE=1`, provide synchronized UTC, `getMilliSec` and console output. `USE_PARSED_CA_LIST` is defined in the example. Removing that definition selects `cacert.pem` in the working directory and requires the certificate-store API. |
| [Chat-MQTT](../../../examples/Chat-MQTT.c) | Connects to `broker.emqx.io:8883` by default. Start two copies with different client-ID prefixes and type a message in one. On Linux use `./build/Chat-MQTT eth0 A` and `./build/Chat-MQTT eth0 B`. On Windows use `Chat-MQTT.exe A` and `Chat-MQTT.exe B`. Watch the other client receive the message. | `src/SharkMQTT.c`. Implement `int getUniqueId(const char **id)` to point `*id` at six stable bytes and return 6. Implement nonblocking `int pollkb(void)` returning 0 when idle and a newline on Enter. Route `putchar` and `printf` to the board console as well as `_xprintf`. Set the broker hostname, port and matching CA when choosing a different broker. |
| [AWS-MQTT](../../../examples/AWS-MQTT.c) | Set `AWS_IOT_MQTT_HOST` and a unique client ID. Supply `AmazonRootCA1.pem`, `Demo_Thing.cert.pem` and `Demo_Thing.private.key` in the run directory. The AWS IoT policy must permit connecting, subscribing, publishing and receiving on the configured topics. Look for the subscribed test messages. | `src/SharkMQTT.c`. The device branch expects `AmazonRootCA1.h` and `DemoThingCert.h`. Generate them with the CA-list and certificate tools below. With ALPN enabled the example uses port 443, otherwise 8883. |
| [LED-SMQ](../../../examples/LED-SMQ.c) | Connects a simulated LED device to `https://simplemq.com/smq.lsp`. The optional broker override is a single argument, `-bURL`. Use the companion SMQ LED UI to change a light and observe the corresponding state. | `src/SharkMQ.c`. Implement the device and LED callbacks in [ledctrl.h](../../../examples/ledctrl.h), including a unique device ID. Match the trust anchor to the broker. |
| [LED-JSON](../../../examples/LED-JSON.c) | Uses TLS and JSON to exchange LED state with `SERVERNAME` on port 443. Use the device entry in the server's `/IoT/led/json/` UI. Building requires the companion RTL JSON checkout. | Implement the LED callbacks. From JSON add `BaAtoi.c`, `BufPrint.c`, `JDecoder.c`, `JEncoder.c` and `JParser.c` with the include order and `NO_JVAL_DEPENDENCY` settings from the [Makefile](../../../build/Makefile). The example uses selib directly. |
| [WsEchoClient](../../../examples/WsEchoClient.c) | No arguments. The default peer is the ELIZA WebSocket service. Type a line and observe the received WebSocket text. `ECHO_EX` selects the alternate echo service and CA list at compile time. | `src/WsClientLib.c`, `SHARKSSL_USE_SHA1=1` for WebSocket upgrade, and `pollkb` for board input. The demo logs a warning and continues after some failed trust checks. For authenticated application use, end the connection on that branch before sending data. |
| [smtp / SMTP-example](../../../examples/SMTP-example.c) | Linux executable `build/smtp`, Windows `SMTP-example.exe`. Pass one recipient address. The shipped default prints a configuration message. Before sending, enable an account branch and set the sender, server, credentials, **all** recipients (including `SMTP_addRecipient`), and TLS settings. `Email sent` means the SMTP server accepted the message. | `src/SMTP/SMTP.c` and `src/SMTP/BufPrint.c`. Supply `emailAddress` before entering the task, a matching CA list and console handling for the final `getchar()`. |

## Embedded web servers

| Target and source | Run it and check the result | Additional sources and device hooks |
| --- | --- | --- |
| [MultiWsLedServer](../../../examples/MultiWsLedServer.c) | No arguments. Connect to the printed HTTPS port. The host file callback reads `www/Led/` relative to the working directory. Supply the companion LED web assets in that directory to exercise the browser UI. This checkout ships the C server only. A listener alone verifies only startup. | Add `src/MinnowServer/MSLib.c` to the native network sources. Enable SHA-1 for WebSocket upgrade. Implement LED callbacks, a page provider, and one worker per connection. The supplied workers use POSIX or Windows threads. See the [NetX socket ownership note](../../port-sharkssl-examples/references/ports.md) before moving the worker to ThreadX. |
| [SharkTrust](../../../examples/SharkTrust.c) | No arguments. Uses the shared demo zone by default, stores `DEVICE.KEY` in its working directory, and prints the listener port. Enrollment needs DNS, service connectivity and valid UTC. Verify the issued identity in the browser. Serving the fallback certificate only demonstrates the listener. | Add `src/MinnowServer/MSLib.c` to the native network sources. Set `SHARKSSL_CHECK_DATE=1` and enable SHA-1 for the Minnow WebSocket upgrade. Supply board implementations of `getIpAddr`, `deviceName`, `readDeviceKey`, `saveDeviceKey` and `terminate`. Use the selected zone key and service CA. |

## OpenSSL applications

| Target and source | Run it and check the result | Build route |
| --- | --- | --- |
| [SharkSslOsslCryptoExample](../../../examples/openssl/SharkSslOsslCryptoExample.c) | No arguments. Prints SHA-256, HMAC and HKDF values for fixed inputs. | Shared adapter configuration and example helpers. |
| [SharkSslOsslTlsExample](../../../examples/openssl/SharkSslOsslTlsExample.c) | `server.pem key.pem ca.pem hostname [1.2|1.3]`. Exchanges two messages over memory BIOs. The expected hostname must match the certificate. | Host startup or device-provided contexts. |
| [SharkSslOsslDispatcherExample](../../../examples/openssl/SharkSslOsslDispatcherExample.c) | `hostname port ca.pem [connections]`. Fetches an HTTPS response from a real peer. Set 1 to 16 connections. | Shared adapter plus the BAS dispatcher and timer. |
| [Paho publisher](../../../compat/openssl/integrations/paho-mqtt/client.c) | Publishes numbered messages. The included subscriber can check delivery on the topic printed by the publisher. | Separate Linux Makefile, Windows `PahoMQTT` project, and Zephyr FRDM-RW612 application. Requires Paho C v1.3.14. |

Use the [OpenSSL adapter skill](../../use-sharkssl-openssl/SKILL.md) for commands, source profiles and firmware entry points. `HostStartup.c` and `SharkSslOsslExample.c` are shared support files.

## Prepare credentials

On Linux, `make -C build tools` builds the converters in `build/`. Use `SharkSSLParseCAList` for trusted CA certificates, `SharkSSLParseCert` for an identity certificate and its private key, and `SharkSSLParseKey` for a standalone key. On Windows, build the same tools at the repository root in a Visual Studio Developer Command Prompt.

~~~bat
rem Interactive cmd.exe syntax. Each tool includes its own copy of the TLS core.
for %T in (SharkSSLParseCAList SharkSSLParseCert SharkSSLParseKey) do cl /nologo /O2 /Iinc /Iinc\arch\Windows tools\%T.c /Fobuild\%T.obj /Febuild\%T.exe
~~~

With the AWS CA and device identity PEM files at the repository root, generate the headers in Bash.

~~~sh
# Generate the exact filenames included by AWS-MQTT's embedded branch.
./build/SharkSSLParseCAList AmazonRootCA1.pem > AmazonRootCA1.h
./build/SharkSSLParseCert Demo_Thing.cert.pem Demo_Thing.private.key > DemoThingCert.h
~~~

Add the output directory to the firmware include path. Treat the generated identity header as a private key. The embedded AWS branch refers to `sharkSslRSACert`, the converter's default name for an RSA identity. For an EC identity, use the generated `sharkSslECCert` symbol in the call to `SharkSsl_addCertificate`. The [tools](../../../tools/) are host utilities. The [allocator](../../../examples/malloc/README.md), certificate headers and `.ch` files are support material.
