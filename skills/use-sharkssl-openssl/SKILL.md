---
name: use-sharkssl-openssl
description: Build OpenSSL-style applications against SharkSSL Amalgamated, including the crypto, memory BIO TLS and dispatcher HTTPS examples, Eclipse Paho MQTT C and the shipped third-party integration profiles.
---

# Use the SharkSSL OpenSSL adapter

Choose the example by who moves the bytes. Run commands below from the **SharkSSL repository root**. The build supplies the adapter headers and compiles its own SharkSSL core configuration.

| Developer's task | Build and observe |
| --- | --- |
| Hash data or derive keys | `make -C build SharkSslOsslCryptoExample`, then `./build/SharkSslOsslCryptoExample`. It prints SHA-256, HMAC and HKDF results using fixed inputs. No files, sockets or credentials are needed. |
| Verify a TLS client/server exchange in memory | `make -C build SharkSslOsslTlsExample`, then `./build/SharkSslOsslTlsExample server.pem key.pem ca.pem localhost`. Supply the server chain, matching unencrypted private key and trusted CA in PEM format. The certificate must cover `localhost`. A successful run reports two exchanged messages. Append `1.2` or `1.3` to select a version. Use a different expected hostname to check that verification rejects it. |
| Fetch HTTPS using a shared dispatcher | `make -C build SharkSslOsslDispatcherExample`, then `./build/SharkSslOsslDispatcherExample localhost 8443 ca.pem 2` against your TLS-enabled HTTP server. The hostname must match its certificate. The first HTTP response goes to stdout and each client's result to stderr. |
| Publish MQTT through Eclipse Paho C | Use the [Paho build guide](../../compat/openssl/integrations/paho-mqtt/README.md). It covers Linux, Windows, Zephyr, and a local broker. The sample prints its topic and numbered messages after broker acknowledgment. |
| Build curl, Mosquitto or another shipped package | Find the component in the [third-party integration index](../../compat/openssl/integrations/README.md), then use that package's README and build profile. The listed revisions identify the versions tested. The index identifies which executable, module or library each recipe produces and how to cross-compile for embedded Linux. |

On **Windows**, use a Visual Studio Developer Command Prompt. The three standard projects and executables have the same names as their Make targets.

~~~bat
rem Build and run the offline crypto example.
msbuild build\VS\SharkSslOsslCryptoExample.vcxproj /m /p:Configuration=Release /p:Platform=x64
build\VS\bin\x64\Release\SharkSslOsslCryptoExample.exe
~~~

For local TLS credentials, the [local broker recipe](../../compat/openssl/integrations/paho-mqtt/README.md#try-it-with-a-local-mosquitto-broker-on-linux) generates a CA and a `localhost` server identity using the OpenSSL command-line tool. Its generated private key is named `server.key`. Pass that filename to the TLS example. For a local dispatcher peer, start `openssl s_server -accept 127.0.0.1:8443 -cert server.pem -key server.key -www` in the credential directory, then run the dispatcher example with that directory's `ca.pem`.

## Build Paho for a board

All three builds use the same pinned Paho C checkout.

~~~sh
git clone --depth 1 --branch v1.3.14 https://github.com/eclipse-paho/paho.mqtt.c.git compat/openssl/integrations/paho-mqtt/paho.mqtt.c
# Remember this checkout before changing to the west workspace.
export SHARKSSL_DIR="$PWD"
~~~

- **Linux** uses `make -C compat/openssl/integrations/paho-mqtt`. Run `./compat/openssl/integrations/paho-mqtt/build/paho-mqtt`.
- **Windows** uses `msbuild build\VS\PahoMQTT.vcxproj /m /p:Configuration=Release /p:Platform=x64`. Run `build\VS\bin\x64\Release\PahoMQTT.exe`.
- **Zephyr on FRDM-RW612** uses the [NXP workspace and toolchain prerequisites](../../compat/openssl/integrations/paho-mqtt/README.md#prepare-the-zephyr-workspace). Activate `west` and build from the NXP workspace root.

~~~sh
export ZEPHYR_BASE="$PWD/zephyr"
west build -b frdm_rw612/rw612/ns -d build-paho-rw612 "$SHARKSSL_DIR/compat/openssl/integrations/paho-mqtt/zephyr"
~~~

Paho owns its sockets. The two host builds use native cryptography. The board build is a PSA outbound client using TF-M, embedded trust and Zephyr sockets. For delivery verification, run the [Python subscriber](../../compat/openssl/integrations/paho-mqtt/README.md#watch-the-messages-with-python) and match the topic and message number to the publisher. For native `src/SharkMQTT.c` and `Chat-MQTT`, use the [native example catalog](../build-sharkssl-examples/references/examples.md#network-clients).

## Adapt a project

Read the [adapter build and RTOS reference](references/build-profiles.md) when writing a source list, choosing the transport or supplying RTOS hooks. For the three standard host targets the [Makefile](../../build/Makefile) is the reproducible source list. For third-party code check the API calls it actually uses against [the adapter headers](../../compat/openssl/include/openssl) and the selected component profile.
