# OpenSSL settings for Eclipse Paho MQTT C

For a hosted Eclipse Paho MQTT C 1.3.14 build with native SharkSSL cryptography,
include `SharkSslOsslPaho.h` from this directory when compiling the client.
It selects Paho's hostname verification and ALPN code. Build the adapter with
the TLS, PEM file and EVP hash components, hosted sockets, default verification
paths and `SHARKSSL_OSSL_ENABLE_TRACE_STUBS=1`. Seed SharkSSL before starting
Paho or its worker threads. Supply trust for the broker through the embedded
CA list or an explicit CA file.

The [Zephyr Paho example](https://github.com/RealTimeLogic/SharkSSL/blob/main/compat/openssl/integrations/paho-mqtt/README.md)
uses PSA/TF-M cryptography, native Zephyr sockets and an embedded trust list.
It authenticates the broker with that list.

The Paho session and ex-data lookup shims are function-like macros. Code that
needs a function pointer can wrap the call in a function with the required
signature.

| Optional Paho operation | Behavior with the hosted native-cryptography profile |
| --- | --- |
| TLS message and state tracing | Both setters discard the callback. Paho can still log its own MQTT operations and TLS errors. |
| Legacy initialization and locking | Algorithms and error strings are statically available. The obsolete locking callbacks are ignored as in modern OpenSSL. |
| TLS session reuse | Session lookup returns NULL. Paho's synchronous client completes a fresh TLS handshake and can recover an MQTT 3.1.1 session with `cleansession=0`. |
| Password callbacks | Set Paho's `privateKeyPassword` to load an encrypted PKCS#8 client key. See the required PEM and PKCS#8 build settings. |
| Application ex-data and external PSK | Index allocation returns -1, lookup returns NULL, and Paho is compiled with `OPENSSL_NO_PSK`. Use certificate-based authentication. |

For secure WebSocket transport, compile Paho's portable SHA-1 and Base64 helpers
for the HTTP upgrade.

On hosted systems, set `trustStore` to the CA file for a private broker.
For client authentication, set `keyStore` to the certificate chain,
`privateKey` to the key file and `privateKeyPassword` to its password.
