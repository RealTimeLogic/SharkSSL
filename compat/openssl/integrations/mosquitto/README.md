# Mosquitto certificate TLS with SharkSSL

Build Eclipse Mosquitto 2.0.21 on Linux with the SharkSSL OpenSSL adapter. This
profile builds the upstream `libmosquitto.a`, `mosquitto_pub`, `mosquitto_sub`
and `mosquitto` broker. The clients verify the broker's issuer and hostname.
The broker can also require a trusted client certificate.

From the standalone SharkSSL checkout, point the script at an extracted copy
of Mosquitto 2.0.21 and a directory for SharkSSL build outputs. Use Linux paths
without spaces. The upstream Makefiles put their objects and executables in
the extracted source directory. [Mosquitto source archive](https://mosquitto.org/files/source/mosquitto-2.0.21.tar.gz)

```sh
bash compat/openssl/integrations/mosquitto/build.sh "$HOME/src/mosquitto-2.0.21" "$HOME/build/mosquitto-sharkssl"
```

To run the same profile directly from the full SDK, point `SHARKSSL_ROOT` at
the standalone checkout that supplies the hosted Makefile and configuration.

```sh
SHARKSSL_ROOT="$HOME/src/SharkSSL" bash compat/openssl/integrations/mosquitto/build.sh \
    "$HOME/src/mosquitto-2.0.21" "$HOME/build/mosquitto-sharkssl"
```

For a local TLS listener, use a server certificate with `DNS:localhost` in its
subject alternative names. The example selects a TLS 1.2 cipher by name for an
RSA server certificate. TLS 1.3 uses its own cipher list.

```conf
listener 8883 127.0.0.1
allow_anonymous true
certfile /path/to/server-chain.pem
keyfile /path/to/server-key.pem
ciphers ECDHE-RSA-AES128-GCM-SHA256
```

From the Mosquitto build tree, run the broker with `src/mosquitto -c broker.conf`.
Start the subscriber in a second terminal, then publish from a third.

```sh
client/mosquitto_sub -h localhost -p 8883 --cafile /path/to/ca.pem -q 1 -t device/status -C 1
client/mosquitto_pub -h localhost -p 8883 --cafile /path/to/ca.pem -q 1 -t device/status -m online
```

For mutual TLS, add `cafile /path/to/client-ca.pem` and `require_certificate true`
to the listener. Pass `--cert /path/to/device-chain.pem --key /path/to/device-key.pem`
to both client tools. Enable `use_identity_as_username true` to use the device
certificate's common name as the MQTT username.

## Profile settings

- The verification callback, decoded DNS/IP names and SSL extra-data slots are enabled in [MosquittoConfig.h](MosquittoConfig.h). Mosquitto runs its own hostname matcher. The Linux executable startup code seeds SharkSSL from the OS before entering the upstream program.
- Provide a PEM CA file and an explicit supported TLS 1.2 cipher list for the broker. The adapter accepts individual cipher names. Mosquitto's default OpenSSL cipher-rule expression requires an explicit replacement such as the example above.
- The [build settings](package.mk) enable certificate TLS and disable PSK, engines, bridges and WebSockets. The optional OCSP callback source is compiled with its upstream TLS guard disabled. Setting `MOSQ_OPT_TLS_OCSP_REQUIRED` rejects the connection before the handshake.
- This profile supports certificate authentication and common-name identity mapping. It rejects broker configurations that request CRLs, a password file, engine keys or full-subject username mapping. Reusable OpenSSL APIs are in the adapter. The [Mosquitto compatibility definitions](MosquittoTls.h) apply to this package alone.
- The build uses the GNU linker on Linux. It wraps program entry for entropy initialization and the listener entry point to reject unsupported configuration before serving connections. The upstream MQTT, TLS I/O and verification routines are compiled directly.
