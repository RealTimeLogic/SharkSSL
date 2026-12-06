# Build the Mosquitto broker and clients {#SharkSslOpenSslIntegrationMosquitto}

Extract Mosquitto 2.0.21 and install GCC and GNU Make. Use paths without spaces. From the full SDK, set `SHARKSSL_ROOT` to your
[standalone SharkSSL checkout](https://github.com/RealTimeLogic/SharkSSL).

```sh
bash compat/openssl/integrations/mosquitto/build.sh \
    "$HOME/src/mosquitto-2.0.21" "$HOME/build/mosquitto-sharkssl"
```

The upstream build puts `libmosquitto.a` in `lib/`, the `mosquitto_pub` and
`mosquitto_sub` clients in `client/`, and the `mosquitto` broker in `src/` of the extracted source tree.
