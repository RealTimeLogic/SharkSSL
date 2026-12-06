# Build curl and libcurl {#SharkSslOpenSslIntegrationCurl}

Extract curl 8.12.1 and install GCC, GNU Make, CMake and Ninja. Use paths without spaces. From the full SDK, set `SHARKSSL_ROOT` to your
[standalone SharkSSL checkout](https://github.com/RealTimeLogic/SharkSSL).

```sh
bash compat/openssl/integrations/curl/build.sh \
    "$HOME/src/curl-8.12.1" "$HOME/build/curl-sharkssl"
```

The build links static libcurl into `$HOME/build/curl-sharkssl/curl/src/curl`.
To compile in your own trust anchors, set `SHARKSSL_CA_DIR` to the directory containing your `CA-list.h` before building.
