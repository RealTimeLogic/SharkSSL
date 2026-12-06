# Build the strongSwan X25519 plugin {#SharkSslOpenSslIntegrationStrongSwan}

<!-- $Id: README.md 7111 2026-12-06 22:04:33Z wini $ -->

Install GCC, GNU Make, binutils and the GMP and OpenSSL development packages.
Pass the strongSwan 5.9.14 release archive to the script and choose a new
output directory.

```sh
mkdir -p "$HOME/build"
bash compat/openssl/integrations/strongswan/build.sh \
    "$HOME/src/strongswan-5.9.14.tar.bz2" "$HOME/build/strongswan-shark"
```

The build installs `libstrongswan-sharkssl.so` under `install/lib/ipsec/plugins/` in the build directory.
