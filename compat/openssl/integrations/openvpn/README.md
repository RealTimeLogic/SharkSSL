# Build the OpenVPN client {#SharkSslOpenSslIntegrationOpenVPN}

<!-- $Id: README.md 7111 2026-12-06 22:04:33Z wini $ -->

Extract OpenVPN 2.6.13. Install GCC, GNU Make, binutils, pkg-config,
iproute2 and the libcap-ng development package.

```sh
bash compat/openssl/integrations/openvpn/build.sh \
    "$HOME/src/openvpn-2.6.13" "$HOME/build/openvpn-shark"
```

The resulting client is `$HOME/build/openvpn-shark/openvpn`.
