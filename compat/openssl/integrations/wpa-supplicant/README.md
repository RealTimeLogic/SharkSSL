# Build the wpa_supplicant EAP-TLS peer {#SharkSslOpenSslIntegrationWpa}

<!-- $Id: README.md 7111 2026-12-06 22:04:33Z wini $ -->

Extract wpa_supplicant 2.11 and install GCC, GNU Make, binutils and the
libtommath development headers.

```sh
bash compat/openssl/integrations/wpa-supplicant/build.sh \
    "$HOME/src/wpa_supplicant-2.11" "$HOME/build/shark-eapol"
```

The resulting peer executable is `$HOME/build/shark-eapol/eapol_test`.
