# Build the NTPsec daemon {#SharkSslOpenSslIntegrationNtpsec}

Use the full SharkSSL SDK and extract NTPsec 1.2.3. Install a C compiler,
GNU binutils, Python 3, Bison and pkg-config for NTPsec's waf build.

```sh
bash compat/openssl/integrations/ntpsec/build.sh \
    "$HOME/src/ntpsec-1.2.3" "$HOME/build/ntpsec-shark"
```

The resulting daemon is `$HOME/build/ntpsec-shark/waf/main/ntpd/ntpd`.
