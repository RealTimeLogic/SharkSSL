# Build rsyslog and its TLS module {#SharkSslOpenSslIntegrationRsyslog}

Extract rsyslog 8.2412.0. Install GCC, GNU Make, pkg-config and the
development packages for libestr, libfastjson and zlib. Use paths without spaces. From the full SDK, set `SHARKSSL_ROOT` to your
[standalone SharkSSL checkout](https://github.com/RealTimeLogic/SharkSSL).

```sh
bash compat/openssl/integrations/rsyslog/build.sh \
    "$HOME/src/rsyslog-8.2412.0" "$HOME/build/rsyslog-sharkssl"
```

Under `$HOME/build/rsyslog-sharkssl/install/`, the build places `rsyslogd` in `sbin/` and its modules in `lib/rsyslog/`.
