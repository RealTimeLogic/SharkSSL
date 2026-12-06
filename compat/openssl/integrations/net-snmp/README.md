# Build the Net-SNMP client {#SharkSslOpenSslIntegrationNetSnmp}

Extract Net-SNMP 5.9.4 and install GCC, GNU Make and pkg-config. Use paths without spaces. From the full SDK, set `SHARKSSL_ROOT` to your
[standalone SharkSSL checkout](https://github.com/RealTimeLogic/SharkSSL).

```sh
bash compat/openssl/integrations/net-snmp/build.sh \
    "$HOME/src/net-snmp-5.9.4" "$HOME/build/snmpget-sharkssl"
```

The resulting client is `$HOME/build/snmpget-sharkssl/net-snmp/apps/snmpget`.
