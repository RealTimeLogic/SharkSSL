# Build SWUpdate with RSA signature verification {#SharkSslOpenSslIntegrationSWUpdate}

Use SWUpdate commit `0a76c81d` and its raw RSA configuration.

1. Enable `CONFIG_SIGNED_IMAGES`, `CONFIG_SIGALG_RAWRSA`, `CONFIG_HASH_VERIFY`
   and the raw file handler (`CONFIG_RAW`) in SWUpdate.
2. Build the adapter with the `pkey` component and its dependencies. Enable
   the native PEM and RSA PKCS#1 v1.5 APIs and set `SHARKSSL_OSSL_ENABLE_FILE_BIO=1`.
   The common checksum source also needs `SHARKSSL_OSSL_ENABLE_SHA1=1` and `SHARKSSL_USE_SHA1=1`.
3. Use the same configuration when compiling SWUpdate. On its include path,
   put `compat/openssl/integrations/swupdate/include` first, followed by
   `compat/openssl/include`. Point the linker at the adapter archive for both `libssl` and `libcrypto`.
4. From the SWUpdate source directory, run `make olddefconfig` and then `make swupdate`.
   The executable is `swupdate` in that directory.
