# SWUpdate raw RSA verification

Build SWUpdate with the adapter's `pkey` component and its dependencies. Set
`SHARKSSL_OSSL_ENABLE_FILE_BIO=1` to read the signer's public key and binary
signature. Enable native PEM and RSA PKCS#1 v1.5 support. For the optional
SHA-1 checksum path, also enable `SHARKSSL_OSSL_ENABLE_SHA1` and
`SHARKSSL_USE_SHA1`.

Place this integration's `include` directory before `compat/openssl/include`
when compiling SWUpdate. Its common backend header includes AES and CMS
headers even in a raw RSA build. This directory satisfies those includes
and selects the opaque OpenSSL context layout.

Enable `CONFIG_SIGNED_IMAGES`, `CONFIG_SIGALG_RAWRSA` and
`CONFIG_HASH_VERIFY`. The signed manifest and its payload hashes use
SHA-256. The include files here cover the unencrypted raw RSA configuration.
