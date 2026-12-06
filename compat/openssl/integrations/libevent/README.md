# Build the Libevent TLS transport {#SharkSslOpenSslIntegrationLibevent}

Use Libevent 2.1.12-stable and a SharkSSL adapter built with the TLS
component and `SHARKSSL_OSSL_ENABLE_SOCKET=1`.

1. Build Libevent's static `event_core_static` target with CMake.
2. Compile `bufferevent_openssl.c` with the Libevent source and generated
   include directories. Put the SharkSSL adapter headers first on the OpenSSL
   include path. Add `compat/openssl/integrations/libevent` to the include path
   and use `-include SharkSslOsslLibevent.h`.
3. Define `SHARKSSL_OSSL_LIBEVENT_TRANSPORT` only for `bufferevent_openssl.c`.
   Use the same forced include for application sources that include Libevent's public TLS header.
4. Link the transport object, `libevent_core.a` and the SharkSSL adapter into your application.
