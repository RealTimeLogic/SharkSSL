# Libevent OpenSSL transport

To use libevent 2.1.12 with the adapter, enable the hosted socket option and
force-include this integration's `SharkSslOsslLibevent.h` when building the transport and consumers of its public TLS header. When
compiling libevent's `bufferevent_openssl.c`, also define
`SHARKSSL_OSSL_LIBEVENT_TRANSPORT`. Its `SSL_renegotiate(ssl)` call macro
translates failure to the negative return value this version of libevent checks. Application
calls to `SSL_renegotiate` return zero and queue an unsupported-operation error.

Both the socket and filter constructors accept a fresh, configured `SSL*`.
`SSL_clear` supports libevent's pre-handshake initialization. Allocate another
`SSL*` to reconnect after I/O has started. Verification-mode and callback
getters report the policy on the supplied context or connection. The optional
native verification hook must be enabled to install a verification callback.
[libevent transport source](https://github.com/libevent/libevent/blob/release-2.1.12-stable/bufferevent_openssl.c)
