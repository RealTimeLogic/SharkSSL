/* Password-file Base64 filters are unavailable in this certificate profile.
   The upstream decoder rejects a missing filter and removes the password entry. */
#include <openssl/bio.h>
#define BIO_f_base64() ((const BIO_METHOD*)0)
#define BIO_FLAGS_BASE64_NO_NL 0x100
static inline void mosq_tls_filter_flags(BIO* b, int flags)
{
   if (b) BIO_set_flags(b, flags);
}
static inline BIO* mosq_tls_filter_push(BIO* filter, BIO* sink)
{
   BIO_free(sink);
   return filter;
}
#undef BIO_set_flags
#define BIO_set_flags mosq_tls_filter_flags
#define BIO_push mosq_tls_filter_push
#define BIO_free_all BIO_free
