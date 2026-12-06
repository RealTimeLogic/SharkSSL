/*
 *     ____             _________                __                _
 *    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
 *   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
 *  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
 * /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
 *                                                       /____/
 *
 *                 SharkSSL Embedded SSL/TLS Stack
 ****************************************************************************
 *   PROGRAM MODULE
 *
 *   $Id: SharkSslOsslCompat11.c 7111 2026-12-06 22:04:33Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2026
 *
 *   This software is copyrighted by and is the sole property of Real
 *   Time Logic LLC.  All rights, title, ownership, or other interests in
 *   the software remain the property of Real Time Logic LLC. This
 *   software may only be used in accordance with the terms and
 *   conditions stipulated in the corresponding license agreement under
 *   which the software has been supplied. Any unauthorized use,
 *   duplication, transmission, distribution, or disclosure of this
 *   software is expressly forbidden.
 *
 *   This Copyright notice may not be removed or modified without prior
 *   written consent of Real Time Logic LLC.
 *
 *   Real Time Logic LLC. reserves the right to modify this software
 *   without notice.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/bn.h>
#include <openssl/ssl.h>
#include "SharkSslOsslTls.h"
#include "SharkSslOsslBio.h"
#include <SharkSslCrypto.h>
#include <SharkSslEx.h>
#include <pthread.h>
#include <sys/random.h>
#include <errno.h>
#include <limits.h>

static int seeded;
static pthread_once_t rngOnce = PTHREAD_ONCE_INIT;
static void seedRng(void)
{
   U8 seed[48];
   size_t offset = 0;
   while (offset != sizeof(seed))
   {
      ssize_t n = getrandom(seed + offset, sizeof(seed) - offset, 0);
      if (n > 0)
      {
         offset += (size_t)n;
      }
      else if (n >= 0 || errno != EINTR)
      {
         break;
      }
   }
   seeded = offset == sizeof(seed) && !sharkssl_entropyEx(seed, sizeof(seed));
   sharkssl_clear(seed, sizeof(seed));
}
int OPENSSL_init_crypto(unsigned long flags, const void* settings)
{
   return !(flags & ~(OPENSSL_INIT_LOAD_CONFIG | OPENSSL_INIT_LOAD_CRYPTO_STRINGS)) && !settings && !pthread_once(&rngOnce, seedRng) && seeded;
}
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#include <openssl/rand.h>
int RAND_status(void)
{
   return OPENSSL_init_crypto(0, NULL);
}


void RAND_add(const void* buf, int count, double entropy)
{
   (void)entropy;
   if (buf && count > 0 && RAND_status())
   {
      sharkssl_entropyEx((const U8*)buf, (U32)count);
   }
}
#endif


unsigned long ERR_get_error_line_data(const char** file, int* line, const char** data, int* flags)
{
   if (file)
   {
      *file = "";
   }
   if (line)
   {
      *line = 0;
   }
   if (data)
   {
      *data = "";
   }
   if (flags)
   {
      *flags = 0;
   }
   return ERR_get_error();
}
static int sslIo(BIO* bio, void* data, int count, int writing)
{
   SSL* ssl = BIO_get_data(bio);
   BIO_clear_retry_flags(bio);
   int n = writing ? SSL_write(ssl, data, count) : SSL_read(ssl, data, count);
   if (n <= 0)
   {
      int err = SSL_get_error(ssl, n);
      if (err == SSL_ERROR_WANT_READ)
      {
         BIO_set_retry_read(bio);
      }
      else if (err == SSL_ERROR_WANT_WRITE)
      {
         BIO_set_retry_write(bio);
      }
      else if (err == SSL_ERROR_ZERO_RETURN)
      {
         return 0;
      }
      return -1;
   }
   return n;
}
static int sslRead(BIO* b, char* out, int n)
{
   return sslIo(b, out, n, 0);
}
static int sslWrite(BIO* b, const char* in, int n)
{
   return sslIo(b, (void*)in, n, 1);
}
static int sslDestroy(BIO* b)
{
   if (b->shutdown)
   {
      SSL_free((SSL*)b->data);
   }
   return 1;
}
const BIO_METHOD* BIO_f_ssl(void)
{
   static const BIO_METHOD method = {0x0207, "ssl",      0,    NULL,    NULL,    NULL,
                                     NULL,   sslDestroy, NULL, sslRead, sslWrite};
   return &method;
}
long BIO_set_ssl(BIO* b, SSL* ssl, int closeFlag)
{
   if (!b || b->method != BIO_f_ssl() || !ssl)
   {
      return 0;
   }
   if (b->data != ssl)
   {
      sslDestroy(b);
   }
   b->data = ssl;
   b->shutdown = closeFlag;
   b->initialized = 1;
   return 1;
}
void SSL_CTX_set_security_level(SSL_CTX* ctx, int level)
{
   if (ctx)
   {
      ctx->controls.securityLevel = level;
   }
}
int SSL_CTX_set1_groups(SSL_CTX* ctx, const int* groups, size_t count)
{
   /* The native classical group list is fixed at build time. Only accept the
      single-group profile whose advertised list already matches this request. */
#if SHARKSSL_ECC_USE_SECP256R1 && !SHARKSSL_ECC_USE_CURVE25519 && !SHARKSSL_ECC_USE_SECP384R1 && !SHARKSSL_ECC_USE_SECP521R1 && !SHARKSSL_ECC_USE_CURVE448 && !SHARKSSL_ECC_USE_BRAINPOOLP256R1 && !SHARKSSL_ECC_USE_BRAINPOOLP384R1 && !SHARKSSL_ECC_USE_BRAINPOOLP512R1 && !SHARKSSL_ENABLE_PQC
   if (ctx && groups && count == 1 && groups[0] == 415) return 1;
#else
   (void)ctx;
   (void)groups;
   (void)count;
#endif
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
}
pem_password_cb* SSL_CTX_get_default_passwd_cb(const SSL_CTX* ctx)
{
   return ctx ? ctx->passwordCallback : NULL;
}
void* SSL_CTX_get_default_passwd_cb_userdata(const SSL_CTX* ctx)
{
   return ctx ? ctx->passwordArg : NULL;
}
int X509_STORE_set_flags(X509_STORE* ctx, unsigned long flags)
{
   if (ctx && !flags)
   {
      return 1;
   }
   if (ctx)
   {
      ctx->unsupportedPolicy = 1;
   }
   return SHARKSSL_OSSL_UNAVAILABLE(int);
}
int X509_STORE_add_crl(X509_STORE* ctx, X509_CRL* crl)
{
   (void)crl;
   return X509_STORE_set_flags(ctx, X509_V_FLAG_CRL_CHECK);
}
int X509_cmp_time(const ASN1_TIME* value, const time_t* now)
{
   if (!value || value->length <= 0 || value->length > 255)
   {
      return 0;
   }
   BaTime stamp = sharkParseCertTime(value->data, (U8)value->length);
   return !stamp ? 0 : (time_t)stamp <= (now ? *now : time(NULL)) ? -1 : 1;
}
BIGNUM* ASN1_INTEGER_to_BN(const ASN1_INTEGER* num, BIGNUM* out)
{
   if (!num || num->length <= 0 || !num->data)
   {
      return NULL;
   }
   U8* bytes = OPENSSL_memdup(num->data, (size_t)num->length);
   if (!bytes)
   {
      return NULL;
   }
   BIGNUM* n = out ? out : OPENSSL_zalloc(sizeof(*n));
   if (!n)
   {
      OPENSSL_free(bytes);
      return NULL;
   }
   OPENSSL_free((void*)n->data);
   n->data = bytes;
   n->length = num->length;
   return n;
}
void SharkSslOssl_BN_free(BIGNUM* n)
{
   if (n)
   {
      OPENSSL_free((void*)n->data);
      OPENSSL_free(n);
   }
}
char* BN_bn2dec(const BIGNUM* n)
{
   if (!n || !n->data || n->length <= 0 || n->length > (INT_MAX - 2) / 3)
   {
      return NULL;
   }
   size_t cap = 3u * (size_t)n->length + 2;
   char* digits = OPENSSL_zalloc(cap);
   if (!digits)
   {
      return NULL;
   }
   size_t head = cap - 2;
   digits[head] = '0';
   for (int i = 0; i < n->length; ++i)
   {
      unsigned carry = n->data[i];
      for (size_t j = cap - 1; j > head;)
      {
         --j;
         carry += 256u * (unsigned)(digits[j] - '0');
         digits[j] = '0' + carry % 10;
         carry /= 10;
      }
      while (carry)
      {
         digits[--head] = '0' + carry % 10;
         carry /= 10;
      }
   }
   memmove(digits, digits + head, cap - head);
   return digits;
}
#endif
