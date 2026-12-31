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
 *   $Id: NtpsecTls.c 7280 2026-12-30 21:45:56Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */

#include "NtpsecTls.h"
#include "SharkSslOsslErr.h"
#include <SharkSslCrypto.h>
#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <sys/random.h>

static pthread_once_t once = PTHREAD_ONCE_INIT;
static int initialized;

static void seed(void)
{
   U8 bytes[SHARKSSL_SHA256_HASH_LEN + SHARKSSL_SHA256_HASH_LEN / 2];
   size_t offset = 0;
   while (offset < sizeof(bytes))
   {
      ssize_t received = getrandom(bytes + offset, sizeof(bytes) - offset, 0);
      if (received > 0)
      {
         offset += (size_t)received;
      }
      else if ((received >= 0) || (errno != EINTR))
      {
         break;
      }
   }
   initialized = (offset == sizeof(bytes)) && (0 == sharkssl_entropyEx(bytes, sizeof(bytes)));
   sharkssl_clear(bytes, sizeof(bytes));
}

int OPENSSL_init_ssl(uint64_t options, const void* settings)
{
   const uint64_t supported = OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS |
                              OPENSSL_INIT_ADD_ALL_CIPHERS | OPENSSL_INIT_ADD_ALL_DIGESTS;
   if (settings || (options & ~supported))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
   return (0 == pthread_once(&once, seed)) && initialized;
}

int SSL_CTX_set1_groups_list(SSL_CTX* ctx, const char* names)
{
   /* OpenSSL accepts these names for secp256r1. Require the whole policy
    * to match the group that this profile sends and accepts on the wire. */
   if (ctx && names && (!strcmp(names, "P-256") || !strcmp(names, "prime256v1") ||
                        !strcmp(names, "secp256r1")))
   {
      return 1;
   }
   return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
}

int SSL_CTX_get_security_level(const SSL_CTX* ctx)
{
   /* NTPsec logs the OpenSSL security-level setting. This profile uses
    * SharkSSL's certificate and TLS policy and has no OpenSSL level set. */
   (void)ctx;
   return 0;
}
