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
 *   $Id: trust.c 7075 2026-12-03 03:26:20Z wini $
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

#include <pthread.h>
#include <openssl/ssl.h>
#include "SharkSslOsslExample.h"
#include "CA-list.h"

static pthread_once_t seed_once = PTHREAD_ONCE_INIT;
static int seeded;
static void seed(void)
{
    seeded = SharkSslOsslExample_startup();
}
int CurlShark_seeded(void)
{
    return pthread_once(&seed_once, seed) == 0 && seeded;
}
SSL_CTX *CurlShark_new(const SSL_METHOD *method)
{
    SSL_CTX *ctx;
    if (!CurlShark_seeded()) return NULL;
    ctx = SSL_CTX_new(method);
    if (ctx && !SSL_CTX_set_default_verify_paths(ctx)) {
        SSL_CTX_free(ctx);
        ctx = NULL;
    }
    return ctx;
}

/* curl uses this diagnostic for both subject and issuer. Escape octets that
   would modify the line or obscure the boundaries between attributes. */
int CurlShark_print_name(BIO *bio, const X509_NAME *name)
{
   static const struct { int nid; const char *label; } fields[] = {
      { NID_countryName, "C=" }, { NID_stateOrProvinceName, "ST=" },
      { NID_localityName, "L=" }, { NID_organizationName, "O=" },
      { NID_organizationalUnitName, "OU=" }, { NID_commonName, "CN=" }
   };
   static const char hex[] = "0123456789ABCDEF";
   unsigned i;
   int written = 0;
   if(!bio || !name) return -1;
   for(i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
      int pos = -1;
      while((pos = X509_NAME_get_index_by_NID(name, fields[i].nid, pos)) >= 0) {
         const ASN1_STRING *value = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, pos));
         const unsigned char *bytes = ASN1_STRING_get0_data(value);
         int j, len = ASN1_STRING_length(value);
         if(written) {
            if(BIO_write(bio, ", ", 2) != 2) return -1;
            written += 2;
         }
         int prefix = BIO_puts(bio, fields[i].label);
         if(prefix <= 0) return -1;
         written += prefix;
         for(j = 0; j < len; ++j) {
            unsigned c = bytes[j];
            if(c < 32 || c > 126 || c == ',' || c == '\\') {
               char escaped[3] = {'\\', hex[c >> 4], hex[c & 15]};
               if(BIO_write(bio, escaped, 3) != 3) return -1;
               written += 3;
            }
            else {
               if(BIO_write(bio, bytes + j, 1) != 1) return -1;
               ++written;
            }
         }
      }
   }
   return written;
}
