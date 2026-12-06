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
 *   $Id: SharkSslOsslPsaClient.c 7075 2026-12-03 03:26:20Z wini $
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

#include "../../src/SharkSslOsslTls.h"
#include <openssl/rand.h>
#include <psa/crypto.h>

#if !SHARKSSL_OSSL_PSA_CLIENT
#error Select the PSA client profile for this credential and random backend
#endif

extern const U8 sharkSslCAList[];

/* The native client owns its PSA operations. Its firmware CA list is borrowed
   for the lifetime of the application. This profile has no local identity. */
SharkSsl* SharkSslOsslTls_coordinator(SSL_CTX* ctx, SharkSsl_Role role)
{
   return role == SharkSsl_Client ? ctx->native : NULL;
}

void SharkSslOsslTls_credentialsFree(SSL_CTX* ctx)
{
   (void)ctx;
}

int SSL_CTX_set_default_verify_paths(SSL_CTX* ctx)
{
   if (!ctx || ctx->connections || !SharkSsl_setCAList(ctx->native, sharkSslCAList))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->caList = sharkSslCAList;
   return 1;
}

/* The embedded trust configuration has no file loader. Report an error
   if the caller explicitly requests a file or client identity. */
int SSL_CTX_use_certificate_file(SSL_CTX* ctx, const char* path, int type)
{
   (void)ctx;
   (void)path;
   (void)type;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
}

int SSL_CTX_use_certificate_chain_file(SSL_CTX* ctx, const char* path)
{
   return SSL_CTX_use_certificate_file(ctx, path, SSL_FILETYPE_PEM);
}

int SSL_CTX_use_PrivateKey_file(SSL_CTX* ctx, const char* path, int type)
{
   return SSL_CTX_use_certificate_file(ctx, path, type);
}

int SSL_CTX_load_verify_locations(SSL_CTX* ctx, const char* path, const char* directory)
{
   (void)directory;
   return SSL_CTX_use_certificate_file(ctx, path, SSL_FILETYPE_PEM);
}

int SSL_CTX_load_verify_file(SSL_CTX* ctx, const char* path)
{
   return SSL_CTX_load_verify_locations(ctx, path, NULL);
}

int SSL_CTX_check_private_key(const SSL_CTX* ctx)
{
   (void)ctx;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
}

void SSL_CTX_set_default_passwd_cb(SSL_CTX* ctx, pem_password_cb* callback)
{
   (void)ctx;
   (void)callback;
}

void SSL_CTX_set_default_passwd_cb_userdata(SSL_CTX* ctx, void* data)
{
   (void)ctx;
   (void)data;
}

int RAND_bytes_ex(OSSL_LIB_CTX* library, unsigned char* output, size_t size, unsigned int strength)
{
   if (library || strength > 256 || (!output && size))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RAND, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (size && psa_generate_random(output, size) != PSA_SUCCESS)
   {
      while (size)
      {
         U32 count = size > UINT32_MAX ? UINT32_MAX : (U32)size;
         sharkssl_clear(output, count);
         output += count;
         size -= count;
      }
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RAND, SHARKSSL_OSSL_R_RNG_FAILURE);
   }
   return 1;
}

int RAND_bytes(unsigned char* output, int size)
{
   if (size < 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_RAND, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return RAND_bytes_ex(NULL, output, (size_t)size, 0);
}
