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
 *   $Id: SharkSslOsslEvpKdf.c 7108 2026-12-06 13:55:16Z gianluca $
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

/*
 *   Native key derivation adapters.
 */

#include "SharkSslOsslHash.h"
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#if SHARKSSL_ENABLE_PEM_API && SHARKSSL_ENABLE_ENCRYPTED_PKCS8_SUPPORT
#include <SharkSSL.h>
#endif

struct SharkSslOsslKdf
{
   volatile long references;
};
struct SharkSslOsslKdfCtx
{
   EVP_KDF* kdf;
   SharkSslOsslBlob key;
   SharkSslOsslBlob salt;
   U8 info[1024];
   size_t infoSize;
   int id;
   int mode;
};

EVP_KDF*
EVP_KDF_fetch(OSSL_LIB_CTX* library, const char* name, const char* properties)
{
   EVP_KDF* kdf;
   if (library || (properties && *properties) || !SharkSslOsslHash_name(name, "HKDF"))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   kdf = (EVP_KDF*)SHARKSSL_OSSL_MALLOC(sizeof(*kdf));
   if (kdf)
   {
      kdf->references = 1;
   }
   if (!kdf)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return kdf;
}

int
EVP_KDF_up_ref(EVP_KDF* kdf)
{
   return kdf ? SHARKSSL_OSSL_ATOMIC_ADD(&kdf->references, 1) > 1 :
      SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
}

void
EVP_KDF_free(EVP_KDF* kdf)
{
   if (kdf && SHARKSSL_OSSL_ATOMIC_ADD(&kdf->references, -1) == 0)
   {
      SHARKSSL_OSSL_FREE(kdf);
   }
}

const char*
EVP_KDF_get0_name(const EVP_KDF* kdf)
{
   return kdf ? "HKDF" : NULL;
}

static EVP_KDF_CTX*
newKdfCtx(void)
{
   EVP_KDF_CTX* ctx = (EVP_KDF_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (ctx)
   {
      memset(ctx, 0, sizeof(*ctx));
   }
   else
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return ctx;
}

EVP_KDF_CTX*
EVP_KDF_CTX_new(EVP_KDF* kdf)
{
   EVP_KDF_CTX* ctx;
   if (!kdf)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   ctx = newKdfCtx();
   if (ctx)
   {
      EVP_KDF_up_ref(kdf);
      ctx->kdf = kdf;
   }
   return ctx;
}

void
EVP_KDF_CTX_reset(EVP_KDF_CTX* ctx)
{
   if (ctx)
   {
      EVP_KDF* kdf = ctx->kdf;
      SharkSslOsslBlob_free(&ctx->key);
      SharkSslOsslBlob_free(&ctx->salt);
      SharkSslOsslHash_clear(ctx, sizeof(*ctx));
      ctx->kdf = kdf;
   }
}

void
EVP_KDF_CTX_free(EVP_KDF_CTX* ctx)
{
   if (ctx)
   {
      EVP_KDF_CTX_reset(ctx);
      EVP_KDF_free(ctx->kdf);
      SharkSslOsslHash_clear(ctx, sizeof(*ctx));
      SHARKSSL_OSSL_FREE(ctx);
   }
}

size_t
EVP_KDF_CTX_get_kdf_size(EVP_KDF_CTX* ctx)
{
   return ctx ? (ctx->mode == EVP_KDF_HKDF_MODE_EXTRACT_ONLY ? SharkSslOsslHash_size(ctx->id) : (size_t)-1) : 0;
}

static int
kdfFail(EVP_KDF_CTX* ctx, int reason)
{
   EVP_KDF_CTX_reset(ctx);
   if (reason)
   {
      ERR_raise(ERR_LIB_EVP, reason);
   }
   return 0;
}

static int
appendInfo(EVP_KDF_CTX* ctx, const void* info, size_t size)
{
   if ((!info && size) || size > sizeof(ctx->info) - ctx->infoSize)
   {
      return 0;
   }
   if (size)
   {
      memcpy(ctx->info + ctx->infoSize, info, size);
      ctx->infoSize += size;
   }
   return 1;
}

int
EVP_KDF_CTX_set_params(EVP_KDF_CTX* ctx, const OSSL_PARAM params[])
{
   const OSSL_PARAM* p;
   int haveInfo = 0;
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   for (p = params; p && p->key; ++p)
   {
      char text[32];
      if (!strcmp(p->key, OSSL_KDF_PARAM_DIGEST))
      {
         int id;
         if (!SharkSslOsslHash_paramString(p, text, sizeof(text)) || !(id = SharkSslOsslHash_id(text)))
         {
            return kdfFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         ctx->id = id;
      }
      else if (!strcmp(p->key, OSSL_KDF_PARAM_KEY) || !strcmp(p->key, OSSL_KDF_PARAM_SALT))
      {
         SharkSslOsslBlob* blob = !strcmp(p->key, OSSL_KDF_PARAM_KEY) ? &ctx->key : &ctx->salt;
         if (p->data_type != OSSL_PARAM_OCTET_STRING)
         {
            return kdfFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         if (!SharkSslOsslBlob_set(blob, p->data, p->data_size))
         {
            return kdfFail(ctx, 0);
         }
      }
      else if (!strcmp(p->key, OSSL_KDF_PARAM_INFO))
      {
         if (!haveInfo)
         {
            SharkSslOsslHash_clear(ctx->info, sizeof(ctx->info));
            ctx->infoSize = 0;
            haveInfo = 1;
         }
         if (p->data_type != OSSL_PARAM_OCTET_STRING || !appendInfo(ctx, p->data, p->data_size))
         {
            return kdfFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
      }
      else if (!strcmp(p->key, OSSL_KDF_PARAM_MODE))
      {
         int mode = -1;
         if (p->data_type == OSSL_PARAM_INTEGER && p->data_size == sizeof(int) && p->data)
         {
            memcpy(&mode, p->data, sizeof(mode));
         }
         else if (SharkSslOsslHash_paramString(p, text, sizeof(text)))
         {
            if (SharkSslOsslHash_name(text, "EXTRACT_AND_EXPAND"))
            {
               mode = 0;
            }
            else if (SharkSslOsslHash_name(text, "EXTRACT_ONLY"))
            {
               mode = 1;
            }
            else if (SharkSslOsslHash_name(text, "EXPAND_ONLY"))
            {
               mode = 2;
            }
         }
         if (mode < 0 || mode > 2)
         {
            return kdfFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         ctx->mode = mode;
      }
      else if (!strcmp(p->key, OSSL_KDF_PARAM_PROPERTIES))
      {
         if (!SharkSslOsslHash_paramString(p, text, sizeof(text)) || *text)
         {
            return kdfFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
      }
      else
      {
         return kdfFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
   }
   return 1;
}

int
EVP_KDF_derive(EVP_KDF_CTX* ctx, unsigned char* output, size_t size, const OSSL_PARAM params[])
{
   SharkSslOsslHmac hmac;
   U8 prk[64], block[64];
   const U8* key;
   size_t keySize, hashSize, offset = 0, previous = 0;
   unsigned index = 1;
   int ok = 0;
   if (!EVP_KDF_CTX_set_params(ctx, params))
   {
      return 0;
   }
   if (!ctx->id || !ctx->key.present || !output || !size)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   hashSize = SharkSslOsslHash_size(ctx->id);
   if ((ctx->mode == 1 && size != hashSize) || (ctx->mode != 1 && size > 255 * hashSize))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   memset(&hmac, 0, sizeof(hmac));
   memset(prk, 0, sizeof(prk));
   memset(block, 0, sizeof(block));
   key = ctx->key.data;
   keySize = ctx->key.size;
   if (ctx->mode != 2)
   {
      if (!SharkSslOsslHmac_init(&hmac, ctx->id, ctx->salt.data, ctx->salt.size) ||
          !SharkSslOsslHmac_update(&hmac, key, keySize) || !SharkSslOsslHmac_final(&hmac, prk))
      {
         goto done;
      }
      key = prk;
      keySize = hashSize;
      if (ctx->mode == 1)
      {
         memcpy(output, prk, hashSize);
         ok = 1;
         goto done;
      }
   }
   while (offset < size)
   {
      U8 counter = (U8)index++;
      size_t take = size - offset;
      if (!SharkSslOsslHmac_init(&hmac, ctx->id, key, keySize) ||
          !SharkSslOsslHmac_update(&hmac, block, previous) ||
          !SharkSslOsslHmac_update(&hmac, ctx->info, ctx->infoSize) ||
          !SharkSslOsslHmac_update(&hmac, &counter, 1) || !SharkSslOsslHmac_final(&hmac, block))
      {
         goto done;
      }
      if (take > hashSize)
      {
         take = hashSize;
      }
      memcpy(output + offset, block, take);
      offset += take;
      previous = hashSize;
   }
   ok = 1;
done:
   if (!ok)
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_OPERATION_FAILED);
      SharkSslOsslHash_clear(output, size);
      EVP_KDF_CTX_reset(ctx);
   }
   SharkSslOsslHash_clear(&hmac, sizeof(hmac));
   SharkSslOsslHash_clear(prk, sizeof(prk));
   SharkSslOsslHash_clear(block, sizeof(block));
   return ok;
}

EVP_PKEY_CTX*
EVP_PKEY_CTX_new_id(int id, ENGINE* engine)
{
   EVP_PKEY_CTX* ctx;
   if (engine || (id != EVP_PKEY_HKDF
       #if SHARKSSL_OSSL_ENABLE_X25519
       && id != EVP_PKEY_X25519
       #endif
       ))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   ctx = (EVP_PKEY_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (!ctx)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(ctx, 0, sizeof(*ctx));
   ctx->owned = 1;
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (id == EVP_PKEY_X25519)
   {
      ctx->x25519 = X25519_SELECTED;
   }
   #endif
   return ctx;
}

void
EVP_PKEY_CTX_free(EVP_PKEY_CTX* ctx)
{
   if (ctx && ctx->owned)
   {
#if SHARKSSL_OSSL_HAS_PKEY
      EVP_PKEY_free(ctx->key);
      #if SHARKSSL_OSSL_ENABLE_X25519
      EVP_PKEY_free(ctx->peer);
      #endif
#endif
      EVP_KDF_CTX_free(ctx->hkdf);
      SHARKSSL_OSSL_FREE(ctx);
   }
}

int
EVP_PKEY_derive_init(EVP_PKEY_CTX* ctx)
{
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (ctx && ctx->x25519)
   {
      if (!ctx->owned || !ctx->key)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      }
      EVP_PKEY_free(ctx->peer);
      ctx->peer = NULL;
      ctx->x25519 = X25519_DERIVE;
      return 1;
   }
   #endif
   if (!ctx || !ctx->owned || ctx->key)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   if (ctx->hkdf)
   {
      EVP_KDF_CTX_reset(ctx->hkdf);
   }
   else
   {
      ctx->hkdf = newKdfCtx();
   }
   return ctx->hkdf != NULL;
}

int
EVP_PKEY_CTX_set_hkdf_mode(EVP_PKEY_CTX* ctx, int mode)
{
   if (!ctx || !ctx->hkdf || mode < EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND ||
       mode > EVP_KDF_HKDF_MODE_EXPAND_ONLY)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->hkdf->mode = mode;
   return 1;
}

int
EVP_PKEY_CTX_set_hkdf_md(EVP_PKEY_CTX* ctx, const EVP_MD* md)
{
   if (!ctx || !ctx->hkdf || !md || !SharkSslOsslHash_size(md->id))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->hkdf->id = md->id;
   return 1;
}

int
EVP_PKEY_CTX_set1_hkdf_key(EVP_PKEY_CTX* ctx, const unsigned char* key, int size)
{
   if (!ctx || !ctx->hkdf || size < 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return SharkSslOsslBlob_set(&ctx->hkdf->key, key, (size_t)size);
}

int
EVP_PKEY_CTX_set1_hkdf_salt(EVP_PKEY_CTX* ctx, const unsigned char* salt, int size)
{
   if (!ctx || !ctx->hkdf || size < 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return SharkSslOsslBlob_set(&ctx->hkdf->salt, salt, (size_t)size);
}

int
EVP_PKEY_CTX_add1_hkdf_info(EVP_PKEY_CTX* ctx, const unsigned char* info, int size)
{
   if (!ctx || !ctx->hkdf || size < 0 || !appendInfo(ctx->hkdf, info, (size_t)size))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return 1;
}

int
EVP_PKEY_derive(EVP_PKEY_CTX* ctx, unsigned char* output, size_t* size)
{
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (ctx && ctx->x25519)
   {
      return SharkSslOsslX25519_derive(ctx, output, size);
   }
   #endif
   if (!ctx || !ctx->hkdf || !size)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!output)
   {
      *size = EVP_KDF_CTX_get_kdf_size(ctx->hkdf);
      if (!*size)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      return 1;
   }
   return EVP_KDF_derive(ctx->hkdf, output, *size, NULL);
}

int
PKCS5_PBKDF2_HMAC(const char* password, int passwordLen,
                  const unsigned char* salt, int saltLen, int iterations,
                  const EVP_MD* md, int size, unsigned char* output)
{
#if SHARKSSL_ENABLE_PEM_API && SHARKSSL_ENABLE_ENCRYPTED_PKCS8_SUPPORT
   size_t length;
   if (!md || !output || size <= 0 || size > 65535 || iterations < 1 ||
       saltLen < 0 || (!salt && saltLen) || passwordLen < -1)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   /* OpenSSL treats a NULL password as empty, including with length -1. */
   if (!password)
   {
      password = "";
      passwordLen = 0;
   }
   length = passwordLen == -1 ? strlen(password) : (size_t)passwordLen;
   if (length > 65535)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (sharkssl_PEM_PBKDF2Ex(output, password, salt ? (const char*)salt : "",
                             (U32)saltLen, (U32)iterations, (U16)length, (U16)size,
                             (U8)md->id))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_OPERATION_FAILED);
   }
   return 1;
#else
   (void)password;
   (void)passwordLen;
   (void)salt;
   (void)saltLen;
   (void)iterations;
   (void)md;
   (void)size;
   (void)output;
   return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
#endif
}
