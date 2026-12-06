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
 *   $Id: SharkSslOsslEvpHash.c 7105 2026-12-06 07:48:19Z gianluca $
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
 *   Modern SHA-2 and HMAC wrappers.
 */

#include "SharkSslOsslHash.h"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/core_names.h>

struct SharkSslOsslMac
{
   volatile long references;
};
struct SharkSslOsslHmacCtx
{
   EVP_MD* md;
   /* The keyed initial state lets OpenSSL callers restart without holding
      the original key. Both native states contain only inline storage. */
   SharkSslOsslHmac initial;
   SharkSslOsslHmac current;
};
struct SharkSslOsslMacCtx
{
   EVP_MAC* mac;
   SharkSslOsslBlob key;
   SharkSslOsslHmac hmac;
   int id;
   int keyPending;
};

#if SHARKSSL_OSSL_ENABLE_MD5
/* addr2refid requests this descriptor directly. Keep MD5 out of the
 * algorithm-name registry used to configure NTP packet authentication. */
const EVP_MD*
EVP_md5(void)
{
   static const EVP_MD descriptor = {0, "MD5", SHARKSSL_HASHID_MD5};
   return &descriptor;
}
#endif

const EVP_MD*
EVP_sha1(void)
{
#if SHARKSSL_OSSL_ENABLE_SHA1
   static const EVP_MD descriptor = {0, "SHA1", SHARKSSL_HASHID_SHA1};
   return &descriptor;
#else
   return NULL;
#endif
}

const EVP_MD*
EVP_sha256(void)
{
#if SHARKSSL_USE_SHA_256
   static const EVP_MD descriptor = {0, "SHA256", SHARKSSL_HASHID_SHA256};
   return &descriptor;
#else
   return NULL;
#endif
}

const EVP_MD*
EVP_sha384(void)
{
#if SHARKSSL_USE_SHA_384
   static const EVP_MD descriptor = {0, "SHA384", SHARKSSL_HASHID_SHA384};
   return &descriptor;
#else
   return NULL;
#endif
}

const EVP_MD*
EVP_sha512(void)
{
#if SHARKSSL_USE_SHA_512
   static const EVP_MD descriptor = {0, "SHA512", SHARKSSL_HASHID_SHA512};
   return &descriptor;
#else
   return NULL;
#endif
}

EVP_MD*
EVP_MD_fetch(OSSL_LIB_CTX* library, const char* name, const char* properties)
{
   EVP_MD* md;
   int id = SharkSslOsslHash_id(name);
   if (library || (properties && *properties) || !id)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   md = (EVP_MD*)SHARKSSL_OSSL_MALLOC(sizeof(*md));
   if (md)
   {
      md->legacyName = NULL;
      md->references = 1;
      md->id = id;
   }
   if (!md)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return md;
}

int
EVP_MD_up_ref(EVP_MD* md)
{
   if (!md)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   return md->legacyName || SHARKSSL_OSSL_ATOMIC_ADD(&md->references, 1) > 1;
}

void
EVP_MD_free(EVP_MD* md)
{
   if (md && !md->legacyName && SHARKSSL_OSSL_ATOMIC_ADD(&md->references, -1) == 0)
   {
      SHARKSSL_OSSL_FREE(md);
   }
}

const EVP_MD*
EVP_get_digestbynid(int nid)
{
   switch (nid)
   {
      case NID_sha1: return EVP_sha1();
      case NID_sha256: return EVP_sha256();
      case NID_sha384: return EVP_sha384();
      case NID_sha512: return EVP_sha512();
      default: return NULL;
   }
}

int
EVP_MD_get_type(const EVP_MD* md)
{
   if (md)
   {
      switch (md->id)
      {
#if SHARKSSL_OSSL_ENABLE_MD5
         case SHARKSSL_HASHID_MD5: return NID_md5;
#endif
         case SHARKSSL_HASHID_SHA1: return NID_sha1;
         case SHARKSSL_HASHID_SHA256: return NID_sha256;
         case SHARKSSL_HASHID_SHA384: return NID_sha384;
         case SHARKSSL_HASHID_SHA512: return NID_sha512;
      }
   }
   return NID_undef;
}

int
EVP_MD_get_size(const EVP_MD* md)
{
   return md ? (int)SharkSslOsslHash_size(md->id) : 0;
}

int
EVP_MD_get_block_size(const EVP_MD* md)
{
   return md ? (int)SharkSslOsslHash_block(md->id) : 0;
}

const char*
EVP_MD_get0_name(const EVP_MD* md)
{
   if (md && md->legacyName)
   {
      return md->legacyName;
   }
   if (md && md->id == SHARKSSL_HASHID_SHA1)
   {
      return "SHA1";
   }
   return md ? (md->id == SHARKSSL_HASHID_SHA256 ? "SHA2-256" :
                md->id == SHARKSSL_HASHID_SHA384 ? "SHA2-384" : "SHA2-512") : NULL;
}

EVP_MD_CTX*
EVP_MD_CTX_new(void)
{
   EVP_MD_CTX* ctx = (EVP_MD_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (ctx)
   {
      memset(ctx, 0, sizeof(*ctx));
   }
   if (!ctx)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return ctx;
}

int
EVP_MD_CTX_reset(EVP_MD_CTX* ctx)
{
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   EVP_MD_free(ctx->md);
#if SHARKSSL_OSSL_HAS_PKEY
   EVP_PKEY_free(ctx->operation.key);
#endif
   SharkSslOsslHash_clear(ctx, sizeof(*ctx));
   return 1;
}

void
EVP_MD_CTX_free(EVP_MD_CTX* ctx)
{
   if (ctx)
   {
      EVP_MD_CTX_reset(ctx);
      SHARKSSL_OSSL_FREE(ctx);
   }
}

int
EVP_MD_CTX_copy_ex(EVP_MD_CTX* target, const EVP_MD_CTX* source)
{
   if (!target || !source || (!source->hash.id
                              #if (SHARKSSL_OSSL_HAS_PKEY && SHARKSSL_ENABLE_MLDSA_CERT)
                              && !(source->operation.key && !source->md)
                              #endif
                             ))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (target != source)
   {
      if (source->md)
         EVP_MD_up_ref(source->md);
#if SHARKSSL_OSSL_HAS_PKEY
      if (source->operation.key)
      {
         EVP_PKEY_up_ref(source->operation.key);
      }
#endif
      EVP_MD_CTX_reset(target);
      *target = *source; /* Native-only contexts contain no provider handles. */
   }
   return 1;
}

const EVP_MD*
EVP_MD_CTX_get0_md(const EVP_MD_CTX* ctx)
{
   return ctx ? ctx->md : NULL;
}

int
EVP_DigestInit_ex2(EVP_MD_CTX* ctx, const EVP_MD* md, const OSSL_PARAM params[])
{
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#if SHARKSSL_OSSL_HAS_PKEY
   EVP_PKEY_free(ctx->operation.key);
   ctx->operation.key = NULL;
#endif
   SharkSslOsslHash_clear(&ctx->hash, sizeof(ctx->hash));
   if (params && params->key)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (md)
   {
      EVP_MD_up_ref((EVP_MD*)md);
      EVP_MD_free(ctx->md);
      ctx->md = (EVP_MD*)md;
   }
   return ctx->md && SharkSslOsslHash_init(&ctx->hash, ctx->md->id) ? 1 :
      SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int
EVP_DigestUpdate(EVP_MD_CTX* ctx, const void* data, size_t size)
{
   return ctx && SharkSslOsslHash_update(&ctx->hash, data, size) ? 1 :
      SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int
EVP_DigestFinal_ex(EVP_MD_CTX* ctx, unsigned char* output, unsigned int* size)
{
   unsigned int expected = ctx ? (unsigned int)SharkSslOsslHash_size(ctx->hash.id) : 0;
   if (size)
   {
      *size = 0;
   }
   if (!ctx || !SharkSslOsslHash_final(&ctx->hash, output))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (size)
   {
      *size = expected;
   }
   return 1;
}

const EVP_MD*
EVP_get_digestbyname(const char* name)
{
   switch (SharkSslOsslHash_id(name))
   {
      case SHARKSSL_HASHID_SHA1:
         return EVP_sha1();
      case SHARKSSL_HASHID_SHA256:
         return EVP_sha256();
      case SHARKSSL_HASHID_SHA384:
         return EVP_sha384();
      case SHARKSSL_HASHID_SHA512:
         return EVP_sha512();
      default:
         return NULL;
   }
}

int
EVP_DigestInit_ex(EVP_MD_CTX* ctx, const EVP_MD* md, ENGINE* engine)
{
   if (engine)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   return EVP_DigestInit_ex2(ctx, md, NULL);
}

int
EVP_DigestInit(EVP_MD_CTX* ctx, const EVP_MD* md)
{
   return EVP_MD_CTX_reset(ctx) && EVP_DigestInit_ex2(ctx, md, NULL);
}

int
EVP_DigestFinal(EVP_MD_CTX* ctx, unsigned char* output, unsigned int* size)
{
   int ok = EVP_DigestFinal_ex(ctx, output, size);
   EVP_MD_CTX_reset(ctx);
   return ok;
}

int
EVP_Digest(const void* data, size_t len, unsigned char* output, unsigned int* size,
           const EVP_MD* md, ENGINE* engine)
{
   SharkSslOsslHash hash;
   if (engine || !md)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   if (!SharkSslOsslHash_init(&hash, md->id) ||
       !SharkSslOsslHash_update(&hash, data, len) || !SharkSslOsslHash_final(&hash, output))
   {
      SharkSslOsslHash_clear(&hash, sizeof(hash));
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (size)
   {
      *size = (unsigned int)SharkSslOsslHash_size(md->id);
   }
   return 1;
}

int
EVP_Q_digest(OSSL_LIB_CTX* libctx, const char* name, const char* properties,
             const void* data, size_t len, unsigned char* output, size_t* size)
{
   unsigned int n = 0;
   int ok;
   if (libctx || (properties && *properties))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   ok = EVP_Digest(data, len, output, &n, EVP_get_digestbyname(name), NULL);
   if (size)
   {
      *size = n;
   }
   return ok;
}

HMAC_CTX*
HMAC_CTX_new(void)
{
   HMAC_CTX* ctx = (HMAC_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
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

int
HMAC_CTX_reset(HMAC_CTX* ctx)
{
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   EVP_MD_free(ctx->md);
   SharkSslOsslHash_clear(ctx, sizeof(*ctx));
   return 1;
}

void
HMAC_CTX_free(HMAC_CTX* ctx)
{
   if (ctx)
   {
      HMAC_CTX_reset(ctx);
      SHARKSSL_OSSL_FREE(ctx);
   }
}

int
HMAC_CTX_copy(HMAC_CTX* target, HMAC_CTX* source)
{
   if (!source || !target || !source->md)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (target != source)
   {
      EVP_MD_up_ref(source->md);
      HMAC_CTX_reset(target);
      *target = *source;
   }
   return 1;
}

const EVP_MD*
HMAC_CTX_get_md(const HMAC_CTX* ctx)
{
   return ctx ? ctx->md : NULL;
}

size_t
HMAC_size(const HMAC_CTX* ctx)
{
   return (size_t)EVP_MD_get_size(HMAC_CTX_get_md(ctx));
}

int
HMAC_Init_ex(HMAC_CTX* ctx, const void* key, int len, const EVP_MD* md, ENGINE* engine)
{
   if (!ctx || engine || (!ctx->md && !md) || (key && len < 0) ||
       (!key && (!ctx->md || (md && md != ctx->md))))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (key)
   {
      md = md ? md : ctx->md;
      if (!SharkSslOsslHmac_init(&ctx->initial, md->id, (const U8*)key, (size_t)len))
      {
         HMAC_CTX_reset(ctx);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      EVP_MD_up_ref((EVP_MD*)md);
      EVP_MD_free(ctx->md);
      ctx->md = (EVP_MD*)md;
   }
   ctx->current = ctx->initial;
   return 1;
}

int
HMAC_Init(HMAC_CTX* ctx, const void* key, int len, const EVP_MD* md)
{
   int result;
   if (!key || !md)
   {
      return HMAC_Init_ex(ctx, key, len, md, NULL);
   }
   /* md may be borrowed from this context and released by reset. */
   EVP_MD_up_ref((EVP_MD*)md);
   result = HMAC_CTX_reset(ctx) && HMAC_Init_ex(ctx, key, len, md, NULL);
   EVP_MD_free((EVP_MD*)md);
   return result;
}

int
HMAC_Update(HMAC_CTX* ctx, const unsigned char* data, size_t size)
{
   if (!ctx || !SharkSslOsslHmac_update(&ctx->current, data, size))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return 1;
}

int
HMAC_Final(HMAC_CTX* ctx, unsigned char* output, unsigned int* size)
{
   if (!ctx || !SharkSslOsslHmac_final(&ctx->current, output))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (size)
   {
      *size = (unsigned int)HMAC_size(ctx);
   }
   return 1;
}

unsigned char*
HMAC(const EVP_MD* md, const void* key, int keyLen, const unsigned char* data,
     size_t len, unsigned char* output, unsigned int* size)
{
   static unsigned char sharedOutput[EVP_MAX_MD_SIZE];
   SharkSslOsslHmac hmac;
   if (!output)
   {
      output = sharedOutput; /* The OpenSSL NULL-output convention is non-reentrant. */
   }
   if (!md || keyLen < 0 || !SharkSslOsslHmac_init(&hmac, md->id, (const U8*)key, (size_t)keyLen) ||
       !SharkSslOsslHmac_update(&hmac, data, len) || !SharkSslOsslHmac_final(&hmac, output))
   {
      SharkSslOsslHash_clear(&hmac, sizeof(hmac));
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   if (size)
   {
      *size = (unsigned int)SharkSslOsslHash_size(md->id);
   }
   return output;
}

EVP_MAC*
EVP_MAC_fetch(OSSL_LIB_CTX* library, const char* name, const char* properties)
{
   EVP_MAC* mac;
   if (library || (properties && *properties) || !SharkSslOsslHash_name(name, "HMAC"))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   mac = (EVP_MAC*)SHARKSSL_OSSL_MALLOC(sizeof(*mac));
   if (mac)
   {
      mac->references = 1;
   }
   if (!mac)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return mac;
}

int
EVP_MAC_up_ref(EVP_MAC* mac)
{
   return mac ? SHARKSSL_OSSL_ATOMIC_ADD(&mac->references, 1) > 1 :
      SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
}

void
EVP_MAC_free(EVP_MAC* mac)
{
   if (mac && SHARKSSL_OSSL_ATOMIC_ADD(&mac->references, -1) == 0)
   {
      SHARKSSL_OSSL_FREE(mac);
   }
}

const char*
EVP_MAC_get0_name(const EVP_MAC* mac)
{
   return mac ? "HMAC" : NULL;
}

EVP_MAC_CTX*
EVP_MAC_CTX_new(EVP_MAC* mac)
{
   EVP_MAC_CTX* ctx;
   if (!mac)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   ctx = (EVP_MAC_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (ctx)
   {
      memset(ctx, 0, sizeof(*ctx));
      EVP_MAC_up_ref(mac);
      ctx->mac = mac;
   }
   if (!ctx)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return ctx;
}

void
EVP_MAC_CTX_free(EVP_MAC_CTX* ctx)
{
   if (ctx)
   {
      EVP_MAC_free(ctx->mac);
      SharkSslOsslBlob_free(&ctx->key);
      SharkSslOsslHash_clear(ctx, sizeof(*ctx));
      SHARKSSL_OSSL_FREE(ctx);
   }
}

EVP_MAC_CTX*
EVP_MAC_CTX_dup(const EVP_MAC_CTX* source)
{
   EVP_MAC_CTX* target;
   if (!source)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
      return NULL;
   }
   target = EVP_MAC_CTX_new(source->mac);
   if (target)
   {
      if (source->key.present && !SharkSslOsslBlob_set(&target->key, source->key.data, source->key.size))
      {
         EVP_MAC_CTX_free(target);
         return NULL;
      }
      target->hmac = source->hmac;
      target->id = source->id;
      target->keyPending = source->keyPending;
   }
   return target;
}

static int
macFail(EVP_MAC_CTX* ctx, int reason)
{
   if (ctx)
   {
      SharkSslOsslHash_clear(&ctx->hmac, sizeof(ctx->hmac));
      SharkSslOsslBlob_free(&ctx->key);
      ctx->keyPending = 0;
   }
   if (reason)
   {
      ERR_raise(ERR_LIB_EVP, reason);
   }
   return 0;
}

int
EVP_MAC_CTX_set_params(EVP_MAC_CTX* ctx, const OSSL_PARAM params[])
{
   const OSSL_PARAM* p;
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   for (p = params; p && p->key; ++p)
   {
      char text[32];
      if (!strcmp(p->key, OSSL_MAC_PARAM_DIGEST))
      {
         int id;
         if (!SharkSslOsslHash_paramString(p, text, sizeof(text)) || !(id = SharkSslOsslHash_id(text)))
         {
            return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         ctx->id = id;
         SharkSslOsslHash_clear(&ctx->hmac, sizeof(ctx->hmac));
      }
      else if (!strcmp(p->key, OSSL_MAC_PARAM_KEY))
      {
         if (p->data_type != OSSL_PARAM_OCTET_STRING)
         {
            return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         if (!SharkSslOsslBlob_set(&ctx->key, p->data, p->data_size))
         {
            return macFail(ctx, 0);
         }
         SharkSslOsslHash_clear(&ctx->hmac, sizeof(ctx->hmac));
         ctx->keyPending = 1;
      }
      else if (!strcmp(p->key, OSSL_MAC_PARAM_PROPERTIES))
      {
         if (!SharkSslOsslHash_paramString(p, text, sizeof(text)) || *text)
         {
            return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
      }
      else
      {
         return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
   }
   return 1;
}

size_t
EVP_MAC_CTX_get_mac_size(EVP_MAC_CTX* ctx)
{
   return ctx ? SharkSslOsslHash_size(ctx->id) : 0;
}

size_t
EVP_MAC_CTX_get_block_size(EVP_MAC_CTX* ctx)
{
   return ctx ? SharkSslOsslHash_block(ctx->id) : 0;
}

int
EVP_MAC_init(EVP_MAC_CTX* ctx, const unsigned char* key, size_t size, const OSSL_PARAM params[])
{
   if (!ctx || (!key && size))
   {
      return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!EVP_MAC_CTX_set_params(ctx, params))
   {
      return 0;
   }
   if (key)
   {
      if (!SharkSslOsslBlob_set(&ctx->key, key, size))
      {
         return macFail(ctx, 0);
      }
      ctx->keyPending = 1;
   }
   if (!ctx->keyPending || !ctx->key.present || !SharkSslOsslHmac_init(&ctx->hmac, ctx->id, ctx->key.data, ctx->key.size))
   {
      return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->keyPending = 0;
   return 1;
}

int
EVP_MAC_update(EVP_MAC_CTX* ctx, const unsigned char* input, size_t size)
{
   if (!ctx || !SharkSslOsslHmac_update(&ctx->hmac, input, size))
   {
      return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return 1;
}

int
EVP_MAC_final(EVP_MAC_CTX* ctx, unsigned char* output, size_t* written, size_t capacity)
{
   size_t size = ctx ? SharkSslOsslHash_size(ctx->id) : 0;
   if (written)
   {
      *written = 0;
   }
   if (!ctx || !ctx->hmac.id)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!output)
   {
      if (written)
      {
         *written = size;
      }
      return 1;
   }
   if (capacity < size)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT); /* Leave the operation active so the caller can retry. */
   }
   if (!SharkSslOsslHmac_final(&ctx->hmac, output))
   {
      return macFail(ctx, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (written)
   {
      *written = size;
   }
   return 1;
}
