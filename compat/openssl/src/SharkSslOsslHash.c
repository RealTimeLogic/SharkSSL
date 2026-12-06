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
 *   $Id: SharkSslOsslHash.c 7105 2026-12-06 07:48:19Z gianluca $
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
 *   Private native hash adapter.
 */

#include "SharkSslOsslHash.h"
#include <openssl/crypto.h>

void
SharkSslOsslHash_clear(void* data, size_t size)
{
   U8* p = (U8*)data;
   while (size)
   {
      U32 count = size > 0xffffffffu ? 0xffffffffu : (U32)size;
      sharkssl_clear(p, count);
      p += count;
      size -= count;
   }
}

int
CRYPTO_memcmp(const void* left, const void* right, size_t size)
{
   /* The native sharkssl_kmemcmp symbol is optional in hash-only builds.
      Volatile reads keep every byte observable, including after a mismatch. */
   const volatile U8* a = (const volatile U8*)left;
   const volatile U8* b = (const volatile U8*)right;
   U8 difference = 0;
   size_t i;
   for (i = 0; i < size; ++i)
   {
      difference |= a[i] ^ b[i];
   }
   return difference;
}

void
OPENSSL_cleanse(void* data, size_t size)
{
   SharkSslOsslHash_clear(data, size);
}

int
SharkSslOsslHash_name(const char* a, const char* b)
{
   if (!a || !b)
   {
      return 0;
   }
   while (*a && *b)
   {
      unsigned char c = (unsigned char)*a++;
      unsigned char d = (unsigned char)*b++;
      if (c >= 'a' && c <= 'z')
      {
         c -= 'a' - 'A';
      }
      if (d >= 'a' && d <= 'z')
      {
         d -= 'a' - 'A';
      }
      if (c != d)
      {
         return 0;
      }
   }
   return *a == *b;
}

int
SharkSslOsslHash_paramString(const OSSL_PARAM* p, char* out, size_t capacity)
{
   size_t size;
   if (!p || p->data_type != OSSL_PARAM_UTF8_STRING || !p->data)
   {
      return 0;
   }
   size = p->data_size;
   if (size && ((const char*)p->data)[size - 1] == 0)
   {
      --size;
   }
   if (size >= capacity || memchr(p->data, 0, size))
   {
      return 0;
   }
   memcpy(out, p->data, size);
   out[size] = 0;
   return 1;
}

int
SharkSslOsslHash_id(const char* name)
{
#if SHARKSSL_OSSL_ENABLE_SHA1
   if (SharkSslOsslHash_name(name, "SHA1") || SharkSslOsslHash_name(name, "SHA-1"))
   {
      return SHARKSSL_HASHID_SHA1;
   }
#endif
#if SHARKSSL_USE_SHA_256
   if (SharkSslOsslHash_name(name, "SHA256") || SharkSslOsslHash_name(name, "SHA-256") || SharkSslOsslHash_name(name, "SHA2-256"))
   {
      return SHARKSSL_HASHID_SHA256;
   }
#endif
#if SHARKSSL_USE_SHA_384
   if (SharkSslOsslHash_name(name, "SHA384") || SharkSslOsslHash_name(name, "SHA-384") || SharkSslOsslHash_name(name, "SHA2-384"))
   {
      return SHARKSSL_HASHID_SHA384;
   }
#endif
#if SHARKSSL_USE_SHA_512
   if (SharkSslOsslHash_name(name, "SHA512") || SharkSslOsslHash_name(name, "SHA-512") || SharkSslOsslHash_name(name, "SHA2-512"))
   {
      return SHARKSSL_HASHID_SHA512;
   }
#endif
   return 0;
}

size_t
SharkSslOsslHash_size(int id)
{
   switch (id)
   {
#if SHARKSSL_OSSL_ENABLE_MD5
      case SHARKSSL_HASHID_MD5:
         return SHARKSSL_MD5_HASH_LEN;
#endif
#if SHARKSSL_OSSL_ENABLE_SHA1
      case SHARKSSL_HASHID_SHA1:
         return 20;
#endif
#if SHARKSSL_USE_SHA_256
      case SHARKSSL_HASHID_SHA256:
         return 32;
#endif
#if SHARKSSL_USE_SHA_384
      case SHARKSSL_HASHID_SHA384:
         return 48;
#endif
#if SHARKSSL_USE_SHA_512
      case SHARKSSL_HASHID_SHA512:
         return 64;
#endif
      default:
         return 0;
   }
}

size_t
SharkSslOsslHash_block(int id)
{
   size_t size = SharkSslOsslHash_size(id);
   return size ? (size <= 32 ? 64 : 128) : 0;
}

int
SharkSslOsslHash_init(SharkSslOsslHash* hash, int id)
{
   int rc = -1;
   SharkSslOsslHash_clear(hash, sizeof(*hash));
   switch (id)
   {
#if SHARKSSL_OSSL_ENABLE_MD5
      case SHARKSSL_HASHID_MD5:
         SharkSslMd5Ctx_constructor(&hash->native.md5);
         rc = 0;
         break;
#endif
#if SHARKSSL_OSSL_ENABLE_SHA1
      case SHARKSSL_HASHID_SHA1:
         rc = SharkSslSha1Ctx_constructor(&hash->native.sha1);
         break;
#endif
#if SHARKSSL_USE_SHA_256
      case SHARKSSL_HASHID_SHA256:
         rc = SharkSslSha256Ctx_constructor(&hash->native.sha256);
         break;
#endif
#if SHARKSSL_USE_SHA_384
      case SHARKSSL_HASHID_SHA384:
         rc = SharkSslSha384Ctx_constructor(&hash->native.sha384);
         break;
#endif
#if SHARKSSL_USE_SHA_512
      case SHARKSSL_HASHID_SHA512:
         rc = SharkSslSha512Ctx_constructor(&hash->native.sha512);
         break;
#endif
      default:
         break;
   }
   if (rc)
   {
      SharkSslOsslHash_clear(hash, sizeof(*hash));
      return 0;
   }
   hash->id = id;
   return 1;
}

int
SharkSslOsslHash_update(SharkSslOsslHash* hash, const void* data, size_t size)
{
   const U8* p = (const U8*)data;
   if (!hash->id || (!data && size) || (U64)size > SHARKSSL_OSSL_HASH_MAX - hash->length)
   {
      SharkSslOsslHash_clear(hash, sizeof(*hash));
      return 0;
   }
   hash->length += (U64)size;
   while (size)
   {
      U32 count = size > 0xffffffffu ? 0xffffffffu : (U32)size;
      int rc = -1;
      switch (hash->id)
      {
#if SHARKSSL_OSSL_ENABLE_MD5
         case SHARKSSL_HASHID_MD5:
            SharkSslMd5Ctx_append(&hash->native.md5, p, count);
            rc = 0;
            break;
#endif
#if SHARKSSL_OSSL_ENABLE_SHA1
         case SHARKSSL_HASHID_SHA1:
            rc = SharkSslSha1Ctx_append(&hash->native.sha1, p, count);
            break;
#endif
#if SHARKSSL_USE_SHA_256
         case SHARKSSL_HASHID_SHA256:
            rc = SharkSslSha256Ctx_append(&hash->native.sha256, p, count);
            break;
#endif
#if SHARKSSL_USE_SHA_384
         case SHARKSSL_HASHID_SHA384:
            rc = SharkSslSha384Ctx_append(&hash->native.sha384, p, count);
            break;
#endif
#if SHARKSSL_USE_SHA_512
         case SHARKSSL_HASHID_SHA512:
            rc = SharkSslSha512Ctx_append(&hash->native.sha512, p, count);
            break;
#endif
         default:
            break;
      }
      if (rc)
      {
         SharkSslOsslHash_clear(hash, sizeof(*hash));
         return 0;
      }
      p += count;
      size -= count;
   }
   return 1;
}

int
SharkSslOsslHash_final(SharkSslOsslHash* hash, U8* output)
{
   U8 digest[64];
   size_t size = SharkSslOsslHash_size(hash->id);
   int rc = -1;
   if (output)
   {
      switch (hash->id)
      {
#if SHARKSSL_OSSL_ENABLE_MD5
         case SHARKSSL_HASHID_MD5:
            SharkSslMd5Ctx_finish(&hash->native.md5, digest);
            rc = 0;
            break;
#endif
#if SHARKSSL_OSSL_ENABLE_SHA1
         case SHARKSSL_HASHID_SHA1:
            rc = SharkSslSha1Ctx_finish(&hash->native.sha1, digest);
            break;
#endif
#if SHARKSSL_USE_SHA_256
         case SHARKSSL_HASHID_SHA256:
            rc = SharkSslSha256Ctx_finish(&hash->native.sha256, digest);
            break;
#endif
#if SHARKSSL_USE_SHA_384
         case SHARKSSL_HASHID_SHA384:
            rc = SharkSslSha384Ctx_finish(&hash->native.sha384, digest);
            break;
#endif
#if SHARKSSL_USE_SHA_512
         case SHARKSSL_HASHID_SHA512:
            rc = SharkSslSha512Ctx_finish(&hash->native.sha512, digest);
            break;
#endif
         default:
            break;
      }
      if (!rc)
      {
         memcpy(output, digest, size);
      }
   }
   SharkSslOsslHash_clear(digest, sizeof(digest));
   SharkSslOsslHash_clear(hash, sizeof(*hash));
   return rc == 0;
}

int
SharkSslOsslHmac_init(SharkSslOsslHmac* hmac, int id, const U8* key, size_t size)
{
   U8 normalized[64] = {0};
   SharkSslOsslHash hash;
   int ok = 0;
   size_t block = SharkSslOsslHash_block(id);
   SharkSslOsslHash_clear(hmac, sizeof(*hmac));
#if SHARKSSL_OSSL_ENABLE_MD5
   if (SHARKSSL_HASHID_MD5 == id)
   {
      return 0;
   }
#endif
   if (!block || (!key && size))
   {
      return 0;
   }
   if (size > block)
   {
      if (!SharkSslOsslHash_init(&hash, id) || !SharkSslOsslHash_update(&hash, key, size) || !SharkSslOsslHash_final(&hash, normalized))
      {
         SharkSslOsslHash_clear(&hash, sizeof(hash));
         SharkSslOsslHash_clear(normalized, sizeof(normalized));
         return 0;
      }
      key = normalized;
      size = SharkSslOsslHash_size(id);
   }
   if (!key)
   {
      key = normalized; /* Native zero-byte memcpy still receives a valid pointer. */
   }
   if (!SharkSslHMACCtx_constructor(&hmac->native, (U8)id, key, (U16)size))
   {
      hmac->id = id;
      hmac->length = block;
      ok = 1;
   }
   else
   {
      SharkSslOsslHash_clear(hmac, sizeof(*hmac));
   }
   SharkSslOsslHash_clear(normalized, sizeof(normalized));
   return ok;
}

int
SharkSslOsslHmac_update(SharkSslOsslHmac* hmac, const U8* input, size_t size)
{
   if (!hmac->id || (!input && size) || (U64)size > SHARKSSL_OSSL_HASH_MAX - hmac->length)
   {
      SharkSslOsslHash_clear(hmac, sizeof(*hmac));
      return 0;
   }
   hmac->length += (U64)size;
   while (size)
   {
      U32 count = size > 0xffffffffu ? 0xffffffffu : (U32)size;
      if (SharkSslHMACCtx_append(&hmac->native, input, count))
      {
         SharkSslOsslHash_clear(hmac, sizeof(*hmac));
         return 0;
      }
      input += count;
      size -= count;
   }
   return 1;
}

int
SharkSslOsslHmac_final(SharkSslOsslHmac* hmac, U8* output)
{
   U8 digest[64];
   int ok = output && hmac->id && !SharkSslHMACCtx_finish(&hmac->native, digest);
   if (ok)
   {
      memcpy(output, digest, SharkSslOsslHash_size(hmac->id));
   }
   SharkSslOsslHash_clear(digest, sizeof(digest));
   SharkSslOsslHash_clear(hmac, sizeof(*hmac));
   return ok;
}

void
SharkSslOsslBlob_free(SharkSslOsslBlob* blob)
{
   if (blob->data)
   {
      SharkSslOsslHash_clear(blob->data, blob->size);
      SHARKSSL_OSSL_FREE(blob->data);
   }
   memset(blob, 0, sizeof(*blob));
}

int
SharkSslOsslBlob_set(SharkSslOsslBlob* blob, const void* data, size_t size)
{
   U8* copy = NULL;
   if (size)
   {
      if (!data)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      copy = (U8*)SHARKSSL_OSSL_MALLOC(size);
      if (!copy)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
      }
      memcpy(copy, data, size);
   }
   SharkSslOsslBlob_free(blob);
   blob->data = copy;
   blob->size = size;
   blob->present = 1;
   return 1;
}
