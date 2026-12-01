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
 *   $Id: SharkSslOsslEvpCipher.c 7039 2026-11-30 20:47:43Z wini $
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
 *   Modern EVP GCM.
 */

#include "SharkSslOsslPort.h"
#include "SharkSslOsslErr.h"
#include "SharkSslOsslGcmStream.h"
#include <openssl/evp.h>
#include <openssl/core_names.h>

struct SharkSslOsslCipher
{
   volatile long references;
   const char* legacyName; /* Static algorithm descriptors have process lifetime. */
   int keyLength;
};

struct SharkSslOsslCipherCtx
{
   EVP_CIPHER* cipher;
   SharkSslOsslGcmStream stream;
   U8 key[32];
   U8 iv[12];
   U8 tag[16];
   int encrypt;
   int haveKey;
   int haveIv;
   int haveTag;
   int ready;
   int final;
   int failed;
};

static int
nameEqual(const char* a, const char* b)
{
   if (!a)
   {
      return 0;
   }
   while (*a && *b)
   {
      unsigned char c = (unsigned char)*a++;
      if (c >= 'a' && c <= 'z')
      {
         c -= 'a' - 'A';
      }
      if (c != (unsigned char)*b++)
      {
         return 0;
      }
   }
   return *a == *b;
}

const EVP_CIPHER*
EVP_aes_128_gcm(void)
{
#if SHARKSSL_USE_AES_128
   static const EVP_CIPHER descriptor = {0, "id-aes128-GCM", 16};
   return &descriptor;
#else
   return NULL;
#endif
}

const EVP_CIPHER*
EVP_aes_256_gcm(void)
{
#if SHARKSSL_USE_AES_256
   static const EVP_CIPHER descriptor = {0, "id-aes256-GCM", 32};
   return &descriptor;
#else
   return NULL;
#endif
}

const EVP_CIPHER*
EVP_get_cipherbyname(const char* name)
{
   if (nameEqual(name, "AES-128-GCM") || nameEqual(name, "ID-AES128-GCM"))
   {
      return EVP_aes_128_gcm();
   }
   if (nameEqual(name, "AES-256-GCM") || nameEqual(name, "ID-AES256-GCM"))
   {
      return EVP_aes_256_gcm();
   }
   return NULL;
}

EVP_CIPHER*
EVP_CIPHER_fetch(OSSL_LIB_CTX* library, const char* name, const char* properties)
{
   EVP_CIPHER* cipher;
   int length;
   if (library || (properties && *properties))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   if (SHARKSSL_USE_AES_128 && nameEqual(name, "AES-128-GCM"))
   {
      length = 16;
   }
   else if (SHARKSSL_USE_AES_256 && nameEqual(name, "AES-256-GCM"))
   {
      length = 32;
   }
   else
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   cipher = (EVP_CIPHER*)SHARKSSL_OSSL_MALLOC(sizeof(*cipher));
   if (cipher)
   {
      cipher->legacyName = NULL;
      cipher->references = 1;
      cipher->keyLength = length;
   }
   if (!cipher)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return cipher;
}

int
EVP_CIPHER_up_ref(EVP_CIPHER* cipher)
{
   if (!cipher)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   return cipher->legacyName || SHARKSSL_OSSL_ATOMIC_ADD(&cipher->references, 1) > 1;
}

void
EVP_CIPHER_free(EVP_CIPHER* cipher)
{
   if (cipher && !cipher->legacyName && SHARKSSL_OSSL_ATOMIC_ADD(&cipher->references, -1) == 0)
   {
      SHARKSSL_OSSL_FREE(cipher);
   }
}

const EVP_CIPHER*
EVP_get_cipherbynid(int nid)
{
   switch (nid)
   {
      case NID_aes_128_gcm: return EVP_aes_128_gcm();
      case NID_aes_256_gcm: return EVP_aes_256_gcm();
      default: return NULL;
   }
}

int
EVP_CIPHER_get_nid(const EVP_CIPHER* cipher)
{
   return cipher ? (cipher->keyLength == 16 ? NID_aes_128_gcm : NID_aes_256_gcm) : NID_undef;
}

int
EVP_CIPHER_get_mode(const EVP_CIPHER* cipher)
{
   return cipher ? EVP_CIPH_GCM_MODE : 0;
}

int
EVP_CipherInit(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher,
               const unsigned char* key, const unsigned char* iv, int enc)
{
   int result;
   if (!cipher)
   {
      return EVP_CipherInit_ex(ctx, NULL, NULL, key, iv, enc);
   }
   /* The caller may have borrowed the fetched descriptor from this context. */
   EVP_CIPHER_up_ref((EVP_CIPHER*)cipher);
   result = EVP_CIPHER_CTX_reset(ctx) && EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, enc);
   EVP_CIPHER_free((EVP_CIPHER*)cipher);
   return result;
}

int
EVP_EncryptInit(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher, const unsigned char* key,
                const unsigned char* iv)
{
   return EVP_CipherInit(ctx, cipher, key, iv, 1);
}

int
EVP_DecryptInit(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher, const unsigned char* key,
                const unsigned char* iv)
{
   return EVP_CipherInit(ctx, cipher, key, iv, 0);
}

int
EVP_CIPHER_get_key_length(const EVP_CIPHER* cipher)
{
   return cipher ? cipher->keyLength : 0;
}

int
EVP_CIPHER_get_iv_length(const EVP_CIPHER* cipher)
{
   return cipher ? 12 : 0;
}

int
EVP_CIPHER_get_block_size(const EVP_CIPHER* cipher)
{
   return cipher ? 1 : 0;
}

const char*
EVP_CIPHER_get0_name(const EVP_CIPHER* cipher)
{
   if (cipher && cipher->legacyName)
   {
      return cipher->legacyName;
   }
   return cipher ? (cipher->keyLength == 16 ? "AES-128-GCM" : "AES-256-GCM") : NULL;
}

EVP_CIPHER_CTX*
EVP_CIPHER_CTX_new(void)
{
   EVP_CIPHER_CTX* ctx = (EVP_CIPHER_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
   if (ctx)
   {
      memset(ctx, 0, sizeof(*ctx));
      ctx->encrypt = -1;
   }
   if (!ctx)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
   }
   return ctx;
}

int
EVP_CIPHER_CTX_reset(EVP_CIPHER_CTX* ctx)
{
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   EVP_CIPHER_free(ctx->cipher);
   sharkssl_clear(ctx, sizeof(*ctx));
   ctx->encrypt = -1;
   return 1;
}

void
EVP_CIPHER_CTX_free(EVP_CIPHER_CTX* ctx)
{
   if (ctx)
   {
      EVP_CIPHER_CTX_reset(ctx);
      SHARKSSL_OSSL_FREE(ctx);
   }
}

const EVP_CIPHER*
EVP_CIPHER_CTX_get0_cipher(const EVP_CIPHER_CTX* ctx)
{
   return ctx ? ctx->cipher : NULL;
}

int
EVP_CIPHER_CTX_get_key_length(const EVP_CIPHER_CTX* ctx)
{
   return EVP_CIPHER_get_key_length(EVP_CIPHER_CTX_get0_cipher(ctx));
}

int
EVP_CIPHER_CTX_get_iv_length(const EVP_CIPHER_CTX* ctx)
{
   return EVP_CIPHER_get_iv_length(EVP_CIPHER_CTX_get0_cipher(ctx));
}

int
EVP_CIPHER_CTX_get_block_size(const EVP_CIPHER_CTX* ctx)
{
   return EVP_CIPHER_get_block_size(EVP_CIPHER_CTX_get0_cipher(ctx));
}

static int
cipherFail(EVP_CIPHER_CTX* ctx)
{
   if (ctx)
   {
      SharkSslOsslGcmStream_abort(&ctx->stream);
      sharkssl_clear(ctx->key, sizeof(ctx->key));
      sharkssl_clear(ctx->iv, sizeof(ctx->iv));
      sharkssl_clear(ctx->tag, sizeof(ctx->tag));
      ctx->haveKey = ctx->haveIv = ctx->haveTag = ctx->ready = 0;
      ctx->failed = 1;
   }
   return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

static int
parameterEquals(const OSSL_PARAM* p, size_t value)
{
   if (!p->data)
   {
      return 0;
   }
   if (p->data_type == OSSL_PARAM_UNSIGNED_INTEGER)
   {
      if (p->data_size == sizeof(size_t))
      {
         size_t n;
         memcpy(&n, p->data, sizeof(n));
         return n == value;
      }
      if (p->data_size == sizeof(unsigned int))
      {
         unsigned int n;
         memcpy(&n, p->data, sizeof(n));
         return n == value;
      }
   }
   if (p->data_type == OSSL_PARAM_INTEGER && p->data_size == sizeof(int))
   {
      int n;
      memcpy(&n, p->data, sizeof(n));
      return n >= 0 && (size_t)n == value;
   }
   return 0;
}

int
EVP_CIPHER_CTX_set_params(EVP_CIPHER_CTX* ctx, const OSSL_PARAM params[])
{
   const OSSL_PARAM* p;
   if (!ctx || !ctx->cipher || ctx->failed || ctx->final)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   for (p = params; p && p->key; ++p)
   {
      if (!strcmp(p->key, OSSL_CIPHER_PARAM_IVLEN))
      {
         if (!parameterEquals(p, 12))
         {
            return cipherFail(ctx);
         }
      }
      else if (!strcmp(p->key, OSSL_CIPHER_PARAM_KEYLEN))
      {
         if (!parameterEquals(p, (size_t)ctx->cipher->keyLength))
         {
            return cipherFail(ctx);
         }
      }
      else if (!strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAG))
      {
         if (ctx->encrypt || p->data_type != OSSL_PARAM_OCTET_STRING ||
             p->data_size != 16 || !p->data)
         {
            return cipherFail(ctx);
         }
         memcpy(ctx->tag, p->data, 16);
         ctx->haveTag = 1;
      }
      else
      {
         return cipherFail(ctx);
      }
   }
   return 1;
}

static int
putParameter(OSSL_PARAM* p, size_t value)
{
   if (p->data_type == OSSL_PARAM_UNSIGNED_INTEGER && p->data_size == sizeof(size_t))
   {
      p->return_size = sizeof(size_t);
      if (p->data)
      {
         memcpy(p->data, &value, sizeof(value));
      }
      return 1;
   }
   if ((p->data_type == OSSL_PARAM_INTEGER || p->data_type == OSSL_PARAM_UNSIGNED_INTEGER) &&
       p->data_size == sizeof(int))
   {
      int n = (int)value;
      p->return_size = sizeof(int);
      if (p->data)
      {
         memcpy(p->data, &n, sizeof(n));
      }
      return 1;
   }
   return 0;
}

int
EVP_CIPHER_CTX_get_params(EVP_CIPHER_CTX* ctx, OSSL_PARAM params[])
{
   OSSL_PARAM* p;
   if (!ctx || !ctx->cipher || ctx->failed)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   for (p = params; p && p->key; ++p)
   {
      if (!strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAG))
      {
         p->return_size = 16;
         if (!ctx->encrypt || !ctx->final || !ctx->haveTag ||
             p->data_type != OSSL_PARAM_OCTET_STRING || p->data_size != 16 || !p->data)
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         memcpy(p->data, ctx->tag, 16);
      }
      else if (!strcmp(p->key, OSSL_CIPHER_PARAM_IVLEN))
      {
         if (!putParameter(p, 12))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
      }
      else if (!strcmp(p->key, OSSL_CIPHER_PARAM_KEYLEN))
      {
         if (!putParameter(p, (size_t)ctx->cipher->keyLength))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
      }
      else if (!strcmp(p->key, OSSL_CIPHER_PARAM_AEAD_TAGLEN))
      {
         if (!putParameter(p, 16))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
      }
      else
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
   }
   return 1;
}

int
EVP_CipherInit_ex2(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher,
                    const unsigned char* key, const unsigned char* iv,
                    int encrypt, const OSSL_PARAM params[])
{
   int direction;
   int newMessage;
   if (!ctx || (encrypt != -1 && encrypt != 0 && encrypt != 1))
   {
      return cipherFail(ctx);
   }
   direction = encrypt < 0 ? ctx->encrypt : encrypt;
   if (direction < 0)
   {
      return cipherFail(ctx);
   }
   newMessage = cipher || ctx->ready || ctx->final || ctx->failed ||
                (ctx->encrypt >= 0 && ctx->encrypt != direction);
   if (cipher)
   {
      EVP_CIPHER_up_ref((EVP_CIPHER*)cipher);
      EVP_CIPHER_CTX_reset(ctx);
      ctx->cipher = (EVP_CIPHER*)cipher;
   }
   if (!ctx->cipher)
   {
      return cipherFail(ctx);
   }
   if (ctx->ready || ctx->final || ctx->failed)
   {
      ctx->haveIv = 0; /* A restarted message requires an explicit fresh IV. */
   }
   SharkSslOsslGcmStream_abort(&ctx->stream);
   if (newMessage)
   {
      sharkssl_clear(ctx->tag, sizeof(ctx->tag));
      ctx->haveTag = 0;
   }
   ctx->ready = ctx->final = ctx->failed = 0;
   ctx->encrypt = direction;
   /* Reject unsupported buffer lengths before reading the key or IV. */
   if (!EVP_CIPHER_CTX_set_params(ctx, params))
   {
      return 0;
   }
   if (key)
   {
      memcpy(ctx->key, key, (size_t)ctx->cipher->keyLength);
      ctx->haveKey = 1;
   }
   if (iv)
   {
      memcpy(ctx->iv, iv, sizeof(ctx->iv));
      ctx->haveIv = 1;
   }
   if (ctx->haveKey && ctx->haveIv)
   {
      ctx->ready = SharkSslOsslGcmStream_init(&ctx->stream, ctx->key,
                                               (size_t)ctx->cipher->keyLength, ctx->iv, direction);
      if (!ctx->ready)
      {
         return cipherFail(ctx);
      }
   }
   return 1;
}

int
EVP_EncryptInit_ex2(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher,
                     const unsigned char* key, const unsigned char* iv, const OSSL_PARAM params[])
{
   return EVP_CipherInit_ex2(ctx, cipher, key, iv, 1, params);
}

int
EVP_DecryptInit_ex2(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher,
                     const unsigned char* key, const unsigned char* iv, const OSSL_PARAM params[])
{
   return EVP_CipherInit_ex2(ctx, cipher, key, iv, 0, params);
}

int
EVP_CipherInit_ex(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher, ENGINE* engine,
                  const unsigned char* key, const unsigned char* iv, int encrypt)
{
   if (engine)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   return EVP_CipherInit_ex2(ctx, cipher, key, iv, encrypt, NULL);
}

int
EVP_EncryptInit_ex(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher, ENGINE* engine,
                   const unsigned char* key, const unsigned char* iv)
{
   return EVP_CipherInit_ex(ctx, cipher, engine, key, iv, 1);
}

int
EVP_DecryptInit_ex(EVP_CIPHER_CTX* ctx, const EVP_CIPHER* cipher, ENGINE* engine,
                   const unsigned char* key, const unsigned char* iv)
{
   return EVP_CipherInit_ex(ctx, cipher, engine, key, iv, 0);
}

int
EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX* ctx, int command, int value, void* data)
{
   OSSL_PARAM params[2];
   params[1] = OSSL_PARAM_construct_end();
   if (command == EVP_CTRL_AEAD_SET_IVLEN)
   {
      params[0] = OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_IVLEN, &value);
      return EVP_CIPHER_CTX_set_params(ctx, params);
   }
   if (command == EVP_CTRL_AEAD_GET_TAG || command == EVP_CTRL_AEAD_SET_TAG)
   {
      if (!data || value != 16)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      params[0] = OSSL_PARAM_construct_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, data, (size_t)value);
      return command == EVP_CTRL_AEAD_GET_TAG ? EVP_CIPHER_CTX_get_params(ctx, params) :
                                                EVP_CIPHER_CTX_set_params(ctx, params);
   }
   return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
}

int
EVP_CipherUpdate(EVP_CIPHER_CTX* ctx, unsigned char* output, int* written,
                  const unsigned char* input, int size)
{
   int ok;
   if (written)
   {
      *written = 0;
   }
   if (!ctx || !written || !ctx->ready || ctx->final || ctx->failed || size < 0)
   {
      return cipherFail(ctx);
   }
   ok = output ? SharkSslOsslGcmStream_update(&ctx->stream, input, output, (size_t)size) :
                 SharkSslOsslGcmStream_aad(&ctx->stream, input, (size_t)size);
   if (!ok)
   {
      return cipherFail(ctx);
   }
   *written = size;
   return 1;
}

int
EVP_EncryptUpdate(EVP_CIPHER_CTX* ctx, unsigned char* output, int* written,
                   const unsigned char* input, int size)
{
   if (!ctx || ctx->encrypt != 1)
   {
      if (written)
      {
         *written = 0;
      }
      return cipherFail(ctx);
   }
   return EVP_CipherUpdate(ctx, output, written, input, size);
}

int
EVP_DecryptUpdate(EVP_CIPHER_CTX* ctx, unsigned char* output, int* written,
                   const unsigned char* input, int size)
{
   if (!ctx || ctx->encrypt != 0)
   {
      if (written)
      {
         *written = 0;
      }
      return cipherFail(ctx);
   }
   return EVP_CipherUpdate(ctx, output, written, input, size);
}

int
EVP_CipherFinal_ex(EVP_CIPHER_CTX* ctx, unsigned char* output, int* written)
{
   int ok;
   (void)output; /* GCM emits every payload byte in Update. */
   if (written)
   {
      *written = 0;
   }
   if (!ctx || !written || !ctx->ready || ctx->final || ctx->failed ||
       (!ctx->encrypt && !ctx->haveTag))
   {
      return cipherFail(ctx);
   }
   ok = SharkSslOsslGcmStream_finish(&ctx->stream, ctx->tag, ctx->tag);
   ctx->ready = 0;
   ctx->final = 1;
   ctx->haveIv = 0;
   ctx->haveTag = ok && ctx->encrypt;
   if (!ctx->encrypt)
   {
      sharkssl_clear(ctx->tag, sizeof(ctx->tag));
   }
   return ok ? 1 : SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_OPERATION_FAILED);
}

int
EVP_EncryptFinal_ex(EVP_CIPHER_CTX* ctx, unsigned char* output, int* written)
{
   if (!ctx || ctx->encrypt != 1)
   {
      if (written)
      {
         *written = 0;
      }
      return cipherFail(ctx);
   }
   return EVP_CipherFinal_ex(ctx, output, written);
}

int
EVP_DecryptFinal_ex(EVP_CIPHER_CTX* ctx, unsigned char* output, int* written)
{
   if (!ctx || ctx->encrypt != 0)
   {
      if (written)
      {
         *written = 0;
      }
      return cipherFail(ctx);
   }
   return EVP_CipherFinal_ex(ctx, output, written);
}
