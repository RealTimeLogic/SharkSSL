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
 *   $Id: SharkSslOsslEvpCipher.c 7111 2026-12-06 22:04:33Z wini $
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
 *   EVP AES-GCM, AES-CFB128, AES-CTR and optional AES-CMAC.
 */

#include "SharkSslOsslPort.h"
#include "SharkSslOsslErr.h"
#include "SharkSslOsslGcmStream.h"
#include <openssl/evp.h>
#include <openssl/core_names.h>
#if SHARKSSL_OSSL_ENABLE_CMAC
#include <openssl/cmac.h>
#if ((!SHARKSSL_ENABLE_AES_CMAC) || SHARKSSL_PSA_CONSUMER)
#error The OpenSSL CMAC adapter requires native AES and SHARKSSL_ENABLE_AES_CMAC
#endif
#endif

struct SharkSslOsslCipher
{
   volatile long references;
   const char* legacyName; /* Static algorithm descriptors have process lifetime. */
   int keyLength;
   int mode;
   int nid;
};

struct SharkSslOsslCipherCtx
{
   EVP_CIPHER* cipher;
   union
   {
      SharkSslOsslGcmStream gcm;
      struct
      {
         SharkSslAesCtx cipher;
         U8 block[SHARKSSL_AES_BLOCK_LEN];
         U8 offset;
      } aes;
   } stream;
   U8 key[32];
   U8 iv[SHARKSSL_AES_BLOCK_LEN];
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

#define SHARKSSL_OSSL_AES_128_KEY_LEN  16
#define SHARKSSL_OSSL_AES_192_KEY_LEN  24
#define SHARKSSL_OSSL_AES_256_KEY_LEN  32

/* Static descriptors also back fetched ciphers and legacy NID lookups. */
static const EVP_CIPHER aesCiphers[] =
{
   #if SHARKSSL_USE_AES_128
   {0, "id-aes128-GCM", SHARKSSL_OSSL_AES_128_KEY_LEN, EVP_CIPH_GCM_MODE, NID_aes_128_gcm},
   {0, "AES-128-CFB", SHARKSSL_OSSL_AES_128_KEY_LEN, EVP_CIPH_CFB_MODE, NID_aes_128_cfb128},
   #if SHARKSSL_ENABLE_AES_CTR_MODE
   {0, "AES-128-CTR", SHARKSSL_OSSL_AES_128_KEY_LEN, EVP_CIPH_CTR_MODE, NID_aes_128_ctr},
   #endif
   #if SHARKSSL_OSSL_ENABLE_CMAC
   {0, "AES-128-CBC", SHARKSSL_OSSL_AES_128_KEY_LEN, EVP_CIPH_CBC_MODE, NID_aes_128_cbc},
   #endif
   #endif
   #if SHARKSSL_USE_AES_192
   #if SHARKSSL_ENABLE_AES_CTR_MODE
   {0, "AES-192-CTR", SHARKSSL_OSSL_AES_192_KEY_LEN, EVP_CIPH_CTR_MODE, NID_aes_192_ctr},
   #endif
   #if SHARKSSL_OSSL_ENABLE_CMAC
   {0, "AES-192-CBC", SHARKSSL_OSSL_AES_192_KEY_LEN, EVP_CIPH_CBC_MODE, NID_aes_192_cbc},
   #endif
   #endif
   #if SHARKSSL_USE_AES_256
   {0, "id-aes256-GCM", SHARKSSL_OSSL_AES_256_KEY_LEN, EVP_CIPH_GCM_MODE, NID_aes_256_gcm},
   #if SHARKSSL_ENABLE_AES_CTR_MODE
   {0, "AES-256-CTR", SHARKSSL_OSSL_AES_256_KEY_LEN, EVP_CIPH_CTR_MODE, NID_aes_256_ctr},
   #endif
   #if SHARKSSL_OSSL_ENABLE_CMAC
   {0, "AES-256-CBC", SHARKSSL_OSSL_AES_256_KEY_LEN, EVP_CIPH_CBC_MODE, NID_aes_256_cbc},
   #endif
   #endif
   {0, NULL, 0, 0, NID_undef}
};


const EVP_CIPHER*
EVP_get_cipherbynid(int nid)
{
   const EVP_CIPHER* cipher;
   for (cipher = aesCiphers; cipher->legacyName; ++cipher)
   {
      if (nid == cipher->nid)
      {
         return cipher;
      }
   }
   return NULL;
}


const EVP_CIPHER*
EVP_aes_128_gcm(void)
{
   return EVP_get_cipherbynid(NID_aes_128_gcm);
}


const EVP_CIPHER*
EVP_aes_256_gcm(void)
{
   return EVP_get_cipherbynid(NID_aes_256_gcm);
}


const EVP_CIPHER*
EVP_aes_128_cfb128(void)
{
   return EVP_get_cipherbynid(NID_aes_128_cfb128);
}


const EVP_CIPHER*
EVP_aes_128_ctr(void)
{
   return EVP_get_cipherbynid(NID_aes_128_ctr);
}


const EVP_CIPHER*
EVP_aes_192_ctr(void)
{
   return EVP_get_cipherbynid(NID_aes_192_ctr);
}


const EVP_CIPHER*
EVP_aes_256_ctr(void)
{
   return EVP_get_cipherbynid(NID_aes_256_ctr);
}


#if SHARKSSL_OSSL_ENABLE_CMAC
const EVP_CIPHER*
EVP_aes_128_cbc(void)
{
   return EVP_get_cipherbynid(NID_aes_128_cbc);
}


const EVP_CIPHER*
EVP_aes_192_cbc(void)
{
   return EVP_get_cipherbynid(NID_aes_192_cbc);
}


const EVP_CIPHER*
EVP_aes_256_cbc(void)
{
   return EVP_get_cipherbynid(NID_aes_256_cbc);
}
#endif


const EVP_CIPHER*
EVP_get_cipherbyname(const char* name)
{
   const EVP_CIPHER* cipher;
   if (nameEqual(name, "AES-128-GCM"))
   {
      return EVP_aes_128_gcm();
   }
   if (nameEqual(name, "AES-256-GCM"))
   {
      return EVP_aes_256_gcm();
   }
   for (cipher = aesCiphers; cipher->legacyName; ++cipher)
   {
      if (nameEqual(name, cipher->legacyName))
      {
         return cipher;
      }
   }
   return NULL;
}


EVP_CIPHER*
EVP_CIPHER_fetch(OSSL_LIB_CTX* library, const char* name, const char* properties)
{
   EVP_CIPHER* cipher;
   const EVP_CIPHER* algorithm;
   if (library || (properties && *properties))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   algorithm = EVP_get_cipherbyname(name);
   if (!algorithm)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   cipher = (EVP_CIPHER*)SHARKSSL_OSSL_MALLOC(sizeof(*cipher));
   if (cipher)
   {
      cipher->legacyName = NULL;
      cipher->references = 1;
      cipher->keyLength = algorithm->keyLength;
      cipher->mode = algorithm->mode;
      cipher->nid = algorithm->nid;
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

int
EVP_CIPHER_get_nid(const EVP_CIPHER* cipher)
{
   return cipher ? cipher->nid : NID_undef;
}


int
EVP_CIPHER_get_mode(const EVP_CIPHER* cipher)
{
   return cipher ? cipher->mode : 0;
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
   return cipher ? (EVP_CIPH_GCM_MODE == cipher->mode ? 12 : SHARKSSL_AES_BLOCK_LEN) : 0;
}

int
EVP_CIPHER_get_block_size(const EVP_CIPHER* cipher)
{
   #if SHARKSSL_OSSL_ENABLE_CMAC
   if (cipher && (EVP_CIPH_CBC_MODE == cipher->mode))
   {
      return SHARKSSL_AES_BLOCK_LEN;
   }
   #endif
   return cipher ? 1 : 0;
}

const char*
EVP_CIPHER_get0_name(const EVP_CIPHER* cipher)
{
   if (!cipher || cipher->legacyName)
   {
      return cipher ? cipher->legacyName : NULL;
   }
   if (EVP_CIPH_GCM_MODE == cipher->mode)
   {
      return (SHARKSSL_OSSL_AES_128_KEY_LEN == cipher->keyLength) ? "AES-128-GCM" : "AES-256-GCM";
   }
   return EVP_get_cipherbynid(cipher->nid)->legacyName;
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

int
EVP_CIPHER_CTX_copy(EVP_CIPHER_CTX* dst, const EVP_CIPHER_CTX* src)
{
   if ((!dst) || (!src) || (!src->cipher))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (dst != src)
   {
      /* The native stream state contains no pointers. Retain the one shared descriptor. */
      if (!EVP_CIPHER_up_ref(src->cipher))
      {
         return 0;
      }
      EVP_CIPHER_CTX_reset(dst);
      *dst = *src;
   }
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
      sharkssl_clear(&ctx->stream, sizeof(ctx->stream));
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
         if (!parameterEquals(p, (size_t)EVP_CIPHER_CTX_get_iv_length(ctx)))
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
         if (ctx->cipher->mode != EVP_CIPH_GCM_MODE || ctx->encrypt || p->data_type != OSSL_PARAM_OCTET_STRING ||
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
         if (!putParameter(p, (size_t)EVP_CIPHER_CTX_get_iv_length(ctx)))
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
         if (ctx->cipher->mode != EVP_CIPH_GCM_MODE || !putParameter(p, 16))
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
   #if SHARKSSL_OSSL_ENABLE_CMAC
   if (cipher && (EVP_CIPH_CBC_MODE == cipher->mode))
   {
      /* This descriptor selects CMAC. A plain CBC stream is unsupported. */
      EVP_CIPHER_CTX_reset(ctx);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   #endif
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
   if (EVP_CIPH_GCM_MODE == ctx->cipher->mode)
   {
      sharkssl_clear(&ctx->stream, sizeof(ctx->stream));
   }
   else
   {
      /* A new IV discards unused stream bytes and keeps the expanded AES key. */
      sharkssl_clear(ctx->stream.aes.block, sizeof(ctx->stream.aes.block));
      ctx->stream.aes.offset = 0;
   }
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
      if (EVP_CIPH_GCM_MODE == ctx->cipher->mode)
      {
         memcpy(ctx->key, key, (size_t)ctx->cipher->keyLength);
      }
      else
      {
         /* Expand once, including when a keyed template is copied before its first IV. */
         SharkSslAesCtx_constructor(&ctx->stream.aes.cipher, SharkSslAesCtx_Encrypt, key, (U8)ctx->cipher->keyLength);
      }
      ctx->haveKey = 1;
   }
   if (iv)
   {
      memcpy(ctx->iv, iv, (size_t)EVP_CIPHER_CTX_get_iv_length(ctx));
      ctx->haveIv = 1;
   }
   if (ctx->haveKey && ctx->haveIv)
   {
      if (ctx->cipher->mode != EVP_CIPH_GCM_MODE)
      {
         if (EVP_CIPH_CFB_MODE == ctx->cipher->mode)
         {
            memcpy(ctx->stream.aes.block, ctx->iv, sizeof(ctx->iv));
         }
         ctx->ready = 1;
      }
      else
      {
         ctx->ready = SharkSslOsslGcmStream_init(&ctx->stream.gcm, ctx->key,
                                      (size_t)ctx->cipher->keyLength, ctx->iv, direction);
      }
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
   if (ctx && ctx->cipher && ctx->cipher->mode != EVP_CIPH_GCM_MODE)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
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

static int
cfbUpdate(EVP_CIPHER_CTX* ctx, const U8* input, U8* output, int size)
{
   U8* feedback = ctx->stream.aes.block;
   unsigned offset = ctx->stream.aes.offset;
   if (size && (!input || !output))
   {
      return 0;
   }
   while (size-- > 0)
   {
      U8 octet = *input++;
      if (!offset)
      {
         SharkSslAesCtx_encrypt(&ctx->stream.aes.cipher, feedback, feedback);
      }
      *output = (U8)(octet ^ feedback[offset]);
      feedback[offset] = ctx->encrypt ? *output : octet;
      ++output;
      offset = (offset + 1) & 15;
   }
   ctx->stream.aes.offset = (U8)offset;
   return 1;
}

#if SHARKSSL_ENABLE_AES_CTR_MODE
static int
ctrUpdate(EVP_CIPHER_CTX* ctx, const U8* input, U8* output, int size)
{
   U8* block = ctx->stream.aes.block;
   unsigned offset = ctx->stream.aes.offset;
   if (size && ((!input) || (!output)))
   {
      return 0;
   }
   while (size)
   {
      unsigned i, count = SHARKSSL_AES_BLOCK_LEN - offset;
      if (0 == offset)
      {
         /* EVP encrypts the current counter, then increments it in big-endian order. */
         SharkSslAesCtx_encrypt(&ctx->stream.aes.cipher, ctx->iv, block);
         for (i = sizeof(ctx->iv); i; --i)
         {
            if (++ctx->iv[i - 1])
            {
               break;
            }
         }
      }
      if ((unsigned)size < count)
      {
         count = (unsigned)size;
      }
      for (i = 0; i < count; ++i)
      {
         *output++ = *input++ ^ block[offset + i];
      }
      size -= (int)count;
      offset = (offset + count) & (SHARKSSL_AES_BLOCK_LEN - 1);
   }
   ctx->stream.aes.offset = (U8)offset;
   return 1;
}
#endif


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
   #if SHARKSSL_ENABLE_AES_CTR_MODE
   if (EVP_CIPH_CTR_MODE == ctx->cipher->mode)
   {
      ok = ctrUpdate(ctx, input, output, size);
   }
   else
   #endif
   if (EVP_CIPH_CFB_MODE == ctx->cipher->mode)
   {
      ok = cfbUpdate(ctx, input, output, size);
   }
   else
   {
      ok = output ? SharkSslOsslGcmStream_update(&ctx->stream.gcm, input, output, (size_t)size) :
                    SharkSslOsslGcmStream_aad(&ctx->stream.gcm, input, (size_t)size);
   }
   if (!ok)
   {
      return cipherFail(ctx);
   }
   *written = size;
   return 1;
}

#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
int EVP_CIPHER_CTX_set_key_length(EVP_CIPHER_CTX* ctx, int bytes)
{
   return ctx && ctx->cipher && bytes == ctx->cipher->keyLength;
}


int EVP_CIPHER_CTX_get_iv(const EVP_CIPHER_CTX* ctx, unsigned char* iv, size_t len)
{
   if (!ctx || !ctx->cipher || ctx->cipher->mode != EVP_CIPH_CTR_MODE || !ctx->haveIv ||
       ctx->stream.aes.offset || !iv || len != sizeof(ctx->iv))
   {
      return 0;
   }
   memcpy(iv, ctx->iv, len);
   return 1;
}


int EVP_CIPHER_CTX_set_iv(EVP_CIPHER_CTX* ctx, const unsigned char* iv, size_t len)
{
   if (!ctx || !ctx->cipher || ctx->cipher->mode != EVP_CIPH_CTR_MODE || !iv || len != sizeof(ctx->iv))
   {
      return 0;
   }
   return EVP_CipherInit_ex(ctx, NULL, NULL, NULL, iv, -1);
}


int EVP_Cipher(EVP_CIPHER_CTX* ctx, unsigned char* out, const unsigned char* in, unsigned int size)
{
   int count;
   if (!ctx || !ctx->cipher || ctx->cipher->mode != EVP_CIPH_CTR_MODE || size > INT_MAX ||
       !EVP_CipherUpdate(ctx, out, &count, in, (int)size))
   {
      return -1;
   }
   return count;
}
#endif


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
   (void)output; /* Stream modes emit the payload during Update. */
   if (written)
   {
      *written = 0;
   }
   if (!ctx || !written || !ctx->ready || ctx->final || ctx->failed ||
       (ctx->cipher->mode == EVP_CIPH_GCM_MODE && !ctx->encrypt && !ctx->haveTag))
   {
      return cipherFail(ctx);
   }
   if (ctx->cipher->mode != EVP_CIPH_GCM_MODE)
   {
      sharkssl_clear(ctx->stream.aes.block, sizeof(ctx->stream.aes.block));
      ok = 1;
   }
   else
   {
      ok = SharkSslOsslGcmStream_finish(&ctx->stream.gcm, ctx->tag, ctx->tag);
   }
   ctx->ready = 0;
   ctx->final = 1;
   ctx->haveIv = 0;
   ctx->haveTag = ok && ctx->encrypt && ctx->cipher->mode == EVP_CIPH_GCM_MODE;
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


#if SHARKSSL_OSSL_ENABLE_CMAC
struct SharkSslOsslCmacCtx
{
   SharkSslAesCmacCtx cmac;
   U8 keyLen;
   U8 keyed;
};


CMAC_CTX*
CMAC_CTX_new(void)
{
   CMAC_CTX* ctx = (CMAC_CTX*)SHARKSSL_OSSL_MALLOC(sizeof(*ctx));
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


void
CMAC_CTX_cleanup(CMAC_CTX* ctx)
{
   if (ctx)
   {
      sharkssl_clear(ctx, (U32)sizeof(*ctx));
   }
}


void
CMAC_CTX_free(CMAC_CTX* ctx)
{
   if (ctx)
   {
      CMAC_CTX_cleanup(ctx);
      SHARKSSL_OSSL_FREE(ctx);
   }
}


int
CMAC_CTX_copy(CMAC_CTX* dst, const CMAC_CTX* src)
{
   if ((!dst) || (!src) || (!src->keyed))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *dst = *src;
   return 1;
}


int
CMAC_Init(CMAC_CTX* ctx, const void* key, size_t keyLen, const EVP_CIPHER* cipher, ENGINE* engine)
{
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   if (engine || (cipher && (cipher->mode != EVP_CIPH_CBC_MODE)))
   {
      CMAC_CTX_cleanup(ctx);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   if (cipher)
   {
      CMAC_CTX_cleanup(ctx);
      ctx->keyLen = (U8)cipher->keyLength;
   }
   if ((!ctx->keyLen) || (keyLen != (size_t)(key ? ctx->keyLen : 0)))
   {
      CMAC_CTX_cleanup(ctx);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (key)
   {
      if (SharkSslAesCmacCtx_constructor(&ctx->cmac, (const U8*)key, (U8)keyLen))
      {
         CMAC_CTX_cleanup(ctx);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      ctx->keyed = 1;
   }
   else if (!cipher)
   {
      if (!ctx->keyed)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      /* Restart with the existing key schedule and a fresh zero chain. */
      memset(ctx->cmac.chain, 0, sizeof(ctx->cmac.chain));
      sharkssl_clear(ctx->cmac.pending, sizeof(ctx->cmac.pending));
      ctx->cmac.pendingLen = 0;
   }
   return 1;
}


int
CMAC_Update(CMAC_CTX* ctx, const void* data, size_t len)
{
   if ((!ctx) || (!ctx->keyed) || (len && (!data)))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   SharkSslAesCmacCtx_append(&ctx->cmac, (const U8*)data, len);
   return 1;
}


int
CMAC_Final(CMAC_CTX* ctx, unsigned char* mac, size_t* macLen)
{
   if ((!ctx) || (!ctx->keyed) || (!macLen))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *macLen = SHARKSSL_AES_BLOCK_LEN;
   if (mac)
   {
      SharkSslAesCmacCtx_finish(&ctx->cmac, mac);
   }
   return 1;
}
#endif
