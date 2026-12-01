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
 *   $Id: SharkSslOsslPkey.c 7039 2026-11-30 20:47:43Z wini $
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
 *   Native PEM keys and message signatures.
 */

#include <openssl/pem.h>
#include <openssl/rsa.h>
#include "SharkSslOsslHash.h"
#include "SharkSslOsslPemKey.h"
#include <SharkSSL.h>

#if !SHARKSSL_OSSL_HAS_PKEY || !SHARKSSL_ENABLE_PEM_API
#error This source requires the PKEY component and the native PEM API
#endif
#define HAS_RSA_SIGN (SHARKSSL_ENABLE_RSA && SHARKSSL_ENABLE_RSA_API && SHARKSSL_ENABLE_RSA_PKCS1)
#define HAS_RSA_PSS (SHARKSSL_ENABLE_RSA && SHARKSSL_ENABLE_RSA_API && SHARKSSL_ENABLE_RSASSA_PSS)
#if HAS_RSA_PSS
#include "SharkSslCert.h"
#endif
#define HAS_EC_SIGN (SHARKSSL_USE_ECC && SHARKSSL_ENABLE_ECDSA && SHARKSSL_ENABLE_ECDSA_API)
#if !HAS_RSA_SIGN && !HAS_RSA_PSS && !HAS_EC_SIGN && !SHARKSSL_ENABLE_MLDSA_CERT
#error Select a native signature API
#endif

#if SHARKSSL_ENABLE_MLDSA_CERT
static const struct MldsaAlgorithm
{
   const char* name;
   const char* shortName;
   const char* idName;
   const char* oid;
   U16 publicSize;
   U16 signatureSize;
} mldsaAlgorithms[] = {
   {"ML-DSA-44", "MLDSA44", "id-ml-dsa-44", "2.16.840.1.101.3.4.3.17", SHARKSSL_MLDSA44_PUBLIC_KEY_LEN, SHARKSSL_MLDSA44_SIGNATURE_LEN
   },
   {"ML-DSA-65", "MLDSA65", "id-ml-dsa-65", "2.16.840.1.101.3.4.3.18", SHARKSSL_MLDSA65_PUBLIC_KEY_LEN, SHARKSSL_MLDSA65_SIGNATURE_LEN
   },
   {"ML-DSA-87", "MLDSA87", "id-ml-dsa-87", "2.16.840.1.101.3.4.3.19", SHARKSSL_MLDSA87_PUBLIC_KEY_LEN, SHARKSSL_MLDSA87_SIGNATURE_LEN
   }
};
#endif

struct SharkSslOsslPkey
{
   volatile long references;
   SharkSslKey native;
   U16 nativeSize;
   U16 signatureSize;
   int type;
   U8 isPrivate;
#if SHARKSSL_ENABLE_MLDSA_CERT
   const struct MldsaAlgorithm* mldsa;
   U16 privateLen;
   U8 *publicKey, *privateKey; /* Borrowed from native for this key's lifetime. */
#endif
};

int
EVP_PKEY_up_ref(EVP_PKEY* key)
{
   if (!key)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   return SHARKSSL_OSSL_ATOMIC_ADD(&key->references, 1) > 1;
}

void
EVP_PKEY_free(EVP_PKEY* key)
{
   if (key && SHARKSSL_OSSL_ATOMIC_ADD(&key->references, -1) == 0)
   {
      if (key->native)
      {
         sharkssl_clear(key->native, key->nativeSize);
         baFree(key->native);
      }
      SHARKSSL_OSSL_FREE(key);
   }
}

int
EVP_PKEY_get_size(const EVP_PKEY* key)
{
   return key ? key->signatureSize : 0;
}

int
EVP_PKEY_get_id(const EVP_PKEY* key)
{
   return key ? key->type : 0;
}

int
EVP_PKEY_get_base_id(const EVP_PKEY* key)
{
   return key && key->type > 0 ? key->type : NID_undef;
}

int
EVP_PKEY_get_bits(const EVP_PKEY* key)
{
   U8 *value, top;
   U16 width;
   int bits;
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (key && key->mldsa)
      return key->mldsa->publicSize * 8;
#endif
   if (!key || !SharkSslKey_vectSize_keyInfo(key->native, NULL, NULL, &value, &width, NULL, NULL))
   {
      return 0;
   }
   if (key->type == EVP_PKEY_EC)
   {
      /* P-521 is the only supported named curve with a partial octet. */
      return width == 66 ? 521 : width * 8;
   }
   while (width && !*value)
   {
      ++value;
      --width;
   }
   if (!width)
   {
      return 0;
   }
   bits = (width - 1) * 8;
   for (top = *value; top; top >>= 1)
   {
      ++bits;
   }
   return bits;
}

const char*
EVP_PKEY_get0_type_name(const EVP_PKEY* key)
{
   if (!key)
   {
      return NULL;
   }
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (key->mldsa)
      return key->mldsa->name;
#endif
   return key->type == EVP_PKEY_RSA ? "RSA" : "EC";
}

int
EVP_PKEY_is_a(const EVP_PKEY* key, const char* name)
{
   if (!key || !name)
   {
      return 0;
   }
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (key->mldsa)
   {
      return SharkSslOsslHash_name(name, key->mldsa->name) ||
             SharkSslOsslHash_name(name, key->mldsa->shortName) ||
             SharkSslOsslHash_name(name, key->mldsa->idName) || !strcmp(name, key->mldsa->oid);
   }
#endif
   if (key->type == EVP_PKEY_RSA)
   {
      return SharkSslOsslHash_name(name, "RSA") || SharkSslOsslHash_name(name, "rsaEncryption") ||
             !strcmp(name, "1.2.840.113549.1.1.1") || !strcmp(name, "2.5.8.1.1");
   }
   return SharkSslOsslHash_name(name, "EC") || SharkSslOsslHash_name(name, "id-ecPublicKey") ||
          !strcmp(name, "1.2.840.10045.2.1");
}

int
EVP_PKEY_get_default_digest_nid(EVP_PKEY* key, int* nid)
{
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (key && key->mldsa && nid)
   {
      return 0; /* OpenSSL 3.5 has no digest NID for pure ML-DSA. */
   }
#endif
   if (!key || !nid || !EVP_sha256())
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   *nid = NID_sha256;
   return 1;
}

/* The native PEM API takes a NUL-terminated string. Find one complete
   envelope in the unread memory BIO without consuming a following key. */
static int
pemFrame(const char* input, size_t available, int privateKey,
         size_t* start, size_t* end)
{
   static const char* const labels[] = {"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PUBLIC KEY"};
   size_t pos = 0, labelSize = 0;
   const char* label = NULL;
   while (pos < available)
   {
      const char* line = input + pos;
      const char* newline = (const char*)memchr(line, '\n', available - pos);
      size_t length = newline ? (size_t)(newline - line) : available - pos;
      size_t next = pos + length + (newline != NULL);
      if (length && line[length - 1] == '\r')
      {
         --length;
      }
      if (memchr(line, 0, length))
      {
         return 0;
      }
      if (label)
      {
         if (length == labelSize + 14 && !memcmp(line, "-----END ", 9) &&
             !memcmp(line + 9, label, labelSize) && !memcmp(line + 9 + labelSize, "-----", 5))
         {
            *end = next;
            return 1;
         }
         /* Legacy encrypted PEM carries colon-delimited headers. */
         if (memchr(line, ':', length) || (length >= 5 && !memcmp(line, "-----", 5)))
         {
            return 0;
         }
      }
      else if (length >= 16 && !memcmp(line, "-----BEGIN ", 11))
      {
         unsigned i;
         for (i = privateKey ? 0 : 4; i < (privateKey ? 4U : 5U); ++i)
         {
            labelSize = strlen(labels[i]);
            if (length == labelSize + 16 && !memcmp(line + 11, labels[i], labelSize) &&
                !memcmp(line + 11 + labelSize, "-----", 5))
            {
               label = labels[i];
               *start = pos;
               break;
            }
         }
      }
      pos = next;
   }
   return 0;
}

static EVP_PKEY*
readKey(BIO* bio, EVP_PKEY** out, int privateKey, pem_password_cb* cb, void* arg)
{
   SharkSslCert native = NULL;
   EVP_PKEY* key;
   char* data = NULL;
   char* pem;
   char discard[128];
   size_t start = 0, end = 0, remaining;
   long available;
   int result;
   U16 width = 0;
   U8 type = 0;
   if (!bio || BIO_method_type(bio) != BIO_TYPE_MEM)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
      return NULL;
   }
   available = BIO_get_mem_data(bio, &data);
   if (available <= 0 || !data ||
       !pemFrame(data, (size_t)available > 65536U ? 65536U : (size_t)available,
                 privateKey, &start, &end))
   {
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   key = (EVP_PKEY*)SHARKSSL_OSSL_MALLOC(sizeof(*key));
   pem = (char*)SHARKSSL_OSSL_MALLOC(end - start + 1);
   if (!key || !pem)
   {
      SHARKSSL_OSSL_FREE(key);
      SHARKSSL_OSSL_FREE(pem);
      ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memcpy(pem, data + start, end - start);
   pem[end - start] = 0;
   result = SharkSslOsslPem_readKey(pem, cb, arg, &native);
   SharkSslOsslHash_clear(pem, end - start);
   SHARKSSL_OSSL_FREE(pem);
   memset(key, 0, sizeof(*key));
   key->references = 1;
   key->native = (SharkSslKey)native;
   if (native && result >= 0)
   {
      key->nativeSize = SharkSslKey_vectSize_keyInfo(key->native, &type, &key->isPrivate,
                                                    NULL, &width, NULL, NULL);
   }
   if (key->nativeSize && width && privateKey == key->isPrivate &&
       result == (privateKey ? SHARKSSL_PEM_OK : SHARKSSL_PEM_OK_PUBLIC))
   {
#if HAS_RSA_SIGN || HAS_RSA_PSS
      if (type == SHARKSSL_KEYTYPE_RSA)
      {
         key->type = EVP_PKEY_RSA;
         key->signatureSize = width;
      }
#endif
#if SHARKSSL_ENABLE_MLDSA_CERT
      if (type == SHARKSSL_KEYTYPE_MLDSA)
      {
         size_t i;
         for (i = 0; i < sizeof(mldsaAlgorithms)/sizeof(mldsaAlgorithms[0]); ++i)
         {
            if (width == mldsaAlgorithms[i].publicSize)
            {
               key->mldsa = &mldsaAlgorithms[i];
               key->type = -1; /* Provider-only key in OpenSSL 3.5. */
               key->signatureSize = key->mldsa->signatureSize;
               SharkSslKey_vectSize_keyInfo(key->native, NULL, NULL, &key->publicKey, NULL, &key->privateKey, &key->privateLen);
               break;
            }
         }
      }
#endif
#if HAS_EC_SIGN
      if (type == SHARKSSL_KEYTYPE_EC && width <= 66)
      {
         /* Two positive DER INTEGERs including optional leading zeros,
            enclosed in a SEQUENCE with a one- or two-byte length. */
         unsigned content = 2U * (width + 3U);
         key->type = EVP_PKEY_EC;
         key->signatureSize = (U16)(content + (content < 128 ? 2 : 3));
      }
#endif
   }
   if (!key->type)
   {
      EVP_PKEY_free(key);
      ERR_raise(ERR_LIB_PEM, result == SHARKSSL_PEM_ALLOCATION_ERROR ? ERR_R_MALLOC_FAILURE : ERR_R_UNSUPPORTED);
      return NULL;
   }
   remaining = end;
   while (remaining)
   {
      int part = remaining > sizeof(discard) ? (int)sizeof(discard) : (int)remaining;
      if (BIO_read(bio, discard, part) != part)
      {
         SharkSslOsslHash_clear(discard, sizeof(discard));
         EVP_PKEY_free(key);
         ERR_raise(ERR_LIB_PEM, ERR_R_INTERNAL_ERROR);
         return NULL;
      }
      remaining -= (size_t)part;
   }
   SharkSslOsslHash_clear(discard, sizeof(discard));
   if (out)
   {
      EVP_PKEY_free(*out);
      *out = key;
   }
   return key;
}

EVP_PKEY*
PEM_read_bio_PrivateKey(BIO* bio, EVP_PKEY** out, pem_password_cb* cb, void* arg)
{
   return readKey(bio, out, 1, cb, arg);
}

#if SHARKSSL_OSSL_ENABLE_FILE_BIO
/* File streams may be nonseekable. Buffer at most the same 64 KiB window
   as the memory reader, stopping exactly after one public-key envelope. */
static EVP_PKEY* readFilePublicKey(BIO* file, EVP_PKEY** out)
{
   static const char begin[] = "-----BEGIN PUBLIC KEY-----";
   static const char end[] = "-----END PUBLIC KEY-----";
   BIO* memory = BIO_new(BIO_s_mem());
   EVP_PKEY* key = NULL;
   size_t used = 0, line = 0;
   int inside = 0;
   if (!memory)
   {
      return NULL;
   }
   for (;;)
   {
      char ch;
      char* data;
      size_t length;
      int n = BIO_read(file, &ch, 1);
      if (n < 0)
      {
         break;
      }
      if (n)
      {
         if (used == 65536U || !ch)
         {
            ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
            break;
         }
         if (BIO_write(memory, &ch, 1) != 1)
         {
            break;
         }
         ++used;
         if (ch != '\n')
         {
            continue;
         }
      }
      length = used - line - (n != 0);
      if (BIO_get_mem_data(memory, &data) > 0)
      {
         if (length && data[line + length - 1] == '\r')
         {
            --length;
         }
         if (!inside && length == sizeof(begin) - 1 && !memcmp(data + line, begin, length))
         {
            inside = 1;
         }
         else if (inside && length == sizeof(end) - 1 && !memcmp(data + line, end, length))
         {
            key = readKey(memory, out, 0, NULL, NULL);
            break;
         }
      }
      if (!n)
      {
         ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         break;
      }
      line = used;
   }
   BIO_free(memory);
   return key;
}
#endif

EVP_PKEY*
PEM_read_bio_PUBKEY(BIO* bio, EVP_PKEY** out, pem_password_cb* cb, void* arg)
{
   (void)cb;
   (void)arg;
#if SHARKSSL_OSSL_ENABLE_FILE_BIO
   if (bio && BIO_method_type(bio) == BIO_TYPE_FILE)
   {
      return readFilePublicKey(bio, out);
   }
#endif
   return readKey(bio, out, 0, NULL, NULL);
}

static void
defaultRsaControls(EVP_PKEY_CTX* ctx)
{
   ctx->padding = RSA_PKCS1_PADDING;
   ctx->saltLen = RSA_PSS_SALTLEN_AUTO;
   ctx->mgf = NULL;
}

EVP_PKEY_CTX*
EVP_PKEY_CTX_new(EVP_PKEY* key, ENGINE* engine)
{
   EVP_PKEY_CTX* ctx;
   if (!key || engine)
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
   EVP_PKEY_up_ref(key);
   ctx->key = key;
   ctx->owned = 1;
   ctx->signing = -1;
   return ctx;
}

EVP_PKEY_CTX*
EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX* library, EVP_PKEY* key, const char* properties)
{
   if (library || (properties && *properties))
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return NULL;
   }
   return EVP_PKEY_CTX_new(key, NULL);
}

EVP_PKEY*
EVP_PKEY_CTX_get0_pkey(EVP_PKEY_CTX* ctx)
{
   return ctx ? ctx->key : NULL;
}

EVP_PKEY_CTX*
EVP_MD_CTX_get_pkey_ctx(const EVP_MD_CTX* ctx)
{
   return ctx && ctx->operation.key ? (EVP_PKEY_CTX*)&ctx->operation : NULL;
}

static int
canSign(const EVP_PKEY* key)
{
   return key && key->isPrivate && !(SHARKSSL_ECDSA_ONLY_VERIFY && key->type == EVP_PKEY_EC);
}

static int
initPrehashed(EVP_PKEY_CTX* ctx, int signing)
{
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (ctx && ctx->key && ctx->key->mldsa)
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
#endif
   if (!ctx || !ctx->owned || !ctx->key || (signing && !canSign(ctx->key)))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   ctx->signing = signing;
   ctx->md = NULL;
   defaultRsaControls(ctx);
   return 1;
}

int
EVP_PKEY_sign_init(EVP_PKEY_CTX* ctx)
{
   return initPrehashed(ctx, 1);
}

int
EVP_PKEY_verify_init(EVP_PKEY_CTX* ctx)
{
   return initPrehashed(ctx, 0);
}

int
EVP_PKEY_CTX_set_signature_md(EVP_PKEY_CTX* ctx, const EVP_MD* md)
{
   const EVP_MD* canonical = EVP_get_digestbynid(EVP_MD_get_type(md));
   if (!ctx || !ctx->key || ctx->signing < 0 || !canonical ||
       (!ctx->owned && ctx->md != canonical))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   ctx->md = canonical;
   return 1;
}

int
EVP_PKEY_CTX_get_signature_md(EVP_PKEY_CTX* ctx, const EVP_MD** md)
{
   if (!ctx || !ctx->key || ctx->signing < 0 || !ctx->md || !md)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *md = ctx->md;
   return 1;
}

static int
digestKeyInit(EVP_MD_CTX* ctx, EVP_PKEY_CTX** out, const EVP_MD* md,
              ENGINE* engine, EVP_PKEY* key, int signing)
{
   int reuse = key == NULL;
   if (out)
   {
      *out = NULL;
   }
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   if (!key)
   {
      key = ctx->operation.key;
   }
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (key && key->mldsa)
   {
      if (engine || md || (signing && !canSign(key)))
      {
         EVP_MD_CTX_reset(ctx);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      }
      EVP_PKEY_up_ref(key);
      EVP_MD_CTX_reset(ctx);
      ctx->operation.key = key;
      ctx->operation.signing = signing;
      if (out)
         *out = &ctx->operation;
      return 1;
   }
#endif
   if (!md)
   {
      md = ctx->operation.key && key == ctx->operation.key ? ctx->md : EVP_sha256();
   }
   if (engine || !key || !md || (signing && !canSign(key)) ||
       (key->type == EVP_PKEY_RSA && key->signatureSize < EVP_MD_get_size(md) + 30))
   {
      EVP_MD_CTX_reset(ctx);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   /* Digest initialization releases the previous operation. The caller can
      reuse that same key, including one held only by this context. */
   EVP_PKEY_up_ref(key);
   if (!EVP_DigestInit_ex(ctx, md, NULL))
   {
      EVP_PKEY_free(key);
      return 0;
   }
   ctx->operation.key = key;
   ctx->operation.signing = signing;
   ctx->operation.md = EVP_get_digestbynid(EVP_MD_get_type(md));
   if (!reuse)
   {
      defaultRsaControls(&ctx->operation);
   }
   if (out)
   {
      *out = &ctx->operation;
   }
   return 1;
}

static int
isRsa(const EVP_PKEY_CTX* ctx)
{
   return ctx && ctx->key && ctx->signing >= 0 && ctx->key->type == EVP_PKEY_RSA;
}

static int
isPss(const EVP_PKEY_CTX* ctx)
{
   return isRsa(ctx) && ctx->padding == RSA_PKCS1_PSS_PADDING;
}

int
EVP_PKEY_CTX_set_rsa_padding(EVP_PKEY_CTX* ctx, int padding)
{
   if (!isRsa(ctx) || (!(HAS_RSA_SIGN && padding == RSA_PKCS1_PADDING) &&
                       !(HAS_RSA_PSS && padding == RSA_PKCS1_PSS_PADDING)))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   ctx->padding = padding;
   return 1;
}

int
EVP_PKEY_CTX_get_rsa_padding(EVP_PKEY_CTX* ctx, int* padding)
{
   if (!isRsa(ctx) || !padding)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *padding = ctx->padding;
   return 1;
}

int
EVP_PKEY_CTX_set_rsa_pss_saltlen(EVP_PKEY_CTX* ctx, int saltLen)
{
   if (!isPss(ctx) || saltLen < RSA_PSS_SALTLEN_AUTO_DIGEST_MAX)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->saltLen = saltLen;
   return 1;
}

int
EVP_PKEY_CTX_get_rsa_pss_saltlen(EVP_PKEY_CTX* ctx, int* saltLen)
{
   if (!isPss(ctx) || !saltLen)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *saltLen = ctx->saltLen;
   return 1;
}

int
EVP_PKEY_CTX_set_rsa_mgf1_md(EVP_PKEY_CTX* ctx, const EVP_MD* md)
{
   const EVP_MD* canonical = EVP_get_digestbynid(EVP_MD_get_type(md));
   if (!isPss(ctx) || !canonical)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   ctx->mgf = canonical;
   return 1;
}

int
EVP_PKEY_CTX_get_rsa_mgf1_md(EVP_PKEY_CTX* ctx, const EVP_MD** md)
{
   if (!isPss(ctx) || !md)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   *md = ctx->mgf ? ctx->mgf : ctx->md;
   return *md ? 1 : SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
}

int
EVP_DigestSignInit(EVP_MD_CTX* ctx, EVP_PKEY_CTX** out, const EVP_MD* md,
                   ENGINE* engine, EVP_PKEY* key)
{
   return digestKeyInit(ctx, out, md, engine, key, 1);
}

int
EVP_DigestVerifyInit(EVP_MD_CTX* ctx, EVP_PKEY_CTX** out, const EVP_MD* md,
                     ENGINE* engine, EVP_PKEY* key)
{
   return digestKeyInit(ctx, out, md, engine, key, 0);
}

int
EVP_DigestSignUpdate(EVP_MD_CTX* ctx, const void* data, size_t size)
{
   if (!ctx || !ctx->operation.key || !ctx->operation.signing)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return EVP_DigestUpdate(ctx, data, size);
}

int
EVP_DigestVerifyUpdate(EVP_MD_CTX* ctx, const void* data, size_t size)
{
   if (!ctx || !ctx->operation.key || ctx->operation.signing)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return EVP_DigestUpdate(ctx, data, size);
}

static int
snapshotDigest(const EVP_MD_CTX* ctx, const U8* data, size_t size, U8* digest)
{
   SharkSslOsslHash snapshot = ctx->hash;
   if (!SharkSslOsslHash_update(&snapshot, data, size))
   {
      SharkSslOsslHash_clear(&snapshot, sizeof(snapshot));
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return SharkSslOsslHash_final(&snapshot, digest);
}

#if HAS_RSA_PSS
static int
rsaPss(EVP_PKEY_CTX* ctx, U8* sig, U16 size, const U8* digest)
{
   SharkSslCertKey key;
   SharkSslSignParam param;
   U8 mgf = (U8)(ctx->mgf ? ctx->mgf->id : ctx->md->id);
   if (!SharkSslCertKey_setFromSharkSslCert(&key, ctx->key->native))
   {
      return -1;
   }
   param.pCertKey = &key;
   param.signature.signatureAlgo = SHARKSSL_SIGNATUREALGORITHM_RSA_PSS;
   param.signature.hashAlgo = (U8)ctx->md->id;
   memcpy(param.signature.hash, digest, SharkSslOsslHash_size(ctx->md->id));
   param.signature.signature = sig;
   param.signature.signLen = size;
   if (ctx->signing)
   {
      return SharkSslSignParam_signPSS(&param, mgf, ctx->saltLen);
   }
   return SharkSslSignParam_verifyPSS(&param, mgf, ctx->saltLen);
}
#endif

int
EVP_PKEY_sign(EVP_PKEY_CTX* ctx, unsigned char* sig, size_t* size,
               const unsigned char* digest, size_t len)
{
   EVP_PKEY* key;
   U16 actual;
   int result = -1;
   if (!ctx || !ctx->key || ctx->signing != 1 || !size)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   key = ctx->key;
   actual = key->signatureSize;
   if (!sig)
   {
      *size = actual;
      return 1;
   }
   if (*size < actual)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!ctx->md || !digest || len != SharkSslOsslHash_size(ctx->md->id) ||
       (key->type == EVP_PKEY_RSA && ctx->padding == RSA_PKCS1_PADDING && actual < len + 30))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#if HAS_RSA_PSS
   if (isPss(ctx))
   {
      result = rsaPss(ctx, sig, actual, digest);
   }
#endif
#if HAS_RSA_SIGN
   if (key->type == EVP_PKEY_RSA && ctx->padding == RSA_PKCS1_PADDING)
   {
      result = sharkssl_RSA_PKCS1V1_5_sign_hash(key->native, sig, &actual, digest, (U8)ctx->md->id);
   }
#endif
#if HAS_EC_SIGN && !SHARKSSL_ECDSA_ONLY_VERIFY
   if (key->type == EVP_PKEY_EC)
   {
      result = sharkssl_ECDSA_sign_hash(key->native, sig, &actual, digest, (U8)ctx->md->id);
   }
#endif
   if (result != 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_INTERNAL_ERROR);
   }
   *size = actual;
   return 1;
}

int
EVP_DigestSign(EVP_MD_CTX* ctx, unsigned char* sig, size_t* size,
               const unsigned char* data, size_t len)
{
   U8 digest[EVP_MAX_MD_SIZE];
   int result;
#if SHARKSSL_ENABLE_MLDSA_SIGN
   EVP_PKEY* key = ctx ? ctx->operation.key : NULL;
   if (key && key->mldsa && ctx->operation.signing && size)
   {
      if (sig)
      {
         if (*size < key->signatureSize || (!data && len))
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         }
         result = sharkssl_mldsa_sign_private(sig, *size, key->privateKey, key->privateLen, key->publicKey,
                                             key->mldsa->publicSize, data, len, NULL, 0);
         if (result)
         {
            return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, result == SHARKSSL_MLDSA_NO_MEMORY ?
                                      ERR_R_MALLOC_FAILURE : ERR_R_INTERNAL_ERROR);
         }
      }
      *size = key->signatureSize;
      return 1;
   }
#endif
   if (!ctx || !ctx->operation.key || !ctx->operation.signing || !ctx->hash.id || !size)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!sig)
   {
      *size = ctx->operation.key->signatureSize;
      return 1;
   }
   if (!snapshotDigest(ctx, data, len, digest))
   {
      return 0;
   }
   result = EVP_PKEY_sign(&ctx->operation, sig, size, digest, SharkSslOsslHash_size(ctx->hash.id));
   SharkSslOsslHash_clear(digest, sizeof(digest));
   return result;
}

int
EVP_DigestSignFinal(EVP_MD_CTX* ctx, unsigned char* sig, size_t* size)
{
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (ctx && ctx->operation.key && ctx->operation.key->mldsa)
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
#endif
   return EVP_DigestSign(ctx, sig, size, NULL, 0);
}

#if HAS_EC_SIGN
/* EVP accepts DER-encoded ECDSA signatures. The native ASN.1 reader also
   supports BER. Enforce the DER envelope here, independently of its build
   settings, then let the native verifier check both scalar values. */
static int
isEcdsaDer(const U8* sig, size_t size)
{
   size_t pos = 2;
   unsigned i;
   if (size < 8 || sig[0] != 0x30)
   {
      return 0;
   }
   if (sig[1] == 0x81)
   {
      if (sig[2] < 128 || sig[2] != size - 3)
      {
         return 0;
      }
      ++pos;
   }
   else if (sig[1] >= 128 || sig[1] != size - 2)
   {
      return 0;
   }
   for (i = 0; i < 2; ++i)
   {
      size_t count;
      if (size - pos < 3 || sig[pos++] != 0x02)
      {
         return 0;
      }
      count = sig[pos++];
      if (!count || count >= 128 || count > size - pos || (sig[pos] & 0x80) ||
          (!sig[pos] && (count == 1 || !(sig[pos + 1] & 0x80))))
      {
         return 0;
      }
      pos += count;
   }
   return pos == size;
}
#endif

int
EVP_PKEY_verify(EVP_PKEY_CTX* ctx, const unsigned char* sig, size_t size,
                 const unsigned char* digest, size_t len)
{
   EVP_PKEY* key;
   U8* copy;
   int result = -1;
   if (!ctx || !ctx->key || ctx->signing != 0 || !ctx->md || !sig || !digest ||
       len != SharkSslOsslHash_size(ctx->md->id))
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   key = ctx->key;
   if (!size || size > key->signatureSize || (key->type == EVP_PKEY_RSA && size != key->signatureSize))
   {
      return 0;
   }
#if HAS_EC_SIGN
   if (key->type == EVP_PKEY_EC && !isEcdsaDer(sig, size))
   {
      return 0;
   }
#endif
   /* Native RSA verification decrypts the signature in place. Keep caller
      storage const for both algorithms and bound the allocation by the key. */
   copy = (U8*)SHARKSSL_OSSL_MALLOC(size);
   if (!copy)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
      return -1;
   }
   memcpy(copy, sig, size);
#if HAS_RSA_PSS
   if (isPss(ctx))
   {
      result = rsaPss(ctx, copy, (U16)size, digest);
   }
#endif
#if HAS_RSA_SIGN
   if (key->type == EVP_PKEY_RSA && ctx->padding == RSA_PKCS1_PADDING)
   {
      result = sharkssl_RSA_PKCS1V1_5_verify_hash(key->native, copy, (U16)size, digest, (U8)ctx->md->id);
   }
#endif
#if HAS_EC_SIGN
   if (key->type == EVP_PKEY_EC)
   {
      result = sharkssl_ECDSA_verify_hash(key->native, copy, (U16)size, digest, (U8)ctx->md->id);
   }
#endif
   SHARKSSL_OSSL_FREE(copy);
   return result == 0;
}

int
EVP_DigestVerify(EVP_MD_CTX* ctx, const unsigned char* sig, size_t size,
                 const unsigned char* data, size_t len)
{
   U8 digest[EVP_MAX_MD_SIZE];
   int result;
#if SHARKSSL_ENABLE_MLDSA_CERT
   EVP_PKEY* key = ctx ? ctx->operation.key : NULL;
   if (key && key->mldsa && !ctx->operation.signing && sig && (data || !len))
   {
      result = sharkssl_mldsa_verify(key->publicKey, key->mldsa->publicSize, sig, size, data, len, NULL, 0);
      if (result == SHARKSSL_MLDSA_NO_MEMORY)
      {
         ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
         return -1;
      }
      return result == 0;
   }
#endif
   if (!ctx || !ctx->operation.key || ctx->operation.signing || !ctx->hash.id || !sig)
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   if (!snapshotDigest(ctx, data, len, digest))
   {
      return -1;
   }
   result = EVP_PKEY_verify(&ctx->operation, sig, size, digest, SharkSslOsslHash_size(ctx->hash.id));
   SharkSslOsslHash_clear(digest, sizeof(digest));
   return result;
}

int
EVP_DigestVerifyFinal(EVP_MD_CTX* ctx, const unsigned char* sig, size_t size)
{
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (ctx && ctx->operation.key && ctx->operation.key->mldsa)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return -1;
   }
#endif
   return EVP_DigestVerify(ctx, sig, size, NULL, 0);
}

/* Classic EVP chooses the key at Final. Borrow it for this call and hash a
   snapshot so that a caller can sign another prefix of the same message. */
static int
classicDigest(EVP_MD_CTX* ctx, EVP_PKEY* key, int signing, OSSL_LIB_CTX* library,
              const char* properties, EVP_PKEY_CTX* op, U8* digest)
{
   if (!ctx || !ctx->hash.id || !key || (signing && !canSign(key)) ||
       library || (properties && *properties))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   op->key = key;
   op->signing = signing;
   op->md = ctx->md;
   defaultRsaControls(op);
   return snapshotDigest(ctx, NULL, 0, digest);
}

int
EVP_SignFinal_ex(EVP_MD_CTX* ctx, unsigned char* sig, unsigned int* size, EVP_PKEY* key,
                 OSSL_LIB_CTX* library, const char* properties)
{
   EVP_PKEY_CTX op = {0};
   U8 digest[EVP_MAX_MD_SIZE];
   size_t actual;
   int result;
   if (!size)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
   }
   *size = 0;
   if (!classicDigest(ctx, key, 1, library, properties, &op, digest))
   {
      return 0;
   }
   /* Classic EVP requires EVP_PKEY_size(key) writable bytes. The length
      argument is output only, unlike the capacity passed to EVP_PKEY_sign. */
   actual = key->signatureSize;
   result = EVP_PKEY_sign(&op, sig, &actual, digest, SharkSslOsslHash_size(ctx->hash.id));
   SharkSslOsslHash_clear(digest, sizeof(digest));
   if (result == 1)
   {
      *size = (unsigned int)actual;
   }
   return result;
}

int
EVP_SignFinal(EVP_MD_CTX* ctx, unsigned char* sig, unsigned int* size, EVP_PKEY* key)
{
   return EVP_SignFinal_ex(ctx, sig, size, key, NULL, NULL);
}

int
EVP_VerifyFinal_ex(EVP_MD_CTX* ctx, const unsigned char* sig, unsigned int size,
                   EVP_PKEY* key, OSSL_LIB_CTX* library, const char* properties)
{
   EVP_PKEY_CTX op = {0};
   U8 digest[EVP_MAX_MD_SIZE];
   int result;
   if (!classicDigest(ctx, key, 0, library, properties, &op, digest))
   {
      return -1;
   }
   result = EVP_PKEY_verify(&op, sig, size, digest, SharkSslOsslHash_size(ctx->hash.id));
   SharkSslOsslHash_clear(digest, sizeof(digest));
   return result;
}

int
EVP_VerifyFinal(EVP_MD_CTX* ctx, const unsigned char* sig, unsigned int size, EVP_PKEY* key)
{
   return EVP_VerifyFinal_ex(ctx, sig, size, key, NULL, NULL);
}
