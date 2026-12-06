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
 *   $Id: SharkSslOsslPkey.c 7111 2026-12-06 22:04:33Z wini $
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

#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#include "SharkSslOsslSshRsa.h"
#include <SharkSslASN1.h>
#include "SharkSslCert.h"
#endif

struct SharkSslOsslPkey
{
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
   RSA* rsa;
   unsigned long rsaRevision;
#endif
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

#if SHARKSSL_OSSL_ENABLE_X25519
#if !SHARKSSL_USE_ECC || !SHARKSSL_ECC_USE_CURVE25519 || !SHARKSSL_ENABLE_X25519_API
#error The X25519 adapter requires the native X25519 API
#endif
typedef struct
{
   EVP_PKEY base;
   U8 scalar[SHARKSSL_X25519_KEY_LEN]; /* Native private-key byte order. */
   U8 publicKey[SHARKSSL_X25519_KEY_LEN];
} X25519Key;


static X25519Key* newX25519Key(void)
{
   X25519Key* key = (X25519Key*)SHARKSSL_OSSL_MALLOC(sizeof(*key));
   if (!key)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
   memset(key, 0, sizeof(*key));
   key->base.references = 1;
   key->base.type = EVP_PKEY_X25519;
   key->base.signatureSize = SHARKSSL_X25519_KEY_LEN; /* EVP_PKEY_size */
   return key;
}


static EVP_PKEY* importX25519(int type, ENGINE* engine, const U8* raw, size_t size, int privateKey)
{
   static const U8 basepoint[SHARKSSL_X25519_KEY_LEN] = {9};
   X25519Key* key;
   if (type != EVP_PKEY_X25519 || engine || !raw || size != SHARKSSL_X25519_KEY_LEN)
   {
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   key = newX25519Key();
   if (!key)
   {
      return NULL;
   }
   if (privateKey)
   {
      /* RFC 7748 decodeScalar25519, converting directly to native order. */
      for (size_t i = 0; i < size; i++)
      {
         key->scalar[size - 1 - i] = raw[i];
      }
      key->scalar[0] = (key->scalar[0] & 0x7f) | 0x40;
      key->scalar[size - 1] &= 0xf8;
      if (sharkssl_X25519_sharedSecret(key->scalar, basepoint, key->publicKey))
      {
         EVP_PKEY_free(&key->base);
         ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
         return NULL;
      }
      key->base.isPrivate = 1;
   }
   else
   {
      memcpy(key->publicKey, raw, size);
   }
   return &key->base;
}


EVP_PKEY* EVP_PKEY_new_raw_private_key(int type, ENGINE* engine, const U8* raw, size_t size)
{
   return importX25519(type, engine, raw, size, 1);
}


EVP_PKEY* EVP_PKEY_new_raw_public_key(int type, ENGINE* engine, const U8* raw, size_t size)
{
   return importX25519(type, engine, raw, size, 0);
}


int EVP_PKEY_get_raw_public_key(const EVP_PKEY* key, U8* out, size_t* size)
{
   if (!key || key->type != EVP_PKEY_X25519 || !size || (out && *size < SHARKSSL_X25519_KEY_LEN))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (out)
   {
      memcpy(out, ((const X25519Key*)key)->publicKey, SHARKSSL_X25519_KEY_LEN);
   }
   *size = SHARKSSL_X25519_KEY_LEN;
   return 1;
}


int EVP_PKEY_keygen_init(EVP_PKEY_CTX* ctx)
{
   if (!ctx || !ctx->x25519 || !ctx->owned || ctx->key)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   ctx->x25519 = X25519_KEYGEN;
   return 1;
}


int EVP_PKEY_keygen(EVP_PKEY_CTX* ctx, EVP_PKEY** out)
{
   X25519Key* key;
   if (!ctx || ctx->x25519 != X25519_KEYGEN || !out)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   key = newX25519Key();
   if (!key)
   {
      return 0;
   }
   if (sharkssl_X25519_createKeyPair(key->scalar, key->publicKey))
   {
      EVP_PKEY_free(&key->base);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_RNG_FAILURE);
   }
   key->base.isPrivate = 1;
   EVP_PKEY_free(*out);
   *out = &key->base;
   return 1;
}


int EVP_PKEY_derive_set_peer(EVP_PKEY_CTX* ctx, EVP_PKEY* peer)
{
   if (!ctx || ctx->x25519 != X25519_DERIVE || !peer || peer->type != EVP_PKEY_X25519)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   EVP_PKEY_up_ref(peer);
   EVP_PKEY_free(ctx->peer);
   ctx->peer = peer;
   return 1;
}


int SharkSslOsslX25519_derive(EVP_PKEY_CTX* ctx, U8* out, size_t* size)
{
   U8 secret[SHARKSSL_X25519_KEY_LEN];
   if (ctx->x25519 != X25519_DERIVE || !ctx->key || !ctx->key->isPrivate ||
       !ctx->peer || !size || (out && *size < sizeof(secret)))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (out)
   {
      int rc = sharkssl_X25519_sharedSecret(((X25519Key*)ctx->key)->scalar,
                                            ((X25519Key*)ctx->peer)->publicKey, secret);
      if (!rc)
      {
         memcpy(out, secret, sizeof(secret));
      }
      sharkssl_clear(secret, sizeof(secret));
      if (rc)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
   }
   *size = sizeof(secret);
   return 1;
}
#endif


#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_COMPAT11
SharkSslCert SharkSslOssl_privateKey(const EVP_PKEY* key)
{
   return key && key->isPrivate ? (SharkSslCert)key->native : NULL;
}
#endif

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
      #if SHARKSSL_OSSL_ENABLE_X25519
      if (key->type == EVP_PKEY_X25519)
      {
         sharkssl_clear(((X25519Key*)key)->scalar, SHARKSSL_X25519_KEY_LEN);
      }
      #endif
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
      RSA_free(key->rsa);
#endif
      if (key->native)
      {
         sharkssl_clear(key->native, key->nativeSize);
         baFree(key->native);
      }
      SHARKSSL_OSSL_FREE(key);
   }
}

#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#if SHARKSSL_USE_ECC
static const U8* curveOid(U16 id, int* length)
{
   static const struct { U16 id; const U8* oid; int length; } curves[] = {
   #if SHARKSSL_ECC_USE_SECP256R1
      {SHARKSSL_EC_CURVE_ID_SECP256R1, sharkssl_oid_prime256v1, sizeof(sharkssl_oid_prime256v1)},
   #endif
   #if SHARKSSL_ECC_USE_SECP384R1
      {SHARKSSL_EC_CURVE_ID_SECP384R1, sharkssl_oid_secp384r1, sizeof(sharkssl_oid_secp384r1)},
   #endif
   #if SHARKSSL_ECC_USE_SECP521R1
      {SHARKSSL_EC_CURVE_ID_SECP521R1, sharkssl_oid_secp521r1, sizeof(sharkssl_oid_secp521r1)},
   #endif
   #if SHARKSSL_ECC_USE_BRAINPOOLP256R1
      {SHARKSSL_EC_CURVE_ID_BRAINPOOLP256R1, sharkssl_oid_brainpoolP256r1, sizeof(sharkssl_oid_brainpoolP256r1)},
   #endif
   #if SHARKSSL_ECC_USE_BRAINPOOLP384R1
      {SHARKSSL_EC_CURVE_ID_BRAINPOOLP384R1, sharkssl_oid_brainpoolP384r1, sizeof(sharkssl_oid_brainpoolP384r1)},
   #endif
   #if SHARKSSL_ECC_USE_BRAINPOOLP512R1
      {SHARKSSL_EC_CURVE_ID_BRAINPOOLP512R1, sharkssl_oid_brainpoolP512r1, sizeof(sharkssl_oid_brainpoolP512r1)},
   #endif
      {0, NULL, 0}
   };
   for (size_t i = 0; curves[i].oid; ++i)
   {
      if (curves[i].id == id)
      {
         *length = curves[i].length;
         return curves[i].oid;
      }
   }
   return NULL;
}
#endif

/* PKCS#1 and SEC1 encode the public components only, even for private keys.
   SubjectPublicKeyInfo adds the algorithm and a zero-unused-bits BIT STRING. */
static int encodePublicKey(const EVP_PKEY* key, unsigned char** out, int spki)
{
   static const U8 zero = 0, point = 4, derNull[] = {5, 0};
#if SHARKSSL_OSSL_ENABLE_X25519
   static const U8 x25519Oid[] = {0x2b, 0x65, 0x6e};
#endif
   const U8 *oid = NULL, *curve = NULL;
   int oidLen = 0, curveLen = 0;
   U8 *first = NULL, *second = NULL;
   U16 firstLen = 0, secondLen = 0;
   if (!key)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_PASSED_NULL_PARAMETER);
      return -1;
   }
#if SHARKSSL_OSSL_ENABLE_X25519
   if (key->type == EVP_PKEY_X25519 && spki)
   {
      first = ((X25519Key*)key)->publicKey;
      firstLen = SHARKSSL_X25519_KEY_LEN;
      oid = x25519Oid;
      oidLen = sizeof(x25519Oid);
   }
   else
#endif
   if (key->native && (key->type == EVP_PKEY_RSA || key->type == EVP_PKEY_EC) &&
       SharkSslKey_vectSize_keyInfo(key->native, NULL, NULL, &first, &firstLen, &second, &secondLen))
   {
      if (key->type == EVP_PKEY_RSA)
      {
         oid = sharkssl_oid_rsaEncryption;
         oidLen = sizeof(sharkssl_oid_rsaEncryption);
      }
      else
      {
         #if SHARKSSL_USE_ECC
         oid = sharkssl_oid_ecPublicKey;
         oidLen = sizeof(sharkssl_oid_ecPublicKey);
         if (spki)
         {
            SharkSslCertKey native;
            SharkSslCertKey_setFromSharkSslCert(&native, key->native);
            curve = curveOid(SHARKSSL_MODLEN_GET_EC_OID(native.modLen), &curveLen);
            if (!curve)
            {
               oid = NULL;
            }
         }
         #endif
      }
   }
   if (!oid)
   {
      ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
      return -1;
   }
   int capacity = firstLen + secondLen + 64;
   U8* buffer = OPENSSL_malloc(capacity);
   if (!buffer)
   {
      return -1;
   }
   SharkSslASN1Create der;
   SharkSslASN1Create_constructor(&der, buffer, capacity);
   int rc;
   if (key->type == EVP_PKEY_RSA)
   {
      rc = SharkSslASN1Create_int(&der, second, secondLen) || SharkSslASN1Create_int(&der, first, firstLen) ||
           SharkSslASN1Create_length(&der, SharkSslASN1Create_getLen(&der)) || SharkSslASN1Create_sequence(&der);
   }
   else if (key->type == EVP_PKEY_EC)
   {
      rc = SharkSslASN1Create_raw(&der, second, secondLen) || SharkSslASN1Create_raw(&der, first, firstLen) ||
           SharkSslASN1Create_raw(&der, &point, 1);
   }
   else
   {
      rc = SharkSslASN1Create_raw(&der, first, firstLen);
   }
   if (!rc && spki)
   {
      rc = SharkSslASN1Create_raw(&der, &zero, 1) ||
           SharkSslASN1Create_length(&der, SharkSslASN1Create_getLen(&der)) || SharkSslASN1Create_bitString(&der);
      U8* end = der.ptr;
      rc = rc || (curve && SharkSslASN1Create_oid(&der, curve, curveLen)) ||
           (key->type == EVP_PKEY_RSA && SharkSslASN1Create_raw(&der, derNull, sizeof(derNull))) ||
           SharkSslASN1Create_oid(&der, oid, oidLen) ||
           SharkSslASN1Create_length(&der, (int)(end - der.ptr)) || SharkSslASN1Create_sequence(&der) ||
           SharkSslASN1Create_length(&der, SharkSslASN1Create_getLen(&der)) || SharkSslASN1Create_sequence(&der);
   }
   if (rc)
   {
      OPENSSL_free(buffer);
      ERR_raise(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return -1;
   }
   int length = (int)SharkSslASN1Create_getLen(&der);
   if (length > 0 && out)
   {
      if (*out)
      {
         memcpy(*out, der.ptr, length);
         *out += length;
      }
      else
      {
         memmove(buffer, der.ptr, length);
         *out = buffer;
         buffer = NULL;
      }
   }
   OPENSSL_free(buffer);
   return length;
}

int i2d_PUBKEY(const EVP_PKEY* key, unsigned char** out)
{
   return encodePublicKey(key, out, 1);
}

int i2d_PublicKey(const EVP_PKEY* key, unsigned char** out)
{
   return encodePublicKey(key, out, 0);
}

EVP_PKEY* EVP_PKEY_new(void)
{
   EVP_PKEY* key = OPENSSL_zalloc(sizeof(*key));
   if (key)
   {
      key->references = 1;
   }
   return key;
}


RSA* EVP_PKEY_get0_RSA(const EVP_PKEY* key)
{
   return key && key->type == EVP_PKEY_RSA ? key->rsa : NULL;
}


RSA* EVP_PKEY_get1_RSA(EVP_PKEY* key)
{
   RSA* rsa = EVP_PKEY_get0_RSA(key);
   if (rsa)
   {
      SHARKSSL_OSSL_ATOMIC_ADD(&rsa->references, 1);
   }
   return rsa;
}


int EVP_PKEY_set1_RSA(EVP_PKEY* key, RSA* rsa)
{
   U16 size = 0;
   if (!key || !rsa || (key->type && key->type != EVP_PKEY_RSA))
   {
      return 0;
   }
   if (key->native && key->rsa == rsa && key->rsaRevision == rsa->revision)
   {
      return 1;
   }
   SharkSslKey native = SharkSslOsslRsa_native(rsa, &size);
   if (!native)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   SHARKSSL_OSSL_ATOMIC_ADD(&rsa->references, 1);
   RSA_free(key->rsa);
   if (key->native)
   {
      sharkssl_clear(key->native, key->nativeSize);
      baFree(key->native);
   }
   key->type = EVP_PKEY_RSA;
   key->native = native;
   key->nativeSize = size;
   key->isPrivate = rsa->field[SSH_RSA_D] != NULL;
   key->signatureSize = (U16)BN_num_bytes(rsa->field[SSH_RSA_N]);
   key->rsa = rsa;
   key->rsaRevision = rsa->revision;
   return 1;
}


int EVP_PKEY_cmp(const EVP_PKEY* a, const EVP_PKEY* b)
{
   RSA* x = EVP_PKEY_get0_RSA(a);
   RSA* y = EVP_PKEY_get0_RSA(b);
   if (!x || !y)
   {
      return -1;
   }
   return !BN_cmp(x->field[SSH_RSA_N], y->field[SSH_RSA_N]) &&
          !BN_cmp(x->field[SSH_RSA_E], y->field[SSH_RSA_E]);
}
#endif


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
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key && key->type == EVP_PKEY_X25519)
   {
      return 253;
   }
   #endif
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
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key->type == EVP_PKEY_X25519)
   {
      return "X25519";
   }
   #endif
   return key->type == EVP_PKEY_RSA ? "RSA" : "EC";
}

int
EVP_PKEY_is_a(const EVP_PKEY* key, const char* name)
{
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key && key->type == EVP_PKEY_X25519)
   {
      return SharkSslOsslHash_name(name, "X25519") || (name && !strcmp(name, "1.3.101.110"));
   }
   #endif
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
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key && key->type == EVP_PKEY_X25519)
   {
      return 0;
   }
   #endif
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
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
   if (privateKey && key->type == EVP_PKEY_RSA)
   {
      RSA* rsa = SharkSslOsslRsa_readPem(pem);
      if (!rsa || !EVP_PKEY_set1_RSA(key, rsa))
      {
         key->type = 0;
      }
      RSA_free(rsa);
   }
#endif
   SharkSslOsslHash_clear(pem, end - start);
   SHARKSSL_OSSL_FREE(pem);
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
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   if (bio && BIO_method_type(bio) == BIO_TYPE_FILE)
   {
      extern BIO* SharkSslOsslPem11_frame(BIO*);
      BIO* frame = SharkSslOsslPem11_frame(bio);
      EVP_PKEY* key = frame ? readKey(frame, out, 1, cb, arg) : NULL;
      BIO_free(frame);
      return key;
   }
#endif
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
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key->type == EVP_PKEY_X25519)
   {
      ctx->x25519 = X25519_SELECTED;
   }
   #endif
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
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (ctx && ctx->x25519)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
   }
   #endif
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
   #if SHARKSSL_OSSL_ENABLE_X25519
   if (key && key->type == EVP_PKEY_X25519)
   {
      EVP_MD_CTX_reset(ctx);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP, ERR_R_UNSUPPORTED);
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
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
   if (key->rsa && key->rsaRevision!=key->rsa->revision)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP,SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#endif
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
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
   if (key->rsa && key->rsaRevision!=key->rsa->revision)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_EVP,SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#endif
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
