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
 *   $Id: SharkSslOsslHash.h 7156 2026-12-12 08:46:15Z gianluca $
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

#ifndef _SharkSslOsslHash_h
#define _SharkSslOsslHash_h
#include "SharkSslOsslPort.h"
#if !SHARKSSL_OSSL_HAS_EVP_HASH
#error This source requires the EVP_HASH component
#endif
#include "SharkSslOsslErr.h"
#include <SharkSslCrypto.h>
#include <openssl/params.h>
#if SHARKSSL_PSA_CONSUMER
#error These hash wrappers require native SharkSSL cryptography
#endif
#if SHARKSSL_OSSL_ENABLE_SHA1 && !SHARKSSL_USE_SHA1
#error The SHA-1 digest adapter requires native SHARKSSL_USE_SHA1
#endif
#if SHARKSSL_OSSL_ENABLE_MD5 && !SHARKSSL_USE_MD5
#error The MD5 digest adapter requires native SHARKSSL_USE_MD5
#endif
#define SHARKSSL_OSSL_HASH_MAX (((U64)1 << 61) - 1)
typedef struct
{
   union
   {
#if SHARKSSL_OSSL_ENABLE_MD5
      SharkSslMd5Ctx md5;
#endif
#if SHARKSSL_OSSL_ENABLE_SHA1
      SharkSslSha1Ctx sha1;
#endif
#if SHARKSSL_USE_SHA_256
      SharkSslSha256Ctx sha256;
#endif
#if SHARKSSL_USE_SHA_384 || SHARKSSL_USE_SHA_512
      SharkSslSha384Ctx sha384;
#endif
#if SHARKSSL_USE_SHA_512
      SharkSslSha512Ctx sha512;
#endif
   } native;
   U64 length;
   int id;
} SharkSslOsslHash;
struct SharkSslOsslMd
{
   volatile long references;
   const char* legacyName; /* Static algorithm descriptors have process lifetime. */
   int id;
};
#if SHARKSSL_OSSL_ENABLE_X25519
enum SharkSslOsslX25519Operation { X25519_NONE, X25519_SELECTED, X25519_KEYGEN, X25519_DERIVE };
int SharkSslOsslX25519_derive(EVP_PKEY_CTX* ctx, U8* out, size_t* size);
#endif
struct SharkSslOsslPkeyCtx
{
#if SHARKSSL_OSSL_ENABLE_X25519
   enum SharkSslOsslX25519Operation x25519;
#endif
#if SHARKSSL_OSSL_ENABLE_X25519 || defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL)
   EVP_PKEY* peer;
#endif
   EVP_PKEY* key;
   EVP_KDF_CTX* hkdf; /* Allocated only for an initialized HKDF operation. */
   int owned;
#if SHARKSSL_OSSL_HAS_PKEY
   int signing;
   int padding;
   int saltLen;
   const EVP_MD* md;  /* Canonical static descriptors survive copies and resets. */
   const EVP_MD* mgf;
#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   /* RSA encryption: OAEP digest and label, owned when ctx->owned. */
   const EVP_MD* oaepMd;
   U8* label;
   size_t labelLength;
#endif
};
struct SharkSslOsslMdCtx
{
   EVP_MD* md;
   SharkSslOsslHash hash;
#if SHARKSSL_OSSL_HAS_PKEY
   EVP_PKEY_CTX operation;
#endif
};
typedef struct
{
   SharkSslHMACCtx native;
   U64 length;
   int id;
} SharkSslOsslHmac;
typedef struct
{
   U8* data;
   size_t size;
   int present;
} SharkSslOsslBlob;
void SharkSslOsslHash_clear(void*, size_t);
int SharkSslOsslHash_name(const char*, const char*);
int SharkSslOsslHash_paramString(const OSSL_PARAM*, char*, size_t);
int SharkSslOsslHash_id(const char*);
size_t SharkSslOsslHash_size(int);
size_t SharkSslOsslHash_block(int);
int SharkSslOsslHash_init(SharkSslOsslHash*, int);
int SharkSslOsslHash_update(SharkSslOsslHash*, const void*, size_t);
int SharkSslOsslHash_final(SharkSslOsslHash*, U8*);
int SharkSslOsslHmac_init(SharkSslOsslHmac*, int, const U8*, size_t);
int SharkSslOsslHmac_update(SharkSslOsslHmac*, const U8*, size_t);
int SharkSslOsslHmac_final(SharkSslOsslHmac*, U8*);
void SharkSslOsslBlob_free(SharkSslOsslBlob*);
int SharkSslOsslBlob_set(SharkSslOsslBlob*, const void*, size_t);
#endif
