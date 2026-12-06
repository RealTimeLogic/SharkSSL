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
 *   $Id: SharkSslOsslTlsCredentials.c 7111 2026-12-06 22:04:33Z wini $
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
 *   Native PEM/CA adapters.
 */

#include "SharkSslOsslTls.h"
#include "SharkSslCert.h"
#include <SharkSslOsslPem.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/pem.h>
#endif
#include "SharkSslOsslPemKey.h"

static void freeText(char* text)
{
   if (text)
   {
      sharkssl_clear(text, (U32)strlen(text));
      SHARKSSL_OSSL_FREE(text);
   }
}

static char* copyText(const char* text, size_t size)
{
   char* copy = (char*)SHARKSSL_OSSL_MALLOC(size + 1);
   if (copy)
   {
      memcpy(copy, text, size);
      copy[size] = 0;
   }
   if (!copy)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
   }
   return copy;
}

static void freeBlob(SharkSslCert blob)
{
   if (blob)
   {
      sharkssl_clear((void*)blob, SharkSslKey_vectSize((SharkSslKey)blob));
      baFree((void*)blob);
   }
}

static void freeStore(SharkSslCertStore* store)
{
   if (store)
   {
      SharkSslCertStore_destructor(store);
      SHARKSSL_OSSL_FREE(store);
   }
}

void SharkSslOsslTls_credentialsFree(SSL_CTX* ctx)
{
#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS && SHARKSSL_OSSL_ENABLE_COMPAT11
   sk_X509_OBJECT_pop_free(ctx->storeObjects, X509_OBJECT_free);
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   X509_free(ctx->localCertificate);
   ctx->localCertificate = NULL;
#endif
   freeText(ctx->certificate);
   freeBlob(ctx->key);
   freeText(ctx->authorities);
   freeBlob(ctx->identity);
   freeStore(ctx->store);
}

/* Framing only: decoding, key/certificate parsing and CA construction are
   delegated to native SharkSSL. Limit each encoded certificate to 16 KiB. */
static int nextCertificate(const char** cursor, const char** begin)
{
   const char* start = strstr(*cursor, "-----BEGIN ");
   const char* end;
   if (!start)
   {
      return strstr(*cursor, "-----END ") ? -1 : 0;
   }
   if (strncmp(start, "-----BEGIN CERTIFICATE-----", 27))
   {
      return -1;
   }
   end = strstr(start + 27, "-----END CERTIFICATE-----");
   if (!end || (size_t)(end - (start + 27)) > 16384U)
   {
      return -1;
   }
   end += 25;
   *begin = start;
   *cursor = end;
   return 1;
}

static int equalInteger(const U8* a, U16 an, const U8* b, U16 bn)
{
   while (an > 1 && *a == 0)
   {
      a++;
      an--;
   }
   while (bn > 1 && *b == 0)
   {
      b++;
      bn--;
   }
   return an == bn && !memcmp(a, b, an);
}

/* The native X.509 parser borrows its public components from the DER buffer.
   Compare them before releasing it. For EC, modLen encodes the curve and
   coordinate length. For ML-DSA, the public-key length identifies the parameter set. */
static int keyMatches(const SharkSslCertKey* pub, SharkSslCert privateKey)
{
   SharkSslCertKey key = {0};
   if (!SharkSslCertKey_setFromSharkSslCert(&key, privateKey) ||
       SHARKSSL_EXPLEN_GET_KEYTYPE(key.expLen) != SHARKSSL_EXPLEN_GET_KEYTYPE(pub->expLen) ||
       key.modLen != pub->modLen)
   {
      return 0;
   }
   if (SHARKSSL_EXPLEN_IS_KEYTYPE_RSA(key.expLen))
   {
      return !memcmp(key.mod, pub->mod, key.modLen) &&
         equalInteger(key.exp, SHARKSSL_EXPLEN_GET_EXPLEN(key.expLen),
                      pub->exp, SHARKSSL_EXPLEN_GET_EXPLEN(pub->expLen));
   }
   if (SHARKSSL_EXPLEN_IS_KEYTYPE_EC(key.expLen))
   {
      return !memcmp(key.mod, pub->mod, 2U * SHARKSSL_MODLEN_GET_EC_PUBLEN(key.modLen));
   }
#if SHARKSSL_ENABLE_MLDSA_CERT
   if (SHARKSSL_EXPLEN_IS_KEYTYPE_MLDSA(key.expLen))
   {
      return !memcmp(key.mod, pub->mod, key.modLen);
   }
#endif
   return 0;
}

static int certificates(const char* pem, int firstOnly, unsigned limit, SharkSslCertStore* store,
                        size_t* firstSize, SharkSslCert key, int* match)
{
   const char* cursor = pem;
   const char* begin;
   unsigned count = 0;
   int found;
   while ((found = nextCertificate(&cursor, &begin)) > 0)
   {
      const char* body = begin + sizeof("-----BEGIN CERTIFICATE-----") - 1;
      const char* end = cursor - (sizeof("-----END CERTIFICATE-----") - 1);
      U32 capacity = (U32)(end - body) * 3U / 4U;
      SharkSslCertParam parsed;
      U8* der;
      U32 len;
      if (++count > limit || capacity < 4)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
      }
      der = (U8*)SHARKSSL_OSSL_MALLOC(capacity);
      if (!der)
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
      }
      len = sharkssl_B64Decode(der, capacity, body, end);
      if (len < 4 || len != SharkSslCert_len(der) ||
          SharkSslCertParam_parseCert(&parsed, der, len, NULL) < 0)
      {
         SHARKSSL_OSSL_FREE(der);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
      }
      if (count == 1)
      {
         if (match)
         {
            *match = key && keyMatches(&parsed.certKey, key);
         }
         if (firstSize)
         {
            *firstSize = (size_t)(cursor - pem);
         }
      }
      if (store && SharkSslCertStore_add(store, (const char*)der, len) != 1)
      {
         SHARKSSL_OSSL_FREE(der);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
      }
      SHARKSSL_OSSL_FREE(der);
      if (firstOnly)
      {
         return 1;
      }
   }
   return found == 0 && count != 0 ? 1 : SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
}

static int makeIdentity(const char* certificate, SharkSslCert key, SharkSslCert* identity)
{
   *identity = NULL;
   if (!certificate || !key)
   {
      return 1;
   }
   if (sharkssl_PEM_attachCerts(certificate, key, identity) != SHARKSSL_PEM_OK)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
   }
   if (!SharkSslKey_vectSize((SharkSslKey)*identity))
   {
      baFree((void*)*identity);
      *identity = NULL;
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
   }
   return 1;
}

/* Coordinators borrow the selected identity and trust list. Construct
   them completely before publishing them or replacing credentials. */
static SharkSsl* createCoordinator(SharkSsl_Role role, SharkSslCert identity, SharkSslCAList list)
{
   SharkSsl* native;
   U32 inputSize = 4096;
#if SHARKSSL_SSL_CLIENT_CODE && SHARKSSL_ENABLE_CLIENT_AUTH && SHARKSSL_ENABLE_MLDSA_SIGN
   SharkSslCertKey key;
   if (role == SharkSsl_Client && identity &&
       SharkSslCertKey_setFromSharkSslCert(&key, identity) &&
       SHARKSSL_EXPLEN_IS_KEYTYPE_MLDSA(key.expLen))
   {
      /* SharkSSL builds the outgoing TLS 1.3 client authentication flight in
         its input buffer. Reserve the chain and CertificateVerify signature
         in addition to the usual room for Finished, record framing and padding. */
      inputSize += SharkSslCert_certMsgLen(identity);
      switch (key.modLen)
      {
         case SHARKSSL_MLDSA44_PUBLIC_KEY_LEN:
            inputSize += SHARKSSL_MLDSA44_SIGNATURE_LEN;
            break;
         case SHARKSSL_MLDSA65_PUBLIC_KEY_LEN:
            inputSize += SHARKSSL_MLDSA65_SIGNATURE_LEN;
            break;
         case SHARKSSL_MLDSA87_PUBLIC_KEY_LEN:
            inputSize += SHARKSSL_MLDSA87_SIGNATURE_LEN;
            break;
      }
      if (inputSize > 0xFFFFU)
      {
         ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
         return NULL;
      }
   }
#endif
   native = (SharkSsl*)SHARKSSL_OSSL_MALLOC(sizeof(*native));
   if (!native)
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
      return NULL;
   }
#if SHARKSSL_OSSL_ENABLE_EAP
   SharkSsl_constructor(native, role, SHARKSSL_EAP_CACHE_SLOTS, (U16)inputSize, 4096);
#else
   SharkSsl_constructor(native, role, 0, (U16)inputSize, 4096);
#endif
   if ((identity && !SharkSsl_addCertificateEx(native, identity, SharkSslKey_vectSize((SharkSslKey)identity))) ||
       (list && !SharkSsl_setCAList(native, list)))
   {
      SharkSsl_destructor(native);
      SHARKSSL_OSSL_FREE(native);
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
      return NULL;
   }
   return native;
}

SharkSsl* SharkSslOsslTls_coordinator(SSL_CTX* ctx, SharkSsl_Role role)
{
   if (role == ctx->role)
   {
      return ctx->native;
   }
   if (!ctx->alternate)
   {
      ctx->alternate = createCoordinator(role, ctx->identity, ctx->caList);
   }
   return ctx->alternate;
}

/* An idle flexible context recreates its other role on demand. */
static void discardAlternate(SSL_CTX* ctx)
{
   if (ctx->alternate)
   {
      SharkSsl_destructor(ctx->alternate);
      SHARKSSL_OSSL_FREE(ctx->alternate);
      ctx->alternate = NULL;
   }
}

static int replaceNative(SSL_CTX* ctx, SharkSslCert identity, SharkSslCAList list)
{
   SharkSsl* native = createCoordinator(ctx->role, identity, list);
   if (!native)
   {
      return 0;
   }
   discardAlternate(ctx);
   SharkSsl_destructor(ctx->native);
   SHARKSSL_OSSL_FREE(ctx->native);
   ctx->native = native;
   ctx->caList = list;
   return 1;
}

#if SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST
/* The application links one copy from CA-list.h, shared with native clients.
   Its trusted, generated bytes outlive all contexts, just as in Chat-MQTT.c. */
extern const U8 sharkSslCAList[];

int SSL_CTX_set_default_verify_paths(SSL_CTX* ctx)
{
   if (!ctx || ctx->connections)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (ctx->store)
   {
      /* Preserve the explicit CA store when default trust is requested on
         the same context. */
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, ERR_R_UNSUPPORTED);
   }
   if (ctx->caList != sharkSslCAList)
   {
      if (!SharkSsl_setCAList(ctx->native, sharkSslCAList))
      {
         return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      }
      discardAlternate(ctx);
      ctx->caList = sharkSslCAList;
   }
   return 1;
}
#endif

static int loadCertificate(SSL_CTX* ctx, const char* pem, int chain)
{
   size_t firstSize = 0;
   char* replacement;
   SharkSslCert identity;
   int match = 0;
   if (!ctx || !pem || ctx->connections || strlen(pem) > SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!certificates(pem, !chain, 16, NULL, &firstSize, ctx->key, &match))
   {
      return 0;
   }
   replacement = copyText(pem, chain ? strlen(pem) : firstSize);
   if (!replacement)
   {
      return 0;
   }
   if (!makeIdentity(replacement, match ? ctx->key : NULL, &identity))
   {
      freeText(replacement);
      return 0;
   }
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   BIO* input = BIO_new_mem_buf(replacement, -1);
   X509* local = input ? PEM_read_bio_X509(input, NULL, NULL, NULL) : NULL;
   BIO_free(input);
   if (!local)
   {
      freeText(replacement);
      freeBlob(identity);
      return 0;
   }
#endif
   if (!replaceNative(ctx, identity, ctx->caList))
   {
#if SHARKSSL_OSSL_ENABLE_COMPAT11
      X509_free(local);
#endif
      freeText(replacement);
      freeBlob(identity);
      return 0;
   }
   freeText(ctx->certificate);
   freeBlob(ctx->identity);
#if SHARKSSL_OSSL_ENABLE_COMPAT11
   X509_free(ctx->localCertificate);
   ctx->localCertificate = local;
#endif
   ctx->certificate = replacement;
   ctx->identity = identity;
   if (!match)
   {
      freeBlob(ctx->key);
      ctx->key = NULL;
   }
   return 1;
}

void SSL_CTX_set_default_passwd_cb(SSL_CTX* ctx, pem_password_cb* cb)
{
   if (ctx)
   {
      ctx->passwordCallback = cb;
   }
}

void SSL_CTX_set_default_passwd_cb_userdata(SSL_CTX* ctx, void* data)
{
   if (ctx)
   {
      ctx->passwordArg = data;
   }
}

static int installKey(SSL_CTX* ctx, SharkSslCert parsed)
{
   SharkSslCert identity;
   if (ctx->certificate)
   {
      int match;
      if (!certificates(ctx->certificate, 1, 16, NULL, NULL, parsed, &match))
      {
         freeBlob(parsed);
         return 0;
      }
      if (!match)
      {
         freeBlob(parsed);
         return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_PEM_FAILURE);
      }
   }
   if (!makeIdentity(ctx->certificate, parsed, &identity))
   {
      freeBlob(parsed);
      return 0;
   }
   if (!replaceNative(ctx, identity, ctx->caList))
   {
      freeBlob(parsed);
      freeBlob(identity);
      return 0;
   }
   freeBlob(ctx->key);
   freeBlob(ctx->identity);
   ctx->key = parsed;
   ctx->identity = identity;
   return 1;
}

static int loadKey(SSL_CTX* ctx, const char* pem)
{
   SharkSslCert parsed = NULL;
   int status;
   if (!ctx || !pem || ctx->connections || strlen(pem) > SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   status = SharkSslOsslPem_readKey(pem, ctx->passwordCallback, ctx->passwordArg, &parsed);
   if (status != SHARKSSL_PEM_OK)
   {
      int reason = SHARKSSL_OSSL_R_PEM_FAILURE;
      if (status == SHARKSSL_PEM_KEY_PASSPHRASE_REQUIRED)
      {
         reason = SHARKSSL_OSSL_R_INVALID_ARGUMENT;
      }
      else if (status == SHARKSSL_PEM_KEY_UNSUPPORTED_FORMAT)
      {
         /* Without encrypted PKCS#8 support the native parser reports a
            format error. Inspect only the selected PEM block's label. */
         static const char label[] = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
         const char* begin = strstr(pem, "-----BEGIN ");
         if (begin && !strncmp(begin, label, sizeof(label) - 1))
         {
            reason = SHARKSSL_OSSL_R_INVALID_ARGUMENT;
         }
      }
      if (status == SHARKSSL_PEM_OK_PUBLIC)
      {
         freeBlob(parsed);
      }
      else
      {
         baFree((void*)parsed);
      }
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, reason);
   }
   return installKey(ctx, parsed);
}

#if SHARKSSL_OSSL_ENABLE_EAP || SHARKSSL_OSSL_ENABLE_COMPAT11
int SharkSslOsslTls_copyKey(SSL_CTX* ctx, SharkSslCert key)
{
   U16 size = key ? SharkSslKey_vectSize((SharkSslKey)key) : 0;
   U8* copy;
   if (!ctx || ctx->connections || !size)
   {
      return 0;
   }
   copy = (U8*)baMalloc(size);
   if (!copy)
   {
      return 0;
   }
   memcpy(copy, key, size);
   return installKey(ctx, copy);
}
#endif

static int loadAuthorities(SSL_CTX* ctx, const char* pem)
{
   size_t oldSize, newSize;
   char* replacement;
   SharkSslCertStore* store;
   SharkSslCAList list;
   if (!ctx || !pem || ctx->connections)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
#if SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST
   if (ctx->caList == sharkSslCAList)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_UNSUPPORTED);
   }
#endif
   oldSize = ctx->authorities ? strlen(ctx->authorities) : 0;
   newSize = strlen(pem);
   if (newSize > SHARKSSL_OSSL_TLS_CA_INPUT_LIMIT)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   if (!certificates(pem, 0, SHARKSSL_OSSL_TLS_CA_INPUT_COUNT, NULL, NULL, NULL, NULL))
   {
      return 0;
   }
   /* Default locations can be loaded repeatedly. A validated PEM bundle
      already present in the installed trust text consumes no extra slots. */
   if (ctx->authorities && strstr(ctx->authorities, pem))
   {
      return 1;
   }
   if (oldSize + newSize + 1 > SHARKSSL_OSSL_TLS_CA_LIMIT)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   replacement = (char*)SHARKSSL_OSSL_MALLOC(oldSize + newSize + 2);
   if (!replacement)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
   }
   if (oldSize)
   {
      memcpy(replacement, ctx->authorities, oldSize);
   }
   replacement[oldSize] = '\n';
   memcpy(replacement + oldSize + 1, pem, newSize + 1);
   store = (SharkSslCertStore*)SHARKSSL_OSSL_MALLOC(sizeof(*store));
   if (!store)
   {
      freeText(replacement);
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
   }
   SharkSslCertStore_constructor(store);
   if (!certificates(replacement, 0, SHARKSSL_OSSL_TLS_CA_COUNT, store, NULL, NULL, NULL))
   {
      goto failed;
   }
   if (!SharkSslCertStore_assemble(store, &list))
   {
      ERR_raise(ERR_LIB_PEM, ERR_R_MALLOC_FAILURE);
      goto failed;
   }
   if (!replaceNative(ctx, ctx->identity, list))
   {
      goto failed;
   }
   freeStore(ctx->store);
   freeText(ctx->authorities);
   ctx->store = store;
   ctx->authorities = replacement;
#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS && SHARKSSL_OSSL_ENABLE_COMPAT11
   sk_X509_OBJECT_pop_free(ctx->storeObjects, X509_OBJECT_free);
   ctx->storeObjects = NULL;
#endif
   return 1;

failed:
   freeStore(store);
   freeText(replacement);
   return 0;
}

int SSL_CTX_check_private_key(const SSL_CTX* ctx)
{
   return ctx && ctx->identity != NULL ? 1 :
      SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

static int loadPemLocked(SSL_CTX* ctx, const char* pem, SharkSslOsslPemType type)
{
   switch (type)
   {
      case SharkSslOsslPem_Certificate:
      case SharkSslOsslPem_Chain:
         return loadCertificate(ctx, pem, type == SharkSslOsslPem_Chain);
      case SharkSslOsslPem_Key:
         return loadKey(ctx, pem);
      case SharkSslOsslPem_Authorities:
         return loadAuthorities(ctx, pem);
   }
   return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
}

int SharkSslOsslTls_loadPem(SSL_CTX* ctx, const char* pem, SharkSslOsslPemType type)
{
   if (!ctx)
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, ERR_R_PASSED_NULL_PARAMETER);
   SharkSslOsslTls_lock(ctx);
   int result = loadPemLocked(ctx, pem, type);
   SharkSslOsslTls_unlock(ctx);
   return result;
}

static int loadBuffer(SSL_CTX* ctx, const void* pem, size_t size, SharkSslOsslPemType type)
{
   char* text;
   int result;
   if (!ctx || !pem || !size || size > (type == SharkSslOsslPem_Authorities ?
       SHARKSSL_OSSL_TLS_CA_INPUT_LIMIT : SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT) || memchr(pem, 0, size))
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   /* Native PEM helpers take strings. Terminate a bounded private copy so the
      caller may supply an exact-size read-only buffer with no sentinel byte. */
   text = copyText((const char*)pem, size);
   if (!text)
   {
      return 0;
   }
   result = SharkSslOsslTls_loadPem(ctx, text, type);
   sharkssl_clear(text, (U32)size + 1);
   SHARKSSL_OSSL_FREE(text);
   return result;
}

int SharkSslOssl_SSL_CTX_use_certificate_pem(SSL_CTX* ctx, const void* pem, size_t size)
{
   return loadBuffer(ctx, pem, size, SharkSslOsslPem_Certificate);
}

int SharkSslOssl_SSL_CTX_use_certificate_chain_pem(SSL_CTX* ctx, const void* pem, size_t size)
{
   return loadBuffer(ctx, pem, size, SharkSslOsslPem_Chain);
}

int SharkSslOssl_SSL_CTX_use_PrivateKey_pem(SSL_CTX* ctx, const void* pem, size_t size)
{
   return loadBuffer(ctx, pem, size, SharkSslOsslPem_Key);
}

int SharkSslOssl_SSL_CTX_load_verify_pem(SSL_CTX* ctx, const void* pem, size_t size)
{
   return loadBuffer(ctx, pem, size, SharkSslOsslPem_Authorities);
}
