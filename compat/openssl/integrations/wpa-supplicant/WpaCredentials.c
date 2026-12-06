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
 *   $Id: WpaCredentials.c 7105 2026-12-06 07:48:19Z gianluca $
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

#include "WpaPrivate.h"
#include <stdio.h>
#include <limits.h>

#include "SharkSslOsslPemEncode.h"


BIO* BIO_new_file(const char* path, const char* mode)
{
   FILE* file;
   BIO* bio = NULL;
   char data[1024];
   size_t total = 0, count;
   if (!path || !mode || (strcmp(mode, "r") && strcmp(mode, "rb")) || !(file = fopen(path, "rb")))
   {
      return NULL;
   }
   bio = BIO_new(BIO_s_mem());
   while (bio && (count = fread(data, 1, sizeof(data), file)) != 0)
   {
      if (count > SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT - total || BIO_write(bio, data, (int)count) != (int)count)
      {
         BIO_free(bio);
         bio = NULL;
         break;
      }
      total += count;
   }
   if (ferror(file))
   {
      BIO_free(bio);
      bio = NULL;
   }
   sharkssl_clear(data, sizeof(data));
   fclose(file);
   return bio;
}


X509* d2i_X509(X509** out, const unsigned char** data, long length)
{
   SharkSslCertInfo info;
   X509* cert;
   if (!data || !*data || length <= 0 || (unsigned long)length > SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT ||
       SharkSslCertInfo_parseCert(&info, *data, (U32)length) || !info.certificateDERLen ||
       info.certificateDERLen > (unsigned long)length)
   {
      return NULL;
   }
   cert = SharkSslOsslX509_fromCertInfo(&info, 1);
   if (cert)
   {
      *data += info.certificateDERLen;
      if (out)
      {
         X509_free(*out);
         *out = cert;
      }
   }
   return cert;
}


X509* PEM_read_bio_X509(BIO* bio, X509** out, pem_password_cb* cb, void* arg)
{
   static const char begin[] = "-----BEGIN CERTIFICATE-----";
   static const char end[] = "-----END CERTIFICATE-----";
   char* data = NULL;
   const char *start, *stop;
   U8* der;
   const U8* input;
   long length = bio ? BIO_get_mem_data(bio, &data) : 0;
   U32 derLen;
   X509* cert = NULL;
   (void)cb;
   (void)arg;
   if (length <= 0 || length > (long)SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT)
   {
      return NULL;
   }
   for (start = data; start < data + length && (*start == '\r' || *start == '\n' || *start == ' ' || *start == '\t'); start++)
   {
   }
   if ((size_t)(data + length - start) < sizeof(begin) - 1 || memcmp(start, begin, sizeof(begin) - 1))
   {
      return NULL;
   }
   start += sizeof(begin) - 1;
   for (stop = start; (size_t)(data + length - stop) >= sizeof(end) - 1; stop++)
   {
      if (!memcmp(stop, end, sizeof(end) - 1))
      {
         break;
      }
   }
   if ((size_t)(data + length - stop) < sizeof(end) - 1 || !(der = (U8*)SHARKSSL_OSSL_MALLOC(length)))
   {
      return NULL;
   }
   derLen = sharkssl_B64Decode(der, (U32)length, start, stop);
   input = der;
   if (derLen && (cert = d2i_X509(NULL, &input, derLen)) != NULL && input == der + derLen)
   {
      char discard[128];
      size_t left = (size_t)(stop + sizeof(end) - 1 - data);
      while (left)
      {
         int part = left > sizeof(discard) ? (int)sizeof(discard) : (int)left;
         if (BIO_read(bio, discard, part) != part)
         {
            X509_free(cert);
            cert = NULL;
            break;
         }
         left -= (size_t)part;
      }
   }
   else
   {
      X509_free(cert);
      cert = NULL;
   }
   SHARKSSL_OSSL_FREE(der);
   if (out && cert)
   {
      X509_free(*out);
      *out = cert;
   }
   return cert;
}


static EVP_PKEY* decodeKey(const char* label, const U8* data, size_t length, int privateKey)
{
   BIO* pem = SharkSslOsslPem_encode(label, data, length);
   EVP_PKEY* key = NULL;
   if (pem)
   {
      key = privateKey ? PEM_read_bio_PrivateKey(pem, NULL, NULL, NULL) :
                         PEM_read_bio_PUBKEY(pem, NULL, NULL, NULL);
      BIO_free(pem);
   }
   return key;
}


EVP_PKEY* d2i_PrivateKey_bio(BIO* bio, EVP_PKEY** out)
{
   char* p = NULL;
   long length = bio ? BIO_get_mem_data(bio, &p) : 0;
   EVP_PKEY* key = NULL;
   if (length > 0 && 0x30 == (U8)*p)
   {
      key = decodeKey("PRIVATE KEY", (U8*)p, (size_t)length, 1);
      if (!key)
      {
         key = decodeKey("RSA PRIVATE KEY", (U8*)p, (size_t)length, 1);
      }
      if (!key)
      {
         key = decodeKey("EC PRIVATE KEY", (U8*)p, (size_t)length, 1);
      }
   }
   if (key && out)
   {
      EVP_PKEY_free(*out);
      *out = key;
   }
   return key;
}


EVP_PKEY* X509_get_pubkey(X509* cert)
{
   unsigned char* der = NULL;
   int size = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &der);
   EVP_PKEY* key = size > 0 ? decodeKey("PUBLIC KEY", der, (size_t)size, 0) : NULL;
   SHARKSSL_OSSL_FREE(der);
   return key;
}


int X509_print(BIO* bio, X509* cert)
{
   char subject[512], issuer[512];
   if (!bio || !cert || !X509_NAME_oneline(X509_get_subject_name(cert), subject, sizeof(subject)) ||
       !X509_NAME_oneline(X509_get_issuer_name(cert), issuer, sizeof(issuer)))
   {
      return 0;
   }
   return 9 == BIO_write(bio, "Subject: ", 9) && BIO_write(bio, subject, (int)strlen(subject)) == (int)strlen(subject) &&
          9 == BIO_write(bio, "\nIssuer: ", 9) && BIO_write(bio, issuer, (int)strlen(issuer)) == (int)strlen(issuer);
}


X509_STORE* X509_STORE_new(void)
{
   X509_STORE* store = (X509_STORE*)SHARKSSL_OSSL_MALLOC(sizeof(*store));
   if (store)
   {
      store->refs = 1;
      store->unsupportedFlags = 0;
      store->generation = 0;
      store->trust = SSL_CTX_new(TLS_client_method());
      if (!store->trust)
      {
         SHARKSSL_OSSL_FREE(store);
         return NULL;
      }
   }
   return store;
}


void X509_STORE_free(X509_STORE* store)
{
   if (store && !--store->refs)
   {
      SSL_CTX_free(store->trust);
      SHARKSSL_OSSL_FREE(store);
   }
}


void SSL_CTX_set_cert_store(SSL_CTX* ctx, X509_STORE* store)
{
   if (ctx && ctx->eapStore != store)
   {
      X509_STORE_free(ctx->eapStore);
      ctx->eapStore = store;
   }
}


X509_STORE* SSL_CTX_get_cert_store(SSL_CTX* ctx)
{
   if (ctx && !ctx->eapStore)
   {
      ctx->eapStore = X509_STORE_new();
   }
   return ctx ? ctx->eapStore : NULL;
}


int X509_STORE_load_locations(X509_STORE* store, const char* file, const char* directory)
{
   if (!store || directory || !file || !SSL_CTX_load_verify_file(store->trust, file))
   {
      return 0;
   }
   store->generation++;
   return 1;
}


int SSL_CTX_load_verify_locations(SSL_CTX* ctx, const char* file, const char* directory)
{
   return X509_STORE_load_locations(SSL_CTX_get_cert_store(ctx), file, directory);
}


static BIO* certPem(X509* cert)
{
   U8* der = NULL;
   int size = i2d_X509(cert, &der);
   BIO* pem = size > 0 ? SharkSslOsslPem_encode("CERTIFICATE", der, (size_t)size) : NULL;
   SHARKSSL_OSSL_FREE(der);
   return pem;
}


int X509_STORE_add_cert(X509_STORE* store, X509* cert)
{
   BIO* pem = certPem(cert);
   char* p;
   long n = pem ? BIO_get_mem_data(pem, &p) : 0;
   int ok = store && n > 0 && SharkSslOssl_SSL_CTX_load_verify_pem(store->trust, p, (size_t)n);
   if (ok)
   {
      store->generation++;
   }
   BIO_free(pem);
   return ok;
}


const void* X509_LOOKUP_file(void)
{
   static const char fileMethod = 0;
   return &fileMethod;
}


X509_LOOKUP* X509_STORE_add_lookup(X509_STORE* store, const void* method)
{
   return X509_LOOKUP_file() == method ? store : NULL;
}


int X509_LOOKUP_load_file(X509_LOOKUP* store, const char* file, int type)
{
   BIO* bio;
   X509* cert = NULL;
   char* p;
   long length;
   int ok;
   if (SSL_FILETYPE_PEM == type)
   {
      return X509_STORE_load_locations(store, file, NULL);
   }
   bio = BIO_new_file(file, "rb");
   length = bio ? BIO_get_mem_data(bio, &p) : 0;
   if (SSL_FILETYPE_ASN1 == type && length > 0)
   {
      const U8* der = (const U8*)p;
      cert = d2i_X509(NULL, &der, length);
   }
   ok = cert && X509_STORE_add_cert(store, cert);
   X509_free(cert);
   BIO_free(bio);
   return ok;
}


int X509_STORE_set_flags(X509_STORE* store, unsigned long flags)
{
   /* This peer has no CRL engine. Refuse a requested revocation policy. */
   if (store && flags)
   {
      store->unsupportedFlags = 1;
   }
   return store && !store->unsupportedFlags;
}


static SSL_CTX* identity(SSL* ssl)
{
   SharkSslEapState* e = ssl && !ssl->started ? SharkSslEap_state(ssl) : NULL;
   if (e && !e->identity)
   {
      e->identity = SSL_CTX_new(TLS_client_method());
   }
   return e ? e->identity : NULL;
}


int SSL_CTX_use_PrivateKey(SSL_CTX* ctx, EVP_PKEY* key)
{
   return SharkSslOsslTls_copyKey(ctx, SharkSslOssl_privateKey(key));
}


int SSL_use_PrivateKey(SSL* ssl, EVP_PKEY* key)
{
   if (!SSL_CTX_use_PrivateKey(identity(ssl), key))
   {
      return 0;
   }
   ssl->eap->changed = 1;
   return 1;
}


int SSL_use_PrivateKey_ASN1(int type, SSL* ssl, const unsigned char* data, long length)
{
   BIO* bio;
   EVP_PKEY* key;
   int ok;
   if (!data || length <= 0 || length > INT_MAX)
   {
      return 0;
   }
   bio = BIO_new_mem_buf(data, (int)length);
   key = d2i_PrivateKey_bio(bio, NULL);
   ok = key && EVP_PKEY_base_id(key) == type && SSL_use_PrivateKey(ssl, key);
   EVP_PKEY_free(key);
   BIO_free(bio);
   return ok;
}


int SSL_use_RSAPrivateKey_ASN1(SSL* ssl, const unsigned char* data, long length)
{
   return SSL_use_PrivateKey_ASN1(EVP_PKEY_RSA, ssl, data, length);
}


static int installCertificate(SSL* ssl, X509* cert, const char* file)
{
   SSL_CTX* ctx = identity(ssl);
   int ok = 0;
   if (ctx && cert)
   {
      if (file)
      {
         ok = SSL_CTX_use_certificate_chain_file(ctx, file);
      }
      else
      {
         BIO* pem = certPem(cert);
         char* p;
         long n = pem ? BIO_get_mem_data(pem, &p) : 0;
         ok = n > 0 && SharkSslOssl_SSL_CTX_use_certificate_pem(ctx, p, (size_t)n);
         BIO_free(pem);
      }
   }
   if (ok)
   {
      X509_up_ref(cert);
      X509_free(ssl->eap->localCert);
      ssl->eap->localCert = cert;
      ssl->eap->changed = 1;
   }
   return ok;
}


int SSL_use_certificate(SSL* ssl, X509* cert)
{
   return installCertificate(ssl, cert, NULL);
}


int SSL_use_certificate_ASN1(SSL* ssl, const unsigned char* data, int length)
{
   const unsigned char* p = data;
   X509* cert = d2i_X509(NULL, &p, length);
   int ok = cert && p == data + length && SSL_use_certificate(ssl, cert);
   X509_free(cert);
   return ok;
}


int SSL_use_certificate_chain_file(SSL* ssl, const char* path)
{
   BIO* bio = BIO_new_file(path, "rb");
   X509* cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
   int ok = installCertificate(ssl, cert, path);
   X509_free(cert);
   BIO_free(bio);
   return ok;
}


int SSL_use_certificate_file(SSL* ssl, const char* path, int type)
{
   BIO* bio = BIO_new_file(path, "rb");
   char* p;
   long length = bio ? BIO_get_mem_data(bio, &p) : 0;
   int ok = 0;
   if (SSL_FILETYPE_ASN1 == type && length > 0)
   {
      ok = SSL_use_certificate_ASN1(ssl, (const U8*)p, (int)length);
   }
   else if (SSL_FILETYPE_PEM == type)
   {
      X509* cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
      ok = SSL_use_certificate(ssl, cert);
      X509_free(cert);
   }
   BIO_free(bio);
   return ok;
}


int SSL_add0_chain_cert(SSL* ssl, X509* cert)
{
   SSL_CTX* ctx = identity(ssl);
   BIO* pem = certPem(cert);
   char* p;
   long n = pem ? BIO_get_mem_data(pem, &p) : 0;
   int ok = 0;
   if (ctx && ctx->certificate && n > 0)
   {
      size_t old = strlen(ctx->certificate);
      if (old + 1 + (size_t)n <= SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT)
      {
         char* both = (char*)SHARKSSL_OSSL_MALLOC(old + 1 + (size_t)n);
         if (both)
         {
            memcpy(both, ctx->certificate, old);
            both[old] = '\n';
            memcpy(both + old + 1, p, (size_t)n);
            ok = SharkSslOssl_SSL_CTX_use_certificate_chain_pem(ctx, both, old + 1 + (size_t)n);
            SHARKSSL_OSSL_FREE(both);
         }
      }
   }
   if (ok)
   {
      X509_free(cert);
      ssl->eap->changed = 1;
   }
   BIO_free(pem);
   return ok;
}


int SSL_check_private_key(const SSL* ssl)
{
   return ssl && ssl->eap && SSL_CTX_check_private_key(ssl->eap->identity);
}


X509* SSL_get_certificate(const SSL* ssl)
{
   return ssl && ssl->eap ? ssl->eap->localCert : NULL;
}


int SharkSslEap_credentials(SSL* ssl)
{
   SharkSslEapState* e = ssl->eap;
   SSL_CTX* source = e->identity ? e->identity : ssl->ctx;
   X509_STORE* trust = ssl->ctx->eapStore;
   SSL_CTX* active;
   if (trust && trust->unsupportedFlags)
   {
      return 0;
   }
   if (e->active && !e->changed && e->trust == trust && (!trust || trust->generation == e->generation))
   {
      return 1;
   }
   active = SSL_CTX_new(TLS_client_method());
   if (!active)
   {
      return 0;
   }
   if ((source->certificate && !SharkSslOsslTls_loadPem(active, source->certificate, SharkSslOsslPem_Chain)) ||
       (source->key && !SharkSslOsslTls_copyKey(active, source->key)) ||
       (trust && trust->trust->authorities && !SharkSslOsslTls_loadPem(active, trust->trust->authorities, SharkSslOsslPem_Authorities)))
   {
      SSL_CTX_free(active);
      return 0;
   }
   if (trust)
   {
      trust->refs++;
   }
   X509_STORE_free(e->trust);
   e->trust = trust;
   e->generation = trust ? trust->generation : 0;
   e->changed = 0;
   SSL_CTX_free(e->active);
   e->active = active;
   return 1;
}


int sk_X509_num(const STACK_OF(X509)* chain)
{
   return chain ? chain->count : -1;
}


X509* sk_X509_value(const STACK_OF(X509)* chain, int index)
{
   return chain && index >= 0 && index < chain->count ? chain->certs[index] : NULL;
}


void sk_X509_pop_free(STACK_OF(X509)* chain, void (*release)(X509*))
{
   if (chain)
   {
      while (release && chain->count)
      {
         release(chain->certs[--chain->count]);
      }
      SHARKSSL_OSSL_FREE(chain);
   }
}


static STACK_OF(X509)* allocChain(size_t count)
{
   STACK_OF(X509)* chain;
   if (count > INT_MAX || count > (SIZE_MAX - sizeof(*chain)) / sizeof(X509*))
   {
      return NULL;
   }
   chain = (STACK_OF(X509)*)SHARKSSL_OSSL_MALLOC(sizeof(*chain) + count * sizeof(X509*));
   if (chain)
   {
      chain->count = 0;
      chain->certs = (X509**)(chain + 1);
   }
   return chain;
}


X509* SharkSslEap_verifyCert(SSL* ssl, const SharkSslCertInfo* leaf, int depth)
{
   SharkSslEapState* e = ssl->eap;
   if (!e->chain)
   {
      const SharkSslCertInfo* info;
      size_t count = 0;
      STACK_OF(X509)* chain;
      for (info = leaf; info; info = info->parent)
      {
         count++;
      }
      chain = allocChain(count);
      if (!chain)
      {
         return NULL;
      }
      for (info = leaf; info; info = info->parent)
      {
         X509* cert = SharkSslOsslX509_fromCertInfo(info, info == leaf);
         if (!cert)
         {
            sk_X509_pop_free(chain, X509_free);
            return NULL;
         }
         chain->certs[chain->count++] = cert;
      }
      e->chain = chain;
   }
   {
      X509* cert = sk_X509_value(e->chain, depth);
      return X509_up_ref(cert) ? cert : NULL;
   }
}


STACK_OF(X509)* X509_STORE_CTX_get1_chain(const X509_STORE_CTX* ctx)
{
   SSL* ssl = (SSL*)X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
   STACK_OF(X509)* source = ssl && ssl->eap ? ssl->eap->chain : NULL;
   STACK_OF(X509)* copy = source ? allocChain((size_t)source->count) : NULL;
   if (copy)
   {
      while (copy->count < source->count)
      {
         X509* cert = source->certs[copy->count];
         X509_up_ref(cert);
         copy->certs[copy->count++] = cert;
      }
   }
   return copy;
}
