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
 *   $Id: SharkSslOsslPem11.c 7111 2026-12-06 22:04:33Z wini $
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
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include "SharkSslOsslTls.h"
#include "SharkSslOsslX509.h"
#include <SharkSslOsslPem.h>
#include <limits.h>

/* Read one textual envelope from either kind of BIO. Stop at its matching
   end line so a subsequent call can read the next certificate in a bundle. */
BIO* SharkSslOsslPem11_frame(BIO* input)
{
   BIO* memory = BIO_new(BIO_s_mem());
   size_t start = 0, used = 0, labelSize = 0;
   char label[80], ch, *text;
   int inside = 0;
   while (memory && used < SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT)
   {
      int n = BIO_read(input, &ch, 1);
      size_t length;
      if (n <= 0 && !BIO_eof(input))
      {
         break;
      }
      if (n > 0)
      {
         if (!ch || BIO_write(memory, &ch, 1) != 1)
         {
            break;
         }
         ++used;
         if (ch != '\n')
         {
            continue;
         }
      }
      BIO_get_mem_data(memory, &text);
      length = used - start - (n > 0);
      if (length && text[start + length - 1] == '\r')
      {
         --length;
      }
      if (!inside && length > 16 && !memcmp(text + start, "-----BEGIN ", 11) &&
          !memcmp(text + start + length - 5, "-----", 5))
      {
         labelSize = length - 16;
         if (labelSize >= sizeof(label))
         {
            break;
         }
         memcpy(label, text + start + 11, labelSize);
         inside = 1;
      }
      else if (inside && length == 14 + labelSize && !memcmp(text + start, "-----END ", 9) &&
               !memcmp(text + start + 9, label, labelSize) && !memcmp(text + start + length - 5, "-----", 5))
      {
         return memory;
      }
      else if (!inside && length)
      {
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
         /* OpenSSL permits prose between PEM envelopes. Discard the line
            before scanning for the next BEGIN, including any embedded text. */
         if (BIO_reset(memory) != 1) break;
         used = 0;
#else
         for (size_t i = 0; i < length; ++i)
         {
            if (text[start + i] != ' ' && text[start + i] != '\t')
            {
               BIO_free(memory);
               ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
               return NULL;
            }
         }
#endif
      }
      if (n <= 0)
      {
         if (!inside)
         {
            BIO_free(memory);
            ERR_raise(ERR_LIB_PEM, PEM_R_NO_START_LINE);
            return NULL;
         }
         break;
      }
      start = used;
   }
   BIO_free(memory);
   ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   return NULL;
}

/* Check the envelope before passing its payload to the native decoder. */
static int validBase64(const char* body, const char* end)
{
   size_t digits = 0;
   unsigned int padding = 0;
   int last = 0;
   for (; body < end; body++)
   {
      char c = *body;
      if (c == '\n' || c == '\r' || c == ' ' || c == '\t')
      {
         continue;
      }
      if (c == '=')
      {
         padding++;
         if (padding > 2)
         {
            return 0;
         }
         continue;
      }
      if (padding)
      {
         return 0;
      }
      if (c >= 'A' && c <= 'Z')
      {
         last = c - 'A';
      }
      else if (c >= 'a' && c <= 'z')
      {
         last = c - 'a' + 26;
      }
      else if (c >= '0' && c <= '9')
      {
         last = c - '0' + 52;
      }
      else if (c == '+')
      {
         last = 62;
      }
      else if (c == '/')
      {
         last = 63;
      }
      else
      {
         return 0;
      }
      digits++;
   }
   return digits && (digits + padding) % 4 == 0 && !(last & (padding == 2 ? 15 : padding == 1 ? 3 : 0));
}

int PEM_read_bio(BIO* bio, char** name, char** header, unsigned char** data, long* length)
{
   BIO* frame;
   char *raw, *begin, *end, *line, *tag = NULL, *meta = NULL;
   U8* der = NULL;
   U32 count;
   int ok = 0;
   if (!bio || !name || !header || !data || !length || !(frame = SharkSslOsslPem11_frame(bio)))
   {
      return 0;
   }
   long size = BIO_get_mem_data(frame, &raw);
   /* Memory BIOs expose bytes without promising a terminating NUL. */
   char* copy = OPENSSL_malloc((size_t)size + 1);
   if (copy && size > 0)
   {
      memcpy(copy, raw, (size_t)size);
      copy[size] = 0;
      begin = strstr(copy, "-----BEGIN ") + 11;
      line = strchr(begin, '\n');
      end = strstr(begin, "-----");
      if (line && end && end < line)
      {
         *end = 0;
         tag = OPENSSL_memdup(begin, strlen(begin) + 1);
         end = strstr(line + 1, "-----END ");
         meta = OPENSSL_zalloc(1);
         der = OPENSSL_malloc((size_t)size);
         if (tag && meta && der && end && validBase64(line + 1, end) &&
             (count = sharkssl_B64Decode(der, (U32)size, line + 1, end)) > 0)
         {
            *name = tag;
            *header = meta;
            *data = der;
            *length = (long)count;
            ok = 1;
         }
      }
   }
   OPENSSL_clear_free(copy, (size_t)size + 1);
   BIO_free(frame);
   if (!ok)
   {
      OPENSSL_free(tag);
      OPENSSL_free(meta);
      OPENSSL_clear_free(der, (size_t)size);
      ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   return ok;
}
#include "SharkSslOsslPemEncode.h"

int PEM_write_bio(BIO* bio, const char* name, const char* header, const U8* data, long length)
{
   if (!bio || !name || !*name || strpbrk(name, "\r\n") || (header && *header) || length <= 0)
   {
      return 0;
   }
   BIO* frame = SharkSslOsslPem_encode(name, data, (size_t)length);
   char* text;
   long n = frame ? BIO_get_mem_data(frame, &text) : 0;
   int ok = n > 0 && BIO_write(bio, text, (int)n) == n;
   BIO_free(frame);
   return ok;
}
X509* PEM_read_bio_X509(BIO* bio, X509** out, pem_password_cb* cb, void* arg)
{
   char *tag, *header;
   unsigned char* der;
   long length;
   SharkSslCertInfo info;
   X509* cert = NULL;
   (void)cb;
   (void)arg;
   while (PEM_read_bio(bio, &tag, &header, &der, &length))
   {
      int wanted = !strcmp(tag, "CERTIFICATE");
      if (wanted && !SharkSslCertInfo_parseCert(&info, der, (U32)length) &&
          info.certificateDERLen == (U32)length)
         cert = SharkSslOsslX509_fromCertInfo(&info, 1);
      OPENSSL_clear_free(der, (size_t)length);
      OPENSSL_free(header);
      OPENSSL_free(tag);
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
      if (!wanted) continue;
#endif
      if (!cert)
         ERR_raise(ERR_LIB_PEM, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      else if (out)
      {
         X509_free(*out);
         *out = cert;
      }
      break;
   }
   return cert;
}
static int writeCertificate(BIO* bio, const X509* cert, const char* label)
{
   U8* der = NULL;
   int size = i2d_X509(cert, &der);
   int ok = size > 0 && PEM_write_bio(bio, label, "", der, size);
   OPENSSL_free(der);
   return ok;
}
int PEM_write_bio_X509(BIO* bio, const X509* cert)
{
   return writeCertificate(bio, cert, "CERTIFICATE");
}
int PEM_write_bio_X509_AUX(BIO* bio, const X509* cert)
{
   /* These certificate objects do not carry auxiliary trust attributes. */
   return writeCertificate(bio, cert, "TRUSTED CERTIFICATE");
}
int i2d_X509_bio(BIO* bio, const X509* cert)
{
   unsigned char* der = NULL;
   int size = i2d_X509(cert, &der);
   int pos = 0;
   while (pos < size)
   {
      int count = BIO_write(bio, der + pos, size - pos);
      if (count <= 0)
         break;
      pos += count;
   }
   OPENSSL_free(der);
   return size > 0 && pos == size;
}

static int readExact(BIO* bio, unsigned char* dest, int size)
{
   while (size > 0)
   {
      int count = BIO_read(bio, dest, size);
      if (count <= 0)
         return 0;
      dest += count;
      size -= count;
   }
   return 1;
}

X509* d2i_X509_bio(BIO* bio, X509** out)
{
   U8 header[2 + sizeof(U32)];
   U32 headerLen = 2, length;
   X509* cert = NULL;
   if (!readExact(bio, header, 2) || header[0] != 0x30)
      goto invalid;
   length = header[1];
   if (length & 0x80)
   {
      U32 count = length & 0x7f;
      if (!count || count > sizeof(U32) || !readExact(bio, header + 2, (int)count) || !header[2])
         goto invalid;
      length = 0;
      headerLen += count;
      for (U32 i = 2; i < headerLen; ++i)
         length = (length << 8) | header[i];
      if (length < 128)
         goto invalid;
   }
   if (!length || length > SHARKSSL_OSSL_TLS_PEM_FILE_LIMIT - headerLen)
      goto invalid;
   U8* der = OPENSSL_malloc(headerLen + length);
   if (!der)
      return NULL;
   memcpy(der, header, headerLen);
   SharkSslCertInfo info;
   if (readExact(bio, der + headerLen, (int)length) &&
       !SharkSslCertInfo_parseCert(&info, der, headerLen + length) &&
       info.certificateDERLen == headerLen + length)
      cert = SharkSslOsslX509_fromCertInfo(&info, 1);
   OPENSSL_free(der);
   if (!cert)
      goto invalid;
   if (out)
   {
      X509_free(*out);
      *out = cert;
   }
   return cert;
invalid:
   ERR_raise(ERR_LIB_X509, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   return NULL;
}
void X509_INFO_free(X509_INFO* info)
{
   if (info)
   {
      X509_free(info->x509);
      OPENSSL_free(info);
   }
}
void sk_X509_INFO_pop_free(STACK_OF(X509_INFO) * list, void (*release)(X509_INFO*))
{
   if (list)
   {
      while (release && list->count)
      {
         release(list->items[--list->count]);
      }
      OPENSSL_free(list->items);
      OPENSSL_free(list);
   }
}
STACK_OF(X509_INFO) *
    PEM_X509_INFO_read_bio(BIO* bio, STACK_OF(X509_INFO) * old, pem_password_cb* cb, void* arg)
{
   STACK_OF(X509_INFO)* list = old ? old : OPENSSL_zalloc(sizeof(*list));
   int initial = list ? list->count : 0;
   while (list)
   {
      X509* cert = PEM_read_bio_X509(bio, NULL, cb, arg);
      if (!cert)
      {
         if (ERR_GET_REASON(ERR_peek_last_error()) == PEM_R_NO_START_LINE)
         {
            ERR_clear_error();
            return list;
         }
         break;
      }
      X509_INFO* info = OPENSSL_zalloc(sizeof(*info));
      X509_INFO** items = list->count < INT_MAX && (size_t)list->count < SIZE_MAX / sizeof(*items) && info
                              ? OPENSSL_realloc(list->items, ((size_t)list->count + 1) * sizeof(*items))
                              : NULL;
      if (!items)
      {
         X509_free(cert);
         OPENSSL_free(info);
         break;
      }
      list->items = items;
      info->x509 = cert;
      items[list->count++] = info;
   }
   if (old)
   {
      while (list->count > initial)
      {
         X509_INFO_free(list->items[--list->count]);
      }
   }
   else
   {
      sk_X509_INFO_pop_free(list, X509_INFO_free);
   }
   return NULL;
}
static BIO* certificatePem(const X509* cert)
{
   BIO* bio = BIO_new(BIO_s_mem());
   if (bio && !PEM_write_bio_X509(bio, cert))
   {
      BIO_free(bio);
      bio = NULL;
   }
   return bio;
}
int X509_STORE_add_cert(X509_STORE* ctx, X509* cert)
{
   BIO* pem = certificatePem(cert);
   char* data;
   long size = pem ? BIO_get_mem_data(pem, &data) : 0;
   int ok = size > 0 && SharkSslOssl_SSL_CTX_load_verify_pem(ctx, data, (size_t)size);
   BIO_free(pem);
   return ok;
}
int SSL_CTX_use_certificate(SSL_CTX* ctx, X509* cert)
{
   BIO* pem = certificatePem(cert);
   char* data;
   long size = pem ? BIO_get_mem_data(pem, &data) : 0;
   int ok = size > 0 && SharkSslOssl_SSL_CTX_use_certificate_pem(ctx, data, (size_t)size);
   BIO_free(pem);
   return ok;
}
X509* SSL_CTX_get0_certificate(const SSL_CTX* ctx)
{
   return ctx ? ctx->localCertificate : NULL;
}

#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS
struct SharkSslOsslXObj
{
   X509* cert;
};
struct stack_st_X509_OBJECT
{
   int count;
   X509_OBJECT* items[];
};

int X509_STORE_lock(X509_STORE* store)
{
   return store && !SharkSslOsslTls_lock(store);
}
int X509_STORE_unlock(X509_STORE* store)
{
   return store && !SharkSslOsslTls_unlock(store);
}
X509_OBJECT* X509_OBJECT_new(void)
{
   return OPENSSL_zalloc(sizeof(X509_OBJECT));
}
void X509_OBJECT_free(X509_OBJECT* object)
{
   if (object)
   {
      X509_free(object->cert);
      OPENSSL_free(object);
   }
}
int X509_OBJECT_set1_X509(X509_OBJECT* object, X509* cert)
{
   if (!object || !X509_up_ref(cert))
      return 0;
   X509_free(object->cert);
   object->cert = cert;
   return 1;
}
X509* X509_OBJECT_get0_X509(const X509_OBJECT* object)
{
   return object ? object->cert : NULL;
}
int X509_OBJECT_get_type(const X509_OBJECT* object)
{
   return object && object->cert ? X509_LU_X509 : 0;
}
int sk_X509_OBJECT_num(const STACK_OF(X509_OBJECT)* objects)
{
   return objects ? objects->count : -1;
}
X509_OBJECT* sk_X509_OBJECT_value(const STACK_OF(X509_OBJECT)* objects, int index)
{
   return objects && index >= 0 && index < objects->count ? objects->items[index] : NULL;
}
X509_OBJECT* sk_X509_OBJECT_delete(STACK_OF(X509_OBJECT)* objects, int index)
{
   X509_OBJECT* object = sk_X509_OBJECT_value(objects, index);
   if (object)
   {
      --objects->count;
      memmove(objects->items + index, objects->items + index + 1,
              (size_t)(objects->count - index) * sizeof(object));
   }
   return object;
}
void sk_X509_OBJECT_pop_free(STACK_OF(X509_OBJECT)* objects, void (*release)(X509_OBJECT*))
{
   if (objects && release)
      while (objects->count)
         release(objects->items[--objects->count]);
   OPENSSL_free(objects);
}
static STACK_OF(X509_OBJECT)* newObjectStack(int count)
{
   if (count < 0 || (size_t)count > (SIZE_MAX - sizeof(STACK_OF(X509_OBJECT))) / sizeof(X509_OBJECT*))
      return NULL;
   return OPENSSL_zalloc(sizeof(STACK_OF(X509_OBJECT)) + (size_t)count * sizeof(X509_OBJECT*));
}
STACK_OF(X509_OBJECT)* sk_X509_OBJECT_deep_copy(const STACK_OF(X509_OBJECT)* objects,
                          X509_OBJECT* (*copy)(const X509_OBJECT*), void (*release)(X509_OBJECT*))
{
   if (!objects || !copy || !release)
      return NULL;
   STACK_OF(X509_OBJECT)* list = newObjectStack(objects->count);
   if (list)
   {
      while (list->count < objects->count)
      {
         X509_OBJECT* item = copy(objects->items[list->count]);
         if (!item)
         {
            sk_X509_OBJECT_pop_free(list, release);
            return NULL;
         }
         list->items[list->count++] = item;
      }
   }
   return list;
}

STACK_OF(X509_OBJECT)* X509_STORE_get0_objects(const X509_STORE* store)
{
   if (!store || store->storeObjects)
      return store ? store->storeObjects : NULL;
   /* Callers using the borrowed stack concurrently hold X509_STORE_lock. */
   STACK_OF(X509_INFO)* certs = NULL;
   if (store->authorities)
   {
      BIO* pem = BIO_new_mem_buf(store->authorities, -1);
      certs = pem ? PEM_X509_INFO_read_bio(pem, NULL, NULL, NULL) : NULL;
      BIO_free(pem);
      if (!certs)
         return NULL;
   }
   STACK_OF(X509_OBJECT)* list = newObjectStack(certs ? certs->count : 0);
   for (int i = 0; list && certs && i < certs->count; ++i)
   {
      X509_OBJECT* item = X509_OBJECT_new();
      if (!X509_OBJECT_set1_X509(item, certs->items[i]->x509))
      {
         X509_OBJECT_free(item);
         sk_X509_OBJECT_pop_free(list, X509_OBJECT_free);
         list = NULL;
         break;
      }
      list->items[list->count++] = item;
   }
   sk_X509_INFO_pop_free(certs, X509_INFO_free);
   ((X509_STORE*)store)->storeObjects = list;
   return list;
}
#endif

int SSL_CTX_add_extra_chain_cert(SSL_CTX* ctx, X509* cert)
{
   BIO* pem = BIO_new(BIO_s_mem());
   char* data;
   long size;
   int ok = ctx && ctx->certificate && pem && BIO_puts(pem, ctx->certificate) > 0 &&
            BIO_write(pem, "\n", 1) == 1 && PEM_write_bio_X509(pem, cert) &&
            (size = BIO_get_mem_data(pem, &data)) > 0 &&
            SharkSslOssl_SSL_CTX_use_certificate_chain_pem(ctx, data, (size_t)size);
   BIO_free(pem);
   if (ok)
   {
      X509_free(cert);
   }
   return ok;
}
int SSL_CTX_use_PrivateKey(SSL_CTX* ctx, EVP_PKEY* key)
{
   if (!ctx) return 0;
   SharkSslOsslTls_lock(ctx);
   int ok = SharkSslOsslTls_copyKey(ctx, SharkSslOssl_privateKey(key));
   SharkSslOsslTls_unlock(ctx);
   return ok;
}
EVP_PKEY* X509_get_pubkey(X509* cert)
{
   U8* der = NULL;
   int size = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert), &der);
   BIO* pem = size > 0 ? SharkSslOsslPem_encode("PUBLIC KEY", der, (size_t)size) : NULL;
   EVP_PKEY* key = pem ? PEM_read_bio_PUBKEY(pem, NULL, NULL, NULL) : NULL;
   OPENSSL_free(der);
   BIO_free(pem);
   return key;
}
#endif
