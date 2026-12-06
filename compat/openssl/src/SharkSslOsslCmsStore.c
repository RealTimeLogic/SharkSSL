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
 *   $Id: SharkSslOsslCmsStore.c 7111 2026-12-06 22:04:33Z wini $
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
#if SHARKSSL_OSSL_ENABLE_CMS
#include "SharkSslOsslCmsStore.h"
#include "SharkSslOsslTls.h"
#include "SharkSslOsslX509.h"
#include <time.h>
#include <pthread.h>

static int checkPurpose(int purpose, const X509* cert, int ca);

STACK_OF(X509) * SharkSslOsslCms_newStack(int count)
{
   if (count < 1 || count > SHARKSSL_SIGNER_CHAIN_MAX_INTERMEDIATES + 1)
   {
      return NULL;
   }
   STACK_OF(X509)* stack = OPENSSL_zalloc(sizeof(*stack) + (size_t)(count - 1) * sizeof(X509*));
   if (stack)
   {
      stack->capacity = count;
   }
   return stack;
}
int sk_X509_num(const STACK_OF(X509) * chain)
{
   return chain ? chain->count : -1;
}
X509* sk_X509_value(const STACK_OF(X509) * chain, int index)
{
   return chain && index >= 0 && index < chain->count ? chain->items[index] : NULL;
}
void sk_X509_free(STACK_OF(X509) * chain)
{
   OPENSSL_free(chain);
}
void sk_X509_pop_free(STACK_OF(X509) * chain, void (*release)(X509*))
{
   if (chain && release)
   {
      while (chain->count)
      {
         release(chain->items[--chain->count]);
      }
   }
   sk_X509_free(chain);
}
int X509_cmp(const X509* left, const X509* right)
{
   SharkSslCertDER a = SharkSslOsslX509_der(left), b = SharkSslOsslX509_der(right);
   if (a.length != b.length)
   {
      return (int)a.length - (int)b.length;
   }
   return a.length ? memcmp(a.data, b.data, a.length) : left != right;
}
X509_STORE* X509_STORE_new(void)
{
   return SSL_CTX_new(TLS_client_method());
}
void X509_STORE_free(X509_STORE* store)
{
   SSL_CTX_free(store);
}
int X509_STORE_load_locations(X509_STORE* store, const char* file, const char* directory)
{
   return store && file && !directory && SSL_CTX_load_verify_locations(store, file, NULL);
}
X509_STORE_CTX* X509_STORE_CTX_new(void)
{
   return OPENSSL_zalloc(sizeof(X509_STORE_CTX));
}
void X509_STORE_CTX_free(X509_STORE_CTX* ctx)
{
   if (ctx)
   {
      sk_X509_pop_free(ctx->verified, X509_free);
      OPENSSL_free(ctx);
   }
}
int X509_STORE_CTX_init(X509_STORE_CTX* ctx, X509_STORE* store, X509* leaf, STACK_OF(X509) * untrusted)
{
   if (!ctx || !store || !leaf)
   {
      return 0;
   }
   sk_X509_pop_free(ctx->verified, X509_free);
   ctx->verified = NULL;
   ctx->current = leaf;
   ctx->untrusted = untrusted;
   ctx->store = store;
   ctx->error = X509_V_OK;
   return 1;
}
STACK_OF(X509) * X509_STORE_CTX_get1_chain(const X509_STORE_CTX* ctx)
{
   if (!ctx || !ctx->verified)
   {
      return NULL;
   }
   STACK_OF(X509)* copy = SharkSslOsslCms_newStack(ctx->verified->count);
   if (copy)
   {
      for (int i = 0; i < ctx->verified->count; i++)
      {
         X509* x = ctx->verified->items[i];
         if (!X509_up_ref(x))
         {
            sk_X509_pop_free(copy, X509_free);
            return NULL;
         }
         copy->items[copy->count++] = x;
      }
   }
   return copy;
}

int X509_verify_cert(X509_STORE_CTX* ctx)
{
   SharkSslCertDER bag[SHARKSSL_SIGNER_CHAIN_MAX_INTERMEDIATES];
   SharkSslCertDER path[SHARKSSL_SIGNER_CHAIN_MAX_DEPTH];
   SharkSslCertDER* anchors = NULL;
   STACK_OF(X509_INFO)* roots = NULL;
   BIO* input = NULL;
   int count = 0, depth, ok = 0;
   char utc[16];
   struct tm now;
   time_t when = time(NULL);
   if (!ctx || !ctx->store || !ctx->current)
   {
      return 0;
   }
   sk_X509_pop_free(ctx->verified, X509_free);
   ctx->verified = NULL;
   ctx->error = X509_V_ERR_CERT_REJECTED;
#if SHARKSSL_OSSL_ENABLE_CMS_READER
   if (ctx->store->verifyParam.verifyFlags & ~X509_V_FLAG_TRUSTED_FIRST)
   {
      return 0;
   }
   if (ctx->store->verifyParam.useVerifyTime)
   {
      when = ctx->store->verifyParam.verifyTime;
   }
#endif
   if (!ctx->store->authorities || ctx->store->unsupportedPolicy || when == (time_t)-1 ||
       !gmtime_r(&when, &now) || strftime(utc, sizeof(utc), "%Y%m%d%H%M%S", &now) != 14)
   {
      return 0;
   }
   SharkSslCertDER signer = SharkSslOsslX509_der(ctx->current);
   for (int i = 0; i < sk_X509_num(ctx->untrusted); i++)
   {
      X509* x = sk_X509_value(ctx->untrusted, i);
      if (X509_cmp(x, ctx->current) != 0)
      {
         if (count == SHARKSSL_SIGNER_CHAIN_MAX_INTERMEDIATES)
         {
            return 0;
         }
         bag[count++] = SharkSslOsslX509_der(x);
      }
   }
   input = BIO_new_mem_buf(ctx->store->authorities, -1);
   if (input)
   {
      roots = PEM_X509_INFO_read_bio(input, NULL, NULL, NULL);
   }
   if (!roots || roots->count < 1 || roots->count > 128)
   {
      goto done;
   }
   anchors = OPENSSL_malloc((size_t)roots->count * sizeof(*anchors));
   if (!anchors)
   {
      ctx->error = X509_V_ERR_OUT_OF_MEM;
      goto done;
   }
   for (int i = 0; i < roots->count; i++)
   {
      anchors[i] = SharkSslOsslX509_der(roots->items[i]->x509);
   }
   depth = SharkSslCert_verifySignerChain(&signer, bag, anchors, utc, path, (U16)count, (U16)roots->count,
                                          SHARKSSL_SIGNER_CHAIN_MAX_DEPTH, ctx->store->cmsPurpose != 0);
   if (depth < 2)
   {
      goto done;
   }
   ctx->verified = SharkSslOsslCms_newStack(depth);
   if (!ctx->verified)
   {
      ctx->error = X509_V_ERR_OUT_OF_MEM;
      goto done;
   }
   for (int i = 0; i < depth; i++)
   {
      SharkSslCertInfo info;
      if (SharkSslCertInfo_parseCert(&info, path[i].data, path[i].length))
      {
         goto done;
      }
      X509* cert = SharkSslOsslX509_fromCertInfo(&info, i == 0);
      if (!cert)
      {
         goto done;
      }
      ctx->verified->items[ctx->verified->count++] = cert;
   }
   if (ctx->store->cmsPurpose && !SharkSslOsslCms_signingPurpose(ctx->store, ctx->verified))
   {
      goto done;
   }
   ok = 1;
   ctx->error = X509_V_OK;
done:
   if (!ok)
   {
      sk_X509_pop_free(ctx->verified, X509_free);
      ctx->verified = NULL;
   }
   OPENSSL_free(anchors);
   sk_X509_INFO_pop_free(roots, X509_INFO_free);
   BIO_free(input);
   return ok;
}

/* The CMS default is S/MIME signing. An explicitly configured code-signing
   purpose is enforced by the native path verifier and the registered policy. */
int SharkSslOsslCms_signingPurpose(X509_STORE* store, const STACK_OF(X509) * chain)
{
   if (!chain)
   {
      return 0;
   }
   for (int i = 0; i < chain->count; i++)
   {
      X509* cert = chain->items[i];
      if (store->cmsPurpose)
      {
         if (!checkPurpose(store->cmsPurpose, cert, i > 0))
         {
            return 0;
         }
      }
      else
      {
         SharkSslCertDER der = SharkSslOsslX509_der(cert);
         SharkSslCertInfo info;
         if (SharkSslCertInfo_parseCert(&info, der.data, der.length) ||
             (X509_get_ext_by_NID(cert, NID_ext_key_usage, -1) >= 0 &&
              !SharkSslCertInfo_kp_emailProtection(&info)) ||
             (!i && SharkSslCertInfo_isKeyUsagePresent(&info) &&
              !SharkSslCertInfo_KU_digitalSignature(&info) && !SharkSslCertInfo_KU_nonRepudiation(&info)))
         {
            return 0;
         }
      }
   }
   return 1;
}

struct SharkSslOsslPurpose
{
   const char* shortName;
   int id;
   int (*check)(const X509_PURPOSE*, const X509*, int);
};
enum
{
   builtinPurposes = 9,
   codeSigningId = builtinPurposes + 1
};
static X509_PURPOSE builtins[builtinPurposes] = {
   {"sslclient",1,NULL}, {"sslserver",2,NULL}, {"nssslserver",3,NULL}, {"smimesign",4,NULL},
   {"smimeencrypt",5,NULL}, {"crlsign",6,NULL}, {"any",7,NULL}, {"ocsphelper",8,NULL}, {"timestampsign",9,NULL}
};
static X509_PURPOSE codeSigning = {"codesign-rauc", codeSigningId, NULL};
static pthread_mutex_t purposeLock = PTHREAD_MUTEX_INITIALIZER;

int X509_PURPOSE_get_count(void)
{
   pthread_mutex_lock(&purposeLock);
   int count = builtinPurposes + (codeSigning.check != NULL);
   pthread_mutex_unlock(&purposeLock);
   return count;
}
int X509_PURPOSE_get_by_id(int id)
{
   if (id >= 1 && id <= builtinPurposes)
   {
      return id - 1;
   }
   return id == codeSigningId && X509_PURPOSE_get_count() > builtinPurposes ? builtinPurposes : -1;
}
int X509_PURPOSE_get_by_sname(const char* name)
{
   if (!name) { return -1; }
   for (int i = 0; i < builtinPurposes; i++)
   {
      if (!strcmp(name,builtins[i].shortName)) { return i; }
   }
   return !strcmp(name,codeSigning.shortName) ? X509_PURPOSE_get_by_id(codeSigningId) : -1;
}
X509_PURPOSE* X509_PURPOSE_get0(int index)
{
   if (index >= 0 && index < builtinPurposes) { return &builtins[index]; }
   return index == builtinPurposes && X509_PURPOSE_get_by_id(codeSigningId) >= 0 ? &codeSigning : NULL;
}
int X509_PURPOSE_get_id(const X509_PURPOSE* purpose)
{
   return purpose ? purpose->id : -1;
}
int X509_PURPOSE_add(int id, int trust, int flags, int (*check)(const X509_PURPOSE*, const X509*, int),
                     const char* name, const char* shortName, void* arg)
{
   if (id != codeSigningId || trust != X509_TRUST_OBJECT_SIGN || flags || !check || !name || !shortName ||
       strcmp(shortName, "codesign-rauc") || arg)
   {
      return 0;
   }
   pthread_mutex_lock(&purposeLock);
   int ok = !codeSigning.check || codeSigning.check == check;
   if (!codeSigning.check)
   {
      codeSigning.check = check;
   }
   pthread_mutex_unlock(&purposeLock);
   return ok;
}
int X509_STORE_set_purpose(X509_STORE* store, int id)
{
   if (!store || id != codeSigningId || X509_PURPOSE_get_by_id(id) < 0)
   {
      return 0;
   }
   store->cmsPurpose = id;
   return 1;
}
static int checkPurpose(int purpose, const X509* cert, int ca)
{
   return purpose == codeSigningId && X509_PURPOSE_get_by_id(purpose) >= 0 &&
          codeSigning.check(&codeSigning, cert, ca) > 0;
}
static int certInfo(X509* cert, SharkSslCertInfo* info)
{
   SharkSslCertDER der = SharkSslOsslX509_der(cert);
   return der.data && !SharkSslCertInfo_parseCert(info, der.data, der.length);
}
int X509_check_ca(X509* cert)
{
   SharkSslCertInfo info;
   if (!certInfo(cert, &info)) return 0;
   if (SharkSslCertInfo_isKeyUsagePresent(&info) && !SharkSslCertInfo_KU_keyCertSign(&info))
      return 0;
   if (info.CAflag) return 1;
   /* OpenSSL reports legacy, self-issued v1 trust entries separately. This
      classifies store objects and does not alter native chain verification. */
   if (X509_get_version(cert) == 0 &&
       !X509_NAME_cmp(X509_get_issuer_name(cert), X509_get_subject_name(cert)))
      return 3;
   return 0;
}
uint32_t X509_get_extension_flags(X509* cert)
{
   return (X509_get_ext_by_NID(cert, NID_key_usage, -1) >= 0 ? EXFLAG_KUSAGE : 0) |
          (X509_get_ext_by_NID(cert, NID_ext_key_usage, -1) >= 0 ? EXFLAG_XKUSAGE : 0);
}
uint32_t X509_get_key_usage(X509* cert)
{
   SharkSslCertInfo info;
   if (!certInfo(cert, &info))
   {
      return 0;
   }
   if (!SharkSslCertInfo_isKeyUsagePresent(&info))
   {
      return UINT32_MAX;
   }
   uint32_t mask = 0;
   for (unsigned int i = 0; i < 8; i++)
   {
      if (info.keyUsagePurposes & (1u << i))
      {
         mask |= 0x80u >> i;
      }
   }
   if (SharkSslCertInfo_KU_decipherOnly(&info))
   {
      mask |= 0x8000u;
   }
   return mask;
}
uint32_t X509_get_extended_key_usage(X509* cert)
{
   SharkSslCertInfo info;
   if (X509_get_ext_by_NID(cert, NID_ext_key_usage, -1) < 0)
   {
      return UINT32_MAX;
   }
   if (!certInfo(cert, &info))
   {
      return 0;
   }
   return (SharkSslCertInfo_kp_serverAuth(&info) ? 1u : 0) |
          (SharkSslCertInfo_kp_clientAuth(&info) ? 2u : 0) |
          (SharkSslCertInfo_kp_emailProtection(&info) ? 4u : 0) |
          (SharkSslCertInfo_kp_codeSigning(&info) ? XKU_CODE_SIGN : 0) |
          (SharkSslCertInfo_kp_OCSPSigning(&info) ? 0x20u : 0) |
          (SharkSslCertInfo_kp_timeStamping(&info) ? 0x40u : 0);
}
#if SHARKSSL_OSSL_ENABLE_CMS_READER
X509_VERIFY_PARAM* X509_STORE_get0_param(const X509_STORE* store)
{
   return store ? (X509_VERIFY_PARAM*)&store->verifyParam : NULL;
}
int X509_VERIFY_PARAM_set_flags(X509_VERIFY_PARAM* param, unsigned long flags)
{
   if (!param)
   {
      return 0;
   }
   param->verifyFlags |= flags;
   return !(flags & ~X509_V_FLAG_TRUSTED_FIRST);
}
unsigned long X509_VERIFY_PARAM_get_flags(const X509_VERIFY_PARAM* param)
{
   return param ? param->verifyFlags : 0;
}
int X509_VERIFY_PARAM_clear_flags(X509_VERIFY_PARAM* param, unsigned long flags)
{
   if (!param)
      return 0;
   param->verifyFlags &= ~flags;
   return 1;
}
void X509_VERIFY_PARAM_set_time(X509_VERIFY_PARAM* param, time_t value)
{
   if (param)
   {
      param->verifyTime = value;
      param->useVerifyTime = 1;
   }
}
STACK_OF(X509) * sk_X509_new_null(void)
{
   return SharkSslOsslCms_newStack(SHARKSSL_SIGNER_CHAIN_MAX_INTERMEDIATES + 1);
}
int sk_X509_push(STACK_OF(X509) * chain, X509* x)
{
   if (!chain || !x || chain->count >= chain->capacity)
   {
      return 0;
   }
   chain->items[chain->count++] = x;
   return chain->count;
}
#endif
#if SHARKSSL_OSSL_ENABLE_CMS_READER
int ASN1_TIME_print(BIO* bio, const ASN1_TIME* value)
{
   static const char* months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
   if (!bio)
   {
      return 0;
   }
   if (!value || !value->data || (value->length != 13 && value->length != 15))
   {
      BIO_puts(bio, "Bad time value");
      return 0;
   }
   const unsigned char* s = value->data;
   if (s[value->length - 1] != 'Z')
   {
      return 0;
   }
   for (int i = 0; i < value->length - 1; i++)
   {
      if (s[i] < '0' || s[i] > '9')
      {
         return 0;
      }
   }
   int fields[7];
   int n = (value->length - 1) / 2;
   for (int i = 0; i < n; i++)
   {
      fields[i] = 10 * (s[i * 2] - '0') + s[i * 2 + 1] - '0';
   }
   const int* parts = fields + n - 5;
   int year = n == 7 ? fields[0] * 100 + fields[1] : fields[0] + (fields[0] < 50 ? 2000 : 1900);
   if (parts[0] < 1 || parts[0] > 12 || parts[1] < 1 || parts[1] > 31 || parts[2] > 23 || parts[3] > 59 ||
       parts[4] > 59)
   {
      return 0;
   }
   return BIO_printf(bio, "%s %2d %02d:%02d:%02d %04d GMT", months[parts[0] - 1], parts[1], parts[2],
                     parts[3], parts[4], year) > 0;
}
#endif
#endif
