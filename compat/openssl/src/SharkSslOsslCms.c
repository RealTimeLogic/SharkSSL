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
 *   $Id: SharkSslOsslCms.c 7111 2026-12-06 22:04:33Z wini $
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
#include "SharkSslOsslDer.h"
#include "SharkSslOsslCmsStore.h"
#include "SharkSslOsslTls.h"
#include "SharkSslOsslX509.h"
#include <SharkSslCSR.h>
#include "SharkSslCert.h"
#include <SharkSslASN1.h>
#include <SharkSslCrypto.h>
#include <string.h>
#include <openssl/buffer.h>

/* All views borrow the DER passed to parse. The signer is selected by
   issuer and serial, independently of the order of the certificate bag. */
typedef struct
{
   SharkSslCertDER certs[SHARKSSL_SIGNER_CHAIN_MAX_INTERMEDIATES + 1];
   U16 count;
   U16 signer;
   DerView attrs;
   DerView digest;
   DerView signingTime;
   int signingTimeIndex;
   DerView signature;
} SharkSslOsslSignedData;

static const U8 dataOid[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1};
static const U8 attributePrefix[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9};

static int same(DerView view, const U8* bytes, size_t length)
{
   return view.len == length && !memcmp(view.data, bytes, length);
}

static int readOid(DerView* input, const U8* bytes, size_t length)
{
   DerView value;
   return takeElement(input, 6, &value) && same(value, bytes, length);
}

/* AlgorithmIdentifier with absent parameters or a DER NULL. */
static int algorithm(DerView* input, const U8* oid, size_t length)
{
   DerView seq, param;
   return takeElement(input, 0x30, &seq) && readOid(&seq, oid, length) &&
          (!seq.len || (takeElement(&seq, 5, &param) && !param.len && !seq.len));
}

static int versionOne(DerView* input)
{
   DerView value;
   return takeElement(input, 2, &value) && value.len == 1 && value.data[0] == 1;
}

static int attributes(SharkSslOsslSignedData* cms, DerView* input)
{
   DerView list, previous = {NULL, 0};
   unsigned seen = 0;
   int index = 0;
   cms->attrs.data = input->data;
   if (!takeElement(input, 0xa0, &list))
   {
      return 0;
   }
   cms->attrs.len = (size_t)(input->data - cms->attrs.data);
   while (list.len)
   {
      DerView encoded = list, seq, oid, values, value;
      if (!takeElement(&list, 0x30, &seq) || !takeElement(&seq, 6, &oid) ||
          oid.len != sizeof(attributePrefix) + 1 ||
          memcmp(oid.data, attributePrefix, sizeof(attributePrefix)) || !takeElement(&seq, 0x31, &values) ||
          !values.len || seq.len)
      {
         return 0;
      }
      encoded.len -= list.len;
      if (previous.len)
      {
         size_t common = previous.len < encoded.len ? previous.len : encoded.len;
         int order = memcmp(previous.data, encoded.data, common);
         if (order > 0 || (!order && previous.len >= encoded.len))
         {
            return 0;
         }
      }
      previous = encoded;
      unsigned type = oid.data[sizeof(attributePrefix)];
      if (type == 3 && !(seen & 1) && readOid(&values, dataOid, sizeof(dataOid)))
      {
         seen |= 1;
      }
      else if (type == 4 && !(seen & 2) && takeElement(&values, 4, &cms->digest) && cms->digest.len == 32)
      {
         seen |= 2;
      }
      else if (type == 5 && !(seen & 4))
      {
         /* The signed time is metadata. Trust validation uses the local clock. */
         U8 tag = values.data[0];
         if ((tag != 0x17 && tag != 0x18) || !takeElement(&values, tag, &value) ||
             value.len != (tag == 0x17 ? 13u : 15u) || value.data[value.len - 1] != 'Z')
         {
            return 0;
         }
         for (size_t i = 0; i + 1 < value.len; i++)
         {
            if (value.data[i] < '0' || value.data[i] > '9')
            {
               return 0;
            }
         }
         cms->signingTime = value;
         cms->signingTimeIndex = index;
         seen |= 4;
      }
      else
      {
         return 0;
      }
      index++;
      if (values.len)
      {
         return 0;
      }
   }
   return (seen & 3) == 3;
}

static int parseSignedData(SharkSslOsslSignedData* cms, const U8* der, size_t length)
{
   DerView input = {der, length}, outer, explicitContent, sd, digs, content, bag, signers;
   DerView si, sid, issuer, serial, name;
   memset(cms, 0, sizeof(*cms));
   if (!der || !takeElement(&input, 0x30, &outer) || input.len ||
       !readOid(&outer, sharkssl_oid_signedData, sizeof(sharkssl_oid_signedData)) ||
       !takeElement(&outer, 0xa0, &explicitContent) || outer.len ||
       !takeElement(&explicitContent, 0x30, &sd) || explicitContent.len || !versionOne(&sd) ||
       !takeElement(&sd, 0x31, &digs) ||
       !algorithm(&digs, sharkssl_oid_sha256, sizeof(sharkssl_oid_sha256)) || digs.len ||
       !takeElement(&sd, 0x30, &content) || !readOid(&content, dataOid, sizeof(dataOid)) || content.len ||
       !takeElement(&sd, 0xa0, &bag) || !takeElement(&sd, 0x31, &signers) || sd.len ||
       !takeElement(&signers, 0x30, &si) || signers.len || !versionOne(&si) || !takeElement(&si, 0x30, &sid))
   {
      return 0;
   }
   issuer = sid;
   if (!takeElement(&sid, 0x30, &name) || !name.len)
   {
      return 0;
   }
   issuer.len -= sid.len;
   if (!takeElement(&sid, 2, &serial) || sid.len || !serial.len || serial.data[0] & 0x80 ||
       !algorithm(&si, sharkssl_oid_sha256, sizeof(sharkssl_oid_sha256)) || !attributes(cms, &si) ||
       !algorithm(&si, sharkssl_oid_rsaEncryption, sizeof(sharkssl_oid_rsaEncryption)) ||
       !takeElement(&si, 4, &cms->signature) || !cms->signature.len || cms->signature.len > 65535 || si.len)
   {
      return 0;
   }
   if (serial.len > 1 && !serial.data[0])
   {
      if (!(serial.data[1] & 0x80))
      {
         return 0;
      }
      serial.data++;
      serial.len--;
   }
   int found = 0;
   while (bag.len)
   {
      DerView cert = bag, body;
      SharkSslCertInfo info;
      if (cms->count == sizeof(cms->certs) / sizeof(cms->certs[0]) || !takeElement(&bag, 0x30, &body))
      {
         return 0;
      }
      cert.len -= bag.len;
      if (cert.len > 32767 || SharkSslCertInfo_parseCert(&info, cert.data, (U32)cert.len))
      {
         return 0;
      }
      cms->certs[cms->count].data = cert.data;
      cms->certs[cms->count].length = (U16)cert.len;
      if (same(issuer, info.issuerNameDER, info.issuerNameDERLen) && same(serial, info.sn, info.snLen))
      {
         if (found)
         {
            return 0;
         }
         cms->signer = cms->count;
         found = 1;
      }
      cms->count++;
   }
   return found;
}

static int verifySignature(const SharkSslOsslSignedData* cms, const U8 digest[32])
{
   const SharkSslCertDER* signer = &cms->certs[cms->signer];
   SharkSslCertParam cert;
   SharkSslSignParam params = {0};
   SharkSslSignature sig = {0};
   SharkSslSha256Ctx hash;
   const U8 setTag = 0x31;
   /* RFC 5652 section 5.4 authenticates the DER SET OF encoding,
      including its length, in place of SignerInfo's implicit [0] tag. */
   if (!same(cms->digest, digest, 32) || cms->attrs.len > 0xffffffffU ||
       SharkSslCertParam_parseCert(&cert, (U8*)signer->data, signer->length, NULL) ||
       SharkSslSha256Ctx_constructor(&hash) || SharkSslSha256Ctx_append(&hash, &setTag, 1) ||
       SharkSslSha256Ctx_append(&hash, cms->attrs.data + 1, (U32)cms->attrs.len - 1) ||
       SharkSslSha256Ctx_finish(&hash, sig.hash))
   {
      return 0;
   }
   sig.signature = (U8*)cms->signature.data;
   sig.signLen = (U16)cms->signature.len;
   sig.signatureAlgo = SHARKSSL_SIGNATUREALGORITHM_RSA;
   sig.hashAlgo = SHARKSSL_HASHID_SHA256;
   params.pCertKey = &cert.certKey;
   return SharkSslSignParam_verifyCertSignature(&params, &sig, 1) == 0;
}


#if SHARKSSL_OSSL_ENABLE_CMS_READER
struct SharkSslOsslTimeAttribute
{
   ASN1_TIME time;
   ASN1_TYPE type;
};
struct SharkSslOsslSignerInfo
{
   X509_ATTRIBUTE attribute;
   int timeIndex;
};
struct stack_st_CMS_SignerInfo
{
   CMS_SignerInfo signer;
};
#endif

struct SharkSslOsslCmsInfo
{
#if SHARKSSL_OSSL_ENABLE_CMS_READER
   STACK_OF(CMS_SignerInfo) infos;
   ASN1_OCTET_STRING* inlineContent;
#endif
   SharkSslOsslSignedData signedData;
   STACK_OF(X509) * certificates;
   U8* der;
   int verified;
};
void CMS_ContentInfo_free(CMS_ContentInfo* cms)
{
   if (cms)
   {
      sk_X509_pop_free(cms->certificates, X509_free);
      OPENSSL_free(cms->der);
      OPENSSL_free(cms);
   }
}
CMS_ContentInfo* d2i_CMS_bio(BIO* bio, CMS_ContentInfo** out)
{
   BUF_MEM* input = NULL;
   if (!bio || BIO_method_type(bio) != BIO_TYPE_MEM || BIO_get_mem_ptr(bio, &input) != 1 || !input ||
       !input->length || input->length > 2 * 1024 * 1024)
   {
      return NULL;
   }
   int size = (int)input->length;
   CMS_ContentInfo* cms = OPENSSL_zalloc(sizeof(*cms));
   if (!cms)
   {
      return NULL;
   }
   cms->der = OPENSSL_malloc((size_t)size);
   if (!cms->der || BIO_read(bio, cms->der, (int)size) != size ||
       !parseSignedData(&cms->signedData, cms->der, (size_t)size))
   {
      goto fail;
   }
#if SHARKSSL_OSSL_ENABLE_CMS_READER
   X509_ATTRIBUTE* attr = &cms->infos.signer.attribute;
   cms->infos.signer.timeIndex = cms->signedData.signingTime.len ? cms->signedData.signingTimeIndex : -1;
   attr->time.data = cms->signedData.signingTime.data;
   attr->time.length = (int)cms->signedData.signingTime.len;
   attr->time.type = attr->time.length == 13 ? 23 : 24;
   attr->type.value.utctime = &attr->time;
#endif
   cms->certificates = SharkSslOsslCms_newStack(cms->signedData.count);
   if (!cms->certificates)
   {
      goto fail;
   }
   for (U16 i = 0; i < cms->signedData.count; i++)
   {
      SharkSslCertInfo info;
      SharkSslCertDER cert = cms->signedData.certs[i];
      if (SharkSslCertInfo_parseCert(&info, cert.data, cert.length))
      {
         goto fail;
      }
      X509* x = SharkSslOsslX509_fromCertInfo(&info, i == cms->signedData.signer);
      if (!x)
      {
         goto fail;
      }
      cms->certificates->items[cms->certificates->count++] = x;
   }
   if (out)
   {
      CMS_ContentInfo_free(*out);
      *out = cms;
   }
   return cms;
fail:
   CMS_ContentInfo_free(cms);
   ERR_raise(ERR_LIB_CMS, ERR_R_UNSUPPORTED);
   return NULL;
}
int CMS_is_detached(CMS_ContentInfo* cms)
{
   return cms != NULL;
}
STACK_OF(X509) * CMS_get0_signers(CMS_ContentInfo* cms)
{
   if (!cms || !cms->verified)
   {
      return NULL;
   }
   STACK_OF(X509)* result = SharkSslOsslCms_newStack(1);
   if (result)
   {
      result->items[result->count++] = cms->certificates->items[cms->signedData.signer];
   }
   return result;
}
STACK_OF(X509) * CMS_get1_certs(CMS_ContentInfo* cms)
{
   if (!cms)
   {
      return NULL;
   }
   STACK_OF(X509)* copy = SharkSslOsslCms_newStack(cms->signedData.count);
   if (copy)
   {
      for (U16 i = 0; i < cms->signedData.count; i++)
      {
         X509* cert = cms->certificates->items[i];
         if (!X509_up_ref(cert))
         {
            sk_X509_pop_free(copy, X509_free);
            return NULL;
         }
         copy->items[copy->count++] = cert;
      }
   }
   return copy;
}
int CMS_verify(CMS_ContentInfo* cms, STACK_OF(X509) * certs, X509_STORE* store, BIO* content, BIO* out,
               unsigned int flags)
{
   if (!cms)
   {
      return 0;
   }
   cms->verified = 0;
   if (!store || certs || out || (flags != CMS_BINARY && flags != (CMS_BINARY | CMS_DETACHED)) || !content ||
       BIO_method_type(content) != BIO_TYPE_MEM)
   {
      return 0;
   }
   U8 digest[32], buffer[4096];
   SharkSslSha256Ctx hash;
   X509_STORE_CTX* ctx;
   if (SharkSslSha256Ctx_constructor(&hash))
   {
      goto fail;
   }
   while (!BIO_eof(content))
   {
      int n = BIO_read(content, buffer, sizeof(buffer));
      if (n <= 0 || SharkSslSha256Ctx_append(&hash, buffer, (U32)n))
      {
         goto fail;
      }
   }
   if (SharkSslSha256Ctx_finish(&hash, digest) || !verifySignature(&cms->signedData, digest))
   {
      goto fail;
   }
   ctx = X509_STORE_CTX_new();
   if (!ctx)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_CMS, ERR_R_MALLOC_FAILURE);
   }
   if (X509_STORE_CTX_init(ctx, store, cms->certificates->items[cms->signedData.signer], cms->certificates) &&
       X509_verify_cert(ctx))
   {
      cms->verified = store->cmsPurpose || SharkSslOsslCms_signingPurpose(store, ctx->verified);
   }
   X509_STORE_CTX_free(ctx);
   if (cms->verified)
   {
      return 1;
   }
   return SHARKSSL_OSSL_FAIL(ERR_LIB_CMS, CMS_R_CERTIFICATE_VERIFY_ERROR);
fail:
   ERR_raise(ERR_LIB_CMS, CMS_R_VERIFICATION_FAILURE);
   return 0;
}
#if SHARKSSL_OSSL_ENABLE_CMS_READER
int CMS_ContentInfo_print_ctx(BIO* bio, const CMS_ContentInfo* cms, int indent, const ASN1_PCTX* ctx)
{
   if (!cms || !bio || ctx || indent < 0 || indent > 128)
   {
      return 0;
   }
   return BIO_printf(bio, "%*sCMS SignedData: detached RSA/SHA-256, one signer, %u certificates\n",
                     indent, "", (unsigned int)cms->signedData.count) > 0;
}
ASN1_OCTET_STRING** CMS_get0_content(CMS_ContentInfo* cms)
{
   return cms ? &cms->inlineContent : NULL;
}
STACK_OF(CMS_SignerInfo) * CMS_get0_SignerInfos(CMS_ContentInfo* cms)
{
   return cms ? &cms->infos : NULL;
}
CMS_SignerInfo* sk_CMS_SignerInfo_value(const STACK_OF(CMS_SignerInfo) * infos, int index)
{
   return infos && index == 0 ? (CMS_SignerInfo*)&infos->signer : NULL;
}
int CMS_signed_get_attr_by_NID(const CMS_SignerInfo* signer, int nid, int previous)
{
   return signer && nid == NID_pkcs9_signingTime && signer->timeIndex > previous ? signer->timeIndex : -1;
}
X509_ATTRIBUTE* CMS_signed_get_attr(const CMS_SignerInfo* signer, int index)
{
   return signer && index >= 0 && index == signer->timeIndex ? (X509_ATTRIBUTE*)&signer->attribute : NULL;
}
ASN1_TYPE* X509_ATTRIBUTE_get0_type(X509_ATTRIBUTE* attr, int index)
{
   /* RAUC 1.13 dereferences the result unconditionally when using the
      optional signing time. An absent value must reach its conversion
      error path without supplying a usable verification timestamp. */
   static ASN1_TYPE absent;
   if (!attr && index == 0)
   {
      return &absent;
   }
   return attr && index == 0 ? &attr->type : NULL;
}
#endif
#endif
