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
 *   $Id: cms.h 7111 2026-12-06 22:04:33Z wini $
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

#ifndef SHARKSSL_OPENSSL_CMS_H
#define SHARKSSL_OPENSSL_CMS_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_CMS
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#if !SHARKSSL_OSSL_ENABLE_COMPAT11 || !SHARKSSL_ENABLE_SIGNER_CHAIN
#error The CMS reader requires the hosted certificate adapter and offline signer paths
#endif
typedef struct SharkSslOsslCmsInfo CMS_ContentInfo;
#include <openssl/opensslv.h>
#define CMS_R_CERTIFICATE_VERIFY_ERROR 100
#define CMS_R_VERIFICATION_FAILURE 158
#define CMS_DETACHED 0x40
#define CMS_BINARY 0x80
#define d2i_CMS_bio SharkSslOssl_d2i_CMS_bio
#define CMS_ContentInfo_free SharkSslOssl_CMS_ContentInfo_free
#define CMS_get1_certs SharkSslOssl_CMS_get1_certs
#define CMS_get0_signers SharkSslOssl_CMS_get0_signers
#define CMS_is_detached SharkSslOssl_CMS_is_detached
#define CMS_verify SharkSslOssl_CMS_verify
#ifdef __cplusplus
extern "C"
{
#endif
   CMS_ContentInfo* d2i_CMS_bio(BIO* bio, CMS_ContentInfo** out);
   void CMS_ContentInfo_free(CMS_ContentInfo* cms);
   STACK_OF(X509) * CMS_get1_certs(CMS_ContentInfo* cms);
   STACK_OF(X509) * CMS_get0_signers(CMS_ContentInfo* cms);
   int CMS_is_detached(CMS_ContentInfo* cms);
   int CMS_verify(CMS_ContentInfo* cms, STACK_OF(X509) * certs, X509_STORE* store, BIO* content, BIO* out,
                  unsigned int flags);
#ifdef __cplusplus
}
#endif
#endif
#if SHARKSSL_OSSL_ENABLE_CMS_READER
#include <openssl/sha.h>
typedef struct SharkSslOsslSignerInfo CMS_SignerInfo;
typedef struct SharkSslOsslRecipientInfo CMS_RecipientInfo;
typedef struct SharkSslOsslRecipientKey CMS_RecipientEncryptedKey;
struct stack_st_CMS_SignerInfo;
struct stack_st_CMS_RecipientInfo;
struct stack_st_CMS_RecipientEncryptedKey;
#define NID_pkcs9_signingTime 52
#define NID_pkcs7_signed 22
#define NID_pkcs7_enveloped 23
#define CMS_NOSMIMECAP 0x200
#define CMS_RECIPINFO_TRANS 0
#define CMS_RECIPINFO_AGREE 1
/* Detached SignedData has no inline content or recipients. EnvelopedData
   is rejected by d2i_CMS_bio, before a recipient can be inspected. */
#define CMS_get0_RecipientInfos(c) ((STACK_OF(CMS_RecipientInfo)*)0)
#define sk_CMS_RecipientInfo_num(s) (-1)
#define sk_CMS_RecipientInfo_value(s, i) ((CMS_RecipientInfo*)0)
#define CMS_RecipientInfo_type(r) (-1)
#define CMS_RecipientInfo_kari_get0_alg(r, a, u) SHARKSSL_OSSL_UNAVAILABLE(int)
#define CMS_RecipientInfo_kari_get0_reks(r) SHARKSSL_OSSL_UNAVAILABLE(STACK_OF(CMS_RecipientEncryptedKey)*)
#define CMS_RecipientInfo_ktri_get0_signer_id(r, k, i, s) SHARKSSL_OSSL_UNAVAILABLE(int)
#define CMS_RecipientInfo_ktri_get0_algs(r, p, c, a) SHARKSSL_OSSL_UNAVAILABLE(int)
#define sk_CMS_RecipientEncryptedKey_num(s) (-1)
#define sk_CMS_RecipientEncryptedKey_value(s, i) ((CMS_RecipientEncryptedKey*)0)
#define CMS_RecipientEncryptedKey_get0_id(r, k, t, o, i, s) SHARKSSL_OSSL_UNAVAILABLE(int)
#define CMS_sign(x, k, c, b, f) SHARKSSL_OSSL_UNAVAILABLE(CMS_ContentInfo*)
#define CMS_encrypt(r, b, c, f) SHARKSSL_OSSL_UNAVAILABLE(CMS_ContentInfo*)
#define CMS_decrypt(c, k, x, in, out, f) SHARKSSL_OSSL_UNAVAILABLE(int)
#define i2d_CMS_bio(b, c) SHARKSSL_OSSL_UNAVAILABLE(int)
typedef struct SharkSslOsslPrintContext ASN1_PCTX;
#define CMS_ContentInfo_print_ctx SharkSslOssl_CMS_ContentInfo_print_ctx
#define CMS_get0_type SharkSslOssl_CMS_get0_type
#define CMS_get0_content SharkSslOssl_CMS_get0_content
#define CMS_get0_SignerInfos SharkSslOssl_CMS_get0_SignerInfos
#define sk_CMS_SignerInfo_value SharkSslOssl_sk_CMS_SignerInfo_value
#define CMS_signed_get_attr_by_NID SharkSslOssl_CMS_signed_get_attr_by_NID
#define CMS_signed_get_attr SharkSslOssl_CMS_signed_get_attr
#ifdef __cplusplus
extern "C"
{
#endif
   int CMS_ContentInfo_print_ctx(BIO* bio, const CMS_ContentInfo* cms, int indent, const ASN1_PCTX* ctx);
   const ASN1_OBJECT* CMS_get0_type(const CMS_ContentInfo* cms);
   ASN1_OCTET_STRING** CMS_get0_content(CMS_ContentInfo* cms);
   STACK_OF(CMS_SignerInfo) * CMS_get0_SignerInfos(CMS_ContentInfo* cms);
   CMS_SignerInfo* sk_CMS_SignerInfo_value(const STACK_OF(CMS_SignerInfo) * infos, int index);
   int CMS_signed_get_attr_by_NID(const CMS_SignerInfo* signer, int nid, int previous);
   X509_ATTRIBUTE* CMS_signed_get_attr(const CMS_SignerInfo* signer, int index);
#ifdef __cplusplus
}
#endif

#endif

#endif
