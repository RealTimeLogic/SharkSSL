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
 *   $Id: x509v3.h 7156 2026-12-12 08:46:15Z gianluca $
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
 *   Certificate identity checks.
 */

#ifndef _SharkSslOsslX509v3_h
#define _SharkSslOsslX509v3_h
#include <openssl/x509.h>
#if SHARKSSL_OSSL_HAS_TLS
#include <openssl/crypto.h>
#include <stddef.h>
#define X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT    0x01
#define X509_CHECK_FLAG_NO_WILDCARDS            0x02
#define X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS    0x04
#define X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS   0x08
#define X509_CHECK_FLAG_SINGLE_LABEL_SUBDOMAINS 0x10
#define X509_CHECK_FLAG_NEVER_CHECK_SUBJECT     0x20
#define X509_check_host SharkSslOssl_X509_check_host
#define X509_check_ip SharkSslOssl_X509_check_ip
#define X509_check_ip_asc SharkSslOssl_X509_check_ip_asc
#ifdef __cplusplus
extern "C" {
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#define a2i_IPADDRESS SharkSslOssl_a2i_IPADDRESS
ASN1_OCTET_STRING* a2i_IPADDRESS(const char* address);
#endif
#if SHARKSSL_ENABLE_CERT_X509_METADATA
#ifndef STACK_OF
#define STACK_OF(type) struct stack_st_##type
#endif
#define NID_subject_alt_name       85
#define NID_certificate_policies   89
#define GEN_OTHERNAME              0
#define GEN_EMAIL                  1
#define GEN_DNS                    2
#define GEN_X400                   3
#define GEN_DIRNAME                4
#define GEN_EDIPARTY               5
#define GEN_URI                    6
#define GEN_IPADD                  7
#define GEN_RID                    8
typedef struct SharkSslOsslGeneralName
{
   int type;
   union
   {
      ASN1_STRING* ia5;
      ASN1_STRING* rfc822Name;
      ASN1_STRING* dNSName;
      ASN1_STRING* uniformResourceIdentifier;
      ASN1_STRING* iPAddress;
      ASN1_OCTET_STRING* ip;
      ASN1_OBJECT* registeredID;
      ASN1_OBJECT* rid;
      X509_NAME* directoryName;
      X509_NAME* dirn;
   } d;
} GENERAL_NAME;
typedef struct SharkSslOsslPolicyInfo
{
   ASN1_OBJECT* policyid;
} POLICYINFO;
typedef STACK_OF(GENERAL_NAME) GENERAL_NAMES;
#if SHARKSSL_OSSL_ENABLE_COMPAT11
typedef struct { ASN1_OBJECT* method; GENERAL_NAME* location; } ACCESS_DESCRIPTION;
typedef STACK_OF(ACCESS_DESCRIPTION) AUTHORITY_INFO_ACCESS;
typedef struct { int type; union { GENERAL_NAMES* fullname; } name; } DIST_POINT_NAME;
typedef struct { DIST_POINT_NAME* distpoint; ASN1_BIT_STRING* reasons; GENERAL_NAMES* CRLissuer; } DIST_POINT;
typedef STACK_OF(DIST_POINT) CRL_DIST_POINTS;
#define sk_ACCESS_DESCRIPTION_num SharkSslOssl_sk_ACCESS_DESCRIPTION_num
#define sk_ACCESS_DESCRIPTION_value SharkSslOssl_sk_ACCESS_DESCRIPTION_value
#define sk_DIST_POINT_num SharkSslOssl_sk_DIST_POINT_num
#define sk_DIST_POINT_value SharkSslOssl_sk_DIST_POINT_value
#define AUTHORITY_INFO_ACCESS_free SharkSslOssl_AUTHORITY_INFO_ACCESS_free
#define CRL_DIST_POINTS_free SharkSslOssl_CRL_DIST_POINTS_free
#define GENERAL_NAME_print SharkSslOssl_GENERAL_NAME_print
int sk_ACCESS_DESCRIPTION_num(const AUTHORITY_INFO_ACCESS* list);
ACCESS_DESCRIPTION* sk_ACCESS_DESCRIPTION_value(const AUTHORITY_INFO_ACCESS* list, int index);
int sk_DIST_POINT_num(const CRL_DIST_POINTS* list);
DIST_POINT* sk_DIST_POINT_value(const CRL_DIST_POINTS* list, int index);
void AUTHORITY_INFO_ACCESS_free(AUTHORITY_INFO_ACCESS* list);
void CRL_DIST_POINTS_free(CRL_DIST_POINTS* list);
int GENERAL_NAME_print(BIO* bio, const GENERAL_NAME* name);
#endif
typedef STACK_OF(POLICYINFO) CERTIFICATEPOLICIES;
#define sk_GENERAL_NAME_num SharkSslOssl_sk_GENERAL_NAME_num
#define sk_GENERAL_NAME_value SharkSslOssl_sk_GENERAL_NAME_value
#define sk_GENERAL_NAME_pop_free SharkSslOssl_sk_GENERAL_NAME_pop_free
#define GENERAL_NAME_free SharkSslOssl_GENERAL_NAME_free
#define GENERAL_NAMES_free SharkSslOssl_GENERAL_NAMES_free
#define sk_POLICYINFO_num SharkSslOssl_sk_POLICYINFO_num
#define sk_POLICYINFO_value SharkSslOssl_sk_POLICYINFO_value
#define sk_POLICYINFO_pop_free SharkSslOssl_sk_POLICYINFO_pop_free
#define POLICYINFO_free SharkSslOssl_POLICYINFO_free
#define CERTIFICATEPOLICIES_free SharkSslOssl_CERTIFICATEPOLICIES_free
#define OBJ_obj2txt SharkSslOssl_OBJ_obj2txt
#define i2t_ASN1_OBJECT(buf,size,obj) OBJ_obj2txt((buf),(size),(obj),0)
/* X509_get_ext_d2i returns an owned stack. Entries live until its release. */
int sk_GENERAL_NAME_num(const GENERAL_NAMES* names);
GENERAL_NAME* sk_GENERAL_NAME_value(const GENERAL_NAMES* names, int index);
void sk_GENERAL_NAME_pop_free(GENERAL_NAMES* names, void (*release)(GENERAL_NAME*));
void GENERAL_NAME_free(GENERAL_NAME* name);
void GENERAL_NAMES_free(GENERAL_NAMES* names);
int sk_POLICYINFO_num(const CERTIFICATEPOLICIES* policies);
POLICYINFO* sk_POLICYINFO_value(const CERTIFICATEPOLICIES* policies, int index);
void sk_POLICYINFO_pop_free(CERTIFICATEPOLICIES* policies, void (*release)(POLICYINFO*));
void POLICYINFO_free(POLICYINFO* policy);
void CERTIFICATEPOLICIES_free(CERTIFICATEPOLICIES* policies);
int OBJ_obj2txt(char* buffer, int size, const ASN1_OBJECT* object, int numeric);
#endif
#if SHARKSSL_OSSL_ENABLE_PEER_NAMES
/* Immutable DNS and IP subject alternative names, owned by the X509 snapshot. */
typedef struct SharkSslOsslPeerName
{
   int type;
   ASN1_STRING value; /* DNS data also has a trailing NUL. */
} SharkSslOsslPeerName;
#define SHARKSSL_OSSL_PEER_DNS 2
#define SHARKSSL_OSSL_PEER_IP 7
int SharkSslOssl_X509_peer_name_count(const X509* cert);
const SharkSslOsslPeerName* SharkSslOssl_X509_peer_name(const X509* cert, int index);
#endif
int X509_check_host(X509* cert, const char* name, size_t length,
                    unsigned int flags, char** peername);
int X509_check_ip(X509* cert, const unsigned char* address, size_t length,
                  unsigned int flags);
int X509_check_ip_asc(X509* cert, const char* address, unsigned int flags);

#if SHARKSSL_OSSL_ENABLE_COMPAT11
#define X509_PURPOSE_SSL_CLIENT 1
#define X509_PURPOSE_SSL_SERVER 2
#define NS_SSL_CLIENT 0x80
#define NS_SSL_SERVER 0x40
typedef STACK_OF(ASN1_OBJECT) EXTENDED_KEY_USAGE;
#define X509_check_purpose SharkSslOssl_X509_check_purpose
int X509_check_purpose(X509 *cert, int purpose, int ca);
#define X509V3_EXT_print SharkSslOssl_X509V3_EXT_print
int X509V3_EXT_print(BIO*, X509_EXTENSION*, unsigned long, int);
#endif

#if SHARKSSL_OSSL_ENABLE_CMS
#include <stdint.h>
typedef struct SharkSslOsslPurpose X509_PURPOSE;
#define X509_TRUST_OBJECT_SIGN 5
#define EXFLAG_KUSAGE 0x2
#define EXFLAG_XKUSAGE 0x4
#define KU_DIGITAL_SIGNATURE 0x80
#define XKU_CODE_SIGN 0x8
#define X509_PURPOSE_get_count SharkSslOssl_X509_PURPOSE_get_count
#define X509_PURPOSE_get_by_id SharkSslOssl_X509_PURPOSE_get_by_id
#define X509_PURPOSE_get_by_sname SharkSslOssl_X509_PURPOSE_get_by_sname
#define X509_PURPOSE_get0 SharkSslOssl_X509_PURPOSE_get0
#define X509_PURPOSE_get_id SharkSslOssl_X509_PURPOSE_get_id
#define X509_PURPOSE_add SharkSslOssl_X509_PURPOSE_add
#define X509_check_ca SharkSslOssl_X509_check_ca
#define X509_get_extension_flags SharkSslOssl_X509_get_extension_flags
#define X509_get_key_usage SharkSslOssl_X509_get_key_usage
#define X509_get_extended_key_usage SharkSslOssl_X509_get_extended_key_usage
int X509_PURPOSE_get_count(void);
int X509_PURPOSE_get_by_id(int id);
int X509_PURPOSE_get_by_sname(const char* name);
X509_PURPOSE* X509_PURPOSE_get0(int index);
int X509_PURPOSE_get_id(const X509_PURPOSE* purpose);
int X509_PURPOSE_add(int id, int trust, int flags, int (*check)(const X509_PURPOSE*,const X509*,int),
                     const char* name, const char* shortName, void* arg);
int X509_check_ca(X509* cert);
uint32_t X509_get_extension_flags(X509* cert);
uint32_t X509_get_key_usage(X509* cert);
uint32_t X509_get_extended_key_usage(X509* cert);
#endif
#ifdef __cplusplus
}
#endif
#endif
#if SHARKSSL_OSSL_ENABLE_CMS_READER
#include <openssl/bn.h>
#define i2s_ASN1_INTEGER(method,num) BN_bn2dec(num)
#endif

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* OpenSSL's v3_ext_ctx. CFFI reads issuer_cert and subject_cert. */
typedef struct SharkSslOsslX509v3Ctx
{
   int flags;
   X509* issuer_cert;
   X509* subject_cert;
   X509_REQ* subject_req;
   X509_CRL* crl;
   void* db_meth;
   void* db;
} X509V3_CTX;
#define X509_PURPOSE_NS_SSL_SERVER 3
#define X509_PURPOSE_SMIME_SIGN 4
#define X509_PURPOSE_SMIME_ENCRYPT 5
#define X509_PURPOSE_CRL_SIGN 6
#define X509_PURPOSE_ANY 7
#define X509_PURPOSE_OCSP_HELPER 8
#define X509_PURPOSE_TIMESTAMP_SIGN 9
#endif

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#ifdef __cplusplus
extern "C" {
#endif
void X509V3_set_ctx(X509V3_CTX* ctx, X509* issuer, X509* subject, X509_REQ* req, X509_CRL* crl, int flags);
void X509V3_set_ctx_nodb(X509V3_CTX* ctx);
X509_EXTENSION* X509V3_EXT_nconf(CONF* conf, X509V3_CTX* ctx, const char* name, const char* value);
void* X509V3_EXT_d2i(X509_EXTENSION* ext);
#ifdef __cplusplus
}
#endif
#endif

#endif
