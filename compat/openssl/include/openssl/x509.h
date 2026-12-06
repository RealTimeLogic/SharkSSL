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
 *   $Id: x509.h 7111 2026-12-06 22:04:33Z wini $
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
 *   Metadata-only certificate inspection.
 */

#ifndef SHARKSSL_EXPERIMENT_OPENSSL_X509_H
#define SHARKSSL_EXPERIMENT_OPENSSL_X509_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <time.h>
#include <openssl/crypto.h>
#include <openssl/objects.h>
#endif
#if SHARKSSL_OSSL_HAS_TLS
#include <openssl/asn1.h>
#include <openssl/x509_vfy.h>
#include <openssl/obj_mac.h>
#if SHARKSSL_ENABLE_CERT_DER
#define i2d_X509 SharkSslOssl_i2d_X509
#endif
#if SHARKSSL_OSSL_HAS_EVP_HASH
#define X509_digest SharkSslOssl_X509_digest
#endif
#define X509_up_ref SharkSslOssl_X509_up_ref
#define X509_free SharkSslOssl_X509_free
#define X509_get_X509_PUBKEY SharkSslOssl_X509_get_X509_PUBKEY
#define i2d_X509_PUBKEY SharkSslOssl_i2d_X509_PUBKEY
#define X509_get_version SharkSslOssl_X509_get_version
#define X509_get0_serialNumber SharkSslOssl_X509_get0_serialNumber
#define X509_get0_notBefore SharkSslOssl_X509_get0_notBefore
#define X509_get0_notAfter SharkSslOssl_X509_get0_notAfter
#define X509_get_subject_name SharkSslOssl_X509_get_subject_name
#define X509_get_issuer_name SharkSslOssl_X509_get_issuer_name
#define X509_NAME_entry_count SharkSslOssl_X509_NAME_entry_count
#define X509_NAME_get_index_by_NID SharkSslOssl_X509_NAME_get_index_by_NID
#define X509_NAME_get_entry SharkSslOssl_X509_NAME_get_entry
#define X509_NAME_ENTRY_get_data SharkSslOssl_X509_NAME_ENTRY_get_data
#if SHARKSSL_ENABLE_CERT_X509_METADATA
#define X509_NAME_oneline SharkSslOssl_X509_NAME_oneline
#define X509_get_ext_d2i SharkSslOssl_X509_get_ext_d2i
#endif
#ifdef __cplusplus
extern "C" {
#endif
/* Objects and all returned fields are immutable. See compat/x509.md for the
   retained-field, ordering, encoding and serial-number limitations. */
#if SHARKSSL_ENABLE_CERT_DER
int i2d_X509(const X509* cert, unsigned char** out);
#endif
#if SHARKSSL_OSSL_HAS_EVP_HASH
int X509_digest(const X509* cert, const EVP_MD* md, unsigned char* out, unsigned int* outLen);
#endif
int X509_up_ref(X509* cert);
void X509_free(X509* cert);
X509_PUBKEY* X509_get_X509_PUBKEY(const X509* cert);
int i2d_X509_PUBKEY(const X509_PUBKEY* key, unsigned char** out);
long X509_get_version(const X509* cert);
const ASN1_INTEGER* X509_get0_serialNumber(const X509* cert);
const ASN1_TIME* X509_get0_notBefore(const X509* cert);
const ASN1_TIME* X509_get0_notAfter(const X509* cert);
X509_NAME* X509_get_subject_name(const X509* cert);
X509_NAME* X509_get_issuer_name(const X509* cert);
int X509_NAME_entry_count(const X509_NAME* name);
int X509_NAME_get_index_by_NID(const X509_NAME* name, int nid, int lastpos);
X509_NAME_ENTRY* X509_NAME_get_entry(const X509_NAME* name, int position);
ASN1_STRING* X509_NAME_ENTRY_get_data(const X509_NAME_ENTRY* entry);
#if SHARKSSL_ENABLE_CERT_X509_METADATA
char* X509_NAME_oneline(const X509_NAME* name, char* buffer, int size);
void* X509_get_ext_d2i(const X509* cert, int nid, int* critical, int* index);
#endif

#if SHARKSSL_OSSL_ENABLE_COMPAT11
#define XN_FLAG_SEP_CPLUS_SPC (2UL << 16)
#define XN_FLAG_FN_SN 0
#define XN_FLAG_RFC2253 0x1110317UL
#if SHARKSSL_OSSL_ENABLE_SHA1
#define X509_subject_name_hash SharkSslOssl_X509_subject_name_hash
unsigned long X509_subject_name_hash(const X509* cert);
#endif
#define X509_get_serialNumber(x) ((ASN1_INTEGER*)X509_get0_serialNumber(x))
typedef struct { X509 *x509; X509_CRL *crl; } X509_INFO;
struct stack_st_X509_INFO { X509_INFO **items; int count; };
struct stack_st_X509;
struct stack_st_X509_NAME;
#define X509_INFO_free SharkSslOssl_X509_INFO_free
#define d2i_X509_bio SharkSslOssl_d2i_X509_bio
#define i2d_X509_bio SharkSslOssl_i2d_X509_bio
X509* d2i_X509_bio(BIO* bio, X509** out);
int i2d_X509_bio(BIO* bio, const X509* cert);
#define sk_X509_INFO_pop_free SharkSslOssl_sk_X509_INFO_pop_free
#define X509_cmp_time SharkSslOssl_X509_cmp_time
#define X509_get_pubkey SharkSslOssl_X509_get_pubkey
#define X509_get_signature_nid SharkSslOssl_X509_get_signature_nid
#define X509_NAME_ENTRY_get_object SharkSslOssl_X509_NAME_ENTRY_get_object
#define X509_NAME_ENTRY_set SharkSslOssl_X509_NAME_ENTRY_set
int X509_NAME_ENTRY_set(const X509_NAME_ENTRY* entry);
#define X509_NAME_get_index_by_OBJ SharkSslOssl_X509_NAME_get_index_by_OBJ
#define X509_NAME_print_ex SharkSslOssl_X509_NAME_print_ex
#if SHARKSSL_ENABLE_CERT_X509_METADATA
#define i2d_X509_NAME SharkSslOssl_i2d_X509_NAME
int i2d_X509_NAME(const X509_NAME* name, unsigned char** out);
#endif
void X509_INFO_free(X509_INFO *info);
void sk_X509_INFO_pop_free(STACK_OF(X509_INFO) *list, void (*release)(X509_INFO*));
int X509_cmp_time(const ASN1_TIME *value, const time_t *now);
EVP_PKEY *X509_get_pubkey(X509 *cert);
int X509_get_signature_nid(const X509 *cert);
ASN1_OBJECT *X509_NAME_ENTRY_get_object(const X509_NAME_ENTRY *entry);
int X509_NAME_get_index_by_OBJ(const X509_NAME *name, const ASN1_OBJECT *object, int previous);
int X509_NAME_print_ex(BIO *bio, const X509_NAME *name, int indent, unsigned long flags);
#define sk_X509_INFO_num(s) ((s)->count)
#define sk_X509_INFO_value(s,i) ((s)->items[i])
#define X509_NAME_cmp SharkSslOssl_X509_NAME_cmp
int X509_NAME_cmp(const X509_NAME*, const X509_NAME*);
#define X509_get_ext_by_NID SharkSslOssl_X509_get_ext_by_NID
#define X509_get_ext SharkSslOssl_X509_get_ext
int X509_get_ext_by_NID(const X509*, int, int);
X509_EXTENSION* X509_get_ext(const X509*, int);
#if !SHARKSSL_OSSL_ENABLE_CMS
#define sk_X509_num(s) 0
#define sk_X509_value(s,i) ((X509*)0)
#endif
#define sk_X509_NAME_new(cmp) SHARKSSL_OSSL_UNAVAILABLE(STACK_OF(X509_NAME)*)
#define sk_X509_NAME_find(s,n) (-1)
#define X509_NAME_dup(n) SHARKSSL_OSSL_UNAVAILABLE(X509_NAME*)
#define sk_X509_NAME_push(s,n) SHARKSSL_OSSL_UNAVAILABLE(int)
#define sk_X509_NAME_num(s) 0
#define X509_CRL_free(crl) OPENSSL_free(crl)
#endif

#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_TLS */

#if SHARKSSL_OSSL_ENABLE_CMS
#ifdef __cplusplus
extern "C" {
#endif
struct stack_st_X509;
#define sk_X509_num SharkSslOssl_sk_X509_num
#define sk_X509_value SharkSslOssl_sk_X509_value
#define sk_X509_free SharkSslOssl_sk_X509_free
#define sk_X509_pop_free SharkSslOssl_sk_X509_pop_free
#define X509_cmp SharkSslOssl_X509_cmp
int sk_X509_num(const STACK_OF(X509)* chain);
X509* sk_X509_value(const STACK_OF(X509)* chain, int index);
void sk_X509_free(STACK_OF(X509)* chain);
void sk_X509_pop_free(STACK_OF(X509)* chain, void (*release)(X509*));
int X509_cmp(const X509* left, const X509* right);
#ifdef __cplusplus
}
#endif
#endif

#if SHARKSSL_OSSL_ENABLE_CMS_READER
typedef struct { ASN1_OBJECT* algorithm; } X509_ALGOR;
typedef struct SharkSslOsslTimeAttribute X509_ATTRIBUTE;
#define X509_cmp_current_time(v) X509_cmp_time((v), NULL)
#define XN_FLAG_ONELINE 0x82031fUL
#define X509_print_ex(b,x,n,c) SHARKSSL_OSSL_UNAVAILABLE(int)
#define sk_X509_new_null SharkSslOssl_sk_X509_new_null
#define sk_X509_push SharkSslOssl_sk_X509_push
#define X509_ATTRIBUTE_get0_type SharkSslOssl_X509_ATTRIBUTE_get0_type
#ifdef __cplusplus
extern "C" {
#endif
STACK_OF(X509)* sk_X509_new_null(void);
int sk_X509_push(STACK_OF(X509)* stack, X509* cert);
ASN1_TYPE* X509_ATTRIBUTE_get0_type(X509_ATTRIBUTE* attr, int index);
#ifdef __cplusplus
}
#endif

#endif

#endif
