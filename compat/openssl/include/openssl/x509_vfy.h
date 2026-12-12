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
 *   $Id: x509_vfy.h 7156 2026-12-12 08:46:15Z gianluca $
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
 *   Certificate verification context.
 */

#ifndef SHARKSSL_EXPERIMENT_OPENSSL_X509_VFY_H
#define SHARKSSL_EXPERIMENT_OPENSSL_X509_VFY_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/crypto.h>
#endif
#if SHARKSSL_OSSL_HAS_TLS
#include <stddef.h>
#include <openssl/types.h>
#define X509_STORE_CTX_get_ex_data SharkSslOssl_X509_STORE_CTX_get_ex_data
#define X509_STORE_CTX_get_current_cert SharkSslOssl_X509_STORE_CTX_get_current_cert
#define X509_STORE_CTX_get_error_depth SharkSslOssl_X509_STORE_CTX_get_error_depth
#define X509_STORE_CTX_get_error SharkSslOssl_X509_STORE_CTX_get_error
#define X509_STORE_CTX_set_error SharkSslOssl_X509_STORE_CTX_set_error

#define X509_VERIFY_PARAM_set1_host SharkSslOssl_X509_VERIFY_PARAM_set1_host
#define X509_VERIFY_PARAM_set1_ip SharkSslOssl_X509_VERIFY_PARAM_set1_ip
#define X509_VERIFY_PARAM_set1_ip_asc SharkSslOssl_X509_VERIFY_PARAM_set1_ip_asc
#define X509_VERIFY_PARAM_set_hostflags SharkSslOssl_X509_VERIFY_PARAM_set_hostflags
#define X509_verify_cert_error_string SharkSslOssl_X509_verify_cert_error_string

#define X509_V_OK 0
#define X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT 2
#define X509_V_ERR_UNABLE_TO_GET_CRL 3
#define X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE 4
#define X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE 5
#define X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY 6
#define X509_V_ERR_CERT_SIGNATURE_FAILURE 7
#define X509_V_ERR_CRL_SIGNATURE_FAILURE 8
#define X509_V_ERR_CERT_NOT_YET_VALID 9
#define X509_V_ERR_CERT_HAS_EXPIRED 10
#define X509_V_ERR_CRL_NOT_YET_VALID 11
#define X509_V_ERR_CRL_HAS_EXPIRED 12
#define X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD 13
#define X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD 14
#define X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD 15
#define X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD 16
#define X509_V_ERR_OUT_OF_MEM 17
#define X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT 18
#define X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN 19
#define X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY 20
#define X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE 21
#define X509_V_ERR_CERT_CHAIN_TOO_LONG 22
#define X509_V_ERR_CERT_REVOKED 23
#define X509_V_ERR_PATH_LENGTH_EXCEEDED 25
#define X509_V_ERR_INVALID_PURPOSE 26
#define X509_V_ERR_CERT_UNTRUSTED 27
#define X509_V_ERR_CERT_REJECTED 28
#define X509_V_ERR_SUBJECT_ISSUER_MISMATCH 29
#define X509_V_ERR_AKID_SKID_MISMATCH 30
#define X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH 31
#define X509_V_ERR_KEYUSAGE_NO_CERTSIGN 32
#define X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER 33
#define X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION 34
#define X509_V_ERR_KEYUSAGE_NO_CRL_SIGN 35
#define X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION 36
#define X509_V_ERR_INVALID_NON_CA 37
#define X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED 38
#define X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE 39
#define X509_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED 40
#define X509_V_ERR_INVALID_EXTENSION 41
#define X509_V_ERR_INVALID_POLICY_EXTENSION 42
#define X509_V_ERR_NO_EXPLICIT_POLICY 43
#define X509_V_ERR_DIFFERENT_CRL_SCOPE 44
#define X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE 45
#define X509_V_ERR_UNNESTED_RESOURCE 46
#define X509_V_ERR_PERMITTED_VIOLATION 47
#define X509_V_ERR_EXCLUDED_VIOLATION 48
#define X509_V_ERR_SUBTREE_MINMAX 49
#define X509_V_ERR_APPLICATION_VERIFICATION 50
#define X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE 51
#define X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX 52
#define X509_V_ERR_UNSUPPORTED_NAME_SYNTAX 53
#define X509_V_ERR_HOSTNAME_MISMATCH 62
#define X509_V_ERR_IP_ADDRESS_MISMATCH 64
#define X509_V_ERR_INVALID_CA 79

#ifdef __cplusplus
extern "C" {
#endif
int X509_VERIFY_PARAM_set1_host(X509_VERIFY_PARAM* param, const char* name, size_t length);
int X509_VERIFY_PARAM_set1_ip(X509_VERIFY_PARAM* param, const unsigned char* address, size_t length);
int X509_VERIFY_PARAM_set1_ip_asc(X509_VERIFY_PARAM* param, const char* address);
void X509_VERIFY_PARAM_set_hostflags(X509_VERIFY_PARAM* param, unsigned int flags);
const char* X509_verify_cert_error_string(long error);
void* X509_STORE_CTX_get_ex_data(const X509_STORE_CTX* store, int idx);
X509* X509_STORE_CTX_get_current_cert(const X509_STORE_CTX* store);
int X509_STORE_CTX_get_error_depth(const X509_STORE_CTX* store);
int X509_STORE_CTX_get_error(const X509_STORE_CTX* store);
void X509_STORE_CTX_set_error(X509_STORE_CTX* store, int error);

#if SHARKSSL_OSSL_ENABLE_COMPAT11
#define X509_V_ERR_UNABLE_TO_GET_CRL 3
#define X509_LU_CRL 2
#define X509_V_FLAG_CRL_CHECK 4
#define X509_V_FLAG_CRL_CHECK_ALL 8
#define X509_FILETYPE_PEM 1
#define X509_FILETYPE_ASN1 2
#define X509_LU_X509 1
#define X509_get_default_cert_file_env() "SSL_CERT_FILE"
#define X509_get_default_cert_dir_env() "SSL_CERT_DIR"
#if defined(SHARKSSL_OSSL_DEFAULT_CA_FILE)
#define X509_get_default_cert_file() SHARKSSL_OSSL_DEFAULT_CA_FILE
#endif
/* This hosted profile loads a flat PEM bundle. */
#define X509_get_default_cert_dir() ""
#define X509_R_CERT_ALREADY_IN_HASH_TABLE 101
#define X509_V_FLAG_X509_STRICT 0x20UL
#define X509_V_FLAG_ALLOW_PROXY_CERTS 0x40UL
#define X509_V_FLAG_TRUSTED_FIRST 0x8000UL
struct stack_st_X509_OBJECT;
#define X509_STORE_add_cert SharkSslOssl_X509_STORE_add_cert
#define X509_STORE_set_flags SharkSslOssl_X509_STORE_set_flags
#define X509_STORE_add_crl SharkSslOssl_X509_STORE_add_crl
int X509_STORE_add_cert(X509_STORE *store, X509 *cert);
int X509_STORE_set_flags(X509_STORE *store, unsigned long flags);
int X509_STORE_add_crl(X509_STORE *store, X509_CRL *crl);
#define X509_LOOKUP_hash_dir() ((const void*)0)
#define X509_STORE_add_lookup(store,method) SHARKSSL_OSSL_UNAVAILABLE(X509_LOOKUP*)
#define X509_LOOKUP_add_dir(look,dir,type) SHARKSSL_OSSL_UNAVAILABLE(int)
#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS
#define X509_STORE_lock SharkSslOssl_X509_STORE_lock
#define X509_STORE_unlock SharkSslOssl_X509_STORE_unlock
#define X509_STORE_get0_objects SharkSslOssl_X509_STORE_get0_objects
#define X509_OBJECT_get_type SharkSslOssl_X509_OBJECT_get_type
#define X509_OBJECT_new SharkSslOssl_X509_OBJECT_new
#define X509_OBJECT_free SharkSslOssl_X509_OBJECT_free
#define X509_OBJECT_set1_X509 SharkSslOssl_X509_OBJECT_set1_X509
#define X509_OBJECT_get0_X509 SharkSslOssl_X509_OBJECT_get0_X509
#define sk_X509_OBJECT_deep_copy SharkSslOssl_sk_X509_OBJECT_deep_copy
#define sk_X509_OBJECT_pop_free SharkSslOssl_sk_X509_OBJECT_pop_free
#define sk_X509_OBJECT_num SharkSslOssl_sk_X509_OBJECT_num
#define sk_X509_OBJECT_value SharkSslOssl_sk_X509_OBJECT_value
#define sk_X509_OBJECT_delete SharkSslOssl_sk_X509_OBJECT_delete
int X509_STORE_lock(X509_STORE* store);
int X509_STORE_unlock(X509_STORE* store);
STACK_OF(X509_OBJECT)* X509_STORE_get0_objects(const X509_STORE* store);
X509_OBJECT* X509_OBJECT_new(void);
void X509_OBJECT_free(X509_OBJECT* object);
int X509_OBJECT_get_type(const X509_OBJECT* object);
int X509_OBJECT_set1_X509(X509_OBJECT* object, X509* cert);
X509* X509_OBJECT_get0_X509(const X509_OBJECT* object);
int sk_X509_OBJECT_num(const STACK_OF(X509_OBJECT)* objects);
X509_OBJECT* sk_X509_OBJECT_value(const STACK_OF(X509_OBJECT)* objects, int index);
X509_OBJECT* sk_X509_OBJECT_delete(STACK_OF(X509_OBJECT)* objects, int index);
STACK_OF(X509_OBJECT)* sk_X509_OBJECT_deep_copy(const STACK_OF(X509_OBJECT)* objects,
                         X509_OBJECT* (*copy)(const X509_OBJECT*), void (*release)(X509_OBJECT*));
void sk_X509_OBJECT_pop_free(STACK_OF(X509_OBJECT)* objects, void (*release)(X509_OBJECT*));
/* The store rejects CRL import and cannot contain CRL objects. */
#define X509_OBJECT_get0_X509_CRL(obj) ((void)(obj), (X509_CRL*)NULL)
#define X509_OBJECT_set1_X509_CRL(obj,crl) ((void)(obj), (void)(crl), SHARKSSL_OSSL_UNAVAILABLE(int))
#else
#define X509_STORE_get0_objects(store) ((STACK_OF(X509_OBJECT)*)0)
#define sk_X509_OBJECT_num(s) 0
#define sk_X509_OBJECT_value(s,i) ((X509_OBJECT*)0)
#define sk_X509_OBJECT_delete(s,i) ((void)0)
#define X509_OBJECT_get_type(obj) 0
#define X509_OBJECT_free(obj) OPENSSL_free(obj)
#endif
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
#define X509_STORE_new SharkSslOssl_X509_STORE_new
#define X509_STORE_free SharkSslOssl_X509_STORE_free
#define X509_STORE_load_locations SharkSslOssl_X509_STORE_load_locations
#define X509_STORE_set_purpose SharkSslOssl_X509_STORE_set_purpose
#define X509_STORE_CTX_new SharkSslOssl_X509_STORE_CTX_new
#define X509_STORE_CTX_free SharkSslOssl_X509_STORE_CTX_free
#define X509_STORE_CTX_init SharkSslOssl_X509_STORE_CTX_init
#define X509_verify_cert SharkSslOssl_X509_verify_cert
#define X509_STORE_CTX_get1_chain SharkSslOssl_X509_STORE_CTX_get1_chain
X509_STORE* X509_STORE_new(void);
void X509_STORE_free(X509_STORE* store);
int X509_STORE_load_locations(X509_STORE* store, const char* file, const char* dir);
int X509_STORE_set_purpose(X509_STORE* store, int purpose);
X509_STORE_CTX* X509_STORE_CTX_new(void);
void X509_STORE_CTX_free(X509_STORE_CTX* ctx);
int X509_STORE_CTX_init(X509_STORE_CTX* ctx, X509_STORE* store, X509* leaf, STACK_OF(X509)* untrusted);
int X509_verify_cert(X509_STORE_CTX* ctx);
STACK_OF(X509)* X509_STORE_CTX_get1_chain(const X509_STORE_CTX* ctx);
#ifdef __cplusplus
}
#endif
#endif

#if SHARKSSL_OSSL_ENABLE_CMS_READER
#include <time.h>
#define X509_V_FLAG_NO_CHECK_TIME 0x200000UL
#define X509_V_FLAG_PARTIAL_CHAIN 0x80000UL
#define X509_V_FLAG_EXTENDED_CRL_SUPPORT 0x1000UL
#define X509_STORE_get0_param SharkSslOssl_X509_STORE_get0_param
#define X509_VERIFY_PARAM_set_flags SharkSslOssl_X509_VERIFY_PARAM_set_flags
#define X509_VERIFY_PARAM_get_flags SharkSslOssl_X509_VERIFY_PARAM_get_flags
#define X509_VERIFY_PARAM_clear_flags SharkSslOssl_X509_VERIFY_PARAM_clear_flags
#define X509_VERIFY_PARAM_set_time SharkSslOssl_X509_VERIFY_PARAM_set_time
#ifdef __cplusplus
extern "C" {
#endif
X509_VERIFY_PARAM* X509_STORE_get0_param(const X509_STORE* store);
int X509_VERIFY_PARAM_set_flags(X509_VERIFY_PARAM* param, unsigned long flags);
unsigned long X509_VERIFY_PARAM_get_flags(const X509_VERIFY_PARAM* param);
int X509_VERIFY_PARAM_clear_flags(X509_VERIFY_PARAM* param, unsigned long flags);
void X509_VERIFY_PARAM_set_time(X509_VERIFY_PARAM* param, time_t value);
#ifdef __cplusplus
}
#endif

#endif

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* OpenSSL values for flags and errors the CFFI binding exports. */
#define X509_V_ERR_CRL_PATH_VALIDATION_ERROR 54
#define X509_V_ERR_EMAIL_MISMATCH 63
#define X509_V_FLAG_IGNORE_CRITICAL 0x10UL
#define X509_V_FLAG_POLICY_CHECK 0x80UL
#define X509_V_FLAG_EXPLICIT_POLICY 0x100UL
#define X509_V_FLAG_INHIBIT_MAP 0x400UL
#define X509_V_FLAG_CHECK_SS_SIGNATURE 0x4000UL
#endif

#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#ifdef __cplusplus
extern "C" {
#endif
int X509_STORE_up_ref(X509_STORE* store);
int X509_STORE_set1_param(X509_STORE* store, X509_VERIFY_PARAM* param);
int X509_STORE_set_default_paths(X509_STORE* store);
void X509_STORE_CTX_cleanup(X509_STORE_CTX* ctx);
X509* X509_STORE_CTX_get0_cert(const X509_STORE_CTX* ctx);
X509_VERIFY_PARAM* X509_VERIFY_PARAM_new(void);
void X509_VERIFY_PARAM_free(X509_VERIFY_PARAM* param);
#ifdef __cplusplus
}
#endif
#endif

#endif
