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
 *   $Id: CurlTls.h 7089 2026-12-04 02:51:11Z gianluca $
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

/* OpenSSL source interfaces used by the curl 8.12.1 HTTPS client. */
#ifndef SHARKSSL_CURL_TLS_H
#define SHARKSSL_CURL_TLS_H
#include <openssl/ssl.h>
#include <openssl/sslerr.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/asn1.h>

SSL_CTX *CurlShark_new(const SSL_METHOD *method);
int CurlShark_seeded(void);
#undef SSL_CTX_new
#undef SSL_get1_peer_certificate
#define SSL_CTX_new(m) CurlShark_new(m)
#undef SSL_get_peer_certificate
#define SSL_get_peer_certificate SharkSslOssl_SSL_get1_peer_certificate
#define OPENSSL_INIT_NO_LOAD_CONFIG 0
#define OPENSSL_init_ssl(f,c) CurlShark_seeded()
#define RAND_status() CurlShark_seeded()
#define SSL_CTRL_SET_TLSEXT_HOSTNAME 55
#define TLS1_1_VERSION 0x0302
#define SSL_OP_NO_SSLv2 0
#define SSL_OP_NO_SSLv3 0
#define SSL_OP_ALL 0
#undef SSL_CTX_set_options
#define SSL_CTX_set_options(c,o) ((void)(c), (void)(o))
#define SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED (1000+45)
#define OPENSSL_VERSION_STRING 6
#undef OpenSSL_version
#define OpenSSL_version(i) "SharkSSL"
#undef OpenSSL_version_num
#define OpenSSL_version_num() OPENSSL_VERSION_NUMBER
#define OBJ_nid2sn(n) ((const char *)NULL)
#define SSL_CTX_set1_curves_list(c,list) 0

/* This profile installs one immutable CA list on every context. A store
   view borrows the context and never participates in libcurl's store cache. */
typedef SSL_CTX X509_STORE;
#define SSL_CTX_get_cert_store(c) (c)
static inline int X509_STORE_set_default_paths(X509_STORE *store)
{
   return store != NULL;
}
#define X509_STORE_load_locations(s,f,d) 0
#define X509_STORE_up_ref(s) 0
#define X509_STORE_free(s) ((void)(s))
/* The cache cannot return an owned store when up_ref always fails. */
#define SSL_CTX_set_cert_store(c,s) ((void)(c),(void)(s))
typedef struct CurlSharkLookup X509_LOOKUP;
#define X509_LOOKUP_file() NULL
#define X509_STORE_add_lookup(s,f) ((X509_LOOKUP *)NULL)
#define X509_load_crl_file(l,f,t) 0
#define X509_V_FLAG_CRL_CHECK 4
#define X509_V_FLAG_CRL_CHECK_ALL 8
#define X509_STORE_set_flags(s,f) 0

/* Unavailable session serialization and key logging. Handshakes are fresh. */
typedef struct CurlSharkSession SSL_SESSION;
#define SSL_SESS_CACHE_CLIENT 1
#define SSL_SESS_CACHE_NO_INTERNAL 0x300
#undef SSL_CTX_set_session_cache_mode
#define SSL_CTX_set_session_cache_mode(c,m) ((void)(c),(void)(m))
#define SSL_CTX_sess_set_new_cb(c,f) ((void)(c),(void)(f))
#define SSL_get_session(s) ((SSL_SESSION *)NULL)
#define SSL_set_session(s,t) 0
#define SSL_SESSION_free(s) ((void)(s))
#define SSL_SESSION_get_timeout(s) 0
#define SSL_SESSION_get_master_key(s,b,n) 0
#define i2d_SSL_SESSION(s,p) 0
#define d2i_SSL_SESSION(s,p,n) ((SSL_SESSION *)NULL)
#define SSL_MAX_MASTER_KEY_LENGTH 48
#define SSL_set_app_data(s,p) ((void)(s), (void)(p))
#define SSL_get_app_data(s) ((void *)NULL)

/* curl performs its own DNS/IP matching against these retained SAN values. */
#if !SHARKSSL_ENABLE_CERT_X509_METADATA
#define STACK_OF(type) CurlSharkStack_##type
typedef X509 CurlSharkStack_GENERAL_NAME;
#define NID_subject_alt_name 85
#define GEN_DNS SHARKSSL_OSSL_PEER_DNS
#define GEN_IPADD SHARKSSL_OSSL_PEER_IP
typedef struct {
   int type;
   struct { const ASN1_STRING *ia5; } d;
} GENERAL_NAME;
typedef X509 GENERAL_NAMES;
static inline X509 *CurlShark_names(X509 *cert, int nid)
{
   if(nid != NID_subject_alt_name || !SharkSslOssl_X509_peer_name_count(cert))
      return NULL;
   return X509_up_ref(cert) ? cert : NULL;
}

static inline const GENERAL_NAME *CurlShark_name(const X509 *cert, int index,
                                                 GENERAL_NAME *out)
{
   const SharkSslOsslPeerName *name = SharkSslOssl_X509_peer_name(cert, index);
   if(!name) return NULL;
   out->type = name->type;
   out->d.ia5 = &name->value;
   return out;
}
#define X509_get_ext_d2i(c,n,k,i) CurlShark_names(c,n)
#define sk_GENERAL_NAME_num(c) SharkSslOssl_X509_peer_name_count(c)
#define sk_GENERAL_NAME_value(c,i) CurlShark_name(c,i,&(GENERAL_NAME){0})
#define GENERAL_NAMES_free(c) X509_free(c)
#endif
/* Require a DNS/IP SAN in this HTTPS profile. CN-only conversion fails. */
#define V_ASN1_UTF8STRING 12
#define ASN1_STRING_type(s) 0
#define ASN1_STRING_to_UTF8(o,s) (-1)

/* Optional file and memory credentials, CA blobs and CRLs outside the profile. */
typedef struct CurlSharkPkcs12 PKCS12;
typedef struct { X509 *x509; void *crl; } X509_INFO;
typedef struct CurlSharkInfoStack CurlSharkStack_X509_INFO;
#define PEM_X509_INFO_read_bio(b,s,f,p) ((STACK_OF(X509_INFO) *)NULL)
#define sk_X509_INFO_num(s) 0
#define sk_X509_INFO_value(s,i) ((X509_INFO*)NULL)
#define sk_X509_INFO_pop_free(s,f) ((void)(s))
#define X509_STORE_add_crl(s,c) 0
#define X509_STORE_add_cert(s,c) 0
#define d2i_X509_bio(b,x) ((X509*)NULL)
#define PEM_read_bio_X509(b,x,f,p) ((X509*)NULL)
#define PEM_read_bio_X509_AUX(b,x,f,p) ((X509*)NULL)
#define SSL_CTX_use_certificate(c,x) 0
#define SSL_CTX_use_PrivateKey(c,k) 0
#define d2i_PrivateKey_bio(b,k) ((EVP_PKEY*)NULL)
#define SSL_CTX_add0_chain_cert(c,x) 0
#define SSL_CTX_clear_chain_certs(c) 0
#define SSL_CTX_add_extra_chain_cert(c,x) 0
#define SSL_CTX_add_client_CA(c,x) 0
#define SSL_get_certificate(s) ((X509*)NULL)
#define SSL_get_privatekey(s) ((EVP_PKEY*)NULL)
#define EVP_PKEY_copy_parameters(d,s) 0
#define d2i_PKCS12_bio(b,out) ((PKCS12 *)NULL)
#define PKCS12_PBE_add() ((void)0)
#define PKCS12_parse(p,pw,k,c,a) 0
#define PKCS12_free(p) ((void)(p))
#define BIO_s_file() ((BIO_METHOD*)NULL)
#define BIO_read_filename(b,f) 0
#define X509_check_issued(i,c) X509_V_ERR_CERT_REJECTED
#define PEM_R_NO_START_LINE 108

/* The optional full-chain diagnostic has no chain to enumerate. */
typedef struct CurlSharkCertStack CurlSharkStack_X509;
typedef struct CurlSharkExtensionStack CurlSharkStack_X509_EXTENSION;
#if !SHARKSSL_ENABLE_CERT_X509_METADATA
typedef struct CurlSharkObject ASN1_OBJECT;
#endif
typedef struct CurlSharkAlg X509_ALGOR;
typedef struct CurlSharkExtension X509_EXTENSION;
typedef struct CurlSharkBn BIGNUM;
typedef struct CurlSharkRsa RSA;
typedef struct CurlSharkDh DH;
typedef struct {int type,length; const unsigned char *data;} CurlSharkDisplayInteger;
#define ASN1_INTEGER CurlSharkDisplayInteger
typedef ASN1_STRING ASN1_BIT_STRING;
#define V_ASN1_NEG_INTEGER 258
#define XN_FLAG_ONELINE 0
#define XN_FLAG_SEP_SPLUS_SPC 0
#define SSL_get_peer_cert_chain(s) ((STACK_OF(X509)*)NULL)
#define sk_X509_num(s) 0
#define sk_X509_value(s,i) ((X509*)NULL)
#define sk_X509_pop(s) ((X509*)NULL)
#define sk_X509_pop_free(s,f) ((void)(s))
#define X509_get_serialNumber(x) (&(CurlSharkDisplayInteger){0})
#define X509_get0_signature(s,a,x) ((void)0)
#define X509_ALGOR_get0(o,t,v,a) ((void)0)
#define X509_PUBKEY_get0_param(o,p,l,a,k) 0
#define X509_get0_extensions(x) ((STACK_OF(X509_EXTENSION)*)NULL)
#define sk_X509_EXTENSION_num(s) 0
#define sk_X509_EXTENSION_value(s,i) ((X509_EXTENSION*)NULL)
#define X509_EXTENSION_get_object(e) ((ASN1_OBJECT*)NULL)
#define i2t_ASN1_OBJECT(b,n,a) (-1)
#define i2a_ASN1_OBJECT(b,a) 0
#define X509V3_EXT_print(b,e,f,i) 0
#define ASN1_STRING_print(b,s) 0
#define ASN1_TIME_print(b,t) 0
#define BIO_printf(...) (-1)
int CurlShark_print_name(BIO *bio, const X509_NAME *name);
#define X509_NAME_print_ex(b,n,i,f) CurlShark_print_name(b,n)
#define PEM_write_bio_X509(b,x) 0
#define X509_get_pubkey(x) ((EVP_PKEY*)NULL)
#define EVP_PKEY_DSA 116
#define EVP_PKEY_DH 28
#define EVP_PKEY_get0_RSA(p) ((RSA*)NULL)
#define EVP_PKEY_get0_DH(p) ((DH*)NULL)
#define RSA_get0_key(r,n,e,d) (*(n) = NULL, *(e) = NULL)
#define DH_get0_key(d,p,v) (*(p) = NULL)
#define DH_get0_pqg(d,p,q,g) (*(p) = NULL, *(q) = NULL, *(g) = NULL)
#define BN_num_bits(b) 0
#define BN_print(b,n) 0
#endif
