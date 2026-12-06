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
 *   $Id: MosquittoTls.h 7089 2026-12-04 02:51:11Z gianluca $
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

/* Source interfaces used by the Mosquitto 2.0.21 certificate TLS build. */
#ifndef MOSQUITTO_SHARKSSL_TLS_H
#define MOSQUITTO_SHARKSSL_TLS_H
#include <openssl/opensslconf.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <string.h>
#include <stdio.h>

#if !SHARKSSL_ENABLE_CERT_VERIFY_HOOK || !SHARKSSL_OSSL_ENABLE_PEER_NAMES || SHARKSSL_OSSL_EX_DATA_SLOTS < 3
#error Enable certificate verification callbacks, decoded peer names and SSL extra-data slots
#endif

/* The caller only requests borrowed pointers and no lifecycle callbacks. */
#define SSL_get_ex_new_index(l,p,n,d,f) (((n) || (d) || (f)) ? -1 : SharkSslOssl_SSL_new_ex_index())

/* Each returned entry points into an immutable, retained certificate. */
#if !SHARKSSL_ENABLE_CERT_X509_METADATA
typedef X509 mosq_stack_GENERAL_NAME;
#define STACK_OF(t) mosq_stack_##t
#define GEN_DNS SHARKSSL_OSSL_PEER_DNS
#define GEN_IPADD SHARKSSL_OSSL_PEER_IP
#define NID_subject_alt_name 85
typedef struct {
   int type;
   union { const ASN1_STRING* dNSName; const ASN1_STRING* iPAddress; } d;
} GENERAL_NAME;
static inline X509* mosq_tls_alt_names(X509* cert, int nid, const int* critical, const int* index)
{
   return nid == NID_subject_alt_name && !critical && !index &&
      SharkSslOssl_X509_peer_name_count(cert) && X509_up_ref(cert) ? cert : NULL;
}
static inline const GENERAL_NAME* mosq_tls_name(const X509* cert, int index, GENERAL_NAME* out)
{
   const SharkSslOsslPeerName* name = SharkSslOssl_X509_peer_name(cert, index);
   if (!name) return NULL;
   out->type = name->type;
   if (name->type == GEN_DNS) out->d.dNSName = &name->value;
   else out->d.iPAddress = &name->value;
   return out;
}
#define X509_get_ext_d2i mosq_tls_alt_names
#define sk_GENERAL_NAME_num SharkSslOssl_X509_peer_name_count
#define sk_GENERAL_NAME_value(c,i) mosq_tls_name((c),(i),&(GENERAL_NAME){0})
#define sk_GENERAL_NAME_pop_free(c,f) X509_free(c)
#endif
static inline int mosq_tls_name_text(X509_NAME* name, int nid, char* out, int size)
{
   int index = X509_NAME_get_index_by_NID(name, nid, -1);
   const ASN1_STRING* text = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, index));
   if (!text) return -1;
   int len = ASN1_STRING_length(text);
   if (!out) return len;
   if (size <= 0 || len < 0 || memchr(ASN1_STRING_get0_data(text), 0, (size_t)len)) return -1;
   if (len >= size) len = size - 1;
   memcpy(out, ASN1_STRING_get0_data(text), (size_t)len);
   out[len] = 0;
   return len;
}
#define X509_NAME_get_text_by_NID mosq_tls_name_text

/* Native TLS starts at 1.2 and has no compression or TLS session cache. */
#define SSL_OP_NO_SSLv3 0
#define SSL_OP_NO_TLSv1 0
#define SSL_OP_NO_TLSv1_1 0
#define SSL_OP_NO_COMPRESSION 0
#define SSL_OP_SINGLE_DH_USE 0
#define SSL_OP_NO_TLSv1_2 1
#define SSL_OP_NO_TLSv1_3 2
static inline long mosq_tls_options(SSL_CTX* ctx, long options)
{
   if (options & SSL_OP_NO_TLSv1_2) SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
   if (options & SSL_OP_NO_TLSv1_3) SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
   return options;
}
#undef SSL_CTX_set_options
#define SSL_CTX_set_options mosq_tls_options
#define SSL_CTX_set_dh_auto(c,v) ((void)(c), (void)(v))
#define SSL_CTX_set_session_id_context(c,s,n) ((void)(c),(void)(s),(void)(n))
#define OPENSSL_init_crypto(f,s) ((void)0)
#define CONF_modules_unload(a) ((void)0)

/* Engines and their interactive UI are excluded. */
typedef struct mosq_tls_ui UI;
typedef struct mosq_tls_ui_method UI_METHOD;
typedef struct mosq_tls_ui_string UI_STRING;
static inline int mosq_tls_ui_open(UI* ui) { (void)ui; return 0; }
static inline int mosq_tls_ui_io(UI* ui, UI_STRING* s) { (void)ui; (void)s; return 0; }
#define UI_method_get_opener(m) mosq_tls_ui_open
#define UI_method_get_closer(m) mosq_tls_ui_open
#define UI_method_get_reader(m) mosq_tls_ui_io
#define UI_method_get_writer(m) mosq_tls_ui_io
#define UI_create_method(n) ((UI_METHOD*)0)
#define UI_destroy_method(m) ((void)(m))
#define UI_method_set_opener(m,f) ((void)(f))
#define UI_method_set_closer(m,f) ((void)(f))
#define UI_method_set_reader(m,f) ((void)(f))
#define UI_method_set_writer(m,f) ((void)(f))

/* The engine-password and PSK hex conversions cannot be used in this build. */
#define SHA_DIGEST_LENGTH 20
typedef struct mosq_tls_bn BIGNUM;
#define BN_hex2bn(b,h) ((void)(b), (void)(h), 0)
#define BN_free(b) ((void)(b))
#define BN_num_bytes(b) ((void)(b), 0)
#define BN_bn2bin(b,out) ((void)(b), (void)(out), 0)

#ifdef WITH_BROKER
typedef struct mosq_tls_dh DH;
typedef struct mosq_tls_store X509_STORE;
typedef struct mosq_tls_lookup X509_LOOKUP;
#define PEM_read_DHparams(f,p,c,a) ((void)(f),(DH*)0)
#define SSL_CTX_set_tmp_dh(c,d) ((void)(c),(void)(d),0)
#define SSL_CTX_get_cert_store(c) ((void)(c),(X509_STORE*)0)
#define X509_STORE_add_lookup(s,m) ((void)(s),(X509_LOOKUP*)0)
#define X509_load_crl_file(l,f,t) ((void)(l),(void)(f),0)
#define X509_STORE_set_flags(s,f) ((void)(s))
/* The integration rejects full-subject identity mapping before listening. */
#define X509_NAME_print_ex(b,n,i,f) ((void)(b),(void)(n))
#endif

/* The caller checks this first operation and returns MOSQ_ERR_OCSP on failure. */
#define SSL_set_tlsext_status_type(s,t) ((void)(s), 0)
#define SSL_CTX_set_tlsext_status_cb(c,f) ((void)(c), 0)
#define SSL_CTX_set_tlsext_status_arg(c,a) ((void)(c), (void)(a), 0)
#endif
