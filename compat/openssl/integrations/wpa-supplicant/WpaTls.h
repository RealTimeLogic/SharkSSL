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
 *   $Id: WpaTls.h 7091 2026-12-04 12:03:40Z gianluca $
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

#ifndef SHARKSSL_WPA_TLS_H
#define SHARKSSL_WPA_TLS_H
#include <openssl/ssl.h>
#include <openssl/opensslv.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sslerr.h>

typedef struct SharkSslEapSession SSL_SESSION;
typedef struct SharkSslEapStore X509_STORE;
typedef X509_STORE X509_LOOKUP;
typedef void (*SharkSslEapMsgCb)(int, int, int, const void*, size_t, SSL*, void*);
struct stack_st_X509;

#define SSLv23_method TLS_method
#define SSL_SESS_CACHE_SERVER 2L
#define SSL_MODE_AUTO_RETRY 4L
#define SSL_OP_NO_SSLv2 0L
#define SSL_OP_NO_SSLv3 0L
#define SSL_OP_SINGLE_DH_USE 0L
#define SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS 0L
#define SSL_OP_NO_TLSv1 0x04000000UL
#define SSL_OP_NO_TLSv1_1 0x10000000UL
#define SSL_OP_NO_TLSv1_2 0x08000000UL
#define SSL_OP_NO_TLSv1_3 0x20000000UL
#define SSL_OP_NO_TICKET 0x00004000UL
#define SSL_OP_LEGACY_SERVER_CONNECT 0x00000004UL
#define SHARKSSL_EAP_SECURITY_LEVEL 2
#define SSL_ST_MASK 0x0fff
#define SSL3_AL_FATAL 2
#define SSL_VERIFY_CLIENT_ONCE 4
#define TLS1_1_VERSION 0x0302
#define SSL_R_UNSAFE_LEGACY_RENEGOTIATION_DISABLED 338
#define X509_R_CERT_ALREADY_IN_HASH_TABLE 101
#define X509_FILETYPE_ASN1 SSL_FILETYPE_ASN1
#define X509_V_FLAG_CRL_CHECK 0x04
#define X509_V_FLAG_CRL_CHECK_ALL 0x08
#define NID_pkcs9_emailAddress 48
#define EVP_PKEY_DSA 116
#define EVP_PKEY_DH 28
#define EVP_PKEY_type(id) (id)
#define X509_get_serialNumber(cert) ((ASN1_INTEGER*)X509_get0_serialNumber(cert))
/* The integration Makefile supplies an explicit native TLS 1.2 cipher list. */
SSL_CTX* SharkSslEap_newCtx(const SSL_METHOD* method);
#ifndef SHARKSSL_EAP_IMPLEMENTATION
#undef SSL_CTX_new
#define SSL_CTX_new SharkSslEap_newCtx
#endif

/* Server-side diagnostics, unused in this client-only build. */
#define SSL_CERT_SET_FIRST 1
#define SSL_CERT_SET_NEXT 2
static inline int SharkSslEap_currentCert(SSL_CTX* ctx, int which)
{
   (void)ctx;
   (void)which;
   return 0;
}
#define SSL_CTX_set_current_cert SharkSslEap_currentCert
#define SSL_CTX_get0_certificate(ctx) ((X509*)0)
#define SSL_CTX_get0_chain_certs(ctx, list) (*(list) = NULL, 0)
#define SSL_load_client_CA_file(file) NULL
#define SSL_CTX_set_client_CA_list(ctx, names) ((void)(ctx), (void)(names))

#undef SSL_CTX_set_session_cache_mode
#undef SSL_CTX_load_verify_locations
#define SSL_set_msg_callback SharkSslEap_SSL_set_msg_callback
#define SSL_set_msg_callback_arg SharkSslEap_SSL_set_msg_callback_arg
#define SSL_set_quiet_shutdown SharkSslEap_SSL_set_quiet_shutdown
#define SSL_CTX_set_quiet_shutdown SharkSslEap_SSL_CTX_set_quiet_shutdown
#define SSL_set_app_data SharkSslEap_SSL_set_app_data
#define SSL_get_app_data SharkSslEap_SSL_get_app_data
#define SSL_CTX_set_app_data SharkSslEap_SSL_CTX_set_app_data
#define SSL_CTX_get_app_data SharkSslEap_SSL_CTX_get_app_data
#define SSL_CTX_set_session_cache_mode SharkSslEap_SSL_CTX_set_session_cache_mode
#undef SSL_CTX_set_options
#define SSL_CTX_set_options SharkSslEap_SSL_CTX_set_options
#define SSL_CTX_clear_options SharkSslEap_SSL_CTX_clear_options
#define SSL_CTX_set_num_tickets SharkSslEap_SSL_CTX_set_num_tickets
#define SSL_CTX_set_session_id_context SharkSslEap_SSL_CTX_set_session_id_context
#define SSL_set_session_id_context SharkSslEap_SSL_set_session_id_context
#define SSL_CTX_sess_set_remove_cb SharkSslEap_SSL_CTX_sess_set_remove_cb
#define SSL_CTX_flush_sessions SharkSslEap_SSL_CTX_flush_sessions
#define SSL_CTX_remove_session SharkSslEap_SSL_CTX_remove_session
#define SSL_get_session SharkSslEap_SSL_get_session
#define SSL_session_reused SharkSslEap_SSL_session_reused
#define SSL_SESSION_get_ex_new_index SharkSslEap_SSL_SESSION_get_ex_new_index
#define SSL_SESSION_set_ex_data SharkSslEap_SSL_SESSION_set_ex_data
#define SSL_SESSION_get_ex_data SharkSslEap_SSL_SESSION_get_ex_data
#define SSL_get_finished SharkSslEap_SSL_get_finished
#define SSL_get_peer_finished SharkSslEap_SSL_get_peer_finished
#define SSL_set_options SharkSslEap_SSL_set_options
#define SSL_clear_options SharkSslEap_SSL_clear_options
#define SSL_get_security_level SharkSslEap_SSL_get_security_level
#define SSL_set_security_level SharkSslEap_SSL_set_security_level
#define SSL_use_certificate_chain_file SharkSslEap_SSL_use_certificate_chain_file
#define SSL_use_certificate_file SharkSslEap_SSL_use_certificate_file
#define SSL_use_certificate_ASN1 SharkSslEap_SSL_use_certificate_ASN1
#define SSL_use_certificate SharkSslEap_SSL_use_certificate
#define SSL_add0_chain_cert SharkSslEap_SSL_add0_chain_cert
#define SSL_use_PrivateKey_ASN1 SharkSslEap_SSL_use_PrivateKey_ASN1
#define SSL_use_RSAPrivateKey_ASN1 SharkSslEap_SSL_use_RSAPrivateKey_ASN1
#define SSL_use_PrivateKey SharkSslEap_SSL_use_PrivateKey
#define SSL_CTX_use_PrivateKey SharkSslEap_SSL_CTX_use_PrivateKey
#define SSL_check_private_key SharkSslEap_SSL_check_private_key
#define SSL_get_certificate SharkSslEap_SSL_get_certificate
#define SSL_get_shared_ciphers SharkSslEap_SSL_get_shared_ciphers
#define X509_STORE_new SharkSslEap_X509_STORE_new
#define X509_STORE_free SharkSslEap_X509_STORE_free
#define SSL_CTX_get_cert_store SharkSslEap_SSL_CTX_get_cert_store
#define SSL_CTX_set_cert_store SharkSslEap_SSL_CTX_set_cert_store
#define X509_STORE_load_locations SharkSslEap_X509_STORE_load_locations
#define SSL_CTX_load_verify_locations SharkSslEap_SSL_CTX_load_verify_locations
#define X509_STORE_add_cert SharkSslEap_X509_STORE_add_cert
#define X509_STORE_add_lookup SharkSslEap_X509_STORE_add_lookup
#define X509_LOOKUP_file SharkSslEap_X509_LOOKUP_file
#define X509_LOOKUP_load_file SharkSslEap_X509_LOOKUP_load_file
#define X509_STORE_set_flags SharkSslEap_X509_STORE_set_flags
#define d2i_X509 SharkSslEap_d2i_X509
#define PEM_read_bio_X509 SharkSslEap_PEM_read_bio_X509
#define d2i_PrivateKey_bio SharkSslEap_d2i_PrivateKey_bio
#define X509_get_pubkey SharkSslEap_X509_get_pubkey
#define X509_print SharkSslEap_X509_print
#define BIO_new_file SharkSslEap_BIO_new_file
#define X509_STORE_CTX_get1_chain SharkSslEap_X509_STORE_CTX_get1_chain
#define sk_X509_num SharkSslEap_sk_X509_num
#define sk_X509_value SharkSslEap_sk_X509_value
#define sk_X509_pop_free SharkSslEap_sk_X509_pop_free
#define SSL_set1_curves_list SharkSslEap_SSL_set1_curves_list
#define SSL_CTX_set1_curves_list SharkSslEap_SSL_CTX_set1_curves_list

void SSL_set_msg_callback(SSL* ssl, SharkSslEapMsgCb cb);
void SSL_set_msg_callback_arg(SSL* ssl, void* arg);
void SSL_set_quiet_shutdown(SSL* ssl, int mode);
void SSL_CTX_set_quiet_shutdown(SSL_CTX* ctx, int mode);
int SSL_set_app_data(SSL* ssl, void* data);
void* SSL_get_app_data(const SSL* ssl);
int SSL_CTX_set_app_data(SSL_CTX* ctx, void* data);
void* SSL_CTX_get_app_data(const SSL_CTX* ctx);
long SSL_CTX_set_session_cache_mode(SSL_CTX* ctx, long mode);
unsigned long SSL_CTX_set_options(SSL_CTX* ctx, unsigned long options);
unsigned long SSL_CTX_clear_options(SSL_CTX* ctx, unsigned long options);
int SSL_CTX_set_num_tickets(SSL_CTX* ctx, size_t count);
int SSL_CTX_set_session_id_context(SSL_CTX* ctx, const unsigned char* id, unsigned int len);
int SSL_set_session_id_context(SSL* ssl, const unsigned char* id, unsigned int len);
void SSL_CTX_sess_set_remove_cb(SSL_CTX* ctx, void (*cb)(SSL_CTX*, SSL_SESSION*));
void SSL_CTX_flush_sessions(SSL_CTX* ctx, long now);
int SSL_CTX_remove_session(SSL_CTX* ctx, SSL_SESSION* session);
SSL_SESSION* SSL_get_session(SSL* ssl);
int SSL_session_reused(const SSL* ssl);
int SSL_SESSION_get_ex_new_index(long argl, void* argp, void* create, void* duplicate, void* release);
int SSL_SESSION_set_ex_data(SSL_SESSION* session, int index, void* data);
void* SSL_SESSION_get_ex_data(const SSL_SESSION* session, int index);
size_t SSL_get_finished(const SSL* ssl, void* data, size_t capacity);
size_t SSL_get_peer_finished(const SSL* ssl, void* data, size_t capacity);
unsigned long SSL_set_options(SSL* ssl, unsigned long options);
unsigned long SSL_clear_options(SSL* ssl, unsigned long options);
int SSL_get_security_level(const SSL* ssl);
void SSL_set_security_level(SSL* ssl, int level);
int SSL_use_certificate_chain_file(SSL* ssl, const char* file);
int SSL_use_certificate_file(SSL* ssl, const char* file, int type);
int SSL_use_certificate_ASN1(SSL* ssl, const unsigned char* data, int length);
int SSL_use_certificate(SSL* ssl, X509* cert);
int SSL_add0_chain_cert(SSL* ssl, X509* cert);
int SSL_use_PrivateKey_ASN1(int type, SSL* ssl, const unsigned char* data, long length);
int SSL_use_RSAPrivateKey_ASN1(SSL* ssl, const unsigned char* data, long length);
int SSL_use_PrivateKey(SSL* ssl, EVP_PKEY* key);
int SSL_CTX_use_PrivateKey(SSL_CTX* ctx, EVP_PKEY* key);
int SSL_check_private_key(const SSL* ssl);
X509* SSL_get_certificate(const SSL* ssl);
char* SSL_get_shared_ciphers(const SSL* ssl, char* buffer, int capacity);
X509_STORE* X509_STORE_new(void);
void X509_STORE_free(X509_STORE* store);
X509_STORE* SSL_CTX_get_cert_store(SSL_CTX* ctx);
void SSL_CTX_set_cert_store(SSL_CTX* ctx, X509_STORE* store);
int X509_STORE_load_locations(X509_STORE* store, const char* file, const char* directory);
int SSL_CTX_load_verify_locations(SSL_CTX* ctx, const char* file, const char* directory);
int X509_STORE_add_cert(X509_STORE* store, X509* cert);
X509_LOOKUP* X509_STORE_add_lookup(X509_STORE* store, const void* method);
const void* X509_LOOKUP_file(void);
int X509_LOOKUP_load_file(X509_LOOKUP* lookup, const char* file, int type);
int X509_STORE_set_flags(X509_STORE* store, unsigned long flags);
X509* d2i_X509(X509** out, const unsigned char** data, long length);
X509* PEM_read_bio_X509(BIO* bio, X509** out, pem_password_cb* cb, void* arg);
EVP_PKEY* d2i_PrivateKey_bio(BIO* bio, EVP_PKEY** out);
EVP_PKEY* X509_get_pubkey(X509* cert);
int X509_print(BIO* bio, X509* cert);
BIO* BIO_new_file(const char* path, const char* mode);
STACK_OF(X509)* X509_STORE_CTX_get1_chain(const X509_STORE_CTX* ctx);
int sk_X509_num(const STACK_OF(X509)* list);
X509* sk_X509_value(const STACK_OF(X509)* list, int index);
void sk_X509_pop_free(STACK_OF(X509)* list, void (*release)(X509*));
int SSL_set1_curves_list(SSL* ssl, const char* names);
int SSL_CTX_set1_curves_list(SSL_CTX* ctx, const char* names);
#endif
