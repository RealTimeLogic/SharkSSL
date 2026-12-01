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
 *   $Id: ssl.h 7050 2026-12-01 19:13:16Z wini $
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
 *   Supported OpenSSL TLS objects.
 */

#ifndef SHARKSSL_EXPERIMENT_OPENSSL_SSL_H
#define SHARKSSL_EXPERIMENT_OPENSSL_SSL_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_TLS
#include <openssl/types.h>
#include <openssl/crypto.h>
#include <openssl/bio.h>
#include <openssl/x509.h>
#include <stdint.h>

typedef struct SharkSslOsslMethod SSL_METHOD;
typedef struct SharkSslOsslCtx SSL_CTX;
typedef struct ssl_st SSL;
typedef struct SharkSslOsslTlsCipher SSL_CIPHER;
typedef int (*SSL_verify_cb)(int, X509_STORE_CTX*);
typedef int (*SSL_CTX_alpn_select_cb_func)(SSL*, const unsigned char**,
   unsigned char*, const unsigned char*, unsigned int, void*);

#define TLS_method SharkSslOssl_TLS_method
#define TLS_client_method SharkSslOssl_TLS_client_method
#define TLS_server_method SharkSslOssl_TLS_server_method
#define SSL_CTX_get0_param SharkSslOssl_SSL_CTX_get0_param
#define SSL_CTX_new SharkSslOssl_SSL_CTX_new
#define SSL_CTX_set_default_passwd_cb SharkSslOssl_SSL_CTX_set_default_passwd_cb
#define SSL_CTX_set_default_passwd_cb_userdata SharkSslOssl_SSL_CTX_set_default_passwd_cb_userdata
#define SSL_CTX_new_ex SharkSslOssl_SSL_CTX_new_ex
#define SSL_CTX_up_ref SharkSslOssl_SSL_CTX_up_ref
#define SSL_CTX_free SharkSslOssl_SSL_CTX_free
#define SSL_new SharkSslOssl_SSL_new
#define SSL_up_ref SharkSslOssl_SSL_up_ref
#define SSL_free SharkSslOssl_SSL_free
#define SSL_get_SSL_CTX SharkSslOssl_SSL_get_SSL_CTX
#define SSL_set0_rbio SharkSslOssl_SSL_set0_rbio
#define SSL_set0_wbio SharkSslOssl_SSL_set0_wbio
#define SSL_set_bio SharkSslOssl_SSL_set_bio
#if SHARKSSL_OSSL_ENABLE_SOCKET
#define SSL_set_fd SharkSslOssl_SSL_set_fd
#define SSL_get_rfd SharkSslOssl_SSL_get_rfd
#define SSL_get_wfd SharkSslOssl_SSL_get_wfd
#define SSL_get_fd SSL_get_rfd
#endif
#define SSL_get_rbio SharkSslOssl_SSL_get_rbio
#define SSL_get_wbio SharkSslOssl_SSL_get_wbio
#if SHARKSSL_OSSL_HAS_PEM_FILES || SHARKSSL_OSSL_PSA_CLIENT
#define SSL_CTX_use_certificate_file SharkSslOssl_SSL_CTX_use_certificate_file
#define SSL_CTX_use_certificate_chain_file SharkSslOssl_SSL_CTX_use_certificate_chain_file
#define SSL_CTX_use_PrivateKey_file SharkSslOssl_SSL_CTX_use_PrivateKey_file
#define SSL_CTX_load_verify_file SharkSslOssl_SSL_CTX_load_verify_file
#define SSL_CTX_load_verify_locations SharkSslOssl_SSL_CTX_load_verify_locations
#endif
#if SHARKSSL_OSSL_HAS_DEFAULT_VERIFY_PATHS
#define SSL_CTX_set_default_verify_paths SharkSslOssl_SSL_CTX_set_default_verify_paths
#endif
#define SSL_CTX_check_private_key SharkSslOssl_SSL_CTX_check_private_key
#define SSL_CTX_set_verify SharkSslOssl_SSL_CTX_set_verify
#define SSL_set_verify SharkSslOssl_SSL_set_verify
#define SSL_get_ex_data_X509_STORE_CTX_idx SharkSslOssl_SSL_get_ex_data_X509_STORE_CTX_idx
#define SSL_set1_host SharkSslOssl_SSL_set1_host
#define SSL_set_tlsext_host_name SharkSslOssl_SSL_set_tlsext_host_name
#define SSL_get_verify_result SharkSslOssl_SSL_get_verify_result
#define SSL_get0_peer_certificate SharkSslOssl_SSL_get0_peer_certificate
#define SSL_get1_peer_certificate SharkSslOssl_SSL_get1_peer_certificate
#define SSL_do_handshake SharkSslOssl_SSL_do_handshake
#define SSL_connect SharkSslOssl_SSL_connect
#define SSL_accept SharkSslOssl_SSL_accept
#define SSL_set_connect_state SharkSslOssl_SSL_set_connect_state
#define SSL_is_server SharkSslOssl_SSL_is_server
#define SSL_CTX_get_mode SharkSslOssl_SSL_CTX_get_mode
#define SSL_CTX_set_mode SharkSslOssl_SSL_CTX_set_mode
#define SSL_CTX_clear_mode SharkSslOssl_SSL_CTX_clear_mode
#define SSL_get_mode SharkSslOssl_SSL_get_mode
#define SSL_set_mode SharkSslOssl_SSL_set_mode
#define SSL_clear_mode SharkSslOssl_SSL_clear_mode
#define SSL_set_accept_state SharkSslOssl_SSL_set_accept_state
#define SSL_read SharkSslOssl_SSL_read
#define SSL_peek SharkSslOssl_SSL_peek
#define SSL_peek_ex SharkSslOssl_SSL_peek_ex
#define SSL_clear SharkSslOssl_SSL_clear
#define SSL_renegotiate SharkSslOssl_SSL_renegotiate
#define SSL_in_before SharkSslOssl_SSL_in_before
#define SSL_in_connect_init(s) (SSL_in_init(s) && !SSL_is_server(s))
#define SSL_in_accept_init(s) (SSL_in_init(s) && SSL_is_server(s))
#define SSL_in_init SharkSslOssl_SSL_in_init
#define SSL_get_verify_mode SharkSslOssl_SSL_get_verify_mode
#define SSL_CTX_get_verify_mode SharkSslOssl_SSL_CTX_get_verify_mode
#define SSL_get_verify_callback SharkSslOssl_SSL_get_verify_callback
#define SSL_CTX_get_verify_callback SharkSslOssl_SSL_CTX_get_verify_callback
#define SSL_write SharkSslOssl_SSL_write
#define SSL_read_ex SharkSslOssl_SSL_read_ex
#define SSL_write_ex SharkSslOssl_SSL_write_ex
#define SSL_shutdown SharkSslOssl_SSL_shutdown
#define SSL_get_shutdown SharkSslOssl_SSL_get_shutdown
#define SSL_get_error SharkSslOssl_SSL_get_error
#define SSL_pending SharkSslOssl_SSL_pending
#define SSL_is_init_finished SharkSslOssl_SSL_is_init_finished
#define SSL_get_version SharkSslOssl_SSL_get_version
#define SSL_version SharkSslOssl_SSL_version
#define SSL_get_current_cipher SharkSslOssl_SSL_get_current_cipher
#define SSL_get_cipher_list SharkSslOssl_SSL_get_cipher_list
#define SSL_CIPHER_get_name SharkSslOssl_SSL_CIPHER_get_name
#define SSL_CIPHER_standard_name SharkSslOssl_SSL_CIPHER_standard_name
#define SSL_CIPHER_get_version SharkSslOssl_SSL_CIPHER_get_version
#define SSL_CIPHER_get_bits SharkSslOssl_SSL_CIPHER_get_bits
#define SSL_CIPHER_get_id SharkSslOssl_SSL_CIPHER_get_id
#define SSL_CIPHER_get_protocol_id SharkSslOssl_SSL_CIPHER_get_protocol_id
#define SSL_get_cipher_name(s) SSL_CIPHER_get_name(SSL_get_current_cipher(s))
#define SSL_get_cipher(s) SSL_get_cipher_name(s)
#define SSL_get_cipher_bits(s, bits) SSL_CIPHER_get_bits(SSL_get_current_cipher(s), (bits))
#define SSL_get_cipher_version(s) SSL_CIPHER_get_version(SSL_get_current_cipher(s))
#define SSL_CTX_set_min_proto_version SharkSslOssl_SSL_CTX_set_min_proto_version
#define SSL_CTX_set_max_proto_version SharkSslOssl_SSL_CTX_set_max_proto_version
#define SSL_CTX_get_min_proto_version SharkSslOssl_SSL_CTX_get_min_proto_version
#define SSL_CTX_get_max_proto_version SharkSslOssl_SSL_CTX_get_max_proto_version
#define SSL_set_min_proto_version SharkSslOssl_SSL_set_min_proto_version
#define SSL_set_max_proto_version SharkSslOssl_SSL_set_max_proto_version
#define SSL_get_min_proto_version SharkSslOssl_SSL_get_min_proto_version
#define SSL_get_max_proto_version SharkSslOssl_SSL_get_max_proto_version
#define SSL_CTX_set_cipher_list SharkSslOssl_SSL_CTX_set_cipher_list
#define SSL_CTX_set_ciphersuites SharkSslOssl_SSL_CTX_set_ciphersuites
#define SSL_set_cipher_list SharkSslOssl_SSL_set_cipher_list
#define SSL_set_ciphersuites SharkSslOssl_SSL_set_ciphersuites
#define SSL_CTX_set_alpn_protos SharkSslOssl_SSL_CTX_set_alpn_protos
#define SSL_set_alpn_protos SharkSslOssl_SSL_set_alpn_protos
#define SSL_CTX_set_alpn_select_cb SharkSslOssl_SSL_CTX_set_alpn_select_cb
#define SSL_get0_alpn_selected SharkSslOssl_SSL_get0_alpn_selected
#define SSL_select_next_proto SharkSslOssl_SSL_select_next_proto
#define OPENSSL_NPN_NEGOTIATED 1
#define OPENSSL_NPN_NO_OVERLAP 2
#define SSL_TLSEXT_ERR_OK 0
#define SSL_TLSEXT_ERR_ALERT_WARNING 1
#define SSL_TLSEXT_ERR_ALERT_FATAL 2
#define SSL_TLSEXT_ERR_NOACK 3

#define TLS1_2_VERSION 0x0303
#define TLS1_3_VERSION 0x0304
#define SSL2_VERSION 0x0002
#define SSL3_VERSION 0x0300
#define TLS1_VERSION 0x0301

/* The adapter's algorithms and error strings are statically available.
   The application still seeds the native random generator before TLS use. */
#define SSL_library_init() 1
#define SSL_load_error_strings() ((void)0)

#if SHARKSSL_OSSL_ENABLE_TRACE_STUBS
#define SSL_CTX_set_info_callback SharkSslOssl_SSL_CTX_set_info_callback
#define SSL_CTX_set_msg_callback SharkSslOssl_SSL_CTX_set_msg_callback
#define SSL_state_string_long SharkSslOssl_SSL_state_string_long
#define SSL_alert_type_string_long SharkSslOssl_SSL_alert_type_string_long
#define SSL_alert_desc_string_long SharkSslOssl_SSL_alert_desc_string_long
#define SSL_ST_CONNECT 0x1000
#define SSL_ST_ACCEPT 0x2000
#define SSL_CB_LOOP 0x01
#define SSL_CB_EXIT 0x02
#define SSL_CB_READ 0x04
#define SSL_CB_WRITE 0x08
#define SSL_CB_HANDSHAKE_START 0x10
#define SSL_CB_HANDSHAKE_DONE 0x20
#define SSL_CB_ALERT 0x4000
#endif

#define SSL_ERROR_NONE 0
#define SSL_ERROR_SSL 1
#define SSL_ERROR_WANT_READ 2
#define SSL_ERROR_WANT_WRITE 3
#define SSL_ERROR_WANT_X509_LOOKUP 4
#define SSL_ERROR_WANT_CONNECT 7
#define SSL_ERROR_WANT_ACCEPT 8
#define SSL_ERROR_SYSCALL 5
#define SSL_ERROR_ZERO_RETURN 6
#define SSL_VERIFY_NONE 0
#define SSL_VERIFY_PEER 1
#define SSL_VERIFY_FAIL_IF_NO_PEER_CERT 2
#define SSL_MODE_ENABLE_PARTIAL_WRITE 0x00000001L
#define SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER 0x00000002L
#define SSL_get_peer_certificate SSL_get1_peer_certificate
#define SSL_SENT_SHUTDOWN 1
#define SSL_RECEIVED_SHUTDOWN 2

#define SSL_FILETYPE_PEM 1
#define SSL_FILETYPE_ASN1 2

#ifdef __cplusplus
extern "C" {
#endif

/* TLS interfaces; see https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSslTls.html */
#if SHARKSSL_OSSL_ENABLE_TRACE_STUBS
/* Diagnostic registration only. Neither callback is retained or invoked. */
void SSL_CTX_set_info_callback(SSL_CTX* ctx, void (*cb)(const SSL*, int, int));
void SSL_CTX_set_msg_callback(SSL_CTX* ctx, void (*cb)(int, int, int,
                              const void*, size_t, SSL*, void*));
const char* SSL_state_string_long(const SSL* ssl);
const char* SSL_alert_type_string_long(int alert);
const char* SSL_alert_desc_string_long(int alert);
#endif
const SSL_METHOD* TLS_method(void);
const SSL_METHOD* TLS_client_method(void);
const SSL_METHOD* TLS_server_method(void);
SSL_CTX* SSL_CTX_new(const SSL_METHOD* method);
X509_VERIFY_PARAM* SSL_CTX_get0_param(SSL_CTX* ctx);
SSL_CTX* SSL_CTX_new_ex(OSSL_LIB_CTX* libctx, const char* properties,
                        const SSL_METHOD* method);
int SSL_CTX_up_ref(SSL_CTX* ctx);
void SSL_CTX_free(SSL_CTX* ctx);
SSL* SSL_new(SSL_CTX* ctx);
int SSL_up_ref(SSL* ssl);
void SSL_free(SSL* ssl);
SSL_CTX* SSL_get_SSL_CTX(const SSL* ssl);
/* Each setter consumes one reference, including when replacing the same BIO.
   A shared read/write BIO therefore needs two references. Getters borrow. */
void SSL_set0_rbio(SSL* ssl, BIO* bio);
void SSL_set0_wbio(SSL* ssl, BIO* bio);
void SSL_set_bio(SSL* ssl, BIO* rbio, BIO* wbio);
#if SHARKSSL_OSSL_ENABLE_SOCKET
/* Attach a caller-owned connected stream before starting TLS. */
int SSL_set_fd(SSL* ssl, int fd);
int SSL_get_rfd(const SSL* ssl);
int SSL_get_wfd(const SSL* ssl);
#endif
BIO* SSL_get_rbio(const SSL* ssl);
BIO* SSL_get_wbio(const SSL* ssl);
void SSL_CTX_set_default_passwd_cb(SSL_CTX* ctx, pem_password_cb* cb);
void SSL_CTX_set_default_passwd_cb_userdata(SSL_CTX* ctx, void* data);
#if SHARKSSL_OSSL_HAS_PEM_FILES || SHARKSSL_OSSL_PSA_CLIENT
int SSL_CTX_use_certificate_file(SSL_CTX* ctx, const char* file, int type);
int SSL_CTX_use_certificate_chain_file(SSL_CTX* ctx, const char* file);
int SSL_CTX_use_PrivateKey_file(SSL_CTX* ctx, const char* file, int type);
int SSL_CTX_load_verify_file(SSL_CTX* ctx, const char* file);
int SSL_CTX_load_verify_locations(SSL_CTX* ctx, const char* file, const char* directory);
#endif
#if SHARKSSL_OSSL_HAS_DEFAULT_VERIFY_PATHS
/* Install the configured default trust source on an idle context. */
int SSL_CTX_set_default_verify_paths(SSL_CTX* ctx);
#endif
int SSL_CTX_check_private_key(const SSL_CTX* ctx);
void SSL_CTX_set_verify(SSL_CTX* ctx, int mode, SSL_verify_cb callback);
void SSL_set_verify(SSL* ssl, int mode, SSL_verify_cb callback);
int SSL_get_ex_data_X509_STORE_CTX_idx(void);
#if SHARKSSL_OSSL_EX_DATA_SLOTS
/* Slots hold caller-owned pointers, with no duplication or lifecycle callbacks. */
int SharkSslOssl_SSL_new_ex_index(void);
#define SSL_set_ex_data SharkSslOssl_SSL_set_ex_data
#define SSL_get_ex_data SharkSslOssl_SSL_get_ex_data
int SSL_set_ex_data(SSL* ssl, int index, void* data);
void* SSL_get_ex_data(const SSL* ssl, int index);
#endif
int SSL_set1_host(SSL* ssl, const char* hostname);
int SSL_set_tlsext_host_name(SSL* ssl, const char* hostname);
long SSL_get_verify_result(const SSL* ssl);
X509* SSL_get0_peer_certificate(const SSL* ssl);
X509* SSL_get1_peer_certificate(const SSL* ssl);
int SSL_do_handshake(SSL* ssl);
int SSL_connect(SSL* ssl);
int SSL_accept(SSL* ssl);
int SSL_is_server(const SSL* ssl);
void SSL_set_connect_state(SSL* ssl);
long SSL_CTX_get_mode(const SSL_CTX* ctx);
long SSL_CTX_set_mode(SSL_CTX* ctx, long mode);
long SSL_CTX_clear_mode(SSL_CTX* ctx, long mode);
long SSL_get_mode(const SSL* ssl);
long SSL_set_mode(SSL* ssl, long mode);
long SSL_clear_mode(SSL* ssl, long mode);
void SSL_set_accept_state(SSL* ssl);
int SSL_read(SSL* ssl, void* buffer, int size);
int SSL_peek(SSL* ssl, void* buffer, int size);
int SSL_peek_ex(SSL* ssl, void* buffer, size_t size, size_t* readBytes);
int SSL_in_before(const SSL* ssl);
int SSL_in_init(const SSL* ssl);
int SSL_clear(SSL* ssl);
int SSL_renegotiate(SSL* ssl);
int SSL_get_verify_mode(const SSL* ssl);
int SSL_CTX_get_verify_mode(const SSL_CTX* ctx);
SSL_verify_cb SSL_get_verify_callback(const SSL* ssl);
SSL_verify_cb SSL_CTX_get_verify_callback(const SSL_CTX* ctx);
int SSL_write(SSL* ssl, const void* buffer, int size);
int SSL_read_ex(SSL* ssl, void* buffer, size_t size, size_t* readBytes);
int SSL_write_ex(SSL* ssl, const void* buffer, size_t size, size_t* written);
int SSL_shutdown(SSL* ssl);
int SSL_get_shutdown(const SSL* ssl);
int SSL_get_error(const SSL* ssl, int result);
int SSL_pending(const SSL* ssl);
int SSL_is_init_finished(const SSL* ssl);
const char* SSL_get_version(const SSL* ssl);
/* Negotiated information becomes available after wrapper handshake success.
   Cipher objects and strings are borrowed immutable library storage. */
int SSL_version(const SSL* ssl);
const SSL_CIPHER* SSL_get_current_cipher(const SSL* ssl);
const char* SSL_get_cipher_list(const SSL* ssl, int priority);
const char* SSL_CIPHER_get_name(const SSL_CIPHER* cipher);
const char* SSL_CIPHER_standard_name(const SSL_CIPHER* cipher);
const char* SSL_CIPHER_get_version(const SSL_CIPHER* cipher);
int SSL_CIPHER_get_bits(const SSL_CIPHER* cipher, int* algorithmBits);
uint32_t SSL_CIPHER_get_id(const SSL_CIPHER* cipher);
uint16_t SSL_CIPHER_get_protocol_id(const SSL_CIPHER* cipher);
/* Bounds: 0 (automatic), TLS1_2_VERSION or TLS1_3_VERSION. Settings are copied
   by SSL_new. Per-SSL setters reject changes once handshake processing starts. */
int SSL_CTX_set_min_proto_version(SSL_CTX* ctx, int version);
int SSL_CTX_set_max_proto_version(SSL_CTX* ctx, int version);
int SSL_CTX_get_min_proto_version(const SSL_CTX* ctx);
int SSL_CTX_get_max_proto_version(const SSL_CTX* ctx);
int SSL_set_min_proto_version(SSL* ssl, int version);
int SSL_set_max_proto_version(SSL* ssl, int version);
int SSL_get_min_proto_version(const SSL* ssl);
int SSL_get_max_proto_version(const SSL* ssl);
/* Exact colon-separated names only; no expressions, aliases or whitespace.
   Unsupported names reject the complete call without changing prior settings.
   An empty TLS 1.3 list disables its suites; an empty TLS 1.2 list fails.
   Combined native capacity and usable protocol intersection are checked when
   handshake processing starts. See compat/tls-controls.md for the subset. */
int SSL_CTX_set_cipher_list(SSL_CTX* ctx, const char* names);
int SSL_CTX_set_ciphersuites(SSL_CTX* ctx, const char* names);
int SSL_set_cipher_list(SSL* ssl, const char* names);
int SSL_set_ciphersuites(SSL* ssl, const char* names);

/* ALPN lists are copied length-prefixed binary strings. These two setters
   return ZERO on success. A zero length clears the list. */
int SSL_CTX_set_alpn_protos(SSL_CTX* ctx, const unsigned char* protos, unsigned int size);
int SSL_set_alpn_protos(SSL* ssl, const unsigned char* protos, unsigned int size);
void SSL_CTX_set_alpn_select_cb(SSL_CTX* ctx, SSL_CTX_alpn_select_cb_func callback, void* arg);
void SSL_get0_alpn_selected(const SSL* ssl, const unsigned char** data, unsigned int* size);
int SSL_select_next_proto(unsigned char** out, unsigned char* outLen,
                          const unsigned char* server, unsigned int serverLen,
                          const unsigned char* client, unsigned int clientLen);

#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_TLS */
#endif
