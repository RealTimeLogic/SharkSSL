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
 *   $Id: ssl.h 7156 2026-12-12 08:46:15Z gianluca $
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
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/sslerr.h>
#include <openssl/pem.h>
#endif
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
#if SHARKSSL_ENABLE_KEYLOG && (!SHARKSSL_PSA_CONSUMER)
typedef void (*SSL_CTX_keylog_cb_func)(const SSL*, const char*);
#define SSL_CTX_set_keylog_callback SharkSslOssl_SSL_CTX_set_keylog_callback
#define SSL_CTX_get_keylog_callback SharkSslOssl_SSL_CTX_get_keylog_callback
void SSL_CTX_set_keylog_callback(SSL_CTX* ctx, SSL_CTX_keylog_cb_func callback);
SSL_CTX_keylog_cb_func SSL_CTX_get_keylog_callback(const SSL_CTX* ctx);
#endif
typedef int (*SSL_verify_cb)(int, X509_STORE_CTX*);
typedef int (*SSL_CTX_alpn_select_cb_func)(SSL*, const unsigned char**,
   unsigned char*, const unsigned char*, unsigned int, void*);

#define TLS_method SharkSslOssl_TLS_method
#define TLS_client_method SharkSslOssl_TLS_client_method
#define TLS_server_method SharkSslOssl_TLS_server_method
#define SSL_CTX_get0_param SharkSslOssl_SSL_CTX_get0_param
#define SSL_get0_param SharkSslOssl_SSL_get0_param
#define SSL_CTX_set_session_cache_mode SharkSslOssl_SSL_CTX_set_session_cache_mode
#define SSL_CTX_set_timeout SharkSslOssl_SSL_CTX_set_timeout
#define SSL_CTX_set_options SharkSslOssl_SSL_CTX_set_options
#define SSL_SESS_CACHE_OFF 0L
#define SSL_OP_CIPHER_SERVER_PREFERENCE (1UL << 22)
#if !SHARKSSL_OSSL_API_1_1
#define SSL_CTX_new_ex SharkSslOssl_SSL_CTX_new_ex
#endif
#define SSL_CTX_new SharkSslOssl_SSL_CTX_new
#define SSL_CTX_set_default_passwd_cb SharkSslOssl_SSL_CTX_set_default_passwd_cb
#define SSL_CTX_set_default_passwd_cb_userdata SharkSslOssl_SSL_CTX_set_default_passwd_cb_userdata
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
#define SSL_set_hostflags SharkSslOssl_SSL_set_hostflags
#define SSL_get0_peername SharkSslOssl_SSL_get0_peername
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
#define SSL_export_keying_material SharkSslOssl_SSL_export_keying_material
#define SSL_get_client_random SharkSslOssl_SSL_get_client_random
#define SSL_get_server_random SharkSslOssl_SSL_get_server_random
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
#define SSL3_RANDOM_SIZE 32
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
/* The protocol inspection and EAP builds deliver handshake messages and alerts. */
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
X509_VERIFY_PARAM* SSL_get0_param(SSL* ssl);
/* This adapter uses zero cache slots. OFF is its only session cache mode.
   The timeout setter records seconds and returns the previous setting. */
long SSL_CTX_set_session_cache_mode(SSL_CTX* ctx, long mode);
long SSL_CTX_set_timeout(SSL_CTX* ctx, long seconds);
/* The supported option is SSL_OP_CIPHER_SERVER_PREFERENCE. */
uint64_t SSL_CTX_set_options(SSL_CTX* ctx, uint64_t options);
SSL_CTX* SharkSslOssl_SSL_CTX_new_ex(OSSL_LIB_CTX* libctx, const char* properties,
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
#if SHARKSSL_OSSL_ENABLE_POSIX_THREADS
#define SSL_set_app_data(s,p) SSL_set_ex_data((s),0,(p))
#define SSL_get_app_data(s) SSL_get_ex_data((s),0)
#endif
int SSL_set_ex_data(SSL* ssl, int index, void* data);
void* SSL_get_ex_data(const SSL* ssl, int index);
#endif
int SSL_set1_host(SSL* ssl, const char* hostname);
void SSL_set_hostflags(SSL* ssl, unsigned int flags);
/* Borrow the certificate's matched DNS SAN or common name after the handshake.
   A wildcard is returned as written in the certificate. IP checks return NULL. */
const char* SSL_get0_peername(SSL* ssl);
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
/* Requires SHARKSSL_ENABLE_EXPORTER and an accepted, established connection.
   A nonzero useContext includes even an empty context for TLS 1.2. */
int SSL_export_keying_material(SSL* ssl, unsigned char* out, size_t outLen, const char* label, size_t labelLen, const unsigned char* context, size_t contextLen, int useContext);
/* TLS 1.2 Hello randoms are available only with the native exporter enabled. */
size_t SSL_get_client_random(const SSL* ssl, unsigned char* out, size_t outLen);
size_t SSL_get_server_random(const SSL* ssl, unsigned char* out, size_t outLen);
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


#if SHARKSSL_OSSL_ENABLE_COMPAT11
#define SSLv23_client_method TLS_client_method
#define SSL3_RT_CHANGE_CIPHER_SPEC 20
#define SSL3_RT_ALERT 21
#define SSL3_RT_HANDSHAKE 22
#define SSL_AD_CLOSE_NOTIFY 0
#define SSL_AD_UNEXPECTED_MESSAGE 10
#define SSL_AD_BAD_RECORD_MAC 20
#define SSL_AD_RECORD_OVERFLOW 22
#define SSL_AD_DECOMPRESSION_FAILURE 30
#define SSL_AD_HANDSHAKE_FAILURE 40
#define SSL_AD_BAD_CERTIFICATE 42
#define SSL_AD_UNSUPPORTED_CERTIFICATE 43
#define SSL_AD_CERTIFICATE_REVOKED 44
#define SSL_AD_CERTIFICATE_EXPIRED 45
#define SSL_AD_CERTIFICATE_UNKNOWN 46
#define SSL_AD_ILLEGAL_PARAMETER 47
#define SSL_AD_UNKNOWN_CA 48
#define SSL_AD_ACCESS_DENIED 49
#define SSL_AD_DECODE_ERROR 50
#define SSL_AD_DECRYPT_ERROR 51
#define SSL_AD_PROTOCOL_VERSION 70
#define SSL_AD_INSUFFICIENT_SECURITY 71
#define SSL_AD_INTERNAL_ERROR 80
#define SSL_AD_USER_CANCELLED 90
#define SSL_AD_NO_RENEGOTIATION 100
#define SSL_VERIFY_POST_HANDSHAKE 8
#define TLSEXT_NAMETYPE_host_name 0
#define SSL_MODE_AUTO_RETRY 4
#define SSL_MODE_RELEASE_BUFFERS 16
#define SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS (1UL << 11)
#define SSL_OP_LEGACY_SERVER_CONNECT (1UL << 2)
#define SSL_OP_NO_SSLv2 0
#define SSL_OP_NO_SSLv3 (1UL << 25)
#define SSL_OP_NO_TLSv1 (1UL << 26)
#define SSL_OP_NO_TLSv1_2 (1UL << 27)
#define SSL_OP_NO_TLSv1_1 (1UL << 28)
#define SSL_OP_NO_TLSv1_3 (1UL << 29)
/* The record engine does not implement legacy-peer workaround modes. */
#define SSL_OP_ALL 0UL
#define SSL_CTX_get_options SharkSslOssl_SSL_CTX_get_options
#define SSL_CTX_clear_options SharkSslOssl_SSL_CTX_clear_options
#define SSL_CTX_get_security_level SharkSslOssl_SSL_CTX_get_security_level
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
#define SSL_set_msg_callback SharkSslOssl_SSL_set_msg_callback
#define SSL_set_msg_callback_arg SharkSslOssl_SSL_set_msg_callback_arg
#define SSL_CTX_set_msg_callback_arg SharkSslOssl_SSL_CTX_set_msg_callback_arg
#define SSL_get_finished SharkSslOssl_SSL_get_finished
#define SSL_get_peer_finished SharkSslOssl_SSL_get_peer_finished
#define SSL_get_peer_cert_chain SharkSslOssl_SSL_get_peer_cert_chain
#define SSL_get0_verified_chain SharkSslOssl_SSL_get0_verified_chain
#define SSL_get1_session SharkSslOssl_SSL_get1_session
#define SSL_SESSION_free SharkSslOssl_SSL_SESSION_free
#define SSL_SESSION_get_id SharkSslOssl_SSL_SESSION_get_id
#define SSL_SESSION_get_time SharkSslOssl_SSL_SESSION_get_time
#define SSL_SESSION_get_timeout SharkSslOssl_SSL_SESSION_get_timeout
#define SSL_set_session SharkSslOssl_SSL_set_session
#define SSL_CTX_set_session_id_context SharkSslOssl_SSL_CTX_set_session_id_context
#define SSL_CTX_sess_connect SharkSslOssl_SSL_CTX_sess_connect
#define SSL_CTX_sess_connect_good SharkSslOssl_SSL_CTX_sess_connect_good
#define SSL_set_post_handshake_auth SharkSslOssl_SSL_set_post_handshake_auth
#define SSL_CTX_set_post_handshake_auth SharkSslOssl_SSL_CTX_set_post_handshake_auth
#define SSL_set_SSL_CTX SharkSslOssl_SSL_set_SSL_CTX
void SSL_set_msg_callback(SSL* ssl, void (*callback)(int, int, int, const void*, size_t, SSL*, void*));
void SSL_set_msg_callback_arg(SSL* ssl, void* arg);
void SSL_CTX_set_msg_callback_arg(SSL_CTX* ctx, void* arg);
size_t SSL_get_finished(const SSL* ssl, void* data, size_t capacity);
size_t SSL_get_peer_finished(const SSL* ssl, void* data, size_t capacity);
STACK_OF(X509)* SSL_get_peer_cert_chain(const SSL* ssl);
STACK_OF(X509)* SSL_get0_verified_chain(const SSL* ssl);
SSL_SESSION* SSL_get1_session(SSL* ssl);
void SSL_SESSION_free(SSL_SESSION* session);
const unsigned char* SSL_SESSION_get_id(const SSL_SESSION* session, unsigned int* length);
long SSL_SESSION_get_time(const SSL_SESSION* session);
long SSL_SESSION_get_timeout(const SSL_SESSION* session);
int SSL_set_session(SSL* ssl, SSL_SESSION* session);
int SSL_CTX_set_session_id_context(SSL_CTX* ctx, const unsigned char* id, unsigned int length);
long SSL_CTX_sess_connect(SSL_CTX* ctx);
long SSL_CTX_sess_connect_good(SSL_CTX* ctx);
void SSL_set_post_handshake_auth(SSL* ssl, int enabled);
void SSL_CTX_set_post_handshake_auth(SSL_CTX* ctx, int enabled);
SSL_CTX* SSL_set_SSL_CTX(SSL* ssl, SSL_CTX* ctx);
/* This client build has no server role, session cache, tickets, or renegotiation. */
#define SSL_session_reused(s) ((void)(s), 0)
#define SSL_SESSION_has_ticket(s) ((void)(s), 0)
#define SSL_SESSION_get_ticket_lifetime_hint(s) ((void)(s), 0UL)
#define SSL_CTX_get_num_tickets(c) ((void)(c), (size_t)0)
#define SSL_CTX_set_num_tickets(c,n) ((c) && ((n) == 0 || SHARKSSL_OSSL_UNAVAILABLE(int)))
#define SSL_verify_client_post_handshake(s) ((void)(s), SHARKSSL_OSSL_UNAVAILABLE(int))
#define SSL_CTX_set_tlsext_servername_callback(c,f) ((void)(c), (f) ? SHARKSSL_OSSL_UNAVAILABLE(long) : 1L)
#define SSL_CTX_set_tlsext_servername_arg(c,a) ((void)(c), (a) ? SHARKSSL_OSSL_UNAVAILABLE(long) : 1L)
#define SSL_CTX_sess_number(c) ((void)(c), 0L)
#define SSL_CTX_sess_connect_renegotiate(c) ((void)(c), 0L)
#define SSL_CTX_sess_accept(c) ((void)(c), 0L)
#define SSL_CTX_sess_accept_good(c) ((void)(c), 0L)
#define SSL_CTX_sess_accept_renegotiate(c) ((void)(c), 0L)
#define SSL_CTX_sess_hits(c) ((void)(c), 0L)
#define SSL_CTX_sess_misses(c) ((void)(c), 0L)
#define SSL_CTX_sess_timeouts(c) ((void)(c), 0L)
#define SSL_CTX_sess_cache_full(c) ((void)(c), 0L)
#endif
#define SSL_get_servername SharkSslOssl_SSL_get_servername
#define SSL_set_read_ahead SharkSslOssl_SSL_set_read_ahead
#define SSL_set_shutdown SharkSslOssl_SSL_set_shutdown
void SSL_set_read_ahead(SSL* ssl, int enabled);
void SSL_set_shutdown(SSL* ssl, int mode);
uint64_t SSL_CTX_get_options(const SSL_CTX* ctx);
uint64_t SSL_CTX_clear_options(SSL_CTX* ctx, uint64_t options);
int SSL_CTX_get_security_level(const SSL_CTX* ctx);
const char* SSL_get_servername(const SSL* ssl, int type);
#define SSLv23_server_method TLS_server_method
#define SSLv23_method TLS_method
#define SSL_get_ex_new_index(a,b,c,d,e) SharkSslOssl_SSL_new_ex_index()
#define TLS1_1_VERSION 0x0302
#define SSL_OP_SINGLE_DH_USE 0
#define SSL_OP_NO_TICKET (1UL << 14)
#define SSL_OP_NO_COMPRESSION (1UL << 17)
#define SSL_OP_NO_RENEGOTIATION (1UL << 30)
struct stack_st_SSL_CIPHER { const SSL_CIPHER **items; int count; };
#define SSL_get_ciphers SharkSslOssl_SSL_get_ciphers
#define sk_SSL_CIPHER_find SharkSslOssl_sk_SSL_CIPHER_find
#define SSL_CIPHER_description SharkSslOssl_SSL_CIPHER_description
#define SSL_CIPHER_is_aead SharkSslOssl_SSL_CIPHER_is_aead
#define SSL_CIPHER_get_cipher_nid SharkSslOssl_SSL_CIPHER_get_cipher_nid
#define SSL_CIPHER_get_digest_nid SharkSslOssl_SSL_CIPHER_get_digest_nid
#define SSL_CIPHER_get_auth_nid SharkSslOssl_SSL_CIPHER_get_auth_nid
#define SSL_CIPHER_get_kx_nid SharkSslOssl_SSL_CIPHER_get_kx_nid
STACK_OF(SSL_CIPHER)* SSL_get_ciphers(const SSL* ssl);
int sk_SSL_CIPHER_find(STACK_OF(SSL_CIPHER)* ciphers, const SSL_CIPHER* cipher);
char* SSL_CIPHER_description(const SSL_CIPHER* cipher, char* buffer, int size);
int SSL_CIPHER_is_aead(const SSL_CIPHER* cipher);
int SSL_CIPHER_get_cipher_nid(const SSL_CIPHER* cipher);
int SSL_CIPHER_get_digest_nid(const SSL_CIPHER* cipher);
int SSL_CIPHER_get_auth_nid(const SSL_CIPHER* cipher);
int SSL_CIPHER_get_kx_nid(const SSL_CIPHER* cipher);
#if !SHARKSSL_SSL_SERVER_CODE
/* The list offered by the remote client is available on server connections only. */
#define SSL_get_client_ciphers(ssl) ((void)(ssl), (STACK_OF(SSL_CIPHER)*)NULL)
#endif
#define BIO_f_ssl SharkSslOssl_BIO_f_ssl
#define BIO_set_ssl SharkSslOssl_BIO_set_ssl
#define SSL_CTX_use_certificate SharkSslOssl_SSL_CTX_use_certificate
#define SSL_CTX_get0_certificate SharkSslOssl_SSL_CTX_get0_certificate
#define SSL_CTX_add_extra_chain_cert SharkSslOssl_SSL_CTX_add_extra_chain_cert
#define SSL_CTX_use_PrivateKey SharkSslOssl_SSL_CTX_use_PrivateKey
#define SSL_CTX_set_security_level SharkSslOssl_SSL_CTX_set_security_level
#define SSL_CTX_set1_groups SharkSslOssl_SSL_CTX_set1_groups
#define SSL_CTX_get_default_passwd_cb SharkSslOssl_SSL_CTX_get_default_passwd_cb
#define SSL_CTX_get_default_passwd_cb_userdata SharkSslOssl_SSL_CTX_get_default_passwd_cb_userdata
#define SSL_get1_supported_ciphers SharkSslOssl_SSL_get1_supported_ciphers
#define sk_SSL_CIPHER_free SharkSslOssl_sk_SSL_CIPHER_free
const BIO_METHOD *BIO_f_ssl(void);
long BIO_set_ssl(BIO *bio, SSL *ssl, int closeFlag);
int SSL_CTX_use_certificate(SSL_CTX *ctx, X509 *cert);
X509 *SSL_CTX_get0_certificate(const SSL_CTX *ctx);
int SSL_CTX_add_extra_chain_cert(SSL_CTX *ctx, X509 *cert);
int SSL_CTX_use_PrivateKey(SSL_CTX *ctx, EVP_PKEY *key);
void SSL_CTX_set_security_level(SSL_CTX *ctx, int level);
int SSL_CTX_set1_groups(SSL_CTX *ctx, const int *groups, size_t count);
pem_password_cb *SSL_CTX_get_default_passwd_cb(const SSL_CTX *ctx);
void *SSL_CTX_get_default_passwd_cb_userdata(const SSL_CTX *ctx);
STACK_OF(SSL_CIPHER) *SSL_get1_supported_ciphers(SSL *ssl);
void sk_SSL_CIPHER_free(STACK_OF(SSL_CIPHER) *list);
#define SSL_CTX_get_cert_store(ctx) ((X509_STORE*)(ctx))
#define sk_SSL_CIPHER_num(s) ((s) ? (s)->count : -1)
#define sk_SSL_CIPHER_value(s,i) ((s)->items[i])
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
#define SSL_CTX_set_tmp_ecdh(c,k) ((void)(c), (void)(k), SHARKSSL_OSSL_UNAVAILABLE(long))
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#include <openssl/ec.h>
#else
#define EC_KEY_new_by_curve_name(n) ((void)(n), SHARKSSL_OSSL_UNAVAILABLE(EC_KEY*))
#define EC_KEY_free(k) OPENSSL_free(k)
#endif
#endif
#define SSL_CTX_set_tmp_dh(ctx,dh) SHARKSSL_OSSL_UNAVAILABLE(int)
#define SSL_CTX_add_client_CA(ctx,cert) SHARKSSL_OSSL_UNAVAILABLE(int)
#define SSL_CTX_set_client_CA_list(ctx,s) ((void)SHARKSSL_OSSL_UNAVAILABLE(int))
static inline int SharkSslOssl_SSL_get_peer_tmp_key(const SSL* ssl, EVP_PKEY** key)
{
   (void)ssl;
   if (key)
   {
      *key = NULL;
   }
   return 0;
}
#define SSL_get_peer_tmp_key SharkSslOssl_SSL_get_peer_tmp_key
#endif

#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_TLS */
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* OpenSSL 1.1.1 values of the constants the cryptography 44 CFFI binding
   exports. Obsolete OpenSSL options are 0 there as well. */
#define SSL_CB_READ_ALERT (SSL_CB_ALERT | SSL_CB_READ)
#define SSL_CB_WRITE_ALERT (SSL_CB_ALERT | SSL_CB_WRITE)
#define SSL_CB_ACCEPT_LOOP (SSL_ST_ACCEPT | SSL_CB_LOOP)
#define SSL_CB_ACCEPT_EXIT (SSL_ST_ACCEPT | SSL_CB_EXIT)
#define SSL_CB_CONNECT_LOOP (SSL_ST_CONNECT | SSL_CB_LOOP)
#define SSL_CB_CONNECT_EXIT (SSL_ST_CONNECT | SSL_CB_EXIT)
#define SSL_ST_MASK 0x0FFF
#define TLS_ST_BEFORE 0
#define TLS_ST_OK 1
#define SSL_VERIFY_CLIENT_ONCE 4
#define TLSEXT_STATUSTYPE_ocsp 1
#define SSL_SESS_CACHE_CLIENT 0x0001L
#define SSL_SESS_CACHE_SERVER 0x0002L
#define SSL_SESS_CACHE_BOTH (SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_SERVER)
#define SSL_SESS_CACHE_NO_AUTO_CLEAR 0x0080L
#define SSL_SESS_CACHE_NO_INTERNAL_LOOKUP 0x0100L
#define SSL_SESS_CACHE_NO_INTERNAL_STORE 0x0200L
#define SSL_SESS_CACHE_NO_INTERNAL (SSL_SESS_CACHE_NO_INTERNAL_LOOKUP | SSL_SESS_CACHE_NO_INTERNAL_STORE)
#define SSL_OP_NO_QUERY_MTU (1UL << 12)
#define SSL_OP_COOKIE_EXCHANGE (1UL << 13)
#define SSL_OP_TLS_ROLLBACK_BUG (1UL << 23)
#define SSL_OP_MICROSOFT_SESS_ID_BUG 0x0UL
#define SSL_OP_NETSCAPE_CHALLENGE_BUG 0x0UL
#define SSL_OP_NETSCAPE_REUSE_CIPHER_CHANGE_BUG 0x0UL
#define SSL_OP_SSLREF2_REUSE_CERT_TYPE_BUG 0x0UL
#define SSL_OP_MICROSOFT_BIG_SSLV3_BUFFER 0x0UL
#define SSL_OP_MSIE_SSLV2_RSA_PADDING 0x0UL
#define SSL_OP_SSLEAY_080_CLIENT_DH_BUG 0x0UL
#define SSL_OP_TLS_D5_BUG 0x0UL
#define SSL_OP_TLS_BLOCK_PADDING_BUG 0x0UL
#define SSL_OP_SINGLE_ECDH_USE 0x0UL
#define SSL_OP_EPHEMERAL_RSA 0x0UL
#define SSL_OP_PKCS1_CHECK_1 0x0UL
#define SSL_OP_PKCS1_CHECK_2 0x0UL
#define SSL_OP_NETSCAPE_CA_DN_BUG 0x0UL
#define SSL_OP_NETSCAPE_DEMO_CIPHER_CHANGE_BUG 0x0UL
#define SSL_READ_EARLY_DATA_ERROR 0
#ifdef __cplusplus
extern "C" {
#endif
/* Interfaces of the cryptography 44 CFFI binding. This client-only adapter
   has no DTLS, early data, external PSK, custom extensions, OCSP stapling
   or per-connection identities: those fail with ERR_R_UNSUPPORTED. */
typedef int (*custom_ext_add_cb)(SSL*, unsigned int, const unsigned char**, size_t*, int*, void*);
typedef void (*custom_ext_free_cb)(SSL*, unsigned int, const unsigned char*, void*);
typedef int (*custom_ext_parse_cb)(SSL*, unsigned int, const unsigned char*, size_t, int*, void*);
struct timeval;
const SSL_METHOD* DTLS_method(void);
const SSL_METHOD* DTLS_server_method(void);
const SSL_METHOD* DTLS_client_method(void);
long DTLSv1_get_timeout(SSL* ssl, struct timeval* timeout);
long DTLSv1_handle_timeout(SSL* ssl);
int DTLSv1_listen(SSL* ssl, BIO_ADDR* peer);
size_t DTLS_get_data_mtu(const SSL* ssl);
long SSL_set_mtu(SSL* ssl, long mtu);
void SSL_CTX_set_cookie_generate_cb(SSL_CTX* ctx, int (*cb)(SSL*, unsigned char*, unsigned int*));
void SSL_CTX_set_cookie_verify_cb(SSL_CTX* ctx, int (*cb)(SSL*, const unsigned char*, unsigned int));
const SSL_CIPHER* SSL_CIPHER_find(SSL* ssl, const unsigned char* bytes);
int SSL_CTX_add_client_custom_ext(SSL_CTX* ctx, unsigned int type, custom_ext_add_cb add, custom_ext_free_cb release,
                                  void* addArg, custom_ext_parse_cb parse, void* parseArg);
int SSL_CTX_add_server_custom_ext(SSL_CTX* ctx, unsigned int type, custom_ext_add_cb add, custom_ext_free_cb release,
                                  void* addArg, custom_ext_parse_cb parse, void* parseArg);
int SSL_extension_supported(unsigned int type);
long SSL_CTX_get_session_cache_mode(SSL_CTX* ctx);
long SSL_CTX_get_timeout(const SSL_CTX* ctx);
void SSL_CTX_set_verify_depth(SSL_CTX* ctx, int depth);
int SSL_CTX_get_verify_depth(const SSL_CTX* ctx);
int SSL_CTX_set1_sigalgs_list(SSL_CTX* ctx, const char* list);
void SSL_CTX_set_cert_cb(SSL_CTX* ctx, int (*cb)(SSL*, void*), void* arg);
void SSL_set_cert_cb(SSL* ssl, int (*cb)(SSL*, void*), void* arg);
void SSL_CTX_set_cert_store(SSL_CTX* ctx, X509_STORE* store);
int SSL_CTX_set_max_early_data(SSL_CTX* ctx, uint32_t bytes);
void SSL_CTX_set_psk_find_session_callback(SSL_CTX* ctx, int (*cb)(SSL*, const unsigned char*, size_t, SSL_SESSION**));
void SSL_CTX_set_psk_use_session_callback(SSL_CTX* ctx, int (*cb)(SSL*, const EVP_MD*, const unsigned char**, size_t*, SSL_SESSION**));
long SSL_CTX_set_tlsext_status_cb(SSL_CTX* ctx, int (*cb)(SSL*, void*));
long SSL_CTX_set_tlsext_status_arg(SSL_CTX* ctx, void* arg);
long SSL_set_tlsext_status_type(SSL* ssl, long type);
long SSL_set_tlsext_status_ocsp_resp(SSL* ssl, unsigned char* response, int length);
long SSL_get_tlsext_status_ocsp_resp(SSL* ssl, const unsigned char** response);
SSL_SESSION* SSL_SESSION_new(void);
SSL_SESSION* SSL_get_session(const SSL* ssl);
size_t SSL_SESSION_get_master_key(const SSL_SESSION* session, unsigned char* out, size_t outLen);
uint32_t SSL_SESSION_get_max_early_data(const SSL_SESSION* session);
int SSL_SESSION_set1_master_key(SSL_SESSION* session, const unsigned char* key, size_t length);
int SSL_SESSION_set_cipher(SSL_SESSION* session, const SSL_CIPHER* cipher);
int SSL_SESSION_set_protocol_version(SSL_SESSION* session, int version);
SSL_SESSION* d2i_SSL_SESSION(SSL_SESSION** out, const unsigned char** in, long length);
int i2d_SSL_SESSION(SSL_SESSION* session, unsigned char** out);
X509* SSL_get_certificate(const SSL* ssl);
STACK_OF(X509_NAME)* SSL_get_client_CA_list(const SSL* ssl);
STACK_OF(X509_NAME)* SSL_load_client_CA_file(const char* file);
long SSL_get_extms_support(SSL* ssl);
uint64_t SSL_get_options(const SSL* ssl);
uint64_t SSL_set_options(SSL* ssl, uint64_t options);
int SSL_want_read(const SSL* ssl);
int SSL_want_write(const SSL* ssl);
int SSL_renegotiate_pending(const SSL* ssl);
long SSL_total_renegotiations(SSL* ssl);
int SSL_use_certificate(SSL* ssl, X509* cert);
int SSL_use_PrivateKey(SSL* ssl, EVP_PKEY* key);
int SSL_read_early_data(SSL* ssl, void* buffer, size_t size, size_t* read);
int SSL_write_early_data(SSL* ssl, const void* buffer, size_t size, size_t* written);
#ifdef __cplusplus
}
#endif
#endif
#endif
