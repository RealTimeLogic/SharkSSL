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
 *   $Id: RsyslogTls.h 7094 2026-12-04 14:21:20Z gianluca $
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

/* Compatibility for the unmodified rsyslog 8.2412.0 TCP/TLS stream driver. */
#ifndef SHARKSSL_RSYSLOG_TLS_H
#define SHARKSSL_RSYSLOG_TLS_H
/* Select the rsyslog OpenSSL 3 source branch inside this profile. */
#define OPENSSL_VERSION_NUMBER 0x30000000L
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>

int Rsyslog_tls_init(void);
SSL_CTX *Rsyslog_new_context(const SSL_METHOD *method);
SSL *Rsyslog_new_session(SSL_CTX *ctx);
void Rsyslog_reject_context(SSL_CTX *ctx);
void Rsyslog_reject_depth(SSL *ssl, int depth);
char *Rsyslog_name(const X509_NAME *name, char *buffer, int size);

#define OPENSSL_init_ssl(flags, settings) Rsyslog_tls_init()
#undef SSL_CTX_new
#define SSL_CTX_new Rsyslog_new_context
#undef SSL_new
#define SSL_new Rsyslog_new_session
/* nsd sets both flags before choosing a role. On outgoing connections
   FAIL_IF_NO_PEER_CERT is server-only. Keep the verification callback. */
static inline void Rsyslog_connect_state(SSL *ssl)
{
   int mode = SSL_get_verify_mode(ssl);
   if(mode & SSL_VERIFY_FAIL_IF_NO_PEER_CERT)
      SSL_set_verify(ssl, mode & ~SSL_VERIFY_FAIL_IF_NO_PEER_CERT, SSL_get_verify_callback(ssl));
   SSL_set_connect_state(ssl);
}
#undef SSL_set_connect_state
#define SSL_set_connect_state Rsyslog_connect_state
#define SSL_set_verify_depth Rsyslog_reject_depth
#if SHARKSSL_ENABLE_CERT_X509_METADATA
#undef X509_NAME_oneline
#endif
#define X509_NAME_oneline Rsyslog_name
/* rsyslog only borrows the peer certificate until its SSL object is freed. */
#undef SSL_get_peer_certificate
#define SSL_get_peer_certificate SharkSslOssl_SSL_get0_peer_certificate

/* nsd_ptcp owns and closes the descriptor. OpenSSL socket BIOs leave its
   blocking mode intact when rsyslog sends the BIO_C_SET_NBIO control. */
#undef BIO_new_socket
#define BIO_new_socket(fd,flag) SharkSslOssl_BIO_new_socket(fd,BIO_NOCLOSE)
#define BIO_C_SET_NBIO 102
#define BIO_set_nbio(bio,enable) BIO_ctrl(bio,BIO_C_SET_NBIO,(enable),NULL)
#define SSL_MODE_AUTO_RETRY 0
#define SSL_OP_NO_SSLv2 0
#define SSL_OP_NO_SSLv3 0
#define SSL_OP_COOKIE_EXCHANGE 0
#undef SSL_CTX_set_options
#define SSL_CTX_set_options(ctx,bits) ((void)(ctx))
#define SSL_CTX_sess_set_cache_size(ctx,size) ((void)(ctx))
#undef SSL_CTX_set_timeout
#define SSL_CTX_set_timeout(ctx,sec) ((void)(ctx))

/* Optional BIO debug notifications and diagnostic-only negotiation queries. */
#define BIO_CB_FREE 1
#define BIO_CB_READ 2
#define BIO_CB_WRITE 3
#define BIO_CB_PUTS 4
#define BIO_CB_GETS 5
#define BIO_CB_CTRL 6
#define BIO_CB_RETURN 0x80
#define BIO_set_callback_ex(bio,cb) ((void)(bio),(void)(cb))
#define SSL_get_shared_ciphers(ssl,buf,len) ((char *)NULL)
#define SSL_get_shared_curve(ssl,index) (-1)

/* The TCP forwarding profile has no DTLS cookies, engines or legacy
   process-wide locking callbacks. */
#define SSL_CTX_set_cookie_generate_cb(ctx,cb) ((void)(cb))
#define SSL_CTX_set_cookie_verify_cb(ctx,cb) ((void)(cb))
#define CRYPTO_set_dynlock_create_callback(cb) ((void)(cb))
#define CRYPTO_set_dynlock_lock_callback(cb) ((void)(cb))
#define CRYPTO_set_dynlock_destroy_callback(cb) ((void)(cb))
#define CRYPTO_cleanup_all_ex_data() ((void)0)
#define EVP_cleanup() ((void)0)
#define ENGINE_load_builtin_engines() ((void)0)
#define ENGINE_register_all_complete() ((void)0)
#define ENGINE_get_first() ((ENGINE *)NULL)
#define ENGINE_get_next(e) ((ENGINE *)NULL)
#define ENGINE_get_default_RSA() ((ENGINE *)NULL)
#define ENGINE_get_init_function(e) NULL
#define ENGINE_get_id(e) ((const char *)NULL)
#define ENGINE_get_name(e) ((const char *)NULL)
#define ENGINE_by_id(id) ((ENGINE *)NULL)
#define ENGINE_init(e) 0
#define ENGINE_set_default_DSA(e) ((void)(e))
#define ENGINE_set_default_ciphers(e) ((void)(e))
#define ENGINE_finish(e) ((void)(e))
#define ENGINE_free(e) ((void)(e))
#define ENGINE_cleanup() ((void)0)

/* Requests for a CRL or a certificate fingerprint are rejected. */
typedef SSL_CTX X509_STORE;
#define SSL_CTX_get_cert_store(ctx) (ctx)
#define X509_STORE_load_file(store,file) 0
#define X509_V_FLAG_CRL_CHECK 4
#define X509_STORE_set_flags(store,flags) ((void)(store))
#undef X509_digest
#define X509_digest(cert,digest,out,len) 0

/* rsyslog logs rejected SSL_CONF commands and can continue. Mark the
   affected context so that it cannot open a session under other settings. */
typedef SSL_CTX *SSL_CONF_CTX;
#define SSL_CONF_CTX_new() (&(SSL_CONF_CTX){NULL})
#define SSL_CONF_CTX_set_ssl_ctx(conf,ctx) (*(conf)=(ctx), Rsyslog_reject_context(ctx))
#define SSL_CONF_FLAG_CLIENT 1
#define SSL_CONF_FLAG_SERVER 2
#define SSL_CONF_FLAG_FILE 4
#define SSL_CONF_FLAG_SHOW_ERRORS 16
#define SSL_CONF_CTX_set_flags(conf,flags) ((void)(conf))
#define SSL_CONF_cmd(conf,cmd,value) (0)
#define SSL_CONF_CTX_finish(conf) 0
#define SSL_CONF_CTX_free(conf) ((void)(conf))
#endif
