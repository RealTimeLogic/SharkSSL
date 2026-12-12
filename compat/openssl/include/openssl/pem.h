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
 *   $Id: pem.h 7156 2026-12-12 08:46:15Z gianluca $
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
 *   PEM software key readers.
 */

#ifndef SHARKSSL_OPENSSL_PEM_H
#define SHARKSSL_OPENSSL_PEM_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/x509.h>
#endif
#if SHARKSSL_OSSL_HAS_PKEY
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#define PEM_read_bio_PrivateKey SharkSslOssl_PEM_read_bio_PrivateKey
#define PEM_read_bio_PUBKEY SharkSslOssl_PEM_read_bio_PUBKEY
#ifdef __cplusplus
extern "C" {
#endif
EVP_PKEY* PEM_read_bio_PrivateKey(BIO*, EVP_PKEY**, pem_password_cb*, void*);
EVP_PKEY* PEM_read_bio_PUBKEY(BIO*, EVP_PKEY**, pem_password_cb*, void*);

#if SHARKSSL_OSSL_ENABLE_COMPAT11
#define PEM_R_NO_START_LINE 108
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#define PEM_R_BAD_PASSWORD_READ 104
#define PEM_write_bio_PrivateKey(b,k,c,u,l,cb,arg) SHARKSSL_OSSL_UNAVAILABLE(int)
#define PEM_write_bio_RSAPrivateKey(b,k,c,u,l,cb,arg) SHARKSSL_OSSL_UNAVAILABLE(int)
#endif
#define PEM_read_bio SharkSslOssl_PEM_read_bio
#define PEM_write_bio SharkSslOssl_PEM_write_bio
#if SHARKSSL_OSSL_ENABLE_TLS_INSPECTION
#define PEM_read_DHparams(f,d,c,a) ((void)(f), (void)(d), (void)(c), (void)(a), SHARKSSL_OSSL_UNAVAILABLE(DH*))
#endif
#define PEM_read_bio_X509 SharkSslOssl_PEM_read_bio_X509
#define PEM_write_bio_X509 SharkSslOssl_PEM_write_bio_X509
#define PEM_write_bio_X509_AUX SharkSslOssl_PEM_write_bio_X509_AUX
#define PEM_X509_INFO_read_bio SharkSslOssl_PEM_X509_INFO_read_bio
int PEM_read_bio(BIO *bio, char **name, char **header, unsigned char **data, long *length);
int PEM_write_bio(BIO *bio, const char *name, const char *header, const unsigned char *data, long length);
X509 *PEM_read_bio_X509(BIO *bio, X509 **out, pem_password_cb *cb, void *arg);
int PEM_write_bio_X509(BIO *bio, const X509 *cert);
int PEM_write_bio_X509_AUX(BIO* bio, const X509* cert);
STACK_OF(X509_INFO) *PEM_X509_INFO_read_bio(BIO *bio, STACK_OF(X509_INFO) *stack, pem_password_cb *cb, void *arg);
#define PEM_read_bio_DHparams(b,out,cb,arg) SHARKSSL_OSSL_UNAVAILABLE(DH*)
#define PEM_read_bio_X509_CRL(b,out,cb,arg) SHARKSSL_OSSL_UNAVAILABLE(X509_CRL*)
#endif

#ifdef __cplusplus
}
#endif
#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#ifdef __cplusplus
extern "C" {
#endif
int PEM_write_bio_PUBKEY(BIO* bio, EVP_PKEY* key);
int PEM_write_bio_ECPrivateKey(BIO* bio, const EC_KEY* key, const EVP_CIPHER* cipher, const unsigned char* password,
                               int passwordLength, pem_password_cb* callback, void* arg);
X509_REQ* PEM_read_bio_X509_REQ(BIO* bio, X509_REQ** out, pem_password_cb* cb, void* arg);
int PEM_write_bio_X509_REQ(BIO* bio, X509_REQ* req);
int PEM_write_bio_X509_CRL(BIO* bio, X509_CRL* crl);
#ifdef __cplusplus
}
#endif
#endif
#endif
