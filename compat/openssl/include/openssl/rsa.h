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
 *   $Id: rsa.h 7156 2026-12-12 08:46:15Z gianluca $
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
 *   RSA message signature controls.
 */

#ifndef SHARKSSL_OPENSSL_RSA_H
#define SHARKSSL_OPENSSL_RSA_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_PKEY
#include <openssl/evp.h>
#define RSA_PKCS1_PADDING 1
#define RSA_NO_PADDING 3
#define RSA_PKCS1_OAEP_PADDING 4
#define RSA_PKCS1_PSS_PADDING 6
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#define RSA_F4 0x10001L
#endif
#define RSA_PSS_SALTLEN_DIGEST (-1)
#define RSA_PSS_SALTLEN_AUTO (-2)
#define RSA_PSS_SALTLEN_MAX_SIGN RSA_PSS_SALTLEN_AUTO
#define RSA_PSS_SALTLEN_MAX (-3)
#define RSA_PSS_SALTLEN_AUTO_DIGEST_MAX (-4)
#define EVP_PKEY_CTX_set_rsa_padding SharkSslOssl_EVP_PKEY_CTX_set_rsa_padding
#define EVP_PKEY_CTX_get_rsa_padding SharkSslOssl_EVP_PKEY_CTX_get_rsa_padding
#define EVP_PKEY_CTX_set_rsa_pss_saltlen SharkSslOssl_EVP_PKEY_CTX_set_rsa_pss_saltlen
#define EVP_PKEY_CTX_get_rsa_pss_saltlen SharkSslOssl_EVP_PKEY_CTX_get_rsa_pss_saltlen
#define EVP_PKEY_CTX_set_rsa_mgf1_md SharkSslOssl_EVP_PKEY_CTX_set_rsa_mgf1_md
#define EVP_PKEY_CTX_get_rsa_mgf1_md SharkSslOssl_EVP_PKEY_CTX_get_rsa_mgf1_md
#ifdef __cplusplus
extern "C" {
#endif
int EVP_PKEY_CTX_set_rsa_padding(EVP_PKEY_CTX*, int);
int EVP_PKEY_CTX_get_rsa_padding(EVP_PKEY_CTX*, int*);
int EVP_PKEY_CTX_set_rsa_pss_saltlen(EVP_PKEY_CTX*, int);
int EVP_PKEY_CTX_get_rsa_pss_saltlen(EVP_PKEY_CTX*, int*);
int EVP_PKEY_CTX_set_rsa_mgf1_md(EVP_PKEY_CTX*, const EVP_MD*);
int EVP_PKEY_CTX_get_rsa_mgf1_md(EVP_PKEY_CTX*, const EVP_MD**);
#ifdef __cplusplus
}
#endif
#endif
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#ifdef __cplusplus
extern "C" {
#endif
#include <openssl/bn.h>
#define RSA_new SharkSslOssl_RSA_new
#define RSA_free SharkSslOssl_RSA_free
#define RSA_set0_key SharkSslOssl_RSA_set0_key
#define RSA_set0_factors SharkSslOssl_RSA_set0_factors
#define RSA_set0_crt_params SharkSslOssl_RSA_set0_crt_params
#define RSA_get0_key SharkSslOssl_RSA_get0_key
#define RSA_get0_factors SharkSslOssl_RSA_get0_factors
#define RSA_get0_crt_params SharkSslOssl_RSA_get0_crt_params
#define RSA_blinding_on SharkSslOssl_RSA_blinding_on
RSA* RSA_new(void);
void RSA_free(RSA* rsa);
int RSA_set0_key(RSA* rsa, BIGNUM* n, BIGNUM* e, BIGNUM* d);
int RSA_set0_factors(RSA* rsa, BIGNUM* p, BIGNUM* q);
int RSA_set0_crt_params(RSA* rsa, BIGNUM* dp, BIGNUM* dq, BIGNUM* iq);
void RSA_get0_key(const RSA* rsa, const BIGNUM** n, const BIGNUM** e, const BIGNUM** d);
void RSA_get0_factors(const RSA* rsa, const BIGNUM** p, const BIGNUM** q);
void RSA_get0_crt_params(const RSA* rsa, const BIGNUM** dp, const BIGNUM** dq, const BIGNUM** iq);
int RSA_blinding_on(RSA* rsa, BN_CTX* ctx);
#ifdef __cplusplus
}
#endif
#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#ifdef __cplusplus
extern "C" {
#endif
int RSA_check_key(const RSA* rsa);
#define RSA_R_BAD_E_VALUE 101
#define RSA_R_KEY_SIZE_TOO_SMALL 120
#define RSA_R_DATA_TOO_LARGE_FOR_KEY_SIZE 110
#define RSA_R_PADDING_CHECK_FAILED 114
#define RSA_R_OAEP_DECODING_ERROR 121
#define RSA_R_INVALID_PADDING_MODE 148
int RSA_generate_key_ex(RSA* rsa, int bits, BIGNUM* e, BN_GENCB* cb);
int RSA_print(BIO* bio, const RSA* rsa, int indent);
#ifdef __cplusplus
}
#endif
#endif
#endif
