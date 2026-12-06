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
 *   $Id: kdf.h 7105 2026-12-06 07:48:19Z gianluca $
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
 *   OpenSSL-compatible cryptography interfaces.
 */

#ifndef SHARKSSL_EXPERIMENT_KDF_H
#define SHARKSSL_EXPERIMENT_KDF_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_EVP_HASH
#include <openssl/evp.h>
#define EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND 0
#define EVP_KDF_HKDF_MODE_EXTRACT_ONLY 1
#define EVP_KDF_HKDF_MODE_EXPAND_ONLY 2
#define EVP_PKEY_HKDEF_MODE_EXTRACT_AND_EXPAND EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND
#define EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY EVP_KDF_HKDF_MODE_EXTRACT_ONLY
#define EVP_PKEY_HKDEF_MODE_EXPAND_ONLY EVP_KDF_HKDF_MODE_EXPAND_ONLY
#define EVP_PKEY_CTX_set_hkdf_mode SharkSslOssl_EVP_PKEY_CTX_set_hkdf_mode
#define EVP_PKEY_CTX_hkdf_mode EVP_PKEY_CTX_set_hkdf_mode
#define EVP_PKEY_CTX_set_hkdf_md SharkSslOssl_EVP_PKEY_CTX_set_hkdf_md
#define EVP_PKEY_CTX_set1_hkdf_key SharkSslOssl_EVP_PKEY_CTX_set1_hkdf_key
#define EVP_PKEY_CTX_set1_hkdf_salt SharkSslOssl_EVP_PKEY_CTX_set1_hkdf_salt
#define EVP_PKEY_CTX_add1_hkdf_info SharkSslOssl_EVP_PKEY_CTX_add1_hkdf_info
#define EVP_KDF_fetch SharkSslOssl_EVP_KDF_fetch
#define EVP_KDF_up_ref SharkSslOssl_EVP_KDF_up_ref
#define EVP_KDF_free SharkSslOssl_EVP_KDF_free
#define EVP_KDF_get0_name SharkSslOssl_EVP_KDF_get0_name
#define EVP_KDF_CTX_new SharkSslOssl_EVP_KDF_CTX_new
#define EVP_KDF_CTX_free SharkSslOssl_EVP_KDF_CTX_free
#define EVP_KDF_CTX_reset SharkSslOssl_EVP_KDF_CTX_reset
#define EVP_KDF_CTX_get_kdf_size SharkSslOssl_EVP_KDF_CTX_get_kdf_size
#define EVP_KDF_CTX_set_params SharkSslOssl_EVP_KDF_CTX_set_params
#define EVP_KDF_derive SharkSslOssl_EVP_KDF_derive
#ifdef __cplusplus
extern "C" {
#endif
EVP_KDF* EVP_KDF_fetch(OSSL_LIB_CTX*, const char*, const char*);
int EVP_PKEY_CTX_set_hkdf_mode(EVP_PKEY_CTX*, int mode);
int EVP_PKEY_CTX_set_hkdf_md(EVP_PKEY_CTX*, const EVP_MD*);
int EVP_PKEY_CTX_set1_hkdf_key(EVP_PKEY_CTX*, const unsigned char*, int);
int EVP_PKEY_CTX_set1_hkdf_salt(EVP_PKEY_CTX*, const unsigned char*, int);
int EVP_PKEY_CTX_add1_hkdf_info(EVP_PKEY_CTX*, const unsigned char*, int);
int EVP_KDF_up_ref(EVP_KDF*);
void EVP_KDF_free(EVP_KDF*);
const char* EVP_KDF_get0_name(const EVP_KDF*);
EVP_KDF_CTX* EVP_KDF_CTX_new(EVP_KDF*);
void EVP_KDF_CTX_free(EVP_KDF_CTX*);
void EVP_KDF_CTX_reset(EVP_KDF_CTX*);
size_t EVP_KDF_CTX_get_kdf_size(EVP_KDF_CTX*);
int EVP_KDF_CTX_set_params(EVP_KDF_CTX*, const OSSL_PARAM[]);
int EVP_KDF_derive(EVP_KDF_CTX*, unsigned char*, size_t, const OSSL_PARAM[]);

#if SHARKSSL_OSSL_ENABLE_COMPAT11
#define EVP_PKEY_CTX_set_tls1_prf_md(c,m) SHARKSSL_OSSL_UNAVAILABLE(int)
#define EVP_PKEY_CTX_set1_tls1_prf_secret(c,s,n) SHARKSSL_OSSL_UNAVAILABLE(int)
#define EVP_PKEY_CTX_add1_tls1_prf_seed(c,s,n) SHARKSSL_OSSL_UNAVAILABLE(int)
#endif

#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_EVP_HASH */
#endif
