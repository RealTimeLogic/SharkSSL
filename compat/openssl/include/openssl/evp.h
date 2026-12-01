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
 *   $Id: evp.h 7050 2026-12-01 19:13:16Z wini $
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
 *   OpenSSL-compatible AES-GCM EVP interfaces.
 */

#ifndef SHARKSSL_EXPERIMENT_OSSL_EVP_H
#define SHARKSSL_EXPERIMENT_OSSL_EVP_H
#include <SharkSslOsslConfig.h>
#include <openssl/types.h>
#include <openssl/params.h>
#include <openssl/evp_hash.h>
/* The adapter uses static algorithm descriptors. */
#define OpenSSL_add_all_algorithms() ((void)0)
#define EVP_cleanup() ((void)0)
#if SHARKSSL_OSSL_HAS_EVP_GCM
#include <openssl/obj_mac.h>
#define EVP_CIPH_GCM_MODE 0x6
#define EVP_CIPHER_get_nid SharkSslOssl_EVP_CIPHER_get_nid
#define EVP_CIPHER_get_mode SharkSslOssl_EVP_CIPHER_get_mode
#define EVP_get_cipherbynid SharkSslOssl_EVP_get_cipherbynid
#define EVP_CIPHER_nid EVP_CIPHER_get_nid
#define EVP_CIPHER_mode EVP_CIPHER_get_mode
#define EVP_CIPHER_name EVP_CIPHER_get0_name
#define EVP_CIPHER_key_length EVP_CIPHER_get_key_length
#define EVP_CIPHER_iv_length EVP_CIPHER_get_iv_length
#define EVP_CIPHER_block_size EVP_CIPHER_get_block_size
#define EVP_CIPHER_CTX_cipher EVP_CIPHER_CTX_get0_cipher
#define EVP_CIPHER_CTX_get_mode(c) EVP_CIPHER_get_mode(EVP_CIPHER_CTX_get0_cipher(c))
#define EVP_CIPHER_CTX_get_nid(c) EVP_CIPHER_get_nid(EVP_CIPHER_CTX_get0_cipher(c))
#define EVP_CIPHER_CTX_mode EVP_CIPHER_CTX_get_mode
#define EVP_CIPHER_CTX_nid EVP_CIPHER_CTX_get_nid
#define EVP_CIPHER_CTX_key_length EVP_CIPHER_CTX_get_key_length
#define EVP_CIPHER_CTX_iv_length EVP_CIPHER_CTX_get_iv_length
#define EVP_CIPHER_CTX_block_size EVP_CIPHER_CTX_get_block_size
#define EVP_CIPHER_CTX_init EVP_CIPHER_CTX_reset
#define EVP_CIPHER_CTX_cleanup EVP_CIPHER_CTX_reset
#define EVP_CipherInit SharkSslOssl_EVP_CipherInit
#define EVP_EncryptInit SharkSslOssl_EVP_EncryptInit
#define EVP_DecryptInit SharkSslOssl_EVP_DecryptInit
#define EVP_CipherFinal EVP_CipherFinal_ex
#define EVP_EncryptFinal EVP_EncryptFinal_ex
#define EVP_DecryptFinal EVP_DecryptFinal_ex
#define EVP_aes_128_gcm SharkSslOssl_EVP_aes_128_gcm
#define EVP_aes_256_gcm SharkSslOssl_EVP_aes_256_gcm
#define EVP_CIPHER_fetch SharkSslOssl_EVP_CIPHER_fetch
#define EVP_CIPHER_free SharkSslOssl_EVP_CIPHER_free
#define EVP_CIPHER_up_ref SharkSslOssl_EVP_CIPHER_up_ref
#define EVP_CIPHER_get_key_length SharkSslOssl_EVP_CIPHER_get_key_length
#define EVP_CIPHER_get_iv_length SharkSslOssl_EVP_CIPHER_get_iv_length
#define EVP_CIPHER_get_block_size SharkSslOssl_EVP_CIPHER_get_block_size
#define EVP_CIPHER_get0_name SharkSslOssl_EVP_CIPHER_get0_name
#define EVP_CIPHER_CTX_new SharkSslOssl_EVP_CIPHER_CTX_new
#define EVP_CIPHER_CTX_free SharkSslOssl_EVP_CIPHER_CTX_free
#define EVP_CIPHER_CTX_reset SharkSslOssl_EVP_CIPHER_CTX_reset
#define EVP_CIPHER_CTX_get_key_length SharkSslOssl_EVP_CIPHER_CTX_get_key_length
#define EVP_CIPHER_CTX_get_iv_length SharkSslOssl_EVP_CIPHER_CTX_get_iv_length
#define EVP_CIPHER_CTX_get_block_size SharkSslOssl_EVP_CIPHER_CTX_get_block_size
#define EVP_CIPHER_CTX_get0_cipher SharkSslOssl_EVP_CIPHER_CTX_get0_cipher
#define EVP_CIPHER_CTX_set_params SharkSslOssl_EVP_CIPHER_CTX_set_params
#define EVP_CIPHER_CTX_get_params SharkSslOssl_EVP_CIPHER_CTX_get_params
#define EVP_CipherInit_ex SharkSslOssl_EVP_CipherInit_ex
#define EVP_EncryptInit_ex SharkSslOssl_EVP_EncryptInit_ex
#define EVP_DecryptInit_ex SharkSslOssl_EVP_DecryptInit_ex
#define EVP_CIPHER_CTX_ctrl SharkSslOssl_EVP_CIPHER_CTX_ctrl
#define EVP_get_cipherbyname SharkSslOssl_EVP_get_cipherbyname
#define EVP_CTRL_AEAD_SET_IVLEN 0x9
#define EVP_CTRL_AEAD_GET_TAG 0x10
#define EVP_CTRL_AEAD_SET_TAG 0x11
#define EVP_CTRL_GCM_SET_IVLEN EVP_CTRL_AEAD_SET_IVLEN
#define EVP_CTRL_GCM_GET_TAG EVP_CTRL_AEAD_GET_TAG
#define EVP_CTRL_GCM_SET_TAG EVP_CTRL_AEAD_SET_TAG
#define EVP_CipherInit_ex2 SharkSslOssl_EVP_CipherInit_ex2
#define EVP_EncryptInit_ex2 SharkSslOssl_EVP_EncryptInit_ex2
#define EVP_DecryptInit_ex2 SharkSslOssl_EVP_DecryptInit_ex2
#define EVP_CipherUpdate SharkSslOssl_EVP_CipherUpdate
#define EVP_EncryptUpdate SharkSslOssl_EVP_EncryptUpdate
#define EVP_DecryptUpdate SharkSslOssl_EVP_DecryptUpdate
#define EVP_CipherFinal_ex SharkSslOssl_EVP_CipherFinal_ex
#define EVP_EncryptFinal_ex SharkSslOssl_EVP_EncryptFinal_ex
#define EVP_DecryptFinal_ex SharkSslOssl_EVP_DecryptFinal_ex
#ifdef __cplusplus
extern "C" {
#endif
/* Fetch supports compiled AES-128-GCM/AES-256-GCM, NULL library context, and
   NULL/empty properties only. Contexts retain the fetched cipher reference. */
const EVP_CIPHER* EVP_aes_128_gcm(void);
int EVP_CIPHER_get_nid(const EVP_CIPHER* cipher);
int EVP_CIPHER_get_mode(const EVP_CIPHER* cipher);
const EVP_CIPHER* EVP_get_cipherbynid(int nid);
int EVP_CipherInit(EVP_CIPHER_CTX*, const EVP_CIPHER*, const unsigned char*, const unsigned char*, int);
int EVP_EncryptInit(EVP_CIPHER_CTX*, const EVP_CIPHER*, const unsigned char*, const unsigned char*);
int EVP_DecryptInit(EVP_CIPHER_CTX*, const EVP_CIPHER*, const unsigned char*, const unsigned char*);
const EVP_CIPHER* EVP_aes_256_gcm(void);
EVP_CIPHER* EVP_CIPHER_fetch(OSSL_LIB_CTX*, const char*, const char*);
void EVP_CIPHER_free(EVP_CIPHER*);
int EVP_CIPHER_up_ref(EVP_CIPHER*);
int EVP_CIPHER_get_key_length(const EVP_CIPHER*);
int EVP_CIPHER_get_iv_length(const EVP_CIPHER*);
int EVP_CIPHER_get_block_size(const EVP_CIPHER*);
const char* EVP_CIPHER_get0_name(const EVP_CIPHER*);
EVP_CIPHER_CTX* EVP_CIPHER_CTX_new(void);
void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX*);
int EVP_CIPHER_CTX_reset(EVP_CIPHER_CTX*);
int EVP_CIPHER_CTX_get_key_length(const EVP_CIPHER_CTX*);
int EVP_CIPHER_CTX_get_iv_length(const EVP_CIPHER_CTX*);
int EVP_CIPHER_CTX_get_block_size(const EVP_CIPHER_CTX*);
const EVP_CIPHER* EVP_CIPHER_CTX_get0_cipher(const EVP_CIPHER_CTX*);
int EVP_CIPHER_CTX_set_params(EVP_CIPHER_CTX*, const OSSL_PARAM[]);
int EVP_CIPHER_CTX_get_params(EVP_CIPHER_CTX*, OSSL_PARAM[]);
const EVP_CIPHER* EVP_get_cipherbyname(const char*);
int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX*, int, int, void*);
int EVP_CipherInit_ex(EVP_CIPHER_CTX*, const EVP_CIPHER*, ENGINE*, const unsigned char*,
                      const unsigned char*, int);
int EVP_EncryptInit_ex(EVP_CIPHER_CTX*, const EVP_CIPHER*, ENGINE*, const unsigned char*,
                       const unsigned char*);
int EVP_DecryptInit_ex(EVP_CIPHER_CTX*, const EVP_CIPHER*, ENGINE*, const unsigned char*,
                       const unsigned char*);
int EVP_CipherInit_ex2(EVP_CIPHER_CTX*, const EVP_CIPHER*, const unsigned char*,
                       const unsigned char*, int, const OSSL_PARAM[]);
int EVP_EncryptInit_ex2(EVP_CIPHER_CTX*, const EVP_CIPHER*, const unsigned char*,
                        const unsigned char*, const OSSL_PARAM[]);
int EVP_DecryptInit_ex2(EVP_CIPHER_CTX*, const EVP_CIPHER*, const unsigned char*,
                        const unsigned char*, const OSSL_PARAM[]);
int EVP_CipherUpdate(EVP_CIPHER_CTX*, unsigned char*, int*, const unsigned char*, int);
int EVP_EncryptUpdate(EVP_CIPHER_CTX*, unsigned char*, int*, const unsigned char*, int);
int EVP_DecryptUpdate(EVP_CIPHER_CTX*, unsigned char*, int*, const unsigned char*, int);
int EVP_CipherFinal_ex(EVP_CIPHER_CTX*, unsigned char*, int*);
int EVP_EncryptFinal_ex(EVP_CIPHER_CTX*, unsigned char*, int*);
int EVP_DecryptFinal_ex(EVP_CIPHER_CTX*, unsigned char*, int*);
#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_EVP_GCM */
#endif
