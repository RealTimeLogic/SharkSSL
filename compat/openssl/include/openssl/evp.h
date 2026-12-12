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
 *   $Id: evp.h 7159 2026-12-12 21:38:21Z wini $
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
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#include <stdint.h>
#endif
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/bio.h>
#endif
#include <openssl/crypto.h>
#include <openssl/types.h>
#include <openssl/params.h>
#include <openssl/evp_hash.h>
/* The adapter uses static algorithm descriptors. */
#define OpenSSL_add_all_algorithms() ((void)0)
#define OpenSSL_add_all_ciphers() OpenSSL_add_all_algorithms()
#define OpenSSL_add_all_digests() OpenSSL_add_all_algorithms()
#define EVP_MAX_KEY_LENGTH 64
#define EVP_cleanup() ((void)0)
#if SHARKSSL_OSSL_HAS_EVP_GCM
#include <openssl/obj_mac.h>
#if SHARKSSL_OSSL_ENABLE_CMAC
#define EVP_CIPH_CBC_MODE 0x2
#define EVP_aes_128_cbc SharkSslOssl_EVP_aes_128_cbc
#define EVP_aes_192_cbc SharkSslOssl_EVP_aes_192_cbc
#define EVP_aes_256_cbc SharkSslOssl_EVP_aes_256_cbc
#endif
#define EVP_CIPH_CFB_MODE 0x3
#define EVP_CIPH_CTR_MODE 0x5
#define EVP_aes_128_ctr SharkSslOssl_EVP_aes_128_ctr
#define EVP_aes_192_ctr SharkSslOssl_EVP_aes_192_ctr
#define EVP_aes_256_ctr SharkSslOssl_EVP_aes_256_ctr
#define EVP_CIPH_GCM_MODE 0x6
#if !SHARKSSL_OSSL_API_1_1
#define EVP_CIPHER_fetch SharkSslOssl_EVP_CIPHER_fetch
#define EVP_CIPHER_free SharkSslOssl_EVP_CIPHER_free
#define EVP_CIPHER_get0_name SharkSslOssl_EVP_CIPHER_get0_name
#define EVP_CIPHER_CTX_get_mode EVP_CIPHER_CTX_mode
#endif
#define EVP_CIPHER_get_nid SharkSslOssl_EVP_CIPHER_get_nid
#define EVP_CIPHER_get_mode SharkSslOssl_EVP_CIPHER_get_mode
#define EVP_get_cipherbynid SharkSslOssl_EVP_get_cipherbynid
#define EVP_CIPHER_nid EVP_CIPHER_get_nid
#define EVP_CIPHER_mode EVP_CIPHER_get_mode
#define EVP_CIPHER_name SharkSslOssl_EVP_CIPHER_get0_name
#define EVP_CIPHER_key_length EVP_CIPHER_get_key_length
#define EVP_CIPHER_iv_length EVP_CIPHER_get_iv_length
#define EVP_CIPHER_block_size EVP_CIPHER_get_block_size
#define EVP_CIPHER_CTX_cipher EVP_CIPHER_CTX_get0_cipher
#define EVP_CIPHER_CTX_get_nid(c) EVP_CIPHER_get_nid(EVP_CIPHER_CTX_get0_cipher(c))
#define EVP_CIPHER_CTX_mode(c) EVP_CIPHER_get_mode(EVP_CIPHER_CTX_get0_cipher(c))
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
#define EVP_aes_128_cfb128 SharkSslOssl_EVP_aes_128_cfb128
#define EVP_aes_128_cfb EVP_aes_128_cfb128
#define EVP_aes_128_gcm SharkSslOssl_EVP_aes_128_gcm
#define EVP_aes_256_gcm SharkSslOssl_EVP_aes_256_gcm
#define EVP_CIPHER_up_ref SharkSslOssl_EVP_CIPHER_up_ref
#define EVP_CIPHER_get_key_length SharkSslOssl_EVP_CIPHER_get_key_length
#define EVP_CIPHER_get_iv_length SharkSslOssl_EVP_CIPHER_get_iv_length
#define EVP_CIPHER_get_block_size SharkSslOssl_EVP_CIPHER_get_block_size
#define EVP_CIPHER_CTX_new SharkSslOssl_EVP_CIPHER_CTX_new
#define EVP_CIPHER_CTX_free SharkSslOssl_EVP_CIPHER_CTX_free
#define EVP_CIPHER_CTX_reset SharkSslOssl_EVP_CIPHER_CTX_reset
#define EVP_CIPHER_CTX_copy SharkSslOssl_EVP_CIPHER_CTX_copy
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
/* Fetch accepts compiled AES algorithms, a NULL library context and NULL/empty
   properties. Each cipher context retains its fetched descriptor. */
#if SHARKSSL_OSSL_ENABLE_CMAC
/* CBC descriptors select the AES key size for CMAC_Init. */
const EVP_CIPHER* EVP_aes_128_cbc(void);
const EVP_CIPHER* EVP_aes_192_cbc(void);
const EVP_CIPHER* EVP_aes_256_cbc(void);
#endif
const EVP_CIPHER* EVP_aes_128_cfb128(void);
const EVP_CIPHER* EVP_aes_128_ctr(void);
const EVP_CIPHER* EVP_aes_192_ctr(void);
const EVP_CIPHER* EVP_aes_256_ctr(void);
const EVP_CIPHER* EVP_aes_128_gcm(void);
int EVP_CIPHER_get_nid(const EVP_CIPHER* cipher);
int EVP_CIPHER_get_mode(const EVP_CIPHER* cipher);
const EVP_CIPHER* EVP_get_cipherbynid(int nid);
int EVP_CipherInit(EVP_CIPHER_CTX*, const EVP_CIPHER*, const unsigned char*, const unsigned char*, int);
int EVP_EncryptInit(EVP_CIPHER_CTX*, const EVP_CIPHER*, const unsigned char*, const unsigned char*);
int EVP_DecryptInit(EVP_CIPHER_CTX*, const EVP_CIPHER*, const unsigned char*, const unsigned char*);
const EVP_CIPHER* EVP_aes_256_gcm(void);
EVP_CIPHER* SharkSslOssl_EVP_CIPHER_fetch(OSSL_LIB_CTX*, const char*, const char*);
void SharkSslOssl_EVP_CIPHER_free(EVP_CIPHER*);
int EVP_CIPHER_up_ref(EVP_CIPHER*);
int EVP_CIPHER_get_key_length(const EVP_CIPHER*);
int EVP_CIPHER_get_iv_length(const EVP_CIPHER*);
int EVP_CIPHER_get_block_size(const EVP_CIPHER*);
const char* SharkSslOssl_EVP_CIPHER_get0_name(const EVP_CIPHER*);
EVP_CIPHER_CTX* EVP_CIPHER_CTX_new(void);
void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX*);
int EVP_CIPHER_CTX_reset(EVP_CIPHER_CTX*);
int EVP_CIPHER_CTX_copy(EVP_CIPHER_CTX* dst, const EVP_CIPHER_CTX* src);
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

#if SHARKSSL_OSSL_ENABLE_COMPAT11
#define EVP_MAX_IV_LENGTH 16
#ifndef EVP_CIPH_CBC_MODE
#define EVP_CIPH_CBC_MODE 0x2
#endif
#define EVP_CIPH_OFB_MODE 4
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#define EVP_CIPH_ECB_MODE 1
#define EVP_CIPH_STREAM_CIPHER 0
#define EVP_CIPH_XTS_MODE 0x10001
#define EVP_CIPH_VARIABLE_LENGTH 0x8
#define EVP_CIPH_CUSTOM_IV 0x10
#define EVP_CIPH_ALWAYS_CALL_INIT 0x20
#define EVP_CIPH_CTRL_INIT 0x40
#define EVP_CIPH_RAND_KEY 0x200
#define EVP_CIPH_CUSTOM_COPY 0x400
#define EVP_CTRL_RAND_KEY 0x6
#define EVP_R_XTS_DUPLICATED_KEYS 192
#define EVP_R_XTS_DATA_UNIT_IS_TOO_LARGE 191
#define EVP_R_INVALID_KEY_LENGTH 130
#define EVP_R_DIFFERENT_KEY_TYPES 101
#define EVP_R_DIFFERENT_PARAMETERS 153
#define EVP_R_EXPECTING_A_EC_KEY 142
#define EVP_R_OPERATON_NOT_INITIALIZED 151
#define EVP_R_BAD_DECRYPT 100
#define EVP_R_MEMORY_LIMIT_EXCEEDED 172
#define EVP_R_PBKDF2_ERROR 181
int EVP_PBE_scrypt(const char* password, size_t passLen, const unsigned char* salt, size_t saltLen,
                   uint64_t n, uint64_t r, uint64_t p, uint64_t maxmem, unsigned char* out, size_t len);
#define EVP_R_WRONG_FINAL_BLOCK_LENGTH 109
#ifndef EVP_R_DATA_NOT_MULTIPLE_OF_BLOCK_LENGTH
#define EVP_R_DATA_NOT_MULTIPLE_OF_BLOCK_LENGTH 138
#endif
const EVP_CIPHER* EVP_aes_128_xts(void);
const EVP_CIPHER* EVP_aes_256_xts(void);
const EVP_CIPHER* EVP_chacha20(void);
const EVP_CIPHER* EVP_chacha20_poly1305(void);
const EVP_CIPHER* EVP_des_ede3_ecb(void);
const EVP_CIPHER* EVP_des_ede3_cbc(void);
const EVP_CIPHER* EVP_des_ede3_cfb64(void);
const EVP_CIPHER* EVP_des_ede3_cfb8(void);
const EVP_CIPHER* EVP_des_ede3_ofb(void);
const EVP_CIPHER* EVP_rc4(void);
#define EVP_CIPHER_CTX_set_padding SharkSslOssl_EVP_CIPHER_CTX_set_padding
int EVP_CIPHER_CTX_set_padding(EVP_CIPHER_CTX* ctx, int padding);
#endif
#define EVP_CIPH_FLAG_AEAD_CIPHER 0x200000
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#if SHARKSSL_OSSL_API_1_1
#define EVP_CIPH_FLAG_DEFAULT_ASN1 0x1000
#else
#define EVP_CIPH_FLAG_DEFAULT_ASN1 0
#define EVP_CIPHER_flags SharkSslOssl_EVP_CIPHER_flags
#endif
unsigned long EVP_CIPHER_flags(const EVP_CIPHER* cipher);
#else
#define EVP_CIPHER_flags(c) \
    (EVP_CIPHER_mode(c) == EVP_CIPH_GCM_MODE ? EVP_CIPH_FLAG_AEAD_CIPHER : 0)
#endif
#define EVP_CIPHER_CTX_flags(c) EVP_CIPHER_flags(EVP_CIPHER_CTX_cipher(c))
#define EVP_PKEY_DSA 116
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#define EVP_PKEY_DH 28
#endif
#define EVP_PKEY_TLS1_PRF 1021
#ifndef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#define EVP_des_ede3_ecb() EVP_get_cipherbyname("DES-EDE3-ECB")
#endif
#define BIO_f_base64() SHARKSSL_OSSL_UNAVAILABLE(const BIO_METHOD*)
#define EVP_md5_sha1() SHARKSSL_OSSL_UNAVAILABLE(const EVP_MD*)
#endif

#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_EVP_GCM */
#if SHARKSSL_OSSL_ENABLE_CMS_READER
#ifndef EVP_aes_256_cbc
#define EVP_aes_256_cbc() SHARKSSL_OSSL_UNAVAILABLE(const EVP_CIPHER*)
#endif
#ifndef EVP_CIPHER_CTX_set_padding
#define EVP_CIPHER_CTX_set_padding(ctx,n) SHARKSSL_OSSL_UNAVAILABLE(int)
#endif
#endif

#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#ifdef __cplusplus
extern "C" {
#endif
#include <openssl/rsa.h>
#if SHARKSSL_OSSL_HAS_PKEY
#define i2d_PUBKEY SharkSslOssl_i2d_PUBKEY
#define i2d_PublicKey SharkSslOssl_i2d_PublicKey
int i2d_PUBKEY(const EVP_PKEY* key, unsigned char** out);
int i2d_PublicKey(const EVP_PKEY* key, unsigned char** out);
#endif
#define EVP_PKEY_new SharkSslOssl_EVP_PKEY_new
#define EVP_R_DECODE_ERROR 114
#define EVP_PKEY_get0_RSA SharkSslOssl_EVP_PKEY_get0_RSA
#define EVP_PKEY_get1_RSA SharkSslOssl_EVP_PKEY_get1_RSA
#define EVP_PKEY_set1_RSA SharkSslOssl_EVP_PKEY_set1_RSA
#define EVP_PKEY_cmp SharkSslOssl_EVP_PKEY_cmp
EVP_PKEY* EVP_PKEY_new(void);
RSA* EVP_PKEY_get0_RSA(const EVP_PKEY* key);
RSA* EVP_PKEY_get1_RSA(EVP_PKEY* key);
int EVP_PKEY_set1_RSA(EVP_PKEY* key, RSA* rsa);
int EVP_PKEY_cmp(const EVP_PKEY* a, const EVP_PKEY* b);
#if !SHARKSSL_OSSL_ENABLE_X25519
#define EVP_PKEY_keygen_init(c) SHARKSSL_OSSL_UNAVAILABLE(int)
#define EVP_PKEY_keygen(c,p) SHARKSSL_OSSL_UNAVAILABLE(int)
#endif
#define EVP_PKEY_CTX_set_rsa_keygen_bits(c,b) SHARKSSL_OSSL_UNAVAILABLE(int)
#define EVP_CTRL_GCM_SET_IV_FIXED 0x12
#define EVP_CTRL_GCM_IV_GEN 0x13
#define EVP_CIPHER_CTX_get_iv SharkSslOssl_EVP_CIPHER_CTX_get_iv
#define EVP_CIPHER_CTX_set_iv SharkSslOssl_EVP_CIPHER_CTX_set_iv
#if !defined(SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL) || !SHARKSSL_OSSL_API_1_1
#define EVP_CIPHER_CTX_set_key_length SharkSslOssl_EVP_CIPHER_CTX_set_key_length
#define EVP_Cipher SharkSslOssl_EVP_Cipher
#endif
int EVP_CIPHER_CTX_set_key_length(EVP_CIPHER_CTX* ctx,int bytes);
int EVP_CIPHER_CTX_get_iv(const EVP_CIPHER_CTX* ctx,unsigned char* iv,size_t len);
int EVP_CIPHER_CTX_set_iv(EVP_CIPHER_CTX* ctx,const unsigned char* iv,size_t len);
int EVP_Cipher(EVP_CIPHER_CTX* ctx,unsigned char* out,const unsigned char* in,unsigned int size);
#ifdef __cplusplus
}
#endif
#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#ifdef __cplusplus
extern "C" {
#endif
int EVP_PKEY_assign_RSA(EVP_PKEY* key, RSA* rsa);
int EVP_PKEY_set1_EC_KEY(EVP_PKEY* key, EC_KEY* ec);
EC_KEY* EVP_PKEY_get1_EC_KEY(EVP_PKEY* key);
int EVP_PKEY_set1_DSA(EVP_PKEY* key, DSA* dsa);
int EVP_PKEY_type(int type);
#ifdef __cplusplus
}
#endif
#endif
#endif
