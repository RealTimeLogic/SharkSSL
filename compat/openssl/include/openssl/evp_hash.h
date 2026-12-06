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
 *   $Id: evp_hash.h 7108 2026-12-06 13:55:16Z gianluca $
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
 *   OpenSSL-compatible EVP declarations.
 */

/* Copyright (C) Real Time Logic LLC, 2026. OpenSSL-compatible cryptography interfaces. */
#ifndef SHARKSSL_EXPERIMENT_EVP_HASH_H
#define SHARKSSL_EXPERIMENT_EVP_HASH_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_EVP_HASH
#include <openssl/params.h>
#include <openssl/obj_mac.h>
#if !SHARKSSL_OSSL_API_1_1
#define EVP_MD_fetch SharkSslOssl_EVP_MD_fetch
#define EVP_MD_free SharkSslOssl_EVP_MD_free
#define EVP_MD_get0_name SharkSslOssl_EVP_MD_get0_name
#endif
#define EVP_MD_get_type SharkSslOssl_EVP_MD_get_type
#define EVP_get_digestbynid SharkSslOssl_EVP_get_digestbynid
#define EVP_MD_type EVP_MD_get_type
#define EVP_MD_nid EVP_MD_get_type
#define EVP_MD_size EVP_MD_get_size
#define EVP_MD_block_size EVP_MD_get_block_size
#define EVP_MD_name SharkSslOssl_EVP_MD_get0_name
#define EVP_MD_CTX_md EVP_MD_CTX_get0_md
#define EVP_MD_CTX_get_size(c) EVP_MD_get_size(EVP_MD_CTX_get0_md(c))
#define EVP_MD_CTX_get_block_size(c) EVP_MD_get_block_size(EVP_MD_CTX_get0_md(c))
#define EVP_MD_CTX_get_type(c) EVP_MD_get_type(EVP_MD_CTX_get0_md(c))
#define EVP_MD_CTX_type EVP_MD_CTX_get_type
#define EVP_MD_CTX_size EVP_MD_CTX_get_size
#define EVP_MD_CTX_block_size EVP_MD_CTX_get_block_size
#define EVP_MD_CTX_create EVP_MD_CTX_new
#define EVP_MD_CTX_destroy EVP_MD_CTX_free
#define EVP_MD_CTX_init EVP_MD_CTX_reset
#define EVP_MD_CTX_cleanup EVP_MD_CTX_reset
#define EVP_MD_CTX_copy EVP_MD_CTX_copy_ex
#define EVP_MAX_MD_SIZE 64
#define EVP_PKEY_HKDF NID_hkdf
#define EVP_PKEY_CTX_new_id SharkSslOssl_EVP_PKEY_CTX_new_id
#define EVP_PKEY_CTX_free SharkSslOssl_EVP_PKEY_CTX_free
#define EVP_PKEY_derive_init SharkSslOssl_EVP_PKEY_derive_init
#define EVP_PKEY_derive SharkSslOssl_EVP_PKEY_derive
#define PKCS5_PBKDF2_HMAC SharkSslOssl_PKCS5_PBKDF2_HMAC
#if SHARKSSL_OSSL_HAS_PKEY
#define EVP_PKEY_RSA 6
#define EVP_PKEY_EC 408
#if SHARKSSL_OSSL_ENABLE_X25519
#define EVP_PKEY_X25519 NID_X25519
#define EVP_PKEY_X448 NID_X448
#define EVP_PKEY_new_raw_private_key SharkSslOssl_EVP_PKEY_new_raw_private_key
#define EVP_PKEY_new_raw_public_key SharkSslOssl_EVP_PKEY_new_raw_public_key
#define EVP_PKEY_get_raw_public_key SharkSslOssl_EVP_PKEY_get_raw_public_key
#define EVP_PKEY_keygen_init SharkSslOssl_EVP_PKEY_keygen_init
#define EVP_PKEY_keygen SharkSslOssl_EVP_PKEY_keygen
#define EVP_PKEY_derive_set_peer SharkSslOssl_EVP_PKEY_derive_set_peer
#endif
#define EVP_PKEY_up_ref SharkSslOssl_EVP_PKEY_up_ref
#define EVP_PKEY_free SharkSslOssl_EVP_PKEY_free
#define EVP_PKEY_get_size SharkSslOssl_EVP_PKEY_get_size
#define EVP_PKEY_get_base_id SharkSslOssl_EVP_PKEY_get_base_id
#define EVP_PKEY_size EVP_PKEY_get_size
#define EVP_PKEY_base_id EVP_PKEY_get_base_id
#define EVP_PKEY_get_id SharkSslOssl_EVP_PKEY_get_id
#define EVP_PKEY_id EVP_PKEY_get_id
#define EVP_PKEY_get_bits SharkSslOssl_EVP_PKEY_get_bits
#define EVP_PKEY_bits EVP_PKEY_get_bits
#define EVP_PKEY_get0_type_name SharkSslOssl_EVP_PKEY_get0_type_name
#define EVP_PKEY_is_a SharkSslOssl_EVP_PKEY_is_a
#define EVP_PKEY_get_default_digest_nid SharkSslOssl_EVP_PKEY_get_default_digest_nid
#define EVP_PKEY_CTX_new SharkSslOssl_EVP_PKEY_CTX_new
#define EVP_PKEY_CTX_new_from_pkey SharkSslOssl_EVP_PKEY_CTX_new_from_pkey
#define EVP_PKEY_CTX_get0_pkey SharkSslOssl_EVP_PKEY_CTX_get0_pkey
#define EVP_MD_CTX_get_pkey_ctx SharkSslOssl_EVP_MD_CTX_get_pkey_ctx
#define EVP_MD_CTX_pkey_ctx EVP_MD_CTX_get_pkey_ctx
#define EVP_PKEY_sign_init SharkSslOssl_EVP_PKEY_sign_init
#define EVP_PKEY_verify_init SharkSslOssl_EVP_PKEY_verify_init
#define EVP_PKEY_CTX_set_signature_md SharkSslOssl_EVP_PKEY_CTX_set_signature_md
#define EVP_PKEY_CTX_get_signature_md SharkSslOssl_EVP_PKEY_CTX_get_signature_md
#define EVP_PKEY_sign SharkSslOssl_EVP_PKEY_sign
#define EVP_PKEY_verify SharkSslOssl_EVP_PKEY_verify
#define EVP_DigestSignInit SharkSslOssl_EVP_DigestSignInit
#define EVP_DigestVerifyInit SharkSslOssl_EVP_DigestVerifyInit
#define EVP_DigestSignUpdate SharkSslOssl_EVP_DigestSignUpdate
#define EVP_DigestVerifyUpdate SharkSslOssl_EVP_DigestVerifyUpdate
#define EVP_DigestSignFinal SharkSslOssl_EVP_DigestSignFinal
#define EVP_DigestVerifyFinal SharkSslOssl_EVP_DigestVerifyFinal
#define EVP_DigestSign SharkSslOssl_EVP_DigestSign
#define EVP_DigestVerify SharkSslOssl_EVP_DigestVerify
#define EVP_SignInit EVP_DigestInit
#define EVP_SignInit_ex EVP_DigestInit_ex
#define EVP_SignUpdate EVP_DigestUpdate
#define EVP_VerifyInit EVP_DigestInit
#define EVP_VerifyInit_ex EVP_DigestInit_ex
#define EVP_VerifyUpdate EVP_DigestUpdate
#define EVP_SignFinal SharkSslOssl_EVP_SignFinal
#define EVP_VerifyFinal SharkSslOssl_EVP_VerifyFinal
#define EVP_SignFinal_ex SharkSslOssl_EVP_SignFinal_ex
#define EVP_VerifyFinal_ex SharkSslOssl_EVP_VerifyFinal_ex
#endif
#define EVP_sha1 SharkSslOssl_EVP_sha1
#if SHARKSSL_OSSL_ENABLE_MD5
#define EVP_md5 SharkSslOssl_EVP_md5
#endif
#define EVP_sha256 SharkSslOssl_EVP_sha256
#define EVP_sha384 SharkSslOssl_EVP_sha384
#define EVP_sha512 SharkSslOssl_EVP_sha512
#define EVP_MD_up_ref SharkSslOssl_EVP_MD_up_ref
#define EVP_MD_get_size SharkSslOssl_EVP_MD_get_size
#define EVP_MD_get_block_size SharkSslOssl_EVP_MD_get_block_size
#define EVP_MD_CTX_new SharkSslOssl_EVP_MD_CTX_new
#define EVP_MD_CTX_free SharkSslOssl_EVP_MD_CTX_free
#define EVP_MD_CTX_reset SharkSslOssl_EVP_MD_CTX_reset
#define EVP_MD_CTX_copy_ex SharkSslOssl_EVP_MD_CTX_copy_ex
#define EVP_MD_CTX_get0_md SharkSslOssl_EVP_MD_CTX_get0_md
#define EVP_DigestInit SharkSslOssl_EVP_DigestInit
#define EVP_DigestInit_ex SharkSslOssl_EVP_DigestInit_ex
#define EVP_DigestFinal SharkSslOssl_EVP_DigestFinal
#define EVP_Digest SharkSslOssl_EVP_Digest
#define EVP_Q_digest SharkSslOssl_EVP_Q_digest
#define EVP_get_digestbyname SharkSslOssl_EVP_get_digestbyname
#define EVP_DigestInit_ex2 SharkSslOssl_EVP_DigestInit_ex2
#define EVP_DigestUpdate SharkSslOssl_EVP_DigestUpdate
#define EVP_DigestFinal_ex SharkSslOssl_EVP_DigestFinal_ex
#define EVP_MAC_fetch SharkSslOssl_EVP_MAC_fetch
#define EVP_MAC_up_ref SharkSslOssl_EVP_MAC_up_ref
#define EVP_MAC_free SharkSslOssl_EVP_MAC_free
#define EVP_MAC_get0_name SharkSslOssl_EVP_MAC_get0_name
#define EVP_MAC_CTX_new SharkSslOssl_EVP_MAC_CTX_new
#define EVP_MAC_CTX_free SharkSslOssl_EVP_MAC_CTX_free
#define EVP_MAC_CTX_dup SharkSslOssl_EVP_MAC_CTX_dup
#define EVP_MAC_CTX_set_params SharkSslOssl_EVP_MAC_CTX_set_params
#define EVP_MAC_CTX_get_mac_size SharkSslOssl_EVP_MAC_CTX_get_mac_size
#define EVP_MAC_CTX_get_block_size SharkSslOssl_EVP_MAC_CTX_get_block_size
#define EVP_MAC_init SharkSslOssl_EVP_MAC_init
#define EVP_MAC_update SharkSslOssl_EVP_MAC_update
#define EVP_MAC_final SharkSslOssl_EVP_MAC_final
#ifdef __cplusplus
extern "C" {
#endif
const EVP_MD* EVP_sha1(void);
#if SHARKSSL_OSSL_ENABLE_MD5
const EVP_MD* EVP_md5(void);
#endif
const EVP_MD* EVP_sha256(void);
int EVP_MD_get_type(const EVP_MD* md);
const EVP_MD* EVP_get_digestbynid(int nid);
EVP_PKEY_CTX* EVP_PKEY_CTX_new_id(int id, ENGINE* engine);
void EVP_PKEY_CTX_free(EVP_PKEY_CTX*);
int EVP_PKEY_derive_init(EVP_PKEY_CTX*);
int EVP_PKEY_derive(EVP_PKEY_CTX*, unsigned char* output, size_t* size);
int PKCS5_PBKDF2_HMAC(const char* password, int passwordLen,
                      const unsigned char* salt, int saltLen, int iterations,
                      const EVP_MD* md, int size, unsigned char* output);
#if SHARKSSL_OSSL_HAS_PKEY
int EVP_PKEY_up_ref(EVP_PKEY*);
void EVP_PKEY_free(EVP_PKEY*);
#if SHARKSSL_OSSL_ENABLE_X25519
EVP_PKEY* EVP_PKEY_new_raw_private_key(int type, ENGINE* engine, const unsigned char* raw, size_t size);
EVP_PKEY* EVP_PKEY_new_raw_public_key(int type, ENGINE* engine, const unsigned char* raw, size_t size);
int EVP_PKEY_get_raw_public_key(const EVP_PKEY* key, unsigned char* output, size_t* size);
int EVP_PKEY_keygen_init(EVP_PKEY_CTX* ctx);
int EVP_PKEY_keygen(EVP_PKEY_CTX* ctx, EVP_PKEY** out);
int EVP_PKEY_derive_set_peer(EVP_PKEY_CTX* ctx, EVP_PKEY* peer);
#endif
int EVP_PKEY_get_size(const EVP_PKEY*);
int EVP_PKEY_get_base_id(const EVP_PKEY*);
int EVP_PKEY_get_id(const EVP_PKEY*);
int EVP_PKEY_get_bits(const EVP_PKEY*);
const char* EVP_PKEY_get0_type_name(const EVP_PKEY*);
int EVP_PKEY_is_a(const EVP_PKEY*, const char*);
int EVP_PKEY_get_default_digest_nid(EVP_PKEY*, int*);
EVP_PKEY_CTX* EVP_PKEY_CTX_new(EVP_PKEY*, ENGINE*);
EVP_PKEY_CTX* EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX*, EVP_PKEY*, const char*);
EVP_PKEY* EVP_PKEY_CTX_get0_pkey(EVP_PKEY_CTX*);
EVP_PKEY_CTX* EVP_MD_CTX_get_pkey_ctx(const EVP_MD_CTX*);
int EVP_PKEY_sign_init(EVP_PKEY_CTX*);
int EVP_PKEY_verify_init(EVP_PKEY_CTX*);
int EVP_PKEY_CTX_set_signature_md(EVP_PKEY_CTX*, const EVP_MD*);
int EVP_PKEY_CTX_get_signature_md(EVP_PKEY_CTX*, const EVP_MD**);
int EVP_PKEY_sign(EVP_PKEY_CTX*, unsigned char*, size_t*, const unsigned char*, size_t);
int EVP_PKEY_verify(EVP_PKEY_CTX*, const unsigned char*, size_t, const unsigned char*, size_t);
int EVP_DigestSignInit(EVP_MD_CTX*, EVP_PKEY_CTX**, const EVP_MD*, ENGINE*, EVP_PKEY*);
int EVP_DigestVerifyInit(EVP_MD_CTX*, EVP_PKEY_CTX**, const EVP_MD*, ENGINE*, EVP_PKEY*);
int EVP_DigestSignUpdate(EVP_MD_CTX*, const void*, size_t);
int EVP_DigestVerifyUpdate(EVP_MD_CTX*, const void*, size_t);
int EVP_DigestSignFinal(EVP_MD_CTX*, unsigned char*, size_t*);
int EVP_DigestVerifyFinal(EVP_MD_CTX*, const unsigned char*, size_t);
int EVP_DigestSign(EVP_MD_CTX*, unsigned char*, size_t*, const unsigned char*, size_t);
int EVP_DigestVerify(EVP_MD_CTX*, const unsigned char*, size_t, const unsigned char*, size_t);
int EVP_SignFinal(EVP_MD_CTX*, unsigned char*, unsigned int*, EVP_PKEY*);
int EVP_VerifyFinal(EVP_MD_CTX*, const unsigned char*, unsigned int, EVP_PKEY*);
int EVP_SignFinal_ex(EVP_MD_CTX*, unsigned char*, unsigned int*, EVP_PKEY*, OSSL_LIB_CTX*, const char*);
int EVP_VerifyFinal_ex(EVP_MD_CTX*, const unsigned char*, unsigned int, EVP_PKEY*, OSSL_LIB_CTX*, const char*);
#endif
const EVP_MD* EVP_sha384(void);
const EVP_MD* EVP_sha512(void);
EVP_MD* SharkSslOssl_EVP_MD_fetch(OSSL_LIB_CTX*, const char*, const char*);
int EVP_MD_up_ref(EVP_MD*);
void SharkSslOssl_EVP_MD_free(EVP_MD*);
int EVP_MD_get_size(const EVP_MD*);
int EVP_MD_get_block_size(const EVP_MD*);
const char* SharkSslOssl_EVP_MD_get0_name(const EVP_MD*);
EVP_MD_CTX* EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX*);
int EVP_MD_CTX_reset(EVP_MD_CTX*);
int EVP_MD_CTX_copy_ex(EVP_MD_CTX*, const EVP_MD_CTX*);
const EVP_MD* EVP_MD_CTX_get0_md(const EVP_MD_CTX*);
const EVP_MD* EVP_get_digestbyname(const char*);
int EVP_DigestInit(EVP_MD_CTX*, const EVP_MD*);
int EVP_DigestInit_ex(EVP_MD_CTX*, const EVP_MD*, ENGINE*);
int EVP_DigestFinal(EVP_MD_CTX*, unsigned char*, unsigned int*);
int EVP_Digest(const void*, size_t, unsigned char*, unsigned int*, const EVP_MD*, ENGINE*);
int EVP_Q_digest(OSSL_LIB_CTX*, const char*, const char*, const void*, size_t,
                 unsigned char*, size_t*);
int EVP_DigestInit_ex2(EVP_MD_CTX*, const EVP_MD*, const OSSL_PARAM[]);
int EVP_DigestUpdate(EVP_MD_CTX*, const void*, size_t);
int EVP_DigestFinal_ex(EVP_MD_CTX*, unsigned char*, unsigned int*);
EVP_MAC* EVP_MAC_fetch(OSSL_LIB_CTX*, const char*, const char*);
int EVP_MAC_up_ref(EVP_MAC*);
void EVP_MAC_free(EVP_MAC*);
const char* EVP_MAC_get0_name(const EVP_MAC*);
EVP_MAC_CTX* EVP_MAC_CTX_new(EVP_MAC*);
void EVP_MAC_CTX_free(EVP_MAC_CTX*);
EVP_MAC_CTX* EVP_MAC_CTX_dup(const EVP_MAC_CTX*);
int EVP_MAC_CTX_set_params(EVP_MAC_CTX*, const OSSL_PARAM[]);
size_t EVP_MAC_CTX_get_mac_size(EVP_MAC_CTX*);
size_t EVP_MAC_CTX_get_block_size(EVP_MAC_CTX*);
int EVP_MAC_init(EVP_MAC_CTX*, const unsigned char*, size_t, const OSSL_PARAM[]);
int EVP_MAC_update(EVP_MAC_CTX*, const unsigned char*, size_t);
int EVP_MAC_final(EVP_MAC_CTX*, unsigned char*, size_t*, size_t);
#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_EVP_HASH */
#endif
