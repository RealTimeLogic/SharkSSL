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
 *   $Id: SharkSslPSAInternal.h 7251 2026-12-21 22:27:54Z gianluca $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2010 - 2026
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

#ifndef SHARKSSL_PSA_INTERNAL_H
#define SHARKSSL_PSA_INTERNAL_H

#include "psa/crypto.h"
#include "SharkSslCrypto.h"
#include <limits.h>

/** Fixed lengths of the curves and AES modes supported by this provider. */
#define SHARKSSL_PSA_P256_SCALAR_LENGTH              32
#define SHARKSSL_PSA_P256_COORDINATES_LENGTH         (2 * SHARKSSL_PSA_P256_SCALAR_LENGTH)
#define SHARKSSL_PSA_P256_PUBLIC_KEY_LENGTH          (1 + SHARKSSL_PSA_P256_COORDINATES_LENGTH)
#define SHARKSSL_PSA_P256_SIGNATURE_LENGTH           SHARKSSL_PSA_P256_COORDINATES_LENGTH
#define SHARKSSL_PSA_P256_BITS                       256
#define SHARKSSL_PSA_P384_SCALAR_LENGTH              48
#define SHARKSSL_PSA_P384_COORDINATES_LENGTH         (2 * SHARKSSL_PSA_P384_SCALAR_LENGTH)
#define SHARKSSL_PSA_P384_PUBLIC_KEY_LENGTH          (1 + SHARKSSL_PSA_P384_COORDINATES_LENGTH)
#define SHARKSSL_PSA_P384_SIGNATURE_LENGTH           SHARKSSL_PSA_P384_COORDINATES_LENGTH
#define SHARKSSL_PSA_P384_BITS                       384
#define SHARKSSL_PSA_SECP_R1_SCALAR_MAX_LENGTH       SHARKSSL_PSA_P384_SCALAR_LENGTH
#define SHARKSSL_PSA_SECP_R1_COORDINATES_MAX_LENGTH  SHARKSSL_PSA_P384_COORDINATES_LENGTH
#define SHARKSSL_PSA_X25519_KEY_LENGTH               32
#define SHARKSSL_PSA_X25519_LOW_BITS_MASK            0x07
#define SHARKSSL_PSA_X25519_HIGH_BITS_MASK           0xc0
#define SHARKSSL_PSA_X25519_HIGH_BITS_VALUE          0x40
#define SHARKSSL_PSA_SECP_R1_COORDINATE_COUNT        2
#define SHARKSSL_PSA_SECP_R1_PUBLIC_PREFIX_LENGTH    1
#define SHARKSSL_PSA_CHACHA20_KEY_LENGTH             32
#define SHARKSSL_PSA_X25519_BITS                     255
#define SHARKSSL_PSA_AES_BLOCK_LENGTH                SHARKSSL_AES_BLOCK_LEN
#define SHARKSSL_PSA_AES_128_KEY_LENGTH              16
#define SHARKSSL_PSA_AES_256_KEY_LENGTH              32
#define SHARKSSL_PSA_IS_SP800_108(alg)               (PSA_ALG_IS_SP800_108_COUNTER_HMAC(alg) || (PSA_ALG_SP800_108_COUNTER_CMAC == (alg)))
#define SHARKSSL_PSA_GCM_NONCE_LENGTH                12
#define SHARKSSL_PSA_GCM_TAG_LENGTH                  16
#define SHARKSSL_PSA_RSA_MIN_BITS                    2048
#define SHARKSSL_PSA_RSA_MIN_MODULUS_LENGTH          (SHARKSSL_PSA_RSA_MIN_BITS / 8)
#define SHARKSSL_PSA_RSA_MAX_MODULUS_LENGTH          (SHARKSSL_PSA_RSA_MAX_BITS / 8)
#define SHARKSSL_PSA_RSA_PUBLIC_MAX_MODULUS_LENGTH   (SHARKSSL_PSA_RSA_PUBLIC_MAX_BITS / 8)
#define SHARKSSL_PSA_RSA_MAX_FACTOR_LENGTH           (SHARKSSL_PSA_RSA_MAX_MODULUS_LENGTH / 2)
#define SHARKSSL_PSA_HASH_COUNT_WORD_BITS            (sizeof(U32) * 8)
/* PSA SPAKE2+ registration draws eight extra bytes per scalar before reduction. */
#define SHARKSSL_PSA_SPAKE2P_SCALAR_INPUT_BYTES  (SHARKSSL_PSA_P256_SCALAR_LENGTH + 8)
#define SHARKSSL_PSA_SPAKE2P_KDF_BYTES           (2 * SHARKSSL_PSA_SPAKE2P_SCALAR_INPUT_BYTES)

#if (SHARKSSL_PSA_NXP_ELS && SHARKSSL_PSA_HAS_AES_GCM)
psa_status_t sharkssl_psa_nxp_gcm(const U8 *key, U32 size, const U8 *nonce, U8 *tag,
                                  const U8 *aad, U16 alen, const U8 *input,
                                  U8 *output, U32 len, int encrypt);
#endif
#if (SHARKSSL_PSA_NXP_PKC && SHARKSSL_ENABLE_RSA)
psa_status_t sharkssl_psa_nxp_rsa(const U8 *modulus, U16 width, const U8 *exponent, U16 expLen, U8 *crt, U8 *value);
#endif
#if (SHARKSSL_PSA_NXP_PKC && SHARKSSL_PSA_HAS_SECP_R1_KEYS)
typedef enum
{
   SHARKSSL_NXP_POINT_MULT,
   SHARKSSL_NXP_SIGN,
   SHARKSSL_NXP_VERIFY
} SharkSslNxpEcOperation;

psa_status_t sharkssl_psa_nxp_ec(SharkSslNxpEcOperation operation, U16 length,
                                 const U8 *key, const U8 *input, U16 inputLen,
                                 const U8 *signature, U8 *output);
#endif
#if (SHARKSSL_PSA_NXP_PKC && SHARKSSL_PSA_HAS_X25519)
psa_status_t sharkssl_psa_nxp_x25519(const U8 *scalar, const U8 *peer, U8 *output);
#endif

#if SHARKSSL_PSA_HAS_ECDH_P256
void sharkssl_psa_spake2p_reduce_scalar(uint8_t *scalar, const uint8_t *input);
#endif

#define SHARKSSL_PSA_KEY_MAX_BYTES                   SHARKSSL_PSA_P384_PUBLIC_KEY_LENGTH

/**
 * FIPS 204 section 5.4 requires twice the set's security strength in digest bits
 * to preserve collision resistance. The ML-DSA key size encodes that strength.
 */
#define SHARKSSL_PSA_MLDSA_PREHASH_LENGTH_VALID(hash_alg, bits) \
   (PSA_HASH_LENGTH(hash_alg) >= PSA_BITS_TO_BYTES(2 * (bits)))

psa_status_t sharkssl_psa_key_store_material(const psa_key_attributes_t *attributes, const uint8_t *data,
                                             size_t data_length, psa_key_id_t *key);
psa_status_t sharkssl_psa_RSA_generate(const psa_key_attributes_t *attributes, psa_key_id_t *key);
psa_status_t sharkssl_psa_RSA_validate(const uint8_t *data, size_t *bits,
                                       const psa_key_attributes_t *attributes, size_t length);
psa_status_t sharkssl_psa_RSA_export_public(const uint8_t *material, uint8_t *output,
                                            size_t *output_length, psa_key_type_t type,
                                            size_t length, size_t capacity);
#if SHARKSSL_PSA_ENABLE_MLDSA_SIGN
psa_status_t sharkssl_psa_mldsa_pair_public(void **references, psa_key_id_t key, size_t bits, psa_key_usage_t usage,
                                            psa_algorithm_t alg, uint8_t *public_key, size_t public_key_size);
#endif
psa_status_t sharkssl_psa_key_copy_RSA_public(uint8_t *output, size_t *output_length,
                                              psa_key_id_t key, psa_key_usage_t usage,
                                              psa_algorithm_t alg, size_t capacity);
psa_status_t sharkssl_psa_RSA_sign(const uint8_t *hash, uint8_t *signature,
                                   size_t *signature_length, psa_key_id_t key,
                                   psa_algorithm_t alg, psa_key_usage_t usage,
                                   size_t hash_length, size_t signature_size);
psa_status_t sharkssl_psa_RSA_verify(const uint8_t *hash, const uint8_t *signature,
                                     psa_key_id_t key, psa_algorithm_t alg, psa_key_usage_t usage,
                                     size_t hash_length, size_t signature_length);

/**
 * Track key identity independently of cache slots. Handles contain no key
 * material and are owned by the operation until finish, error or abort.
 */
psa_status_t sharkssl_psa_key_copy_tracked(void **references, uint8_t *material,
                                           size_t *material_length, psa_key_id_t key,
                                           psa_key_type_t type, psa_key_usage_t usage,
                                           psa_algorithm_t alg, size_t capacity);
psa_status_t sharkssl_psa_key_copy_checked(void **references, uint8_t *material,
                                           size_t *material_length, psa_key_id_t key,
                                           psa_key_type_t type, psa_key_usage_t usage,
                                           psa_algorithm_t alg, size_t capacity, size_t bits);
psa_status_t sharkssl_psa_key_references_add(void **references, psa_key_id_t key);
int sharkssl_psa_key_references_valid(const void *references);
void sharkssl_psa_key_references_release(void **references);
psa_status_t sharkssl_psa_key_opaque_pbkdf2_bind(void **references, psa_key_id_t key,
                                                  psa_key_type_t type, psa_key_usage_t usage,
                                                  psa_algorithm_t alg, size_t *key_length);
psa_status_t sharkssl_psa_key_opaque_pbkdf2_block(psa_key_id_t key, psa_algorithm_t alg,
                                                   uint32_t cost, const uint8_t *password,
                                                   size_t password_length, const uint8_t *salt_before,
                                                   size_t salt_before_length, const uint8_t *salt_after,
                                                   size_t salt_after_length, uint8_t block_index,
                                                   uint8_t *output, size_t output_size);

psa_status_t sharkssl_psa_key_driver_mac(const uint8_t *input, uint8_t *mac,
                                         size_t *mac_length, int *handled,
                                         psa_key_id_t key, psa_algorithm_t alg,
                                         psa_key_usage_t usage, size_t input_length,
                                         size_t mac_size, size_t expected_length);
psa_status_t sharkssl_psa_key_driver_mac_setup(void **references, psa_key_id_t key,
                                               psa_algorithm_t alg, psa_key_usage_t usage,
                                               int *handled);
psa_status_t sharkssl_psa_key_driver_mac_update(const void *references,
                                                const uint8_t *input,
                                                size_t input_length, int *handled);
psa_status_t sharkssl_psa_key_driver_mac_sign_finish(const void *references,
                                                     uint8_t *mac, size_t *mac_length,
                                                     size_t mac_size, size_t expected_length,
                                                     int *handled);
psa_status_t sharkssl_psa_key_driver_mac_verify_finish(const void *references,
                                                       const uint8_t *mac,
                                                       size_t mac_length,
                                                       int *handled);
psa_status_t sharkssl_psa_key_driver_mac_abort(const void *references, int *handled);

psa_status_t sharkssl_psa_key_copy(psa_key_id_t key, psa_key_type_t type,
                                   psa_key_usage_t usage, psa_algorithm_t alg,
                                   uint8_t *material, size_t capacity,
                                   size_t *material_length);
/**
 * The caller checks the buffer against the key size; the actual length is
 * 32 bytes for P-256/X25519 or 48 bytes for P-384, and zero on failure.
 */
psa_status_t sharkssl_psa_key_agreement_raw(psa_algorithm_t policy_alg,
                                            psa_key_id_t private_key,
                                            const uint8_t *peer_key,
                                            size_t peer_key_length,
                                            uint8_t output[PSA_RAW_KEY_AGREEMENT_OUTPUT_MAX_SIZE],
                                            size_t *output_length);

#if (SHARKSSL_PSA_HAS_SECP_R1_KEYS)
psa_status_t sharkssl_psa_key_validate_secp_r1_public(const uint8_t *data, U16 bits);
#endif
#if (SHARKSSL_PSA_HAS_SECP_R1_PRIVATE)
psa_status_t sharkssl_psa_secp_r1_random_scalar(uint8_t *scalar, U16 bits);
psa_status_t sharkssl_psa_secp_r1_public_from_private(uint8_t *output, const uint8_t *input, U16 bits);
#endif

#if SHARKSSL_ENABLE_AES_GCM
void SharkSslAesGcmCtx_encryptBlock(SharkSslAesGcmCtx *o, U8 input[SHARKSSL_PSA_AES_BLOCK_LENGTH],
                                    U8 output[SHARKSSL_PSA_AES_BLOCK_LENGTH]);
void SharkSslAesGcmCtx_authBlocks(SharkSslAesGcmCtx *o, U8 hash[SHARKSSL_PSA_AES_BLOCK_LENGTH], const U8 *input, U32 length);
void SharkSslAesGcmCtx_cryptBlocks(SharkSslAesGcmCtx *o, U8 counter[SHARKSSL_PSA_AES_BLOCK_LENGTH],
                                   U8 hash[SHARKSSL_PSA_AES_BLOCK_LENGTH], const U8 *input, U8 *output,
                                   U32 length, SharkSslAesCtx_Type type);
#endif
#endif
