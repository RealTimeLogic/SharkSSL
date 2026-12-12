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
 *   $Id: obj_mac.h 7156 2026-12-12 08:46:15Z gianluca $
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
 *   X.509 and EVP object identifiers.
 */

#ifndef SHARKSSL_EXPERIMENT_OPENSSL_OBJ_MAC_H
#define SHARKSSL_EXPERIMENT_OPENSSL_OBJ_MAC_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_TLS
#define NID_commonName 13
#define NID_countryName 14
#define NID_localityName 15
#define NID_stateOrProvinceName 16
#define NID_organizationName 17
#define NID_organizationalUnitName 18
#endif
#define NID_undef 0
#if SHARKSSL_OSSL_ENABLE_X25519
#define NID_X25519 1034
#define NID_X448 1035
#endif
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#define NID_X9_62_prime256v1 415
#define NID_secp384r1 715
#define NID_secp521r1 716
#endif
#define NID_md5 4
#define NID_sha1 64
#define NID_sha256 672
#define NID_sha384 673
#define NID_sha512 674
#define NID_hkdf 1036
#if SHARKSSL_OSSL_ENABLE_CMAC
#define NID_aes_128_cbc 419
#define NID_aes_192_cbc 423
#define NID_aes_256_cbc 427
#endif
#define NID_aes_128_cfb128 421
#define NID_aes_128_ctr 904
#define NID_aes_192_ctr 905
#define NID_aes_256_ctr 906
#define NID_aes_128_gcm 895
#define NID_aes_256_gcm 901
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#define NID_aes_128_ecb 418
#define NID_aes_128_ofb128 420
#define NID_aes_128_cfb8 653
#define NID_aes_192_ecb 422
#define NID_aes_192_ofb128 424
#define NID_aes_192_cfb8 654
#define NID_aes_192_cfb128 425
#define NID_aes_192_gcm 898
#define NID_aes_256_ecb 426
#define NID_aes_256_ofb128 428
#define NID_aes_256_cfb8 655
#define NID_aes_256_cfb128 429
#define NID_aes_128_xts 913
#define NID_aes_256_xts 914
#define NID_chacha20 1019
#define NID_des_ede3_ecb 33
#define NID_des_ede3_cbc 44
#define NID_des_ede3_cfb64 61
#define NID_des_ede3_cfb8 659
#define NID_des_ede3_ofb64 63
#define NID_rc4 5
#endif

#if SHARKSSL_OSSL_ENABLE_COMPAT11
#define NID_key_usage 83
#define NID_ext_key_usage 126
#define NID_netscape_cert_type 71
#define NID_chacha20_poly1305 1018
#define NID_kx_ecdhe 1038
#define NID_kx_dhe 1039
#define NID_auth_rsa 1046
#define NID_auth_ecdsa 1047
#define NID_kx_any 1063
#define NID_auth_any 1064
#define NID_info_access 177
#define NID_ad_OCSP 178
#define NID_ad_ca_issuers 179
#define NID_crl_distribution_points 103
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#define NID_crl_reason 141
#endif
#endif

#endif
