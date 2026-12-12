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
 *   $Id: bn.h 7156 2026-12-12 08:46:15Z gianluca $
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

#ifndef SHARKSSL_OPENSSL_BN_H
#define SHARKSSL_OPENSSL_BN_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/asn1.h>
#ifdef __cplusplus
extern "C" {
#endif
#define BN_bn2dec SharkSslOssl_BN_bn2dec
char *BN_bn2dec(const BIGNUM *value);
#define BN_free SharkSslOssl_BN_free
void BN_free(BIGNUM* n);
#ifdef __cplusplus
}
#endif
#endif
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#ifdef __cplusplus
extern "C" {
#endif
#define BN_new SharkSslOssl_BN_new
#define BN_clear_free SharkSslOssl_BN_clear_free
#define BN_bin2bn SharkSslOssl_BN_bin2bn
#define BN_bn2bin SharkSslOssl_BN_bn2bin
#define BN_dup SharkSslOssl_BN_dup
#define BN_value_one SharkSslOssl_BN_value_one
#define BN_set_word SharkSslOssl_BN_set_word
#define BN_hex2bn SharkSslOssl_BN_hex2bn
#define BN_num_bits SharkSslOssl_BN_num_bits
#define BN_cmp SharkSslOssl_BN_cmp
#define BN_is_bit_set SharkSslOssl_BN_is_bit_set
#define BN_sub SharkSslOssl_BN_sub
#define BN_mod SharkSslOssl_BN_mod
#define BN_CTX_new SharkSslOssl_BN_CTX_new
#define BN_CTX_free SharkSslOssl_BN_CTX_free
#define BN_set_flags SharkSslOssl_BN_set_flags
BIGNUM* BN_new(void);
void BN_clear_free(BIGNUM* value);
BIGNUM* BN_bin2bn(const unsigned char* bytes, int length, BIGNUM* out);
int BN_bn2bin(const BIGNUM* value, unsigned char* out);
BIGNUM* BN_dup(const BIGNUM* value);
const BIGNUM* BN_value_one(void);
int BN_set_word(BIGNUM* value, unsigned long word);
int BN_hex2bn(BIGNUM** out, const char* text);
int BN_num_bits(const BIGNUM* value);
int BN_cmp(const BIGNUM* left, const BIGNUM* right);
int BN_is_bit_set(const BIGNUM* value, int bit);
int BN_sub(BIGNUM* out, const BIGNUM* left, const BIGNUM* right);
int BN_mod(BIGNUM* out, const BIGNUM* value, const BIGNUM* mod, BN_CTX* ctx);
BN_CTX* BN_CTX_new(void);
void BN_CTX_free(BN_CTX* ctx);
void BN_set_flags(BIGNUM* value, int flags);
/* The upstream client archive also compiles ssh-keygen's DH moduli tools. */
#include <openssl/err.h>
#define BN_rand(n,b,t,o) SHARKSSL_OSSL_UNAVAILABLE(int)
#define BN_is_prime_ex(n,c,ctx,cb) (ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED), -1)
#define BN_mod_word(n,w) (ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED), (unsigned long)-1)
#define BN_print_fp(f,n) SHARKSSL_OSSL_UNAVAILABLE(int)
#define BN_copy SharkSslOssl_BN_copy
BIGNUM* BN_copy(BIGNUM* out, const BIGNUM* value);
#define BN_bn2hex(n) SHARKSSL_OSSL_UNAVAILABLE(char*)
#define BN_set_bit(n,b) SHARKSSL_OSSL_UNAVAILABLE(int)
#define BN_add(r,a,b) SHARKSSL_OSSL_UNAVAILABLE(int)
#define BN_add_word(n,w) SHARKSSL_OSSL_UNAVAILABLE(int)
#define BN_lshift(r,n,b) SHARKSSL_OSSL_UNAVAILABLE(int)
#define BN_rshift(r,n,b) SHARKSSL_OSSL_UNAVAILABLE(int)
#define BN_FLG_CONSTTIME 4
#define BN_num_bytes(n) ((BN_num_bits(n)+7)/8)
#define BN_is_negative(n) (0) /* This adapter stores unsigned integers. */
#ifdef __cplusplus
}
#endif
#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* OpenSSL 1.1.1 defines the prime check count as a macro. */
#define BN_prime_checks_for_size(b) ((b) >= 3747 ? 3 : (b) >= 1345 ? 4 : (b) >= 476 ? 5 : \
   (b) >= 400 ? 6 : (b) >= 347 ? 7 : (b) >= 308 ? 8 : (b) >= 55 ? 27 : 34)
#ifdef __cplusplus
extern "C" {
#endif
int BN_rand_range(BIGNUM* out, const BIGNUM* range);
int BN_generate_prime_ex(BIGNUM* out, int bits, int safe, const BIGNUM* add, const BIGNUM* rem, BN_GENCB* cb);
#ifdef __cplusplus
}
#endif
#endif
#endif
