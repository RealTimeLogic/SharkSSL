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
 *   $Id: SharkSslOsslWheel.h 7159 2026-12-12 21:38:21Z wini $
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
 *   Helpers of the cryptography-wheel profile shared with the raw-ABI
 *   Rust bridge in integrations/cryptography.
 */

#ifndef _SharkSslOsslWheel_h
#define _SharkSslOsslWheel_h
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stddef.h>
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#include <SharkSslCrypto.h>
#include <openssl/ec.h>
#endif
#ifdef __cplusplus
extern "C" {
#endif
#define SHARKSSL_OSSL_WHEEL_STACK_CAPACITY 64
typedef struct SharkSslOsslWheelStack SharkSslOsslWheelStack;
SharkSslOsslWheelStack* SharkSslOsslWheelStack_new(void);
int SharkSslOsslWheelStack_num(const SharkSslOsslWheelStack* stack);
void* SharkSslOsslWheelStack_value(const SharkSslOsslWheelStack* stack, int index);
int SharkSslOsslWheelStack_push(SharkSslOsslWheelStack* stack, void* item);
void* SharkSslOsslWheelStack_pop(SharkSslOsslWheelStack* stack);
void SharkSslOsslWheelStack_free(SharkSslOsslWheelStack* stack);
extern const char* const SharkSslOsslWheel_privateLabels[];
EVP_PKEY* SharkSslOsslWheel_readDerKey(const unsigned char* der, size_t length, int isPrivate,
                                       const char* const* labels, EVP_PKEY** out,
                                       pem_password_cb* callback, void* arg);
const EVP_CIPHER* SharkSslOsslWheel_unsupportedCipher(const char* name);
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#define SHARKSSL_OSSL_WHEEL_RSA_MAX_BYTES (4096 / 8)
int SharkSslOsslWheel_validateRsa4096(const RSA* rsa);
int SharkSslOsslWheel_reseed(void);
#define SHARKSSL_OSSL_EC_DERIVE (-2)
/* RSA encryption states of EVP_PKEY_CTX.signing (SharkSslOsslWheelRsa.c). */
#define SHARKSSL_OSSL_RSA_ENCRYPT (-3)
#define SHARKSSL_OSSL_RSA_DECRYPT (-4)
SharkSslKey SharkSslOsslWheel_rsaNative(const EVP_PKEY* key, int privateKey, U16* modulusLength);
int SharkSslOsslWheel_rsaCryptInit(EVP_PKEY_CTX* ctx, int encrypt);
int SharkSslOsslWheel_rsaCrypt(EVP_PKEY_CTX* ctx, unsigned char* out, size_t* outLength,
                               const unsigned char* in, size_t length);
int SharkSslOsslWheel_rsaCryptPadding(EVP_PKEY_CTX* ctx, int padding);
int SharkSslOsslWheel_rsaCryptMd(EVP_PKEY_CTX* ctx, const EVP_MD* md, int mgf1);
int SharkSslOsslWheel_rsaCryptLabel(EVP_PKEY_CTX* ctx, unsigned char* label, int length);
/* RSA and EC private key writers use PBES2 in PKCS#8 and the OpenSSL
   Proc-Type/DEK-Info format in traditional encrypted PEM. */
int i2d_RSAPublicKey(const RSA* rsa, unsigned char** out);
int SharkSslOsslWheel_i2dRsaPrivateKey(const RSA* rsa, unsigned char** out);
int SharkSslOsslWheel_writePkcs8(BIO* bio, const EVP_PKEY* key, int pem, const EVP_CIPHER* cipher,
                                 const char* password, int passwordLength,
                                 pem_password_cb* callback, void* arg);
int SharkSslOsslWheel_i2dEcPrivateKey(const EC_KEY* ec, unsigned char** out, int parameters);
int SharkSslOsslWheel_writePrivatePem(BIO* bio, const RSA* rsa, const EC_KEY* ec, const EVP_CIPHER* cipher,
                                      const unsigned char* password, int passwordLength,
                                      pem_password_cb* callback, void* arg);
/* Reads an encrypted private key from a memory BIO; 0 when it is not encrypted. */
int SharkSslOsslWheel_readEncryptedKey(BIO* bio, EVP_PKEY** out, pem_password_cb* callback, void* arg,
                                       EVP_PKEY** key);
int SharkSslOsslWheelEc_derive(EVP_PKEY_CTX* ctx, U8* out, size_t* length);
int SharkSslOsslWheelEc_checkSignature(const EC_KEY* key, const U8* signature, size_t length);
EC_KEY* SharkSslOsslWheelEc_fromNative(SharkSslKey native);
SharkSslKey SharkSslOsslWheelEc_native(EC_KEY* key);
int SharkSslOsslWheelEc_secret(const EC_KEY* local, const EC_KEY* peer, U8* out, size_t* length);
typedef struct
{
   SharkSslAesCtx dataKey, tweakKey;
} SharkSslOsslXTS;
typedef struct
{
   SharkSslChaChaCtx cipher;
   U8 block[64], offset;
} SharkSslOsslChaCha;
typedef struct
{
   U64 subkeys[3][16];
} SharkSslOsslDES3;
typedef struct
{
   U8 permutation[256], i, j;
} SharkSslOsslRC4;

void SharkSslOsslXTS_setKey(SharkSslOsslXTS* ctx, const U8* key, U8 half, int encrypt);
void SharkSslOsslXTS_crypt(SharkSslOsslXTS* ctx, const U8* iv, const U8* in, U8* out, int size, int encrypt);
void SharkSslOsslChaCha_init(SharkSslOsslChaCha* ctx, const U8* key, const U8* iv);
void SharkSslOsslChaCha_crypt(SharkSslOsslChaCha* ctx, const U8* in, U8* out, int size);
void SharkSslOsslDES3_setKey(SharkSslOsslDES3* ctx, const U8* key);
void SharkSslOsslDES3_block(const SharkSslOsslDES3* ctx, const U8* in, U8* out, int encrypt);
void SharkSslOsslRC4_setKey(SharkSslOsslRC4* ctx, const U8* key, int length);
void SharkSslOsslRC4_crypt(SharkSslOsslRC4* ctx, const U8* in, U8* out, int size);
#endif
/* Every byte left in a BIO, allocated with OPENSSL_malloc. */
unsigned char* SharkSslOsslWheel_readAll(BIO* bio, size_t* length);
#ifdef __cplusplus
}
#endif
#endif
