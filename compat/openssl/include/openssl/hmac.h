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
 *   $Id: hmac.h 7280 2026-12-30 21:45:56Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */

/*
 *   SHA-2 HMAC compatibility.
 */

#ifndef SHARKSSL_OPENSSL_HMAC_H
#define SHARKSSL_OPENSSL_HMAC_H
#include <openssl/evp.h>
#if SHARKSSL_OSSL_HAS_EVP_HASH
#define HMAC SharkSslOssl_HMAC
#define HMAC_CTX_new SharkSslOssl_HMAC_CTX_new
#define HMAC_CTX_free SharkSslOssl_HMAC_CTX_free
#define HMAC_CTX_reset SharkSslOssl_HMAC_CTX_reset
#define HMAC_CTX_copy SharkSslOssl_HMAC_CTX_copy
#define HMAC_CTX_get_md SharkSslOssl_HMAC_CTX_get_md
#define HMAC_size SharkSslOssl_HMAC_size
#define HMAC_Init_ex SharkSslOssl_HMAC_Init_ex
#define HMAC_Init SharkSslOssl_HMAC_Init
#define HMAC_Update SharkSslOssl_HMAC_Update
#define HMAC_Final SharkSslOssl_HMAC_Final
#ifdef __cplusplus
extern "C" {
#endif
unsigned char* HMAC(const EVP_MD*, const void*, int, const unsigned char*, size_t,
                    unsigned char*, unsigned int*);
HMAC_CTX* HMAC_CTX_new(void);
void HMAC_CTX_free(HMAC_CTX* ctx);
int HMAC_CTX_reset(HMAC_CTX* ctx);
int HMAC_CTX_copy(HMAC_CTX* target, HMAC_CTX* source);
const EVP_MD* HMAC_CTX_get_md(const HMAC_CTX* ctx);
size_t HMAC_size(const HMAC_CTX* ctx);
int HMAC_Init_ex(HMAC_CTX* ctx, const void* key, int len, const EVP_MD* md, ENGINE* engine);
int HMAC_Init(HMAC_CTX* ctx, const void* key, int len, const EVP_MD* md);
int HMAC_Update(HMAC_CTX* ctx, const unsigned char* data, size_t size);
int HMAC_Final(HMAC_CTX* ctx, unsigned char* output, unsigned int* size);
#ifdef __cplusplus
}
#endif
#endif
#endif
