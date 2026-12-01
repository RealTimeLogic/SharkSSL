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
 *   $Id: hmac.h 7039 2026-11-30 20:47:43Z wini $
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
