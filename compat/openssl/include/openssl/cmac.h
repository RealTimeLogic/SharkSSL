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
 *   $Id: cmac.h 7068 2026-12-03 01:29:55Z gianluca $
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

#ifndef SHARKSSL_OPENSSL_CMAC_H
#define SHARKSSL_OPENSSL_CMAC_H
#include <openssl/evp.h>
#if SHARKSSL_OSSL_ENABLE_CMAC
typedef struct SharkSslOsslCmacCtx CMAC_CTX;
#define CMAC_CTX_new SharkSslOssl_CMAC_CTX_new
#define CMAC_CTX_cleanup SharkSslOssl_CMAC_CTX_cleanup
#define CMAC_CTX_free SharkSslOssl_CMAC_CTX_free
#define CMAC_CTX_copy SharkSslOssl_CMAC_CTX_copy
#define CMAC_Init SharkSslOssl_CMAC_Init
#define CMAC_Update SharkSslOssl_CMAC_Update
#define CMAC_Final SharkSslOssl_CMAC_Final
#ifdef __cplusplus
extern "C" {
#endif
CMAC_CTX* CMAC_CTX_new(void);
void CMAC_CTX_cleanup(CMAC_CTX* ctx);
void CMAC_CTX_free(CMAC_CTX* ctx);
int CMAC_CTX_copy(CMAC_CTX* dst, const CMAC_CTX* src);
int CMAC_Init(CMAC_CTX* ctx, const void* key, size_t keyLen, const EVP_CIPHER* cipher, ENGINE* engine);
int CMAC_Update(CMAC_CTX* ctx, const void* data, size_t len);
int CMAC_Final(CMAC_CTX* ctx, unsigned char* mac, size_t* macLen);
#ifdef __cplusplus
}
#endif
#endif
#endif
