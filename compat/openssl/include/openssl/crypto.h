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
 *   $Id: crypto.h 7039 2026-11-30 20:47:43Z wini $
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
 *   Release adapter-owned results.
 */

#ifndef SHARKSSL_OSSL_CRYPTO_H
#define SHARKSSL_OSSL_CRYPTO_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_BIO
#include <stddef.h>
#define OPENSSL_malloc SharkSslOssl_OPENSSL_malloc
#define OPENSSL_zalloc SharkSslOssl_OPENSSL_zalloc
#define OPENSSL_realloc SharkSslOssl_OPENSSL_realloc
#define OPENSSL_memdup SharkSslOssl_OPENSSL_memdup
#define OPENSSL_clear_free SharkSslOssl_OPENSSL_clear_free
#define OPENSSL_free SharkSslOssl_OPENSSL_free
#ifdef __cplusplus
extern "C" {
#endif
void* OPENSSL_malloc(size_t size);
void* OPENSSL_zalloc(size_t size);
void* OPENSSL_realloc(void* data, size_t size);
void* OPENSSL_memdup(const void* data, size_t size);
void OPENSSL_clear_free(void* data, size_t size);
void OPENSSL_free(void* data);
#ifdef __cplusplus
}
#endif
#endif
#if SHARKSSL_OSSL_HAS_EVP_HASH
#include <stddef.h>
#define CRYPTO_memcmp SharkSslOssl_CRYPTO_memcmp
#define OPENSSL_cleanse SharkSslOssl_OPENSSL_cleanse
#ifdef __cplusplus
extern "C" {
#endif
int CRYPTO_memcmp(const void* left, const void* right, size_t size);
void OPENSSL_cleanse(void* data, size_t size);
#ifdef __cplusplus
}
#endif
#endif
#if SHARKSSL_OSSL_HAS_TLS
#include <openssl/err.h>
/* OpenSSL 1.1 retired caller-installed thread ID and locking callbacks. */
typedef struct { int unused; } CRYPTO_THREADID;
#define CRYPTO_LOCK 1
#define CRYPTO_num_locks() 1
#define CRYPTO_THREADID_set_numeric(id, val) ((void)0)
#define CRYPTO_THREADID_set_callback(cb) (0)
#define CRYPTO_set_locking_callback(cb) ((void)0)
#define OPENSSL_thread_stop() ERR_clear_error()
#define SSLEAY_VERSION 0
#define SSLEAY_CFLAGS 1
#define SSLEAY_BUILT_ON 2
#define SSLEAY_PLATFORM 3
#define SSLEAY_DIR 4
#define SSLeay_version SharkSslOssl_SSLeay_version
#ifdef __cplusplus
extern "C" {
#endif
const char* SSLeay_version(int type);
#ifdef __cplusplus
}
#endif
#endif
#endif
