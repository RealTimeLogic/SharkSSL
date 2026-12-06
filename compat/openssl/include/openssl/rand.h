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
 *   $Id: rand.h 7111 2026-12-06 22:04:33Z wini $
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
 *   OpenSSL-compatible cryptography interfaces.
 */

#ifndef SHARKSSL_EXPERIMENT_RAND_H
#define SHARKSSL_EXPERIMENT_RAND_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_EVP_HASH || SHARKSSL_OSSL_PSA_CLIENT
#include <stddef.h>
#include <openssl/params.h>
#include <openssl/types.h>

#define RAND_bytes SharkSslOssl_RAND_bytes
#define RAND_bytes_ex SharkSslOssl_RAND_bytes_ex
#ifdef __cplusplus
extern "C" {
#endif
int RAND_bytes(unsigned char*, int);
int RAND_bytes_ex(OSSL_LIB_CTX*, unsigned char*, size_t, unsigned int);
#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_EVP_HASH || SHARKSSL_OSSL_PSA_CLIENT */
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#ifdef __cplusplus
extern "C" {
#endif
#define RAND_status SharkSslOssl_RAND_status
#define RAND_add SharkSslOssl_RAND_add
int RAND_status(void);
void RAND_add(const void* buf, int count, double entropy);
#ifdef __cplusplus
}
#endif
#endif
#endif
