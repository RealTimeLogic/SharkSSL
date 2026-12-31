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
 *   $Id: rand.h 7280 2026-12-30 21:45:56Z wini $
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
