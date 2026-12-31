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
 *   $Id: dsa.h 7280 2026-12-30 21:45:56Z wini $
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

#ifndef SHARKSSL_OPENSSL_DSA_H
#define SHARKSSL_OPENSSL_DSA_H
/* The client includes this header without using the low-level DSA API. */
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* SharkSSL has no DSA: these fail with ERR_R_UNSUPPORTED. */
#include <openssl/types.h>
#ifdef __cplusplus
extern "C" {
#endif
DSA* DSA_new(void);
void DSA_free(DSA* dsa);
int DSA_generate_key(DSA* dsa);
int DSA_generate_parameters_ex(DSA* dsa, int bits, const unsigned char* seed, int seedLen,
                               int* counter, unsigned long* h, BN_GENCB* cb);
#ifdef __cplusplus
}
#endif
#endif
#endif
