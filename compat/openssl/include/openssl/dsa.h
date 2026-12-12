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
 *   $Id: dsa.h 7156 2026-12-12 08:46:15Z gianluca $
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
