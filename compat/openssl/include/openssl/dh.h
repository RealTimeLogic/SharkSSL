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
 *   $Id: dh.h 7111 2026-12-06 22:04:33Z wini $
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

#ifndef SHARKSSL_OPENSSL_DH_H
#define SHARKSSL_OPENSSL_DH_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/crypto.h>
#include <openssl/types.h>
#define DH_free(dh) OPENSSL_free(dh)
#if !SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#define DH_size(dh) 0
#endif
#endif
#if SHARKSSL_OSSL_ENABLE_LEGACY_CRYPTO
#ifdef __cplusplus
extern "C" {
#endif
/* Finite-field DH groups are outside the Curve25519 SSH client profile. */
#include <openssl/bn.h>
#include <openssl/err.h>
#define DH_new() SHARKSSL_OSSL_UNAVAILABLE(DH*)
#define DH_get0_pqg(d,p,q,g) SharkSslOssl_DH_get0_pqg(d,p,q,g)
   static inline void SharkSslOssl_DH_get0_pqg(const DH* dh, const BIGNUM** p, const BIGNUM** q,
                                               const BIGNUM** g)
   {
      (void)dh;
      if (p)
      {
         *p = NULL;
      }
      if (q)
      {
         *q = NULL;
      }
      if (g)
      {
         *g = NULL;
      }
   }
#define DH_get0_key(d, p, s) SharkSslOssl_DH_get0_pqg(d, p, s, NULL)
#define DH_set0_pqg(d, p, q, g) SHARKSSL_OSSL_UNAVAILABLE(int)
#define DH_set_length(d, l) SHARKSSL_OSSL_UNAVAILABLE(int)
#define DH_generate_key(d) SHARKSSL_OSSL_UNAVAILABLE(int)
#define DH_size(d) SHARKSSL_OSSL_UNAVAILABLE(int)
#define DH_compute_key(o, p, d) (ERR_raise(ERR_LIB_EVP, ERR_R_UNSUPPORTED), -1)
#ifdef __cplusplus
}
#endif
#endif
#endif
