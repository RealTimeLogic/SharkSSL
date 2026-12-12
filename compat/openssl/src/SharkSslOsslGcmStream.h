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
 *   $Id: SharkSslOsslGcmStream.h 7159 2026-12-12 21:38:21Z wini $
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
 *   Native streaming GCM.
 */

#ifndef _SharkSslOsslGcmStream_h
#define _SharkSslOsslGcmStream_h
#include <SharkSslOsslConfig.h>
#if !SHARKSSL_OSSL_HAS_EVP_GCM
#error This source requires the EVP_GCM component
#endif
#include <SharkSslCrypto.h>

/* Native common crypto only. Provider/replacement backends require a separate
   implementation with explicit failure propagation; never guess their ABI. */
#if SHARKSSL_PSA_CONSUMER_STANDALONE_AES || !SHARKSSL_ENABLE_AES_GCM
#error Streaming AES-GCM requires native SharkSSL AES-GCM
#endif

#define SHARKSSL_OSSL_GCM_STREAM_AAD_MAX (((U64)1 << 61) - 1)
#define SHARKSSL_OSSL_GCM_STREAM_TEXT_MAX (((U64)1 << 36) - 32)

typedef struct
{
   SharkSslAesGcmCtx cipher;
   U64 aadLength;
   U64 textLength;
   U8 counter[16];
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   U8 initialLow[4]; /* inc32 leaves the first twelve bytes of J0 intact. */
   U8 tagLength;
#endif
   U8 hash[16];
   U8 pending[16];
   U8 stream[16];
   U8 used;
   U8 phase; /* 0 inactive; 1 AAD; 2 payload. Final/abort erase the object. */
   U8 encrypt;
} SharkSslOsslGcmStream;

#ifdef __cplusplus
extern "C" {
#endif
/* 1 succeeds, 0 fails. A failure erases the state. No allocation or retention
   of caller buffers. Initialize before use; abort is safe on any storage.
   Partial overlap is unsupported; exact in-place payload updates are valid.
   Decrypted update output is unauthenticated until finish succeeds. */
int SharkSslOsslGcmStream_init(SharkSslOsslGcmStream*, const U8*, size_t, const U8[12], int);
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
int SharkSslOsslGcmStream_initIV(SharkSslOsslGcmStream*, const U8*, size_t, const U8*, size_t, int);
#endif
int SharkSslOsslGcmStream_aad(SharkSslOsslGcmStream*, const U8*, size_t);
int SharkSslOsslGcmStream_update(SharkSslOsslGcmStream*, const U8*, U8*, size_t);
/* Encrypt writes tag; decrypt compares expected and does not write tag.
   Only the applicable tag pointer is required. Both outcomes erase state. */
int SharkSslOsslGcmStream_finish(SharkSslOsslGcmStream*, U8 tag[16], const U8 expected[16]);
void SharkSslOsslGcmStream_abort(SharkSslOsslGcmStream*);
#ifdef __cplusplus
}
#endif
#endif
