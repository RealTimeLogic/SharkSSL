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
 *   $Id: SharkSslCryptoMLKEM.h 7146 2026-12-10 19:55:03Z gianluca $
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

/**
 * Private native FIPS 203 ML-KEM interfaces.
 * Mathematical specifications: NIST FIPS 203 (2024) and FIPS 202 (2015).
 */
#ifndef SHARKSSL_CRYPTO_MLKEM_H
#define SHARKSSL_CRYPTO_MLKEM_H

#include "SharkSSL.h"
#include "SharkSslKeccak.h"
#if SHARKSSL_USE_MLKEM
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif  /* defined(__cplusplus) */

#define SHARKSSL_MLKEM_N                    256
#define SHARKSSL_MLKEM512_K                 2
#define SHARKSSL_MLKEM512_EK_LEN            800
#define SHARKSSL_MLKEM512_DK_LEN            1632
#define SHARKSSL_MLKEM512_CT_LEN            768
#define SHARKSSL_MLKEM768_N                 SHARKSSL_MLKEM_N
#define SHARKSSL_MLKEM768_K                 3
#define SHARKSSL_MLKEM768_EK_LEN            1184
#define SHARKSSL_MLKEM768_DK_LEN            2400
#define SHARKSSL_MLKEM768_CT_LEN            1088
#define SHARKSSL_MLKEM_SECRET_LEN           32
#define SHARKSSL_MLKEM768_SECRET_LEN        SHARKSSL_MLKEM_SECRET_LEN
#define SHARKSSL_MLKEM1024_K                4
#define SHARKSSL_MLKEM1024_EK_LEN           1568
#define SHARKSSL_MLKEM1024_DK_LEN           3168
#define SHARKSSL_MLKEM1024_CT_LEN           1568

#define SHARKSSL_MLKEM_OK                   0
#define SHARKSSL_MLKEM_BAD_INPUT            (-1)
#define SHARKSSL_MLKEM_BAD_EK               (-2)
#define SHARKSSL_MLKEM_BAD_DK               (-3)
#define SHARKSSL_MLKEM_RNG_FAILURE          (-4)


/**
 * Common prefix of the caller-owned workspaces. Allocate the workspace
 * matching the enabled parameter set for each active
 * call, naturally aligned and disjoint from the input and output buffers.
 * The operation clears the entire workspace, including its polynomial vector.
 */
typedef struct SharkSslMLKEMWorkspace
{
   SharkSslKeccak sponge;
   U32 difference;
   U16 temporary[SHARKSSL_MLKEM_N];
   U16 accumulator[SHARKSSL_MLKEM_N];
   U8  block[168];
   U8  seed[64];
   U8  keyRandomness[64];
   U8  message[32];
   U8  rejectedSecret[32];
   U8  random[64];
} SharkSslMLKEMWorkspace;

typedef U16 SharkSslMLKEMPoly[SHARKSSL_MLKEM_N];

typedef struct SharkSslMLKEM512Workspace
{
   SharkSslMLKEMWorkspace core;
   SharkSslMLKEMPoly vector[SHARKSSL_MLKEM512_K];
} SharkSslMLKEM512Workspace;

typedef struct SharkSslMLKEM768Workspace
{
   SharkSslMLKEMWorkspace core;
   SharkSslMLKEMPoly vector[SHARKSSL_MLKEM768_K];
} SharkSslMLKEM768Workspace;

typedef struct SharkSslMLKEM1024Workspace
{
   SharkSslMLKEMWorkspace core;
   SharkSslMLKEMPoly vector[SHARKSSL_MLKEM1024_K];
} SharkSslMLKEM1024Workspace;

typedef struct SharkSslMLKEMParams
{
   U16 ekLen, dkLen, ctLen, workspaceSize;
   U8 k, du, dv;
} SharkSslMLKEMParams;


#if SHARKSSL_USE_MLKEM512
extern const SharkSslMLKEMParams sharkssl_mlkem512;
#endif
#if SHARKSSL_USE_MLKEM768
extern const SharkSslMLKEMParams sharkssl_mlkem768;
#endif
#if SHARKSSL_USE_MLKEM1024
extern const SharkSslMLKEMParams sharkssl_mlkem1024;
#endif
const SharkSslMLKEMParams *sharkssl_mlkem_params(size_t bits);

/* The caller supplies p->ekLen bytes. Returns zero for a canonical key. */
U32 sharkssl_mlkem_checkEK(const SharkSslMLKEMParams *p, const U8 *ek);


/**
 * The RNG callback returns zero on success; output must have fresh entropy.
 * FIPS 203 requires at least 128-bit RNG strength for ML-KEM-512, 192-bit RNG strength for ML-KEM-768 and 256-bit strength for ML-KEM-1024.
 */
typedef int (*SharkSslMLKEMRng)(void *context, U8 *out, size_t len);

typedef SharkSslMLKEMRng SharkSslMLKEM768Rng;

/**
 * Pass &workspace.core and the matching immutable parameter descriptor. Outputs use the fixed sizes
 * for that set and must be disjoint from each other and from all inputs.
 */
int SharkSslMLKEMWorkspace_keygen(SharkSslMLKEMWorkspace *o, const SharkSslMLKEMParams *p, U8 *ek, U8 *dk, SharkSslMLKEMRng rng, void *context);
int SharkSslMLKEMWorkspace_encaps(SharkSslMLKEMWorkspace *o, const SharkSslMLKEMParams *p, U8 *ct, U8 *secret, const U8 *ek, SharkSslMLKEMRng rng, void *context, size_t ekLen);
int SharkSslMLKEMWorkspace_decaps(SharkSslMLKEMWorkspace *o, const SharkSslMLKEMParams *p, U8 *secret, const U8 *ct, const U8 *dk, size_t ctLen, size_t dkLen);
int SharkSslMLKEMWorkspace_keygenInternal(SharkSslMLKEMWorkspace *o, const SharkSslMLKEMParams *p, U8 *ek, U8 *dk, const U8 *d, const U8 *z);
int SharkSslMLKEMWorkspace_encapsInternal(SharkSslMLKEMWorkspace *o, const SharkSslMLKEMParams *p, U8 *ct, U8 *secret, const U8 *ek, const U8 *message, size_t ekLen);

#if SHARKSSL_USE_MLKEM768
void SharkSslMLKEM768Workspace_clear(SharkSslMLKEM768Workspace *o);
int SharkSslMLKEM768Workspace_keygen(SharkSslMLKEM768Workspace *o, U8 *ek, U8 *dk, SharkSslMLKEM768Rng rng, void *context);
int SharkSslMLKEM768Workspace_encaps(SharkSslMLKEM768Workspace *o, U8 *ct, U8 *secret, const U8 *ek, SharkSslMLKEM768Rng rng, void *context, size_t ekLen);
int SharkSslMLKEM768Workspace_decaps(SharkSslMLKEM768Workspace *o, U8 *secret, const U8 *ct, const U8 *dk, size_t ctLen, size_t dkLen);

/**
 * Deterministic validation interfaces, corresponding to FIPS 203 section 6.
 * Used internally by the randomness-taking entry points and by vector tests.
 */
int SharkSslMLKEM768Workspace_keygenInternal(SharkSslMLKEM768Workspace *o, U8 *ek, U8 *dk, const U8 *d, const U8 *z);
int SharkSslMLKEM768Workspace_encapsInternal(SharkSslMLKEM768Workspace *o, U8 *ct, U8 *secret, const U8 *ek, const U8 *message, size_t ekLen);

#endif  /* SHARKSSL_USE_MLKEM768 */

#ifdef __cplusplus
}
#endif  /* defined(__cplusplus) */
#endif  /* SHARKSSL_USE_MLKEM */
#endif  /* SHARKSSL_CRYPTO_MLKEM_H */
