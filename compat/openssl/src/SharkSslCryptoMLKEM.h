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
 *   $Id: SharkSslCryptoMLKEM.h 7039 2026-11-30 20:47:43Z wini $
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
 * Private native ML-KEM-768 and ML-KEM-1024 interfaces.
 * Mathematical specifications: NIST FIPS 203 (2024) and FIPS 202 (2015).
 */
#ifndef SHARKSSL_CRYPTO_MLKEM_H
#define SHARKSSL_CRYPTO_MLKEM_H

#include "SharkSSL.h"
#include "SharkSslKeccak.h"
#if SHARKSSL_USE_MLKEM
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif  /* defined(__cplusplus) */

#define SHARKSSL_MLKEM_N                    256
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
 * Common prefix of the two caller-owned workspaces. Allocate the full
 * SharkSslMLKEM768Workspace or SharkSslMLKEM1024Workspace for each active
 * call, naturally aligned and disjoint from the input and output buffers.
 * The operation clears the entire workspace, including its polynomial vector.
 */
typedef struct SharkSslMLKEMWorkspace
{
   SharkSslKeccak sponge;
   uint32_t difference;
   uint16_t temporary[SHARKSSL_MLKEM_N];
   uint16_t accumulator[SHARKSSL_MLKEM_N];
   uint8_t  block[168];
   uint8_t  seed[64];
   uint8_t  keyRandomness[64];
   uint8_t  message[32];
   uint8_t  rejectedSecret[32];
   uint8_t  random[64];
} SharkSslMLKEMWorkspace;

typedef uint16_t SharkSslMLKEMPoly[SHARKSSL_MLKEM_N];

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
   uint16_t ekLen, dkLen, ctLen, workspaceSize;
   uint8_t k, du, dv;
} SharkSslMLKEMParams;


extern const SharkSslMLKEMParams sharkssl_mlkem768;
extern const SharkSslMLKEMParams sharkssl_mlkem1024;

/* The caller supplies p->ekLen bytes. Returns zero for a canonical key. */
uint32_t sharkssl_mlkem_checkEK(const SharkSslMLKEMParams *p, const uint8_t *ek);


/**
 * The RNG callback returns zero on success; output must have fresh entropy.
 * FIPS 203 requires at least 192-bit RNG strength for ML-KEM-768 and 256-bit strength for ML-KEM-1024.
 */
typedef int (*SharkSslMLKEMRng)(void *context, uint8_t *out, size_t len);

typedef SharkSslMLKEMRng SharkSslMLKEM768Rng;

/**
 * Pass &workspace.core and the matching immutable descriptor, either
 * &sharkssl_mlkem768 or &sharkssl_mlkem1024. Outputs use the fixed sizes
 * for that set and must be disjoint from each other and from all inputs.
 */
int SharkSslMLKEMWorkspace_keygen(SharkSslMLKEMWorkspace *o, const SharkSslMLKEMParams *p, uint8_t *ek, uint8_t *dk, SharkSslMLKEMRng rng, void *context);
int SharkSslMLKEMWorkspace_encaps(SharkSslMLKEMWorkspace *o, const SharkSslMLKEMParams *p, uint8_t *ct, uint8_t *secret, const uint8_t *ek, SharkSslMLKEMRng rng, void *context, size_t ekLen);
int SharkSslMLKEMWorkspace_decaps(SharkSslMLKEMWorkspace *o, const SharkSslMLKEMParams *p, uint8_t *secret, const uint8_t *ct, const uint8_t *dk, size_t ctLen, size_t dkLen);
int SharkSslMLKEMWorkspace_keygenInternal(SharkSslMLKEMWorkspace *o, const SharkSslMLKEMParams *p, uint8_t *ek, uint8_t *dk, const uint8_t *d, const uint8_t *z);
int SharkSslMLKEMWorkspace_encapsInternal(SharkSslMLKEMWorkspace *o, const SharkSslMLKEMParams *p, uint8_t *ct, uint8_t *secret, const uint8_t *ek, const uint8_t *message, size_t ekLen);

void SharkSslMLKEM768Workspace_clear(SharkSslMLKEM768Workspace *o);
int SharkSslMLKEM768Workspace_keygen(SharkSslMLKEM768Workspace *o, uint8_t *ek, uint8_t *dk, SharkSslMLKEM768Rng rng, void *context);
int SharkSslMLKEM768Workspace_encaps(SharkSslMLKEM768Workspace *o, uint8_t *ct, uint8_t *secret, const uint8_t *ek, SharkSslMLKEM768Rng rng, void *context, size_t ekLen);
int SharkSslMLKEM768Workspace_decaps(SharkSslMLKEM768Workspace *o, uint8_t *secret, const uint8_t *ct, const uint8_t *dk, size_t ctLen, size_t dkLen);

/**
 * Deterministic validation interfaces, corresponding to FIPS 203 section 6.
 * Used internally by the randomness-taking entry points and by vector tests.
 */
int SharkSslMLKEM768Workspace_keygenInternal(SharkSslMLKEM768Workspace *o, uint8_t *ek, uint8_t *dk, const uint8_t *d, const uint8_t *z);
int SharkSslMLKEM768Workspace_encapsInternal(SharkSslMLKEM768Workspace *o, uint8_t *ct, uint8_t *secret, const uint8_t *ek, const uint8_t *message, size_t ekLen);

#ifdef __cplusplus
}
#endif  /* defined(__cplusplus) */
#endif  /* SHARKSSL_USE_MLKEM */
#endif  /* SHARKSSL_CRYPTO_MLKEM_H */
