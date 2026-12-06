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
 *   $Id: SharkSslOsslZephyr.h 7075 2026-12-03 03:26:20Z wini $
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

/* Zephyr allocation, atomic reference counts and per-thread error storage. */
#ifndef SHARKSSL_OSSL_ZEPHYR_H
#define SHARKSSL_OSSL_ZEPHYR_H

#include <zephyr/kernel.h>
#include <zephyr/sys/atomic.h>

#ifndef SHARKSSL_OSSL_ERR_STATE
#if !defined(CONFIG_THREAD_LOCAL_STORAGE)
#error Enable CONFIG_THREAD_LOCAL_STORAGE for the SharkSSL OpenSSL Zephyr port
#endif
#define SHARKSSL_OSSL_ZEPHYR_NATIVE_ERR_STORAGE 1

struct SharkSslOsslErrorState;
#ifdef __cplusplus
extern "C" {
#endif
/* Return this Zephyr thread's zero-initialized error queue. The thread owns
   the storage; it remains valid until thread termination. Do not call in an ISR. */
struct SharkSslOsslErrorState* SharkSslOsslZephyr_errorState(void);
#ifdef __cplusplus
}
#endif
#define SHARKSSL_OSSL_ERR_STATE() SharkSslOsslZephyr_errorState()
#endif /* Application storage hooks take precedence over the native default. */

/* Keep adapter allocations in Zephyr's system heap. Native SharkSSL and BAS
   retain their own allocator contracts; do not free their objects here. */
#define SO_MALLOC(size) k_malloc(size)
#define SO_REALLOC(ptr, size) k_realloc(ptr, size)
#define SO_FREE(ptr) k_free(ptr)
/* Adapter reference counts require the value after addition. Zephyr returns
   the old value; a function also evaluates each argument exactly once. */
static inline long SharkSslOsslZephyr_atomicAdd(volatile long* ptr, long delta)
{
   return atomic_add((atomic_t*)ptr, (atomic_val_t)delta) + delta;
}
#define SO_ATOMIC_ADD(ptr, delta) SharkSslOsslZephyr_atomicAdd((ptr), (delta))

#endif
