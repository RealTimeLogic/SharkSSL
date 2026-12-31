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
 *   $Id: SharkSslOsslPort.h 7280 2026-12-30 21:45:56Z wini $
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
 *   Private shared allocation/atomic hooks.
 */

#ifndef SHARKSSL_OSSL_PORT_H
#define SHARKSSL_OSSL_PORT_H
#include <SharkSslOsslConfig.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

/* Application hooks: supply all allocator
   hooks together; embedded ownership and ERR storage remain application-owned.
   Application hook headers must tolerate inclusion by the ERR port header too. */
#ifdef SHARKSSL_OSSL_PORT_HEADER
#include SHARKSSL_OSSL_PORT_HEADER
#endif
#if defined(SO_MALLOC) || defined(SO_REALLOC) || defined(SO_FREE)
#if !defined(SO_MALLOC) || !defined(SO_REALLOC) || !defined(SO_FREE)
#error Supply SO_MALLOC, SO_REALLOC and SO_FREE together
#endif
#else
#define SO_MALLOC malloc
#define SO_REALLOC realloc
#define SO_FREE free
#endif

/* Return the value after adding n to the volatile long at p. Reference counts
   retain their existing host atomic behavior; no single-thread fallback. */
#ifndef SO_ATOMIC_ADD
#if defined(_MSC_VER)
#include <intrin.h>
#define SO_ATOMIC_ADD(p, n) (_InterlockedExchangeAdd((p), (n)) + (n))
#elif defined(__GNUC__)
#define SO_ATOMIC_ADD(p, n) __atomic_add_fetch((p), (n), __ATOMIC_ACQ_REL)
#else
#error Define SO_ATOMIC_ADD for the selected adapter port
#endif
#endif

/* Internal spellings; existing application hook names remain supported. */
#define SHARKSSL_OSSL_MALLOC SO_MALLOC
#define SHARKSSL_OSSL_REALLOC SO_REALLOC
#define SHARKSSL_OSSL_FREE SO_FREE
#define SHARKSSL_OSSL_ATOMIC_ADD SO_ATOMIC_ADD
#endif
