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
 *   $Id: TargConfig.h 7280 2026-12-30 21:45:56Z wini $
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

/**
 *   Standalone SharkSSL port based on inc/arch/_template/TargConfig.h.
 */

#ifndef _SharkSsl_TargConfig_h
#define _SharkSsl_TargConfig_h
#include <zephyr/kernel.h>
#include <zephyr/sys/__assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t U8;
typedef int8_t S8;
typedef uint16_t U16;
typedef int16_t S16;
typedef uint32_t U32;
typedef int32_t S32;
typedef uint64_t U64;
typedef int64_t S64;
typedef U8 BaBool;
#define TRUE 1
#define FALSE 0
#define baAssert(x) __ASSERT_NO_MSG(x)
/* Typed allocations are 16-byte aligned. Realloc is for raw byte buffers. */
#define baMalloc(s) k_aligned_alloc(16, (s))
#define baRealloc(m, s) k_realloc((m), (s))
#define baFree(m) k_free(m)
#define SHARKSSL_UNALIGNED_MALLOC 0
typedef struct k_mutex ThreadMutexBase;
#define ThreadMutex_constructor(o) do { int rc = k_mutex_init(o); baAssert(!rc); } while (0)
#define ThreadMutex_destructor(o) ((void)(o))
#define ThreadMutex_set(o) do { int rc = k_mutex_lock((o), K_FOREVER); baAssert(!rc); } while (0)
#define ThreadMutex_release(o) do { int rc = k_mutex_unlock(o); baAssert(!rc); } while (0)
#ifdef __cplusplus
extern "C" {
#endif
#ifndef baGetUnixTime
U32 baGetUnixTime(void);
#endif
#ifdef __cplusplus
}
#endif
#endif
