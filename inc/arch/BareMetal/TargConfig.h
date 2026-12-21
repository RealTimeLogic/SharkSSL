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
 *   $Id: TargConfig.h 7184 2026-12-14 07:52:58Z gianluca $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2014 - 2026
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
 * The following file shows how to configure SharkSSL for bare metal (no RTOS).
 *
 * The allocators are mapped to lwIP's allocator lib
 */

#ifndef _SharkSsl_TargConfig_h
#define _SharkSsl_TargConfig_h

#ifndef NDEBUG
#pragma GCC diagnostic ignored "-Wunused-value"
#define baAssert(exp) ( (exp) ? (void)0 : sharkAssert(__FILE__, __LINE__) )
#else
#define baAssert(x)
#endif

#ifdef _SHARKSSL_C_
#ifndef NDEBUG
const char* assert_file;
int assert_line;
void sharkAssert(const char* file, int line)
{
   assert_file = file;
   assert_line = line;
   for(;;);
}
#endif
#endif

#ifndef TRUE
#define TRUE  1
#endif
#ifndef FALSE
#define FALSE 0
#endif



/**
 * baMalloc returns (void*)0 on failure. baRealloc returns (void*)0 on failure
 * or when not available. If SHARKSSL_UNALIGNED_MALLOC is 0, successful
 * allocations must be aligned to SHARKSSL_ALIGNMENT. If it is 1, retain the
 * raw allocation address for baFree. baRealloc is safe only for raw byte
 * buffers; aligned typed objects require allocate-copy-free.
 */

#ifdef __PIC32__
#ifndef UMM_MALLOC
#define UMM_MALLOC
#endif
#endif

#ifdef UMM_MALLOC
#include "../../../examples/malloc/umm_malloc.h"
#define baMalloc(s)        umm_malloc(s)
#define baRealloc(m, s)    umm_realloc(m, s)
#define baFree(m)          umm_free(m)
#else
#include <lwip/mem.h>
#include <lwip/sys.h>
#define baMalloc(s)        mem_malloc(s)
/* This port does not implement baRealloc. */
#define baRealloc(m, s)    0
#define baFree(m)          mem_free(m)
#endif


#include <stdint.h>
typedef uint8_t            U8;
typedef int8_t             S8;
typedef uint16_t           U16;
typedef int16_t            S16;
typedef uint32_t           U32;
typedef int32_t            S32;
typedef uint64_t           U64;
typedef int64_t            S64;
typedef U8 BaBool;


typedef U8 ThreadMutexBase;
#define ThreadMutex_constructor(o)
#define ThreadMutex_destructor(o)
#define ThreadMutex_set(o)
#define ThreadMutex_release(o)

/**
 * Application clock: advancing seconds, with UTC Unix time required when
 * SHARKSSL_CHECK_DATE is enabled. Repeated reads must not advance the clock.
 * Supply this function, or define baGetUnixTime before including this header
 * to map it to an application-declared function with the same contract.
 */
#ifndef baGetUnixTime
extern
#ifdef __cplusplus
"C"
#endif
U32 baGetUnixTime(void);
#endif

/**
 * Supply the port default, then load application options and validate the
 * final selection. The endian header defines the symbolic constants.
 */
#if defined(BYTE_ORDER) && defined(LITTLE_ENDIAN) && (BYTE_ORDER == LITTLE_ENDIAN)
#ifndef BA_BYTE_ORDER
#define BA_BYTE_ORDER BA_BYTE_ORDER_LITTLE_ENDIAN
#endif
#include "SharkSslConfigEndian.h"
#if BA_BYTE_ORDER != BA_BYTE_ORDER_LITTLE_ENDIAN
#error BA_BYTE_ORDER disagrees with lwIP
#endif
#elif defined(BYTE_ORDER) && defined(BIG_ENDIAN) && (BYTE_ORDER == BIG_ENDIAN)
#ifndef BA_BYTE_ORDER
#define BA_BYTE_ORDER BA_BYTE_ORDER_BIG_ENDIAN
#endif
#include "SharkSslConfigEndian.h"
#if BA_BYTE_ORDER != BA_BYTE_ORDER_BIG_ENDIAN
#error BA_BYTE_ORDER disagrees with lwIP
#endif
#elif defined(BYTE_ORDER)
#error Unsupported lwIP byte order
#else
/* Without lwIP facts, the compiler or application must select the order. */
#include "SharkSslConfigEndian.h"
#endif

#endif  /* _SharkSsl_TargConfig_h */
