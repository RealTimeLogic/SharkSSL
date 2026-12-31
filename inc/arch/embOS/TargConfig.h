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
 *   COPYRIGHT:  Real Time Logic LLC, 2010 - 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */
#ifndef _SharkSsl_TargConfig_h
#define _SharkSsl_TargConfig_h

/**
 * baMalloc returns (void*)0 on failure. baRealloc returns (void*)0 on failure
 * or when not available. If SHARKSSL_UNALIGNED_MALLOC is 0, successful
 * allocations must be aligned to SHARKSSL_ALIGNMENT. If it is 1, retain the
 * raw allocation address for baFree. baRealloc is safe only for raw byte
 * buffers; aligned typed objects require allocate-copy-free.
 */

#ifndef NDEBUG
#include <stdio.h>
#define baAssert(x)     ((x) ? 0 : printf("failed assertion %s %d\n", __FILE__, __LINE__))
#else
#define baAssert(x)
#endif


/* embOS */
#include <RTOS.h>

#ifndef TRUE
#define TRUE  1
#endif
#ifndef FALSE
#define FALSE 0
#endif


#if OS_SUPPORT_OS_ALLOC
#define baMalloc(s)        OS_malloc(s)
#define baRealloc(m, s)    OS_realloc(m, s)
#define baFree(m)          OS_free(m)

#else
#include <stdlib.h>        /* standard malloc/realloc/free */
#define baMalloc(s)        malloc(s)
#define baRealloc(m, s)    realloc(m, s)
#define baFree(m)          free(m)

#endif


typedef OS_U8   U8;
typedef OS_I8   S8;
typedef OS_U16  U16;
typedef OS_I16  S16;
typedef OS_U32  U32;
typedef OS_I32  S32;
typedef unsigned long long U64;
typedef   signed long long S64;
typedef U8 BaBool;


typedef struct ThreadMutexBase
{
   OS_RSEMA mutex;
} ThreadMutexBase;

#define ThreadMutex_constructor(o)  OS_CREATERSEMA(&(o)->mutex)
#define ThreadMutex_destructor(o)   OS_DeleteRSema(&(o)->mutex)
#define ThreadMutex_set(o)          OS_Use(&(o)->mutex)
#define ThreadMutex_release(o)      OS_Unuse(&(o)->mutex)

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
#ifndef OS_BIG_ENDIAN
#error Missing embOS byte-order declaration
#elif OS_BIG_ENDIAN == 1
#ifndef BA_BYTE_ORDER
#define BA_BYTE_ORDER BA_BYTE_ORDER_BIG_ENDIAN
#endif
#include "SharkSslConfigEndian.h"
#if BA_BYTE_ORDER != BA_BYTE_ORDER_BIG_ENDIAN
#error BA_BYTE_ORDER disagrees with embOS
#endif
#elif OS_BIG_ENDIAN == 0
#ifndef BA_BYTE_ORDER
#define BA_BYTE_ORDER BA_BYTE_ORDER_LITTLE_ENDIAN
#endif
#include "SharkSslConfigEndian.h"
#if BA_BYTE_ORDER != BA_BYTE_ORDER_LITTLE_ENDIAN
#error BA_BYTE_ORDER disagrees with embOS
#endif
#else
#error Unsupported embOS byte order
#endif

#endif  /* _SharkSsl_TargConfig_h */
