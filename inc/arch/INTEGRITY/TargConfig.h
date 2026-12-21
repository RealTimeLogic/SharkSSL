/*
 *     ____             _________                __                _
 *    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
 *   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
 *  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
 * /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
 *                                                       /____/
 *
 *                 Barracuda Embedded Web-Server
 ****************************************************************************
 *   PROGRAM MODULE
 *
 *   $Id: TargConfig.h 7184 2026-12-14 07:52:58Z gianluca $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2020 - 2026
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
 * Platform: INTEGRITY.
 */

#ifndef _SharkSsl_TargConfig_h
#define _SharkSsl_TargConfig_h

#include <INTEGRITY.h>

#ifndef NDEBUG
#include <assert.h>
#define baAssert(x)        assert(x)
#else
#define baAssert(x)
#endif

/* The following is not required by SharkSSL, but is used by some of the examples */

#ifndef TRUE
#define TRUE  1
#endif

#ifndef FALSE
#define FALSE 0
#endif

#ifndef SHARKSSL_API
//#define SHARKSSL_API
#endif
#define BaBool Boolean

/**
 * baMalloc returns (void*)0 on failure. baRealloc returns (void*)0 on failure
 * or when not available. If SHARKSSL_UNALIGNED_MALLOC is 0, successful
 * allocations must be aligned to SHARKSSL_ALIGNMENT. If it is 1, retain the
 * raw allocation address for baFree. baRealloc is safe only for raw byte
 * buffers; aligned typed objects require allocate-copy-free.
 */
#define baMalloc(s)        malloc(s)
#define baRealloc(m, s)    realloc(m, s)
#define baFree(m)          free(m)

#include <time.h>
#define baGetUnixTime()    ((U32)time(0))

#include <stdint.h>
typedef uint8_t            U8;
typedef int8_t             S8;
typedef uint16_t           U16;
typedef int16_t            S16;
typedef uint32_t           U32;
typedef int32_t            S32;
typedef uint64_t           U64;
typedef int64_t            S64;

#if defined(NDEBUG) && !defined(BA_OS_CHECK) 
#define Thread_ce(x) x 
#else 
#ifdef __cplusplus 
extern "C" { 
#endif 
void Thread_cef(Error status, const char* file, int line); 
#ifdef __cplusplus 
} 
#endif 
#define Thread_ce(x) baAssert(Success==x) 
#endif

typedef struct ThreadMutexBase
{
      Value tid; /* Lock owner */
      LocalMutex mutex;
} ThreadMutexBase;

#define ThreadMutex_constructor(o) \
  Thread_ce(CreateLocalMutex(&(o)->mutex))

#define ThreadMutex_destructor(o) \
  Thread_ce(CloseLocalMutex((o)->mutex))

#define ThreadMutex_set(o) do {\
   Thread_ce(WaitForLocalMutex((o)->mutex));\
   Thread_ce(GetTaskUniqueId(CurrentTask(), &(o)->tid));\
} while(0)

#define ThreadMutex_release(o) do{\
   (o)->tid=0;\
   Thread_ce(ReleaseLocalMutex((o)->mutex));\
} while(0)




/**
 * Supply the port default, then load application options and validate the
 * final selection. The endian header defines the symbolic constants.
 */
#if defined(__LittleEndian) || defined(LittleEndian) || defined(TM_LITTLE_ENDIAN)
#ifndef BA_BYTE_ORDER
#define BA_BYTE_ORDER BA_BYTE_ORDER_LITTLE_ENDIAN
#endif
#include "SharkSslConfigEndian.h"
#if BA_BYTE_ORDER != BA_BYTE_ORDER_LITTLE_ENDIAN
#error BA_BYTE_ORDER disagrees with INTEGRITY
#endif
#elif defined(__BigEndian) || defined(BigEndian) || defined(TM_BIG_ENDIAN)
#ifndef BA_BYTE_ORDER
#define BA_BYTE_ORDER BA_BYTE_ORDER_BIG_ENDIAN
#endif
#include "SharkSslConfigEndian.h"
#if BA_BYTE_ORDER != BA_BYTE_ORDER_BIG_ENDIAN
#error BA_BYTE_ORDER disagrees with INTEGRITY
#endif
#else
#error Missing little/big endian declaration
#endif

#endif
