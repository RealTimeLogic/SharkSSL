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
 *   COPYRIGHT:  Real Time Logic LLC, 2016 - 2026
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
#ifndef _SharkSsl_TargConfig_h
#define _SharkSsl_TargConfig_h

#include <cmsis_os.h>
#include <time.h>


#ifndef NDEBUG
#define baAssert(exp) ( (exp) ? (void)0 : sharkAssert(__FILE__, __LINE__) )
#else
#define baAssert(x)
#endif

#ifdef __cplusplus
extern "C" {
#endif
void sharkAssert(const char* file, int line);
#ifdef __cplusplus
}
#endif

#ifdef _SHARKSSL_C_
const char* assert_file;
int assert_line;
void sharkAssert(const char* file, int line)
{
   assert_file = file;
   assert_line = line;
   for(;;);
}
#endif



/**
 * The following is not required by SharkSSL, but is used by some of
 * the examples.
 */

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

#define UMM_MALLOC

#ifdef UMM_MALLOC
#include <umm_malloc.h>
#define baMalloc(s)        umm_malloc(s)
#define baRealloc(m, s)    umm_realloc(m, s)
#define baFree(m)          umm_free(m)
#define UMM_CRITICAL_ENTRY umm_critical_entry
#define UMM_CRITICAL_EXIT  umm_critical_exit
void umm_critical_entry(void);
void umm_critical_exit(void);
void umm_init(void);
#else
#include <stdlib.h>
#define baMalloc(s)        malloc(s)
#define baRealloc(m, s)    realloc(m, s)
#define baFree(m)          free(m)
#endif

#ifndef INTEGRAL_TYPES
#define INTEGRAL_TYPES
#if (__STDC_VERSION__ >= 199901L) || defined( __GNUC__)
#include <stdint.h>
typedef uint8_t            U8;
typedef int8_t             S8;
typedef uint16_t           U16;
typedef int16_t            S16;
typedef uint32_t           U32;
typedef int32_t            S32;
typedef uint64_t           U64;
typedef int64_t            S64;
#else
typedef unsigned char      U8;
typedef signed   char      S8;
typedef unsigned short     U16;
typedef signed   short     S16;
typedef unsigned int       U32;
typedef signed   int       S32;
typedef unsigned long long U64;
typedef signed   long long S64;
#endif
#endif
typedef U8 BaBool;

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

#ifdef EXT_SHARK_LIB
char *sharkStrchr(const char *s, int c);
char *sharkStrstr(const char *haystack, const char *needle);
#endif

typedef struct ThreadMutexBase
{
   osMutexId mid;
   osMutexDef_t mdef;
    int32_t mdata[3];
} ThreadMutexBase;

void ThreadMutex_destructor(ThreadMutexBase* o);
void ThreadMutex_set(ThreadMutexBase* o);
void ThreadMutex_release(ThreadMutexBase* o);
void ThreadMutex_constructor(ThreadMutexBase* o);

#ifdef _SHARKSSL_C_
#include <string.h>
void ThreadMutex_constructor(ThreadMutexBase* o)
{
   memset(o->mdata, 0, sizeof(o->mdata));
   o->mdef.mutex = o->mdata;
   o->mid = osMutexCreate(&o->mdef);
   baAssert(o->mid);
}

void ThreadMutex_destructor(ThreadMutexBase* o)
{
   osMutexDelete(o->mid);
}

void ThreadMutex_set(ThreadMutexBase* o)
{
   osMutexWait(o->mid, osWaitForever);
}

void ThreadMutex_release(ThreadMutexBase* o)
{
   osMutexRelease(o->mid);
}

#ifdef UMM_MALLOC

static ThreadMutexBase ummMutex;

void umm_critical_entry(void)
{
   osMutexWait(ummMutex.mid, osWaitForever);
}

void umm_critical_exit(void)
{
   osMutexRelease(ummMutex.mid);
}

void umm_init(void)
{
   ThreadMutex_constructor(&ummMutex);
}

#endif

#endif


/**
 * Supply the port default, then load application options and validate the
 * final selection. The endian header defines the symbolic constants.
 */
#ifdef __ARM_BIG_ENDIAN
#ifndef BA_BYTE_ORDER
#define BA_BYTE_ORDER BA_BYTE_ORDER_BIG_ENDIAN
#endif
#include "SharkSslConfigEndian.h"
#if BA_BYTE_ORDER != BA_BYTE_ORDER_BIG_ENDIAN
#error BA_BYTE_ORDER disagrees with MDK
#endif
#else
#ifndef BA_BYTE_ORDER
#define BA_BYTE_ORDER BA_BYTE_ORDER_LITTLE_ENDIAN
#endif
#include "SharkSslConfigEndian.h"
#if BA_BYTE_ORDER != BA_BYTE_ORDER_LITTLE_ENDIAN
#error BA_BYTE_ORDER disagrees with MDK
#endif
#endif

#endif  /* _SharkSsl_TargConfig_h */
