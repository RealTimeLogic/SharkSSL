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
 *   COPYRIGHT:  Real Time Logic LLC, 2015 - 2026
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

#ifdef ESP_PLATFORM
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/semphr.h>
#else
#include <FreeRTOS.h>
#include <task.h>
#include <semphr.h>
#endif

/**
 * baMalloc returns (void*)0 on failure. baRealloc returns (void*)0 on failure
 * or when not available. If SHARKSSL_UNALIGNED_MALLOC is 0, successful
 * allocations must be aligned to SHARKSSL_ALIGNMENT. If it is 1, retain the
 * raw allocation address for baFree. baRealloc is safe only for raw byte
 * buffers; aligned typed objects require allocate-copy-free.
 */

#ifndef NDEBUG
#define baAssert(exp) ( (exp) ? (void)0 : sharkAssert(__FILE__, __LINE__) )
#else
#define baAssert(x)
#endif


void sharkAssert(const char* file, int line);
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

#ifdef UMM_MALLOC
#include "../../../examples/malloc/umm_malloc.h"
#define baMalloc(s)        umm_malloc(s)
#define baRealloc(m, s)    umm_realloc(m, s)
#define baFree(m)          umm_free(m)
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

#if (!configUSE_MUTEXES)
#error Set configUSE_MUTEXES in FreeRTOS.h
#endif


typedef struct ThreadMutexBase
{
   SemaphoreHandle_t mutex;
} ThreadMutexBase;

#if 0
#define ThreadMutex_destructor(o)  vSemaphoreDelete((o)->mutex)
#define ThreadMutex_set(o)         xSemaphoreTake((o)->mutex,portMAX_DELAY)
#define ThreadMutex_release(o)     xSemaphoreGive((o)->mutex)
#define ThreadMutex_constructor(o) (o)->mutex=xSemaphoreCreateMutex()
#else
#define ThreadMutex_destructor(o)
#define ThreadMutex_set(o)
#define ThreadMutex_release(o)
#define ThreadMutex_constructor(o)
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

#endif  /* _SharkSsl_TargConfig_h */
