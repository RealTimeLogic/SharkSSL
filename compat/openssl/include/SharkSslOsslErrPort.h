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
 *   $Id: SharkSslOsslErrPort.h 7280 2026-12-30 21:45:56Z wini $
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
 *   Optional error storage port contract.
 */

#ifndef SHARKSSL_EXPERIMENT_ERR_PORT_H
#define SHARKSSL_EXPERIMENT_ERR_PORT_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_ERR

typedef struct SharkSslOsslErrorState SharkSslOsslErrorState;
#ifdef SHARKSSL_OSSL_PORT_HEADER
#include SHARKSSL_OSSL_PORT_HEADER
#endif
#ifndef SHARKSSL_OSSL_ERR_CAPACITY
#define SHARKSSL_OSSL_ERR_CAPACITY 8
#endif
#if SHARKSSL_OSSL_ERR_CAPACITY < 1 || SHARKSSL_OSSL_ERR_CAPACITY > 64
#error SHARKSSL_OSSL_ERR_CAPACITY must be between 1 and 64
#endif
/* A port hook must return live, zero-initialized storage unique to the calling
   thread. All objects must agree on capacity. See errors.md before porting. */
struct SharkSslOsslErrorState
{
   unsigned long codes[SHARKSSL_OSSL_ERR_CAPACITY];
   #ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
   struct
   {
      const char* file;
      int line;
      unsigned int function;
   } source[SHARKSSL_OSSL_ERR_CAPACITY];
   #endif
   unsigned int first;
   unsigned int count;
   unsigned char marks[SHARKSSL_OSSL_ERR_CAPACITY];
};

/* Plugin-specific reasons; these are not OpenSSL reason-number aliases. */
#define SHARKSSL_OSSL_R_TLS_FAILURE 2000
#define SHARKSSL_OSSL_R_IO_FAILURE 2001
#define SHARKSSL_OSSL_R_PEM_FAILURE 2002
#define SHARKSSL_OSSL_R_INVALID_ARGUMENT 2003
#define SHARKSSL_OSSL_R_RNG_FAILURE 2004
#define SHARKSSL_OSSL_R_OPERATION_FAILED 2005
#endif /* SHARKSSL_OSSL_HAS_ERR */
#endif
