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
 *   $Id: SharkSslOsslZephyr.c 7280 2026-12-30 21:45:56Z wini $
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

/* Keep diagnostics separate for application, dispatcher and BaTimer threads. */
#include <SharkSslOsslErrPort.h>
#include "SharkSslOsslZephyr.h"

#ifdef SHARKSSL_OSSL_ZEPHYR_NATIVE_ERR_STORAGE
static Z_THREAD_LOCAL SharkSslOsslErrorState errors;

/* Zephyr provides one queue per thread, including threads created by BAS.
   No application thread-entry hook or shared global error queue is needed. */
SharkSslOsslErrorState* SharkSslOsslZephyr_errorState(void)
{
   __ASSERT_NO_MSG(!k_is_in_isr());
   return &errors;
}
#endif
