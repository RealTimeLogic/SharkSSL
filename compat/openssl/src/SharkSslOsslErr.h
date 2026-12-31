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
 *   $Id: SharkSslOsslErr.h 7280 2026-12-30 21:45:56Z wini $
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
 *   Private diagnostic helpers.
 */

#ifndef _SharkSslOsslErr_h
#define _SharkSslOsslErr_h
#include <openssl/err.h>
#include <openssl/sslerr.h>
#include <SharkSslOsslErrPort.h>
#if !SHARKSSL_OSSL_HAS_ERR
#error This source requires the ERR component
#endif
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
#define PROV_R_INVALID_KEY_LENGTH 105
#endif
/* Use at the layer that detects rejection. Callers propagate its result. */
#define SHARKSSL_OSSL_FAIL(library, reason) (ERR_raise((library), (reason)), 0)
#endif
