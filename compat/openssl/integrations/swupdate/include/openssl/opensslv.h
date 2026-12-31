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
 *   $Id: opensslv.h 7280 2026-12-30 21:45:56Z wini $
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

/* Select SWUpdate's opaque context layout for this consumer only. */
#ifndef SharkSslOsslSwupdateVersion_h
#define SharkSslOsslSwupdateVersion_h
#include <SharkSslOsslConfig.h>
#if !SHARKSSL_OSSL_HAS_PKEY || !SHARKSSL_OSSL_ENABLE_FILE_BIO
#error The SWUpdate profile requires PKEY and hosted read-only file BIOs
#endif
#ifndef OPENSSL_VERSION_NUMBER
#define OPENSSL_VERSION_NUMBER 0x1010000fL
#elif OPENSSL_VERSION_NUMBER != 0x1010000fL
#error Conflicting OpenSSL version for the SWUpdate compatibility profile
#endif
#endif
