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
 *   $Id: opensslv.h 7156 2026-12-12 08:46:15Z gianluca $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2026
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

/* Select the OpenSSL 1.1.1 source interfaces. The runtime identifies itself as SharkSSL. */
#ifndef SHARKSSL_OSSL_OPENSSLV_H
#define SHARKSSL_OSSL_OPENSSLV_H
#ifndef OPENSSL_VERSION_NUMBER
#ifdef SHARKSSL_OSSL_CRYPTOGRAPHY_WHEEL
/* cryptography 44 requires the 1.1.1e interface. The headers, openssl-sys
   detection and the runtime OpenSSL_version_num() all use this value. The
   ossl111b to ossl111d configurations it enables in openssl-sys change only
   const qualifiers, add OPENSSL_INIT_NO_ATEXIT, which OPENSSL_init_ssl()
   accepts, and bindings the wheel does not call. */
#define OPENSSL_VERSION_NUMBER 0x1010105fL
#else
#define OPENSSL_VERSION_NUMBER 0x1010100fL
#endif
#endif
#ifndef OPENSSL_VERSION_TEXT
#define OPENSSL_VERSION_TEXT "SharkSSL OpenSSL compatibility adapter"
#endif
#endif
