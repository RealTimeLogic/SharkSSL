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
 *   $Id: CurlProfile.h 7280 2026-12-30 21:45:56Z wini $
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

/* Select the optional OpenSSL features curl can use in this build. */
#ifndef SHARKSSL_CURL_PROFILE_H
#define SHARKSSL_CURL_PROFILE_H
#define OPENSSL_NO_DSA
#define OPENSSL_NO_DH
#define OPENSSL_NO_RSA
#define OPENSSL_NO_OCSP
#define OPENSSL_NO_ENGINE
#define OPENSSL_NO_UI_CONSOLE
#define OPENSSL_NO_SRP
#define OPENSSL_NO_EC
#define OPENSSL_NO_MD5
#define OPENSSL_NO_SHA256
#define OPENSSL_NO_DES
#define OPENSSL_NO_DEPRECATED
#endif
