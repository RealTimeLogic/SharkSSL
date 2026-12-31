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
 *   $Id: pkcs12.h 7280 2026-12-30 21:45:56Z wini $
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

#ifndef SHARKSSL_OPENSSL_PKCS12_H
#define SHARKSSL_OPENSSL_PKCS12_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_ENABLE_COMPAT11
#include <openssl/crypto.h>
#include <openssl/types.h>
#define d2i_PKCS12_bio(b,out) SHARKSSL_OSSL_UNAVAILABLE(PKCS12*)
#define d2i_PKCS12_fp(f,out) SHARKSSL_OSSL_UNAVAILABLE(PKCS12*)
#define PKCS12_parse(p,password,key,cert,ca) SHARKSSL_OSSL_UNAVAILABLE(int)
#define PKCS12_free(p) OPENSSL_free(p)
#endif
#endif
