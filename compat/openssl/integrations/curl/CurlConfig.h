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
 *   $Id: CurlConfig.h 7280 2026-12-30 21:45:56Z wini $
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

/* Shared settings for the SharkSSL objects and curl. */
#ifndef SHARKSSL_CURL_CONFIG_H
#define SHARKSSL_CURL_CONFIG_H
#define SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST 1
#define SHARKSSL_OSSL_ENABLE_PEER_NAMES 1
#define SHARKSSL_ENABLE_CERT_COMMON_NAMES 1
#define SHARKSSL_OSSL_ENABLE_TRACE_STUBS 1
#include "SharkSSLOpenSSLConfig.h"
#endif
