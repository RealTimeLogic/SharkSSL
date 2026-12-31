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
 *   $Id$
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

/* The hosted OpenSSL adapter settings used by this Paho example. */
#ifndef SHARKSSL_PAHO_EXAMPLE_CONFIG_H
#define SHARKSSL_PAHO_EXAMPLE_CONFIG_H

#include "../../../../build/SharkSSLOpenSSLConfig.h"
#define SHARKSSL_OSSL_ENABLE_TRACE_STUBS 1
#define SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST 1

/* Select Paho's SHA-1 declarations for WebSocket framing before its TLS sources
   enable OpenSSL calls. Those calls use SharkSSL's Paho profile. */
#ifdef PAHO_WITH_SSL
#include "SHA1.h"
#define OPENSSL 1
#include "SharkSslOsslPaho.h"
#endif

#endif
