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
 *   $Id: MosquittoConfig.h 7280 2026-12-30 21:45:56Z wini $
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

/* Hosted certificate TLS profile. Compile SharkSSL and Mosquitto with these settings. */
#ifndef SHARKSSL_MOSQUITTO_CONFIG_H
#define SHARKSSL_MOSQUITTO_CONFIG_H
#include "SharkSSLOpenSSLConfig.h"
#include <stdlib.h>
#define SHARKSSL_OSSL_TRUST_GETENV getenv
#define SHARKSSL_ENABLE_CERT_VERIFY_HOOK 1
#define SHARKSSL_OSSL_EX_DATA_SLOTS 4
#define SHARKSSL_OSSL_ENABLE_PEER_NAMES 1
#endif
