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
 *   $Id: cms.h 7280 2026-12-30 21:45:56Z wini $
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

/* The shared SWUpdate context carries an opaque certificate-store pointer. */
#ifndef SharkSslOsslSwupdateCms_h
#define SharkSslOsslSwupdateCms_h
#if defined(CONFIG_SIGALG_CMS) || defined(CONFIG_SIGALG_ASYM_DEC_CMS)
#error The SWUpdate raw RSA profile excludes CMS
#endif
#include <openssl/types.h>
#if !SHARKSSL_OSSL_ENABLE_COMPAT11
typedef struct SharkSslOsslX509Store X509_STORE;
#endif
#endif
