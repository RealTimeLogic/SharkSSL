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
 *   $Id: SwanConfig.h 7108 2026-12-06 13:55:16Z gianluca $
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

#ifndef SHARKSSL_STRONGSWAN_CONFIG_H
#define SHARKSSL_STRONGSWAN_CONFIG_H
#define SHARKSSL_OSSL_ENABLE_X25519 1
#define SHARKSSL_ENABLE_X25519_API 1
#define SHARKSSL_ECC_USE_CURVE25519 1
#define SHARKSSL_OSSL_COMPONENTS 0x17f
#define SHARKSSL_OSSL_ENABLE_FILE_BIO 1
#define SHARKSSL_OSSL_ENABLE_COMPAT11 1
#define SHARKSSL_ENABLE_PEM_API 1
#define SHARKSSL_ENABLE_RSA_API 1
#define SHARKSSL_ENABLE_PQC 0
#endif
