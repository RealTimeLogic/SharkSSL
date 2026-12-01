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
 *   $Id: core_names.h 7050 2026-12-01 19:13:16Z wini $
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

/*
 *   OpenSSL-compatible cipher parameter names.
 */

#ifndef SHARKSSL_EXPERIMENT_OSSL_CORE_NAMES_H
#define SHARKSSL_EXPERIMENT_OSSL_CORE_NAMES_H
#include <SharkSslOsslConfig.h>
#define OSSL_CIPHER_PARAM_AEAD_TAG "tag"
#define OSSL_CIPHER_PARAM_AEAD_TAGLEN "taglen"
#define OSSL_CIPHER_PARAM_IVLEN "ivlen"
#define OSSL_CIPHER_PARAM_KEYLEN "keylen"
#define OSSL_MAC_PARAM_DIGEST "digest"
#define OSSL_MAC_PARAM_KEY "key"
#define OSSL_MAC_PARAM_PROPERTIES "properties"
#define OSSL_KDF_PARAM_DIGEST "digest"
#define OSSL_KDF_PARAM_KEY "key"
#define OSSL_KDF_PARAM_SALT "salt"
#define OSSL_KDF_PARAM_INFO "info"
#define OSSL_KDF_PARAM_MODE "mode"
#define OSSL_KDF_PARAM_PROPERTIES "properties"
#endif
