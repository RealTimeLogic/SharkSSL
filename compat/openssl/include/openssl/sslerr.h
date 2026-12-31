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
 *   $Id: sslerr.h 7280 2026-12-30 21:45:56Z wini $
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

/*
 *   Supported SSL reason constants.
 */

#ifndef SHARKSSL_EXPERIMENT_OPENSSL_SSLERR_H
#define SHARKSSL_EXPERIMENT_OPENSSL_SSLERR_H
#include <SharkSslOsslConfig.h>
#define SSL_R_BAD_WRITE_RETRY 127
#define SSL_R_BIO_NOT_SET 128
#define SSL_R_CERTIFICATE_VERIFY_FAILED 134
#define SSL_R_HTTP_REQUEST 156
#define SSL_R_NO_SHARED_CIPHER 193
#define SSL_R_UNSUPPORTED_PROTOCOL 258
#define SSL_R_WRONG_VERSION_NUMBER 267
#define SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE 199
#define SSL_R_BAD_LENGTH 271
#define SSL_R_UNEXPECTED_EOF_WHILE_READING 294
#endif
