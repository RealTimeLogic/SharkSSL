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
 *   $Id: SharkSslOsslSshRsa.h 7280 2026-12-30 21:45:56Z wini $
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

#ifndef SHARKSSL_OSSL_SSH_RSA_H
#define SHARKSSL_OSSL_SSH_RSA_H
#include <openssl/rsa.h>
#include <SharkSSL.h>
enum SharkSslOsslRsaField
{
   SSH_RSA_N,
   SSH_RSA_E,
   SSH_RSA_D,
   SSH_RSA_P,
   SSH_RSA_Q,
   SSH_RSA_DP,
   SSH_RSA_DQ,
   SSH_RSA_QINV,
   SSH_RSA_COMPONENTS
};
struct SharkSslOsslRsa
{
   volatile long references;
   unsigned long revision;
   BIGNUM* field[SSH_RSA_COMPONENTS];
};
SharkSslKey SharkSslOsslRsa_native(const RSA* rsa, U16* size);
RSA* SharkSslOsslRsa_readPem(const char* pem);
#endif
