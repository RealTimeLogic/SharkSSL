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
 *   $Id: SharkSslOsslSshRsa.h 7105 2026-12-06 07:48:19Z gianluca $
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
