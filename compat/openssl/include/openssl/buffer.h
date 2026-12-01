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
 *   $Id: buffer.h 7050 2026-12-01 19:13:16Z wini $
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
 *   OpenSSL source compatibility.
 */

#ifndef SHARKSSL_EXPERIMENT_OPENSSL_BUFFER_H
#define SHARKSSL_EXPERIMENT_OPENSSL_BUFFER_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_BIO
#include <stddef.h>
typedef struct
{
   size_t length;
   char* data;
   size_t max;
   unsigned long flags;
} BUF_MEM;
#define BUF_MEM_new SharkSslOssl_BUF_MEM_new
#define BUF_MEM_free SharkSslOssl_BUF_MEM_free
#ifdef __cplusplus
extern "C" {
#endif
BUF_MEM* BUF_MEM_new(void);
void BUF_MEM_free(BUF_MEM* buffer);
#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_BIO */
#endif
