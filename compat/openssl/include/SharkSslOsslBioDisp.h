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
 *   $Id: SharkSslOsslBioDisp.h 7039 2026-11-30 20:47:43Z wini $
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
 *   BAS BIO extension.
 */

#ifndef SHARKSSL_EXPERIMENT_BAS_BIO_H
#define SHARKSSL_EXPERIMENT_BAS_BIO_H
#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_DISPATCHER
#include <openssl/bio.h>
#include <SoDispCon.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Attach an existing nonblocking plain TCP connection. Hold its dispatcher
   mutex during construction and I/O. The connection object and dispatcher
   must outlive the last BIO reference; do not move, rebind or destroy them.
   BIO_NOCLOSE borrows the socket. BIO_CLOSE closes/unregisters it on final free,
   but never frees the caller's SoDispCon storage. Final close acquires the
   dispatcher mutex if needed. No callback is installed or replaced.
   NULL on invalid configuration, unavailable port, or allocation failure.
   A failed construction leaves ownership with the caller. */
BIO* SharkSslOssl_BIO_new_sodisp(SoDispCon* connection,int closeFlag);

/* Inspect the latest I/O result on this adapter. info is optional. EOF is
   latched separately from failure and does not prevent writes. Terminal
   transport failures are latched and never later reclassified as EOF.
   Returns IoUnsupported for another BIO type. Hold the same application lock. */
SoDispCon_IoStatus SharkSslOssl_BIO_sodisp_result(BIO* bio,SoDispCon_IoInfo* info);

#ifdef __cplusplus
}
#endif
#endif /* SHARKSSL_OSSL_HAS_DISPATCHER */
#endif
