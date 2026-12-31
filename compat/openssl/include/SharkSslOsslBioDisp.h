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
 *   $Id: SharkSslOsslBioDisp.h 7280 2026-12-30 21:45:56Z wini $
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
