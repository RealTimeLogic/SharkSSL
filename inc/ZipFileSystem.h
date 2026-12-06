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
 *   $Id: ZipFileSystem.h 7051 2026-12-01 21:43:08Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2013 - 2026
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

#ifndef _ZipFileSystem_h
#define _ZipFileSystem_h


#include <ZipFileIterator.h>
#include "MSLib.h"


/** @defgroup ZipFileSystem Minnow Server ZIP File System Plugin
    @ingroup MSLib

    \brief Serve web files from a ZIP archive in [Minnow Server](@ref MSLib), the embedded HTTP and WebSocket server.

    The optional ZipFileSystem plugin for the Minnow Server lets you
    store the web presentation logic compressed in the
    device. The compressed web pages are not
    uncompressed on the device. The web pages are extracted from
    within the ZIP file and sent "as is" to the browser. All modern
    browsers uncompress "compressed" data received from the servers.

    This checkout supplies ZipFileSystem.c and ZipFileSystem.h. Building
    the adapter also requires the separately supplied ZipFileIterator.h
    and its implementation, including [ZipReader](https://realtimelogic.com/ba/doc/en/C/reference/html/structZipReader.html), the interface for reading stored ZIP bytes, plus ZipContainer,
    CentralDirIterator, and ZipFileInfo. Those external APIs and their
    build instructions belong to the ZIP reader package's documentation.
@{
*/

/** The ZipFileSystem handle. See msInitZipFileSystem for more information.
 */
typedef struct {
   ZipReader* reader;
   ZipContainer zc;
   U8 buf[256];
} ZipFileSystem;

#ifdef __cplusplus
extern "C" {
#endif

/**
Initializes the ZIP File System and returns an MSFetchPage callback function.

\param zfs ZipFileSystem *; required caller-owned filesystem context retained while its page handler is installed.

\param zipReader ZipReader *; required caller-owned initialized reader retained with zfs and its ZIP data.

The reader connects the adapter to stored ZIP bytes. Supply an initialized
reader using the external ZIP reader package's documented construction and
storage interface.

<b>Example code:</b>
\code
extern ZipReader* getZipReader(void);
.
.
WssProtocolHandshake wph={0};
ZipFileSystem zfs;
wph.fetchPage = msInitZipFileSystem(&zfs, getZipReader());
wph.fetchPageHndl=&zfs;
\endcode

 */
MSFetchPage msInitZipFileSystem(ZipFileSystem* zfs, ZipReader* zipReader);

#ifdef __cplusplus
}
#endif


/** @} */ /* end group ZipFileSystem */ 

#endif
