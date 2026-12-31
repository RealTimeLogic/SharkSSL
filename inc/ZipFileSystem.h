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
 *   $Id: ZipFileSystem.h 7280 2026-12-30 21:45:56Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2013 - 2026
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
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

    Store the device's web pages in a ZIP archive. Minnow Server sends each
    compressed file directly to the browser, which decompresses it.

    The SDK includes ZipFileSystem.c and ZipFileSystem.h. To build the
    adapter, you also need ZipFileIterator.h and its implementation from the
    separate ZIP reader package. That package supplies
    [ZipReader](https://realtimelogic.com/ba/doc/en/C/reference/html/structZipReader.html)
    to read the stored bytes, along with ZipContainer, CentralDirIterator
    and ZipFileInfo. See the package documentation for the API and build
    instructions.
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

\param zfs Required caller-owned filesystem context retained while its page handler is installed.

\param zipReader Required caller-owned initialized reader retained with zfs and its ZIP data.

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
