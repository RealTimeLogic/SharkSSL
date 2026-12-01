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
 *   $Id: SharkSslOsslBio.h 7039 2026-11-30 20:47:43Z wini $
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
 *   Private BIO definitions.
 */

#ifndef _SharkSslOsslBio_h
#define _SharkSslOsslBio_h
#include <openssl/bio.h>
#include "SharkSslOsslPort.h"
#if !SHARKSSL_OSSL_HAS_BIO
#error This source requires the BIO component
#endif
struct SharkSslOsslBioMethod
{
   int type;
   const char* name;
   int dynamic;
   int (*read)(BIO*, char*, size_t, size_t*);
   int (*write)(BIO*, const char*, size_t, size_t*);
   long (*ctrl)(BIO*, int, long, void*);
   int (*create)(BIO*);
   int (*destroy)(BIO*);
   int (*puts)(BIO*, const char*);
   int (*readInt)(BIO*, char*, int);
   int (*writeInt)(BIO*, const char*, int);
};

struct SharkSslOsslBio
{
   const BIO_METHOD* method;
   void* data;
   volatile long references;
   uint64_t bytesRead;
   uint64_t bytesWritten;
   int initialized;
   int shutdown;
   int flags;
};
#endif
