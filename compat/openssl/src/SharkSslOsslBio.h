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
 *   $Id: SharkSslOsslBio.h 7280 2026-12-30 21:45:56Z wini $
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
