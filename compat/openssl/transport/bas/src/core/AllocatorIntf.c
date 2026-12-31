/*
 *     ____             _________                __                _
 *    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
 *   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
 *  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
 * /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
 *                                                       /____/
 *
 *                 Barracuda Embedded Web-Server
 ****************************************************************************
 *   PROGRAM MODULE
 *
 *   $Id: AllocatorIntf.c 7280 2026-12-30 21:45:56Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2014
 *
 *   For the license terms applicable to this software, see the
 *   accompanying licensing information or your license agreement
 *   with Real Time Logic LLC.
 *
 *               https://realtimelogic.com
 ****************************************************************************
 */
#ifndef BA_LIB
#define BA_LIB 1
#endif

#include <AllocatorIntf.h>
#include <string.h>

static void*
AllocatorIntf_defaultMalloc(AllocatorIntf* o, size_t* size)
{
   (void)o;
   return baMalloc(*size);
}


static void*
AllocatorIntf_defaultRealloc(AllocatorIntf* o, void* memblock, size_t* size)
{
   (void)o;
   return baRealloc(memblock, *size);
}


static void
AllocatorIntf_defaultFree(AllocatorIntf* o, void* memblock)
{
   (void)o;
   baFree(memblock);
}


BA_API AllocatorIntf*
AllocatorIntf_getDefault(void)
{
   static AllocatorIntf alloc = {
      AllocatorIntf_defaultMalloc,
      AllocatorIntf_defaultRealloc,
      AllocatorIntf_defaultFree
   };

   return &alloc;
}


BA_API char*
baStrdup2(struct AllocatorIntf* a, const char* str)
{
   char* dup;
   size_t size;
   if(!str) return 0;
   size = strlen(str)+1;
   dup = (char*)AllocatorIntf_malloc(a, &size);
   if(dup)
      strcpy(dup, str);
   return dup;
}
