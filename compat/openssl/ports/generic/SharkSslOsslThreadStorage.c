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
 *   $Id: SharkSslOsslThreadStorage.c 7075 2026-12-03 03:26:20Z wini $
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

/* Bounded thread-to-data registry. The application owns all storage and
   supplies identity and locking; this file has no RTOS or allocator dependency. */
#include <SharkSslOsslThreadStorage.h>

/* Initialize before publishing the registry to threads. No lock is needed yet. */
int SharkSslOsslThreadStorage_init(SharkSslOsslThreadStorage* storage,
   SharkSslOsslThreadStorageSlot* slots, size_t capacity,
   SharkSslOsslThreadStorageCurrent current, SharkSslOsslThreadStorageLock lock,
   SharkSslOsslThreadStorageUnlock unlock, void* context)
{
   size_t i;
   if (!storage || !slots || !capacity || !current || !lock || !unlock)
   {
      return 0;
   }
   for (i = 0; i < capacity; i++)
   {
      slots[i].threadId = 0;
      slots[i].data = NULL;
   }
   storage->slots = slots;
   storage->capacity = capacity;
   storage->current = current;
   storage->lock = lock;
   storage->unlock = unlock;
   storage->context = context;
   return 1;
}

/* Check the whole table before claiming a free slot, so an earlier hole
   cannot hide a duplicate identity or data pointer later in the table. */
int SharkSslOsslThreadStorage_register(SharkSslOsslThreadStorage* storage,
   void* data)
{
   uintptr_t threadId;
   size_t i;
   SharkSslOsslThreadStorageSlot* available = NULL;
   if (!storage || !data)
   {
      return 0;
   }
   threadId = storage->current(storage->context);
   if (!threadId)
   {
      return 0;
   }
   storage->lock(storage->context);
   for (i = 0; i < storage->capacity; i++)
   {
      SharkSslOsslThreadStorageSlot* slot = &storage->slots[i];
      if (slot->threadId == threadId || slot->data == data)
      {
         storage->unlock(storage->context);
         return 0;
      }
      if (!slot->threadId && !available)
      {
         available = slot;
      }
   }
   if (available)
   {
      available->threadId = threadId;
      available->data = data;
   }
   storage->unlock(storage->context);
   return available != NULL;
}

/* Copy the pointer while protected; its lifetime is the owner's responsibility. */
void* SharkSslOsslThreadStorage_get(SharkSslOsslThreadStorage* storage)
{
   uintptr_t threadId;
   size_t i;
   void* data = NULL;
   if (!storage)
   {
      return NULL;
   }
   threadId = storage->current(storage->context);
   if (!threadId)
   {
      return NULL;
   }
   storage->lock(storage->context);
   for (i = 0; i < storage->capacity; i++)
   {
      if (storage->slots[i].threadId == threadId)
      {
         data = storage->slots[i].data;
         break;
      }
   }
   storage->unlock(storage->context);
   return data;
}

/* Remove only the named, quiescent owner; never inspect an RTOS control block. */
void* SharkSslOsslThreadStorage_unregister(SharkSslOsslThreadStorage* storage,
   uintptr_t threadId)
{
   size_t i;
   void* data = NULL;
   if (!storage || !threadId)
   {
      return NULL;
   }
   storage->lock(storage->context);
   for (i = 0; i < storage->capacity; i++)
   {
      SharkSslOsslThreadStorageSlot* slot = &storage->slots[i];
      if (slot->threadId == threadId)
      {
         data = slot->data;
         slot->data = NULL;
         slot->threadId = 0;
         break;
      }
   }
   storage->unlock(storage->context);
   return data;
}
