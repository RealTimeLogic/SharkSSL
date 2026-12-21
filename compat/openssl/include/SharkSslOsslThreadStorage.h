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
 *   $Id: SharkSslOsslThreadStorage.h 7195 2026-12-15 01:44:42Z wini $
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
#ifndef SHARKSSL_OSSL_THREAD_STORAGE_H
#define SHARKSSL_OSSL_THREAD_STORAGE_H

#include <stddef.h>
#include <stdint.h>

/** @file
 * @brief Allocation-free thread storage with application-supplied OS hooks.
 * @see SharkSslOpenSslErrors_generic_storage
 */
/** @defgroup SharkSslOsslThreadStorageApi Generic thread storage
 * @brief Associate caller-owned data with threads on any supported platform.
 * @details This optional module needs no compiler thread-local storage, RTOS slots,
 * socket dispatcher objects or heap. See @ref SharkSslOpenSslErrors_generic_storage for
 * selecting it instead of native thread-local storage.
 * @{ */

/** Return a stable, nonzero identifier for the calling thread.
 * @param[in,out] context Borrowed context from the initializer, or NULL.
 * @return Thread identity as uintptr_t, or zero for an unsupported calling
 * context. Map the RTOS handle without truncation or collisions. The identity
 * must remain unique until its registration has been removed.
 * @details Called outside the registry lock. Do not call registry or ERR APIs
 * recursively. Registry operations are for thread context, not interrupts.
 */
typedef uintptr_t (*SharkSslOsslThreadStorageCurrent)(void* context);

/** Acquire exclusive access to the registry.
 * @param[in,out] context Borrowed context from the initializer, or NULL.
 * @details Synchronize all participating CPUs. Return only once you own the
 * lock. If acquisition fails, follow the application's fatal-error policy.
 * Do not call registry or ERR APIs. Use a separate lock with no dispatcher
 * dependency.
 */
typedef void (*SharkSslOsslThreadStorageLock)(void* context);

/** Release the lock acquired by SharkSslOsslThreadStorageLock.
 * @param[in,out] context Borrowed context from the initializer, or NULL.
 * @details Must not call registry or ERR APIs. Each acquisition has exactly one
 * release. The module never keeps this lock while its caller uses stored data.
 */
typedef void (*SharkSslOsslThreadStorageUnlock)(void* context);

/** One caller-allocated table entry. Fields are managed by the module. */
typedef struct SharkSslOsslThreadStorageSlot
{
   uintptr_t threadId; /**< Registered identity; zero when empty. */
   void* data; /**< Borrowed thread data; NULL when empty. Never freed here. */
} SharkSslOsslThreadStorageSlot;

/** Caller-owned registry. Initialize once before concurrent use; do not copy,
 * reinitialize or modify its fields while threads can access it. Keep this
 * object, its slots, callbacks, context and lock live through all operations.
 */
typedef struct SharkSslOsslThreadStorage
{
   SharkSslOsslThreadStorageSlot* slots; /**< Borrowed table initialized by init. */
   size_t capacity; /**< Number of table entries; at least one, no default. */
   SharkSslOsslThreadStorageCurrent current; /**< Required current-thread hook. */
   SharkSslOsslThreadStorageLock lock; /**< Required registry lock hook. */
   SharkSslOsslThreadStorageUnlock unlock; /**< Required registry unlock hook. */
   void* context; /**< Optional borrowed hook context; may be NULL. */
} SharkSslOsslThreadStorage;

#ifdef __cplusplus
extern "C" {
#endif

/** Initialize an empty registry before starting its users.
 * @param[out] storage A registry object that is not already in use.
 * @param[out] slots Writable array of at least capacity entries. The array
 * must not overlap storage or any registered data. Initialization clears
 * previous entries.
 * @param[in] capacity Number of entries (size_t). Use a value greater than
 * zero. This limits the number of threads you can register at once.
 * @param[in] current Required current-thread callback.
 * @param[in] lock Required exclusive-lock callback.
 * @param[in] unlock Required matching unlock callback.
 * @param[in,out] context Optional borrowed callback context, or NULL.
 * @return 1 on success or 0 if a required pointer is NULL or capacity is
 * zero. On failure, the supplied objects stay unchanged. The function
 * allocates no memory and makes no OS calls.
 */
int SharkSslOsslThreadStorage_init(SharkSslOsslThreadStorage* storage,
   SharkSslOsslThreadStorageSlot* slots, size_t capacity,
   SharkSslOsslThreadStorageCurrent current, SharkSslOsslThreadStorageLock lock,
   SharkSslOsslThreadStorageUnlock unlock, void* context);

/** Register the calling thread's data before using the adapter.
 * @param[in,out] storage Required initialized registry.
 * @param[in,out] data Required borrowed pointer to thread-owned storage. Keep it
 * live until unregister and until all calls using it have finished. Initialize
 * its contents before use; this generic module does not know the data type.
 * @return 1 on success or 0 for NULL arguments, zero thread identity, a full
 * table, an already registered identity, or a data pointer already registered
 * to any thread. On failure existing registrations and data are unchanged.
 * @details Duplicate registration is rejected even with the same pointer, so
 * nested entry hooks cannot accidentally replace or clear an active context.
 */
int SharkSslOsslThreadStorage_register(SharkSslOsslThreadStorage* storage,
   void* data);

/** Find the calling thread's registered data.
 * @param[in,out] storage Required initialized registry.
 * @return Borrowed data pointer, or NULL for an unregistered thread, zero
 * identity or NULL storage. Lookup neither allocates nor registers a thread.
 * @details The returned data is no longer protected by the registry lock.
 * Only its owning thread may use it until that thread is quiescent. An ERR
 * accessor must handle NULL as a lifecycle/configuration failure, not pass
 * NULL to ERR code or substitute another thread's queue.
 */
void* SharkSslOsslThreadStorage_get(SharkSslOsslThreadStorage* storage);

/** Remove a registration before its thread identity or data can be reused.
 * @param[in,out] storage Required initialized registry.
 * @param[in] threadId Nonzero uintptr_t identity originally registered.
 * @return Formerly registered data pointer, or NULL if not found, storage is
 * NULL or threadId is zero. The module does not clear or free the data.
 * @details Usually called by the owning thread after its last adapter call.
 * A supervisor may remove a stopped thread only after ensuring no call can
 * still use its data. Complete removal before the OS recycles the identity.
 * The registry lock does not make forced termination during an operation safe.
 * Do not call from an ISR or an OS deletion hook that cannot acquire the lock.
 */
void* SharkSslOsslThreadStorage_unregister(SharkSslOsslThreadStorage* storage,
   uintptr_t threadId);

#ifdef __cplusplus
}
#endif
/** @} */
#endif
