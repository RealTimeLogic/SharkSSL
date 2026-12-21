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
 *   $Id: SharkSslOsslDispatcher.h 7195 2026-12-15 01:44:42Z wini $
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
#ifndef SHARKSSL_OSSL_DISPATCHER_H
#define SHARKSSL_OSSL_DISPATCHER_H

#include <SharkSslOsslConfig.h>
#if (SHARKSSL_OSSL_HAS_TLS && SHARKSSL_OSSL_HAS_DISPATCHER) || defined(__DOXYGEN__)
#include <openssl/ssl.h>
#include <stdint.h>
struct SoDisp;
struct BaTimer;

/** @file
 * @brief Run TLS clients with the application's [SoDisp socket dispatcher and BaTimer timer manager](@ref SharkSslOpenSsl_dispatcher_services).
 * @see \ref SoDispGuide, \ref SharkSslOpenSslDispatcher
 */
/** @defgroup SharkSslOsslDispatcherApi TLS dispatcher helper
 * @brief Manage TLS connections with a shared [SoDisp socket dispatcher and BaTimer timer manager](@ref SharkSslOpenSsl_dispatcher_services).
 * @details See @ref SoDispGuide for socket readiness and TLS retries, and
 * @ref SharkSslOpenSslDispatcher for setup, cancellation and completion.
 * @{ */

/** Opaque owner of one SSL object, TCP connection and timer registration.
 * Borrows an existing dispatcher, timer manager and their common mutex.
 * Creates no dispatcher, timer manager, mutex or thread. */
typedef struct SharkSslOsslDispatcher SharkSslOsslDispatcher;

/** Step callback actions and completion results. Read/write actions are callback-only. */
typedef enum
{
   SHARKSSL_OSSL_DISPATCH_TIMEOUT = -2, /**< Completion: the exchange deadline expired. */
   SHARKSSL_OSSL_DISPATCH_FAILED = -1, /**< The application/TLS exchange failed. */
   SHARKSSL_OSSL_DISPATCH_PENDING = 0, /**< Continue runnable work without waiting for I/O. */
   SHARKSSL_OSSL_DISPATCH_DONE = 1, /**< The application completed its exchange. */
   SHARKSSL_OSSL_DISPATCH_WANT_READ = 2, /**< Resume when the connection can be read. */
   SHARKSSL_OSSL_DISPATCH_WANT_WRITE = 3 /**< Resume when the connection can be written. */
} SharkSslOsslDispatchResult;

/** Perform one step of the TLS/application exchange under the shared mutex.
 * @param[in,out] ssl The helper owns this SSL object. Use it for TLS calls
 * here. Do not free it, replace its BIOs or keep extra references to the
 * SSL or BIO objects.
 * @param[in,out] userData Borrowed application state from new, or NULL.
 * @return PENDING to continue without waiting for socket readiness, WANT_READ
 * or WANT_WRITE after SSL_get_error requests that direction, DONE on completion,
 * or FAILED on error. Other values are treated as FAILED.
 * @details Runs on the dispatcher or timer task, always under their common mutex.
 * Call SSL_get_error immediately after a failed TLS call. Keep write buffers
 * and lengths unchanged across retries. Do not block, release the mutex,
 * reenter the helper or free it here. Return DONE or FAILED to end the
 * exchange. The completed callback can then free the helper. A long
 * callback delays every connection that shares these services.
 */
typedef SharkSslOsslDispatchResult (*SharkSslOsslDispatchCallback)(SSL* ssl, void* userData);

/** Receive the final result once, when the exchange ends.
    @param[in,out] connection The helper has already disabled its events and
    timer. It retains the SSL, BIO and socket resources until you free it.
    You can do that here.
    @param[in] result DONE, FAILED or TIMEOUT. The helper never passes a
    pending, read or write action here.
    @param[in,out] userData Borrowed application state from new, or NULL.
 * @details Runs under the common mutex on the dispatcher or timer task.
 * While you hold the mutex, clear any shared application pointer before you
 * free the helper. If you keep the helper, free it later. The helper
 * schedules no more work.
 * Keep this callback short and keep the mutex held. Do not destroy the shared
 * services or perform blocking setup here. Not called when connect returns 0
 * or when free cancels active work.
 * No step or completion callback follows this notification for the same helper.
 */
typedef void (*SharkSslOsslDispatchDone)(SharkSslOsslDispatcher* connection,
   SharkSslOsslDispatchResult result, void* userData);

#ifdef __cplusplus
extern "C" {
#endif

/** Create a helper using existing application dispatcher and timer services.
 * @param[in,out] dispatcher Required initialized SoDisp with a non-NULL mutex.
 * Borrowed: the application runs it and keeps it alive until helpers are freed.
 * The helper never runs/stops/destroys it or changes its exit flag.
 * @param[in,out] timer Required initialized, running BaTimer using exactly the
 * same mutex as dispatcher. Borrowed; keep it alive until helpers are freed.
 * Its tick interval must be 1 through 2147483647 milliseconds. Each active
 * helper registers one callback at this interval; it creates no timer manager.
 * @param[in,out] ssl Required fresh, exclusively owned SSL pointer with no BIOs
 * and no TLS I/O yet. Configure trust, verification and the expected name first.
 * Ownership transfers only on a non-NULL return. Do not retain extra SSL/BIO
 * references; after transfer access SSL only through the step callback.
 * @param[in] step Required callback that drives the TLS/application exchange.
 * @param[in] completed Required function notified once of completion/failure/timeout.
 * @param[in,out] userData Optional borrowed application state; NULL is passed
 * through unchanged. Keep it alive until the helper and any callback finish.
 * @return Owned helper, or NULL for invalid arguments, an unsupported SoDisp
 * port, or allocation failure. On failure the caller still owns ssl.
 * @details Requires TLS and DISPATCHER components, a SoDisp port with stream
 * I/O and write readiness, and BaTimer. Initialize networking, entropy and time
 * first. Operations acquire the shared mutex if needed and preserve existing
 * ownership. The application protects helper lifetime and shared state with
 * this mutex; a lock cannot make a freed pointer valid. No scheduling starts
 * until connect succeeds. Existing platform fatal handling is application-owned.
 */
SharkSslOsslDispatcher* SharkSslOsslDispatcher_new(
   struct SoDisp* dispatcher, struct BaTimer* timer, SSL* ssl,
   SharkSslOsslDispatchCallback step, SharkSslOsslDispatchDone completed, void* userData);

/** Connect TCP, attach the BIO and schedule automatic TLS progress and timeouts.
 * @param[in,out] connection Required helper returned by new; connect is one-shot.
 * @param[in] host Required nonempty, NUL-terminated host name or IPv4 address.
 * Borrowed only for this call. Does not set SNI or the expected TLS name.
 * @param[in] port TCP port as uint16_t, in the range 1 through 65535.
 * @param[in] connectTimeoutMs TCP connect wait in milliseconds, 1 through
 * 2147483647. Applies to each address attempt; DNS has the port's own timeout.
 * @param[in] exchangeTimeoutMs Total TLS/application budget in milliseconds,
 * 1 through 2147483647, starting after successful TCP/BIO setup. Timer ticks,
 * scheduling and callback duration determine deadline notification latency.
 * @param[out] transportError Optional int output. Set to the SoDisp connection
 * or nonblocking-setup error on failure there, otherwise zero (including BIO
 * or timer-registration allocation failure; inspect the error queue for those).
 * @return 1 when started, 0 on invalid input or TCP/BIO/timer setup failure.
 * A failed call does not notify completed. Free after a failed valid attempt;
 * create a fresh helper to reconnect. A valid attempt is consumed even on failure.
 * @details DNS/TCP setup is synchronous and may release the mutex temporarily.
 * Call from an application task, outside dispatcher/timer callbacks; do not
 * overlap this helper's setup with free. A caller-held mutex alone does not
 * prevent cancellation during DNS/TCP setup, since setup can release it.
 * Enable external cancellation only after connect returns. Completion may still
 * free the helper before return, since its transport setup is already finished.
 * Publish state before calling: once scheduled, callbacks can run on another
 * task even before this function returns. The helper never calls them inline.
 * After success, SoDisp
 * handles readiness and BaTimer continues buffered work and checks silent-peer
 * deadlines. The first readiness event or timer tick starts TLS. No service or
 * poll calls are required.
 */
int SharkSslOsslDispatcher_connect(SharkSslOsslDispatcher* connection,
   const char* host, uint16_t port, uint32_t connectTimeoutMs,
   uint32_t exchangeTimeoutMs, int* transportError);

/** Cancel scheduling and release this connection's resources.
 * @param[in,out] connection Helper to destroy, or NULL for no action. The
 * pointer is invalid on return. Allowed from completed, but not from step.
 * @details Lock the common mutex before reading and clearing a shared owner
 * pointer, then call free while still holding it. The internal lock does not
 * protect a pointer fetched before the lock. Do not overlap free with connect
 * setup. Cancels its timer registration, frees SSL/BIOs and closes/unregisters
 * its socket under the common mutex. Leaves the shared services and other
 * connections intact. Cancellation does not invoke completed or SSL_shutdown;
 * perform an orderly TLS close in step when needed. Safe before connect,
 * after failed setup, or after completion. Free all helpers before destroying
 * the timer manager, dispatcher or mutex.
 */
void SharkSslOsslDispatcher_free(SharkSslOsslDispatcher* connection);

#ifdef __cplusplus
}
#endif
/** @} */
#endif
#endif
