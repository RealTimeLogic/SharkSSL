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
 *   $Id: SharkSslOsslDispatcherExample.c 7075 2026-12-03 03:26:20Z wini $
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

/* [dispatcher-example] */
/*
 * Fetch one or more HTTPS responses with Transport Layer Security (TLS),
 * using a shared SoDisp socket dispatcher and BaTimer timer manager.
 * Each client verifies the server certificate and name before sending HTTP.
 *
 * What you learn: separate TLS/protocol steps from readiness and deadline
 * handling, reuse application-owned services, and release a connection from
 * its completion callback while other clients continue. The helper borrows
 * the dispatcher and timer; the application owns their startup and shutdown.
 *
 * https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSslDispatcher.html
 */
#include "SharkSslOsslExample.h"
#include <SharkSslOsslDispatcher.h>
#include <TargConfig.h>
#include <BaErrorCodes.h>
#include <SoDisp.h>
#include <BaTimer.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <fcntl.h>
#include <io.h>
#endif

typedef enum { Handshake, WriteRequest, ReadResponse, Shutdown } Stage;

typedef struct Clients Clients;

typedef struct
{
   Clients* owner;
   Stage stage;
   char request[512];
   size_t length;
   size_t sent;
   size_t received;
   unsigned int index;
   SharkSslOsslDispatcher* helper;
} Client;

struct Clients
{
   SoDisp* dispatcher;
   unsigned int remaining;
   int failed;
};

/* Report an unrecoverable platform failure and terminate this command-line
   program. BAS ports require this application hook; ordinary connection/TLS
   errors instead reach the example's normal failure and cleanup paths. */
static void fatal(BaFatalErrorCodes code, unsigned int detail, const char* file, int line)
{
   fprintf(stderr, "Dispatcher error %d/%u at %s:%d\n", (int)code, detail, file, line);
   exit(1);
}
UserDefinedErrHandler barracudaUserDefinedErrHandler = fatal;

/* Advance this client's handshake, HTTP exchange or TLS close by one operation.
   Return a readiness action, PENDING for runnable work, or a terminal result.
   The dispatcher or timer invokes us with the common mutex held: keep it held,
   do bounded work and leave freeing the helper to completed. */
static SharkSslOsslDispatchResult step(SSL* tls, void* userData)
{
   Client* client = (Client*)userData;
   char data[4096];
   size_t count;
   int result, error;
   switch (client->stage)
   {
      case Handshake:
         result = SSL_connect(tls);
         if (result == 1)
         {
            fprintf(stderr, "Client %u: verified %s connection\n", client->index + 1, SSL_get_version(tls));
            client->stage = WriteRequest;
            return SHARKSSL_OSSL_DISPATCH_PENDING;
         }
         break;

      case WriteRequest:
         /* A retry must keep the same bytes and length. Advance sent only
            after success, so pending encrypted output is not replaced. */
         result = SSL_write_ex(tls, client->request + client->sent,
                               client->length - client->sent, &count);
         if (result == 1)
         {
            client->sent += count;
            if (client->sent == client->length)
            {
               client->stage = ReadResponse;
            }
            return SHARKSSL_OSSL_DISPATCH_PENDING;
         }
         break;

      case ReadResponse:
         result = SSL_read_ex(tls, data, sizeof(data), &count);
         if (result == 1)
         {
            /* Print only the first response so concurrent clients do not mix
               their output. This command-line demo assumes a responsive output
               stream; queue output to an application worker if it can block.
               All clients consume and count the full response. */
            client->received += count;
            if (client->index == 0 && fwrite(data, 1, count, stdout) != count)
            {
               perror("Writing response");
               return SHARKSSL_OSSL_DISPATCH_FAILED;
            }
            /* Continue without waiting: TLS may already hold more bytes,
               even if the socket produces no new readiness notification. */
            return SHARKSSL_OSSL_DISPATCH_PENDING;
         }
         break;

      case Shutdown:
         result = SSL_shutdown(tls);
         if (result == 1)
         {
            return SHARKSSL_OSSL_DISPATCH_DONE;
         }
         if (result == 0)
         {
            /* Our close_notify was sent; continue to receive the peer's. */
            return SHARKSSL_OSSL_DISPATCH_PENDING;
         }
         break;

      default:
         return SHARKSSL_OSSL_DISPATCH_FAILED;
   }

   /* Read the error immediately. The helper maps these directions to the
      selected SoDisp port's notifications and invokes us when ready. */
   error = SSL_get_error(tls, result);
   if (error == SSL_ERROR_WANT_READ)
   {
      return SHARKSSL_OSSL_DISPATCH_WANT_READ;
   }
   if (error == SSL_ERROR_WANT_WRITE)
   {
      return SHARKSSL_OSSL_DISPATCH_WANT_WRITE;
   }
   if (client->stage == ReadResponse && error == SSL_ERROR_ZERO_RETURN)
   {
      client->stage = Shutdown;
      return SHARKSSL_OSSL_DISPATCH_PENDING;
   }
   SharkSslOsslExample_error("TLS connection");
   return SHARKSSL_OSSL_DISPATCH_FAILED;
}

/* Record the terminal result, clear the owner slot and free this connection.
   Its events and timer registration are already disabled, and the common
   mutex is held, so other clients can continue safely. Stop the application's
   dispatcher only after the last client finishes. */
static void completed(SharkSslOsslDispatcher* helper,
   SharkSslOsslDispatchResult result, void* data)
{
   Client* client = (Client*)data;
   Clients* clients = client->owner;
   const char* outcome = result == SHARKSSL_OSSL_DISPATCH_DONE ? "complete" :
                         result == SHARKSSL_OSSL_DISPATCH_TIMEOUT ? "timed out" : "failed";
   fprintf(stderr, "Client %u: %s, received %lu bytes\n",
           client->index + 1, outcome, (unsigned long)client->received);
   if (result != SHARKSSL_OSSL_DISPATCH_DONE)
   {
      clients->failed = 1;
   }
   /* Completion owns the common mutex. Clear the application slot before
      freeing, so another task cannot retrieve a stale helper pointer. */
   client->helper = NULL;
   SharkSslOsslDispatcher_free(helper);
   --clients->remaining;
   if (clients->remaining == 0)
   {
      /* Only the application decides when its shared dispatcher should stop. */
      SoDisp_setExit(clients->dispatcher);
   }
}

/* Create one shared dispatcher/timer pair and start count verified HTTPS
   clients, then run the dispatcher until they finish. host and caFile are
   borrowed strings; count is 1 through 16. Free all helpers before destroying
   the shared services. Return 0 only when every client succeeds, otherwise 1. */
static int fetch(const char* host, uint16_t port, const char* caFile, unsigned int count)
{
   Client storage[16] = {0};
   Clients clients = {0};
   ThreadMutex mutex;
   SoDisp dispatcher;
   BaTimer timer;
   SSL_CTX* ctx = NULL;
   SSL* tls = NULL;
   unsigned int i;
   int length, transportError, remaining, result = 1;

   /* These are application-wide services. An existing BAS application passes
      its existing dispatcher and BaTimer to each helper. Both use one mutex. */
   ThreadMutex_constructor(&mutex);
   SoDisp_constructor(&dispatcher, &mutex);
   BaTimer_constructor(&timer, &mutex, 32768, 10, ThreadPrioNormal, NULL);
   clients.dispatcher = &dispatcher;
   clients.remaining = count;
   ctx = SSL_CTX_new(TLS_client_method());
   if (!ctx || !SSL_CTX_load_verify_file(ctx, caFile))
   {
      SharkSslOsslExample_error("Loading trusted CA");
      goto cleanup;
   }
   /* Loading a CA is not enough: enable verification and check each expected
      name. SNI tells the server which certificate we are requesting. */
   SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
   for (i = 0; i < count; ++i)
   {
      Client* client = &storage[i];
      client->index = i;
      client->owner = &clients;
      /* HTTP/1.0 with Connection: close ends the response when TLS closes. */
      length = snprintf(client->request, sizeof(client->request),
                        "GET / HTTP/1.0\r\nHost: %s:%u\r\nConnection: close\r\n\r\n",
                        host, (unsigned)port);
      if (length < 0 || (size_t)length >= sizeof(client->request))
      {
         goto cleanup;
      }
      client->length = (size_t)length;
      tls = SSL_new(ctx);
      if (!tls || !SSL_set1_host(tls, host) || !SSL_set_tlsext_host_name(tls, host))
      {
         SharkSslOsslExample_error("Setting expected server name");
         goto cleanup;
      }
      client->helper = SharkSslOsslDispatcher_new(&dispatcher, &timer, tls, step, completed, client);
      if (!client->helper)
      {
         SharkSslOsslExample_error("Creating TLS connection helper");
         goto cleanup;
      }
      tls = NULL; /* Each helper owns its SSL; the context is shared. */
      /* All callback state is ready: completion can run on the timer task
         before connect returns. Cancellation must wait for setup to return. */
      if (!SharkSslOsslDispatcher_connect(client->helper, host, port, 5000, 30000, &transportError))
      {
         fprintf(stderr, "Connection setup for client %u failed (%d)\n", i + 1, transportError);
         SharkSslOsslExample_error("Connecting TLS transport");
         goto cleanup;
      }
   }
   /* Each helper schedules its own work on the shared timer. The application
      only runs its dispatcher and reacts to completion; there is no poll loop
      over TLS clients and no application timer callback to maintain. */
   for (;;)
   {
      ThreadMutex_set(&mutex);
      remaining = clients.remaining != 0;
      ThreadMutex_release(&mutex);
      if (!remaining)
      {
         break;
      }
      /* Call without the mutex held: SoDisp owns it while invoking callbacks.
         The finite idle wait also handles completion just before run begins. */
      SoDisp_run(&dispatcher, 100);
   }
   result = clients.failed ? 1 : 0;

cleanup:
   /* Cancel every helper while its borrowed timer is still alive. Holding
      the common mutex also protects the pointers updated by completion. */
   ThreadMutex_set(&mutex);
   for (i = 0; i < count; ++i)
   {
      SharkSslOsslDispatcher* helper = storage[i].helper;
      storage[i].helper = NULL;
      SharkSslOsslDispatcher_free(helper);
   }
   ThreadMutex_release(&mutex);
   BaTimer_destructor(&timer);
   SSL_free(tls); /* Non-NULL only if ownership never reached a helper. */
   SSL_CTX_free(ctx);
   SoDisp_destructor(&dispatcher);
   ThreadMutex_destructor(&mutex);
   return result;
}

/* Validate the host, port, trusted-CA file and optional client count, then
   initialize platform services and run fetch. Return 0 on success, 1 on
   startup/exchange failure or 2 for invalid arguments. */
int main(int argc, char** argv)
{
   char* end;
   long port, count = 1;
   int result;
#ifdef _WIN32
   WSADATA winsock;
#endif
   if ((argc != 4 && argc != 5) || !argv[1][0] ||
       strspn(argv[1], "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-.") != strlen(argv[1]))
   {
      fprintf(stderr, "Usage: %s hostname port ca.pem [connections: 1-16]\n", argv[0]);
      return 2;
   }
   port = strtol(argv[2], &end, 10);
   if (*end || port < 1 || port > 65535)
   {
      fprintf(stderr, "Port must be in the range 1 to 65535\n");
      return 2;
   }
   if (argc == 5)
   {
      count = strtol(argv[4], &end, 10);
      if (*end || count < 1 || count > 16)
      {
         fprintf(stderr, "Connections must be in the range 1 to 16\n");
         return 2;
      }
   }
   if (!SharkSslOsslExample_startup())
   {
      fprintf(stderr, "Cannot initialize TLS entropy\n");
      return 1;
   }
#ifdef _WIN32
   /* Platform startup stays in the application. Binary stdout preserves
      HTTP headers and bodies exactly when the response is redirected. */
   if (_setmode(_fileno(stdout), _O_BINARY) == -1 || WSAStartup(MAKEWORD(2, 2), &winsock))
   {
      return 1;
   }
#endif
   result = fetch(argv[1], (uint16_t)port, argv[3], (unsigned int)count);
#ifdef _WIN32
   WSACleanup();
#endif
   return result;
}
/* [dispatcher-example] */
