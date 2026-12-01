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
 *   $Id: SharkSslOsslTlsExample.c 7050 2026-12-01 19:13:16Z wini $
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

/* [tls-example] */
/*
 * Run a Transport Layer Security (TLS) client and server in one process.
 * Memory BIOs, input/output queues for encrypted bytes, replace the network.
 * Supply the server certificate, matching private key, trusted certificate
 * authority (CA) certificate and expected server name on the command line.
 * Firmware can call SharkSslOsslTlsExample_run with configured contexts;
 * define SHARKSSL_OSSL_EXAMPLE_NO_MAIN when compiling this source for it.
 *
 * What you learn: configure identity and trust, verify the server's name,
 * drive both sides of a handshake, retry incomplete operations, exchange
 * messages and close TLS cleanly. Each SSL object owns its attached BIOs.
 * The bounded loops demonstrate the call sequence; they are not a network
 * event loop or a timeout policy.
 */
/* OpenSSL compatibility guide for SharkSSL
 * https://realtimelogic.com/ba/doc/en/C/shark/SharkSslOpenSsl.html
 */
#include "SharkSslOsslExample.h"
#include <openssl/ssl.h>
#include <stdio.h>
#include <string.h>

/* Give one peer separate input and output queues for encrypted TLS bytes.
   Return 1 after transferring both BIOs to SSL, or 0 on allocation failure.
   The queues form this transport path:
   client -> client output BIO -> transfer() -> server input BIO -> server
   server -> server output BIO -> transfer() -> client input BIO -> client
   The SSL calls encrypt/decrypt; transfer() only moves bytes as a network
   would. Keeping these jobs separate lets TLS use different transports. */
static int attachBuffers(SSL* ssl)
{
   /* Separate queues prevent a peer from reading its own outgoing data. */
   BIO* input = BIO_new(BIO_s_mem());
   BIO* output = BIO_new(BIO_s_mem());
   if (!input || !output)
   {
      /* Ownership has not been transferred yet, so clean up any allocation
         that succeeded before returning a setup failure. */
      BIO_free(input);
      BIO_free(output);
      return 0;
   }
   /* The set0 calls transfer our BIO references to SSL. Do not free them
      here: SSL still needs the buffers and will release them in SSL_free. */
   SSL_set0_rbio(ssl, input);
   SSL_set0_wbio(ssl, output);
   return 1;
}

/* Move all queued encrypted output from sender to receiver without decrypting
   it. Return 1 when everything is forwarded, or 0 if any bytes cannot be moved.
   Both SSL objects and their BIOs remain owned by the caller. */
static int transfer(SSL* sender, SSL* receiver)
{
   /* These getters borrow the BIOs owned by SSL; this helper must not free
      them. The 512-byte chunk is just a transport buffer, not a TLS record
      size. TLS can assemble a record from several such transfers. */
   unsigned char buffer[512];
   BIO* output = SSL_get_wbio(sender);
   BIO* input = SSL_get_rbio(receiver);
   while (BIO_ctrl_pending(output))
   {
      size_t received = 0, written = 0;
      /* Forward exactly the bytes read, including a short final chunk.
         Require the memory BIO to accept all of them so no encrypted data
         is silently lost. A socket transport must retain any unsent bytes. */
      if (!BIO_read_ex(output, buffer, sizeof(buffer), &received) || !received ||
          !BIO_write_ex(input, buffer, received, &written) || written != received)
      {
         return 0;
      }
   }
   return 1;
}

/* Classify the immediately preceding SSL result. Return 1 only when the
   operation can continue after more input or output space becomes available;
   a zero return means the caller must stop instead of retrying blindly. */
static int retry(SSL* ssl, int result)
{
   /* Read the result immediately: another SSL operation can replace this
      connection's error state. WANT_READ/WANT_WRITE mean TLS needs more
      input or room for output; move bytes, then retry the same operation. */
   int error = SSL_get_error(ssl, result);
   return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

/* Advance both peers and shuttle their encrypted output until the handshake
   finishes. Return 1 when both succeed, or 0 on an error or step-limit expiry.
   The client performs the certificate and name checks configured in main. */
static int handshake(SSL* client, SSL* server)
{
   int clientDone = 0, serverDone = 0;
   unsigned int step;
   /* A handshake needs responses from both peers. Alternate calls and move
      their output so neither waits forever for bytes held by the other.
      The step limit bounds this demonstration; it is not a network timeout. */
   for (step = 0; step < 1000; ++step)
   {
      int result;
      if (!clientDone)
      {
         result = SSL_connect(client);
         clientDone = result == 1;
         if (!clientDone && !retry(client, result))
         {
            return 0;
         }
      }
      if (!transfer(client, server))
      {
         return 0;
      }
      if (!serverDone)
      {
         result = SSL_accept(server);
         serverDone = result == 1;
         if (!serverDone && !retry(server, result))
         {
            return 0;
         }
      }
      if (!transfer(server, client))
      {
         return 0;
      }
      if (clientDone && serverDone)
      {
         return 1;
      }
   }
   return 0;
}

/* Send one known-length message and collect it at the other peer, allowing
   for retries and partial reads. Return 1 only if every received byte matches;
   return 0 for an oversized message, I/O failure or step-limit expiry. */
static int exchange(SSL* sender, SSL* receiver, const char* message)
{
   /* TLS carries a byte stream, not application message boundaries. This
      demonstration knows the message length; a real protocol must define
      its own framing, such as a length field or a delimiter. */
   unsigned char buffer[64];
   size_t size = strlen(message), received = 0;
   int sent = 0;
   unsigned int step;
   if (size > sizeof(buffer))
   {
      return 0;
   }
   for (step = 0; step < 1000; ++step)
   {
      size_t count = 0;
      int result;
      if (!sent)
      {
         /* A retry continues this write, not a new message. Keep the same
            buffer and length until success so TLS can finish pending output. */
         result = SSL_write_ex(sender, message, size, &count);
         if (result)
         {
            if (count != size)
            {
               return 0;
            }
            sent = 1;
         }
         else if (!retry(sender, result))
         {
            return 0;
         }
      }
      if (!transfer(sender, receiver))
      {
         return 0;
      }
      result = SSL_read_ex(receiver, buffer + received, size - received, &count);
      if (result)
      {
         /* A successful read may contain only part of the message. Accumulate
            bytes before comparing, rather than assuming one write is one read. */
         received += count;
      }
      else if (!retry(receiver, result))
      {
         return 0;
      }
      /* Reading application data can also generate TLS control traffic.
         Move it back even though this application message travels one way. */
      if (!transfer(receiver, sender))
      {
         return 0;
      }
      if (sent && received == size)
      {
         return memcmp(buffer, message, size) == 0;
      }
   }
   return 0;
}

/* Exchange both TLS close notifications before releasing the peers.
   Return 1 when both sides finish, or 0 on an error or step-limit expiry. */
static int shutdownPair(SSL* client, SSL* server)
{
   /* close_notify is TLS's authenticated end-of-data alert. Exchanging it
      lets each peer distinguish an orderly close from a lost connection.
      SSL_shutdown returns 0 after sending our alert and 1 when the peer's
      alert has arrived too. Only negative results need SSL_get_error. */
   int clientDone = 0, serverDone = 0;
   unsigned int step;
   for (step = 0; step < 1000; ++step)
   {
      int result;
      if (!clientDone)
      {
         result = SSL_shutdown(client);
         if (result < 0 && !retry(client, result))
         {
            return 0;
         }
         clientDone = result == 1;
      }
      if (!transfer(client, server))
      {
         return 0;
      }
      if (!serverDone)
      {
         result = SSL_shutdown(server);
         if (result < 0 && !retry(server, result))
         {
            return 0;
         }
         serverDone = result == 1;
      }
      if (!transfer(server, client))
      {
         return 0;
      }
      if (clientDone && serverDone)
      {
         return 1;
      }
   }
   return 0;
}

/* Run a verified client/server exchange with caller-configured contexts.
   Borrow both contexts and hostname for this call; own and release only the
   two SSL objects. Return 0 on success or 1 on failure. This entry point lets
   firmware reuse the exchange without command-line or filesystem support. */
int SharkSslOsslTlsExample_run(SSL_CTX* clientCtx, SSL_CTX* serverCtx,
                            const char* hostname)
{
   SSL* client = NULL;
   SSL* server = NULL;
   int result = 1;
   const char* operation = "TLS setup";
   /* Each SSL object tracks one peer's handshake, keys and pending data.
      Server Name Indication (SNI) tells the server which name we want.
      SSL_set1_host checks that its certificate actually covers that name;
      SNI alone would not reject a trusted certificate for the wrong server. */
   client = SSL_new(clientCtx);
   server = SSL_new(serverCtx);
   if (!client || !server || !SSL_set1_host(client, hostname) ||
       !SSL_set_tlsext_host_name(client, hostname) ||
       !attachBuffers(client) || !attachBuffers(server))
   {
      goto done;
   }
   operation = "TLS handshake";
   if (!handshake(client, server))
   {
      goto done;
   }
   operation = "TLS data exchange";
   /* Verification is part of the handshake because the caller enabled it.
      Send application messages only after that handshake has succeeded. */
   if (!exchange(client, server, "Hello from the client") ||
       !exchange(server, client, "Hello from the server"))
   {
      goto done;
   }
   printf("%s %s: exchanged both messages\n", SSL_get_version(client), SSL_get_cipher_name(client));
   operation = "TLS shutdown";
   if (!shutdownPair(client, server))
   {
      goto done;
   }
   puts("TLS example completed");
   result = 0;
done:
   if (result)
   {
      SharkSslOsslExample_error(operation);
   }
   /* SSL_free releases each connection's keys, BIOs and context reference.
      The caller still owns the contexts and may reuse them after this call. */
   SSL_free(server);
   SSL_free(client);
   return result;
}

#ifndef SHARKSSL_OSSL_EXAMPLE_NO_MAIN
/* Load the command-line identity and trust files, initialize the platform,
   then run the verified handshake, message exchange and orderly shutdown.
   Return 0 on success, 1 on setup/TLS failure or 2 for invalid arguments. */
int main(int argc, char** argv)
{
   /* NULL initialization lets one cleanup path handle partial setup too. */
   SSL_CTX* clientCtx = NULL;
   SSL_CTX* serverCtx = NULL;
   int result = 1, version = 0;
   const char* operation = "TLS setup";
   if (argc != 5 && argc != 6)
   {
      fprintf(stderr, "Usage: %s server.pem key.pem ca.pem hostname [1.2|1.3]\n", argv[0]);
      return 2;
   }
   if (argc == 6)
   {
      version = strcmp(argv[5], "1.2") == 0 ? TLS1_2_VERSION :
         strcmp(argv[5], "1.3") == 0 ? TLS1_3_VERSION : 0;
      if (!version)
      {
         fputs("Select TLS 1.2 or 1.3\n", stderr);
         return 2;
      }
   }
   /* TLS needs unpredictable secrets and a clock for certificate dates.
      The application initializes both here; allocating an SSL context
      cannot supply platform entropy or set the device's time. */
   if (!SharkSslOsslExample_startup())
   {
      return SharkSslOsslExample_error("Application startup");
   }
   /* SSL_CTX holds shared settings; SSL_new copies settings for a connection.
      Finish identity and trust setup first so each peer gets the intended
      configuration when its SSL object is created. */
   clientCtx = SSL_CTX_new(TLS_client_method());
   serverCtx = SSL_CTX_new(TLS_server_method());
   /* The server presents its certificate chain and proves possession of
      the matching private key. Check that match now to catch setup mistakes.
      The client loads its own trusted CA file: a chain sent by a server is
      not trusted merely because the server supplied it. */
   if (!clientCtx || !serverCtx ||
       !SSL_CTX_use_certificate_chain_file(serverCtx, argv[1]) ||
       !SSL_CTX_use_PrivateKey_file(serverCtx, argv[2], SSL_FILETYPE_PEM) ||
       !SSL_CTX_check_private_key(serverCtx) || !SSL_CTX_load_verify_file(clientCtx, argv[3]))
   {
      goto done;
   }
   /* Loading a CA file alone does not enable verification. SSL_VERIFY_PEER
      requires the client to accept the server's chain and dates before
      exchanging application data. The expected name is checked below too. */
   SSL_CTX_set_verify(clientCtx, SSL_VERIFY_PEER, NULL);
   /* Setting both bounds to the same version makes the optional argument
      select exactly TLS 1.2 or 1.3 on both sides. Otherwise keep the defaults. */
   if (version && (!SSL_CTX_set_min_proto_version(clientCtx, version) ||
       !SSL_CTX_set_max_proto_version(clientCtx, version) ||
       !SSL_CTX_set_min_proto_version(serverCtx, version) ||
       !SSL_CTX_set_max_proto_version(serverCtx, version)))
   {
      goto done;
   }
   result = SharkSslOsslTlsExample_run(clientCtx, serverCtx, argv[4]);
   goto cleanup;
done:
   SharkSslOsslExample_error(operation);
cleanup:
   SSL_CTX_free(serverCtx);
   SSL_CTX_free(clientCtx);
   return result;
}
#endif
/* [tls-example] */
