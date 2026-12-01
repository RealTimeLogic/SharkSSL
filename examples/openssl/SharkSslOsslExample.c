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
 *   $Id: SharkSslOsslExample.c 7050 2026-12-01 19:13:16Z wini $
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

//! [example-helpers]
/*
 * Shared diagnostics for the OpenSSL compatibility examples. This file has
 * no main function; link it with the example program you want to run.
 *
 * What you learn: report the failing operation, drain its thread's error
 * queue, and display binary results without treating them as C strings.
 */

#include "SharkSslOsslExample.h"
#include <openssl/err.h>
#include <stdio.h>

/* Print a borrowed operation name and consume this thread's error queue.
   Return 1 so an example can use the result as its failure exit status. */
int SharkSslOsslExample_error(const char* operation)
{
   unsigned long code;
   char text[256];
   /* Name the failed step even if the adapter queued no error, for example
      when the example detects an unexpected length or message content. */
   fprintf(stderr, "%s failed\n", operation);
   /* One operation can leave several diagnostic entries. Reading until
      zero reports all of them and removes them from this thread's queue,
      so they are not mistaken for errors from a later operation. */
   while ((code = ERR_get_error()) != 0)
   {
      ERR_error_string_n(code, text, sizeof(text));
      fprintf(stderr, "  %s\n", text);
   }
   /* The examples can return this value from main as a failure exit status. */
   return 1;
}

/* Print a borrowed label and exactly size bytes as hexadecimal, followed by
   a newline. Use this for public results or demonstration data, never real
   secret keys. The caller retains ownership of name and data. */
void SharkSslOsslExample_hex(const char* name, const unsigned char* data, size_t size)
{
   size_t i;
   printf("%s=", name);
   /* Hashes and keys contain arbitrary bytes, including zero. Hex output
      shows every byte without treating the result as a terminated string.
      Call this only for public results or demonstration key material. */
   for (i = 0; i < size; ++i)
   {
      printf("%02x", (unsigned int)data[i]);
   }
   putchar('\n');
}
//! [example-helpers]
