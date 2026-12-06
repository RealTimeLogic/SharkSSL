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
 *   $Id: SharkSslOsslSocket.c 7111 2026-12-06 22:04:33Z wini $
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
 *   Hosted socket attachment.
 */

#include <SharkSslOsslConfig.h>
#if SHARKSSL_OSSL_HAS_TLS && SHARKSSL_OSSL_ENABLE_SOCKET
#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#endif
#include "../src/SharkSslOsslTls.h"

typedef struct
{
   int fd;
   int eof;
   U16 payloadLeft;
   U8 headerUsed;
   U8 header[5];
} SharkSslOsslSocket;

static int
socketRetry(void)
{
   #ifdef _WIN32
   int error = WSAGetLastError();
   return error == WSAEWOULDBLOCK || error == WSAEINTR;
   #else
   return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
   #endif
}

static int
socketRead(BIO* bio, char* data, int size)
{
   SharkSslOsslSocket* socket = (SharkSslOsslSocket*)BIO_get_data(bio);
   int count;
   BIO_clear_retry_flags(bio);
   if (!size || socket->eof)
   {
      return 0;
   }
   count = (int)recv(socket->fd, data, size, 0);
   if (count < 0 && socketRetry())
   {
      BIO_set_retry_read(bio);
   }
   else if (count == 0)
   {
      socket->eof = 1;
   }
   return count;
}

static int
socketWrite(BIO* bio, const char* data, int size)
{
   SharkSslOsslSocket* socket = (SharkSslOsslSocket*)BIO_get_data(bio);
   int count;
   BIO_clear_retry_flags(bio);
   #ifdef MSG_NOSIGNAL
   count = (int)send(socket->fd, data, size, MSG_NOSIGNAL);
   #else
   count = (int)send(socket->fd, data, size, 0);
   #endif
   if (count < 0 && socketRetry())
   {
      BIO_set_retry_write(bio);
   }
   return count;
}

static void
socketReleaseFd(BIO* bio, SharkSslOsslSocket* socket)
{
   if (socket->fd >= 0 && BIO_get_init(bio) && BIO_get_shutdown(bio) == BIO_CLOSE)
   {
      #ifdef _WIN32
      closesocket(socket->fd);
      #else
      close(socket->fd);
      #endif
   }
}

static long
socketCtrl(BIO* bio, int command, long value, void* ptr)
{
   SharkSslOsslSocket* socket = (SharkSslOsslSocket*)BIO_get_data(bio);
   switch (command)
   {
      case BIO_C_SET_NBIO:
      {
         if (!BIO_get_init(bio))
            return 0;
#ifdef _WIN32
         u_long on = value != 0;
         return ioctlsocket(socket->fd, FIONBIO, &on) == 0;
#else
         int flags = fcntl(socket->fd, F_GETFL);
         return flags >= 0 && fcntl(socket->fd, F_SETFL,
                                     value ? flags | O_NONBLOCK : flags & ~O_NONBLOCK) == 0;
#endif
      }
      case BIO_C_GET_FD:
         if (!BIO_get_init(bio))
         {
            return -1;
         }
         if (ptr)
         {
            *(int*)ptr = socket->fd;
         }
         return socket->fd;
      case BIO_C_SET_FD:
         if (!ptr || *(int*)ptr < 0 || (value != BIO_CLOSE && value != BIO_NOCLOSE))
         {
            return 0;
         }
         socketReleaseFd(bio, socket);
         BIO_clear_retry_flags(bio);
         memset(socket, 0, sizeof(*socket));
         socket->fd = *(int*)ptr;
         BIO_set_shutdown(bio, (int)value);
         BIO_set_init(bio, 1);
         return 1;
      case BIO_CTRL_EOF:
         return socket->eof;
      case BIO_CTRL_FLUSH:
         return 1;
      case BIO_CTRL_GET_CLOSE:
         return BIO_get_shutdown(bio);
      case BIO_CTRL_SET_CLOSE:
         if (value != BIO_CLOSE && value != BIO_NOCLOSE)
         {
            return 0;
         }
         BIO_set_shutdown(bio, (int)value);
         return 1;
      default:
         return 0;
   }
}

static int
socketCreate(BIO* bio)
{
   SharkSslOsslSocket* socket = (SharkSslOsslSocket*)SHARKSSL_OSSL_MALLOC(sizeof(*socket));
   if (!socket)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_BIO, ERR_R_MALLOC_FAILURE);
   }
   memset(socket, 0, sizeof(*socket));
   socket->fd = -1;
   BIO_set_data(bio, socket);
   return 1;
}

static int
socketDestroy(BIO* bio)
{
   SharkSslOsslSocket* socket = (SharkSslOsslSocket*)BIO_get_data(bio);
   if (socket)
   {
      socketReleaseFd(bio, socket);
      SHARKSSL_OSSL_FREE(socket);
   }
   return 1;
}

static const BIO_METHOD socketMethod = {
   BIO_TYPE_SOCKET, "socket", 0, NULL, NULL, socketCtrl, socketCreate, socketDestroy,
   NULL, socketRead, socketWrite
};

static size_t
recordBytesLeft(const SharkSslOsslSocket* socket)
{
   return socket->payloadLeft ? socket->payloadLeft : sizeof(socket->header) - socket->headerUsed;
}

/* During the handshake, read the available peer flight as before. On Winsock
   leaving its tail unread can reset TCP when a caller closes immediately
   after a certificate rejection, losing the fatal alert. Track framing even
   here because the last handshake read can end partway into another record.
   Once established, leave the next record on the socket so it wakes a caller
   waiting in select/poll after the current plaintext has been consumed. */
int
SharkSslOsslTls_readInput(SSL* ssl, U8* data, size_t size, size_t* received)
{
   BIO* bio = ssl->rbio;
   SharkSslOsslSocket* socket;
   size_t left, part;
   if (!bio || bio->method != &socketMethod)
   {
      return BIO_read_ex(bio, data, size, received);
   }
   socket = (SharkSslOsslSocket*)BIO_get_data(bio);
   part = recordBytesLeft(socket);
   if (ssl->ready && size > part
#if SHARKSSL_OSSL_ENABLE_COMPAT11
       && !ssl->readAhead
#endif
      )
   {
      size = part;
   }
   if (!BIO_read_ex(bio, data, size, received))
   {
      return 0;
   }
   left = *received;
   while (left)
   {
      if (part > left)
      {
         part = left;
      }
      if (socket->payloadLeft)
      {
         socket->payloadLeft -= (U16)part;
      }
      else
      {
         memcpy(socket->header + socket->headerUsed, data, part);
         socket->headerUsed += (U8)part;
         if (socket->headerUsed == sizeof(socket->header))
         {
            /* Only the length bounds recv. SharkSSL validates the record. */
            socket->payloadLeft = (U16)((socket->header[3] << 8) | socket->header[4]);
            socket->headerUsed = 0;
         }
      }
      left -= part;
      data += part;
      part = recordBytesLeft(socket);
   }
   return 1;
}

const BIO_METHOD*
BIO_s_socket(void)
{
   return &socketMethod;
}

BIO*
BIO_new_socket(int fd, int closeFlag)
{
   BIO* bio = BIO_new(&socketMethod);
   if (bio && BIO_set_fd(bio, fd, closeFlag) != 1)
   {
      BIO_free(bio);
      ERR_raise(ERR_LIB_BIO, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
      return NULL;
   }
   return bio;
}

int
SSL_get_rfd(const SSL* ssl)
{
   BIO* bio = SSL_get_rbio(ssl);
   return bio && (BIO_method_type(bio) & BIO_TYPE_DESCRIPTOR) ? (int)BIO_get_fd(bio, NULL) : -1;
}

int
SSL_get_wfd(const SSL* ssl)
{
   BIO* bio = SSL_get_wbio(ssl);
   return bio && (BIO_method_type(bio) & BIO_TYPE_DESCRIPTOR) ? (int)BIO_get_fd(bio, NULL) : -1;
}

int
SSL_set_fd(SSL* ssl, int fd)
{
   BIO* bio;
   if (!ssl || ssl->started || fd < 0)
   {
      return SHARKSSL_OSSL_FAIL(ERR_LIB_SSL, SHARKSSL_OSSL_R_INVALID_ARGUMENT);
   }
   bio = BIO_new_socket(fd, BIO_NOCLOSE);
   if (!bio)
   {
      return 0;
   }
   /* Commit both directions together only after the new BIO is usable. */
   SSL_set_bio(ssl, bio, bio);
   return 1;
}
#else
typedef int SharkSslOsslSocketDisabled;
#endif
