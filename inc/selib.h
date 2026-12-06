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
 *   $Id: selib.h 7051 2026-12-01 21:43:08Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2013 - 2026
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

#ifndef _selib_h
#define _selib_h

#include <SharkSSL.h>
#include <SharkSslEx.h>

/* secure version of selib */
#define MS_SEC


/** @addtogroup SharkExamples

@{
 */


/** @defgroup selib SharkSSL Socket Example Lib
    @ingroup SharkExamples

The [SharkSSL socket example library (selib)](@ref shark_example_rtos_ports) connects SharkSSL's TLS engine
to TCP/IP sockets. Every [application protocol example library](@ref SharkSslProtocols)
uses it for network I/O. Start with [CertCheck.c](@ref example_certcheck) to
see a client connect, perform a TLS handshake and check a server certificate.

Include \ref selib.h and compile `examples/selib.c` with the socket port for
your platform. See [Build a protocol example](@ref shark_protocol_socket_port)
for the include path and port source selection.

![Socket Example Lib](@ref SharkSSL-selib.svg)

In addition, the file selib.c includes wrappers for standard BSD
socket calls at the end of the file. TCP/IP stacks not using the BSD
API must define NO_BSD_SOCK and implement the following functions in a
separate file: #se_bind, #se_accept, #se_connect, #se_close,
#se_sockValid, #se_send, and #se_recv.

@{
*/

/** Use INFINITE_TMO for standard blocking call. */
#define INFINITE_TMO (~((U32)0))

#include <selibplat.h>

#ifndef XPRINTF
#if HOST_PLATFORM
#define XPRINTF 1
#else
#define XPRINTF 0
#endif
#endif

#include <string.h>
#if XPRINTF
#include <stdarg.h>
#endif

#ifndef SE_CTX
#define SeCtx void
#endif

/** Infinite wait time option for socket read functions.
 */
#ifndef NO_BSD_SOCK
/** The SOCKET object/handle defaults to 'int' when using a BSD compatible
    TCP/IP stack. A platform may define a pointer-sized SOCKET before this
    default. Non BSD compatible TCP IP stacks must set the macro NO_BSD_SOCK
    and define the SOCKET object. See the header file selib.h for details.
*/
#ifndef SOCKET
#define SOCKET int
#endif
#endif

#ifndef INVALID_SOCKET
#define INVALID_SOCKET ((SOCKET)-1)
#endif

#ifndef SOCKET_constructor
#ifdef NO_BSD_SOCK
#define SOCKET_constructor(o, ctx) ((void)(ctx), memset((o), 0, sizeof(SOCKET)))
#else
#define SOCKET_constructor(o, ctx) ((void)(ctx), (*(o) = INVALID_SOCKET))
#endif
#endif


#ifdef __cplusplus
extern "C" {
#endif

/** Disable/enable the trace when XPRINTF is defined
 */ 
#if XPRINTF
void se_disableTrace(int disable);
#else
#define se_disableTrace(disable)
#endif


/** Print the selected ciphersuite 
 */
#if XPRINTF && SHARKSSL_ENABLE_INFO_API
void printCiphersuite(U16 cipherSuite);
#else
#define printCiphersuite(notused)
#endif


/**
   Performs the initial SSL handshaking using an asymmetric cipher in
   order to establish cipher settings and a shared key for the session.

   By default this calls SharkSslCon_trusted to report chain, expected-name,
   and configured date checks, including supported Subject Alternative Names.
   The optional BASIC_TRUST_CHECK example setting instead compares only the
   subject common name and CA result; it does not implement SAN/date checks.
   A positive handshake result is a SharkSslConTrust value, not automatic
   application approval of the peer. Apply the required trust policy.

   \param s the SharkSslCon object.
   \param sock the SOCKET object.
   \param timeout in milliseconds. The timeout can be set to #INFINITE_TMO.
   \param commonName is optional and is used for certificate domain
   name verification. NULL omits the expected-name check.

   \return

   - A negative value on error. The negative value is an inverted
     #SharkSslCon_RetVal value.
   - Zero on timeout.
   - The return value is #SharkSslConTrust for any return value
     greater than zero.
     */
   int seSec_handshake(
      SharkSslCon *s, SOCKET* sock, U32 timeout, const char* commonName);

#if (SHARKSSL_TLS_1_3 && SHARKSSL_ENABLE_KEY_UPDATE)
/**
 * Sends a TLS 1.3 KeyUpdate handshake message.
 *
 * \return Zero on success or a negative value if the connection is not using
 * TLS 1.3, output is pending, or a socket error occurs.
 */
int seSec_keyUpdate(SharkSslCon *s, SOCKET *sock, U8 requestUpdate);
#endif

/**
 * Sends the complete close_notify alert. On success the socket remains open;
 * close it with se_close and release the TLS connection separately.
 * An incomplete transport write closes the socket.
 * \return Zero on success or a negative value on TLS or socket error.
 */
int seSec_close(SharkSslCon *s, SOCKET *sock);

/** Read data from socket stream and decode the encrypted data. The
    buffer is managed by SharkSSL and the data returned is valid until
    the next SharkSSL call. This function blocks until data is
    available or until 'timeout' milliseconds.

    \param s the SharkSslCon object.
    \param sock the SOCKET object.
    \param buf is a pointer set to the SharkSSL receive buffer offset to
    the decrypted TLS application data. It does not parse WebSocket framing.
    \param timeout in milliseconds. The timeout can be set to #INFINITE_TMO.
    \return The function returns the number of bytes available in
    'buf' on success. The function returns 0 on timeout and a negative
    value on error.
 */

int seSec_read(SharkSslCon *s,SOCKET* sock,U8 **buf,U32 timeout);

/** Encrypts and sends plaintext to the connected peer.
    Returns maxLen only after sending all encoded records. Zero length is a
    no-op. Invalid lengths are rejected before encryption. A TLS error or
    incomplete transport write closes the socket and returns a negative value.
*/
int seSec_write(SharkSslCon *s, SOCKET* sock, U8* buf, int maxLen);

/** Obtain the empty TLS send buffer for a new zero-copy record. This may
    send and acknowledge a due TLS 1.3 AES-GCM KeyUpdate on the socket.
    Call before placing any plaintext in the buffer.
    \param s the connected TLS session.
    \param sock the connected transport socket.
    \return the send buffer, or NULL on failure. On failure the caller must
    stop using the session and close its transport.
 */
#if SHARKSSL_TLS_1_3 && SHARKSSL_ENABLE_KEY_UPDATE && SHARKSSL_ENABLE_AES_GCM
U8* seSec_prepareSendBuf(SharkSslCon *s, SOCKET *sock);
#else
#define seSec_prepareSendBuf(s, sock) SharkSslCon_getEncBufPtr(s)
#endif

/** Initializes a SOCKET object connected to a remote host/address at
 * a given port.
 \return  Zero on success.
   Error codes returned:
   \li \c -1 Cannot create socket: Fatal
   \li \c -2 Cannot resolve 'address'
   \li \c -3 Cannot connect
*/
int se_connect(SOCKET* sock, const char* address, U16 port);

/** Initializes a SOCKET object bound to a local port, ready to accept
    client connections.
 \return Zero on success.
   Error codes returned:
   \li \c -1 Cannot create socket: Fatal
   \li \c -2 Cannot listen: Fatal
   \li \c -3 Cannot bind: socket in use
 */
int se_bind(SOCKET* sock, U16 port);

/** Waits for remote connections on the server SOCKET object
   'listenSock', initialized by function se_bind, and initializes
   socket object 'outSock' to represent the new connection.

   \return
   \li \c 1 Success
   \li \c 0 timeout
   \li \c -1 error
*/
int se_accept(SOCKET** listenSock, U32 timeout, SOCKET** outSock);

/** Close a connected socket connection.
 */
void se_close(SOCKET* sock);

/** Tests whether the local socket handle is valid. This does not test peer liveness.
 */
int se_sockValid(SOCKET* sock);

/** Sends data to the connected peer.
 */
S32 se_send(SOCKET* sock, const void* buf, U32 len);

/** Sends all bytes on a blocking transport, continuing partial sends.
    \param sock SOCKET *; required connected, caller-owned socket object.
    \param buf const void *; borrowed input, required when len is nonzero.
    \param len int; nonnegative byte count. Zero is a no-op.
    \return int; len after complete sending, or -1 on invalid arguments or
    transport failure. Zero progress, a negative socket result, or an invalid
    send count closes the socket. Invalid arguments perform no I/O.
    This helper does not wait/retry a would-block error. Use it only with the
    blocking-send contract of the example socket ports.
 */
int se_sendAll(SOCKET* sock, const void* buf, int len);

/** Waits for data sent by peer.

    \param sock the SOCKET object.
    \param buf writable caller-owned receive buffer of at least len bytes.
    \param len is the 'buf' length.
    \param timeout in milliseconds. The timeout can be set to #INFINITE_TMO.
    \returns the length of the data read, zero on timeout, or a
    negative value on error.
 */
S32 se_recv(SOCKET* sock, void* buf, U32 len, U32 timeout);


/* Macro function designed for IPv4
   sock: a pointer to SOCKET
   buf: a buf large enough to hold 4 bytes
   status: int pointer: out value is negative on error and 4 (len) on success
*/
#ifndef se_getSockName
#define se_getSockName(sock, buf, status) do {                  \
   struct sockaddr_in in; int size=sizeof(struct sockaddr_in);      \
   *(status) = getsockname(*(sock), (struct sockaddr *)&in, &size); \
   memcpy((buf), &in.sin_addr.s_addr, 4);                           \
   if(*(status) == 0) *(status) = 4;                                \
} while(0)
#endif

#if XPRINTF == 1
/** The macro xprintf expands to function _xprintf if the code is
    compiled with XPRINTF set to 1.
    \param data is standard printf arguments enclosed in parenthesis;
    thus you must use double parenthesis when using macro xprintf.
*/
#define xprintf(data) _xprintf data
/** The example code and macro xprintf requires this function when the
    code is compiled with macro XPRINTF set to 1.
    \param fmt the format string.
    \param ... variable arguments.
*/
#ifndef _xprintf  /* to handle #define _xprintf printf */
void _xprintf(const char* fmt, ...);
#endif
#else
#ifndef xprintf
#define xprintf(data)
#endif
#endif

/** Main entry for all example programs */
void mainTask(SeCtx* ctx);

#ifdef __cplusplus
}
#endif


/** @} */ /* end group selib */
/** @} */ /* end group Examples */

#endif
