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
 *   $Id: selib.h 7195 2026-12-15 01:44:42Z wini $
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
/** On BSD-compatible stacks, SOCKET defaults to int. A platform can define
    a pointer-sized SOCKET before this default. For other TCP/IP stacks,
    define NO_BSD_SOCK and supply your own SOCKET type. See selib.h.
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

/** Enable or disable tracing in builds with XPRINTF.
 */ 
#if XPRINTF
void se_disableTrace(int disable);
#else
#define se_disableTrace(disable)
#endif


/** Print the selected cipher suite.
 */
#if XPRINTF && SHARKSSL_ENABLE_INFO_API
void printCiphersuite(U16 cipherSuite);
#else
#define printCiphersuite(notused)
#endif


/**
   Run the initial TLS handshake to negotiate cipher settings and establish
   shared keys. By default, SharkSslCon_trusted checks the chain, the
   expected name (including supported Subject Alternative Names) and, if
   configured, the dates. The optional BASIC_TRUST_CHECK example checks only
   the subject common name and the CA result. It skips SAN and date checks.

   Compare a positive result with the trust level your application requires
   before you accept the peer.

   \param s the SharkSslCon object.
   \param sock the SOCKET object.
   \param timeout in milliseconds. The timeout can be set to #INFINITE_TMO.
   \param commonName Expected server name. A NULL value skips the name
   check.

   \return

   - A negative value on error (the negated #SharkSslCon_RetVal).
   - Zero on timeout.
   - A positive #SharkSslConTrust value after the handshake.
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
 * Send the complete close_notify alert. If the transport writes only part
 * of the alert, the socket closes. On success, the socket stays open. Close
 * it with se_close and release the TLS connection separately.
 * \return Zero on success or a negative value on TLS or socket error.
 */
int seSec_close(SharkSslCon *s, SOCKET *sock);

/** Read and decrypt data from the socket. The call blocks until data
    arrives or the timeout expires. SharkSSL owns the returned buffer.
    Consume the data before the next SharkSSL call.

    \param s the SharkSslCon object.
    \param sock the SOCKET object.
    \param buf Receives a pointer to the decrypted application data. The
    caller handles any WebSocket framing.
    \param timeout Timeout in milliseconds, or #INFINITE_TMO.
    \return Number of bytes available in buf, zero on timeout or a negative
    value on error.
 */

int seSec_read(SharkSslCon *s,SOCKET* sock,U8 **buf,U32 timeout);

/** This selib provides seSec_readDeadline. */
#define SE_HAS_READ_DEADLINE 1

/** Read as in seSec_read, consulting a deadline before each socket receive.
    \param s Required live TLS connection.
    \param sock Required connected socket.
    \param buf Required output for borrowed plaintext, as in seSec_read.
    \param remaining U32 (*)(void *); required callback returning the next
    receive timeout in milliseconds, or zero to stop without another receive.
    \param ctx Optional caller context borrowed during this call.
    \return Plaintext length, zero on timeout, or a negative error.
 */
int seSec_readDeadline(SharkSslCon *s, SOCKET* sock, U8 **buf,
                       U32 (*remaining)(void*), void* ctx);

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
    \param sock Required connected, caller-owned socket object.
    \param buf Borrowed input, required when len is nonzero.
    \param len Nonnegative byte count. Zero is a no-op.
    \return len after complete sending, or -1 on invalid arguments or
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
   buf: storage for 4 bytes, unchanged on error
   status: int pointer: out value is negative on error and 4 (len) on success
*/
#ifndef se_getSockName
#ifdef SharkSSLPosix
typedef socklen_t SeSockLen;
#else
typedef int SeSockLen;
#endif
#define se_getSockName(sock, buf, status) do {                      \
   struct sockaddr_in in;                                          \
   SeSockLen size = sizeof(in);                                    \
   *(status) = getsockname(*(sock), (struct sockaddr *)&in, &size); \
   if(*(status) == 0)                                               \
   {                                                                \
      memcpy((buf), &in.sin_addr.s_addr, 4);                        \
      *(status) = 4;                                                \
   }                                                                \
} while(0)
#endif

#if XPRINTF == 1
/** With XPRINTF set to 1, xprintf expands to _xprintf.
    \param data Standard printf arguments in parentheses. Use two pairs of
    parentheses around the arguments to xprintf.
*/
#define xprintf(data) _xprintf data
/** The examples and xprintf require this function when XPRINTF is 1.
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
