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
 *   $Id: WsClientLib.h 7195 2026-12-15 01:44:42Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2014 - 2026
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

#ifndef _WsClientLib_h
#define _WsClientLib_h


#include "selib.h"

#ifdef _DOXYGEN
/* For documentation purposes */
#define WSC_DUAL
#endif

/** @addtogroup WsClientLib
@{
*/

/** @defgroup WebSocketOpcodes WebSocket Opcodes
    @ingroup WsClientLib

    \brief WebSocket Opcodes

    RFC 6455 defines a four-bit opcode (page 29). These constants include
    the FIN bit (FIN=1). To keep the client small, it supports only
    unfragmented messages.
@{
*/

/** Text */
#define WSOP_Text   0x81
/** Binary */
#define WSOP_Binary 0x82
/** RFC6455 5.5 -  Control Frame - Close */
#define WSOP_Close  0x88
/** RFC6455 5.5 -  Control Frame - Ping */
#define WSOP_Ping   0x89
/** RFC6455 5.5 - Control Frame - Pong */
#define WSOP_Pong   0x8A

/** @} */ /* end group WebSocketOpcodes */ 

/** TLS peer certificate or reference name was not fully authenticated. */
#define WSC_TLS_AUTH_FAILED -105



/** WebSocket client state. Start with <tt>WscState wss={0};</tt> and set
    the fields that wscProtocolHandshake requires for your transport.
*/
typedef struct
{
#ifdef WSC_DUAL
   /** Receive buffer for a connection without TLS. */
   U8* recBuf;
   /** Send buffer for a connection without TLS. */
   U8* sendBuf;
   /** Capacity of recBuf in bytes. */
   int recBufLen;
   /** Capacity of sendBuf in bytes. */
   int sendBufLen;
#endif
   /** Required TLS connection in secure mode. */
   SharkSslCon* scon;
   /** Socket for this connection. Required in both modes. */
   SOCKET* sock;
   /** The WebSocket frame length */
   int frameLen;
   /** Bytes read so far. The frame ends when bytesRead equals frameLen. */
   int bytesRead;

   /* Begin private */
   U8* overflowPtr; /* Set if: consumed more data from stream than frame len */ 
   int overflowLen; /* overflowPtr len is used internally in wsRawRead */
   int frameHeaderIx; /* Cursor used when reading frameHeader from socket */
   U8 frameHeader[4]; /*[0] FIN+opcode, [1] Payload len, [2-3] Ext payload len*/
   /* End private */

   /** Set when the read function returns due to a timeout. */
   U8 isTimeout;
} WscState;


#ifdef __cplusplus
extern "C" {
#endif


/** Open a WebSocket connection. The client sends an HTTP upgrade request
    and checks the response for status 101, the Upgrade and Connection
    tokens and the expected accept value. The client implements only the
    HTTP features it needs for this exchange. If a server responds in an
    unusual way, see the parser comments in WsClientLib.c.

    Initialize the RNG even if you use a plain socket. Each handshake needs
    a fresh 16-byte nonce, and each outgoing frame needs its own masking
    key. An RNG failure stops the request or frame. Enable
    SHARKSSL_USE_SHA1=1 to verify the server's accept value.

    For TLS, configure a trusted CA list before the handshake. To check
    certificate dates, enable SHARKSSL_CHECK_DATE and supply a trusted
    clock. The standalone client supports unfragmented messages up to 65535
    bytes and does not validate UTF-8.

  \param wss Zero-initialize the state and set #WscState::sock. For TLS,
  also set #WscState::scon. For a plain socket, supply #WscState::recBuf,
  #WscState::sendBuf, #WscState::recBufLen and #WscState::sendBufLen.
  \param tmo Timeout in milliseconds, or #INFINITE_TMO.
  \param host Server host name.
  \param path URL path of the server's WebSocket service.
  \param origin Origin URL, or NULL if the server does not require one.
  Servers normally require Origin only for browser requests. See
  http://tools.ietf.org/html/rfc6455#section-10.2.
  \return A positive value on success (full TLS trust, or 1 without TLS).
  Zero or a negative value indicates an incomplete handshake or a failure to
  authenticate the TLS peer (#WSC_TLS_AUTH_FAILED).
 */
int wscProtocolHandshake(WscState* wss,U32 tmo, const char* host,
                         const char* path,const char* origin);


/** Send a binary WebSocket frame to the server. RFC 6455, section 5.6
    defines both UTF-8 text and binary frames. This function always sets the
    binary opcode.
*/
int wscSendBin(WscState* wss, U8* buf, int len);

/** Send a WebSocket control frame, such as #WSOP_Ping. The client also uses
    this function internally. See RFC 6455, section 5.5.
 */
int wscSendCtrl(WscState* wss, U8 opCode, const U8* buf,int len);

/** Sends a WebSocket close control frame to the server and closes the
    connection.
    \param wss Required connected WebSocket client state with its socket/send buffer initialized.
    \param statusCode WebSocket close status to encode when nonnegative; negative values represent a local failure.
 */
int wscClose(WscState* wss, int statusCode);


/** Wait for a WebSocket frame from the server. If the call returns zero,
    check WscState#isTimeout to distinguish a timeout from an empty frame.

    If the frame exceeds the receive buffer size, you can read it in parts.
    WscState#frameLen gives the frame length and WscState#bytesRead counts
    the bytes read so far. When the counts match, you have the whole frame.

    \param wss is the WebSocket state.

    \param buf Receives a pointer to the payload in the SharkSSL receive
    buffer.
    \param timeout Timeout in milliseconds, or #INFINITE_TMO.
    \return Payload length in bytes, zero for an empty frame or timeout, or
    a negative value on error.
    An incomplete control frame that reaches the read timeout closes with
    status 1001. Ordinary data frames may continue after a timeout.
*/
int wscRead(WscState* wss, U8 **buf, U32 timeout);

#ifdef __cplusplus
}
#endif

/** @} */ /* end group WsClientLib */ 

#endif
