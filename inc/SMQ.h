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
 *   $Id: SMQ.h 7051 2026-12-01 21:43:08Z wini $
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

/*
 *   This file is part of SharkMQ:
 *   https://realtimelogic.com/products/sharkssl/SharkMQ/
 */

#ifndef __SharkMQ_h
#define __SharkMQ_h

#define SMQ_SEC

#include "selib.h"

#ifdef ENABLE_PROXY
#define ENABLE_HTTPS_PROXY
#define ENABLE_SOCKS_PROXY
#endif

#if defined(ENABLE_HTTPS_PROXY) || defined(ENABLE_SOCKS_PROXY)
#ifndef ENABLE_PROXY
#define ENABLE_PROXY
#endif
#include "proxy.h"
#endif


/** @addtogroup SMQLib
@{
*/

/** \defgroup SharkMQErrorCodes Error codes returned by function SharkMQ_getMessage
\ingroup SharkMQ
\anchor SharkMQErrorCodes Errors returned by #SharkMQ_getMessage when the [SharkMQ](@ref SMQLib) client receives messages from an [SMQ](https://realtimelogic.com/products/simplemq/) broker.
@{
*/

/** The receive buffer, TLS send buffer, or 16-bit SMQ frame capacity is
    insufficient for the requested operation.
 */
#define SMQE_BUF_OVERFLOW    -10000

/** Subscribe, Create, or Createsub denied.
 */
#define SMQE_ONACK_DENIED    -10000

/** The URL provided is invalid.
 */
#define SMQE_INVALID_URL     -10002 

/** Invalid SMQ protocol data or invalid argument lengths/pointer pairs.
 */
#define SMQE_PROTOCOL_ERROR  -10003 

/** Server sent a disconnect message
 */
#define SMQE_DISCONNECT      -10004


/** No PONG response to PING: timeout
 */
#define SMQE_PONGTIMEOUT     -10005

/** The TLS server certificate or reference name was not fully authenticated.
 */
#define SMQE_TLS_AUTH_FAILED -10006

/** @} */ /* end SharkMQErrorCodes */


/** \defgroup SharkMQRespCodes Response codes returned by function SharkMQ_getMessage
\ingroup SharkMQ
\anchor SharkMQRespCodes Response codes returned by function #SharkMQ_getMessage
@{
*/

/** Asynchronous #SharkMQ_subscribe response message received via
    #SharkMQ_getMessage.

    \li SharkMQ::ptid is set to the subscribed Topic ID.
    \li SharkMQ::status is set to zero (0) if the request was accepted and
    a negative value if the request was denied.
    \li the 'msg' out parameter in #SharkMQ_getMessage is set to the optional
    server's authentication response message if the request was
    denied.
 */
#define SMQ_SUBACK           -20000

/** Asynchronous #SharkMQ_create response message received via
    #SharkMQ_getMessage.

    \li SharkMQ::ptid is set to the created Topic ID.
    \li SharkMQ::status is set to zero (0) if the request was accepted and
    a negative value if the request was denied.
    \li the 'msg' out parameter in #SharkMQ_getMessage is set to the optional
    server's authentication response message if the request was
    denied.
 */
#define SMQ_CREATEACK        -20001

/** Asynchronous #SharkMQ_createsub response message received via
    #SharkMQ_getMessage.

    \li SharkMQ::ptid is set to the created Subtopic ID.
    \li SharkMQ::status is set to zero (0) if the request was accepted and
    a negative value if the request was denied.
 */
#define SMQ_CREATESUBACK     -20002

/** Change notification event (from observed tid). Observe events are
    initiated via #SharkMQ_observe.

    \li SharkMQ::ptid is set to the observed Topic ID.
    \li SharkMQ::status is set to the number of clients subscribed to the topic.
 */
#define SMQ_SUBCHANGE        -20003

 /** A receive operation timed out. For SharkMQ_connect, this means CONNACK
     is still pending; call connect again to continue waiting without resending.
  */
#define SMQ_TIMEOUT         -20004

/** @} */ /* end SharkMQRespCodes */


#define SMQSTR(str) str, (sizeof(str)-1)

/** [SharkMQ](@ref SMQLib) is the secure version of the [SMQ](https://realtimelogic.com/ba/doc/en/SMQ.html) client.
 *
 * It uses SharkSSL to encrypt the connection to the broker. Applications can
 * publish messages to topics, subscribe to topics, and send messages directly
 * to other clients through the broker.
 */
typedef struct SharkMQ
{
   SOCKET sock;
   SharkSslCon* scon;

   U8* sharkBuf; /* SharkSSL read buffer is set when we have data from Shark */
   U8* buf; /* buffer provided by user via constructor */

   U16 sharkBufLen; /* TLS frame len */
   U16 sharkBufIx; /* Current read index in sharkBuf */

   U16 bufLen; /* User buffer total len */
   U16 bufIx; /* Current read index in user buffer */


   /** Timeout in milliseconds to wait in functions waiting for server
       data
   */
   U32 timeout;
   S32 pingTmoCounter,pingTmo;
   U32 clientTid; /**< Client's unique topic ID */
   U32 tid;  /**< Topic: set when receiving MSG_PUBLISH from broker */
   U32 ptid; /**< Publisher's tid: Set when receiving MSG_PUBLISH from broker */
   U32 subtid; /**< Sub-tid: set when receiving MSG_PUBLISH from broker */
   int status; /**< Last known error code */
   U16 sendBufIx;
   U16 frameLen; /**< The SMQ frame size for the incomming data */
   /** Read frame data using SharkMQ_getMessage until: frameLen-bytesRead = 0 */
   U16 bytesRead;
#ifdef ENABLE_PROXY
   Proxy* proxy; /**< Optional borrowed settings; assign after construction and before init. NULL connects directly. Requires matching proxy flags in the library and caller. */
#endif

#ifdef __cplusplus

/** Create a secure SMQ client instance.
    \see SharkMQ_constructor
*/
   SharkMQ(U8* buf, U16 bufLen);


/** Initiate the SMQ server connection. 
    \see SharkMQ_init
*/
   int init(SharkSslCon* scon, const char* url, U32* rnd);

/** Connect/establish a persistent SMQ connection.
    \see SharkMQ_connect
*/
   int connect(const char* uid, int uidLen, const char* credentials,
               U8 credLen, const char* info, int infoLen,
               U16 maxTlsFrameSize);


/** Gracefully close the connection. 
    \see SharkMQ_disconnect
*/
   void disconnect();


/** Terminate an SMQ instance.
    \see SharkMQ_destructor
*/
   ~SharkMQ();


/** Create a topic an fetch the topic ID (tid).
    \see SharkMQ_create
*/
   int create(const char* topic);


/** Create a sub-topic and fetch the subtopic ID.
    \see SMQ:createsub
*/
   int createsub(const char* subtopic);


/** The response to SharkMQ_subscribe is asynchronous and returned as status
    #SMQ_SUBACK via #SharkMQ_getMessage.
    \see SharkMQ_subscribe
*/
   int subscribe(const char* topic);


/** Requests the broker to unsubscribe the server from a topic.
    \see SharkMQ_unsubscribe
*/
   int unsubscribe(U32 tid);


/** Publish messages to a topic and optionally to a sub-topic. Topic
    name must have previosly been been resolved by #SharkMQ_create and
    sub-topic should preferably have been created by #SharkMQ_createsub.
    \see SharkMQ_publish
*/
   int publish(const void* data, int len, U32 tid, U32 subtid);


/** Publish a message in chunks and request the broker to assemble the
    message before publishing to the subscriber(s).
    \see SharkMQ_wrtstr
*/
   int wrtstr(const char* str);

/** Publish a message in chunks and request the broker to assemble the
    message before publishing to the subscriber(s).
    \see SharkMQ_write
*/
   int write( const void* data, int len);

/** Flush the internal buffer and request the broker to assemble all
    stored fragments as one message.
    \see SharkMQ_pubflush
*/
   int pubflush(U32 tid, U32 subtid);


/** Request the broker to provide change notification events when the
    number of subscribers to a specific topic changes. Ephemeral topic
    IDs can also be observed.
    Receive notifications through SharkMQ_getMessage as SMQ_SUBCHANGE.
    \see SharkMQ_observe
*/
   int observe(U32 tid);


/** Stop receiving change notifications for a topic ID or ephemeral topic ID.
    \see SharkMQ_unobserve
*/
   int unobserve(U32 tid);


/** Wait for messages sent from the broker.
    \see SharkMQ_getMessage
*/
   int getMessage(U8** msg);


/** Returns the message size, which is SMQ::frameLen - 15.
    \see SharkMQ_getMsgSize
*/
   int getMsgSize();

#endif

} SharkMQ;

#ifdef __cplusplus
extern "C" {
#endif

/** \defgroup SMQLib_C C API
\ingroup SMQLib
\brief C functions for connecting to an [SMQ](https://realtimelogic.com/products/simplemq/) broker over TLS, subscribing to topics, and publishing messages.
@{
*/


/** Create a secure SMQ client instance.
    \param o Uninitialized data of size sizeof(SharkMQ).
    \param buf is used for internal management and must not be less
    than 127 bytes and not smaller than the largest control
    frame. Function SharkMQ_getMessage will return #SMQE_BUF_OVERFLOW if
    the buffer is not sufficiently large.
    \param bufLen buffer length.
 */
void SharkMQ_constructor(SharkMQ* o, U8* buf, U16 bufLen);

#define SharkMQ_setProxy(o, proxyMA) (o)->proxy=proxyMA

/** Bare metal configuration. This macro must be called immediately
    after calling the constructor on bare metal systems.
    \param o the #SharkMQ instance.
    \param ctx an #SeCtx instance.
 */
#define SharkMQ_setCtx(o, ctx) SOCKET_constructor(&(o)->sock, ctx)


/** Reserve the payload buffer for a zero-copy publish. This may send a
    TLS KeyUpdate before returning the buffer. Fill the payload and call
    #SharkMQ_publish with a NULL data argument before other connection I/O.
    \param o the connected #SharkMQ instance.
    \returns the payload pointer or NULL if the buffer cannot be prepared.
 */
U8* SharkMQ_getSendBufPtr(SharkMQ* o);

/** Zero copy API: Get max buffer length.
    Returns SharkSslCon_getEncBufSize - 15.
    Use with #SharkMQ_getSendBufPtr.
    \param o the #SharkMQ instance.
    \returns SMQ send buffer size
 */
#define SharkMQ_getSendBufSize(o) (SharkSslCon_getEncBufSize((o)->scon) - 15)


/** Initiate the SharkMQ server connection. The connection phase is
    divided into two steps: (1) initiating and (2) connecting via
    SharkMQ_connect.
    \param o the SharkMQ instance.
    \param scon SharkSslCon instance created by calling #SharkSsl_createCon.
    \param url is a URL using the HTTPS scheme and this URL
    must be to a server resource that initiates an SMQ connection.
    \param rnd (out param) a random number created by the server. This
    number can be used for securing hash based password encryption.
    \return

   - The return value is #SharkSslConTrust for any return value
     greater than zero.
   - A negative return value is one of:  an error code from #se_connect, or
    a [SMQ error code](\ref SharkMQErrorCodes).

    A return value greater than zero means that the TLS server certificate
    and reference name are trusted according to the SharkSSL configuration.
    Configure the SharkSsl object with a trusted CA list before calling this
    function. Enable SHARKSSL_CHECK_DATE with a trusted clock to validate
    certificate dates.

    On success, SharkMQ::buf is set to the IP address of the client as
    seen by the broker.
 */
int SharkMQ_init(SharkMQ* o, SharkSslCon* scon, const char* url, U32* rnd);

/** Connect/establish a persistent SMQ connection. The connection
    phase is divided into two steps: (1) initiating via SharkMQ_init and (2)
    connecting.
    \param o the SharkMQ instance.
    \param uid a universally unique client identifier (uid) must be
    unique across all clients connecting to the same broker
    instance. The uid is preferably a stringified version of the
    client's Ethernet MAC address.
    \param uidLen the uid length, from 1 to 255 bytes.
    \param credentials provide credentials if required by the broker instance;
    required when credLen is nonzero.
    \param credLen credentials length.
    \param info a string that provides information to optional server
    code interacting with the broker. This string is also passed into
    the optional broker's authentication callback function.
    \param infoLen nonnegative length of info; use zero when info is NULL.
    The complete CONNECT frame (8+uidLen+credLen+infoLen bytes) must fit
    the TLS send buffer.
    \param maxTlsFrameSize Request server limits TLS frame size to
     this size. SMQ messages sent by server larger than this size is
     split up into smaller chunks.  The value zero means don't care.
    \returns 0 only after acceptance. Returns SMQ_TIMEOUT while awaiting
    CONNACK; call again to continue waiting without resending CONNECT, using
    a bounded retry policy. Otherwise
    returns an error code from the TCP/IP stack,
    [SimpleMQ error code](\ref SharkMQErrorCodes), or one of the
    following error codes from the broker:

    \li 0x01	Connection Refused: unacceptable protocol version
    \li 0x02	Connection Refused: server unavailable
    \li 0x03	Connection Refused: Incorrect credentials
    \li 0x04	Connection Refused: Client certificate required
    \li 0x05	Connection Refused: Client certificate not accepted
    \li 0x06	Connection Refused: Access denied

    The broker may optionally send a human readable string in addition
    to the above broker produced error codes. This string is avaiable
    via SharkMQ::buf. Handle SMQ_TIMEOUT explicitly. An incomplete transport write returns a
    negative error and closes the connection; do not retry plaintext on it.
 */
int SharkMQ_connect(SharkMQ* o, const char* uid, int uidLen,
                    const char* credentials, U8 credLen,
                    const char* info, int infoLen,
                    U16 maxTlsFrameSize);


/** Gracefully close the connection. You cannot publish any messages
    after calling this method.
    \param o the SharkMQ instance.
 */
void SharkMQ_disconnect(SharkMQ* o);


/** Terminate an SMQ instance.
    \param o the SharkMQ instance.
 */
void SharkMQ_destructor(SharkMQ* o);


/** Create a topic an fetch the topic ID (tid). The SharkMQ protocol is
    optimized and does not directly use a string when publishing, but a
    number. The server randomly a creates 32 bit number and
    persistently stores the topic name and number.

    The response to SharkMQ_create is asynchronous and returned as status
    #SMQ_CREATEACK via #SharkMQ_getMessage.

    \param o SharkMQ *; required initialized, connected instance. Serialize calls and retain its application-supplied buffers and TLS connection.
    \param topic const char *; required nonempty NUL-terminated name, borrowed for this call. Its bytes plus the 3-byte header must fit the TLS send buffer.
 */
int SharkMQ_create(SharkMQ* o, const char* topic);


/** Create a sub-topic and fetch the subtopic ID.

    The response to SharkMQ_createsub is asynchronous and returned as status
    #SMQ_CREATESUBACK via #SharkMQ_getMessage.

    \param o SharkMQ *; required initialized, connected instance. Serialize calls and retain its application-supplied buffers and TLS connection.
    \param subtopic const char *; required nonempty NUL-terminated name, borrowed for this call. Its bytes plus the 3-byte header must fit the TLS send buffer.
 */
int SharkMQ_createsub(SharkMQ* o, const char* subtopic);


/** Subscribe to topic.

    The response to SharkMQ_subscribe is asynchronous and returned as status
    #SMQ_SUBACK via #SharkMQ_getMessage.

    \param o SharkMQ *; required initialized, connected instance. Serialize calls and retain its application-supplied buffers and TLS connection.
    \param topic const char *; required nonempty NUL-terminated name, borrowed for this call. Its bytes plus the 3-byte header must fit the TLS send buffer.
 */
int SharkMQ_subscribe(SharkMQ* o, const char* topic);


/** Requests the broker to unsubscribe the client from a topic.
    \param o SharkMQ *; required initialized, connected instance. Serialize calls and retain its application-supplied buffers and TLS connection.
    \param tid U32; broker topic ID to unsubscribe.
 */
int SharkMQ_unsubscribe(SharkMQ* o, U32 tid);


/** Publish messages to a topic and optionally to a sub-topic. Topic
    name must have previosly been been resolved by #SharkMQ_create and
    sub-topic should preferably have been created by #SharkMQ_createsub.
    \param o SharkMQ *; required initialized, connected instance. Serialize calls and retain its application-supplied buffers and TLS connection.
    \param data const void *; payload borrowed for the call, or NULL for a prepared zero-copy send buffer.
    \param len int; payload length from 0 to 65520 bytes. A NULL data pointer requires len to fit SharkMQ_getSendBufSize.
    \param tid U32; destination topic ID obtained from the broker.
    \param subtid U32; subtopic ID, or zero when unused.
 */
int SharkMQ_publish(SharkMQ* o, const void* data, int len, U32 tid, U32 subtid);


/** Publish a message in chunks and request the broker to assemble the
    message before publishing to the subscriber(s). This method uses
    the internal SharkSSL send buffer and sends the message as a chunk
    when the internal buffer is full, thus sending the message as an
    incomplete message to the broker. The message is assembled by the
    broker when you flush the remaining bytes in the buffer by calling
    #SharkMQ_pubflush.

    Finish this message before calling another send operation such as
    SharkMQ_publish, SharkMQ_create, or SharkMQ_subscribe.

    \param o SharkMQ *; required initialized, connected instance. Serialize calls and retain its application-supplied buffers and TLS connection.
    \param str const char *; required NUL-terminated fragment, borrowed for the call. The terminator is not sent.
 */
int SharkMQ_wrtstr(SharkMQ* o, const char* str);

/** Publish a message in chunks and request the broker to assemble the
    message before publishing to the subscriber(s). This method uses
    the internal SharkSSL send buffer and sends the message as a chunk
    when the internal buffer is full, thus sending the message as an
    incomplete message to the broker. The message is assembled by the
    broker when you flush the remaining bytes in the buffer by calling
    #SharkMQ_pubflush.


    \param o SharkMQ *; required initialized, connected instance. Serialize calls and retain its application-supplied buffers and TLS connection.
    \param data const void *; fragment bytes borrowed for this call; required when len is nonzero.
    \param len int; nonnegative fragment length in bytes.
 */
int SharkMQ_write(SharkMQ* o,  const void* data, int len);

/** Flush the internal buffer and request the broker to assemble all
    stored fragments as one message. This message is then published to
    topic 'tid', and sub-topic 'subtid'.

    \param o SharkMQ *; required initialized, connected instance. Serialize calls and retain its application-supplied buffers and TLS connection.
    \param tid U32; destination topic ID obtained from the broker.
    \param subtid U32; subtopic ID, or zero when unused.

    Example:
    \code
    SharkMQ_wrtstr(smq, "Hello");
    SharkMQ_wrtstr(smq, " ");
    SharkMQ_wrtstr(smq, "World");
    SharkMQ_pubflush(smq,tid,subtid);
    \endcode

 */
int SharkMQ_pubflush(SharkMQ* o, U32 tid, U32 subtid);


/** Request the broker to provide change notification events when the
    number of subscribers to a specific topic changes. Ephemeral topic
    IDs can also be observed. The number of connected subscribers for
    an ephemeral ID can only be one, which means the client is
    connected. Receiving a change notification for an ephemeral ID
    means the client has disconnected and that you no longer will get
    any change notifications for the observed topic ID.

    Change notification events are received as #SMQ_SUBCHANGE via
    #SharkMQ_getMessage.

    Read the subscriber count from the SMQ_SUBCHANGE result as described
    by SharkMQ_getMessage. Observing a topic does not subscribe to its data.

    \param o SharkMQ *; required initialized, connected instance. Serialize calls and retain its application-supplied buffers and TLS connection.
    \param tid U32; broker topic ID to observe.
 */
int SharkMQ_observe(SharkMQ* o, U32 tid);


/** Stop receiving change notifications for a topic ID or ephemeral topic ID.
    \param o SharkMQ *; required initialized, connected instance. Serialize calls and retain its application-supplied buffers and TLS connection.
    \param tid U32; broker topic ID to unobserve.
 */
int SharkMQ_unobserve(SharkMQ* o, U32 tid);


/** Wait for messages sent from the broker.
    \param o the SharkMQ instance.
    \param msg a pointer to the response data (out param)
    \returns
    \li a negative value signals an
    [error code](\ref SharkMQErrorCodes) or an
    [asynchronous response code](\ref SharkMQRespCodes).
    \li zero signals a timeout while continuing a control frame or payload,
    or an empty PUBLISH payload. SMQ_TIMEOUT signals a timeout while waiting
    for a frame header. Check frameLen and bytesRead for message completion.
    \li a value greater than zero signals the reception of a full
    message or a message fragment. See receiving large frames for details.

    <b>Receiving large frames:</b><br>
    The SMQ protocol is frame based, but the function can return
    a fragment before the complete SMQ frame is received if the
    frame sent by the peer is larger than the provided buffer. The
    frame length is returned in SharkMQ::frameLen and the data consumed
    thus far is returned in SharkMQ::bytesRead. The complete frame is
    consumed when frameLen == bytesRead.

    <b>Note:</b> the default timeout value is set to one minute. You
    can set the timeout value by setting SharkMQ::timeout to the
    number of milliseconds you want to wait for incoming messages
    before the timeout triggers. Note: Setting a long timeout may
    interfere with the built in PING timer.

    \returns
      \li < 0: An error or a control message such as #SMQ_SUBACK
      \li >= 0: An SMQ message with this length

 */
int SharkMQ_getMessage(SharkMQ* o, U8** msg);


/** Returns the message size, which is SharkMQ::frameLen - 15.
    \param o the SharkMQ instance.
 */
#define SharkMQ_getMsgSize(o) ((o)->frameLen-15)

/** @} */ /* end group SMQLib_C */ 

#ifdef __cplusplus
}

inline SharkMQ::SharkMQ(U8* buf, U16 bufLen) {
   SharkMQ_constructor(this,buf, bufLen);
}

inline int SharkMQ::init(SharkSslCon* scon, const char* url, U32* rnd) {
   return SharkMQ_init(this, scon, url, rnd);
}

inline int SharkMQ::connect(const char* uid, int uidLen,
                            const char* credentials,
                            U8 credLen, const char* info, int infoLen,
                            U16 maxTlsFrameSize) {
   return SharkMQ_connect(
      this,uid,uidLen,credentials,credLen,info,infoLen,maxTlsFrameSize);
}

inline void SharkMQ::disconnect() {
   return SharkMQ_disconnect(this);
}

inline SharkMQ::~SharkMQ() {
   SharkMQ_destructor(this);
}

inline int SharkMQ::create(const char* topic) {
   return SharkMQ_create(this, topic);
}

inline int SharkMQ::createsub(const char* subtopic) {
   return SharkMQ_createsub(this, subtopic);
}

inline int SharkMQ::subscribe(const char* topic) {
   return SharkMQ_subscribe(this, topic);
}

inline int SharkMQ::unsubscribe(U32 tid) {
   return SharkMQ_unsubscribe(this, tid);
}

inline int SharkMQ::publish(const void* data, int len, U32 tid, U32 subtid) {
   return SharkMQ_publish(this, data, len, tid, subtid);
}

inline int SharkMQ::wrtstr(const char* str) {
   return SharkMQ_wrtstr(this, str);
}

inline int SharkMQ::write( const void* data, int len) {
   return SharkMQ_write(this, data, len);
}

inline int SharkMQ::pubflush(U32 tid, U32 subtid) {
   return SharkMQ_pubflush(this, tid, subtid);
}

inline int SharkMQ::observe(U32 tid) {
   return SharkMQ_observe(this, tid);
}

inline int SharkMQ::unobserve(U32 tid) {
   return SharkMQ_unobserve(this, tid);
}

inline int SharkMQ::getMessage(U8** msg) {
   return SharkMQ_getMessage(this, msg);
}

inline int SharkMQ::getMsgSize() {
   return SharkMQ_getMsgSize(this);
}

#endif



/** @} */ /* end group SMQLib */

#endif
