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
 *   $Id: SharkMQTT.h 7195 2026-12-15 01:44:42Z wini $
 *
 *   COPYRIGHT:  Real Time Logic LLC, 2015 - 2026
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
 *   This file is part of SharkMQTT:
 *   https://realtimelogic.com/products/sharkmqtt/
 */

#ifndef _SharkMQTT_h
#define _SharkMQTT_h

#include <selib.h>
#include <DoubleList.h>

#ifdef __cplusplus
extern "C" {
#endif


typedef enum
{
   MqttState_Invalid,
   MqttState_Pub,
   MqttState_PubRel,
   MqttState_PubRec,
   MqttState_SubOrUnsub
} MqttState;


/** MqttInFlightMsg.
 */
typedef struct
{
   DoubleLink super;
   U32 timeStamp;
   U16 packetId; /* [MQTT-2.3.1] Packet Identifier */
   U8 state; /* type MqttState */
} MqttInFlightMsg;



/** @addtogroup MQTTLib
@{
*/

/** \defgroup SharkMQTTErrorCodes Error codes returned by function SharkMQTT_getMessage
\ingroup SharkMQTT
\anchor SharkMQTTErrorCodes Error codes returned by function #SharkMQTT_getMessage
@{
*/

/** Error codes received from the TCP/IP stack are sent "as is". These
    error codes have a value greater than #SMQTTE_ERRORBASE.
 */
#define SMQTTE_SOCKET        -1

/** This code is not used. The code is the base for error codes returned by SharkMQ.
 */
#define SMQTTE_ERRORBASE        -10000

/** Similar to #SMQTT_TIMEOUT, but returned when a timeout was not expected.
 */
#define SMQTTE_TIMEOUT          -10001

/** The client sent a PING to the broker but did not receive a PONG response.
 */
#define SMQTTE_PONGTIMEOUT      -10002

/** Something's wrong.
 */
#define SMQTTE_PROTOCOL_ERROR   -10003

/** The SharkSSL output buffer is not sufficiently large for the operation
    you are attempting. Increase the buffer size.
 */
#define SMQTTE_OVERFLOW         -10005

/** Calling SharkMQ_connect when a connection is already established.
 */
#define SMQTTE_ALREADYCON       -10006

/** Broker refused the connection request. See #SharkMQTT_connackCode
    for details.
 */
#define SMQTTE_CONREFUSED       -10007

/** #SharkMQTT_connect refused to send credentials because the broker failed
    the trust check. With #SHARKSSL_CHECK_DATE=1, #seSec_handshake must
    return #SharkSslConTrust_CertCnDate. Otherwise, it must return
    #SharkSslConTrust_CertCn.
 */
#define SMQTTE_SERVERNOTTRUSTED -10008

/** A pending QoS operation could not be stored. */
#define SMQTTE_NOMEM            -10009


/** @} */ /* end SharkMQTTErrorCodes */


/** \defgroup SharkMQTTRespCodes Response codes returned by function SharkMQTT_getMessage
\ingroup SharkMQTT
\anchor SharkMQTTRespCodes Response codes returned by function #SharkMQTT_getMessage
@{
*/


/** #SharkMQTT_getMessage call timed out. The variable
    SharkMQTT::timeout controls the timout period.
 */
#define SMQTT_TIMEOUT -20000

/** Asynchronous #SharkMQTT_subscribe response message received via
    #SharkMQTT_getMessage.
 */
#define SMQTT_SUBACK -20001

/** Asynchronous #SharkMQTT_unsubscribe response message received via
    #SharkMQTT_getMessage.
 */
#define SMQTT_UNSUBACK -20002

/** @} */ /* end SharkMQTTRespCodes */


/** Optional Will message for SharkMQTT_connect.
 */
typedef struct
{
   const char* topic;  /*!< Will topic (utf-8). [MQTT-3.1.3.2] */
   const U8* message;  /*!< Will message (binary). [MQTT-3.1.3.3] */
   U16 msgLen;         /*!< Will message length */
   U8 qos;  /*!< Will QoS: 0, 1, or 2. [MQTT-3.1.2.6] */
   /** Whether the broker retains the Will message when it publishes it. See
       Will Retain [MQTT-3.1.2.7].
    */
   BaBool retain;
} MqttWillMsg;


/** Optional credentials used when calling function SharkMQTT_connect.
 */
typedef struct
{
   /** Optional User Name (utf-8). Set to NULL if not used. [MQTT-3.1.3.4] */
   const char* username;
   /** Optional Password (binary). Set to NULL if not
       used. [MQTT-3.1.3.5]. If username is set to NULL, the password
       MUST be set to NULL [MQTT-3.1.2-22].
   */
   const U8* password;
   /** You must provide a password length if 'password' is non NULL. */
   U16 pwdlen;
} MqttCredentials;


/** [SharkMQTT](https://realtimelogic.com/products/sharkmqtt/) is an embedded MQTT client for publishing and subscribing to messages over TLS.
    See the [client API](@ref MQTTLib) for connection and messaging functions.
 */
typedef struct
{
   SOCKET sock;

   DoubleList recQueue; /* type MqttInFlightMsg: for QOS > 0 */
   DoubleList sendQueue; /* type MqttInFlightMsg: for QOS > 0 */

   SharkSslCon* scon;

   /** Interval between MQTT PING messages in seconds. The default is 20
       minutes (1200 seconds). Set the interval before you call
       SharkMQTT_connect.
    */
   S32 pingTmo;

   S32 pongTmoCounter;
   U32 pingTickTime;

   U8* recPackHeader;    /* from constructor: buf */
   U16 recPackHeaderLen; /* from constructor: bufLen */
   
   U16 packetId; /* send packet ID counter */

   /** MQTT packet length
    */
   U32 packetLen; 

   /** Read packet data using #SharkMQTT_getMessage until:
       packetLen-bytesRead == 0.
       \sa SharkMQTT_msgConsumed
    */
   U32 bytesRead;

   /** MQTT message length
    */
   U32 msgLen;

   U8* overflowPtr; /* Set if: consumed more data from stream than frame len */ 
   int overflowLen; /* overflowPtr len is used internally in wsRawRead */
   int messageHeaderIx; /* Cursor used when reading recPackHeader from socket */
   int packetHeaderLen; /* Fixed header length while collecting packet fields */
   U8 packetFieldsPending; /* Header fields retained across receive timeouts */

   /** Timeout in milliseconds to wait in functions waiting for server
       data
   */
   U32 timeout;

   U16 recPacketId; /* For received packets with QOS 1 or 2 */
   U8  recQOS; /* For received packets with QOS 1 or 2 */
} SharkMQTT;


/** Create a SharkMQTT client instance.
    \param o Uninitialized data of size sizeof(SharkMQTT).
    \param buf Work buffer large enough for the largest control message. If
    a message does not fit, SharkMQTT_getMessage returns #SMQTTE_OVERFLOW.
    \param bufLen Buffer length in bytes.
 */
void SharkMQTT_constructor(SharkMQTT* o, U8* buf, U16 bufLen);

/** On bare-metal systems, call this macro immediately after the
    constructor.
    \param o The #SharkMQTT instance.
    \param ctx an #SeCtx instance.
 */
#define SharkMQTT_setCtx(o, ctx) SOCKET_constructor(&(o)->sock, ctx)


/** Terminate a SharkMQTT instance.
    \param o SharkMQTT instance
*/
void SharkMQTT_destructor(SharkMQTT* o);


/** Read packet data using #SharkMQTT_getMessage until
    SharkMQTT_msgConsumed returns TRUE.
    \param o SharkMQTT instance
*/
#define SharkMQTT_msgConsumed(o) (((o)->packetLen - (o)->bytesRead) == 0)


/** If SharkMQTT_connect returns #SMQTTE_CONREFUSED, read the broker's
    CONNACK code here.
    \returns The connection response code.
    - 0x00 Connection Accepted 
    - 0x01 Connection Refused, unacceptable protocol version 
    - 0x02 Connection Refused, identifier rejected 
    - 0x03 Connection Refused, Server unavailable 
    - 0x04 Connection Refused, bad user name or password 
    - 0x05 Connection Refused, not authorized 

    See [MQTT-3.2.2.3] for details.
 */
#define SharkMQTT_connackCode(o) (o)->recPackHeader[3]


/** Check the session flag immediately after SharkMQTT_connect. TRUE means
    the broker restored the session.

    See [MQTT-3.2.2.2] for details.

    \param o SharkMQTT instance

    \sa argument cleanSession in function #SharkMQTT_connect
 */
#define SharkMQTT_sessionPresent(o) ((o)->recPackHeader[2] & 1)

/** Returns SharkSslConTrust when SharkMQTT_connect returns
    #SMQTTE_SERVERNOTTRUSTED

    \param o SharkMQTT instance
*/
#define SharkMQTT_trustInfo(o) ((SharkSslConTrust)(o)->packetLen)


/** Establish (or re-establish) an MQTT session.

    \param o SharkMQTT instance
   \param scon SharkSslCon instance created by calling #SharkSsl_createCon.
   
   \param address the MQTT broker address
   \param port the MQTT broker listen port number (typically 8883)
   \param clientId a unique ID [MQTT-3.1.3.1]
   \param cred optional credentials
   \param cleanSession Set to TRUE to request a clean session.
   \param wm optional MQTT will message

   \returns A positive #SharkSslConTrust value when the broker accepts the
   connection. With #SHARKSSL_CHECK_DATE=1, check for
   #SharkSslConTrust_CertCnDate. Otherwise, check for
   #SharkSslConTrust_CertCn. If you pass cred and the trust check fails, the
   client returns #SMQTTE_SERVERNOTTRUSTED before it sends the credentials.

   On error, the function returns one of these values.
   - #SMQTTE_ALREADYCON
   - #SMQTTE_CONREFUSED
   - #SMQTTE_TIMEOUT
   - #SMQTTE_OVERFLOW
   - #SMQTTE_SERVERNOTTRUSTED
   - -1
   - -2
   - -3

   Error codes -1 to -3 are error codes from #se_connect

   If #SMQTTE_CONREFUSED is returned, the reason for the refused
   connection is found by calling #SharkMQTT_connackCode.

   \sa #SharkMQTT_sessionPresent
 */
int SharkMQTT_connect(SharkMQTT* o, SharkSslCon* scon,
                      const char* address, U16 port,
                      const char* clientId, MqttCredentials* cred,
                      BaBool cleanSession, MqttWillMsg* wm);


/** Subscribe to a topic. When the broker acknowledges the request,
    #SharkMQTT_getMessage returns #SMQTT_SUBACK.

    \param o SharkMQTT instance
    \param topic the topic name to subscribe to.
    \param qos Maximum quality of service (QoS) for incoming messages (0, 1
    or 2). For each QoS 2 message, SharkMQTT allocates a small control
    structure and keeps it until the QoS 2 exchange with the broker
    completes.
    \param packetId Optional packet ID. Use it to match the request when
    #SharkMQTT_getMessage returns #SMQTT_SUBACK.
    \returns zero on success or a negative error, including #SMQTTE_NOMEM
    if the pending request cannot be stored. No request is sent in that case.
 */
int SharkMQTT_subscribe(SharkMQTT* o, const char* topic, U8 qos, U16* packetId);


/** Unsubscribe from a topic. When the broker acknowledges the request,
    #SharkMQTT_getMessage returns #SMQTT_UNSUBACK.

    \param o SharkMQTT instance
    \param topic the topic name to unsubscribe from.
    \param packetId Optional packet ID. Use it to match the request when
    #SharkMQTT_getMessage returns #SMQTT_UNSUBACK.
    \returns zero on success or a negative error, including #SMQTTE_NOMEM
    if the pending request cannot be stored. No request is sent in that case.
 */
int SharkMQTT_unsubscribe(SharkMQTT* o, const char* topic, U16* packetId);


/** Prepare a zero copy publish by fetching the SharkSSL send buffer
    pointer and offset the pointer to the MQTT message payload.
    This call may send a TLS 1.3 AES-GCM KeyUpdate before returning
    the payload buffer. Fill the payload and call
    #SharkMQTT_publish before using the connection for other I/O.
    \param o SharkMQTT instance
    \param topic Use the same topic as in #SharkMQTT_publish.
    \param qos Use the same QoS as in #SharkMQTT_publish.
    \param maxMsgLen Receives the available payload space in bytes, which is
    the SharkSSL output buffer size minus the MQTT header size.

    \returns a pointer to the payload, or NULL with maxMsgLen set to zero
    if the topic/header does not fit, the client is not connected, or the
    TLS key update fails.

    Example:

    \code
    int maxMsgLen;
    U8* buf = SharkMQTT_zeroCopyPub(mqtt, "/message/", 1, &maxMsgLen);
    if(buf && maxMsgLen >= 11)
    {
       memcpy(buf, "Hello World", 11);
       SharkMQTT_publish(mqtt, "/message/", NULL, 11, FALSE, 1);
    }
    \endcode

    Notice that the message pointer is set to NULL when calling
    SharkMQTT_publish.
*/
U8* SharkMQTT_zeroCopyPub(
   SharkMQTT* o, const char* topic, U8 qos, int* maxMsgLen);


/** Publish a QOS 0 message and set the retain flag to FALSE.
    \param o SharkMQTT instance
    \param topic the topic name
    \param msg message payload.
    \param msgLen payload length.

    \returns zero on success and a negative value on socket error.
    \sa SharkMQTT_publish
 */
#define SharkMQTT_pub0(o, topic, msg, msgLen)        \
   SharkMQTT_publish(o, topic, msg, msgLen, FALSE, 0)


/** Publish messages to a topic.

   Messages with QOS 1 or 2 cannot be larger than the SharkSSL outbuf size.

   \param o SharkMQTT instance
   \param topic the topic name
   \param msg Message payload. If you used #SharkMQTT_zeroCopyPub, pass
   NULL.
   \param msgLen Payload length in bytes.
   \param retain TRUE or FALSE [MQTT-3.3.1.3].
   \param qos Quality of service (0, 1 or 2). For QoS 1 and 2, SharkMQTT
   allocates storage for each message and keeps it until the exchange with
   the broker completes.

   \returns zero on success or a negative error. For QoS 1 or 2,
   #SMQTTE_NOMEM means the pending message could not be stored and was not sent.
   \sa SharkMQTT_pub0
 */
int SharkMQTT_publish(SharkMQTT* o, const char* topic,
                      const void* msg, int msgLen, U8 retain, U8 qos);


/** Returns packetId when the return value from #SharkMQTT_getMessage
    is #SMQTT_SUBACK or #SMQTT_UNSUBACK. 

    \param o SharkMQTT instance
*/
#define SharkMQTT_packetId(o) (o)->recPacketId

/** Returns the subscribe response code when the return value from
    #SharkMQTT_getMessage is #SMQTT_SUBACK.

    \param o SharkMQTT instance

    \returns
    - 0x00: Success - Maximum QoS 0
    - 0x01: Success - Maximum QoS 1
    - 0x02: Success - Maximum QoS 2
    - 0x80: Failure
*/
#define SharkMQTT_subAckCode(o) ((U16)(o)->recPackHeader[4])


/** Read the DUP flag (TRUE or FALSE) of the received PUBLISH message after
    #SharkMQTT_getMessage returns a positive value [MQTT-3.3.1.1].

    \param o SharkMQTT instance
 */
#define SharkMQTT_dup(o) (((o)->recPackHeader[0] & 8) ? TRUE : FALSE)

/**  Read the QoS (0, 1 or 2) of the received PUBLISH message after
     #SharkMQTT_getMessage returns a positive value [MQTT-3.3.1.2].
    \param o SharkMQTT instance
 */
#define SharkMQTT_QOS(o) (((o)->recPackHeader[0] >> 1) & 3)

/**  Read the retain flag (TRUE or FALSE) of the received PUBLISH message
     after #SharkMQTT_getMessage returns a positive value [MQTT-3.3.1.3].
    \param o SharkMQTT instance
 */
#define SharkMQTT_retain(o) ((o)->recPackHeader[0] & 1)

/** Read the topic name of the received PUBLISH message after
    #SharkMQTT_getMessage returns a positive value.
    \param o SharkMQTT instance
 */
#define SharkMQTT_topic(o) ((const char*)((o)->recPackHeader+1))

/** Wait for messages sent from the broker.

    \param o SharkMQTT instance

    \param msg a pointer to the response data (out param)

    \returns
    \li a negative value signals an
    [error code](\ref SharkMQTTErrorCodes) or an
    [asynchronous response code](\ref SharkMQTTRespCodes).
    \li a value greater than zero signals the reception of a full
    message or a message fragment. See receiving large packets for details.

    <b>Receiving large packets:</b><br>
    If the MQTT packet exceeds the SharkSSL buffer size, the client can
    return the message in parts. SharkMQTT::packetLen gives the payload
    length and SharkMQTT::bytesRead counts the bytes consumed so far. When
    the counts match, #SharkMQTT_msgConsumed returns TRUE.

    The default timeout is one minute. To change it, set SharkMQTT::timeout
    in milliseconds. A long timeout can interfere with the built-in PING
    timer.
 */
int SharkMQTT_getMessage(SharkMQTT* o, U8** msg);


/** Send a disconnect command to the broker and gracefully close the connection.
    \param o SharkMQTT instance
 */
void SharkMQTT_disconnect(SharkMQTT* o);

/** @} */ /* end group MQTTLib */

#ifdef __cplusplus
}
#endif

#endif
