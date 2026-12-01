# Copyright 2026 Real Time Logic LLC. Built from the standalone SharkSSL package.
cmake_minimum_required(VERSION 3.20.0)
set(SHARKSSL_BOARD_DIR ${CMAKE_CURRENT_SOURCE_DIR}/boards/frdm_rw612)
set(CONF_FILE ${CMAKE_CURRENT_SOURCE_DIR}/common/prj.conf
              ${SHARKSSL_BOARD_DIR}/prj.conf ${CMAKE_CURRENT_SOURCE_DIR}/prj.conf)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(paho_sharkssl C)

get_filename_component(integration "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
get_filename_component(ossl "${integration}/../.." ABSOLUTE)
get_filename_component(shark "${ossl}/../.." ABSOLUTE)
set(paho "${integration}/paho.mqtt.c/src")
if(NOT EXISTS "${paho}/MQTTClient.c")
  message(FATAL_ERROR "Clone eclipse-paho/paho.mqtt.c v1.3.14 into ${integration}/paho.mqtt.c first")
endif()
include(${SHARKSSL_BOARD_DIR}/board.cmake)
set(PAHO_BROKER "ssl://broker.emqx.io:8883" CACHE STRING "MQTT broker TLS URI")
set_property(SOURCE main.c APPEND PROPERTY COMPILE_DEFINITIONS PAHO_BROKER="${PAHO_BROKER}")
target_compile_definitions(app PRIVATE
  SHARKSSL_OSSL_COMPONENTS=0x25 SHARKSSL_OSSL_PSA_CLIENT=1
  SHARKSSL_OSSL_PORT_HEADER="SharkSslOsslZephyr.h"
  SHARKSSL_OSSL_USE_EMBEDDED_CA_LIST=1 SHARKSSL_OSSL_ENABLE_SOCKET=1
  SHARKSSL_OSSL_ENABLE_TRACE_STUBS=1
  SHARKSSL_PSA_CONSUMER=1 SHARKSSL_ENABLE_PQC=0
  SHARKSSL_SSL_CLIENT_CODE=1 SHARKSSL_SSL_SERVER_CODE=0 SHARKSSL_ENABLE_CLIENT_AUTH=0
  SHARKSSL_CHECK_DATE=1 SHARKSSL_ENABLE_CA_LIST=1 SHARKSSL_ENABLE_CERT_CHAIN=1
  SHARKSSL_ENABLE_PEM_API=0 SHARKSSL_ENABLE_CERTSTORE_API=0 SHARKSSL_ENABLE_INFO_API=1
  SHARKSSL_ENABLE_SESSION_CACHE=0 SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH=0
  SHARKSSL_ENABLE_SECURE_RENEGOTIATION=0 SHARKSSL_ENABLE_RSA_API=0
  SHARKSSL_ENABLE_RSA_OAEP=0 SHARKSSL_ENABLE_ECDSA_API=0 SHARKSSL_ENABLE_X25519_API=0
  SHARKSSL_USE_CHACHA20=0 SHARKSSL_USE_POLY1305=0 SHARKSSL_USE_AES_192=0
  SHARKSSL_ENABLE_AES_CCM=0 SHARKSSL_ENABLE_AES_CBC=0 SHARKSSL_ENABLE_AES_CTR_MODE=0
  SHARKSSL_USE_SHA1=0 SHARKSSL_USE_MD5=0 SHARKSSL_USE_SHA_384=1 SHARKSSL_USE_SHA_512=1
  SHARKSSL_ECC_USE_SECP521R1=0 SHARKSSL_ECC_USE_BRAINPOOLP256R1=0
  SHARKSSL_ECC_USE_BRAINPOOLP384R1=0 SHARKSSL_ECC_USE_BRAINPOOLP512R1=0
  SHARKSSL_TLS_1_3_INITIAL_KEY_SHARE_X25519_ONLY=1
  PAHO_MQTT_STATIC=1 NO_PERSISTENCE HIGH_PERFORMANCE)
target_compile_options(app PRIVATE -fno-strict-aliasing)
target_include_directories(app BEFORE PRIVATE ${SHARKSSL_PSA_INCLUDE_DIRS}
  ${CMAKE_CURRENT_SOURCE_DIR}/common/include ${shark}/inc/arch/Zephyr ${shark}/src/arch/Zephyr ${shark}/inc
  ${ossl}/include ${ossl}/ports/Zephyr ${shark}/examples ${shark}/examples/openssl
  ${paho} ${CMAKE_CURRENT_BINARY_DIR})
target_sources(app PRIVATE main.c common/runtime.c ${integration}/client.c
  ${shark}/src/SharkSSL.c ${ossl}/transport/SharkSslOsslSocket.c
  ${ossl}/ports/Zephyr/SharkSslOsslZephyr.c ${ossl}/ports/psa/SharkSslOsslPsaClient.c)
set_property(SOURCE ${integration}/client.c APPEND PROPERTY COMPILE_DEFINITIONS main=pahoExample)
foreach(unit Err Bio BioMem Tls TlsIo X509)
  target_sources(app PRIVATE ${ossl}/src/SharkSslOssl${unit}.c)
endforeach()

foreach(part major minor patch)
  string(TOUPPER ${part} upper)
  file(STRINGS "${paho}/../version.${part}" PROJECT_VERSION_${upper} LIMIT_COUNT 1)
endforeach()
set(PROJECT_VERSION "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}.${PROJECT_VERSION_PATCH}")
if(NOT PROJECT_VERSION STREQUAL "1.3.14")
  message(FATAL_ERROR "This integration requires Paho MQTT C v1.3.14, found ${PROJECT_VERSION}")
endif()
string(TIMESTAMP BUILD_TIMESTAMP "%Y-%m-%dT%H:%M:%SZ" UTC)
configure_file(${paho}/VersionInfo.h.in ${CMAKE_CURRENT_BINARY_DIR}/VersionInfo.h @ONLY)
foreach(unit MQTTClient SSLSocket MQTTTime MQTTProtocolClient Clients utf-8 MQTTPacket
    MQTTPacketOut Messages Tree Socket Log MQTTPersistence Thread MQTTProtocolOut
    SocketBuffer LinkedList MQTTProperties MQTTReasonCodes WebSocket Proxy SHA1 Base64)
  set(source "${paho}/${unit}.c")
  target_sources(app PRIVATE ${source})
  set_property(SOURCE ${source} APPEND PROPERTY INCLUDE_DIRECTORIES "${CMAKE_CURRENT_SOURCE_DIR}/compat")
  set_property(SOURCE ${source} APPEND PROPERTY COMPILE_OPTIONS "-include;${CMAKE_CURRENT_SOURCE_DIR}/paho-port.h")
  if(NOT unit MATCHES "^(Base64|SHA1)$")
    set_property(SOURCE ${source} APPEND PROPERTY COMPILE_DEFINITIONS PAHO_WITH_SSL=1)
  endif()
endforeach()
set_property(SOURCE ${paho}/Socket.c APPEND PROPERTY COMPILE_OPTIONS "-include;${CMAKE_CURRENT_SOURCE_DIR}/socket-port.h")
