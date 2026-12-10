# Copyright 2026 Real Time Logic LLC.
cmake_minimum_required(VERSION 3.20.0)

# Use this checkout by default. A copied application can pass -DSHARKSSL_ROOT=...
get_filename_component(checkout "${CMAKE_CURRENT_SOURCE_DIR}/../../../.." ABSOLUTE)
set(SHARKSSL_ROOT "${checkout}" CACHE PATH "SharkSSL Amalgamated repository root")
set(runtime "${SHARKSSL_ROOT}/compat/openssl/integrations/paho-mqtt/zephyr")
set(SHARKSSL_BOARD_DIR "${runtime}/boards/frdm_rw612")
set(CONF_FILE "${runtime}/common/prj.conf" "${SHARKSSL_BOARD_DIR}/prj.conf")
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(sharkssl_certcheck C)

# Reuse the board's Ethernet, SNTP and TF-M setup for a native SharkSSL client.
include("${SHARKSSL_BOARD_DIR}/board.cmake")
target_include_directories(app BEFORE PRIVATE
  ${SHARKSSL_PSA_INCLUDE_DIRS}
  "${runtime}/common/include" "${SHARKSSL_ROOT}/inc/arch/Zephyr"
  "${SHARKSSL_ROOT}/src/arch/Zephyr" "${SHARKSSL_ROOT}/inc" "${SHARKSSL_ROOT}/examples")
target_sources(app PRIVATE main.c "${runtime}/common/runtime.c"
  "${SHARKSSL_ROOT}/src/SharkSSL.c" "${SHARKSSL_ROOT}/src/selib.c"
  "${SHARKSSL_ROOT}/src/arch/Zephyr/seZephyr.c" "${SHARKSSL_ROOT}/examples/CertCheck.c")
target_compile_options(app PRIVATE -fno-strict-aliasing)

# Use the board's PSA provider for a TLS 1.3 client with compiled-in trust.
target_compile_definitions(app PRIVATE
  SHARKSSL_PSA_CONSUMER=1 SHARKSSL_TLS_1_2=0 SHARKSSL_TLS_1_3=1
  SHARKSSL_SSL_CLIENT_CODE=1 SHARKSSL_SSL_SERVER_CODE=0 SHARKSSL_ENABLE_PQC=0
  SHARKSSL_ENABLE_CLIENT_AUTH=0 SHARKSSL_ENABLE_SESSION_CACHE=0
  SHARKSSL_ENABLE_POST_HANDSHAKE_AUTH=0 SHARKSSL_ENABLE_SECURE_RENEGOTIATION=0
  SHARKSSL_CHECK_DATE=1 SHARKSSL_ENABLE_CA_LIST=1 SHARKSSL_ENABLE_CERT_CHAIN=1
  SHARKSSL_ENABLE_PEM_API=0 SHARKSSL_ENABLE_CERTSTORE_API=0 SHARKSSL_ENABLE_INFO_API=1
  SHARKSSL_ENABLE_RSA_API=0 SHARKSSL_ENABLE_RSA_OAEP=0 SHARKSSL_ENABLE_ECDSA_API=0
  SHARKSSL_ENABLE_X25519_API=0 SHARKSSL_USE_CHACHA20=0 SHARKSSL_USE_POLY1305=0
  SHARKSSL_USE_AES_192=0 SHARKSSL_ENABLE_AES_CCM=0 SHARKSSL_ENABLE_AES_CBC=0
  SHARKSSL_ENABLE_AES_CTR_MODE=0 SHARKSSL_USE_SHA1=0 SHARKSSL_USE_MD5=0
  SHARKSSL_USE_SHA_384=1 SHARKSSL_USE_SHA_512=1 SHARKSSL_ECC_USE_SECP521R1=0
  SHARKSSL_ECC_USE_BRAINPOOLP256R1=0 SHARKSSL_ECC_USE_BRAINPOOLP384R1=0
  SHARKSSL_ECC_USE_BRAINPOOLP512R1=0 SHARKSSL_TLS_1_3_INITIAL_KEY_SHARE_X25519_ONLY=1)
