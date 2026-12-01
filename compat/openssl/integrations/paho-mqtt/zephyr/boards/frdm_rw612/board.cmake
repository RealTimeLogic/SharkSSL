# Copyright 2026 Real Time Logic LLC.
if(NOT CONFIG_BOARD_FRDM_RW612 OR NOT CONFIG_BUILD_WITH_TFM)
  message(FATAL_ERROR "Use BOARD=frdm_rw612/rw612/ns with TF-M")
endif()
set_property(TARGET zephyr_property_target APPEND PROPERTY TFM_CMAKE_OPTIONS
  -DTFM_EXTRA_CONFIG_PATH=${SHARKSSL_BOARD_DIR}/tfm/config.cmake)
set(SHARKSSL_PSA_INCLUDE_DIRS
  ${CMAKE_BINARY_DIR}/tfm/api_ns/interface/include
  ${ZEPHYR_TF_PSA_CRYPTO_MODULE_DIR}/include)
if(SHARKSSL_EXAMPLE STREQUAL "LED-SMQ")
  target_sources(app PRIVATE
    ${SHARKSSL_BOARD_DIR}/led.c
    ${SHARKSSL_BOARD_DIR}/identity.c)
endif()
