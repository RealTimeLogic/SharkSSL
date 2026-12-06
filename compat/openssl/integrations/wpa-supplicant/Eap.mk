#     ____             _________                __                _
#    / __ \___  ____ _/ /_  __(_)___ ___  ___  / /   ____  ____ _(_)____
#   / /_/ / _ \/ __ `/ / / / / / __ `__ \/ _ \/ /   / __ \/ __ `/ / ___/
#  / _, _/  __/ /_/ / / / / / / / / / / /  __/ /___/ /_/ / /_/ / / /__
# /_/ |_|\___/\__,_/_/ /_/ /_/_/ /_/ /_/\___/_____/\____/\__, /_/\___/
#                                                       /____/
#
#                 SharkSSL Embedded SSL/TLS Stack
# ***************************************************************************
#   PROGRAM MODULE
#
#   $Id: Eap.mk 7091 2026-12-04 12:03:40Z gianluca $
#
#   COPYRIGHT:  Real Time Logic LLC, 2010 - 2026
#
#   This software is copyrighted by and is the sole property of Real
#   Time Logic LLC.  All rights, title, ownership, or other interests in
#   the software remain the property of Real Time Logic LLC.  This
#   software may only be used in accordance with the terms and
#   conditions stipulated in the corresponding license agreement under
#   which the software has been supplied.  Any unauthorized use,
#   duplication, transmission, distribution, or disclosure of this
#   software is expressly forbidden.
#
#   This Copyright notice may not be removed or modified without prior
#   written consent of Real Time Logic LLC.
#
#   Real Time Logic LLC. reserves the right to modify this software
#   without notice.
#
#               http://www.realtimelogic.com
#               http://www.sharkssl.com
# ***************************************************************************

# Build with the upstream rules and its internal non-TLS primitives for RADIUS.
# Only the upstream OpenSSL TLS backend is included in the peer link.
CFLAGS := $(filter-out -DCONFIG_TLS_INTERNAL_CLIENT,$(CFLAGS)) -ffunction-sections -fdata-sections
ifeq ($(SANITIZE),1)
CFLAGS += -fsanitize=address,undefined -fno-omit-frame-pointer
LDFLAGS += -fsanitize=address,undefined
# GCC diagnoses glibc's fortified vsnprintf wrapper in the upstream logger
# when sanitizers are enabled. Keep the warning local to that object.
$(filter %/wpa_debug.o,$(OBJS_t)): CFLAGS += -Wno-error=format-truncation
endif
peer_objects := $(filter-out %/tls_internal.o %/crypto_internal-rsa.o,$(OBJS_t))
peer_objects := $(foreach obj,$(peer_objects),$(if $(findstring /src/tls/,$(obj)),,$(obj)))
peer_tls := $(patsubst %tls_internal.o,%tls_openssl.o,$(filter %tls_internal.o,$(OBJS_t)))
$(peer_tls): CFLAGS += -I"$(SHARK_PROFILE)/include" -I"$(SHARK_ROOT)/compat/openssl/include" \
   -I"$(SHARK_ROOT)/inc" -I"$(SHARK_ROOT)/inc/arch/Posix" -include "$(SHARK_PROFILE)/WpaConfig.h" \
   -include openssl/opensslv.h -DOPENSSL_NO_PKCS12 -DOPENSSL_NO_ENGINE -DOPENSSL_NO_DH \
   -DOPENSSL_NO_DSA -DOPENSSL_NO_EC2M -DEAP_TLS_OPENSSL -Werror=implicit-function-declaration \
   -Werror=incompatible-pointer-types '-DTLS_DEFAULT_CIPHERS="ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"'
.PHONY: shark_eapol_test
shark_eapol_test: $(peer_objects) $(peer_tls)
	$(CC) $(LDFLAGS) -Wl,--gc-sections,-Map,"$(SHARK_BUILD)/eapol_test.map" \
	  -o "$(SHARK_BUILD)/eapol_test" $(peer_objects) $(peer_tls) "$(SHARK_BUILD)/libshark-eap.a" $(LIBS) -pthread
