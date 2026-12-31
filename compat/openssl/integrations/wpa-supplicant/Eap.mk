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
#   $Id: Eap.mk 7280 2026-12-30 21:45:56Z wini $
#
#   COPYRIGHT:  Real Time Logic LLC, 2026
#
#   For the license terms applicable to this software, see the
#   accompanying licensing information or your license agreement
#   with Real Time Logic LLC.
#
#               http://www.realtimelogic.com
#               http://www.sharkssl.com
# ***************************************************************************

CFLAGS := $(filter-out -DCONFIG_TLS_INTERNAL_CLIENT,$(CFLAGS)) -ffunction-sections -fdata-sections
peer_objects := $(filter-out %/tls_internal.o %/crypto_internal-rsa.o,$(OBJS))
peer_objects := $(foreach obj,$(peer_objects),$(if $(findstring /src/tls/,$(obj)),,$(obj)))
peer_tls := $(patsubst %tls_internal.o,%tls_openssl.o,$(filter %tls_internal.o,$(OBJS)))
$(peer_tls): CFLAGS += -I"$(SHARK_PROFILE)/include" -I"$(SHARK_ROOT)/compat/openssl/include" \
   -I"$(SHARK_ROOT)/inc" -I"$(SHARK_ROOT)/inc/arch/Posix" -include "$(SHARK_PROFILE)/WpaConfig.h" \
   -include openssl/opensslv.h -DOPENSSL_NO_PKCS12 -DOPENSSL_NO_ENGINE -DOPENSSL_NO_DH \
   -DOPENSSL_NO_DSA -DOPENSSL_NO_EC2M -DEAP_TLS_OPENSSL -Werror=implicit-function-declaration \
   -Werror=incompatible-pointer-types '-DTLS_DEFAULT_CIPHERS="ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"'
.PHONY: shark_supplicant
shark_supplicant: $(peer_objects) $(peer_tls)
	$(CC) $(LDFLAGS) $(SHARK_PAGE_FLAG) -Wl,--gc-sections,-Map,"$(SHARK_BUILD)/wpa_supplicant.map" \
	  -o "$(SHARK_BUILD)/wpa_supplicant" $(peer_objects) $(peer_tls) "$(SHARK_BUILD)/libshark-eap.a" $(LIBS) $(EXTRALIBS) -pthread
