# Invoke from an upstream lib, client or src directory.
integration_dir := $(dir $(lastword $(MAKEFILE_LIST)))
override WITH_TLS := yes
override WITH_TLS_PSK := no
override WITH_EC := no
override WITH_BRIDGE := no
override WITH_CJSON := no
override WITH_SRV := no
override WITH_WEBSOCKETS := no
override WITH_SHARED_LIBRARIES := no
override WITH_STATIC_LIBRARIES := yes
include Makefile

# net_mosq.c rejects required OCSP before handshake. Compile only the optional
# stapling callback translation unit with its upstream WITH_TLS guard disabled.
net_mosq_ocsp.o: override LIB_CPPFLAGS += -UWITH_TLS
net_mosq_ocsp.o: override BROKER_CPPFLAGS += -UWITH_TLS
ifeq ($(notdir $(CURDIR)),src)
OBJS += sharkssl_listener.o
mosquitto: sharkssl_listener.o
override BROKER_LDADD += -Wl,--wrap=net__socket_listen
sharkssl_listener.o: $(integration_dir)listener.c
	$(CC) $(BROKER_CPPFLAGS) $(BROKER_CFLAGS) -I. -c $< -o $@
password_mosq.o: override BROKER_CPPFLAGS += -include $(integration_dir)password-profile.h
endif
