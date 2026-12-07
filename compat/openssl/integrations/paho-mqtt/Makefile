# Linux build for the synchronous Eclipse Paho MQTT C client with SharkSSL.
ROOT = ../../../..
PAHO = paho.mqtt.c
SRC = $(PAHO)/src
OUT = build
EXAMPLE = $(OUT)/paho-mqtt
SHARK_LIB = $(OUT)/libSharkSSLOpenSSL.a
# Path to this directory from the hosted SharkSSL build.
INTEGRATION = ../compat/openssl/integrations/paho-mqtt

.PHONY: all clean FORCE
ifeq ($(wildcard $(SRC)/MQTTClient.c),)
all:
	@echo "First run this command in compat/openssl/integrations/paho-mqtt:"
	@echo "git clone --depth 1 --branch v1.3.14 https://github.com/eclipse-paho/paho.mqtt.c.git paho.mqtt.c"
	@exit 1
else
all: $(EXAMPLE)

# Upstream's synchronous TLS client and its common sources (src/CMakeLists.txt).
PAHO_SOURCES = MQTTClient SSLSocket MQTTTime MQTTProtocolClient Clients utf-8 \
	MQTTPacket MQTTPacketOut Messages Tree Socket Log MQTTPersistence Thread \
	MQTTProtocolOut MQTTPersistenceDefault SocketBuffer LinkedList MQTTProperties \
	MQTTReasonCodes Base64 SHA1 WebSocket Proxy StackTrace Heap
PAHO_OBJECTS = $(addprefix $(OUT)/paho/,$(addsuffix .o,$(PAHO_SOURCES)))
PROFILE = -I$(ROOT)/compat/openssl/include -include PahoConfig.h
HOST = -I$(ROOT)/inc/arch/Posix -I$(ROOT)/inc -I$(ROOT)/examples -I$(ROOT)/examples/openssl
CFLAGS ?= -O2 -Wall
COMPILE = $(CC) $(CPPFLAGS) $(CFLAGS) -pthread -MMD -MP

$(OUT)/paho:
	mkdir -p $@

MAJOR := $(shell cat $(PAHO)/version.major)
MINOR := $(shell cat $(PAHO)/version.minor)
PATCH := $(shell cat $(PAHO)/version.patch)
$(OUT)/paho/VersionInfo.h: $(SRC)/VersionInfo.h.in $(addprefix $(PAHO)/version.,major minor patch) | $(OUT)/paho
	sed -e 's/@PROJECT_VERSION@/$(MAJOR).$(MINOR).$(PATCH)/g' \
	    -e 's/@PROJECT_VERSION_MAJOR@/$(MAJOR)/g' -e 's/@PROJECT_VERSION_MINOR@/$(MINOR)/g' \
	    -e 's/@PROJECT_VERSION_PATCH@/$(PATCH)/g' -e "s/@BUILD_TIMESTAMP@/$$(date -u +%FT%TZ)/g" $< > $@

PAHO_TLS = -DPAHO_WITH_SSL=1
# Use upstream's portable WebSocket helpers while SSLSocket.c uses SharkSSL.
$(OUT)/paho/SHA1.o $(OUT)/paho/Base64.o: PAHO_TLS =
$(OUT)/paho/%.o: $(SRC)/%.c $(OUT)/paho/VersionInfo.h PahoConfig.h
	$(COMPILE) -D_GNU_SOURCE -DPAHO_MQTT_STATIC=1 $(PAHO_TLS) $(PROFILE) -I$(SRC) -I$(OUT)/paho -c $< -o $@

$(OUT)/client.o: client.c PahoConfig.h | $(OUT)/paho
	$(COMPILE) $(PROFILE) $(HOST) -DPAHO_MQTT_STATIC=1 -I$(SRC) -c $< -o $@

$(OUT)/HostStartup.o: $(ROOT)/examples/openssl/HostStartup.c PahoConfig.h | $(OUT)/paho
	$(COMPILE) $(PROFILE) $(HOST) -c $< -o $@

# Reuse the hosted adapter build with a separate object directory and profile.
# The hosted build appends required compiler flags and accepts caller flags in XCFLAGS.
$(SHARK_LIB): private MAKEOVERRIDES =
$(SHARK_LIB): FORCE | $(OUT)/paho
	$(MAKE) -C $(ROOT)/build CC="$(CC)" XCFLAGS="$(CPPFLAGS) $(CFLAGS)" ODIR=$(INTEGRATION)/$(OUT)/sharkssl \
	    OSSL_CONFIG=$(INTEGRATION)/PahoConfig.h OSSL_LIB=$(INTEGRATION)/$@ $(INTEGRATION)/$@

$(EXAMPLE): $(OUT)/client.o $(OUT)/HostStartup.o $(PAHO_OBJECTS) $(SHARK_LIB)
	$(CC) $(LDFLAGS) $$(sh ../linux-link-flags.sh $(CC)) -o $@ $^ -pthread -ldl -lrt $(LDLIBS)

-include $(PAHO_OBJECTS:.o=.d) $(OUT)/client.d $(OUT)/HostStartup.d
endif

clean:
	rm -rf $(OUT)
