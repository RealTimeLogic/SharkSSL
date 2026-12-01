
#Makefile for SharkSSL Amalgamated examples and tools

#General macros
EMPTY :=
SPACE := $(EMPTY) $(EMPTY)

ifndef SHARKPLAT
#export AR
ifndef RANLIB
export RANLIB := ranlib
#export ARFLAGS
export AROFT := $(SPACE)
export CC := gcc
export CXX := g++
endif
export O := .o
export IFT := -I
export MFT := -D
export OFT := -o$(SPACE)
export LNKOFT := -o$(SPACE)
export LIBPFX := lib
export LIBEXT := .a
#CFLAGS+=-DB_LITTLE_ENDIAN
CFLAGS+=-Wall -c -fno-strict-aliasing
ifeq (debug,$(build))
CFLAGS += -g
else
CFLAGS += -Os -O3
endif

SHARKPLAT=Posix
CFLAGS+=$(IFT)../src/arch/Posix
CFLAGS += -pthread
EXTRALIBS += -lrt -pthread
ifneq ($(COMSPEC)$(ComSpec),)
EXT=.exe
endif
endif
CFLAGS+=$(IFT)../inc/arch/$(SHARKPLAT)

#SHA1 not included by default, but some examples use it
CFLAGS+=$(MFT)SHARKSSL_CHECK_DATE=1 $(MFT)SHARKSSL_USE_SHA1=1 $(MFT)SHARKSSL_ENABLE_CSR_CREATION=1 $(MFT)SHARKSSL_ENABLE_CSR_SIGNING=1

LIBNAME=$(LIBPFX)SharkSSL$(LIBEXT)
VPATH=../src:../tools:../examples
VPATH+=../src/MinnowServer:../src/SMTP
ifdef XVPATH
VPATH+=$(XVPATH)
endif
CFLAGS+= $(IFT)../inc
CFLAGS+=$(IFT)../examples $(IFT)../src/SMTP # For SMTP example
CFLAGS+=$(IFT)../src/MinnowServer
CFLAGS+=$(XCFLAGS)

ifndef ODIR
ODIR = obj
endif

JSON_ROOT ?= ../../JSON
TOOLS = $(addsuffix $(EXT),SharkSSLParseCAList SharkSSLParseCert SharkSSLParseKey)
SAMPLES = AWS-MQTT CSR CertCheck Chat-MQTT LED-SMQ MultiWsLedServer RayCrypto-ECDSA SharkAESCrypt SharkTrust WsEchoClient
PROGRAMS = $(addsuffix $(EXT),$(SAMPLES))
CORE = SharkSSL SharkMQ SharkMQTT WsClientLib selib
JSON_SRC = BaAtoi BufPrint JDecoder JEncoder JParser
JSON_OBJS = $(addprefix $(ODIR)/json/,$(addsuffix $(O),$(JSON_SRC)))

OSSL_DIR = ../compat/openssl
OSSL_CONFIG = SharkSSLOpenSSLConfig.h
OSSL_LIB = $(LIBPFX)SharkSSLOpenSSL$(LIBEXT)
OSSL_PROGRAMS = $(addsuffix $(EXT),SharkSslOsslCryptoExample SharkSslOsslTlsExample)
OSSL_OBJS = $(patsubst $(OSSL_DIR)/src/%.c,$(ODIR)/openssl/%$(O),$(wildcard $(OSSL_DIR)/src/*.c))
OSSL_OBJS += $(ODIR)/openssl/SharkSslOsslSocket$(O) $(ODIR)/openssl/SharkSSL$(O)
DSP_DIR = $(OSSL_DIR)/transport/bas
DSP_OBJDIR = $(ODIR)/dispatcher
DSP_LIB = $(LIBPFX)SharkSSLDispatcher$(LIBEXT)
DSP_EXAMPLE = SharkSslOsslDispatcherExample$(EXT)
DSP_CORE = SoDispCon HttpSocket DoubleList BaServerLib BufPrint BaAtoi HttpTrace BaTimer SplayTree AllocatorIntf
DSP_CORE_OBJS = $(addprefix $(DSP_OBJDIR)/,$(addsuffix $(O),$(DSP_CORE)))
DSP_OBJS = $(DSP_CORE_OBJS) $(addprefix $(DSP_OBJDIR)/,$(addsuffix $(O),ThreadLib SoDisp SharkSslOsslBioDisp SharkSslOsslDispatcher))
DSP_FLAGS = $(IFT)$(DSP_DIR)/inc/arch/NET/Posix $(IFT)$(DSP_DIR)/inc/arch/Posix $(IFT)$(DSP_DIR)/inc $(IFT)$(OSSL_DIR)/include

vpath SharkSslOssl%.c $(OSSL_DIR)/src:$(OSSL_DIR)/transport:../examples/openssl
vpath HostStartup.c ../examples/openssl

.PHONY: all examples tools clean JSONEX
all: tools examples
tools: $(TOOLS)
examples: $(PROGRAMS) smtp$(EXT) JSONEX $(OSSL_PROGRAMS) $(DSP_EXAMPLE)

$(ODIR) $(ODIR)/json $(ODIR)/openssl $(DSP_OBJDIR):
	mkdir -p $@

$(ODIR)/%$(O): %.c | $(ODIR)
	$(CC) $(CFLAGS) $(OFT)$@ $<

$(LIBNAME): $(addprefix $(ODIR)/,$(addsuffix $(O),$(CORE)))
	$(AR) $(ARFLAGS) $(AROFT)$@ $^
	$(RANLIB) $@

# Each certificate tool includes the amalgamation using its own configuration.
$(addprefix $(ODIR)/,$(addsuffix $(O),SharkSSLParseCAList SharkSSLParseCert SharkSSLParseKey)): ../src/SharkSSL.c ../tools/SharkSSLTools.h
$(TOOLS): %$(EXT): $(ODIR)/%$(O)
	$(CC) $(LNKOFT)$@ $^ $(EXTRALIBS)

$(ODIR)/SharkAESCrypt$(O): CFLAGS += $(MFT)TEST
$(PROGRAMS): %$(EXT): $(ODIR)/%$(O)
MultiWsLedServer$(EXT) SharkTrust$(EXT): $(ODIR)/MSLib$(O)
smtp$(EXT): $(ODIR)/SMTP-example$(O) $(ODIR)/SMTP$(O) $(ODIR)/BufPrint$(O)
$(PROGRAMS) smtp$(EXT) LED-JSON$(EXT): $(LIBNAME)
	$(CC) $(LNKOFT)$@ $(filter-out $(LIBNAME),$^) $(LIBNAME) $(EXTRALIBS)

ifneq ($(wildcard $(JSON_ROOT)/inc/JParser.h),)
JSONEX: LED-JSON$(EXT)
else
JSONEX:
	@echo "LED-JSON requires the RealTimeLogic/JSON checkout at $(JSON_ROOT)."
endif

# Select SharkSSL's platform and JSON's matching BufPrint implementation.
JSON_FLAGS = $(IFT)../inc/arch/$(SHARKPLAT) $(IFT)$(JSON_ROOT)/inc $(MFT)BA_API= $(MFT)NO_JVAL_DEPENDENCY
$(ODIR)/json/%$(O): $(JSON_ROOT)/src/%.c | $(ODIR)/json
	$(CC) $(IFT)$(JSON_ROOT)/inc $(MFT)NO_JVAL_DEPENDENCY $(CFLAGS) $(OFT)$@ $<
$(ODIR)/LED-JSON$(O): ../examples/LED-JSON.c | $(ODIR)
	$(CC) $(JSON_FLAGS) $(CFLAGS) $(OFT)$@ $<
LED-JSON$(EXT): $(ODIR)/LED-JSON$(O) $(JSON_OBJS)

# Keep the adapter's TLS configuration and OpenSSL include path local to these targets.
$(ODIR)/openssl/%$(O): %.c $(OSSL_CONFIG) | $(ODIR)/openssl
	$(CC) $(CFLAGS) $(IFT)$(OSSL_DIR)/include -include $(OSSL_CONFIG) -MMD -MP $(OFT)$@ $<

-include $(wildcard $(ODIR)/openssl/*.d)

$(OSSL_LIB): $(OSSL_OBJS)
	$(AR) $(ARFLAGS) $(AROFT)$@ $^
	$(RANLIB) $@

SharkSslOsslTlsExample$(EXT): $(ODIR)/openssl/HostStartup$(O)
$(OSSL_PROGRAMS): %$(EXT): $(ODIR)/openssl/%$(O) $(ODIR)/openssl/SharkSslOsslExample$(O) $(OSSL_LIB)
	$(CC) $(LNKOFT)$@ $(filter-out $(OSSL_LIB),$^) $(OSSL_LIB) $(EXTRALIBS)

# The dispatcher and its client use the BAS socket/thread headers. HostStartup
# and the TLS library above use the standalone SharkSSL platform headers.
$(DSP_CORE_OBJS): $(DSP_OBJDIR)/%$(O): $(DSP_DIR)/src/core/%.c
$(DSP_OBJDIR)/ThreadLib$(O): $(DSP_DIR)/src/arch/Posix/ThreadLib.c
$(DSP_OBJDIR)/SoDisp$(O): $(DSP_DIR)/src/arch/NET/generic/SoDisp.c
$(DSP_OBJDIR)/SharkSslOsslBioDisp$(O): $(OSSL_DIR)/transport/SharkSslOsslBioDisp.c
$(DSP_OBJDIR)/SharkSslOsslDispatcher$(O): $(OSSL_DIR)/transport/SharkSslOsslDispatcher.c
$(DSP_OBJDIR)/SharkSslOsslDispatcherExample$(O): ../examples/openssl/SharkSslOsslDispatcherExample.c
$(DSP_OBJS) $(DSP_OBJDIR)/SharkSslOsslDispatcherExample$(O): SharkSSLDispatcherConfig.h $(OSSL_CONFIG) | $(DSP_OBJDIR)
	$(CC) $(DSP_FLAGS) $(CFLAGS) -include SharkSSLDispatcherConfig.h -MMD -MP $(OFT)$@ $(firstword $(filter %.c,$^))

-include $(wildcard $(DSP_OBJDIR)/*.d)

$(DSP_LIB): $(DSP_OBJS)
	$(AR) $(ARFLAGS) $(AROFT)$@ $^
	$(RANLIB) $@

$(DSP_EXAMPLE): $(DSP_OBJDIR)/SharkSslOsslDispatcherExample$(O) $(ODIR)/openssl/HostStartup$(O) $(ODIR)/openssl/SharkSslOsslExample$(O) $(DSP_LIB) $(OSSL_LIB)
	$(CC) $(LNKOFT)$@ $^ $(EXTRALIBS) -lm

clean:
	rm -rf $(ODIR) $(DSP_LIB) $(DSP_EXAMPLE) $(OSSL_PROGRAMS) $(OSSL_LIB) $(LIBNAME) $(TOOLS) $(PROGRAMS) smtp$(EXT) LED-JSON$(EXT)
