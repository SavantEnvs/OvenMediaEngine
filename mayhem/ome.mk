# Compiles the OME parser modules the fuzz harnesses and unit tests use into one static archive.
# Invoked by mayhem/build.sh:  make -f mayhem/ome.mk OUT=<dir> EXTRA_CXXFLAGS="..."
# Incremental (depfiles), so a re-run on a built tree only recompiles what changed.
OUT ?= build/mayhem-fuzz
SPDLOG ?= /opt/toolchains/deps/spdlog-1.15.1
CXX ?= clang++
EXTRA_CXXFLAGS ?=

# Module directories (relative to src/), searched recursively for non-test .cpp files.
SRC_DIRS := base/ovlibrary base/ovcrypto base/info \
	modules/bitstream modules/containers/mpegts modules/containers/flv modules/containers/flv_v2 \
	modules/rtmp modules/rtmp_v2 modules/sdp modules/http/protocol/http1 \
	modules/http/hpack modules/http/protocol/web_socket modules/rtsp \
	config base/modules/data_format/scte35_event base/ovsocket/socket_address.cpp base/ovsocket/ipv6_support.cpp third_party/pugixml-1.9/src/pugixml.cpp modules/ice/ice_candidate.cpp modules/ice/stun third_party/jsoncpp-1.9.3 \
	modules/http/protocol/http2 modules/rtp_rtcp/rtcp_info \
	modules/ice/ice_tcp_demultiplexer.cpp base/modules/data_format/sei_event \
	modules/task_pool transcoder/filter/scale_geometry.cpp \
	transcoder/analyzer/bitstream_analyzer.cpp modules/containers/bmff/sample.cpp \
	modules/containers/bmff/fmp4_packager/segment_boundary_policy.cpp \
	modules/containers/bmff/fmp4_packager/duration_boundary_policy.cpp \
	modules/containers/bmff/fmp4_packager/synced_boundary_policy.cpp \
	base/modules/marker base/modules/data_format/cue_event \
	$(patsubst src/%,%,$(filter-out %/rtp_rtcp.cpp %_test.cpp,$(wildcard src/modules/rtp_rtcp/*.cpp))) \
	$(patsubst src/%,%,$(filter-out %_test.cpp,$(wildcard src/modules/ovt_packetizer/*.cpp)))
# rtp_rtcp is taken whole minus rtp_rtcp.cpp, which pulls in the WebRTC publisher and hiredis.
# ovt_signaling.cpp includes main/main.h -> main/git_info.h, which build.sh generates first with
# upstream's own src/main/update_git_info.sh (the path is in upstream's .gitignore).
# task_pool, scale_geometry, bitstream_analyzer, the fmp4 boundary policies (with bmff/sample, marker and
# cue_event, their link closure) are listed for their upstream unit tests (mayhem/unit_tests.txt).

SRCS := $(sort $(foreach d,$(SRC_DIRS),$(shell find src/$(d) -name '*.cpp' ! -name '*_test.cpp')))
OBJS := $(patsubst src/%.cpp,$(OUT)/obj/%.o,$(SRCS))

CPPFLAGS := -DDEBUG -D_DEBUG -D__STDC_CONSTANT_MACROS -DSPDLOG_COMPILED_LIB -Isrc -Isrc/third_party -Isrc/third_party/jsoncpp-1.9.3 -Isrc/third_party/pugixml-1.9/src \
	-Isrc/third_party/expected-1.3.1/include -I$(SPDLOG)/include
CXXFLAGS := -std=c++17 -O1 -Wno-attributes -w $(EXTRA_CXXFLAGS)

# -DDEBUG -D_DEBUG: upstream's default (Debug) build flags (cmake/CompilerOptions.cmake); without DEBUG,
# OV_ASSERT/OV_ASSERT2 (base/ovlibrary/assert.h) compile to nothing and the project's own invariants are lost.

# Objects depend on a stamp holding the compile command, so a flag change recompiles everything.
FLAGS_STAMP := $(OUT)/cxxflags
$(shell mkdir -p $(OUT) && echo '$(CXX) $(CXXFLAGS)' | cmp -s - $(FLAGS_STAMP) || echo '$(CXX) $(CXXFLAGS)' > $(FLAGS_STAMP))

all: $(OUT)/libome.a

$(OUT)/libome.a: $(OBJS)
	rm -f $@
	ar qc $@ $^
	ranlib $@

$(OUT)/obj/%.o: src/%.cpp $(FLAGS_STAMP)
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

-include $(OBJS:.o=.d)

.PHONY: all
