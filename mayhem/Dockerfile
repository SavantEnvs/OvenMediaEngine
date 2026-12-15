# syntax=docker/dockerfile:1.7
#
# Commit image for OvenMediaEngine's parser fuzz targets. Built on the org base image; see
# mayhem/build.sh for what is built and why only the parser modules (not the full server, which
# needs a from-source ffmpeg/srt/whisper stack) are compiled.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

# Libraries the parser modules include: OpenSSL (ovcrypto, STUN integrity), libuuid, PCRE2 (ov::Regex).
USER root
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends uuid-dev libpcre2-dev libssl-dev libsrt-openssl-dev libgtest-dev \
 && rm -rf /var/lib/apt/lists/*

# spdlog at the exact version upstream pins (cmake/Versions.cmake: 1.15.1; OME includes its bundled
# fmt headers, which Debian's spdlog package does not ship). Built once, static, uninstrumented,
# DWARF 3 (SPEC §6.2 item 19).
ARG SPDLOG_VER=1.15.1
ARG SPDLOG_SHA256=25c843860f039a1600f232c6eb9e01e6627f7d030a2ae5e232bdd3c9205d26cc
RUN d=/opt/toolchains/deps/spdlog-${SPDLOG_VER} && mkdir -p "$d/src" /tmp/dep-build \
 && curl -fsSL -o /tmp/dep.tgz https://github.com/gabime/spdlog/archive/refs/tags/v${SPDLOG_VER}.tar.gz \
 && echo "${SPDLOG_SHA256}  /tmp/dep.tgz" | sha256sum -c - \
 && tar -xzf /tmp/dep.tgz --strip-components=1 -C "$d/src" && cd /tmp/dep-build \
 && cmake "$d/src" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$d" -DCMAKE_INSTALL_LIBDIR=lib \
      -DCMAKE_CXX_FLAGS="-g -gdwarf-3" -DSPDLOG_BUILD_EXAMPLE=OFF -DSPDLOG_BUILD_SHARED=OFF \
 && ninja install \
 && cd / && rm -rf /tmp/dep-build /tmp/dep.tgz && chmod -R a+rX "$d"

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh — repo ships no functional tests"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
