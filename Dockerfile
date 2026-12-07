# syntax=docker/dockerfile:1
#
# SoftHSM v2 with the post-quantum algorithms ML-DSA, ML-KEM and SLH-DSA.
#
# The binaries need nothing but glibc: OpenSSL, libstdc++ and libgcc are linked
# in, so the same files run on Ubuntu, on Debian and in a distroless image.
#
# Stages:
#   compile  builds OpenSSL and SoftHSM the way upstream does
#   check    runs the upstream SoftHSM test suite on that build
#   build    links the files that ship, stages them and packs the tarball
#   compat   installs them on another distribution and runs the self-test
#   dist     the release files alone, for `--output type=local`
#   (last)   the published image
#
# The versions below are the only place a version is named.

# A commit of the SoftHSMv2 `main` branch: no release has the PQC algorithms.
# A branch name builds too, but then the build is not repeatable.
ARG SOFTHSM_REPO=https://github.com/softhsm/SoftHSMv2.git
ARG SOFTHSM_REF=8791ac1c497eb7e106b6a07a96954aca1184b137
# OpenSSL 3.5 is the first with ML-DSA, ML-KEM and SLH-DSA, and it is an LTS.
ARG OPENSSL_VERSION=3.5.10
ARG OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
# The distribution the compat stage installs the build on.
ARG COMPAT_BASE=ubuntu:24.04

# ---------------------------------------------------------------------------
# compile
# ---------------------------------------------------------------------------
# The binaries run on the glibc of this image and on newer ones: Ubuntu 24.04
# has 2.39, and BUILD_INFO says what they turned out to need. With a newer
# base, `make compat` fails if a distribution listed in the Makefile is left
# behind.
FROM ubuntu:24.04 AS compile

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        autoconf automake ca-certificates curl g++ git libcppunit-dev libtool make perl pkg-config \
    && rm -rf /var/lib/apt/lists/*

# OpenSSL as a static library that keeps to itself:
#   no-autoload-config  it never reads an openssl.cnf, neither the host's nor
#                       the one OPENSSL_CONF names, so the host cannot change
#                       what the module does, and a configuration that loads a
#                       PKCS#11 provider cannot load this module into itself
#   no-module no-engine nothing is loaded from the file system at run time
# The prefix exists in this stage only.
ARG OPENSSL_VERSION
ARG OPENSSL_SHA256
ENV OPENSSL_PREFIX=/opt/softhsm2pqc-openssl
WORKDIR /src/openssl
RUN curl -fsSL -o /tmp/openssl.tar.gz \
        "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz" \
    && echo "${OPENSSL_SHA256}  /tmp/openssl.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/openssl.tar.gz --strip-components=1 \
    && rm /tmp/openssl.tar.gz \
    && ./Configure \
        --prefix="${OPENSSL_PREFIX}" --libdir=lib --openssldir="${OPENSSL_PREFIX}/ssl" \
        no-shared no-module no-engine no-autoload-config no-tests no-docs \
    && make -j"$(nproc)" \
    && make install_sw \
    && install -D -m 0644 LICENSE.txt "${OPENSSL_PREFIX}/LICENSE.txt" \
    && cd / && rm -rf /src/openssl \
    && "${OPENSSL_PREFIX}/bin/openssl" version

ARG SOFTHSM_REPO
ARG SOFTHSM_REF
WORKDIR /src/softhsm
RUN git init -q . \
    && git fetch -q --depth 1 "${SOFTHSM_REPO}" "${SOFTHSM_REF}" \
    && git checkout -q FETCH_HEAD \
    && git log -1 --format='SoftHSMv2 %H %cI'

# Everything goes under /usr/local, the configuration and the default token
# directory too. Upstream puts those two in /etc and /var/lib/softhsm, where a
# distribution's own SoftHSM keeps its tokens; an older library must not be
# handed a token store with PQC keys in it.
# Each algorithm is named, so a library without one fails here and not at run
# time. No p11-kit module file: installing one makes every p11-kit client on
# the machine load SoftHSM.
RUN ./autogen.sh \
    && ./configure \
        --prefix=/usr/local --sysconfdir=/usr/local/etc --localstatedir=/usr/local/var \
        --with-crypto-backend=openssl --with-openssl="${OPENSSL_PREFIX}" \
        --enable-ecc --enable-eddsa --enable-sha3 \
        --enable-mldsa --enable-mlkem --enable-slhdsa \
        --disable-gost --disable-openssl-engines --disable-p11-kit \
        CFLAGS=-O2 CXXFLAGS=-O2 \
    && make -j"$(nproc)"

# ---------------------------------------------------------------------------
# check: the upstream tests, on this OpenSSL and these configure options
# ---------------------------------------------------------------------------
FROM compile AS check

# The key import tests need an openssl utility with the PQC algorithms; CI
# and *_TEST make them fail instead of skip when it has none.
ENV OPENSSL=${OPENSSL_PREFIX}/bin/openssl CI=true MLDSA_TEST=true MLKEM_TEST=true
RUN make -j"$(nproc)" check \
    || { find . -name test-suite.log -exec cat {} +; exit 1; }

# ---------------------------------------------------------------------------
# build: link what ships
# ---------------------------------------------------------------------------
FROM compile AS build

# What the link of the shipped files adds, in /opt/release-link:
#
# libstdc++.a, libgcc_s.so
#   libtool links C++ with -nostdlib and names -lstdc++ and -lgcc_s itself, so
#   -static-libstdc++ and -static-libgcc do nothing. The linker takes a
#   library from the first directory that has it, in any form, so a directory
#   with only the static ones, searched first, has the same effect.
# pkcs11.map
#   The module exports the PKCS#11 functions and nothing else. Without it the
#   OpenSSL and libstdc++ inside the module, and the C++ templates SoftHSM
#   instantiates, are exported too: they could bind to the copies of the
#   process that loads the module, or that process to these.
RUN mkdir /opt/release-link \
    && ln -s "$(g++ -print-file-name=libstdc++.a)" /opt/release-link/libstdc++.a \
    && echo 'GROUP ( -lgcc -lgcc_eh )' > /opt/release-link/libgcc_s.so \
    && echo '{ global: C_*; local: *; };' > /opt/release-link/pkcs11.map

# Link again, and only link: the objects are the tested ones. This is a
# second step because the test programs must not get these flags: they use
# the shared libcppunit, which brings the shared libstdc++ with it.
ARG RELEASE_LDFLAGS="-L/opt/release-link -Wl,--version-script=/opt/release-link/pkcs11.map"
RUN rm -f src/lib/libsofthsm2.la \
        src/bin/util/softhsm2-util src/bin/keyconv/softhsm2-keyconv src/bin/dump/softhsm2-dump-file \
    && make -j"$(nproc)" LDFLAGS="${RELEASE_LDFLAGS}" \
    && make LDFLAGS="${RELEASE_LDFLAGS}" install-strip DESTDIR=/stage \
    && rm -f /stage/usr/local/lib/softhsm/libsofthsm2.a /stage/usr/local/lib/softhsm/libsofthsm2.la

# The self-test ships with the rest, so that whoever installs the build
# somewhere new can check it there.
COPY selftest.c /src/selftest.c
RUN gcc -O2 -s -Wall -Wextra -Werror -I src/lib/pkcs11 \
        -o /stage/usr/local/bin/softhsm2pqc-selftest /src/selftest.c

# VERSION is used from here on only, so a new version reuses the layers above.
ARG VERSION=dev
COPY scripts/package.sh /src/package.sh
RUN VERSION="${VERSION}" /src/package.sh /stage/usr/local /out

# ---------------------------------------------------------------------------
# compat: does the build run on COMPAT_BASE?
# ---------------------------------------------------------------------------
# Exec form throughout: a distroless base has no shell.
FROM ${COMPAT_BASE} AS compat
COPY --from=build /stage/usr/local/ /usr/local/
RUN ["/usr/local/bin/softhsm2-util", "--version"]
RUN ["/usr/local/bin/softhsm2-util", "--init-token", "--free", "--label", "compat", "--pin", "123456", "--so-pin", "12345678"]
RUN ["/usr/local/bin/softhsm2pqc-selftest"]

# ---------------------------------------------------------------------------
# dist: softhsm2pqc-<version>-linux-<arch>.tar.gz and its checksum
# ---------------------------------------------------------------------------
FROM scratch AS dist
COPY --from=build /out/ /

# ---------------------------------------------------------------------------
# The image. It is installed from the release tarball, so it holds the same
# files a download gives.
# ---------------------------------------------------------------------------
FROM ubuntu:24.04

LABEL org.opencontainers.image.authors="Effective Security <denis@effectivesecurity.pt>" \
      org.opencontainers.image.url="https://github.com/effective-security/softhsm2pqc" \
      org.opencontainers.image.source="https://github.com/effective-security/softhsm2pqc" \
      org.opencontainers.image.documentation="https://github.com/effective-security/softhsm2pqc" \
      org.opencontainers.image.vendor="Effective Security" \
      org.opencontainers.image.description="SoftHSM v2 with post-quantum algorithms (ML-DSA, ML-KEM, SLH-DSA)"

RUN --mount=type=bind,from=build,source=/out,target=/out \
    tar -xzf /out/softhsm2pqc-*-linux-*.tar.gz -C /usr/local

# Not in /usr/local: that directory is the tarball and nothing more, so it can
# be copied whole into another image.
COPY docker-entrypoint.sh /docker-entrypoint.sh

# No VOLUME for the token directory: an image built FROM this one could then
# not keep a token it creates in a RUN step.
ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["softhsm2-util", "--show-slots"]
