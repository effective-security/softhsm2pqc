# Everything is built in Docker: the host needs docker (with buildx) and make.
# The versions of SoftHSM and OpenSSL are in the Dockerfile.
SHELL := /bin/bash

.PHONY: *

.SILENT:

# The targets are steps that follow one another: test-image tests what docker
# built. `make -j` must not run them side by side; each build is parallel
# inside.
.NOTPARALLEL:

IMAGE ?= effectivesecurity/softhsm2pqc
TAG ?= main
VERSION ?= $(shell cat .VERSION).$(shell git rev-list --count HEAD)
DIST ?= dist

# The distributions `make compat` installs the build on and runs the
# self-test: what the CI runners and the images of xpki and trustyca use.
# A base newer than the oldest one here fails this target if it raises the
# glibc the build needs.
COMPAT_BASES ?= ubuntu:24.04 ubuntu:26.04 debian:trixie-slim gcr.io/distroless/base-debian13:nonroot

# Extra flags for every build, for example
#   make dist BUILD_FLAGS="--build-arg SOFTHSM_REF=main"
BUILD_FLAGS ?=
BUILD := docker buildx build --build-arg VERSION=$(VERSION) $(BUILD_FLAGS)

default: help

help:
	echo "make all        - everything CI runs: check dist compat docker test-image"
	echo "make check      - run the upstream SoftHSM test suite on the build"
	echo "make dist       - build the release tarball into $(DIST)/"
	echo "make compat     - install the build on each of COMPAT_BASES and run the self-test"
	echo "make docker     - build the image $(IMAGE):$(TAG)"
	echo "make test-image - test the image"
	echo "make clean      - remove $(DIST)/"

all: check dist compat docker test-image

check:
	echo "*** Running the upstream tests"
	$(BUILD) --target check .

dist:
	echo "*** Building $(DIST)/"
	$(BUILD) --target dist --output type=local,dest=$(DIST) .
	cd $(DIST) && sha256sum -c *.sha256

compat:
	for base in $(COMPAT_BASES); do \
		echo "*** Running the self-test on $$base" ; \
		$(BUILD) --target compat --build-arg COMPAT_BASE=$$base . || exit 1 ; \
	done

docker:
	echo "*** Building $(IMAGE):$(TAG)"
	$(BUILD) --load -t $(IMAGE):$(TAG) .

test-image:
	echo "*** Testing $(IMAGE):$(TAG)"
	test/image.sh $(IMAGE):$(TAG)

clean:
	rm -rf $(DIST)
