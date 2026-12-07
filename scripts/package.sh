#!/bin/bash
#
# Checks the installed files and packs them into the release tarball.
#
#   package.sh PREFIX_DIR OUT_DIR
#
# PREFIX_DIR is the staged /usr/local. It runs in the build stage of the
# Dockerfile, in the SoftHSM source directory, and reads VERSION and
# OPENSSL_PREFIX from the environment.
set -euo pipefail

prefix=$1
out=$2
# softhsm2pqc-<version>-linux-<arch>, the version without its leading v, as
# in the image tag, so that each release has its own file names.
name=softhsm2pqc-${VERSION#v}-linux-$(dpkg --print-architecture)
module=$prefix/lib/softhsm/libsofthsm2.so
doc=$prefix/share/doc/softhsm2pqc

fail() {
    echo "package.sh: $*" >&2
    exit 1
}

binaries=("$module" "$prefix"/bin/*)

# The binaries must need glibc and nothing else: that is what lets one build
# run on every distribution, and a distroless image has nothing else.
for file in "${binaries[@]}"; do
    needed=$(readelf -d "$file" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
    other=$(grep -Ev '^(libc|libm)\.so\.6$|^ld-linux-.*\.so\.[0-9]+$' <<<"$needed" || true)
    [[ -z "$other" ]] || fail "$file needs more than glibc: $(tr '\n' ' ' <<<"$other")"
done

# The module must export the PKCS#11 functions and nothing else. A symbol of
# the OpenSSL or libstdc++ inside it could bind to the host's copy, or the
# host to this one.
exported=$(nm -D --defined-only "$module" | awk '{print $NF}' | grep -v '^C_' || true)
[[ -z "$exported" ]] || fail "$module exports more than PKCS#11: $(tr '\n' ' ' <<<"$exported")"

glibc=$(objdump -T "${binaries[@]}" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -n 1)

mkdir -p "$doc" "$out"
cp LICENSE "$doc/LICENSE.SoftHSMv2"
cp "$OPENSSL_PREFIX/LICENSE.txt" "$doc/LICENSE.OpenSSL"
cat >"$doc/BUILD_INFO" <<EOF
softhsm2pqc ${VERSION}
SoftHSM:  $("$prefix/bin/softhsm2-util" --version), commit $(git rev-parse HEAD) of $(git log -1 --format=%cs)
OpenSSL:  $("$OPENSSL_PREFIX/bin/openssl" version | cut -d' ' -f2), linked in
Requires: $(uname -m), glibc ${glibc#GLIBC_} or newer
Built on: $(sed -n 's/^PRETTY_NAME="\(.*\)"$/\1/p' /etc/os-release), $(gcc --version | head -n 1)
EOF
cat "$doc/BUILD_INFO"

# The tarball is unpacked in /usr/local, so it lists files and no directory
# that is there already: tar would give that directory the owner and mode
# recorded here. The empty token directory is the exception, and it is ours.
# Owner, order and time are fixed, so the same input gives the same tarball.
commit_time=$(git log -1 --format=%ct)
(
    cd "$prefix"
    {
        find . -mindepth 1 ! -type d
        echo ./var/lib/softhsm/tokens
    } | sed 's|^\./||' | LC_ALL=C sort |
        tar --no-recursion --owner=0 --group=0 --numeric-owner --mtime="@$commit_time" -cf - -T - |
        gzip -n -9 >"$out/$name.tar.gz"
)
(cd "$out" && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256")
cp "$doc/BUILD_INFO" "$out/BUILD_INFO"
ls -l "$out"
