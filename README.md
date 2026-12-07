# softhsm2pqc

[SoftHSM v2](https://github.com/softhsm/SoftHSMv2) built from its `main`
branch, which has the post-quantum algorithms ML-DSA, ML-KEM and SLH-DSA.
The SoftHSM 2.6.1 that Ubuntu and Debian package has none of them.

It is published in two forms with the same files:

- the image `effectivesecurity/softhsm2pqc` on Docker Hub
- the tarball `softhsm2pqc-<version>-linux-amd64.tar.gz` in the
  [releases](https://github.com/effective-security/softhsm2pqc/releases)

## What is in it

| Path under `/usr/local`       |                                                    |
| ----------------------------- | -------------------------------------------------- |
| `lib/softhsm/libsofthsm2.so`  | the PKCS#11 module                                 |
| `bin/softhsm2-util`           | creates and lists tokens, imports keys             |
| `bin/softhsm2-keyconv`        | converts keys                                      |
| `bin/softhsm2-dump-file`      | prints a token object file                         |
| `bin/softhsm2pqc-selftest`    | checks the module on the machine it is on          |
| `etc/softhsm2.conf`           | the default configuration                          |
| `var/lib/softhsm/tokens/`     | the default token directory                        |
| `share/doc/softhsm2pqc/`      | `BUILD_INFO` with the exact versions, the licenses |

The binaries need x86-64 and glibc 2.38 or newer, and nothing else: OpenSSL,
libstdc++ and libgcc are linked in. Every build is tested on Ubuntu 24.04,
Ubuntu 26.04, Debian 13 and `gcr.io/distroless/base-debian13`.

It differs from the SoftHSM of a distribution in these ways:

- The configuration and the token directory are under `/usr/local`, not in
  `/etc` and `/var/lib/softhsm`. The two installations can be on one machine
  and do not see each other's tokens. `SOFTHSM2_CONF` names another
  configuration, as always.
- The OpenSSL inside the module reads no `openssl.cnf` and ignores
  `OPENSSL_CONF`. An application that uses its own OpenSSL, of any version,
  can load the module.
- There is no p11-kit module file, no GOST, no OpenSSL engine and no SQLite
  object store (`objectstore.backend = db`).

## Use it

### In a GitHub Actions workflow

```yaml
- name: Install SoftHSM with PQC
  run: |
    gh release download --repo effective-security/softhsm2pqc \
        --pattern 'softhsm2pqc-*-linux-amd64.tar.gz*'
    sha256sum -c softhsm2pqc-*-linux-amd64.tar.gz.sha256
    sudo tar -xzf softhsm2pqc-*-linux-amd64.tar.gz -C /usr/local
    softhsm2pqc-selftest
  env:
    GH_TOKEN: ${{ github.token }}
```

This downloads the latest release. For a build that does not change under
you, name its version after `gh release download`, for example `v0.1.3`.

### In a Dockerfile

Copy the files into any image with glibc 2.38 or newer:

```dockerfile
COPY --from=effectivesecurity/softhsm2pqc:latest /usr/local/ /usr/local/
RUN ["softhsm2pqc-selftest"]
```

or start from the image, which is Ubuntu 24.04 with those files:

```dockerfile
FROM effectivesecurity/softhsm2pqc:latest
```

The image declares no volume. A token created in a `RUN` step stays in the
image; mount a volume on `/usr/local/var/lib/softhsm/tokens` to keep tokens
outside it.

### The image

The entrypoint creates a token when `TOKEN_LABEL` is set and no token has
that label, then runs the command:

```sh
docker run --rm \
    -v tokens:/usr/local/var/lib/softhsm/tokens \
    -e TOKEN_LABEL=dev -e TOKEN_USER_PIN=1234 -e TOKEN_SO_PIN=5678 \
    effectivesecurity/softhsm2pqc softhsm2-util --show-slots
```

`TOKEN_USER_PIN_FILE` and `TOKEN_SO_PIN_FILE` name files with the PINs
instead. Without `TOKEN_LABEL` the entrypoint only runs the command.
Containers that share the token directory and start together create the
token once.

### Without root, next to a packaged SoftHSM

Unpack anywhere and name the module and the configuration yourself:

```sh
mkdir -p ~/softhsm2pqc/tokens
tar -xzf softhsm2pqc-<version>-linux-amd64.tar.gz -C ~/softhsm2pqc
echo "directories.tokendir = $HOME/softhsm2pqc/tokens" > ~/softhsm2pqc/softhsm2.conf
export SOFTHSM2_CONF=~/softhsm2pqc/softhsm2.conf
~/softhsm2pqc/bin/softhsm2-util --module ~/softhsm2pqc/lib/softhsm/libsofthsm2.so --show-slots
```

### The self-test

`softhsm2pqc-selftest [MODULE]` creates a token in a temporary directory and,
through PKCS#11, generates keys, signs and verifies with every ML-DSA and
SLH-DSA parameter set, encapsulates and decapsulates with every ML-KEM
parameter set, and does the same with RSA, ECDSA and Ed25519. It loads the
host's `libcrypto.so.3` first, to show that the module does not use it. It
leaves nothing behind and exits with 0 only when every check passes.

## Build it

The host needs Docker with buildx, and make.

```sh
make all          # everything CI runs
make check        # the upstream SoftHSM test suite, on this build
make dist         # dist/softhsm2pqc-<version>-linux-amd64.tar.gz and its checksum
make compat       # the self-test on each distribution of COMPAT_BASES
make docker       # the image
make test-image   # the entrypoint and the self-test in the image
```

### Moving to a newer SoftHSM or OpenSSL

The versions are build arguments at the top of the `Dockerfile` and nowhere
else: `SOFTHSM_REF` is a commit of the upstream `main` branch, and
`OPENSSL_VERSION` with `OPENSSL_SHA256` is a release of OpenSSL 3.5 or newer.
Change them, run `make all`, open a pull request.

The first stage of the `Dockerfile` is `ubuntu:24.04` on purpose: the binaries
run on its glibc and on newer ones. `BUILD_INFO` names the glibc a build
needs, and `make compat` fails if a newer base leaves a distribution of
`COMPAT_BASES` behind.

## Releases

`.github/workflows/build.yml` builds and tests every pull request. A push to
`main` then publishes the version `<.VERSION>.<run number>`, for example
`v0.1.7`: the image with the tags `0.1.7`, `0.1`, `latest`, `main` and
`sha-<commit>`, and a GitHub release `v0.1.7` with the tarball and its
checksum. A change of documentation alone publishes nothing, and neither
does repeating a run whose version has a release.

Publishing needs the secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`.

## Licenses

The files of this repository are under the MIT license. The binaries are
SoftHSM (BSD 2-Clause) and OpenSSL (Apache 2.0); both licenses are in
`share/doc/softhsm2pqc/`.
