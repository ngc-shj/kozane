# Development image for kozane. The target is aarch64; the host is
# aarch64 (the reference) or x86_64, chosen by BuildKit's TARGETARCH (arm64
# or amd64; post-M6 plan P5). Every downloaded artifact is pinned by sha256
# per host architecture.

# Shared by the oracle stage and the dev image.
ARG RUSTUP_VERSION=1.29.1
ARG RUSTUP_SHA256_ARM64=15f6e4ce9f583b929c996c91562bad6d4454f3281de858b02cdfdef615fac433
ARG RUSTUP_SHA256_AMD64=dda7234360b7f578ca8b0ddcb80145646fa61a67c1720a5abc7051b35c9fcb71

# trixie: Kani 0.68 release binaries need glibc >= 2.39.
FROM debian:trixie@sha256:913f6706df59a68922d1dd08f78c2476560a8d367897200a6005b00e5f67c2d5 AS base

# apt resolves against a fixed snapshot so package versions do not drift.
# Plain http is fine: apt verifies Release signatures with the archive keyring,
# and ca-certificates is not installed yet at this point.
ARG DEBIAN_SNAPSHOT=20261015T000000Z
RUN set -eux; \
    rm -f /etc/apt/sources.list.d/debian.sources; \
    printf '%s\n' \
        "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} trixie main" \
        "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} trixie-updates main" \
        "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT} trixie-security main" \
        > /etc/apt/sources.list

# VE9 interop oracle: upstream rosenpass at master and 0.2.3, built in a stage
# that sees neither /work nor any secret; only the two binaries reach the dev
# image. Sources are GitHub archives of full commits checked by sha256; the
# crates come from each upstream Cargo.lock (`cargo fetch --locked`; master's
# one git dependency, rosenpass/uds, is pinned there by commit) and the build
# itself runs with no network.
# RustSec advisory-db at a pinned commit, verified by sha256, for the
# offline `audit` gate (tools/audit-gate). Refreshing it means bumping both
# ARGs here and AUDIT-ADVISORIES in tests/manifest.txt.
FROM base AS advisory-db
RUN apt-get update -q && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
ARG ADVISORY_DB_COMMIT=999ec89d5d3f10f20be14750ec8c2d8b44e0ac9b
ARG ADVISORY_DB_SHA256=503a3f9e3b3976ce96e976fcaec69f90e0be63ce7ba6ad8a6645afc7ca944fa3
RUN set -eux; \
    curl -sSfL -o /tmp/advisory-db.tar.gz "https://github.com/rustsec/advisory-db/archive/${ADVISORY_DB_COMMIT}.tar.gz"; \
    echo "$ADVISORY_DB_SHA256  /tmp/advisory-db.tar.gz" | sha256sum -c -; \
    mkdir -p /opt/advisory-db; \
    tar -xzf /tmp/advisory-db.tar.gz -C /opt/advisory-db --strip-components=1; \
    rm /tmp/advisory-db.tar.gz; \
    echo "$ADVISORY_DB_COMMIT" > /opt/advisory-db/SOURCE

FROM base AS rosenpass-oracle
RUN apt-get update -q && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    # oqs-sys builds its vendored liboqs with cmake and bindgen
    cmake \
    libclang-dev \
    # 0.2.3 only: its libsodium-sys-stable has use-pkg-config on, so it links
    # the snapshot's libsodium dynamically and never downloads libsodium-stable
    libsodium-dev \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

ARG RUSTUP_VERSION
ARG RUSTUP_SHA256_ARM64
ARG RUSTUP_SHA256_AMD64
ARG TARGETARCH
# master's rust-toolchain.toml; 0.2.3 pins none and builds with the same one.
ARG RP_TOOLCHAIN=1.93.1
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN set -eux; \
    case "$TARGETARCH" in \
        arm64) host=aarch64-unknown-linux-gnu RUSTUP_SHA256="$RUSTUP_SHA256_ARM64";; \
        amd64) host=x86_64-unknown-linux-gnu RUSTUP_SHA256="$RUSTUP_SHA256_AMD64";; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1;; \
    esac; \
    curl -sSfL -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${host}/rustup-init"; \
    echo "$RUSTUP_SHA256  /tmp/rustup-init" | sha256sum -c -; \
    chmod +x /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --default-toolchain none --profile minimal; \
    rm /tmp/rustup-init; \
    rustup toolchain install "$RP_TOOLCHAIN" --profile minimal

ARG RP_MASTER_COMMIT=9e72f1eb871c4c403e99e9b78262fff8dd8d7357
ARG RP_MASTER_SHA256=8e58490971058e778b097147cdbcc4b0c15449ffe01f28e873993c5cd6fc0e5a
ARG RP_023_COMMIT=512fe426be9281366d92a910d391fe8ddd72bd10
ARG RP_023_SHA256=d634faab090db013ad6447d3dc2eec798c117408d57421e179fa8ca77daf04ec
RUN set -eux; \
    base=https://github.com/rosenpass/rosenpass/archive; \
    curl -sSfL -o /tmp/rp-master.tar.gz "$base/${RP_MASTER_COMMIT}.tar.gz"; \
    echo "$RP_MASTER_SHA256  /tmp/rp-master.tar.gz" | sha256sum -c -; \
    curl -sSfL -o /tmp/rp-023.tar.gz "$base/${RP_023_COMMIT}.tar.gz"; \
    echo "$RP_023_SHA256  /tmp/rp-023.tar.gz" | sha256sum -c -; \
    for v in master 023; do \
        mkdir -p "/src/$v"; \
        tar -xzf "/tmp/rp-$v.tar.gz" -C "/src/$v" --strip-components=1; \
        rm "/tmp/rp-$v.tar.gz"; \
        (cd "/src/$v" && cargo +"$RP_TOOLCHAIN" fetch --locked); \
    done

RUN --network=none set -eux; \
    for v in master 023; do \
        (cd "/src/$v" && cargo +"$RP_TOOLCHAIN" build --release --locked --offline -p rosenpass --bin rosenpass); \
        install -D -m 0755 "/src/$v/target/release/rosenpass" "/opt/rosenpass-$v/rosenpass"; \
    done; \
    echo "$RP_MASTER_COMMIT" > /opt/rosenpass-master/SOURCE; \
    echo "$RP_023_COMMIT" > /opt/rosenpass-023/SOURCE

# Verus (M4 plan C1): built from a sha256-checked source tarball, offline
# after `cargo fetch --locked`. No aarch64-linux release binary exists. Z3 is
# the pinned release binary, so Verus's own download script is not used.
FROM base AS verus
RUN apt-get update -q && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    git \
    pkg-config \
    unzip \
    && rm -rf /var/lib/apt/lists/*
ARG RUSTUP_VERSION
ARG RUSTUP_SHA256_ARM64
ARG RUSTUP_SHA256_AMD64
ARG TARGETARCH
ARG VERUS_COMMIT=426d8b01e7ffb910a36c15e1f870ff985bb61eef
ARG VERUS_SHA256=40be6fb66e457ca71210cb85b3febf3f43fce106df8db3caf3c18df349ab0b93
ARG Z3_SHA256_ARM64=87fcd963d3eecb0f12cf1c3ef0ad74e84a3a7bd3caed5d94445645ef94ae6274
ARG Z3_SHA256_AMD64=7288c49a5bd6dbafd7b0b0d1f65956b91672da24b08f09242919af159be3418e
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN set -eux; \
    case "$TARGETARCH" in \
        arm64) host=aarch64-unknown-linux-gnu RUSTUP_SHA256="$RUSTUP_SHA256_ARM64" \
            z3=z3-4.16.0-arm64-glibc-2.38 Z3_SHA256="$Z3_SHA256_ARM64";; \
        amd64) host=x86_64-unknown-linux-gnu RUSTUP_SHA256="$RUSTUP_SHA256_AMD64" \
            z3=z3-4.16.0-x64-glibc-2.39 Z3_SHA256="$Z3_SHA256_AMD64";; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1;; \
    esac; \
    curl -sSfL -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${host}/rustup-init"; \
    echo "$RUSTUP_SHA256  /tmp/rustup-init" | sha256sum -c -; \
    chmod +x /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --default-toolchain none --profile minimal; \
    rm /tmp/rustup-init; \
    curl -sSfL -o /tmp/verus.tar.gz "https://github.com/verus-lang/verus/archive/${VERUS_COMMIT}.tar.gz"; \
    echo "$VERUS_SHA256  /tmp/verus.tar.gz" | sha256sum -c -; \
    mkdir -p /src/verus; \
    tar -xzf /tmp/verus.tar.gz -C /src/verus --strip-components=1; \
    rm /tmp/verus.tar.gz; \
    # Verus's build scripts read git HEAD. A throwaway repo over the
    # sha256-checked tree satisfies them; the version and commit are passed
    # explicitly (VARGO_BUILD_*), so the binary reports the real pin.
    (cd /src/verus && git init -q && git add -A \
        && git -c user.name=build -c user.email=build@localhost commit -q -m "verus ${VERUS_COMMIT}"); \
    # The toolchain and components come from Verus's rust-toolchain.toml.
    (cd /src/verus && rustup toolchain install); \
    (cd /src/verus/tools/vargo && cargo fetch --locked); \
    (cd /src/verus/source && cargo fetch --locked); \
    curl -sSfL -o /tmp/z3.zip "https://github.com/Z3Prover/z3/releases/download/z3-4.16.0/${z3}.zip"; \
    echo "$Z3_SHA256  /tmp/z3.zip" | sha256sum -c -; \
    unzip -q /tmp/z3.zip -d /tmp/z3; \
    install -m 0755 "/tmp/z3/${z3}/bin/z3" /src/verus/source/z3; \
    rm -rf /tmp/z3 /tmp/z3.zip
RUN --network=none set -eux; \
    (cd /src/verus/tools/vargo && cargo build --release --locked --offline); \
    cd /src/verus/source; \
    CARGO_NET_OFFLINE=true VARGO_BUILD_VERSION=0.2026.10.04.426d8b0 VARGO_BUILD_SHA="$VERUS_COMMIT" \
        PATH=/src/verus/tools/vargo/target/release:$PATH vargo build --release; \
    rel=/src/verus/source/target-verus/release; \
    mkdir -p /opt/verus; \
    cp -a "$rel"/verus "$rel"/cargo-verus "$rel"/rust_verify "$rel"/z3 "$rel"/verus-root \
        "$rel"/version.txt "$rel"/vstd.vir "$rel"/libvstd.rlib "$rel"/libverus_builtin.rlib \
        "$rel"/libverus_builtin_macros.so "$rel"/libverus_state_machines_macros.so \
        "$rel"/builtin "$rel"/builtin_macros "$rel"/state_machines_macros "$rel"/vstd /opt/verus/; \
    echo "$VERUS_COMMIT" > /opt/verus/SOURCE

# The Arm GNU toolchain for aarch64-none-elf, shared by the SDK stage and
# the dev image.
FROM base AS armgcc
RUN apt-get update -q && apt-get install -y --no-install-recommends \
    ca-certificates \
    xz-utils \
    curl \
    && rm -rf /var/lib/apt/lists/*
ARG ARM_GNU_SHA256_ARM64=c4f0daab43f78e0d56ec2bdad76b98a0223ce12ce7fc51a6ce82f9cc6c6dfba0
ARG ARM_GNU_SHA256_AMD64=eb54c4727440d03199a6af9a6d021e77f45410cad39effce4e5a1c10a88b7f04
ARG TARGETARCH
RUN set -eux; \
    case "$TARGETARCH" in \
        arm64) host=aarch64 ARM_GNU_SHA256="$ARM_GNU_SHA256_ARM64";; \
        amd64) host=x86_64 ARM_GNU_SHA256="$ARM_GNU_SHA256_AMD64";; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1;; \
    esac; \
    curl -sSfL -o /tmp/gcc.tar.xz "https://developer.arm.com/-/media/Files/downloads/gnu/14.2.rel1/binrel/arm-gnu-toolchain-14.2.rel1-${host}-aarch64-none-elf.tar.xz"; \
    echo "$ARM_GNU_SHA256  /tmp/gcc.tar.xz" | sha256sum -c -; \
    mkdir -p /opt/gcc-aarch64-none-elf; \
    tar -xJf /tmp/gcc.tar.xz -C /opt/gcc-aarch64-none-elf --strip-components=1; \
    rm /tmp/gcc.tar.xz

# M9 plan D2: stock QEMU 9.0.0, with no device patch. The image is what a
# supported host runs (`virt-9.0`), so nothing may depend on a device that
# stock QEMU lacks (C14 I14.1).
FROM base AS qemu
RUN apt-get update -q && apt-get install -y --no-install-recommends \
    build-essential ca-certificates xz-utils \
    curl \
    ninja-build pkg-config python3-venv libglib2.0-dev libpixman-1-dev libslirp-dev flex bison \
    && rm -rf /var/lib/apt/lists/*
ARG QEMU_SHA256=32708ac66c30d8c892633ea968c771c1c76d597d70ddead21a0d22ccf386da69
RUN set -eux; \
    cd /tmp; \
    curl -sSfL -o qemu.tar.xz https://download.qemu.org/qemu-9.0.0.tar.xz; \
    echo "$QEMU_SHA256  qemu.tar.xz" | sha256sum -c -; \
    tar -xJf qemu.tar.xz; \
    cd qemu-9.0.0; \
    ./configure --prefix=/opt/qemu --target-list=aarch64-softmmu \
        --enable-slirp --disable-docs --disable-werror; \
    make -j"$(nproc)"; \
    make install; \
    cd /tmp; rm -rf qemu-9.0.0 qemu.tar.xz

# M9 plan D9, C15: Kozane's Microkit SDK. The shipped SDK's kernels are
# GICv2-only, and the KVM hosts have no GICv2 emulation, so the kernel is
# built here for GICv3 (docker/sdk/kozane-board.patch). Every input is
# pinned: the sources by sha256, the Python modules and build tools by the
# apt snapshot, the crates by Microkit's Cargo.lock (--locked), and the
# device tree by stock QEMU with the pinned machine. tools/sdk-repro builds
# this stage on two hosts and compares the outputs (VE27).
FROM base AS sdk
RUN apt-get update -q && apt-get install -y --no-install-recommends \
    build-essential ca-certificates xz-utils patch \
    curl \
    cmake ninja-build device-tree-compiler libxml2-utils libclang-dev \
    python3 python3-venv python3-ply python3-jinja2 python3-yaml python3-lxml \
    python3-setuptools python3-jsonschema \
    libglib2.0-0t64 libpixman-1-0 libslirp0 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=armgcc /opt/gcc-aarch64-none-elf /opt/gcc-aarch64-none-elf
COPY --from=qemu /opt/qemu /opt/qemu
# pyfdt (seL4's hardware_gen) has no Debian package: one sdist, by hash, into
# a venv that sees the snapshot's modules; no build isolation, no deps.
ARG PYFDT_SHA256=61601c2005ff394a25a6c84c6da2088bbf888328038400d27e4eeb1b04b9f4f0
RUN set -eux; \
    python3 -m venv --system-site-packages /opt/sdkpy; \
    echo "pyfdt==0.3 --hash=sha256:${PYFDT_SHA256}" > /tmp/req.txt; \
    /opt/sdkpy/bin/pip install --no-deps --no-build-isolation --require-hashes -r /tmp/req.txt; \
    rm /tmp/req.txt
ENV PATH=/opt/sdkpy/bin:/opt/gcc-aarch64-none-elf/bin:/opt/qemu/bin:/root/.cargo/bin:$PATH
ARG RUSTUP_VERSION
ARG RUSTUP_SHA256_ARM64
ARG RUSTUP_SHA256_AMD64
ARG TARGETARCH
# Microkit 2.3.1's tool declares rust-version 1.94.0.
ARG SDK_RUST=1.94.0
RUN set -eux; \
    case "$TARGETARCH" in \
        arm64) host=aarch64-unknown-linux-gnu RUSTUP_SHA256="$RUSTUP_SHA256_ARM64" musl=aarch64-unknown-linux-musl;; \
        amd64) host=x86_64-unknown-linux-gnu RUSTUP_SHA256="$RUSTUP_SHA256_AMD64" musl=x86_64-unknown-linux-musl;; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1;; \
    esac; \
    curl -sSfL -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${host}/rustup-init"; \
    echo "$RUSTUP_SHA256  /tmp/rustup-init" | sha256sum -c -; \
    chmod +x /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --default-toolchain "$SDK_RUST" --profile minimal \
        --component rust-src --target aarch64-unknown-none --target "$musl"; \
    rm /tmp/rustup-init
ARG MICROKIT_VERSION=2.3.1
ARG MICROKIT_SRC_SHA256=67ae034628465c35169c398dd7d9ea61dbe8bd93c7a9adb05b9bb31bae25c22f
ARG SEL4_VERSION=16.0.0
ARG SEL4_SRC_SHA256=d6d2b086e77ba40158dc8460665e4f84a681e8bb682cfb0a1dc344059df48d40
COPY sdk/kozane-board.patch /src/kozane-board.patch
RUN set -eux; \
    cd /src; \
    curl -sSfL -o microkit.tar.gz "https://github.com/seL4/microkit/archive/refs/tags/${MICROKIT_VERSION}.tar.gz"; \
    echo "$MICROKIT_SRC_SHA256  microkit.tar.gz" | sha256sum -c -; \
    curl -sSfL -o sel4.tar.gz "https://github.com/seL4/seL4/archive/refs/tags/${SEL4_VERSION}.tar.gz"; \
    echo "$SEL4_SRC_SHA256  sel4.tar.gz" | sha256sum -c -; \
    tar -xzf microkit.tar.gz; tar -xzf sel4.tar.gz; rm microkit.tar.gz sel4.tar.gz; \
    cd "microkit-${MICROKIT_VERSION}"; \
    patch -p1 < /src/kozane-board.patch; \
    # The kernel's device tree: D2's machine, dumped by the stock QEMU above.
    # dtb-randomness=off: no random kaslr-seed or rng-seed, so the dump is
    # the same on every build (VE27).
    qemu-system-aarch64 -machine virt-9.0,secure=off,virtualization=off,gic-version=3,dtb-randomness=off,dumpdtb=kozane-virt.dtb \
        -cpu cortex-a72 -m 2048 -nographic; \
    python3 build_sdk.py --sel4 "/src/seL4-${SEL4_VERSION}" \
        --boards kozane_virt_aarch64_el1 --configs release,debug \
        --skip-docs --skip-tar; \
    mkdir -p /opt/microkit; \
    mv "release/microkit-sdk-${MICROKIT_VERSION}" /opt/microkit/sdk; \
    # ar records member timestamps: rewrite each archive deterministically.
    find /opt/microkit/sdk -name "*.a" -exec aarch64-none-elf-objcopy --enable-deterministic-archives {} \; ; \
    cp kozane-virt.dtb /opt/microkit/sdk/kozane-virt.dtb; \
    chmod -R a+rX /opt/microkit/sdk

# M10 plan P2: sigsum-go v1.0.0, the differential oracle (D8) and the
# operator's submit and key tools. The official Go release and the sigsum-go
# source are checked by sha256; the modules come from sigsum-go's go.sum
# (`go mod download`) and the build itself runs with no network.
FROM base AS sigsum
RUN apt-get update -q && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
ARG TARGETARCH
ARG GO_VERSION=1.27.3
ARG GO_SHA256_ARM64=a06e99309dbcbdca1a8ccd2282c3ee146e55930886e26b4f1193269587165f49
ARG GO_SHA256_AMD64=65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40
ARG SIGSUM_VERSION=v1.0.0
ARG SIGSUM_SHA256=22c4415fb817c8134e994023714ab68fa1934e56e186a85ad195b1b89d419c72
# GOTOOLCHAIN=local: never fetch another Go toolchain.
ENV PATH=/opt/go/bin:$PATH GOPATH=/opt/gopath GOTOOLCHAIN=local GOFLAGS=-mod=readonly CGO_ENABLED=0
RUN set -eux; \
    case "$TARGETARCH" in \
        arm64) GO_SHA256="$GO_SHA256_ARM64";; \
        amd64) GO_SHA256="$GO_SHA256_AMD64";; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1;; \
    esac; \
    curl -sSfL -o /tmp/go.tar.gz "https://go.dev/dl/go${GO_VERSION}.linux-${TARGETARCH}.tar.gz"; \
    echo "$GO_SHA256  /tmp/go.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/go.tar.gz -C /opt; \
    rm /tmp/go.tar.gz; \
    curl -sSfL -o /tmp/sigsum.tar.gz "https://git.glasklar.is/sigsum/core/sigsum-go/-/archive/${SIGSUM_VERSION}/sigsum-go-${SIGSUM_VERSION}.tar.gz"; \
    echo "$SIGSUM_SHA256  /tmp/sigsum.tar.gz" | sha256sum -c -; \
    mkdir -p /src/sigsum-go; \
    tar -xzf /tmp/sigsum.tar.gz -C /src/sigsum-go --strip-components=1; \
    rm /tmp/sigsum.tar.gz; \
    (cd /src/sigsum-go && go mod download)
RUN --network=none set -eux; \
    cd /src/sigsum-go; \
    mkdir -p /opt/sigsum/bin; \
    for c in sigsum-key sigsum-submit sigsum-verify sigsum-token sigsum-monitor; do \
        go build -trimpath -o "/opt/sigsum/bin/$c" "./cmd/$c"; \
    done; \
    echo "$SIGSUM_VERSION" > /opt/sigsum/SOURCE

FROM base
RUN apt-get update -q && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    git \
    gnupg \
    xz-utils \
    # QEMU runtime libraries (the qemu stage builds it) and U-Boot build tools
    ninja-build \
    pkg-config \
    python3-venv \
    libglib2.0-dev \
    libpixman-1-dev \
    libslirp-dev \
    flex \
    bison \
    # bindgen (sel4-sys)
    libclang-dev \
    # tests
    python3-pexpect \
    iproute2 \
    netcat-openbsd \
    # M2 interop: official userspace WireGuard as the test client
    wireguard-go \
    wireguard-tools \
    iputils-ping \
    python3-cryptography \
    # M3 interop: rosenpass 0.2.3 (oracle stage) links it
    libsodium23 \
    # M4 C9: the constant-time gate runs the harness under memcheck
    valgrind \
    # M5 C8-C14: software TPM for QEMU, and tpm2-tools to provision it and
    # read PCRs (interop oracle)
    swtpm \
    swtpm-tools \
    tpm2-tools \
    # M9 C6: the WireGuard throughput baseline
    iperf3 \
    && rm -rf /var/lib/apt/lists/*

# M5 C8: U-Boot source, built by `make uboot` with the repo's config
# fragment and compiled-in boot command (so changing the command needs no
# image rebuild).
ARG UBOOT_VERSION=2025.01
ARG UBOOT_SHA256=cdef7d507c93f1bbd9f015ea9bc21fa074268481405501945abc6f854d5b686f
# Fedora's lookaside cache holds the same upstream tarball, addressed by its
# sha512: the fallback when denx.de is unreachable. The sha256 pin decides.
ARG UBOOT_SHA512=e22202b568f90de15e4e20317e13d68ce106256eadeeae5017241cdd4a1d133cdfd14297b403c7391bf65d022061ad4e1cbe862c480fddbd13f97b756305f188
RUN set -eux; \
    mkdir -p /opt/u-boot; \
    curl -sSfL --max-time 300 -o /opt/u-boot/u-boot-${UBOOT_VERSION}.tar.bz2 "https://ftp.denx.de/pub/u-boot/u-boot-${UBOOT_VERSION}.tar.bz2" \
        || curl -sSfL -o /opt/u-boot/u-boot-${UBOOT_VERSION}.tar.bz2 "https://src.fedoraproject.org/repo/pkgs/uboot-tools/u-boot-${UBOOT_VERSION}.tar.bz2/sha512/${UBOOT_SHA512}/u-boot-${UBOOT_VERSION}.tar.bz2"; \
    echo "$UBOOT_SHA256  /opt/u-boot/u-boot-${UBOOT_VERSION}.tar.bz2" | sha256sum -c -

ARG TARGETARCH
COPY --from=armgcc /opt/gcc-aarch64-none-elf /opt/gcc-aarch64-none-elf
ENV PATH=/opt/gcc-aarch64-none-elf/bin:$PATH

# M9 plan D2: stock QEMU (the qemu stage).
COPY --from=qemu /opt/qemu /opt/qemu
ENV PATH=/opt/qemu/bin:$PATH

# M9 plan D9, C15: Kozane's own SDK (the sdk stage).
ENV MICROKIT_SDK=/opt/microkit/sdk
COPY --from=sdk /opt/microkit/sdk /opt/microkit/sdk

ARG UID=1000
ARG GID=1000
RUN set -eux; \
    getent group "$GID" || groupadd --gid "$GID" dev; \
    useradd --uid "$UID" --gid "$GID" --create-home dev; \
    # wireguard-go's UAPI socket directory, for the unprivileged test netns.
    install -d -o "$UID" -g "$GID" -m 0700 /var/run/wireguard

USER dev

# The toolchain itself is selected by rust-toolchain.toml in the repo.
ARG RUSTUP_VERSION
ARG RUSTUP_SHA256_ARM64
ARG RUSTUP_SHA256_AMD64
ARG TARGETARCH
RUN set -eux; \
    case "$TARGETARCH" in \
        arm64) host=aarch64-unknown-linux-gnu RUSTUP_SHA256="$RUSTUP_SHA256_ARM64";; \
        amd64) host=x86_64-unknown-linux-gnu RUSTUP_SHA256="$RUSTUP_SHA256_AMD64";; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1;; \
    esac; \
    curl -sSfL -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${host}/rustup-init"; \
    echo "$RUSTUP_SHA256  /tmp/rustup-init" | sha256sum -c -; \
    chmod +x /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --default-toolchain none --profile minimal; \
    rm /tmp/rustup-init; \
    # Pre-create volume mount points so Docker initialises them owned by dev.
    mkdir -p /home/dev/.cargo/registry
ENV PATH=/home/dev/.cargo/bin:$PATH

# Must equal the channel in ../rust-toolchain.toml (checked by tools/check-pins).
ARG PD_TOOLCHAIN=nightly-2026-08-21
RUN rustup toolchain install "$PD_TOOLCHAIN" --profile minimal --component rust-src,rustfmt,clippy

# Kani: verifier binary from crates.io (checksummed via --locked) plus the
# release bundle verified by sha256, so `cargo kani setup` downloads nothing
# except its pinned toolchain through rustup.
ARG KANI_VERSION=0.68.0
ARG KANI_BUNDLE_SHA256_ARM64=0042d2688bf1550270def4a79c96aaeea138631818cb4ab5480120f2d51a942c
ARG KANI_BUNDLE_SHA256_AMD64=32e2b484d73ede0bbf64a2cf0879c4259422497d8aec4ee67d448de9ae7843d3
ARG CARGO_BOLERO_VERSION=0.13.5
ARG CARGO_AUDIT_VERSION=0.22.2
ARG CBINDGEN_VERSION=0.29.4
# Host tools are built with a pinned stable toolchain (no rust-toolchain.toml at build time).
# client/ and host/ pin the same one with rustfmt and clippy for `make client`
# and `make host`, which run without a network: the components come here.
ARG TOOLS_RUST=1.97.1
RUN set -eux; \
    case "$TARGETARCH" in \
        arm64) host=aarch64-unknown-linux-gnu KANI_BUNDLE_SHA256="$KANI_BUNDLE_SHA256_ARM64";; \
        amd64) host=x86_64-unknown-linux-gnu KANI_BUNDLE_SHA256="$KANI_BUNDLE_SHA256_AMD64";; \
        *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1;; \
    esac; \
    rustup toolchain install "$TOOLS_RUST" --profile minimal --component rustfmt,clippy; \
    cargo +"$TOOLS_RUST" install --locked kani-verifier --version "$KANI_VERSION"; \
    curl -sSfL -o /tmp/kani.tar.gz "https://github.com/model-checking/kani/releases/download/kani-${KANI_VERSION}/kani-${KANI_VERSION}-${host}.tar.gz"; \
    echo "$KANI_BUNDLE_SHA256  /tmp/kani.tar.gz" | sha256sum -c -; \
    cargo +"$TOOLS_RUST" kani setup --use-local-bundle /tmp/kani.tar.gz; \
    rm /tmp/kani.tar.gz; \
    cargo +"$TOOLS_RUST" install --locked cargo-bolero --version "$CARGO_BOLERO_VERSION"; \
    cargo +"$TOOLS_RUST" install --locked cargo-audit --version "$CARGO_AUDIT_VERSION"; \
    # M9 C9: the C header of the client FFI
    cargo +"$TOOLS_RUST" install --locked cbindgen --version "$CBINDGEN_VERSION"

COPY --from=rosenpass-oracle /opt/rosenpass-master /opt/rosenpass-master
COPY --from=rosenpass-oracle /opt/rosenpass-023 /opt/rosenpass-023
COPY --from=advisory-db /opt/advisory-db /opt/advisory-db

# Verus runs with its own pinned stable toolchain (plus rustc-dev and
# llvm-tools), selected per call with RUSTUP_TOOLCHAIN; the project's
# rust-toolchain.toml stays on the PD nightly.
ARG VERUS_RUST=1.98.1
RUN rustup toolchain install "$VERUS_RUST" --profile minimal --component rustc-dev,llvm-tools
COPY --from=verus /opt/verus /opt/verus
# The sources of Verus's syn and prettyplease forks, beside the other
# verified sources, for the C5 pairing check (M5 plan C5).
COPY --from=verus /src/verus/dependencies/syn /opt/verus/syn
COPY --from=verus /src/verus/dependencies/prettyplease /opt/verus/prettyplease

# M10 plan P2: sigsum-go (the sigsum stage), and ssh-keygen for the monitor's
# owner-signed release acks (C6). Appended last so the layers above stay
# cached.
COPY --from=sigsum /opt/sigsum /opt/sigsum
ENV PATH=/opt/sigsum/bin:$PATH
USER root
RUN apt-get update -q && apt-get install -y --no-install-recommends openssh-client \
    && rm -rf /var/lib/apt/lists/*
USER dev

WORKDIR /work
