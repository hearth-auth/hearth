# syntax=docker/dockerfile:1.6
#
# Hearth — multi-stage build.
#
# Stage 1 ("builder"): compile the release binary on top of the official Rust
# image. Debian (not Alpine) because Hearth links against glibc via `ring` /
# `rustls` and the stdlib — Alpine/musl compiles, but the extra yak-shaving
# (musl-dev, cc-variants, `cargo build --target`) isn't worth the ~10 MB image
# savings for local dev.
#
# Stage 2 ("runtime"): copy the binary onto a minimal `debian:bookworm-slim`
# base, drop privileges to UID 10001, and run
# `hearth serve -c /etc/hearth/hearth.yaml` under tini.
#
# The binary is dynamically linked against glibc — that is why the runtime base
# is Debian and not `scratch`, and it is the same reason stage 1 gives for
# choosing Debian over Alpine two lines above.
#
# Build context is trimmed by `.dockerignore` (sibling file), which excludes
# target/, .git/, docs/ (bar the two OpenAPI files the build copies), the SDK
# node_modules trees and the local data directory.
#
# Expect roughly 22 MB from a clean checkout. A working tree streams an order
# of magnitude more, because .dockerignore does not exclude ui/tailwindcss,
# sdks/python/.venv or sdks/php/vendor.

# -----------------------------------------------------------------------------
# Stage 1: builder
# -----------------------------------------------------------------------------
# Pinned to 1.89. The MSRV is whatever Cargo.toml's `rust-version` says, and it
# is enforced, not aspirational: ci.yml's `msrv` job builds the whole workspace
# at exactly that toolchain on every PR. This image is newer than the MSRV
# because transitive deps (e.g. ureq-proto) require edition 2024, stabilized in
# Rust 1.85. Bump this tag in lockstep with the host toolchain when deps move.
# scripts/check-dockerfile-claims.sh fails if this stage drops below the MSRV,
# or if a comment here quotes an MSRV that is not the declared one (§4.8#15).
#
# Supply-chain hardening: pinned by both tag and digest.
# To re-pin after a base-image upgrade:
#   docker pull rust:1.89-slim-bookworm && \
#   docker inspect rust:1.89-slim-bookworm --format '{{index .RepoDigests 0}}'
FROM rust:1.89-slim-bookworm@sha256:d7fc7de78bb8c1469933aeecbf801314d30d7d6e9f0578bba4cfa285bfa37fe6 AS builder

# Build-time deps:
#   - protobuf-compiler: `build.rs` calls `tonic_prost_build::compile_protos`,
#     which shells out to `protoc`. Without it the build fails at the "compile
#     protos" step before a single .rs file is touched.
#   - libprotobuf-dev: provides the protobuf well-known type (WKT) .proto
#     sources at /usr/include/google/protobuf/ (descriptor.proto, etc.).
#     On Debian these are split from the compiler package; on Ubuntu they ship
#     together. `build.rs` looks for WKTs in /usr/include as a fallback when
#     the buf module cache is absent (which it always is inside Docker).
#   - pkg-config: cargo convention for native-dep crates even though we avoid
#     the big ones. No libssl-dev: TLS is rustls with the `ring` provider, so
#     OpenSSL is never linked. The crypto is not all Rust, though — `ring`
#     bundles C and assembly, and `aws-lc-rs` compiles AWS-LC (C) for rcgen's
#     RSA key generation. Both build from vendored source using the toolchain
#     already in this image, so no system crypto package is needed.
#   - ca-certificates: so cargo can fetch from crates.io over HTTPS.
#   - git: a handful of crates pull git metadata during `build.rs`.
#   - make: `tikv-jemalloc-sys` builds jemalloc, the binary's allocator, from
#     its C source with `configure` and `make`.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        protobuf-compiler \
        libprotobuf-dev \
        pkg-config \
        ca-certificates \
        git \
        make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Copy all sources. BuildKit cache mounts on the cargo registry and target
# directory persist compiled dep artifacts across builds, so unchanged
# dependencies are never recompiled regardless of which source files changed.
# Cargo.lock is gitignored in this repo; if absent, cargo generates one into
# the cache mount on first build and reuses it on subsequent builds.
COPY Cargo.toml Cargo.lock ./
COPY simulation/Cargo.toml simulation/Cargo.toml
COPY build.rs ./
COPY proto ./proto
COPY src ./src
COPY simulation ./simulation
COPY test-support ./test-support
COPY xtask ./xtask
COPY verification ./verification
COPY templates ./templates
# openapi.json and openapi.supplement.yaml are embedded via include_str!() in
# src/protocol/web/openapi.rs — they must be present at compile time.
# .dockerignore un-excludes them from the docs/ exclusion rule.
COPY docs/api/openapi.json docs/api/openapi.supplement.yaml docs/api/
COPY benches ./benches
# hearth.example.yaml is embedded at compile time via include_str!() in src/ —
# must be in the build context. Unlike hearth.yaml (runtime secrets), the
# example config contains no credentials and is safe to include.
COPY hearth.example.yaml ./
# vendor/swagger-ui-*/ is embedded via include_str!() in
# src/protocol/web/openapi.rs — must be present at compile time.
COPY vendor ./vendor

# Thread the release version into the compiled binary. The build context has
# no .git (`.dockerignore` strips it), so build.rs cannot `git describe` here;
# without an explicit version the binary inside the published image reports
# Cargo.toml's stale fallback (audit 2026-08-28 §4.8#11, §4.12#5). CI passes
# BUILD_VERSION=<git tag>; a non-release value (the `dev` default, `pr-N`)
# deliberately leaves HEARTH_RELEASE_VERSION unset, and build.rs warns loudly.
ARG BUILD_VERSION=dev
# jemalloc fixes its page size at build time, and a jemalloc built for 4 KiB
# pages does not start on an arm64 kernel with 64 KiB pages. Built for 64 KiB,
# it runs on both. BuildKit sets TARGETARCH.
ARG TARGETARCH
# `dev-endpoints` is not a default feature, so `/admin/bootstrap`, the `/dev/seed-*`
# family and the hard-coded `admin@hearth.test` password are not compiled into the
# shipped binary at all (audit §4.7#2, task 20.1). `--no-default-features` is kept
# as belt-and-braces: should anything ever be added to `default`, this image still
# builds the minimal set. The runtime `dev_mode` check and the per-request loopback
# guard remain as defence in depth for anyone who opts in to the feature.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/build/target \
    case "$BUILD_VERSION" in \
        v[0-9]*) export HEARTH_RELEASE_VERSION="${BUILD_VERSION#v}" ;; \
        [0-9]*)  export HEARTH_RELEASE_VERSION="$BUILD_VERSION" ;; \
        *)       echo "BUILD_VERSION='$BUILD_VERSION' is not a release version;" \
                      "the binary will report the Cargo.toml fallback" ;; \
    esac \
    && case "$TARGETARCH" in \
        arm64) export JEMALLOC_SYS_WITH_LG_PAGE=16 ;; \
    esac \
    && cargo build --release --no-default-features --bin hearth \
    && strip target/release/hearth \
    && cp target/release/hearth /tmp/hearth

# -----------------------------------------------------------------------------
# Stage 2: runtime
# -----------------------------------------------------------------------------
# Pinning by digest is the strongest supply-chain control available for base
# images. The tag below is kept for human readability; the digest is the
# authoritative lock. Re-pin after every intentional base-image upgrade:
#   docker pull debian:bookworm-slim
#   docker inspect debian:bookworm-slim --format '{{index .RepoDigests 0}}'
FROM debian:bookworm-slim@sha256:67b30a61dc87758f0caf819646104f29ecbda97d920aaf5edc834128ac8493d3 AS runtime

# Runtime deps:
#   - ca-certificates: for outbound TLS (SMTP relay, remote IdPs, webhook
#     targets). Required even though Hearth itself terminates TLS via rustls —
#     the server side uses loaded certs, but any outbound call uses the system
#     trust store.
#   - wget: used by the Docker HEALTHCHECK. bookworm-slim ships it by default
#     in some builds but not all; install explicitly to avoid surprises.
#   - tini: tiny PID 1 that reaps zombies and forwards signals. `hearth serve`
#     already handles SIGTERM cleanly, but tini costs ~200 KB and gives us
#     correct behaviour under `docker stop` (10s grace → SIGKILL) with zero
#     application code changes.
#
# `apt-get upgrade` runs because the base image is pinned by digest: the pin
# buys reproducibility, and the cost is that the layer's packages freeze on the
# day the digest was taken. Trivy scans the final image and fails the build on
# CRITICAL/HIGH with a fix available, which is exactly what a frozen base
# accumulates — libgnutls30 (pulled in by wget) and libpcre2 were the first to
# trip it. Upgrading at build time patches those without unpinning the digest.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        wget \
        tini \
    && rm -rf /var/lib/apt/lists/*

# Non-root user. UID 10001 is outside the system UID range (<1000) and unlikely
# to collide with host users bind-mounted into the container.
RUN groupadd --system --gid 10001 hearth \
    && useradd --system --uid 10001 --gid hearth --no-create-home --shell /usr/sbin/nologin hearth \
    && mkdir -p /var/lib/hearth /etc/hearth \
    && chown -R hearth:hearth /var/lib/hearth /etc/hearth

COPY --from=builder --chmod=0555 /tmp/hearth /usr/local/bin/hearth

USER 10001:10001
WORKDIR /var/lib/hearth

# OCI standard labels: bind the image to a source revision for auditability.
# BUILD_VERSION and BUILD_REVISION are optional build-args; CI should pass them.
ARG BUILD_VERSION=dev
ARG BUILD_REVISION=unknown
LABEL org.opencontainers.image.title="Hearth" \
      org.opencontainers.image.description="Purpose-built identity database: authentication, authorization, and session management" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${BUILD_VERSION}" \
      org.opencontainers.image.revision="${BUILD_REVISION}"

EXPOSE 8420

# /readyz performs a genuine storage probe (WAL + memtable ready) rather than
# a process-alive ping (/health is always-200). Using /readyz means Docker /
# Compose will not mark the container healthy — and therefore will not route
# traffic to it — until storage is fully initialised.
#
# The probe URL is HEARTH_HEALTHCHECK_URL, so it can follow the listener:
#   - plaintext (TLS terminated by a proxy): the default below;
#   - direct TLS (server.tls_cert_path set):
#       docker run -e HEARTH_HEALTHCHECK_URL=https://127.0.0.1:8420/readyz ...
#   - a different server.port: change the port in the URL.
# `--no-check-certificate` is deliberate: the probe targets 127.0.0.1, which
# the certificate never names, and it only asks "is this process ready".
# Limitation: the listener must accept connections on 127.0.0.1, i.e.
# server.bind_address must be 0.0.0.0, ::, or 127.0.0.1 — a bind to one
# specific non-loopback address makes the check fail. The hearth server itself
# does not read this variable.
ENV HEARTH_HEALTHCHECK_URL=http://127.0.0.1:8420/readyz
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD wget -q -O /dev/null --no-check-certificate --no-hsts "$HEARTH_HEALTHCHECK_URL" || exit 1

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/hearth"]
CMD ["serve", "-c", "/etc/hearth/hearth.yaml"]
