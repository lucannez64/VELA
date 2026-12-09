# syntax=docker/dockerfile:1
#
# VELA server image (used by Coolify's Dockerfile build pack).
# Build context is the repository root.

# ---- web build stage: the ephemeral web vault SPA (wasm core + Vite bundle) ----
# rust:1-bookworm, manifest-list digest resolved 2026-11-04.
FROM rust:1-bookworm@sha256:c9155318d07341301a78b45ecdd81af2e43b8b297d64e8fd4c5e80d7735607c3 AS web
# Toolchain versions are pinned so upstream install scripts can't silently
# change what lands in the image.
ARG BUN_VERSION=1.2.19
ARG WASM_PACK_VERSION=0.13.1
# bun (JS toolchain), wasm-pack (prebuilt tarball), and the wasm target.
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates unzip brotli \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL https://bun.sh/install | bash -s -- "bun-v${BUN_VERSION}" \
 && curl -fsSL "https://github.com/rustwasm/wasm-pack/releases/download/v${WASM_PACK_VERSION}/wasm-pack-v${WASM_PACK_VERSION}-x86_64-unknown-linux-musl.tar.gz" \
      | tar -xz --strip-components=1 -C /usr/local/bin \
      "wasm-pack-v${WASM_PACK_VERSION}-x86_64-unknown-linux-musl/wasm-pack" \
 && rustup target add wasm32-unknown-unknown
ENV PATH="/root/.bun/bin:${PATH}"
WORKDIR /src
# Install JS deps before copying Rust/TS sources so edits don't bust node_modules.
COPY webVELA/package.json webVELA/bun.lock webVELA/
RUN --mount=type=cache,target=/root/.bun/install/cache \
    cd /src/webVELA && bun install --frozen-lockfile
# vela-wasm-bridge depends on vela-crypto, vela-core and vela-sync-policy
# (the verified download admission, U-27).
COPY libVELA/vela-crypto/ libVELA/vela-crypto/
COPY libVELA/vela-sync-policy/ libVELA/vela-sync-policy/
COPY libVELA/vela-client-recovery-policy/ libVELA/vela-client-recovery-policy/
COPY libVELA/vela-client-share-policy/ libVELA/vela-client-share-policy/
COPY libVELA/vela-core/ libVELA/vela-core/
COPY libVELA/vela-wasm-bridge/ libVELA/vela-wasm-bridge/
# webVELA/src/vela.ts imports the shared catalogue for Rust-produced text.
COPY i18n/ i18n/
COPY webVELA/ webVELA/
WORKDIR /src/webVELA
RUN --mount=type=cache,id=vela-web-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=vela-web-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=vela-web-target,target=/src/libVELA/vela-wasm-bridge/target,sharing=locked \
    bun run build:all \
 && find /src/webVELA/dist -type f \( -name '*.js' -o -name '*.css' -o -name '*.wasm' -o -name '*.svg' -o -name '*.html' -o -name '*.json' \) \
      -exec brotli -f -k -q 11 {} + \
      -exec gzip -f -k -9 {} +

# ---- server build stage ----
# rust:1-bookworm, manifest-list digest resolved 2026-11-04.
FROM rust:1-bookworm@sha256:c9155318d07341301a78b45ecdd81af2e43b8b297d64e8fd4c5e80d7735607c3 AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang lld \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# Copy only what the server workspace needs, preserving the relative layout that
# vela-server's Cargo.toml expects: vela-crypto = { path = "../../libVELA/vela-crypto" }.
COPY serverVELA/ serverVELA/
COPY libVELA/vela-crypto/ libVELA/vela-crypto/
# vela-crypto depends on vela-sync-policy (shared download admission, N2).
COPY libVELA/vela-sync-policy/ libVELA/vela-sync-policy/
COPY libVELA/vela-client-recovery-policy/ libVELA/vela-client-recovery-policy/
COPY libVELA/vela-client-share-policy/ libVELA/vela-client-share-policy/
WORKDIR /src/serverVELA
# The workspace release profile uses fat LTO + codegen-units=1, whose final link
# can need >2 GB — too much for small home servers. Relax it for the container
# build (negligible runtime impact for this workload). Override via build args on
# a bigger builder to restore fat LTO.
ARG CARGO_PROFILE_RELEASE_LTO=false
ARG CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
ENV CARGO_PROFILE_RELEASE_LTO=${CARGO_PROFILE_RELEASE_LTO} \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CARGO_PROFILE_RELEASE_CODEGEN_UNITS} \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=clang \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Clink-arg=-fuse-ld=lld"
RUN --mount=type=cache,id=vela-server-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=vela-server-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=vela-server-target,target=/src/serverVELA/target,sharing=locked \
    cargo build --release -p vela-server \
 && mkdir -p /out \
 && cp /src/serverVELA/target/release/vela-server /out/vela-server

# ---- runtime stage ----
# debian:bookworm-slim, manifest-list digest resolved 2026-11-04.
FROM debian:bookworm-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3 AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates gosu \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin vela
COPY --from=build /out/vela-server /usr/local/bin/vela-server
# The built SPA, served same-origin by the server when WEB_DIR is set.
COPY --from=web /src/webVELA/dist /usr/local/share/vela-web
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
 && mkdir -p /var/lib/vela && chown vela:vela /var/lib/vela
# Production-hardened defaults for the Coolify + Cloudflare Tunnel deployment:
# - VELA_PRODUCTION enables HTTPS enforcement (satisfied by the tunnel's
#   X-Forwarded-Proto / CF-Visitor headers) and rejects wildcard CORS.
# - TRUST_PROXY_HEADERS + TRUSTED_PROXY_CIDRS cover same-host cloudflared
#   (127.0.0.1) and Coolify/Docker bridge networks, so the server resolves the
#   REAL client IP from CF-Connecting-IP / X-Forwarded-For for rate limiting —
#   the operator never shares the 127.0.0.1 bucket with an attacker.
# - The PASETO keypair auto-persists to DATA_DIR (0600), so sessions survive
#   restarts with no env var and no manual step.
# DATA_DIR points at the Coolify persistent volume mounted here at runtime.
# WEBAUTHN_RP_ID / WEBAUTHN_RP_ORIGIN / CORS_ORIGINS still come from Coolify
# environment variables (your domain); anything set there overrides these.
ENV DATA_DIR=/var/lib/vela \
    LISTEN_ADDR=0.0.0.0:8443 \
    WEB_DIR=/usr/local/share/vela-web \
    VELA_PRODUCTION=true \
    TRUST_PROXY_HEADERS=true \
    TRUSTED_PROXY_CIDRS="127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8"
EXPOSE 8443
# Starts as root only to fix DATA_DIR ownership, then drops to the vela user.
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["serve"]
