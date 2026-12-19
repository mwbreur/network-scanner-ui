# syntax=docker/dockerfile:1
#
# Headless companion image for network-scanner-ui.
# Runs the `--scan` CLI mode (issue #47/#69): one scan, JSON report on stdout,
# exit 0/1 — designed for cron/systemd timers/Task Scheduler and containers.
# The GUI is NOT containerized here: scanning uses the host network stack
# (ARP tables, local interfaces, resolver), so run with --network=host and
# --cap-add=NET_RAW on the host you want to survey.

# ---- Stage 1: frontend build (produces dist/ for tauri-build) ---------------
# Base image digest-pinned for reproducible builds (#130.4): node:22-bookworm-slim
# as of 2026-12-19. Refresh the digest deliberately when bumping the Node line.
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS frontend
WORKDIR /build
# Dependency layer first (#130.2): only the package manifests are copied before
# `npm ci`, so source edits no longer bust the dependency-install layer —
# every source-only edit reuses the cached `npm ci`.
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

# ---- Stage 2: Rust release builder ------------------------------------------
# debian:bookworm-slim digest-pinned (#130.4) as of 2026-12-19.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget file \
    build-essential pkg-config libssl-dev libxdo-dev \
    libgtk-3-dev libwebkit2gtk-4.1-dev \
    libayatana-appindicator3-dev librsvg2-dev patchelf \
 && rm -rf /var/lib/apt/lists/*
ENV CARGO_HOME=/cargo RUSTUP_HOME=/rustup
# Toolchain pinned instead of floating `stable` (#130.4): the crate graph is
# locked via --locked, but the compiler itself was not — builds were not
# reproducible across rustc releases. 1.100.1 = stable at time of writing;
# bump deliberately and keep CI (dtolnay/rust-toolchain@stable) in step.
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --default-toolchain 1.100.1 --profile minimal
ENV PATH="/cargo/bin:$PATH"
WORKDIR /work
COPY src-tauri ./src-tauri
COPY --from=frontend /build/dist ./dist
RUN cargo build --release --locked --manifest-path src-tauri/Cargo.toml

# ---- Stage 3: slim runtime ---------------------------------------------------
# debian:bookworm-slim digest-pinned (#130.4) as of 2026-12-19.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libwebkit2gtk-4.1-0 libgtk-3-0 \
    libayatana-appindicator3-1 librsvg2-2 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /work/src-tauri/target/release/network-scanner-ui \
     /usr/local/bin/network-scanner-ui
# Run unprivileged (#130.1): the headless scan reads the host network stack
# and writes JSON to stdout — root was never needed. NET_RAW/--network=host
# are container-level grants and work for any UID inside the container.
RUN useradd --system --uid 1000 --create-home --shell /usr/sbin/nologin scanner
USER scanner
# Default action: one headless scan. Override args as needed, e.g.
#   docker run --rm --network=host --cap-add=NET_RAW \
#     ghcr.io/mwbreur/network-scanner-ui:v0.1.0 \
#     --scan --subnet 192.168.1.0/24 --ports 22,80,443
ENTRYPOINT ["network-scanner-ui"]
CMD ["--scan"]