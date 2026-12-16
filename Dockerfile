# syntax=docker/dockerfile:1
#
# Headless companion image for network-scanner-ui.
# Runs the `--scan` CLI mode (issue #47/#69): one scan, JSON report on stdout,
# exit 0/1 — designed for cron/systemd timers/Task Scheduler and containers.
# The GUI is NOT containerized here: scanning uses the host network stack
# (ARP tables, local interfaces, resolver), so run with --network=host and
# --cap-add=NET_RAW on the host you want to survey.

# ---- Stage 1: frontend build (produces dist/ for tauri-build) ---------------
FROM node:22-bookworm-slim AS frontend
WORKDIR /build
COPY . .
RUN npm ci && npm run build

# ---- Stage 2: Rust release builder ------------------------------------------
FROM debian:bookworm-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget file \
    build-essential pkg-config libssl-dev libxdo-dev \
    libgtk-3-dev libwebkit2gtk-4.1-dev \
    libayatana-appindicator3-dev librsvg2-dev patchelf \
 && rm -rf /var/lib/apt/lists/*
ENV CARGO_HOME=/cargo RUSTUP_HOME=/rustup
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --default-toolchain stable --profile minimal
ENV PATH="/cargo/bin:$PATH"
WORKDIR /work
COPY src-tauri ./src-tauri
COPY --from=frontend /build/dist ./dist
RUN cargo build --release --locked --manifest-path src-tauri/Cargo.toml

# ---- Stage 3: slim runtime ---------------------------------------------------
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libwebkit2gtk-4.1-0 libgtk-3-0 \
    libayatana-appindicator3-1 librsvg2-2 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /work/src-tauri/target/release/network-scanner-ui \
     /usr/local/bin/network-scanner-ui
# Default action: one headless scan. Override args as needed, e.g.
#   docker run --rm --network=host --cap-add=NET_RAW \
#     ghcr.io/mwbreur/network-scanner-ui:v0.1.0 \
#     --scan --subnet 192.168.1.0/24 --ports 22,80,443
ENTRYPOINT ["network-scanner-ui"]
CMD ["--scan"]