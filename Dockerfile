# Rust is the version mise.toml names, so that a release is built with the toolchain the
# checks ran with; change both together. Debian is trixie, as the runtime image is, so that
# the binaries need no newer glibc than it has.
FROM lukemathwalker/cargo-chef:0.1.78-rust-1.99.1-trixie AS chef
WORKDIR /app

FROM chef AS planner

COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder

COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json

COPY . .
RUN cargo build --release --locked -p mondenkind-proxybox -p mondenkind-cli

# The CLI once more as a static musl binary, for ProxyBox to hand to environments whatever
# their libc: placed as dist/<os>-<arch>/mondenkind, which is how `GET /v1/cli/<os>/<arch>`
# finds it. TARGETARCH is Docker's name for the platform being built (amd64, arm64).
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64|"") arch=x86_64 ;; \
      arm64) arch=aarch64 ;; \
      *) echo "no musl target known for $TARGETARCH" >&2; exit 1 ;; \
    esac \
  && rustup target add "$arch-unknown-linux-musl" \
  && cargo build --release --locked --target "$arch-unknown-linux-musl" -p mondenkind-cli \
  && mkdir -p "dist/linux-$arch" \
  && cp "target/$arch-unknown-linux-musl/release/mondenkind" "dist/linux-$arch/mondenkind"

# The static CLI builds alone, as <os>-<arch>/mondenkind: what a release attaches, the same
# bytes as ProxyBox hands to environments. Written out rather than run:
# `docker build --target dist --output type=local,dest=out .` puts them in out/.
FROM scratch AS dist

COPY --from=builder /app/dist /

# The environment CLI on its own; also the source of the binary for the sandbox below.
FROM debian:trixie-slim AS cli

COPY --from=builder /app/target/release/mondenkind /usr/local/bin/mondenkind
ENTRYPOINT ["mondenkind"]

# An isolated environment for examples/compose: the tools an agent typically needs, plus the
# CLI, and nothing that lets it out.
FROM debian:trixie-slim AS sandbox

RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    ca-certificates curl dnsutils git jq libatomic1 nodejs npm openssh-client python3 \
  && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/mondenkind /usr/local/bin/mondenkind
WORKDIR /work
CMD ["sleep", "infinity"]

# For examples/compose: sets up redirection in ProxyBox's network namespace and the default
# route in the sandbox's, then exits. Keeps NET_ADMIN out of the images that stay running.
FROM alpine:3.21 AS netfilter

RUN apk add --no-cache iptables iproute2

# The Tailscale side of ProxyBox: a Go daemon on tsnet that ProxyBox runs as its child
# (docs/tailscale.md). Static, so that it needs nothing of the runtime image.
FROM golang:1.27.3-trixie AS gobuilder
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETARCH
RUN CGO_ENABLED=0 GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" \
      -o /out/mondenkind-tailnetd ./cmd/mondenkind-tailnetd

FROM debian:trixie-slim AS runtime

# Where GHCR links the published image to.
LABEL org.opencontainers.image.source="https://github.com/nomeaning777/mondenkind"

# ca-certificates gives ProxyBox the roots it verifies origins with on intercepted hosts. The
# user's ids are fixed so that a pod can name them (examples/kubevirt sets fsGroup to 10001).
# The binary carries no file capability: port 53 is bound as an unprivileged port, which the
# runtime allows with the sysctl net.ipv4.ip_unprivileged_port_start=0 (examples/compose and
# examples/kubevirt set it). A file capability would make every container that runs the
# binary with its capabilities dropped fail to exec it.
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && groupadd --system --gid 10001 mondenkind \
  && useradd --system --uid 10001 --gid mondenkind --no-create-home --shell /usr/sbin/nologin mondenkind \
  && mkdir -p /etc/mondenkind /var/lib/mondenkind /run/mondenkind \
  && chown mondenkind:mondenkind /var/lib/mondenkind /run/mondenkind

COPY --from=builder /app/target/release/mondenkind-proxybox /usr/local/bin/mondenkind-proxybox
COPY --from=gobuilder /out/mondenkind-tailnetd /usr/local/bin/mondenkind-tailnetd
# The CLI builds ProxyBox hands to environments ([api] dist_dir).
COPY --from=builder /app/dist /usr/share/mondenkind/dist

USER mondenkind
# The configuration is expected at /etc/mondenkind/proxybox.toml; mount it there. The store
# lives in /var/lib/mondenkind; mount a volume there so that approvals survive restarts.
VOLUME /var/lib/mondenkind
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["mondenkind-proxybox"]
CMD ["run"]
