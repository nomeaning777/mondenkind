FROM lukemathwalker/cargo-chef:latest-rust-1 AS chef
WORKDIR /app

FROM chef AS planner

COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder

COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json

COPY . .
RUN cargo build --release --locked -p mondenkind-proxybox -p mondenkind-cli

# The environment CLI on its own; also the source of the binary for the sandbox below.
FROM debian:trixie-slim AS cli

COPY --from=builder /app/target/release/mondenkind /usr/local/bin/mondenkind
ENTRYPOINT ["mondenkind"]

# An isolated environment for examples/compose: the tools an agent typically needs, plus the
# CLI, and nothing that lets it out.
FROM debian:trixie-slim AS sandbox

RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    ca-certificates curl dnsutils git jq nodejs npm python3 \
  && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/mondenkind /usr/local/bin/mondenkind
WORKDIR /work
CMD ["sleep", "infinity"]

# For examples/compose: sets up redirection in ProxyBox's network namespace and the default
# route in the sandbox's, then exits. Keeps NET_ADMIN out of the images that stay running.
FROM alpine:3.21 AS netfilter

RUN apk add --no-cache iptables iproute2

FROM debian:trixie-slim AS runtime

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
  && mkdir -p /etc/mondenkind /var/lib/mondenkind \
  && chown mondenkind:mondenkind /var/lib/mondenkind

COPY --from=builder /app/target/release/mondenkind-proxybox /usr/local/bin/mondenkind-proxybox

USER mondenkind
# The configuration is expected at /etc/mondenkind/proxybox.toml; mount it there. The store
# lives in /var/lib/mondenkind; mount a volume there so that approvals survive restarts.
VOLUME /var/lib/mondenkind
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["mondenkind-proxybox"]
CMD ["run"]
