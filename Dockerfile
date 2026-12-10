# Every base image is named by its tag and a digest, so that a commit builds from the same
# images whenever it is built: tags are pushed again, the versioned ones too. The digest is the
# one of the tag's multi-platform index, not one platform's, so that every platform a release
# is built for finds its image. The tag is there to be read, and for Renovate to update along
# with the digest (docs/release.md).

# Rust is the version mise.toml names, so that a release is built with the toolchain the
# checks ran with; change both together (`mise run dockerfile-versions` fails while they
# differ). Debian is trixie, as the runtime image is, so that the binaries need no newer glibc
# than it has.
FROM rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS chef

# cargo-chef, which lets the dependencies be built in a layer of their own (cook below), at a
# version named here: this layer is built again only when it or the base image changes.
# Renovate updates it by the comment below, which has to be the line right above.
# renovate: datasource=crate depName=cargo-chef
ARG CARGO_CHEF_VERSION=0.1.78
RUN cargo install --locked cargo-chef --version "$CARGO_CHEF_VERSION"
WORKDIR /app

FROM chef AS planner

COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder

# The CLI is built a second time below, as a static musl binary, for ProxyBox to hand to
# environments whatever their libc. Its target follows the platform being built: TARGETARCH
# is Docker's name for it (amd64, arm64). Written down here once, with the target added: this
# layer depends on the platform alone, not on the recipe or the source.
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64|"") arch=x86_64 ;; \
      arm64) arch=aarch64 ;; \
      *) echo "no musl target known for $TARGETARCH" >&2; exit 1 ;; \
    esac \
  && echo "$arch-unknown-linux-musl" > /musl-target \
  && rustup target add "$arch-unknown-linux-musl"

# The dependencies, of the workspace and of the musl CLI, each in a layer of its own, which is
# built again only when the recipe changes (Cargo.toml and Cargo.lock, that is), not the
# source.
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json \
      --target "$(cat /musl-target)" -p mondenkind-cli

COPY . .
RUN cargo build --release --locked -p mondenkind-proxybox -p mondenkind-cli

# The musl CLI, placed as dist/<os>-<arch>/mondenkind, which is how `GET /v1/cli/<os>/<arch>`
# finds it.
RUN target=$(cat /musl-target) \
  && cargo build --release --locked --target "$target" -p mondenkind-cli \
  && mkdir -p "dist/linux-${target%%-*}" \
  && cp "target/$target/release/mondenkind" "dist/linux-${target%%-*}/mondenkind"

# The environment CLI on its own; also the source of the binary for the sandbox below.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS cli

COPY --from=builder /app/target/release/mondenkind /usr/local/bin/mondenkind
ENTRYPOINT ["mondenkind"]

# An isolated environment for examples/compose: the tools an agent typically needs, plus the
# CLI, and nothing that lets it out.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS sandbox

RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    ca-certificates curl dnsutils git jq libatomic1 nodejs npm openssh-client python3 \
  && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/mondenkind /usr/local/bin/mondenkind
WORKDIR /work
CMD ["sleep", "infinity"]

# For examples/compose: sets up redirection in ProxyBox's network namespace and the default
# route in the sandbox's, then exits. Keeps NET_ADMIN out of the images that stay running.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS netfilter

RUN apk add --no-cache iptables iproute2

# The Tailscale side of ProxyBox: a Go daemon on tsnet that ProxyBox runs as its child
# (docs/tailscale.md). Static, so that it needs nothing of the runtime image. Go is the version
# mise.toml names, as Rust is above; change both together.
FROM golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS gobuilder
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETARCH
RUN CGO_ENABLED=0 GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" \
      -o /out/mondenkind-tailnetd ./cmd/mondenkind-tailnetd

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime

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
# The CLI builds ProxyBox hands to environments ([api] dist_dir). A release attaches the one
# of each architecture, taken out of here (.github/workflows/release.yml).
COPY --from=builder /app/dist /usr/share/mondenkind/dist

USER mondenkind
# The configuration is expected at /etc/mondenkind/proxybox.toml; mount it there. The store
# lives in /var/lib/mondenkind; mount a volume there so that approvals survive restarts.
VOLUME /var/lib/mondenkind
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["mondenkind-proxybox"]
CMD ["run"]
