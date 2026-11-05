FROM lukemathwalker/cargo-chef:latest-rust-1 AS chef
WORKDIR /app

FROM chef AS planner

COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder

COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json

COPY . .
RUN cargo build --release --locked -p mondenkind-proxybox

FROM debian:trixie-slim AS runtime

# libcap2-bin provides setcap, so that the server can bind port 53 without running as root.
RUN apt-get update \
  && apt-get install -y --no-install-recommends libcap2-bin \
  && rm -rf /var/lib/apt/lists/* \
  && groupadd --system mondenkind \
  && useradd --system --gid mondenkind --no-create-home --shell /usr/sbin/nologin mondenkind \
  && mkdir -p /etc/mondenkind

COPY --from=builder /app/target/release/mondenkind-proxybox /usr/local/bin/mondenkind-proxybox
RUN setcap cap_net_bind_service=+ep /usr/local/bin/mondenkind-proxybox

USER mondenkind
# The configuration is expected at /etc/mondenkind/proxybox.toml; mount it there.
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["mondenkind-proxybox"]
CMD ["run"]
