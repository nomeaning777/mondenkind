# The devcontainer CLI, for `mondenkind local up` on a machine that has none: run with the
# machine's Docker socket and the repository at the same paths as outside. Built on the user's
# machine, from this file alone.
FROM docker:29-cli@sha256:cc8dfc3346c62e18fef4a763004e6a4a09edbe23c2796b5a531bc416fea27439

RUN apk add --no-cache bash git nodejs npm
# renovate: datasource=npm depName=@devcontainers/cli
ARG DEVCONTAINERS_CLI_VERSION=0.93.0
RUN npm install --global "@devcontainers/cli@$DEVCONTAINERS_CLI_VERSION" \
  && npm cache clean --force

# Whoever runs it, whom the CLI asks the name of.
ARG UID
ARG GID
RUN grep -q "^[^:]*:[^:]*:$UID:" /etc/passwd \
  || echo "user:x:$UID:$GID::/tmp:/bin/sh" >> /etc/passwd
ENTRYPOINT []
