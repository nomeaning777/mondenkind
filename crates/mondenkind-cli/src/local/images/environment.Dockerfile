# The environment `mondenkind local up` makes for a repository without a devcontainer.json:
# what a coding agent commonly needs, Claude Code and Codex, and an SSH server. Built on the
# user's machine, from this file alone, for a user with their ids, so that what is written to
# the repository inside is theirs outside.
FROM node:24-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7

# The SSH host keys the package makes would be the same in every container of the image; the
# server is started with one that `mondenkind local` made.
RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    bash-completion ca-certificates curl file gh git jq less libatomic1 make openssh-client \
    openssh-server patch procps python3 python3-venv ripgrep sudo unzip vim-tiny xz-utils \
  && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*

# `node` is the image's own user, often with the very ids asked for. sudo keeps the variables,
# the trust in ProxyBox's CA among them.
ARG UID
ARG GID
RUN userdel --remove node \
  && (getent group "$GID" > /dev/null || groupadd --gid "$GID" dev) \
  && useradd --uid "$UID" --gid "$GID" --create-home --shell /bin/bash dev \
  && printf 'Defaults !env_reset\ndev ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/dev

USER dev
ENV LANG=C.UTF-8 PATH=/home/dev/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN mkdir -p ~/.claude ~/.codex ~/.local \
  && npm config set prefix ~/.local --location=user \
  && npm install --global --allow-scripts=@anthropic-ai/claude-code \
    @anthropic-ai/claude-code @openai/codex \
  && npm cache clean --force
CMD ["sleep", "infinity"]
