# The environment `mondenkind local up` makes for a repository without a devcontainer.json:
# what a coding agent commonly needs, Claude Code and Codex, mise for the tools a repository
# names and for further agents, and an SSH server. Built on the user's machine, from this file
# alone, for a user with their ids, so that what is written to the repository inside is theirs
# outside.
FROM ghcr.io/jdx/mise:2026.12.4@sha256:4a17663483f4ca51d52fb5cee31ad9bff217ea484f4f20739aea8e08b51c29cd AS mise

FROM node:24-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7

# The SSH host keys the package makes would be the same in every container of the image; the
# server is started with one that `mondenkind local` made.
RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    bash-completion ca-certificates curl file gh git jq less libatomic1 make openssh-client \
    openssh-server patch procps python3 python3-venv ripgrep sudo unzip vim-tiny xz-utils \
  && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*

# mise, its binary alone, which is static. Its shims come before the system's tools, so that
# a repository's mise.toml decides which node or python its commands run; where nothing says,
# a shim runs the system's. The PATH below has them for every process of the container's;
# login shells, over SSH, get them from profile.d, as Debian's profile sets the PATH anew.
# A shim passes over a mise.toml nobody trusted (MISE_SHIMS_UNTRUSTED_CONFIG, below): one with
# variables would otherwise make every shim fail in its directory, Codex's node among them.
# It is not trusted for them, since what its variables run would then run whenever an agent
# starts, before anyone looked at it; `mise trust` has it apply.
COPY --from=mise /usr/local/bin/mise /usr/local/bin/mise
RUN printf '%s\n' \
    'case ":$PATH:" in' \
    '  *":$HOME/.local/share/mise/shims:"*) ;;' \
    '  *) PATH="$HOME/.local/share/mise/shims:$PATH" ;;' \
    'esac' > /etc/profile.d/mise.sh

# `node` is the image's own user, often with the very ids asked for. sudo keeps the variables,
# the trust in ProxyBox's CA among them.
ARG UID
ARG GID
RUN userdel --remove node \
  && (getent group "$GID" > /dev/null || groupadd --gid "$GID" dev) \
  && useradd --uid "$UID" --gid "$GID" --create-home --shell /bin/bash dev \
  && printf 'Defaults !env_reset\ndev ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/dev

USER dev
ENV LANG=C.UTF-8 PATH=/home/dev/.local/bin:/home/dev/.local/share/mise/shims:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  MISE_SHIMS_UNTRUSTED_CONFIG=skip
RUN mkdir -p ~/.local \
  && npm config set prefix ~/.local --location=user \
  && npm install --global --allow-scripts=@anthropic-ai/claude-code \
    @anthropic-ai/claude-code @openai/codex \
  && npm cache clean --force

# `[tools]` of ~/.config/mondenkind/local.toml, as mise's global configuration: installed
# here, on the machine's own network, so that every environment has them from the start.
ARG TOOLS
RUN if [ -n "$TOOLS" ]; then \
    mkdir -p ~/.config/mise \
    && printf '%s\n' "$TOOLS" > ~/.config/mise/config.toml \
    && mise install \
    && mise cache clear \
    && npm cache clean --force; \
  fi
CMD ["sleep", "infinity"]
