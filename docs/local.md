# Local environments

`mondenkind local` runs an agent in a container on your own machine, with ProxyBox in another
container beside it. It needs Docker and, for GitHub, `gh`; no Tailscale, no cluster and no
definitions to write.

```sh
cd ~/src/app
mondenkind local up            # ProxyBox, and an environment for this repository
mondenkind local run -- claude # or codex, or bash
mondenkind local down          # removes the environment, and ProxyBox with the last one
```

It is for a person who works with an agent, and gives them three things:

- **What the agent connects to is what you allowed.** The environment has no way out but
  ProxyBox, which resolves and lets through the destinations of its permission sets alone.
- **Tokens stay outside.** ProxyBox puts your GitHub login into the requests to GitHub; inside,
  there is only a placeholder.
- **More is allowed on the spot.** The agent asks with `mondenkind request`, a notification
  appears on your desktop, and one click decides.

It is a safety valve and not a wall: the agent shares your repository and your machine's kernel.
Read [what it does not protect](#what-it-does-not-protect) before relying on it. For agents that
run on their own, use an isolated machine with ProxyBox as its gateway ([README](../README.md)).

## What it needs

- Docker Engine 28 or later, or Docker Desktop with one: its networks can be isolated from your
  machine. Linux, macOS and Windows with WSL; in WSL, run the Linux CLI.
- The CLI, from the [release](https://github.com/nomeaning777/mondenkind/releases):
  `mondenkind-linux-x86_64`, `mondenkind-linux-aarch64`, `mondenkind-darwin-aarch64` (Apple
  silicon) or `mondenkind-darwin-x86_64`. Put it on your `PATH` as `mondenkind`. On macOS,
  download it with `curl` or `gh release download`: macOS refuses to start one a browser
  downloaded, as it is not signed with a developer's certificate.
- `gh`, logged in (`gh auth login`), for GitHub.
- On Linux, `notify-send` (libnotify) for notifications. Without it, requests are decided in a
  terminal.

Everything else is an image: ProxyBox's is the release of the CLI's own version, and the others
are built on your machine the first time.

Inside an environment `mondenkind local` refuses to run: it is for the machine around it.

## Commands

| Command                                 | What it does                                                                   |
| --------------------------------------- | ------------------------------------------------------------------------------ |
| `mondenkind local up`                   | makes the environment of the repository you are in, or has it run again        |
| `mondenkind local trust`                | shows what `.mondenkind/local.toml` asks for, and trusts it if you agree       |
| `mondenkind local run -- <command>`     | runs a command inside, in the same directory; a shell without one              |
| `mondenkind local ssh`                  | logs in over SSH                                                               |
| `mondenkind local editor cursor`        | opens the environment in Cursor, or `code`, `windsurf` and the like, over SSH  |
| `mondenkind local herdr`                | opens the environment in herdr, as a remote machine of its, over SSH           |
| `mondenkind local ssh-config`           | prints the environments for `~/.ssh/config`; `--windows`, for Windows's        |
| `mondenkind local status`               | lists the environments, with how to log in to each                             |
| `mondenkind local requests`             | lists what was asked for; `approve <id>`, `deny <id>` and `revoke <id>` decide |
| `mondenkind local down`                 | removes the environment and what was approved for it; `--all` removes all      |
| `mondenkind local down --all --volumes` | also the agents' logins, and ProxyBox's CA and its records                     |

`up` can be run again at any time. It has to be after a reboot, and after a container was started
again in another way (`docker restart`): it sets the links to ProxyBox and ProxyBox's rules, which a
container started again does not have. The repository is mounted at the same path as outside (a
`devcontainer.json` decides for itself), so that what you and the agent say about files is the
same. A git worktree works too: the repository it belongs to is mounted with it. There can be 16
environments at a time.

## What an environment may reach

From the start: GitHub with your login, Claude Code's and Codex's services, VSCode's server and
extensions, and the registries of Node, Python, Rust, Go, Ruby and mise and the packages of Debian
and Ubuntu, which are fetched from only. They are [built-in sets](builtin-sets.md); GitHub's is
`builtin:github`, and your login can do inside what it can do outside: its permissions are not
narrowed.

A repository can bring sets of its own for its environment, which it gets once you trust them
([below](#a-repositorys-own-sets)). For anything else, the agent is refused and told to ask:

```sh
mondenkind env-log                                                   # what was refused
mondenkind request --domain example.com --reason "read the docs" --for 1h --wait
```

A notification shows what is asked for and why, with the choices **Allow for 1h** (what was asked,
or an hour), **Allow this session** (until the environment is removed) and **Deny**. Closing it
decides nothing. The same in a terminal:

```sh
mondenkind local requests                        # newest last
mondenkind local requests approve <id> --for 8h  # without --for: what was asked, or this session
mondenkind local requests revoke <id>            # stops at once
```

A request that is too long to be shown whole has no button that allows it: look at it in the
terminal first. A request nobody decides expires after 30 minutes.

The notification is `notify-send`'s on Linux, a dialog on macOS, and a message box of Windows's
from WSL.

## Configuration

None is needed. `~/.config/mondenkind/local.toml` changes what every environment gets:

```toml
# In place of the defaults above: what every environment may reach from the start.
granted = ["builtin:github", "builtin:claude-code", "builtin:node", "cloud"]
# What an environment may ask for by name. Single domains it can always ask for.
requestable = ["builtin:rust"]
# A GitHub Enterprise Server, with your login (below).
github_enterprise = "ghe.example.com"
# A script of yours that every environment runs (below).
provision = "~/.config/mondenkind/provision.sh"

# Permission sets of your own, written as in docs/sandbox.md.
[permission_sets.cloud]
domains = ["storage.googleapis.com"]
secrets = ["gcloud"]
inject = [
  { secret = "gcloud", domain = "storage.googleapis.com", header = "Authorization", format = "Bearer {value}" },
]

# A secret is what a command on this machine prints.
[secrets.gcloud]
command = ["gcloud", "auth", "print-access-token"]
cache = "5m" # how long ProxyBox uses it before the command is run again

# Directories of this machine's for the agents' logins and settings, in place of volumes.
[mounts]
claude = "~/.claude"
codex = "~/.codex"

# Added to every image a devcontainer.json names.
[devcontainer_features]
"ghcr.io/anthropics/devcontainer-features/claude-code:1" = {}

# Installed with mise into the default image (below), as a mise.toml names them.
[tools]
"npm:@google/gemini-cli" = "latest"
```

Further keys: `image` (the image of environments without a `devcontainer.json`, in place of the
[default image](#the-default-image); it needs a shell and the `ca-certificates` package, and
`openssh-server` for SSH; `[tools]` is refused with it), `proxybox_image`, `ssh_port` (the first
of 16 ports, 2200), `subnet` (a /24 that nothing else on your machine uses, 10.213.0.0/24) and
`mtu` (of ProxyBox's way out, 1280; [below](#mtu)).

A change applies with a later `mondenkind local up`:

- the sets, the secrets, `github_enterprise`, `proxybox_image`, `ssh_port` and `mtu` with the next
  one. Until then a secret is still what the earlier command prints, and goes where the earlier
  sets say; this holds for a corrected command too.
- `image`, `[tools]`, `[mounts]` and `[devcontainer_features]` when the environment is made anew
  (`down` first).
- `subnet` when all of them are (`down --all` first).
- `provision` with the next `up` of each environment, which runs the script again where it
  changed.

The file is yours alone: an agent that may write to a repository would otherwise decide what it
is allowed. A repository brings sets in a file of its own, which gives nothing until you trust it
([below](#a-repositorys-own-sets)).

### Secrets

GitHub's is the output of `gh auth token --hostname github.com`, run on your machine when a
request needs it and kept in ProxyBox's memory for 5 minutes. A secret of `[secrets]` works the
same way: a process that `up` leaves running on your machine runs the command when ProxyBox asks
for it. ProxyBox writes none of them down. Inside, a secret can be used as its permission set says
and cannot be read (`mondenkind secret get` is refused). When a command fails, the request gets a
502 that says which program failed, and what it printed is in
`~/.local/state/mondenkind/local/resident.log`.

To use another token for GitHub than your login, one with fewer permissions for instance:

```toml
[secrets.github]
command = ["pass", "show", "github/agents"]
kind = "github-token"
```

### GitHub Enterprise Server

A GitHub Enterprise Server is one line, its host name:

```toml
github_enterprise = "ghe.example.com"
```

Log in to it on your machine with `gh auth login --hostname ghe.example.com`, then run
`mondenkind local up`. Every environment then holds `builtin:github-enterprise` for the server,
and ProxyBox puts the output of `gh auth token --hostname ghe.example.com` into requests to it, as
GitHub's above; a `[secrets.github-enterprise]` of your own replaces it.

- `git` reaches it over HTTPS, `git@ghe.example.com:` remotes too, which are made HTTPS.
- `gh` goes to it for its repositories, and to github.com for github.com's, in the commands about
  a repository (`gh pr`, `gh repo view` and the like). `gh api` goes to the server wherever it is
  run, in a repository of github.com's too: give it `--hostname github.com` for github.com. `up`
  adds the server to `gh`'s configuration inside, with no token, where `gh` is installed.
  `GH_HOST` is left empty, since `gh` would take every repository to the server with it. An
  environment keeps the server there when `github_enterprise` is changed or removed: delete its
  entry from `~/.config/gh/hosts.yml` inside.
- ProxyBox reaches the server at the address it has on your machine when `up` runs, on a private
  network too: the lowest IPv4 where it has several. Where the address changes, with a VPN for
  instance, run `up` again. An address ProxyBox does not reach, your machine's loopback or one in
  `subnet`, is not taken: `up` warns, and the environments go without the server.
- ProxyBox checks the server's certificate with the authorities your machine trusts (the system's
  bundle, `/etc/ssl/certs/ca-certificates.crt` and the like). A company's own authority has to be
  there (`update-ca-certificates`), or requests get a 502 and ProxyBox's log says `UnknownIssuer`.

A set of your own that includes `builtin:github-enterprise` for the same host is refused, as its
`GH_HOST` would take every repository's `gh` to the server: remove it, and its name from
`granted`.

It is HTTPS on port 443 alone: no SSH to the server. Its subdomains (`media.`, `raw.`, with
subdomain isolation) are reached only at public addresses. A `<name>.ghe.com` is not such a server:
`gh` takes its API at `api.<name>.ghe.com`, with `GH_TOKEN`, and `github_enterprise` refuses it.

### MTU

ProxyBox ends the environments' connections and makes its own to their destinations, over a
network of its own whose MTU is `mtu`: 1280 unless set. Where the way out takes less, through a
VPN for instance, ProxyBox's packets can be too large for it, and are dropped where nothing comes
back to say so: HTTPS connections hang, in their handshake or partway through a download, the
first to a host above all. Set `mtu` to the smallest MTU on the way; for a VPN, that of its
interface on your machine (`ip link`, `ifconfig`):

```toml
mtu = 1200 # from 576 to 1500
```

Below 1280, ProxyBox's way out is IPv4 alone, also where Docker gives its networks IPv6: IPv6
takes 1280 at least. Where nothing on the way takes less than 1500, `mtu = 1500` works as well.
The environments' own networks keep Docker's MTU: what they send ends at ProxyBox, on your
machine.

### A script of your own

`provision` names a script on your machine that every environment runs, for what all of yours are
to have and no repository brings: your git configuration, your dotfiles, the tools you use
yourself. `up` gives an environment the name and address you commit with; the rest of your
`~/.gitconfig` is for the script.

```toml
provision = "~/.config/mondenkind/provision.sh" # from / or ~/
```

```sh
#!/bin/sh
set -eu
git config --global pull.rebase true
git config --global alias.st status
```

- It runs once in an environment, as a `postCreateCommand` does: when `up` makes the environment,
  after the repository's own commands, and again at an `up` after the script changed or failed.
  Each time it runs whole, so write it to be run again: `>> ~/.bashrc` adds a line every time.
- It runs as `mondenkind local run` runs a command: as the environment's user, in the repository's
  directory, without a terminal. Its first line names the program that runs it (`#!/bin/bash`);
  without one, `sh` does. What is to be installed as root takes `sudo`, which the default image
  has; for a `devcontainer.json`, a feature of `[devcontainer_features]` installs it instead, on
  your machine's network.
- It goes out through ProxyBox, with what the environment is allowed. Where it fails, `up` warns
  and the environment is up nevertheless; what was refused, `mondenkind local run -- mondenkind
  env-log` says. Allow it, and run `up` again.
- It is copied into the environment, to `/etc/mondenkind/provision`, where the agent can read it:
  put no secret in it. `/etc/mondenkind/provisioned` is a copy of the script that last ran to its
  end; after one that failed there is none.

A script that is not there stops `up` before anything is made.

### Claude Code and Codex

The agents log in inside: run `claude` and follow `/login`, or `codex login --device-auth`, since
Codex's other login waits for your browser on a port of the environment's. Their directories
(`~/.claude`, `~/.codex`) are in Docker volumes that the local environments share, so one login is
enough, and it survives `down`. Environments share it when their users have the same id, as the
default image and, on Linux, most `devcontainer.json`s do with yours. One whose user has another
id, root for instance, has directories of its own in the volumes: log in there once more.

With `[mounts]` they are directories of your machine instead, which the agent may write to. What an
environment run as root writes there is root's, and your own Claude Code or Codex may then fail to
write it. On macOS, Claude Code keeps its login in the Keychain, so log in inside once
nevertheless. Unlike GitHub's, these logins can be read inside.

## A repository's own sets

A repository can say what its environment needs, in `.mondenkind/local.toml`, for everyone who
works on it with `mondenkind local`:

```toml
# What its environment holds from the start, besides what every environment holds.
granted = ["docs", "builtin:bazel"]
# What may be asked for by name.
requestable = ["deploy"]

# Sets of its own, written as in docs/sandbox.md.
[permission_sets.docs]
domains = ["docs.example.com"]

[permission_sets.deploy]
domains = ["api.example.com"]
secrets = ["example"] # yours, [secrets.example] of your local.toml
inject = [
  { secret = "example", domain = "api.example.com", header = "Authorization", format = "Bearer {value}" },
]
```

The file gives nothing by being there: whoever may write to the repository may have written it,
the agent too, and the author of a branch you check out. You trust it as it is:

```sh
mondenkind local trust   # shows what it asks for, and asks
mondenkind local up      # applies it
```

`trust` shows what the file asks for, written again from what it read, without its comments, and
each secret of yours its sets send: by which set, through which built-in one, and where to. A set
can send the secrets it uses wherever it says, and `builtin:github-enterprise` with a `host` sends
your server's login to that host: read where they go before you agree. `--yes` trusts without
asking, for a file you have read.

From the next `up` on, the environment gets the file as it was when you trusted it. A file that
changed since, by a single byte, gives nothing until you trust it again; `up` warns of it, and
goes on. So does a file that cannot be used, whatever you trusted:

- a symbolic link, or anything else that is not a regular file;
- one that is longer than 64 KiB, is not UTF-8, or is not valid;
- one that ProxyBox refuses, which `up` finds as it applies it.

`trust --forget` takes your trust back, and trusting the file as it is now takes back what you
trusted of it before. With the next `up` or `down`, of whichever environment, the file's
environment no longer has what you trusted before.

Your trust is for the directory: the same file in another clone or worktree gives nothing until
you trust it there. It is written down in `~/.local/state/mondenkind/local/`, which nothing inside
reaches unless an environment has `~/.local/state/mondenkind` mounted, from a `devcontainer.json`
for instance. What runs in that one can trust any file, and so give itself what it likes; `up`
warns of such a mount.

Each file you trust is a version of its own. `trust` names it by chance, `k7qm2xbd` for instance,
and its sets have that name in theirs. What you approved is approved of one version's sets alone:
change the file and trust it again, and its sets have new names, so what was approved of the
earlier ones, for its environment or for another, grants nothing any more and is to be asked for
again. What the file grants is not asked for: its environment holds it with the next `up`.
Trusting the file again unchanged keeps its version; after `--forget`, or back at an earlier text,
it is a new one.

The file has `granted`, `requestable` and `[permission_sets]`, and nothing else:

- A name in it is a set of its own, or a built-in one (`builtin:<name>`,
  [built-in sets](builtin-sets.md)). Your sets are not for it to name.
- Its sets use your secrets by name, as `example` above. `up` warns of one your `local.toml` does
  not have; until it does, the sets go without it.
- Secrets, which are commands run on your machine, are yours alone, as are `[mounts]`, `image`,
  `proxybox_image`, `ssh_port`, `subnet`, `github_enterprise` and `[devcontainer_features]`: a
  file that has one is refused.

With your `local.toml`:

- It adds, and takes nothing away: what your `local.toml` gives every environment holds as well.
- Where a set your `local.toml` grants and one the repository grants give the same environment
  variable or git configuration, yours wins.
- What it grants is its environment's alone.
- What it makes requestable, and what it grants too, can be asked for from every local
  environment: ProxyBox offers sets to ask for by owner, and the local environments have one
  owner. Each request is yours to decide, as ever. A request for a set it grants may be approved
  without expiry, whatever the set's `max_request_duration` says, as ProxyBox does for a set the
  owner may choose ([built-in sets](builtin-sets.md)).
- Its sets have the environment's name and the version's in front of theirs:
  `app--k7qm2xbd--docs` for the set `docs` in the environment `app`. So they are named in
  `mondenkind status` inside, in requests and in notifications. ProxyBox takes 64 characters,
  those in front included: a name of up to 17 characters fits whatever the environment is called,
  and a file with a set whose name does not fit gives nothing, which `up` says. `up` refuses a set
  of yours that has the name one of them gets.

## The default image

A repository without a `devcontainer.json` gets an image built on your machine: Debian 13 with
Node.js 24, git, `gh`, Python 3, ripgrep and the like, Claude Code and Codex, an SSH server, and
[mise](https://mise.jdx.dev). Its user, `dev`, has your user's and group's ids, and may use `sudo`.

mise installs other agents, and what a repository's `mise.toml` or `.tool-versions` names
(below). An agent is installed from `/` (`-C /`), where mise does not read the repository's
`mise.toml`:

```sh
mondenkind local run -- mise -C / use -g npm:@google/gemini-cli  # another agent, from npm
```

The `PATH` has `~/.local/bin` first, then mise's shims, then the system's tools, for the agents
and over SSH alike. Claude Code and Codex, which the image has in `~/.local/bin`, are what
`claude` and `codex` run, even when mise has installed another version of them. Any other command
run in the repository gets the version its `mise.toml` names, and the system's where nothing
names one.

A `mise.toml` that names versions alone, as plain strings or arrays of them, is used as it is.
Whether another has to be trusted first is mise's to say
([mise trust](https://mise.jdx.dev/cli/trust.html)); the shims pass over one that has not been,
and say so (`skipping … it is not trusted`), so that the agents start and commands run as if it
were not there. From a terminal, mise may ask whether to trust it as Codex starts, and Codex
starts though the answer is No. Look at the file, then trust it and install what it names:

```sh
mondenkind local run -- mise trust    # the mise.toml of the directory you are in
mondenkind local run -- mise install  # what it names
```

In the repository, `mise install` and `mise exec` trust the file without asking and run what it
says, and from a terminal `mise use -g` and `mise env` do too: look at it first.

What mise downloads goes through ProxyBox, as everything does: the registries and GitHub above are
allowed from the start, and the rest is asked for. A tool from GitHub's releases (`aqua:` and
`github:` in mise's registry) may need two hosts more, where its signature is checked:

```sh
mondenkind local run -- mondenkind request --read tuf-repo-cdn.sigstore.dev \
  --read tuf-repo.github.com --reason "check the signatures of tools from GitHub" --for 1h --wait
```

What is installed inside is lost when the environment is made anew (`down`, then `up`). What
every environment is to have from the start goes into `[tools]` of
`~/.config/mondenkind/local.toml`, written as in a `mise.toml`:

```toml
[tools]
"npm:@google/gemini-cli" = "latest"
opencode = "latest"
go = "1.25"
```

They are installed when the environment is made, as its image is built, on your machine's own
network and not through ProxyBox; a tool that fails to install fails `up`, with what mise said.
Docker keeps what it built, so `latest` stays what was latest the first time, in an image built
again too. Inside, `mise upgrade` takes the newest, until the environment is made anew. For a
newer version in every environment, name it in `[tools]` in place of `latest`, such as
`"npm:@google/gemini-cli" = "0.74.1"`, and make the environment anew: `down`, then `up`.

`[tools]` goes into this image alone. To a `devcontainer.json`'s, tools are added with features
(`[devcontainer_features]`) or from your own [script](#a-script-of-your-own), and an `image` of
your own is to have them already.

## devcontainer.json

When the repository has a `devcontainer.json`, the environment is made from it by the official
`devcontainer` CLI: the one you have installed, or else one in an image built on your machine.
Features, Compose files and `remoteEnv` work as they do there. What differs:

- **The network** is ProxyBox's. Network options of `runArgs` and published ports are left out, with
  a warning. All services of a Compose file are on the one network, and go out through ProxyBox
  with the same permissions.
- **The Compose project** is the environment's own, `mondenkind-local-<name>`, whatever `name:` the
  file has. Containers and volumes you started from the same file yourself are another project's,
  and are neither used nor removed.
- **Your GitHub token** is not handed on: `GH_TOKEN`, `GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN` and
  `GITHUB_ENTERPRISE_TOKEN` are empty wherever the file or a Compose file takes them from your
  machine (`${localEnv:GH_TOKEN}`, `${GITHUB_TOKEN}`). For private features and images, log in
  with `docker login ghcr.io`.
- **The image is built**, and features are installed, on your machine's own network. What runs in
  the container from `onCreateCommand` on, `postCreateCommand` for instance, goes through ProxyBox.
  Where that is refused something it needs, `up` says so; allow it, and run `up` again.
- **An SSH server** is added to the image (the feature `sshd`), which works on Debian, Ubuntu and
  the like. Use `--no-ssh` for other images.
- **The agents** are not: add them in the repository, or for yourself, in every image, with
  [`[devcontainer_features]`](#configuration), or from your own [script](#a-script-of-your-own).
  The tools you use yourself, mise for instance, come the same way.

The repository itself is not changed. `--devcontainer <file>` chooses among several, and
`--no-devcontainer` uses the default image. Where the environment's container was made the other
way before, from the default image or from a `devcontainer.json`, `up` stops that one, which has the
same address, and keeps it with what is in it: `docker rm` it, or `down` removes it with the rest.
One made with `--rm` (in `runArgs`) is removed as it stops, with what is in it.

`up` warns of what gives an environment more than it should have: a mounted `docker.sock`,
`~/.ssh`, `~/.config/gh` or the like, `privileged`, an `initializeCommand`, which runs on your
machine, and other variables of yours that the file hands on (`${localEnv:NPM_TOKEN}`), whose
values can be read inside. It does not refuse them: the file is yours to trust. Remove what you do
not need; for GitHub nothing is needed.

## SSH and VSCode

Each environment answers SSH on a port of `127.0.0.1`, from 2200 on, which only your machine
reaches. Your public keys (`~/.ssh/*.pub`, and those of your SSH agent) log in, with nothing to
set up:

```sh
ssh -p 2200 dev@localhost   # `mondenkind local status` says the port and the user
```

The host key is the same for every local environment. To have a name for each, and for
VSCode's Remote-SSH, which reads the same file:

```sh
mondenkind local ssh-config >> ~/.ssh/config
ssh mondenkind-app
```

OpenSSH takes the first value it finds for a setting, so put these hosts before any `Host *` of
the file. They hand an environment neither your SSH agent nor your X display (`ForwardAgent no`,
`ForwardX11 no`), and a `Host *` before them that does wins, as it does with its `User` or `Port`.
Where the file already has hosts that `ssh-config` printed, put what it prints now in their place.

VSCode's server and the extensions of its marketplace are let through. To open the environment
of the repository you are in:

```sh
mondenkind local editor          # VSCode
mondenkind local editor cursor   # or code-insiders, windsurf, codium
```

It runs `cursor --remote ssh-remote+mondenkind-<name> <folder>`, in the folder you are in, with
the host `ssh-config` prints; where `~/.ssh/config` does not have it, it says so, and does not
add it there. Other editors than VSCode install their server from their makers' hosts, which an
environment does not reach unless allowed: `mondenkind local run -- mondenkind env-log` names
them, and `mondenkind local run -- mondenkind request --read <host>` with `mondenkind local
requests approve <id>` lets one through.

`mondenkind local ssh` works without a key of your own, with one it makes. With `up --no-ssh`,
also for an environment that had SSH, nobody gets in this way until the next `up` without it. A
rule of ProxyBox's keeps them out: if ProxyBox's container was started again without `up`, an
environment that had SSH answers again until `up` is run.

### From Windows, with WSL

VSCode on Windows logs in with the OpenSSH of Windows, which reads no file of WSL's. In WSL, `up`
also lets in the public keys of your Windows user: `%USERPROFILE%\.ssh\*.pub`, and those of the
SSH agent of Windows. The environments, for `%USERPROFILE%\.ssh\config` on Windows (in VSCode,
**Remote-SSH: Open SSH Configuration File**):

```sh
mondenkind local ssh-config --windows
```

It names no file, and goes before a `Host *` and in place of what it printed before, as above.
The first connection asks whether to trust the environments' host key, and shows its fingerprint,
which the lines printed say too; they also have the line to add to
`%USERPROFILE%\.ssh\known_hosts` instead. With no key on Windows, make one in PowerShell with
`ssh-keygen`, then run `up` again. Windows is asked through WSL's interop; with it off, put the
public half of a key of Windows's into `~/.ssh` in WSL instead. An answer that takes more than 10
seconds is not waited for: `up` warns, and goes on without those keys.

Whether Windows reaches the ports on `127.0.0.1` in WSL is up to WSL and Docker. By what the two
say of themselves, it does:

- with WSL's networking as it is by default (NAT), unless `localhostForwarding=false` is in
  `%USERPROFILE%\.wslconfig`;
- with `networkingMode=mirrored`, as long as Docker's userland proxy is on, as it is unless
  `"userland-proxy": false` is in `/etc/docker/daemon.json`.

PowerShell says whether it does, with the port that `ssh-config --windows` printed:

```powershell
Test-NetConnection 127.0.0.1 -Port 2200   # TcpTestSucceeded is True where it does
```

Where it does not, VSCode in WSL (`code .` there) is the way in.

In WSL, `mondenkind local editor` opens the editor of Windows, which finds the environment by the
hosts of `ssh-config --windows` in `%USERPROFILE%\.ssh\config`. It goes through `cmd.exe`, which
is handed letters, digits and `/ . _ - +` alone: a folder with any other character, a space
among them, is refused, and is opened from the editor's Remote-SSH instead.

### herdr

[herdr](https://herdr.dev) opens an environment as a remote machine of its, with the host
`ssh-config` prints:

```sh
mondenkind local herdr                     # herdr --remote mondenkind-<name>
mondenkind local herdr -- --session agents # with arguments of herdr's own
```

Where `~/.ssh/config` does not have the host, it says so, and does not add it there. The first
time, herdr asks to install its server in the environment, at `~/.local/bin/herdr`: it sends the
herdr you run, or one it downloads on your machine, over SSH, so the environment fetches nothing
for it. It is installed again after `down`. For herdr's sidebar, once it is installed there:

```sh
herdr machine add mondenkind-<name> --label <name>
```

In WSL, it is the herdr of WSL, in the terminal you run it in. By herdr's documentation, herdr on
Windows takes the hosts of `ssh-config --windows` the same way, with `herdr machine add`.

Inside, herdr asks `herdr.dev` for its updates and for the rules it knows agents by; an environment
is refused it (`env-log` shows it), and goes on without them. A set of your own with
`domains = ["herdr.dev"]` lets it through; `[update]` with `version_check = false` and
`manifest_check = false` in `~/.config/herdr/config.toml` inside stops the asking.

To add herdr's hooks to the agents' settings, which the local environments share:

```sh
mondenkind local run -- sh -c '"$HOME/.local/bin/herdr" integration install claude'
mondenkind local run -- sh -c '"$HOME/.local/bin/herdr" integration install codex'
```

With `[mounts]`, these are your machine's `~/.claude` and `~/.codex`, whose Claude Code and Codex
then have a hook at a path of the environments', which is not there.

## How it works

```mermaid
flowchart LR
  subgraph machine["Your machine"]
    cli["mondenkind local<br>(resident process)"]
    subgraph docker["Docker"]
      env["environment"] -- "its own isolated network" --> proxybox["ProxyBox"]
    end
    cli -- "admin API, on 127.0.0.1:<br>requests, secrets' values" --> proxybox
  end
  proxybox --> internet["allowed destinations"]
```

- Every environment has a Docker network of its own with ProxyBox and nothing else on it:
  `internal`, and with an `isolated` gateway, so that not even your machine can be reached. Its
  default route and its resolver are ProxyBox's. Ports 80 and 443, the hosts granted by name
  over [raw TCP](tcp.md) and Cloud SQL's port are redirected to ProxyBox's transparent
  listeners, so that nothing has to be told of a proxy. Of a server granted by its address,
  public or on a private network, only ports 80 and 443 and Cloud SQL's are led there
  ([tcp.md](tcp.md#reaching-the-host) says what each carries). On any other port, as at
  `192.168.10.5:8888`, the server is reached through ProxyBox's forward proxy, on port 3128
  of ProxyBox's address on the network (`nc -X connect -x <ProxyBox>:3128 192.168.10.5 8888`),
  and a connection made to it directly times out.
- The default route is a link between the environment and ProxyBox alone (`mondenkind0` inside),
  beside the network. What an environment sends to the outside goes over it and not over the
  network's bridge, where your machine's firewall may see it: with
  `net.bridge.bridge-nf-call-iptables` at 1, as in WSL, Docker's rules for `internal` networks
  drop there what is not addressed to the network itself.
- The link, the route and ProxyBox's rules are set by `up`, and a container started again without
  it has lost them. Until the next `up`, nothing is led to ProxyBox by itself. What names ProxyBox
  as its proxy, at its address on the network, still gets what is allowed and nothing else.
- ProxyBox's admin API is published on a port of `127.0.0.1`. Its token is in ProxyBox's volume.
  ProxyBox's rules close the port to the environments, and ProxyBox answers none of them there,
  whatever token they bring.
- The resident process asks ProxyBox for pending requests and for the secrets it needs. Nothing
  listens on your machine for it. It ends with the last environment.
- SSH arrives at a port of ProxyBox's that leads to the environment (`[[forward]]` in
  `proxybox.toml`). Environments cannot use these ports, and ProxyBox's rules let it through to
  those alone that are to answer SSH.

The containers, networks and volumes are named `mondenkind-local-*` and carry the label
`dev.mondenkind.local`. What the CLI keeps is in `~/.local/state/mondenkind/local/`.

## What it does not protect

- **Your repository.** It is mounted to be written to, its `.git` included. A hook or a
  `devcontainer.json` the agent wrote runs on your machine when you use git or `up` there: look at
  what changed, as you would with a pull request.
- **What your GitHub login may do.** The agent cannot read the token, and can do with it whatever
  it allows, in every repository it reaches.
- **The agents' own logins**, which are inside, shared by all local environments.
- **The kernel.** An environment is an ordinary container; whoever breaks out of it is on your
  machine. One that is privileged or has `docker.sock` need not break out.
- **What leaves through what is allowed.** A destination that takes uploads, GitHub first of all,
  can be sent whatever the agent reads.
- **Your machine, from the clients you open an environment in.** The server that herdr or VSCode
  runs inside is a file there, which the agent can replace, and it does on your machine what its
  client lets it. herdr's (as of v0.9.5) writes to your clipboard without asking, and raises
  notifications and sounds: look at what you paste after using it. Of VSCode, the
  [Remote-SSH extension's page](https://marketplace.visualstudio.com/items?itemName=ms-vscode-remote.remote-ssh)
  says: "A compromised remote could use the VS Code Remote connection to execute code on your
  local machine."

## Troubleshooting

| What you see                                            | What to do                                                                                               |
| ------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| `is not running`, after a reboot                        | `mondenkind local up`                                                                                    |
| connections fail, also to what is allowed               | `mondenkind local up`: ProxyBox's container or the environment's was started again without it            |
| `Could not resolve host` for a GitHub Enterprise Server | set `github_enterprise`, and run `up` again                                                              |
| `REMOTE HOST IDENTIFICATION HAS CHANGED`, on Windows    | a new host key: `ssh-keygen -R mondenkind-local` in PowerShell; trust what `ssh-config --windows` prints |
| `ProxyBox, started from the image …, has ended`         | its last words follow; an `unknown field` is an image older than the CLI: see `proxybox_image`           |
| GitHub answers with a 502                               | `gh auth token` fails for it, or the resident process is gone: `mondenkind local status` says which      |
| a GitHub Enterprise Server answers with a 502           | as GitHub's, or your machine does not trust its authority: ProxyBox's log then says `UnknownIssuer`      |
| `the definitions changed while its value was asked for` | try again: an `up` or a `down` came in between                                                           |
| no notification                                         | `mondenkind local requests`; on Linux, `notify-send hello` has to show something                         |
| `something here uses 10.213.0.0/24 already`             | set `subnet`                                                                                             |
| `one of the ports 2200 to 2215 is taken`                | set `ssh_port`                                                                                           |
| HTTPS connections hang, in the handshake or partway     | set `mtu` lower: see [MTU](#mtu)                                                                         |
| `no system certificate store found`                     | install `ca-certificates` in the image                                                                   |
| volumes of a Compose file are there after `down`        | they are kept, as the project's data: `docker volume ls`, then `docker volume rm`                        |
