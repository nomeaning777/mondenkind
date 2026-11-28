# Releases

ProxyBox and the CLI are released together, under one version for the whole workspace
(`[workspace.package] version` in `Cargo.toml`). A release is a tag `vX.Y.Z` and its GitHub
Release, made by [release-please](https://github.com/googleapis/release-please) from the
titles of the pull requests merged since the last release. Each release brings:

- `CHANGELOG.md`, with a section for the release; the GitHub Release has the same text.
- The ProxyBox image (the `runtime` target, `linux/amd64`) at `ghcr.io/nomeaning777/mondenkind`,
  tagged `X.Y.Z`, `X.Y` and `latest`.
- The CLI as a static musl binary, `mondenkind-linux-x86_64`, attached to the GitHub Release
  with `SHA256SUMS`. It is taken out of the image after the image is pushed, from where
  ProxyBox hands it to environments, so it is the same file, and `mondenkind setup` does not
  replace one with the other.

`.github/workflows/release.yml` does all of it; `release-please-config.json` and
`.release-please-manifest.json` are release-please's settings and the version last released.

## Making a release

1. Merge pull requests into main as usual. They are squash-merged: each becomes one commit
   on main, whose message is the pull request's title and number (`feat: ... (#12)`) and
   nothing else. On every push to main, release-please opens a pull request titled
   `chore(main): release X.Y.Z`, or updates the one that is open. It sets the version
   in `Cargo.toml` and `Cargo.lock` and adds the release's section to `CHANGELOG.md`. CI runs
   on it like on any other pull request.
2. Merge the release pull request when the release should be made. The push that merges it
   makes the tag and the GitHub Release; the jobs after it build the image, push it and attach
   the CLI. The GitHub Release appears first; the image and the CLI follow when the build
   ends.

The titles of the pull requests decide the version and what the changelog says, by the type
at their start, so a title is written as a conventional commit (`feat: ...`, `fix: ...`):

| Title               | Next version (while below 1.0.0) | Changelog                      |
| ------------------- | -------------------------------- | ------------------------------ |
| `feat:`             | 0.X+1.0                          | under "Features"               |
| `fix:`              | 0.X.Y+1                          | under "Bug Fixes"              |
| `feat!:`, `fix!:`   | 0.X+1.0                          | under "⚠ BREAKING CHANGES" too |
| `perf:`, `revert:`  | 0.X.Y+1                          | under their own heading        |
| `docs:`, `ci:`, ... | 0.X.Y+1                          | left out                       |

A breaking change raises the minor version rather than the major one until 1.0.0
(`bump-minor-pre-major`). Each pull request is one line of the changelog: its title, as it was
written, with links to the pull request and its commit. The commits inside a pull request do
not appear, however they are named.

Only pull requests that the changelog shows make a release pull request: `docs:`, `ci:`,
`build:`, `test:` and `chore:` ones alone wait for the next one it shows.

To release under another version than the titles give, add a line `Release-As: X.Y.Z` to the
commit message in the merge box when merging a pull request, after a blank line.

### Changing the changelog

release-please writes the release pull request anew whenever main moves, so an edit pushed
to its branch does not last. What a release is going to say is changed at the pull requests
it is made of instead: edit the description of a merged pull request and add a section like
this one.

```
BEGIN_COMMIT_OVERRIDE
feat: what the changelog should say (#12)

fix: a second line, from the same pull request (#12)
END_COMMIT_OVERRIDE
```

What is between the markers takes the place of that pull request's commit message: each
paragraph that starts with a type is a line of the changelog, and a type that the changelog
leaves out, such as `chore:`, takes the pull request out of it. End each line with the pull
request's number, as `(#12)` above: the changelog links the pull request only where the number
is, and the commit either way. release-please reads the section the next time it runs, on the
next push to main; to have it read sooner, re-run the release-please job of the latest Release
run that a push to main started (a rebuild by hand skips that job). This works because pull
requests are squash-merged, each one commit that release-please knows the pull request of;
release-please's README says it does not work with merge commits.

If that takes out the last pull request the changelog shows, release-please has no release to
propose, and it leaves the open release pull request as it was, the line taken out still in
it. Close that pull request rather than merge it. release-please does not take a closed one up
again: when the next pull request that the changelog shows is merged, it opens a new release
pull request.

A release already made is not written again. To change what it says, edit the GitHub Release
and `CHANGELOG.md`, the latter in a pull request of its own.

## Keeping the dependencies up to date

[Renovate](https://docs.renovatebot.com/) opens the pull requests that update the
dependencies. `.github/workflows/renovate.yml` runs it every day, and `.github/renovate.json5`
says what it updates and when. It updates:

- Cargo's dependencies (`Cargo.toml`, `Cargo.lock`) and the Go modules (`go.mod`, `go.sum`).
- The actions of the workflows, each named by a commit hash with its release as a comment
  (`uses: actions/checkout@<hash> # v7.0.1`): Renovate changes the hash and the comment
  together. The runners (`runs-on: ubuntu-24.04`) too.
- The tools of `mise.toml`, together with `mise.lock`, and mise itself (`MISE_VERSION` in
  `ci.yml` and `vulnerabilities.yml`).
- The base images of the `Dockerfile`, their tags and digests together, and cargo-chef
  (`CARGO_CHEF_VERSION`).
- The dprint plugins of `dprint.json`, with the checksum that the `exec` plugin is named with.
- Renovate itself (`RENOVATE_VERSION` in `renovate.yml`) and its action.

What is under `examples/` is left out, as Renovate leaves out every `examples` directory by
default.

### When

New pull requests are opened on Mondays, from 0:00 to 6:00 JST. A release is taken once it
is 7 days old, so that one replaced soon after it was published, a malicious one for
instance, is never taken. Renovate itself and the lock file maintenance (below) come once a
month, on the 1st.

The fixes of vulnerabilities do not wait for Monday: Renovate opens one on the day it learns of
the vulnerability, from the OSV database or from the repository's Dependabot alerts, and takes
the release that fixes it once that release is 3 days old rather than 7. Most of them merge
themselves ([below](#the-pull-requests-that-merge-themselves)), so the 3 days are what keeps
out a release nobody has had the time to look at. The runs on the other days are for those,
and for the pull requests that are open, which Renovate keeps up to date with main and with
what has come out since.

### The pull requests

The updates are grouped, so that a usual week brings a handful of pull requests:

| Pull request          | What it updates                                                                                    | Title          | Merged by |
| --------------------- | -------------------------------------------------------------------------------------------------- | -------------- | --------- |
| cargo dependencies    | Cargo's dependencies, minor and patch updates, but not the minor ones of a 0.x version             | `build(deps):` | hand      |
| go modules            | The Go modules, minor and patch updates                                                            | `build(deps):` | hand      |
| github actions        | The actions, minor and patch updates                                                               | `ci(deps):`    | hand      |
| rust toolchain        | `rust` of `mise.toml` and `mise.lock`, and the tag of the `rust` image                             | `build(deps):` | hand      |
| go toolchain          | `go` of `mise.toml` and `mise.lock`, and the tag of the `golang` image                             | `build(deps):` | hand      |
| base image digests    | A new digest of a base image under the same tag                                                    | `build(deps):` | itself    |
| dev tools             | The other tools of `mise.toml`, mise itself, the dprint plugins, minor and patch updates           | `chore(deps):` | itself    |
| renovate              | Renovate and its action, once a month                                                              | `ci(deps):`    | hand      |
| lock file maintenance | What `Cargo.lock` and `mise.lock` pin besides what `Cargo.toml` and `mise.toml` name, once a month | `build(deps):` | hand      |
| one of its own each   | A major update, a minor update of a 0.x crate or cargo-deny, a new version of alpine, cargo-chef   | by what it is  | hand      |
| one of its own each   | The fix of a vulnerability in a crate or a Go module, a minor or patch update                      | `fix(deps):`   | itself    |
| one of its own each   | The fix of any other vulnerability                                                                 | `fix(deps):`   | hand      |

The type in the title follows the table of [Making a release](#making-a-release): what goes
into the image or the CLI released is `build:`, the workflows `ci:`, the tools of development
`chore:`. None of them makes a release pull request by itself; they are released with the
next `feat:` or `fix:`. A fix of a vulnerability is `fix:` and makes one. To release because
of an update, such as a fix in Debian that a new digest brings, change the title of its pull
request to `fix: ...` before merging it.

### The pull requests that merge themselves

Three kinds of pull requests merge themselves: the new digests of the base images, the minor
and patch updates of the tools of development (the patch updates only, for cargo-deny), and the
fixes of vulnerabilities in Cargo's dependencies and the Go modules. A new digest is the same
image built again, with Debian's fixes for one, and leaving it unmerged would only keep the
fixes out of the next release. The tools of development go into nothing released, and one that
breaks a check fails CI.

The fix of a vulnerability merges itself when it is a minor or patch update of a crate or of a
Go module. Such a pull request changes `Cargo.lock`, or `go.mod` and `go.sum`, and little
else: there is nothing in it to review that CI does not check, and several open at once
conflict with each other in `go.mod`. It does go into what is released, so it is looked at
where the release is decided: a fix is `fix:` and makes a release pull request, which lists
it, and nothing is released until someone merges that. **Before merging a release pull
request, read the `fix(deps):` lines of its changelog**, and follow their links to see which
versions came in. A fix that is a major update, a minor update of a 0.x crate, or the fix of
an action or of a base image is merged by hand, like any other update of those.

Renovate turns on GitHub's auto-merge on them, and GitHub squash-merges each once `ci-ok`
passes, which [main's ruleset](#setting-up-renovate) requires of every pull request. One whose
CI fails stays open, for someone to look at. One that is open already when it becomes a kind
that merges itself is merged by Renovate at its next run, if CI has passed. Every other pull
request is merged by hand: what it updates goes into what is released, or runs in the
workflows that hold the secrets.

### Rust and Go

The version of Rust or Go in `mise.toml` and the tag of its image in the `Dockerfile` go into
one pull request, rust toolchain or go toolchain, together with `mise.lock`. Apart, both would
fail CI: `mise run dockerfile-versions` fails while the two differ.

Renovate learns of the two from different places, and they do not wait alike. The version in
`mise.toml` comes from the releases of Rust and of Go, and waits its 7 days. The tag comes from
Docker Hub, which tells when each tag was pushed, but pages through no more than the first 1000
tags of an image for anyone not signed in. `rust` and `golang` have more, so Renovate has no
date for their tags, and they do not wait (an update without a date would otherwise wait for
good).
The pull request is opened only once both are there (`minimumGroupSize`), that is once the
version in `mise.toml` is 7 days old; until then the tag waits, listed on the Dependency
Dashboard under "Group Size Not Met". Ticking it there would open a pull request with the
`Dockerfile` alone, which fails CI.

The two still part when a release follows another within 7 days, such as 1.100.1 a few days
after 1.100.0. The tag goes to the newest release at once, while `mise.toml` goes to the newest
that is 7 days old: the pull request has `rust:1.100.1-trixie` with 1.100.0 in `mise.toml`,
and fails `dockerfile-versions`. A pull request already open for 1.100.0 fails the same way
once 1.100.1 is out. Leave it: when 1.100.1 is 7 days old, Renovate moves `mise.toml` to it,
and CI passes.

### The base images

The `Dockerfile` names each base image by its tag and a digest, as
`debian:trixie-slim@sha256:...`, so that a commit builds from the same images whenever it is
built. Renovate changes the tag and the digest together, and the digest stays the one of the
tag's multi-platform index, as the `Dockerfile` has it. The suffix of a tag stays as it is:
`trixie-slim` gets new digests only, and `rust:1.99.1-trixie` becomes `rust:1.100.0-trixie`.
A move to Debian's next release is made by hand. The digest to write then is the `Digest:` at
the top of what `docker buildx imagetools inspect <tag>` prints; the ones listed under
`Manifests:` are each one platform's, and with one of those a release would not build for the
other platforms.

### mise.lock

When Renovate changes a version in `mise.toml`, it runs `mise lock` and commits `mise.lock`
with it. CI sets `MISE_LOCKED`, under which a tool whose version `mise.lock` does not have
fails to install (`is not in the lockfile`), so that a pull request whose `mise.lock` was left
behind fails rather than installing what was not checked. Should one fail that way, run
`mise lock` on its branch and push the result.

### The Dependency Dashboard

Renovate keeps an issue titled "Dependency Dashboard" up to date. It lists every dependency
Renovate found, the pull requests that are open, the updates waiting for Monday (under
"Awaiting Schedule") and those waiting for their 7 days, or the 3 days of a fix of a
vulnerability (under "Pending Status Checks"). To
have one of those opened at once, tick its checkbox, then run the workflow by hand (Actions,
"Renovate", "Run workflow"). A new tag of `rust` or `golang` that waits for `mise.toml` is
listed under "Group Size Not Met" ([Rust and Go](#rust-and-go)).

When Renovate leaves a pull request unmerged or a branch as it was, its log says why at the
debug level only: run the workflow by hand with "How much Renovate logs" set to `debug`.

### Known vulnerabilities

Renovate's fixes of vulnerabilities do not cover every dependency. A vulnerable crate that
another crate brings in, and Go's standard library, get no pull request of that kind: their
updates wait for Monday and their 7 days like any other, with nothing to say that they fix a
vulnerability. `.github/workflows/vulnerabilities.yml` looks for what is left:

- The job `rust` runs `mise run rust-vuln`: cargo-deny's advisories check, configured in
  `deny.toml`, of `Cargo.lock` against the RustSec advisory database, with every feature and
  for every target.
- The job `go` runs `mise run go-vuln`: govulncheck, of the Go modules and of the standard
  library of the Go in `mise.toml` (which releases are built with), against Go's vulnerability
  database. Only a vulnerability whose code is called fails; one in a package that is imported
  or a module that is required, but whose vulnerable code is not called, is reported only.

It runs on Mondays at 9:23 JST, after Renovate has opened the week's pull requests; on a pull
request that changes `Cargo.lock`, `go.mod`, `go.sum`, the Go code (`cmd/`, `internal/`),
`mise.toml`, `mise.lock`, `deny.toml`, `govulncheck.toml` or the workflow; and by hand
(Actions, "Vulnerabilities", "Run workflow"). `mise run vuln` runs both checks locally.

It is not part of CI, and `ci-ok` does not wait for it: what it finds changes when an advisory
is published, not only when the code does. A pull request that fails it can still be merged,
and the pull requests that merge themselves do not wait for it. When the weekly run fails,
GitHub sends its usual notification of a failed run to whoever last changed the workflow's
`cron` line; no issue is opened. The log names each advisory, with what it is about and its
link; govulncheck's also gives the version that fixes it, and cargo-deny's gives it when the
crates that depend on it allow the update, or else lists those that do not.

When it fails, update the dependency to the release that fixes the advisory. If Renovate has
that update on the Dependency Dashboard, tick it there to have it opened at once. An advisory
that cannot be fixed at once is ignored for a while (below).

#### Advisories that cannot be fixed at once

An advisory that cannot be fixed at once, because no release fixes it yet or the release is
still waiting its 7 days, for instance, is ignored for a while: in `deny.toml` for a crate, in
`govulncheck.toml` for Go. The two are written alike, and the rules are the same:

1. `reason` says why it cannot be fixed yet, what it affects here, and where its fix is
   followed: a Multica issue or a Renovate pull request.
2. `expiry` is a date no more than 30 days after the day the entry is added. After that day
   (in UTC) the entry no longer applies, and the check fails again. To keep the advisory
   ignored for longer, look again at what it affects and change the expiry in a pull request.
3. Once the fix is in, remove the entry. An entry that no longer matches anything fails the
   check, expired or not, so that it is not forgotten.

```toml
# deny.toml
[advisories]
ignore = [
  { id = "RUSTSEC-2026-0600", reason = "...", expiry = "2026-12-14" },
]
```

```toml
# govulncheck.toml
ignore = [
  { id = "GO-2026-6859", reason = "...", expiry = "2026-12-14" },
]
```

cargo-deny reads `deny.toml` itself. govulncheck cannot ignore anything, so `mise run go-vuln`
reads `govulncheck.toml` and decides from govulncheck's report, as cargo-deny would. It fails
as well on an entry without a `reason`, or whose `expiry` is not a date. Write the expiry in
quotes, as `"2026-12-14"`, in both files.
After adding or removing an entry, run the workflow by hand, or let the pull request run it.

### Setting up Renovate

Once, by someone who administers the repository, before `renovate.yml` reaches main. Without
steps 1 and 2 the workflow fails for want of the token; it can be re-run once they are done.

1. **Create the token.** On GitHub: Settings → Developer settings → Personal access tokens →
   Fine-grained tokens → Generate new token. Fill in these fields and leave the others as
   they are:
   - Token name: one that says what it is for, such as `mondenkind renovate`.
   - Expiration: a date you will renew it by, such as 90 days.
   - Resource owner: `nomeaning777`.
   - Repository access: Only select repositories, then `nomeaning777/mondenkind` alone.
   - Repository permissions: Commit statuses, Contents, Issues, Pull requests and Workflows
     set to Read and write, and Dependabot alerts set to Read-only. Metadata stays Read-only
     and every other permission stays No access.

   Renovate uses Contents for its branches, Pull requests for its pull requests, Workflows to
   change the workflows (an update of an action does), Commit statuses for the statuses it
   puts on its commits, Issues for the Dependency Dashboard, and Dependabot alerts to learn of
   vulnerabilities. A personal access token is used, not `GITHUB_TOKEN`, as `GITHUB_TOKEN`
   cannot change workflows, and the runs of a pull request it opens wait for someone to
   approve them. The token is not release-please's either, so that the release workflow does
   not hold the right to change workflows.

   When the token expires, the Renovate workflow fails. Generate a new token the same way and
   replace the secret of step 2 with it.

2. **Create the environment and store the token in it.** In the repository: Settings →
   Environments → New environment, name it `renovate`, then Configure environment. There:
   - Deployment branches: Selected branches and tags, then Add deployment branch or tag rule
     with Ref type Branch and the name pattern `main`, then Add rule.
   - Environment secrets: Add Secret, with the name `RENOVATE_TOKEN` and the token of step 1
     as the value, then Add secret.

   As with `release`, the secret is the environment's so that only a workflow on main reads
   it. Set no required reviewers or wait timer: the workflow runs every day, and would wait
   on them each time.

3. **Turn on issues.** In the repository: Settings → General → Features, then Issues. The
   Dependency Dashboard is an issue.

4. **Protect main.** In the repository: Settings → Rules → Rulesets → New ruleset → New branch
   ruleset. There:
   - Ruleset name: one such as `main`. Enforcement status: Active.
   - Bypass list: empty. When main must be pushed to in an emergency, disable the ruleset for
     the while.
   - Target branches: Add target, then Include default branch.
   - Restrict deletions and Block force pushes: on.
   - Require a pull request before merging: on, with Required approvals 0. An approval
     required would keep the one who owns the repository from merging their own pull
     requests.
   - Require status checks to pass: on. Add checks, then `ci-ok` with GitHub Actions as its
     source. Require branches to be up to date before merging: off. With it on, merging one
     pull request would make every other one rebase and run CI again; CI runs on every push
     to main as well, so a combination that breaks is seen there.

   `ci-ok` passes only when every job of CI did, so jobs can come and go without the ruleset
   being touched. Every pull request, a release pull request too, is merged only once it
   passes. Auto-merge has to be allowed as well (Settings → General → Pull Requests → Allow
   auto-merge), for the pull requests that merge themselves.

5. **Turn on the alerts of vulnerabilities.** In the repository: Settings → Advanced Security,
   then Dependency graph and Dependabot alerts on. Leave Dependabot security updates and
   Dependabot version updates off: their pull requests would duplicate Renovate's.

## Building a release again

When a build or an upload failed, or something about it has to be done again: Actions,
"Release", "Run workflow", with the release's tag (`v0.1.0`). It builds the tag, pushes the
image and replaces the assets of the release; release-please does not run. Running it twice
leaves what one run leaves. `X.Y` and `latest` are moved only if no later release has them,
so building an old release again does not move them back to it.

## Verifying the CLI

```sh
gh release download v0.1.0 --repo nomeaning777/mondenkind --pattern 'mondenkind-linux-*' --pattern SHA256SUMS
sha256sum -c SHA256SUMS
```

## Setting it up

Once, by someone who administers the repository. Steps 1 to 3 come before the first push to
main with `release.yml` on it; step 4 comes after the first release.

1. **Create the token.** On GitHub: Settings → Developer settings → Personal access tokens →
   Fine-grained tokens → Generate new token. Fill in these fields and leave the others as
   they are:
   - Token name: one that says what it is for, such as `mondenkind release-please`.
   - Expiration: a date you will renew it by, such as 90 days.
   - Resource owner: `nomeaning777`.
   - Repository access: Only select repositories, then `nomeaning777/mondenkind` alone.
   - Repository permissions: Contents, Issues and Pull requests set to Read and write.
     Metadata stays Read-only and every other permission stays No access.

   release-please uses Contents for the release branch, the tag and the GitHub Release, Pull
   requests for the release pull request, and Issues for the labels it puts on that pull
   request (`autorelease: pending`, `autorelease: tagged`). All of it appears under the token
   owner's name. A personal access token is used, not `GITHUB_TOKEN`, so that CI runs on the
   release pull request without anyone approving it: the runs of a pull request that
   `GITHUB_TOKEN` opens or updates wait for someone with write access to approve them. Every
   other job uses `GITHUB_TOKEN`.

   When the token expires, the release-please job fails on the next push to main. Generate a
   new token the same way and replace the secret of step 2 with it.

2. **Create the environment and store the token in it.** In the repository: Settings →
   Environments → New environment, name it `release`, then Configure environment. There:
   - Deployment branches: Selected branches and tags, then Add deployment branch or tag rule
     with Ref type Branch and the name pattern `main`, then Add rule.
   - Environment secrets: Add Secret, with the name `RELEASE_PLEASE_TOKEN` and the token of
     step 1 as the value, then Add secret.

   This is the only secret the workflow needs. It is the environment's, not the repository's,
   because a repository secret would be readable by a workflow on any branch. Set no required
   reviewers or wait timer: the release-please job runs in this environment on every push to
   main, and would wait on them each time.

   A workflow run that names `release` before it exists creates it, with no branch rule and
   no secret. If main received `release.yml` before this step, configure that environment as
   above, then re-run the failed release-please job.

3. **Merge pull requests by squashing only.** In the repository: Settings → General → Pull
   Requests:
   - Allow merge commits: off.
   - Allow squash merging: on, with the default commit message "Default to pull request
     title".
   - Allow rebase merging: off.

   The changelog is then one line per pull request, its title. Each pull request is one
   commit on main, so `BEGIN_COMMIT_OVERRIDE` in its description can correct its line. A merge
   commit would add the pull request's title on top of each of its commits: its message carries
   the title after a blank line, which release-please reads as a change of its own. A rebase
   merge would put every commit of the pull request on main, and each of a type the changelog
   shows would be a line of its own.

4. **Make the image public, after the first release.** GHCR makes a package private when a
   private repository first pushes it. Open `mondenkind` from the Packages tab of the
   `nomeaning777` profile, then Package settings → Danger Zone → Change visibility → Public,
   and type `mondenkind` to confirm. A public package cannot be made private again. Leave
   `mondenkind-buildcache`, the build cache, private: its layers hold the source.

## Adding an architecture

Another architecture is one more entry in the `build` job's matrix, on a runner of that
architecture (`ubuntu-24.04-arm` for arm64); the image job puts every architecture under the
same tags. The Dockerfile knows the musl target for `arm64` already.
