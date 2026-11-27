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
2. Check the base images for new digests, and merge an update of them first if there are
   ([below](#updating-the-base-images)). This comes before every release, as Debian's fixes
   come out at any time; when no digest has changed, there is nothing to merge.
3. Merge the release pull request when the release should be made. The push that merges it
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

## Updating the base images

The `Dockerfile` names each base image by its tag and a digest, as
`debian:trixie-slim@sha256:...`, so that a commit builds from the same images whenever it is
built. Nothing updates the digests automatically, so the images stay as they are until someone
changes them, security fixes included: the runtime image is Debian's with `ca-certificates`
added, and a fix to Debian's packages (glibc, OpenSSL) reaches it only through a new digest of
`debian:trixie-slim`. Before each release, on a branch from an up-to-date main:

1. Replace each digest in the `Dockerfile` with the one its tag points at now. This script does
   it (with GNU sed). It gets every digest before it changes anything, and stops with the
   `Dockerfile` as it was when it cannot get one:

   ```sh
   sh -eu <<'EOF'
   updates=
   for image in $(sed -n 's/^FROM \([^@ ]*\)@sha256:.*/\1/p' Dockerfile | sort -u); do
     digest=$(docker buildx imagetools inspect "$image" --format '{{.Manifest.Digest}}')
     if ! printf '%s\n' "$digest" | grep -qxE 'sha256:[0-9a-f]{64}'; then
       echo "no digest for $image: '$digest'" >&2
       exit 1
     fi
     updates="$updates $image@$digest"
   done
   for update in $updates; do
     sed -i "s|^FROM ${update%@*}@sha256:[0-9a-f]*|FROM $update|" Dockerfile
   done
   EOF
   ```

   To do it by hand, take the `Digest:` at the top of what `docker buildx imagetools inspect
   <tag>` prints. That is the digest of the multi-platform index; the ones listed under
   `Manifests:` are each one platform's, and with one of those a release would not build for
   the other platforms.
2. See what changed: `git diff Dockerfile`. If nothing did, the images are up to date and there
   is nothing more to do; go on with the release.
3. Check that the image still builds: `docker build --target runtime .`.
4. Open a pull request with the change and merge it before the release pull request. Title it
   `build: ...`, which leaves it out of the changelog and makes no release by itself; when the
   update is the reason for releasing, such as a security fix in Debian, title it `fix: ...`
   so that it makes one.

The tags stay as they are. A newer Rust or Go is a new tag, and it goes in the same pull request
as the same version in `mise.toml`: `mise run dockerfile-versions`, which CI runs, fails while
the two differ.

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
