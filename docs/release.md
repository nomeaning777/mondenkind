# Releases

ProxyBox and the CLI are released together, under one version for the whole workspace
(`[workspace.package] version` in `Cargo.toml`). A release is a tag `vX.Y.Z` and its GitHub
Release, made by [release-please](https://github.com/googleapis/release-please) from the
commit messages. Each release brings:

- `CHANGELOG.md`, with a section for the release; the GitHub Release has the same text.
- The ProxyBox image (the `runtime` target, `linux/amd64`) at `ghcr.io/nomeaning777/mondenkind`,
  tagged `X.Y.Z`, `X.Y` and `latest`.
- The CLI as a static musl binary, `mondenkind-linux-x86_64`, attached to the GitHub Release
  with `SHA256SUMS`. It comes out of the same build as the image, so it is the same file as
  the one ProxyBox hands to environments, and `mondenkind setup` does not replace one with the
  other.

`.github/workflows/release.yml` does all of it; `release-please-config.json` and
`.release-please-manifest.json` are release-please's settings and the version last released.

## Making a release

1. Merge into main as usual. On every push to main, release-please opens a pull request
   titled `chore(main): release X.Y.Z`, or updates the one that is open. It sets the version
   in `Cargo.toml` and `Cargo.lock` and adds the release's section to `CHANGELOG.md`. CI runs
   on it like on any other pull request.
2. Merge the release pull request when the release should be made. The push that merges it
   makes the tag and the GitHub Release; the jobs after it build the image, push it and attach
   the CLI. The GitHub Release is there before what is attached to it: about twenty minutes
   on GitHub's standard runners, a build from scratch.

The commits decide the version and what the changelog says, by the type at the start of their
subject:

| Commit              | Next version (while below 1.0.0) | Changelog                      |
| ------------------- | -------------------------------- | ------------------------------ |
| `feat:`             | 0.X+1.0                          | under "Features"               |
| `fix:`              | 0.X.Y+1                          | under "Bug Fixes"              |
| `feat!:`, `fix!:`   | 0.X+1.0                          | under "⚠ BREAKING CHANGES" too |
| `perf:`, `revert:`  | 0.X.Y+1                          | under their own heading        |
| `docs:`, `ci:`, ... | 0.X.Y+1                          | left out                       |

A breaking change raises the minor version rather than the major one until 1.0.0
(`bump-minor-pre-major`). The subject is what the changelog shows, as it was written; a pull
request merged with a merge commit contributes each of its commits.

Only commits that the changelog shows make a release pull request: one made of `docs:`,
`ci:`, `build:`, `test:` and `chore:` alone waits for the next `feat:` or `fix:`.

To release under another version than the commits give, put `Release-As: X.Y.Z` on a line of
its own at the end of a commit's message.

### Changing the changelog

release-please writes the release pull request anew whenever main moves, so an edit pushed
to its branch does not last. To change what a release says, edit the GitHub Release and
`CHANGELOG.md` after it is made, the latter in a pull request of its own.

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

Once, by someone who administers the repository:

- **The token.** release-please acts with a fine-grained personal access token, so that CI
  runs on the release pull request without anyone approving it: the runs of a pull request
  that `GITHUB_TOKEN` opens or updates wait for someone with write access to approve them.
  Its repository access is this repository alone; its permissions are Contents,
  Pull requests and Issues, read and write (Issues for the labels release-please puts on its
  pull requests). Every other job uses `GITHUB_TOKEN`.
- **The environment.** Create the environment `release`, limit its deployment branches to
  `main`, and store the token there as the secret `RELEASE_PLEASE_TOKEN`. A repository secret
  would be readable by a workflow on any branch.
- **The image's visibility.** GHCR makes a package private when a private repository first
  pushes it. After the first release, make `mondenkind` public in the package's settings.
  Leave `mondenkind-buildcache`, the build cache, private: its layers hold the source.

When the token expires, the release-please job fails on the next push to main; issue a new one
and replace the secret.

## Later

- Another architecture is one more entry in the `build` job's matrix, on a runner of that
  architecture (`ubuntu-24.04-arm` for arm64); the image job puts every architecture under
  the same tags. The Dockerfile knows the musl target for `arm64` already.
- Images of main between releases (an `edge` tag) are not made.
