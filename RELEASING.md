# Releasing

`mft` is published to crates.io, with `mft_dump` and `evtx-recover` binaries attached to a GitHub
release. `evtx-recover` has the version of `mft` and is not published to crates.io.

## One-time setup

- A crates.io token in the `CRATES_IO_TOKEN` Actions secret.

## Cut a release

1. Pick the version. While on 0.x, a breaking change or a new feature bumps the minor version
   and fixes alone bump the patch version. `cargo semver-checks check-release` flags API breaks.
2. Open a `chore(release): X.Y.Z` PR that bumps `version` under `[workspace.package]` in
   `Cargo.toml` (`Cargo.lock` is not tracked), and adds a
   `## [X.Y.Z] - YYYY-MM-DD` heading under `## [Unreleased]` in `CHANGELOG.md`, so that
   `## [Unreleased]` stays, empty, for the next pull request. The new section becomes the
   GitHub release's notes, followed by GitHub's list of merged PRs, and CI fails the PR
   without it.
3. Run every check of `AGENTS.md` once, whatever the release changes, before the pull request
   leaves draft. CI runs only the main ones on each pull request.
4. Merge it when its `Release` run has passed on its last commit. The job
   `Build macOS binaries (macos-15, aarch64-apple-darwin)` of that run is the only one that tests on
   macOS: nothing later in the release does, and the crate is published without waiting for a Mac.
   When GitHub had no Mac for it, the commands of its test step on Omer's Mac stand in. When GitHub
   had no Mac for the Intel job, merge all the same: the release builds those binaries again.

The merge runs `.github/workflows/auto-tag.yml`. It sees a `Cargo.toml` version with no tag,
pushes the `vX.Y.Z` tag on the merge commit, and runs `.github/workflows/release.yml` on the
tag: preflight, Linux and Windows binaries, GitHub release, then `cargo publish`. The macOS
binaries are built beside the others, and each one joins the GitHub release when the release
exists. If the version has no notes in `CHANGELOG.md`, auto-tag fails without tagging it; merging
a PR that adds them runs it again.

`release.yml` publishes only when it runs on a tag. On a pull request whose version has no tag, and
with `gh workflow run release.yml --ref <branch>`, it runs the tests on macOS, builds every binary
and packages the crate with `cargo publish --dry-run`.

Pushing a `vX.Y.Z` tag by hand still runs `release.yml` directly; auto-tag then skips that
version because the tag exists. If auto-tag pushed the tag but no release started, run
`release.yml` on the tag from the Actions tab. To retry a failed release, re-run the failed jobs
of its `release.yml` run. If it failed because of the code, leave the tag where it is and ship
the fix as the next patch release. A failed Linux or Windows build, or a failed GitHub release,
stops the run before crates.io, so that version never reached it. A failed macOS build does not:
the version is on crates.io without its macOS binaries.

## When GitHub has no Mac

GitHub sometimes has no Mac for a job. The job stays in the queue, and in the end GitHub cancels
it, with no steps and no logs. The release goes out without that Mac's binaries. A file that is
on the release is never replaced, so each of these steps adds only what is missing.

1. If a macOS job is still in the queue an hour after everything else has finished, cancel the
   run. Then re-run its failed jobs. If there is still no Mac, try again after one hour and
   after four.
2. If those runs got no Mac either, build the missing binaries on Omer's Mac and attach them.
   Give the script only the targets that the release lacks:

   ```sh
   (
     set -e
     TAG=vX.Y.Z
     GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 --branch "$TAG" \
       https://github.com/omerbenamram/mft "/tmp/mft-$TAG"
     cd "/tmp/mft-$TAG"
     scripts/build_macos_release.sh aarch64-apple-darwin x86_64-apple-darwin
     gh release upload "$TAG" dist/*
   )
   ```

   `scripts/build_macos_release.sh` is what the release runs on GitHub's Macs. Ask Omer before
   this step: it uses his Mac, and it adds files to a published release that GitHub did not
   build.
