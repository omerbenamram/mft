# Releasing

`mft` is published to crates.io, with `mft_dump` and `evtx-recover` binaries attached to a GitHub
release. `evtx-recover` has the version of `mft` and is not published to crates.io.

## One-time setup

- A crates.io token in the `CRATES_IO_TOKEN` Actions secret.

## Cut a release

1. Pick the version. While on 0.x, a breaking change or a new feature bumps the minor version
   and fixes alone bump the patch version. `cargo semver-checks check-release` flags API breaks.
2. Open a `chore(release): X.Y.Z` PR that bumps `version` in `Cargo.toml` and the `mft`
   requirement in `crates/ntfs/Cargo.toml` (`Cargo.lock` is not tracked), and adds a
   `## [X.Y.Z] - YYYY-MM-DD` heading under `## [Unreleased]` in `CHANGELOG.md`, so that
   `## [Unreleased]` stays, empty, for the next pull request. The new section becomes the
   GitHub release's notes, followed by GitHub's list of merged PRs, and CI fails the PR
   without it.
3. Merge it when the macOS tests have passed on its last commit: in the `Test (macos-latest)`
   job of its CI, or with that job's test command on Omer's Mac when GitHub had no Mac for the
   job. Nothing later in the release tests macOS, and the crate is published without waiting for
   a Mac.

The merge runs `.github/workflows/auto-tag.yml`. It sees a `Cargo.toml` version with no tag,
pushes the `vX.Y.Z` tag on the merge commit, and runs `.github/workflows/release.yml` on the
tag: preflight, Linux and Windows binaries, GitHub release, then `cargo publish`. The macOS
binaries are built after the GitHub release exists, and join it when they are ready. If the
version has no notes in `CHANGELOG.md`, auto-tag fails without tagging it; merging a PR that
adds them runs it again.

`release.yml` publishes only when it runs on a tag. On a pull request that changes `Cargo.toml`,
`build_pgo.sh` or the workflow itself, and with `gh workflow run release.yml --ref <branch>`, it
builds every binary and publishes nothing.

Pushing a `vX.Y.Z` tag by hand still runs `release.yml` directly; auto-tag then skips that
version because the tag exists. If auto-tag pushed the tag but no release started, run
`release.yml` on the tag from the Actions tab. To retry a failed release, re-run the failed jobs
of its `release.yml` run. If it failed because of the code, leave the tag where it is and ship
the fix as the next patch release; the crates.io publish runs last, so that version never
reached crates.io.

## When GitHub has no Mac

GitHub sometimes has no Mac for a job. It cancels the job after 15 minutes, with no steps and no
logs. The release goes out without that macOS binary, and its run ends as failed.

1. Re-run the failed jobs of the run. That builds and attaches only the binaries that are
   missing. If there is still no Mac, try again after one hour and after four.
2. If those runs got no Mac either, build the binaries on Omer's Mac. On Apple
   silicon this builds both. Rosetta runs the Intel one for its profile.

   ```sh
   (
     set -e
     export VERSION=vX.Y.Z RUSTUP_TOOLCHAIN=stable
     git clone --depth 1 --branch "$VERSION" https://github.com/omerbenamram/mft "/tmp/mft-$VERSION"
     cd "/tmp/mft-$VERSION"
     rustup toolchain install stable --no-self-update --component llvm-tools \
       --target x86_64-apple-darwin
     mkdir dist
     for target in aarch64-apple-darwin x86_64-apple-darwin; do
       TARGET=$target ./build_pgo.sh
       cargo build --release -p evtx-recover --target "$target"
       for tool in mft_dump evtx-recover; do
         cp "target/$target/release/$tool" "dist/$tool-$VERSION-$target"
       done
     done
     gh release upload "$VERSION" dist/*
   )
   ```

   `gh release upload` refuses to replace a file, so leave out a target whose binaries GitHub
   built.
