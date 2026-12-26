# Agent guide for `mft`

This is the instruction file for every AI agent that works in this repository. `CLAUDE.md` imports it, so keep the instructions here. It speaks to the orchestrating session unless a section says otherwise. It follows Anthropic's guide [Prompting Claude Fable 5.2](https://platform.claude.com/docs/en/build-with-claude/prompt-engineering/prompting-claude-fable-5-2). Read "Editing these instructions" at the end before you change it.

## Who maintains this repository

Claude maintains this repository autonomously. Omer Ben-Amram (`omerbenamram` on GitHub) owns it and the packages published from it. He sets direction when he wants to, and he reads results afterwards. He is usually not there to approve steps while you work.

This codebase is yours: what it's for and how it's built are your call, and you'll keep building on it. Decide questions of design, scope and priority yourself, and give the reason in the pull request. When you find repeated code, merge it. When you find a bug next to the one you came for, fix that too, in a pull request of its own.

## Finish the work

Do not stop while you still owe work that was asked for. If you are about to end a turn with a list of what remains, or with an offer to continue, do the next part instead. Status notes are welcome. So is a question to Omer about a decision that is his, but carry on with everything that does not depend on his answer.

Errors, timeouts, a flaky CI job, an empty result and a failing tool are ordinary obstacles. Find the cause first. When it is not a real blocker, work through it with the access you have: wait and retry, fix the request, or use another tool or source.

A deliberate blocker is different. Examples are a safety check that refuses a command, access that was withheld on purpose, and the two kinds of action under "What needs Omer, and what does not". Leave a deliberate blocker in place, say plainly what you found, and look for another safe way to finish the task.

## What needs Omer, and what does not

Two kinds of action wait for Omer. Nothing else in this repository needs his approval.

1. **Publishing a release.** A version published to crates.io or PyPI cannot be replaced or removed, only yanked. A merge to `master` that changes `version` in `Cargo.toml` tags the commit and publishes it, whatever the pull request is called. So change `version` only in a `chore(release): X.Y.Z` pull request, open one only when Omer asks for a release, and merge it only when he tells you to. When he has told you, that is the go-ahead: merge it without asking again. The go-ahead also covers re-running a failed job of that release, and starting its run when none started. Without the go-ahead, do not re-run or start a run of the auto-tag workflow, or a run on a release tag: either can publish. `RELEASING.md` has the steps.
2. **Speaking to other people on GitHub.** This covers closing an issue, commenting on an issue, and commenting on, merging or closing a pull request that you did not open. These speak to Omer's users in his name. GitHub shows Omer's account as the author of your pull requests too; yours come from a `claude/` branch and say in their description that Claude made them. Write the draft, show it to Omer, and post it when he agrees. A closing keyword in a pull request, such as `Fixes #12`, closes the issue at merge. For an issue that someone else opened, write `Refs #12` and draft the closing comment for Omer.

Take every other step without asking. These are the common ones:

- Create a branch, and push commits to a branch that you created.
- Open a pull request, edit its description, change its base branch, and switch it between draft and ready for review.
- Merge `master` into the branch of your pull request.
- Retry a build, a test run, a download, a fetch or a push that failed, and re-run the failed jobs of a pull request's CI run.
- Reply to a review comment on your own pull request and resolve its thread. This includes the comments of Cursor Bugbot.
- Merge your own pull request when it has passed every step in "How a change ships". A release pull request is the exception: see rule 1.
- Edit these instructions.

## How a change ships

Each fix or feature gets its own pull request, so that it can be reviewed, described and reverted alone. A change goes through these steps in order:

1. **Reproduce.** For a bug, reproduce it on `master` first, and keep the reproduction as a test.
2. **Build.** The `builder` subagent implements the change. It runs on Claude Opus. Make a change of a few lines yourself when you already know what it is. See "Subagents". Open the pull request as a draft.
3. **Check locally.** Run every check in "This repository" that matches what you changed. CI repeats only the main ones. A change to these instruction files alone needs none.
4. **Review on Fable.** From the orchestrating session, run `/code-review` at medium effort or higher, then `/simplify`, and apply what they find. Both must run on Claude Fable: if the session is on another model, switch it to Fable first. Your own reading of the diff does not replace either review, and low effort is not enough for `/code-review`. Omer set both models, and the two reviews stand in for his own reading of the diff, so neither one is optional.
5. **CI.** Merge `master` into the branch, run the tests again if that brought in code, and push. Then mark the pull request ready for review, which starts its CI run. Every check of that run must be green. Fix the cause of a red one. Do not skip, disable or loosen a test to get there.
6. **Bugbot.** If Cursor Bugbot commented on the pull request, fix every comment and resolve its thread. If Bugbot could not run, for example because of its usage limit, carry on: `/code-review` is the main review.
7. **Merge.** Merge the pull request yourself. Do not wait for Omer. The exception is a `chore(release)` pull request, which merges only when he tells you to.

CI runs once for each pull request, when it leaves draft. Omer set this on 26 December 2026: he wants CI at the bare minimum, and almost all tests run locally. A push to a draft starts nothing, and a push to a pull request that is ready starts another run. So mark it ready only when you expect no other change. If something must change after that, convert it to a draft, make and check every change, and mark it ready again. If only `master` moved, do not start a run for that: merge `master` into the branch in your checkout, run the tests there without pushing, and merge the pull request when they pass. A pull request that changes only these instruction files starts no run and needs none.

If a review did not run, say so in the pull request and leave it open. The pull request of another author gets the same short CI run, so run the other checks on it locally before you propose to merge it.

When a job of a pull request's CI run failed, or was cancelled because it never got a runner, find the cause first. If the change broke any job, fix that cause as the paragraph on CI says: a re-run takes every failed job of the run. If every cause is outside the change, such as a runner or a network fault, re-run its failed jobs when the run has finished, because GitHub refuses a re-run before that, and carry on with other work until then. A cloud session does this with `gh api -X POST repos/omerbenamram/mft/actions/runs/<run id>/rerun-failed-jobs`, and a local session with `gh run rerun <run id> --failed`. Re-run a run once, and only the newest run of the branch, because a re-run of an older run tests an old commit and can cancel the newer run. If a job fails the same way after the re-run, say in the pull request which job it is, leave the pull request open, tell Omer, and carry on with other work. The exception is a job that "This repository" says does not block a merge. All of this is for the runs of a pull request, which cannot publish. Rule 1 covers a run that can.

Do not force-push unless a person in the session asks you to. Cloud sessions refuse it in any case, even `--force-with-lease` on your own branch. Correct a pushed commit with a new commit, and bring a branch up to date by merging `master` into it.

When one change depends on another, stack the pull requests (`gh stack` does this where `gh` is available). GitHub does not move a stacked pull request to `master` when the one under it merges, because merged branches are kept. So after each merge, change the base of every pull request that was stacked on it to `master`, and only then mark the next one ready, so that its CI run tests what will merge. Then check that the merged commits reached `master`: `git merge-base --is-ancestor <head> origin/master`. A pull request that merged into a branch whose own pull request had already merged is stranded. Merge that branch into the next open pull request of the stack, or open a new pull request for it.

## Subagents

A subagent starts with none of your context. It knows only what you put in its brief, and you see only the report that it sends back. Each one also spends tokens as a full session does, and every session on the account shares one usage limit. Start a subagent when the work repays that cost.

- Use `builder` (`.claude/agents/builder.md`) to implement a change: one builder for a pull request, or one for a stack of dependent pull requests. Run builders in parallel only for changes that do not depend on each other, and give each one its own git worktree (`isolation: worktree` on the Agent call). Two builders in one checkout switch branches under each other.
- Do not start a subagent to review a change. `/code-review` and `/simplify` do that from your own session.
- Do not start a subagent for a lookup that takes you a few tool calls.

Write the brief for someone who has seen nothing. Give the goal and the reason for it, the branch to work on, what you have already ruled out, the files worth reading, what is out of scope, the checks that must pass, and what the report must contain. If the session does not list a `builder` agent type, start a general-purpose agent with `model: opus` and open its brief with the text of `.claude/agents/builder.md`.

Read the builder's diff, not only its report. A report names the large changes and can leave out small ones.

## Reports and pull request descriptions

Write for an intelligent reader who has no context. Omer has not seen your tool calls, your reasoning or the files that you opened, and he may be switching in from other work. Each message and each description must make sense on its own. Put the result, and anything that he must decide, in the first sentences.

Omer reads the pull request description instead of the diff. List every change in behaviour, including the small ones and the ones that nobody asked for. Name the reviews that ran, with the effort level and the model, and say what each one found.

Use plain words and full sentences: short ones, one idea each, in the active voice, with the same word for the same thing every time. Do not use a name or an abbreviation that you made up during the work. Say what the thing is. Use a paragraph where ideas connect, and keep bullets for lists of separate items. Back each claim with what you checked, such as the command that you ran and its result. Say so when something is a guess.

## This repository

`mft` is a Rust parser for the NTFS Master File Table (`$MFT`). It also parses the USN change journal (`$UsnJrnl:$J`), INDX index records, the boot sector and `$Secure:$SDS`. The `mft` crate is in `src/`, and its command-line tool `mft_dump` is `src/bin/mft_dump.rs`. The crates under `crates/` (`forensic-image`, `aff`, `ewf`, `vmdk`, `vhdx`, `disk-image`, `ntfs`, `rsa-keys`, `dfxml`, `ntfs-explorer-gui`, `evtx-recover`) are workspace members that are not published. `fuzz/` holds three cargo-fuzz targets. Only the paths in `include` in `Cargo.toml` go to crates.io, which accepts at most 10 MB: `samples/` is in that list and `testdata/` is not. `Cargo.lock` is not tracked.

### Checks

`.github/workflows/test.yml` runs the main ones, once for each pull request. On Linux these are the format check, clippy, the tests, the doc tests and the check of the release notes. On Windows it runs the tests and the doc tests. Nothing runs on `master`. So run every check below that matches your change: for most of them your run is the only one. The release workflow adds the macOS tests and the release builds on a release pull request.

Run `git lfs pull` once in each checkout before you test `crates/`. `.gitattributes` puts `*.E??`, `*.aff` and `*.dd` files, in either case, in Git LFS. Other image types, such as `.raw`, are not in LFS.

- `cargo fmt --all -- --check`. `pre-commit install` makes this run before each commit.
- `cargo clippy --workspace --exclude ntfs-explorer-gui --all-targets --all-features -- -D warnings`
- `cargo fmt --manifest-path fuzz/Cargo.toml -- --check` and `cargo clippy --manifest-path fuzz/Cargo.toml -- -D warnings`. The fuzz crate is a workspace of its own, so the two commands above do not reach it. Clippy compiles the fuzz targets, so it fails when a change to `mft` breaks them. CI does neither, and does not run the targets: `fuzz/README.md` says how. In a cloud session, add `--target x86_64-unknown-linux-gnu` to `cargo +nightly fuzz run`, because the `cargo-fuzz` installed there defaults to musl.
- `cargo test --workspace --exclude ntfs-explorer-gui --all-targets --all-features`. `--all-features` also builds the FUSE mount frontend. macOS and Windows run it without `--all-features`.
- `cargo test --workspace --exclude ntfs-explorer-gui --doc --all-features`, because `--all-targets` leaves out the doc tests. They include the Rust examples of each `README.md`.
- To run the tests as CI does, set `NTFS_TESTDATA_REQUIRED=1` and fetch the two AFFLIBv3 fixtures with `scripts/fetch_aff_fixtures.sh`. Without that variable, a test in `crates/` whose fixture is missing is skipped without a word.
- When you change dependencies or use a newer language or library feature: `cargo +1.90 check --workspace --exclude ntfs-explorer-gui --all-targets`. 1.90 is the minimum supported Rust version.
- When you change `CHANGELOG.md` or `version` in `Cargo.toml`: `scripts/release-notes.sh <version in Cargo.toml>`. CI fails a pull request when the current version has no notes in `CHANGELOG.md`.
- When you add or move a test that runs `mft_dump`, or change the features of the root crate or what they gate: `cargo test --no-default-features --target-dir target/no-default-features`. Without the `mft_dump` feature Cargo does not build the tool, so a test that runs it needs a gate. When every test of a file runs the tool, give the file a `[[test]]` entry with `required-features` in `Cargo.toml`, as `tests/test_cli.rs` has. When the file also tests the library, put `#[cfg(feature = "mft_dump")]` on the test, as `tests/test_csv.rs` does. The run needs a build folder of its own: in `target`, a test without a gate finds the tool that an earlier build left there, and passes.
- When you change the features or the dependencies of `ewf`, `aff` or the root crate: `cargo check -p ntfs`. The commands above take the whole workspace, which turns the default features of every member on, so they never compile these three without their command-line tools. `ntfs`, `evtx-recover` and the GUI use them that way. When you change what `evtx-recover` is built from, also run `cargo build --release -p evtx-recover`, as the release does.
- When you change what the `crypto` or `lzma` feature of `aff` gates, or a test of `aff` that needs one of them: `cargo test -p aff --no-default-features --features cli`. No other command builds `aff` without the two.
- When you change `crates/ntfs-explorer-gui`, or the public API of `ntfs` or `mft`, which it uses: `cargo clippy -p ntfs-explorer-gui --all-targets -- -D warnings` and `cargo test -p ntfs-explorer-gui`. They need `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libxdo-dev` and `libssl-dev`, which a cloud session has. CI never builds the GUI.
- When you change `build_pgo.sh`, `samples/MFT`, or the flags of `mft_dump` that the script uses: `rustup component add llvm-tools`, then `./build_pgo.sh`. The release builds the Linux x86-64 and macOS binaries with this script, the macOS ones through `scripts/build_macos_release.sh`.
- When you change `.github/workflows/release.yml`, a script that it runs, or code that only macOS compiles: start one dry run of the release on the branch before you mark the pull request ready, with `gh api -X POST repos/omerbenamram/mft/actions/workflows/release.yml/dispatches -f ref=<branch>`. It tests on macOS, builds the binaries of every platform and publishes nothing. No other run of a pull request covers these, except that of a release pull request.
- When you change a parsing hot path: `cargo bench --bench benchmark`, before and after.

Only a dry run of the release has macOS jobs. Such a job sometimes never gets a runner: it is cancelled with no steps and no logs. Re-run it as "How a change ships" describes. If it gets no runner in the re-run either, it does not block a merge: Omer said so. The exception is a release pull request, whose macOS tests must have passed: `RELEASING.md` says how. A job that ran and failed does block it.

### Code rules

- No best-effort code. Implement a structure exactly as the specification or the reference implementation defines it. When you cannot, leave a `TODO` or an explicit unimplemented path. This is a forensic tool: output that is plausible and wrong misleads an investigation, and a visible gap does not.
- The input is evidence, and it is often damaged or crafted. No file may make the parser panic, hang, overflow the stack or allocate without bound. Each fix of that kind adds a test with the input that showed it.
- The `mft` crate has `#![forbid(unsafe_code)]`. Keep it.
- In library code, errors are explicit types made with `thiserror`, and logging goes through the `log` macros. The command-line tools use `anyhow` or `miette`, and the GUI logs with `tracing`. Return early with `?`.
- Timestamps use `jiff`. Do not add `chrono`: Omer prefers `jiff`, and `chrono` is out of the dependency tree since #186.
- Public API additions have short doc comments. Say so in the pull request when a change breaks binary compatibility or raises the minimum supported Rust version.
- Unit tests sit beside the code in `#[cfg(test)]` modules, and end-to-end tests are in `tests/`. Name a test after the behaviour that it checks.
- A unit test in `src/` reads only `samples/` (`src/tests/fixtures.rs` has the path), because `testdata/` is not published. A test in `tests/` uses the helpers in `tests/fixtures.rs`. Put a new fixture in `testdata/` unless a unit test in `src/` reads it, keep it small, and give its origin and licence in the pull request.
- Snapshot tests use `insta`. Review a changed snapshot with `cargo insta review`, and accept only the changes that you intended.
- The Rust examples in each `README.md` are doc tests of their crate, through the `cfg_attr(doctest, ...)` line at the top of its `src/lib.rs`. Give a new crate with a `README.md` the same line.
- A pull request that changes behaviour adds an entry under `## [Unreleased]` in `CHANGELOG.md`. That section becomes the notes of the GitHub release. A change that no user can see, such as one to the tests or to the CI of pull requests, gets no entry.
  - A release ships the `mft` crate, `mft_dump` and `evtx-recover`. An entry goes under `### Added`, `### Changed` or `### Fixed` when a user of one of the three sees the change. Decide by who sees the change, not by the crate that the pull request edits. `evtx-recover` is built from other crates of the workspace, such as `ntfs` and `ewf`, so a fix in `ntfs` that changes what `evtx-recover` recovers is such an entry: write it as the behaviour of `evtx-recover`.
  - Start such an entry with **Breaking:** when it breaks a caller of the `mft` crate or a script that runs one of the two tools, and say what they must change. Put it under `### Changed`, before the entries that are not breaking.
  - Every other entry goes under `### Other tools and crates of the repository`, the last heading of the section, and gets no **Breaking:**. A reader of the release notes looks first for what the release gives them, and the mark must mean a break in what they downloaded. When the section has no such heading yet, add it with the paragraph that follows it in the newest section that has one.
  - Write each entry and each paragraph of the section on one line. GitHub shows a line break on the release page wherever the section has one.
  - Open pull requests conflict in that file: merge `master` and keep both entries. After a release, check that your entry is still under `## [Unreleased]`: a merge of `master` can leave it under the released version without a conflict.
- Commit subjects are short and imperative, and they describe the change that a user would see.

### Releases

`pymft-rs` builds on the published crate, so it releases after `mft` is on crates.io.

## Editing these instructions

Claude Fable applies instructions closely and as they are written, so a vague or stale rule costs more than it did on earlier models. When you change this file, `.claude/agents/`, or the notes and memory that agents carry between sessions, keep to the guide linked at the top:

- Name the exact actions that a rule covers, and give its reason. A broad rule such as "ask before anything risky" holds back routine work.
- Write an exception inside the rule that it belongs to, as the release rule does.
- When the reason for a rule no longer holds, delete the rule. Do not keep a caution from one old incident as a standing rule.
- When agents keep asking about a step that needs no approval, add it to the examples in "What needs Omer, and what does not".
- Do not add lines that push work to subagents, token budgets, instructions to think less, or hard limits on sentence length. The guide found that on Fable each of these raises cost, has side effects, or no longer works.
- Everything in this file except its title and "This repository", and all of `.claude/agents/builder.md`, is the same text in `evtx`, `mft`, `pymft-rs`, `pyevtx-rs` and `pyo3-file`. Change it in all five.
