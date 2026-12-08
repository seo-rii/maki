# Contributing to Maki

Thanks for helping. Maki is durability-critical code, so the rules below are
stricter than in most projects. `SPEC.md` is normative; `CLAUDE.md` is the
in-repository development guide with the traps that already bit us.

## Build and check

```bash
cargo build --workspace --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --locked --release -p maki -p maki-attach -p maki-check -p maki-nbdkit -p maki-witness-cli -- -D warnings   # shipped features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked   # documentation
python3 -B scripts/run_cargo_tests.py --workspace --locked
cargo test --workspace --release --locked -- --ignored   # extended release gates
python3 -B -m unittest scripts.test_docs_links -v         # link checker regressions
python3 -B scripts/check_docs_links.py                    # documentation links
python3 -m ruff check                                     # Python lint (ruff.toml)
```

The Python lint takes the ruff that `scripts/lint-requirements.txt` pins
(`python3 -m pip install --require-hashes --only-binary :all: --no-deps -r
scripts/lint-requirements.txt`, in a virtual environment); the Linux `pr`
job runs it.

CI uses Rust 1.94.0 as its reproducible baseline on Linux and Windows. A
separate job checks the latest stable compiler on both platforms, with strict
Clippy and the workspace tests. Matrix jobs do not cancel one another after a
failure. The workspace declares the baseline as its `rust-version` (every
member inherits it), so an older Cargo refuses the build and Clippy's
`incompatible_msrv` lint reports, on a newer stable, a standard library API
the baseline lacks; change it together with the workflows' pins. Use
`cargo +1.94.0` for the baseline and `cargo +stable` after updating
the local stable toolchain for compatibility checks. The workspace test runner
uses the active Cargo executable; set `RUSTUP_TOOLCHAIN=1.94.0` or `stable`
when selecting its toolchain. On Linux it passes the exact compiler-reported
nbdkit plugin artifact into native tests (see [testing](docs/testing.md)).

Formatting and strict Clippy block CI. The release gates are expensive; run
them after touching recovery, journal, overlay, store or checkpoint code (the
default suite did not catch every ordering bug in the past).

Unix-only suites (control socket, `statvfs`) are skipped on Windows;
Linux-only suites (privileged executor, process hardening, nbdkit ABI probe)
are skipped on every other platform. Run them on Linux before claiming a
change is verified. The Linux CI job installs `nbdkit`, `nbdkit-plugin-dev`
and `libnbd-bin` for the native tests. CI builds nothing on macOS: code under
`cfg(unix)` that is not Linux-only is unchecked there.

Tests that need root (a fixture given to another user, a binary run as the
daemon user, a private mount namespace) skip in an unprivileged run. The
Linux CI job runs their targets as root with `scripts/run_root_tests.py`;
locally, `python3 -B scripts/run_root_tests.py --workspace --locked` does the
same as root or with passwordless `sudo`. A new test that probes its
privilege must be listed in that script's `ROOT_TARGETS` or classified in
`scripts/test_root_tests_validation.py`, which fails otherwise.

The script suites under `scripts/` run in CI through
`scripts/run_python_tests.py`, which fails on any skipped test that its
`--allow-skip` options do not name. A script test that needs root is allowed
to skip in the runner user's steps of the `pr` job and named in its step that
runs script tests as root (`scripts/test_ci_gate_validation.py` holds the two
lists equal); a test that skips for want of a tool needs the tool installed
in the job instead. A script test reads a workflow's jobs, steps and step
scripts, loads the script it tests and builds the package tests' stand-ins
with `scripts/fixtures.py` (`scripts/test_fixtures_validation.py` holds
its readings): extend that module rather than copy a parser into a test
module or load another test module as a library. A Python test compares a
document with the source it quotes, such as a message string; what the code
does is held by a test in the crate.

## Test-first, always

SPEC §41 applies to every change:

- A feature starts with an invariant and a failing test, then the minimum
  implementation, then fault and property cases.
- A bug fix starts with a reproducing regression test that fails before the
  fix and stays in the tree permanently. Name it after the finding when there
  is one (`review_*.rs` files are the regression suites for external
  reviews; `docs/review-remediation.md` records each finding's status).
- Extended tests live behind `#[ignore]`; their historical `phase*_gate_full`
  names are stable identifiers. The `nightly-gates` job links only the test
  binaries it lists: a file that gains its first ignored test is added to
  that list (`scripts/test_ci_gate_validation.py` fails until it is).

Rules the test infrastructure imposes:

- Failpoint-using tests hold `maki_test_support::failpoints::test_lock()`
  (failpoints are process-global). So does every other test of a test
  binary in which some test arms one, since an armed failpoint fails any
  test that reaches its site meanwhile; a binary that arms none takes no
  lock.
- Time-dependent code uses the injectable `Clock` (`ManualClock` in tests);
  never real sleeps.
- Crash tests use `CrashableBacking::with_tearing`, distinguish a restart
  (`drop` + `recover`, page cache survives) from a power loss (`crash*`), and
  start each process of the code under test on `backing.process()`, which a
  power loss kills. A sweep that ends a command before each of its backing
  operations counts, cuts and ends it with the helpers of
  `maki_test_support::crash_backing::sweep` (maki-backing's own tests reach
  them through the file they include by path) rather than with hooks of its
  own.
- A test that must hold back or fail a file operation wraps its backing in
  `maki_test_support::intercept::InterceptBacking`, which forwards every
  trait method, rather than a forwarding wrapper of its own, which silently
  takes the trait defaults for the methods it does not forward.
- Debug builds run `check_invariants()` after every mutation; a sanitizer
  panic is a real bug, not flakiness.

## Non-negotiable invariants

From SPEC §12: plaintext is never persisted; FLUSH/FUA-acknowledged data
survives any crash; `checkpoint_sequence ≤ durable_sequence`; corrupted
ciphertext or an allocated-but-invalid slot returns EIO, never data or zeros.
Secrets travel only in `SecretBuffer`; nothing logs payloads; configuration
never holds secret literals; `maki-privileged` must never gain a crypto
dependency; provider results always pass through `CheckedProvider`.

## On-disk format and compatibility

Any change to bytes on disk needs a format-version bump, new golden vectors
(`tests/golden/*.crc` failing means compatibility broke), a migration note in
`docs/durable-recovery.md`, and an entry in `CHANGELOG.md`. There is no
in-place upgrade between envelopes; say so wherever the change is described.
An existing vector is never edited or deleted, even when its test prints the
new value: CI fails a change that does (`scripts/check_golden_vectors.py`).

## Documentation

- `docs/status.md` is the only place that states current support. If your
  change alters what Maki supports, update it (and
  `docs/deployment/support-matrix.md`) in the same pull request.
- External campaign results go into a new dated file under
  `docs/qualification/` and a row in its README; never rewrite an existing
  report to reflect later fixes. So do local runs worth recording: a
  maintained page says what the suites cover and links the record, and the
  link checker refuses a home-directory path or a dated `~/logs` run
  directory anywhere under `docs/` but the dated records.
- Procedures belong in `docs/operations.md` or a getting-started/deployment
  page; keep them copy-pasteable and state what they do not cover.
- Run `scripts/check_docs_links.py` before pushing.

The link checker includes tracked and nonignored new Markdown files. An
unchanged vendor document can reference a package-local path omitted from its
published archive only when its raw-byte SHA-256 matches `vendor/upstream.json`.
Edited vendor documents and project documentation keep the normal link checks;
missing files or directories included in the archive remain errors.

A fragment on a Markdown link, in-page (`#anchor`) or cross-file
(`other.md#anchor`), must name a heading of that document as GitHub slugs it,
or an explicit `<a id>`/`<a name>` anchor there. In GitHub source view, use
`?plain=1#L3` or `?plain=1#L3-L8` for existing lines of the file.
The slug is the heading's
text (inline code and links reduced to their text) in lower case, with
punctuation removed and each space turned into a hyphen, so
`Review — 2026-10-12` becomes `review--2026-10-12`; a repeated heading gets
`-1`, `-2` and so on. Fragments on source files and directories are not
checked.

Reference-style links get the same checks. Every definition
(`[label]: path#anchor "title"`) must name an existing target and anchor, even
when its label is unused. A full or collapsed reference (`[text][label]`,
`[label][]`) needs a definition in the same document, matched without regard
to case or repeated whitespace: without one, GitHub shows the brackets as
literal text. An undefined shortcut (`[label]`) is ordinary text and is not
reported.

## Commits and pull requests

- Use the conventional prefixes already in the history: `feat`, `fix`,
  `test`, `docs`, `ci`, `perf`, `style`, `chore`; `feat!` for a breaking
  change. Keep one logical change per commit.
- Say in the message which test failed before the change when it is a fix.
- A pull request that touches recovery, format or privileged code should
  state which suites and gates ran, on which platform.
- Do not commit secrets, campaign credentials, or cloud resource identifiers
  beyond what a report needs for reproducibility.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contributions are licensed under the
Apache License 2.0 ([LICENSE](LICENSE)).
