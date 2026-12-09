# Debian packaging: an installable `.deb` now, a tree the archive can take later

Status: **APPROVED 2026-12-08** — D1 two modes, D2 next tag carries the first `.deb`, D3 `GPL-3.0-or-later`, D4 amd64 + arm64. Execution: subagent-driven.
Date: 2026-12-08
Author: design session (agent), for rmoriz

## 1. Intent

Ship a `debian/` directory that does two jobs with one tree:

1. **A `.deb` users can install** — built from the repository without any crate
   being packaged in Debian, published next to the existing release binaries
   from the next tag on, so `apt install ./git-time_<version>-1_amd64.deb` works
   on Debian 13 and its derivatives.
2. **A packaging tree whose shape is the archive's** — `control`, `rules`,
   `copyright`, `changelog`, `watch`, man page and autopkgtest the way Debian
   wants them, so that when the missing crates are packaged the upload is a
   version bump, not a rewrite.

The second job is deliberately not "submit now". Debian's Rust team requires
every crate to come from the archive (`Rust/Packaging`, the team's book, Policy
§4.13 on convenience copies), and the sigstore stack plus a release-candidate
`cms` are not in the archive. A `debian/` that pretends otherwise would be a
tree nobody can build; one that vendors and calls itself ready would be rejected
at review.

## 2. What ships

| Artifact | Where | Built from |
|---|---|---|
| `git-time_<version>-1_amd64.deb` | GitHub release assets, starting with the next tag | vendored crates, `debian/` |
| `git-time_<version>-1_arm64.deb` | GitHub release assets, starting with the next tag | vendored crates, `debian/` |
| `debian/` source tree | `main` | hand-written + generated `control`/`changelog` |
| `debian/missing-deps.txt` | `main` | `cargo-debstatus` inventory, generated |
| archive upload | not yet | requires the missing crates + a sponsor |

## 3. Goals

- G1 `scripts/build-deb.sh`, in a Debian 13 container with no network after
  vendoring, produces an installable `git-time` `.deb`; it runs `debian/rules
  clean`, then `cargo vendor`, then `dpkg-buildpackage -b -d -nc`, so the clean
  step never deletes the tree it is about to build.
- G2 The same `debian/` builds from the archive's registry (`/usr/share/cargo/registry`)
  once the dependencies exist, with no vendored tree present.
- G3 `git time --version`, the man page, `docs/manual.md` and `README.md` land in
  the package; `/usr/share/doc/git-time/copyright` is DEP-5.
- G4 The package installs `/usr/bin/git-time` (the name `git` looks up for
  `git time`) and depends on `git` at runtime.
- G5 An autopkgtest that needs no network and asserts the installed tool runs
  and its man page is present.
- G6 CI builds the `.deb` for amd64 and arm64 on a release tag, runs `lintian`
  with errors fatal, and attaches both to the release alongside the four bare
  binaries.
- G7 The dependency gap is written down: which crates are missing, at which
  version, so the archive track is a list, not a feeling.

## 4. Non-goals

- No ITP bug, no RFS, no mentors upload in this change. The tree and the list
  prepare them; filing is a separate, human act.
- No `git-time-dbgsym` policy work, no multi-arch cross-building, no `.dsc`
  for the vendored build (binary-only packages are enough for G1).
- No change to git-time's behaviour, config format, or the release binaries.
- No shell completions; none exist upstream today.
- No packaging of the missing crates themselves.

## 5. Anti-goals

- A1 A `.deb` that needs network at build time, or that silently builds
  against crates other than `Cargo.lock`'s.
- A2 A committed `vendor/` directory or a committed `.cargo/config.toml` that
  redirects crates.io for everyone who clones the repo.
- A3 A `debian/control` whose `Build-Depends` are a superset nobody can
  satisfy in a documented way, with no note saying which and why.
- A4 A vendored binary package whose copyright file claims the vendored crates
  are first-party or under the project's licence.
- A5 A release whose `.deb` version disagrees with `Cargo.toml` or the tag.

## 6. Constraints

- **Toolchain.** `rust-toolchain.toml` pins 1.100.0; the MSRV is 1.88; the
  edition is 2024. Debian 13 ships rustc 1.85.1, sid ships 1.99.1. The archive
  build works on sid's compiler; the vendored `.deb` must be built with rustup
  in a Debian 13 container so its glibc baseline stays Debian 13's, not sid's.
- **Dependencies.** 278 distinct crates in `Cargo.lock`. In sid: `cms` (both
  0.2.3 and 0.3.0-rc.2), `sigstore-tsa`, `sigstore-types`, `sigstore-crypto`
  are absent; `base64` 0.23, `zstd` 0.14 and `x509-cert` 0.3 are newer than
  what sid carries. Windows/macOS/Android-only crates are absent too and do not
  matter on Linux.
- **Name and licence.** `git-time` is unclaimed in Debian. The workspace is
  `GPL-2.0-only` today and links Apache-2.0-only crates (`sigstore-tsa`,
  `sigstore-types`, `sigstore-crypto`, `flagset`, `sync_wrapper`, `ring`), a
  combination GPLv2 cannot convey. Decided 2026-12-08: the workspace moves to
  `GPL-3.0-or-later` first (see 6.1), which is what the `.deb` then states.
- **Upstream tarball.** Releases carry bare binaries only. `uscan` reads
  GitHub's per-tag archive (8.7), so nothing in the release workflow changes
  for the packaging to work.
- **Packaging tools.** debhelper 13.24 in Debian 13 (compat 13 is the common
  floor); `dh-rust` 0.0.11/0.1.4 provides the `rust` sequence for the archive
  build; lintian 2.122/2.144; `cargo-debstatus` is packaged for the inventory.
- **`git-time` is used by `git`** through PATH lookup in hooks; the package must
  not move or rename the binary.
- **First published package.** v0.3.1 is tagged and released, and its tree has
  no `debian/`; `release.yml` runs on tag push only. The first `.deb` therefore
  ships with the next tag, and nothing is retro-uploaded to v0.3.1.
  `debian/changelog` is committed at the current version (`0.3.1-1`) so the
  guard in 8.6 passes on `main`, and the release commit replaces it with the new
  version as part of the usual bump.

### 6.1 Licence prerequisite (decided)

`GPL-3.0-or-later`, because the alternative is either a binary that cannot be
conveyed (`GPL-2.0-only` with Apache-2.0 inside) or a `debian/copyright` that
admits a violation. The change is a prerequisite commit, not a packaging task:

- `[workspace.package] license = "GPL-3.0-or-later"` in `Cargo.toml`;
- `LICENSE` becomes the GPLv3 text (the GPLv2 text in git history remains);
- `main.rs`'s `VERSION` banner — the one line every audit reads — and the test
  that asserts it (`hook_flows.rs`) move to GPL-3.0-or-later and the GPLv3 URL;
- `README.md`'s License section follows;
- `deny.toml`'s allow list carries `GPL-3.0-or-later` in place of `GPL-2.0-only`, for the
  workspace crates.

It is safe to do: every dependency licence in the graph is GPLv3-compatible
(MIT, Apache-2.0, ISC, BSD, Unicode-3.0, Unlicense, CC0, Zlib, BSL-1.0,
CDLA-Permissive-2.0, LGPL-2.1-or-later), no dependency is GPL-2.0-only, and the
only human author in `git log` is the repository owner. The relicense gets its
own release-note entry, because it changes what downstream users may do.

## 7. Approaches

**A — one `debian/` tree, two build modes (chosen).** `debian/rules` builds
offline from `vendor/` when it is present and falls through to `dh-rust` when
it is not. One control, one changelog, one copyright: the archive upload reuses
everything and the vendored build exercises it on every release.

**B — `cargo deb` for the `.deb`, `debian/` kept archive-only.** Smallest
maintainable surface; `cargo-deb` reads `Cargo.toml` and needs no vendor tree.
But nothing exercises `debian/` until the crates exist, so the archive path
rots silently, and users get a `.deb` whose description/man page packaging is
a second, parallel implementation.

**C — vendor everything and submit that.** Accepted for a handful of packages
with an ftp-master exception; for a 278-crate application the Rust team will
say no, and the copyright file would be a generated monster. Rejected.

**D — wait for the sigstore stack to be packaged.** Honest about the archive,
but gives the user nothing to install and depends on someone else's work.
Rejected as the *only* path; kept as the archive track inside A.

A costs a conditional in `rules`. That is the one thing a reviewer may dislike,
so the condition is on the presence of `vendor/` (a directory the archive tree
never contains) and `debian/README.source` explains it.

## 8. The design

### 8.1 Files

```
debian/
  changelog               0.3.1-1 at commit time, bumped with each release
  control                 Source/Build-Depends (both modes), Package: git-time
  copyright               DEP-5 for first-party files; vendored crates by reference
  docs                    README.md, docs/manual.md, docs/format.md
  manpages                docs/git-time.1
  rules                   two modes (below)
  watch                   GitHub per-tag archive, v-prefix mangled
  upstream/metadata       Repository, Bug-Submit, Archive
  source/format           3.0 (quilt)
  source/options          tar-ignore and extend-diff-ignore for build products
  clean                   target/, vendor/, .cargo/, build/, debian/vendor-licenses
  README.source           how the two modes work, what blocks the archive
  missing-deps.txt        generated inventory, one crate per line
  tests/control           autopkgtest: smoke, no network
  tests/smoke             version, help, man page, hermetic `install`, seal + imprint + doctor/verify
scripts/
  build-deb.sh            vendor -> build -> dist-deb/*.deb (no source package)
  debian-deps.sh          Cargo.lock + Debian Sources -> missing-deps.txt,
                          Build-Depends lines
```

Nothing under `debian/` is generated at build time except `debian/vendor-licenses`
(see 8.4), and that file is `.gitignore`d because the archive tree never has
`vendor/`. `scripts/*.sh` are committed and documented in `debian/README.source`.

### 8.2 `debian/rules`

```
VENDORED := $(if $(wildcard vendor),1,0)

%:
	dh $@ $(if $(filter 1,$(VENDORED)),,--with rust)

override_dh_auto_build:
ifeq ($(VENDORED),1)
	cargo build --release --locked --offline --target-dir=target
else
	dh_auto_build
endif

override_dh_auto_test:
ifeq ($(VENDORED),1)
	cargo test --release --locked --offline --target-dir=target
else
	dh_auto_test
endif

override_dh_auto_install:
	install -Dm755 target/release/git-time debian/git-time/usr/bin/git-time
```

- Vendored mode sets `CARGO_NET_OFFLINE=true` and never reads
  `/usr/share/cargo/registry`; `.cargo/config.toml` is written by
  `scripts/build-deb.sh` and removed by `debian/clean`.
- **Ordering is load-bearing.** `dpkg-buildpackage` runs `debian/rules clean`
  before `build`, and `clean` deletes `vendor/` and `.cargo/` (they are build
  products, and a source package must not contain them). The script therefore
  vendors *after* an explicit clean and passes `-nc`, so `VENDORED` is 1 when
  `dh_auto_build` runs. Running `dpkg-buildpackage` by hand on a fresh checkout
  is archive mode, not vendored mode; `debian/README.source` says so.
- Archive mode deliberately does **not** pass `--locked` and does not ship a
  `vendor/`; `dh-rust` supplies the Debian registry and drops `Cargo.lock`'
  exact versions, which the Rust policy expects.
- `dh_auto_test` in archive mode needs the dev-dependencies packaged
  (`proptest`, `axum`, …); they are in the `Build-Depends` list.

### 8.3 `debian/control`

- `Source: git-time`, `Section: vcs`, `Priority: optional`,
  `Maintainer: Roland Moriz <roland@moriz.de>`, `Standards-Version: 4.7.4.1`,
  `Rules-Requires-Root: no`,
  `Build-Depends: debhelper-compat (= 13), cargo, rustc, dh-rust, cmake,
  pkg-config, git, gnupg, openssh-client, openssl`, plus the `librust-*-dev`
  lines generated by `scripts/debian-deps.sh`; `X-Cargo-Crates: git-time-cli`
  tells `dh-rust` which crate in the two-crate workspace is the application.
- `Package: git-time`, `Architecture: any`, `Depends: ${shlibs:Depends},
  ${misc:Depends}, git`, `Built-Using:` absent (vendored crates are not
  archive packages), `Description:` from the README's first paragraph, with
  an extended description naming the TSA quorum and the in-commit evidence.
- `cmake` is needed by `aws-lc-sys` in vendored mode; the C toolchain comes
  from `build-essential`, which `dpkg-buildpackage` assumes.

### 8.4 Copyright and vendored attribution

- `debian/copyright` is DEP-5: `Files: *` → `GPL-3.0-or-later`, `Copyright:
  2026 Roland Moriz`, with the licence text referenced from
  `/usr/share/common-licenses/GPL-3` rather than pasted; `Files: docs/*` same;
  a final stanza for `vendor/*` naming the local licence `vendored`, which its
  own `License: vendored` paragraph defines: the crates keep their own
  licences, and the paragraph gives the path of their texts in the package.
  That is attribution, not a licence claim. After 6.1 there is no GPL/Apache
  conflict left to explain, so the file states the licence and stops.
- `scripts/vendor-licenses.sh` walks `vendor/`, and for every
  `vendor/<crate>/` writes the crate name, version, `license` field from its
  `Cargo.toml` and the text of any `LICENSE*` file it finds, into
  `debian/vendor-licenses`. `debian/rules` installs it as
  `/usr/share/doc/git-time/vendor-licenses` when it exists, and `dh_compress`
  ships that document as `/usr/share/doc/git-time/vendor-licenses.gz`.
- The archive build has no vendor tree, so the file is absent there and the
  stanza never applies.

### 8.5 Tests

- **Build time:** the existing suite (`cargo test`) runs in both modes. Tests
  are already hermetic (`GIT_CONFIG_GLOBAL=/dev/null`, temp `GNUPGHOME`,
  loopback stub TSAs); `Build-Depends` carries `git`, `gnupg`,
  `openssh-client`, `openssl` for them.
- **autopkgtest** (`debian/tests/smoke`, `Restrictions: allow-stderr`,
  `Depends: git-time, git, man-db`): `git time --version` prints the version;
  `git time -h` exits 0; `man -w git-time` resolves; in a temp `HOME` and temp
  repo, `git time install --no-tsa` succeeds and `git time doctor --json`
  reports a `hooks_dir` and `"post-commit": "ours"`. A `git commit` has to
  print the hook's `rfc3161: sealed` line and the commit object has to carry
  `X-RFC3161-Imprint:`; `git time verify --json` has to print a `verdict`.
  The smoke therefore asserts the seal itself, not merely that the commands do
  not crash.
- **CI:** `lintian --fail-on error,warning` on the built `.deb`; overrides are
  added only with a reason, and the first lintian run decides which few are
  needed. The job also asserts that
  `/usr/share/doc/git-time/vendor-licenses.gz` is inside the `.deb`, then
  installs it (`dpkg -i`) and runs `debian/tests/smoke` against the installed
  package, so the autopkgtest is a gate rather than documentation.

### 8.6 CI

A new `debian` job in `.github/workflows/release.yml`:

- `needs: [test]`, a matrix of `ubuntu-24.04` and `ubuntu-24.04-arm`, each with
  `container: debian:trixie` (the native arch image), installing `dpkg-dev`,
  `debhelper`, `fakeroot`, `cmake`, `git`, `gnupg`, `man-db`, `openssh-client`,
  `openssl`, `lintian`, `curl`, `build-essential`, `ca-certificates`, then rustup with the pinned toolchain, then
  running `scripts/build-deb.sh` as an unprivileged `builder` user (root would
  make one suite test fail).
- Both jobs build natively (no QEMU, no cross-compile), so `arm64` costs one
  more runner and nothing else; `aws-lc-sys`'s C build stays a normal native
  build on each.
- Uploads `dist-deb/*.deb` as one artifact; `release` downloads it and adds
  both to `files:`.
- The existing asset check counts `git-time-*` and would now also match
  `git-time_…_amd64.deb` / `…_arm64.deb`; it becomes "four executables of this
  project plus exactly one `.deb` per architecture", asserted with `file` and
  counts.
- `ci.yml` gains a cheap guard: the top `debian/changelog` version without its
  Debian revision equals `[workspace.package] version`, the same way the
  release preflight compares the tag. A mismatch fails the suite, not the
  release.
- `ubuntu-24.04-arm` is a GitHub-hosted runner for public repositories; if it
  is unavailable to this repository, the fallback is `debian:trixie` arm64
  under `docker/setup-qemu-action` on the x64 runner, roughly six times slower.
  `debian/README.source` names the two runners and says which one the
  published `.deb` was actually built on.

### 8.7 The archive track

`debian/watch` reads GitHub's per-tag archive
(`/archive/refs/tags/v<version>.tar.gz`) with `uversionmangle` dropping the
`v`; `uscan` exits 1 when there is nothing newer, which is the success case
here, so any harness must treat 1 as up to date rather than as failure. That
needs no change to `release.yml`, and the `.dsc` keeps the bytes and checksums
it was built from. A byte-stable, checksummed source tarball uploaded as a
release asset is the cleaner provenance story, but it also changes the release
asset set and the check in 8.6, so it is a follow-up for the moment the ITP is
actually filed, not part of this change. `debian/README.source` records that.

`scripts/debian-deps.sh` takes the `Cargo.lock` crate list, reads the sid
`Sources` index (`.xz`, `.gz`, `.bz2` or plain), and emits:

- `debian/missing-deps.txt`: crate, locked version, sid version if any, and a
  status — `missing` (no source package), `old` (present, lower than the lock),
  `incompatible` (present, but no version inside the locked semver window) or
  `ok`;
- the `Build-Depends` block for `debian/control`, sorted and deduplicated,
  listing only `ok` crates and commenting the other three buckets;
- a header carrying the index's date, so staleness is visible without reading
  a clock.

It fails closed: an input that decompresses to nothing, parses to zero
`rust-*` sources, or would emit a `librust-*-dev` name the index's `Binary:`
fields do not offer is an error, not an all-clear.

`debian/README.source` then lists the submission sequence: ITP against `wnpp`
for the application, ITPs for the missing crates (the sigstore family, `cms`,
and the version bumps), then RFS with the `debian/` tree and the built `.deb`.
It also says plainly that the `librust-*-dev` list in `control` is a target,
not a current state, and that `dpkg-buildpackage -d` (skip the dependency
check) is what the vendored script uses because of it.

### 8.8 Release coupling

The release checklist in `AGENTS.md` gains `debian/changelog`: base version =
`[workspace.package] version`, revision `-1`, distribution `unstable`, date
set. The man page's `.TH` and the README snippet are already on that list. The
CI guard in 8.6 makes forgetting it fail before the tag is pushed. The first
tag after this change is the first one whose CI publishes `.deb`s, so its
release note says so, under a `## Notes` line as usual.

## 9. What the docs say

- `debian/README.source`: both modes, the archive blockers, the `-d` flag, which
  arm64 runner shipped, and how to regenerate `missing-deps.txt`.
- `README.md`: an "Install (Debian)" paragraph pointing at the release `.deb`
  and noting that the archive package is pending its dependencies; the License
  section follows 6.1.
- `docs/STATUS.md`: a "Debian packaging" section with the release-note bullet
  pattern, the missing-crate list by reference, the licence change, and what is
  deliberately not done (ITP/RFS).
- `AGENTS.md`: `debian/changelog` in the release step; `scripts/build-deb.sh`
  in the commands block.

## 10. Verification of the packaging itself

- `scripts/build-deb.sh` in a clean `debian:trixie` container produces a `.deb`;
  `dpkg -i` in a fresh trixie container; `git time --version`; `man git-time`;
  `git commit` in a temp repo seals or degrades exactly as the binary release
  does.
- `lintian` clean (errors and warnings) on that `.deb`.
- A source package built with `dpkg-buildpackage -S -d` after a realistic
  `git-time_0.3.1.orig.tar.gz` exists carries no `vendor/`, `target/`,
  `build/`, `dist-deb/` or `.cargo/` in either tarball (`tar-ignore` covers the
  orig, `extend-diff-ignore` the debian tarball).
- `scripts/debian-deps.sh` run twice produces byte-identical output (given the
  same index), so a diff means the archive moved; an empty index or an empty
  `Cargo.lock` exits non-zero and leaves the previous file intact.
- The CI guard fails on an intentional mismatch between `Cargo.toml` and
  `debian/changelog`.

## 11. What is left to the builder

- Whether `dh-rust`'s `--with rust` sequence or a plain `override_dh_auto_build`
  (call `cargo build` against `/usr/share/cargo/registry` with a written
  `.cargo/config.toml`) is the archive-mode implementation; `dh-rust` 0.0.11 in
  trixie and 0.1.4 in sid should both be tried, and the simpler one kept.
- The exact `lintian-overrides` entries, decided by running lintian once.
- Whether `aws-lc-sys` needs `clang`/`libclang-dev` in `Build-Depends` or ships
  pregenerated bindings for amd64/arm64 Linux; resolved by the first container
  build, not guessed.
- The description's extended text and the `Section` value (`vcs` vs `utils`),
  settled by what `apt-cache show` for similar tools reads like.
