# Debian packaging Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a `debian/` tree that builds an installable `.deb` from vendored crates today and is shaped for the Debian archive tomorrow, with the GPL/Apache licence conflict resolved first.

**Architecture:** One `debian/rules` with two modes keyed on whether `vendor/` exists: vendored mode builds offline with `cargo --locked --offline`; archive mode runs `dh --with rust` against the Debian registry. `scripts/build-deb.sh` copies the working tree to `build/deb`, vendors there, and calls `dpkg-buildpackage -b -d -nc`, so nothing is written outside the repo and the clean step cannot delete the vendor tree. CI builds the `.deb` for amd64 and arm64 in `debian:trixie`.

**Tech Stack:** debhelper 13, dpkg-buildpackage, dh-rust (archive mode only), rustup 1.100.0 (vendored builds), lintian, autopkgtest, GitHub Actions containers.

**Spec:** `docs/superpowers/specs/2026-12-08-debian-packaging-design.md`

## Global Constraints

- Workspace licence becomes `GPL-3.0-or-later`; every other change assumes it.
- `rust-toolchain.toml` pins 1.100.0; MSRV 1.88; edition 2024. Debian 13 ships rustc 1.85.1 and that is *not* enough — vendored builds use rustup, archive builds use sid.
- The vendored build must run with no network after `cargo vendor`, and must not read `/usr/share/cargo/registry`.
- `vendor/`, `.cargo/config.toml`, `build/`, `dist-deb/` are never committed.
- `debian/changelog` base version equals `[workspace.package] version` at every commit.
- Cargo commands in this plan run `--offline` where they ran that way before: `cargo test --offline`, `cargo clippy --offline --workspace --all-targets -- -D warnings`, `cargo fmt --all --check`.
- Shell scripts: `#!/bin/sh`, `set -eu`, no bashisms, `shellcheck` clean.
- Commit messages say *why*; no `Co-Authored-By` trailer.
- The man page is installed as `/usr/share/man/man1/git-time.1.gz`; the binary is `/usr/bin/git-time`.

## Review Focus

- A stale `.deb` from an earlier run sitting in `dist-deb/` and being attached to a release → Task 2 clears `dist-deb/` before building and tests it with a planted file.
- Running `scripts/build-deb.sh` where `dpkg-buildpackage` does not exist (macOS) → Task 2 preflights and exits non-zero with a one-line message, leaving no half-built tree.
- `debian/changelog` not bumped at release, so the tag ships `git-time_0.3.1-1` under version 0.4.0 → Task 6's guard fails on that mismatch, tested with fixtures.
- A hand-made `vendor/` in the checkout being deleted by `debian/rules clean` → Task 5 asserts clean removes it and `README.source` says so.
- A `.deb` that installs but has no man page or no third-party licence file → Task 2 and Task 3 assert both paths with `dpkg-deb -c`/`--fsys-tarfile`.
- `uscan` silently finding nothing because GitHub changed its tag pages → Task 5 runs `uscan --report` and fails loudly.

---

### Task 1: Relicense to GPL-3.0-or-later

**Files:**
- Modify: `Cargo.toml` (`[workspace.package] license`)
- Modify: `LICENSE`
- Modify: `crates/git-time-cli/src/main.rs:60-75` (`VERSION`)
- Modify: `crates/git-time-cli/tests/hook_flows.rs:2776-2791`
- Modify: `README.md:289-305`
- Modify: `deny.toml` (`[licenses] allow`)
- Add: `docs/superpowers/specs/2026-12-08-debian-packaging-design.md` (already written; commit it here)
- Add: `docs/superpowers/plans/2026-12-08-debian-packaging.md`

**Interfaces:**
- Produces: a workspace whose `license` field and `--version` banner both read `GPL-3.0-or-later`; `debian/copyright` in Task 2 relies on it.

- [ ] **Step 1: Make the provenance test demand the new licence**

In `crates/git-time-cli/tests/hook_flows.rs`, change the asserted string in `the_version_line_names_the_provenance` from `"GPL-2.0-only"` to `"GPL-3.0-or-later"`.

- [ ] **Step 2: Run it and watch it fail**

Run: `cargo test --offline -p git-time-cli --test hook_flows the_version_line_names_the_provenance`
Expected: FAIL, the message naming the missing part `GPL-3.0-or-later`.

- [ ] **Step 3: Change the banner, the manifests, the docs and the policy**

- `crates/git-time-cli/src/main.rs`: the `VERSION` string's licence line becomes
  `"License GPL-3.0-or-later: GNU GPL version 3 or later <https://www.gnu.org/licenses/gpl-3.0.html>\n"`.
- `Cargo.toml`: `license = "GPL-3.0-or-later"` in `[workspace.package]`.
- `LICENSE`: replace with the canonical GPLv3 text:
  `curl -fsSL https://www.gnu.org/licenses/gpl-3.0.txt -o LICENSE`, then check it starts with the GNU GPL heading and contains `Version 3, 29 June 2007` and `END OF TERMS AND CONDITIONS`.
- `README.md`: the License section's first line becomes
  `GNU General Public License, version 3 or later (GPL-3.0-or-later). See [LICENSE](LICENSE).`
  and the quoted notice below it becomes the GPLv3 paragraph (the "either version 3 of the License, or (at your option) any later version" wording).
- `deny.toml`: in `[licenses] allow`, replace `"GPL-2.0-only"` with `"GPL-3.0-or-later"`.

- [ ] **Step 4: Run the test, the metadata check and the policy check**

Run: `cargo test --offline -p git-time-cli --test hook_flows the_version_line_names_the_provenance`
Expected: PASS.

Run: `cargo metadata --offline --format-version 1 | jq -r '.packages[] | select(.name=="git-time-core") | .license'`
Expected: `GPL-3.0-or-later`.

Run: `cargo deny check licenses` if `cargo deny` is installed; otherwise skip and let CI's `deny` job prove it.
Expected: `licenses ok`.

- [ ] **Step 5: Commit the design and the licence change**

```bash
git add Cargo.toml Cargo.lock LICENSE README.md deny.toml \
  crates/git-time-cli/src/main.rs crates/git-time-cli/tests/hook_flows.rs \
  docs/superpowers/specs/2026-12-08-debian-packaging-design.md \
  docs/superpowers/plans/2026-12-08-debian-packaging.md
git commit -m "relicense to GPL-3.0-or-later so the Apache-2.0 sigstore crates can be conveyed

The binary statically links sigstore-tsa, sigstore-types, sigstore-crypto,
flagset, sync_wrapper and ring, all Apache-2.0(-only). Apache-2.0 is compatible
with GPLv3, not GPLv2, so a GPL-2.0-only binary could not be distributed. The
source was already only authored by the repository owner, and every dependency
licence in the graph is GPLv3-compatible."
```

---

### Task 2: A `.deb` from the working tree, end to end

**Files:**
- Create: `debian/changelog`, `debian/control`, `debian/copyright`, `debian/rules`, `debian/docs`, `debian/manpages`, `debian/clean`, `debian/source/format`, `debian/source/options`, `debian/README.source`
- Create: `scripts/build-deb.sh`
- Modify: `.gitignore`

**Interfaces:**
- Produces: `scripts/build-deb.sh`, runnable from any path, exits 0 with `dist-deb/git-time_<version>-1_<arch>.deb` and nothing written outside the repository. `debian/rules` defines `VENDORED` and the install target used again in Task 3.
- Consumes: Task 1's licence.

- [ ] **Step 1: Write `debian/changelog`**

```
git-time (0.3.1-1) unstable; urgency=medium

  * Initial Debian packaging.

 -- Roland Moriz <roland@moriz.de>  Tue, 08 Dec 2026 00:00:00 +0100
```

- [ ] **Step 2: Write `debian/control` (vendored-mode build deps for now)**

```
Source: git-time
Section: vcs
Priority: optional
Maintainer: Roland Moriz <roland@moriz.de>
Build-Depends: debhelper-compat (= 13),
               cargo,
               rustc,
               cmake,
               git,
               gnupg,
               openssh-client,
               openssl
Standards-Version: 4.7.4.1
Rules-Requires-Root: no
Homepage: https://github.com/rmoriz/git-time
Vcs-Git: https://github.com/rmoriz/git-time.git
Vcs-Browser: https://github.com/rmoriz/git-time

Package: git-time
Architecture: any
Depends: ${shlibs:Depends}, ${misc:Depends}, git
Description: RFC 3161 timestamp evidence for git commits
 git-time seals every commit with RFC 3161 timestamp tokens from several
 independent Time-Stamp Authorities, queried in parallel and verified locally
 before they are stored inside the commit object itself.
 .
 Once installed, the workflow is unchanged: git commit, and nothing else. The
 tokens travel with clone and push because they live in the commit, and
 "git time verify" judges them offline with exit codes a CI can gate on.
```

Task 5 replaces `Build-Depends` with the generated archive list.

- [ ] **Step 3: Write `debian/copyright`**

```
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: git-time
Upstream-Contact: Roland Moriz <roland@moriz.de>
Source: https://github.com/rmoriz/git-time

Files: *
Copyright: 2026 Roland Moriz
License: GPL-3.0-or-later
 On Debian systems, the complete text of the GNU General Public License
 version 3 can be found in /usr/share/common-licenses/GPL-3.
Comment: A vendored build carries third-party crates that keep their own
 licences; their names, versions and licence texts are generated into
 /usr/share/doc/git-time/vendor-licenses.gz (see debian/README.source). Those
 crates are not part of an archive build.
```

Task 3 replaces this `Comment:` with the machine-readable `Files: vendor/*`
stanza, so this interim text is deliberately provisional.

- [ ] **Step 4: Write `debian/rules` (tab-indented recipes)**

```make
#!/usr/bin/make -f

# Two modes, one tree. `vendor/` exists only in the copy scripts/build-deb.sh
# prepares; the archive build never has it and uses dh-rust and the Debian
# registry. `dpkg-buildpackage -nc` is what keeps the vendor tree alive until
# dh_auto_build runs.
VENDORED := $(if $(wildcard vendor),1,0)

%:
	dh $@ $(if $(filter 1,$(VENDORED)),,--with rust)

ifeq ($(VENDORED),1)
override_dh_auto_configure:
	@true

override_dh_auto_build:
	cargo build --release --locked --offline

override_dh_auto_test:
	cargo test --release --locked --offline
endif

override_dh_auto_install:
	install -Dm755 target/release/git-time debian/git-time/usr/bin/git-time
```

- [ ] **Step 5: Write the remaining metadata files**

`debian/docs`:
```
README.md
docs/manual.md
docs/format.md
```

`debian/manpages`:
```
docs/git-time.1
```

`debian/clean`:
```
target/
vendor/
.cargo/
build/
debian/vendor-licenses
```

`debian/source/format`:
```
3.0 (quilt)
```

`debian/source/options`:
```
tar-ignore = vendor/*
tar-ignore = .cargo/*
tar-ignore = target/*
tar-ignore = build/*
tar-ignore = dist-deb/*
tar-ignore = .superpowers/*
tar-ignore = dist-binaries/*
extend-diff-ignore = ^(?:\./)?(?:vendor|\.cargo|target|build|dist-deb|\.superpowers|dist-binaries)/
```

`debian/README.source` (a stub; Task 5 writes it fully):
```
Two build modes live in debian/rules. A vendored build exists only in the copy
scripts/build-deb.sh prepares under build/deb; the archive build has no vendor/
and uses dh-rust. See debian/missing-deps.txt for what the archive still needs.
```

- [ ] **Step 6: Write `scripts/build-deb.sh`**

```sh
#!/bin/sh
# Build an installable .deb from this working tree, without any crate being
# packaged in Debian.
#
# The tree is copied to build/deb and vendored there, so the checkout is never
# polluted and the artifacts cannot land in the repository's parent. `-d`
# skips the archive-shaped Build-Depends check (they name crates that are not
# in Debian yet); `-nc` skips the clean that would delete the vendor tree.
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build="$repo/build/deb"
out="$repo/dist-deb"

command -v dpkg-buildpackage >/dev/null 2>&1 || {
	echo "build-deb.sh needs a Debian build environment (dpkg-buildpackage); run it in Debian" >&2
	exit 1
}
command -v cargo >/dev/null 2>&1 || {
	echo "build-deb.sh needs cargo on PATH" >&2
	exit 1
}

rm -rf "$build"
mkdir -p "$build" "$out"
rm -f "$out"/*.deb

tar -C "$repo" -cf - \
	--exclude=./.git --exclude=./target --exclude=./build --exclude=./dist-deb . |
	tar -C "$build" -xf -

(
	cd "$build"
	mkdir -p .cargo
	cargo vendor --locked vendor > .cargo/config.toml
	dpkg-buildpackage -b -d -nc -us -uc
)

mv "$repo/build"/*.deb "$out"/
ls -l "$out"/*.deb
```

- [ ] **Step 7: Ignore the build outputs**

Append to `.gitignore`:
```
/build
/dist-deb
/vendor
/.cargo
```

- [ ] **Step 8: Build the `.deb` in a Debian 13 container**

```bash
chmod +x scripts/build-deb.sh debian/rules
docker run --rm -v "$PWD:/src:ro" -v "$PWD/dist-deb:/out" debian:trixie bash -ceu '
  apt-get update
  apt-get install -y --no-install-recommends build-essential ca-certificates cmake curl debhelper dpkg-dev fakeroot git gnupg openssh-client openssl
  curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
  "$HOME/.cargo/bin/rustup" toolchain install 1.100.0 --profile minimal --component clippy --component rustfmt
  export PATH="$HOME/.cargo/bin:$PATH"
  cp -a /src /build && cd /build
  scripts/build-deb.sh
  cp dist-deb/*.deb /out/
'
```

Expected: exit 0, `dist-deb/git-time_0.3.1-1_amd64.deb` exists. If the build reports a missing tool (`cmake`, `clang`, `libclang-dev`, `perl`), add it to `Build-Depends` and to this apt line, then rerun.

- [ ] **Step 9: Assert the package's contents and fields**

```bash
dpkg-deb -f dist-deb/git-time_0.3.1-1_amd64.deb Package Version Architecture Depends
dpkg-deb -c dist-deb/git-time_0.3.1-1_amd64.deb | grep -E 'usr/bin/git-time$|man1/git-time\.1\.gz$|doc/git-time/(copyright|README\.md|manual\.md|format\.md)$'
```
Expected: `git-time`, `0.3.1-1`, `amd64`, a `Depends` containing `git`, and every listed path present.

- [ ] **Step 10: Install it and run it in a clean container**

```bash
docker run --rm -v "$PWD/dist-deb:/debs:ro" debian:trixie bash -ceu '
  apt-get update && apt-get install -y --no-install-recommends git ca-certificates man-db
  dpkg -i /debs/git-time_0.3.1-1_amd64.deb
  git time --version
  man -w git-time
  git init -q /tmp/r && cd /tmp/r && git config user.email t@example.invalid && git config user.name t
  git commit -q --allow-empty -m one
  git time verify || true
'
```
Expected: the version line names 0.3.1 and GPL-3.0-or-later; `man -w` prints a path; the commit succeeds (unsealed is fine) with no panic.

- [ ] **Step 11: Lint it**

```bash
docker run --rm -v "$PWD/dist-deb:/debs:ro" debian:trixie bash -ceu '
  apt-get update && apt-get install -y --no-install-recommends lintian
  lintian --fail-on error,warning /debs/*.deb
'
```
Expected: no output, exit 0. If a tag does fire, install `debian/lintian-overrides`
via `dh_lintian` (a `debian/lintian-overrides` file is copied into the package
automatically) only with a one-line reason, then rerun.

- [ ] **Step 12: Test the script's failure and stale-artifact paths**

```bash
# A stale .deb in the tree is cleared, and exactly one fresh .deb is left.
docker run --rm -v "$PWD:/src:ro" debian:trixie bash -ceu '
  apt-get update
  apt-get install -y --no-install-recommends build-essential ca-certificates cmake curl debhelper dpkg-dev git gnupg openssh-client openssl
  curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
  "$HOME/.cargo/bin/rustup" toolchain install 1.100.0 --profile minimal --component clippy --component rustfmt
  export PATH="$HOME/.cargo/bin:$PATH"
  cp -a /src /build && cd /build
  mkdir -p dist-deb && touch dist-deb/git-time_0.0.0-1_amd64.deb
  scripts/build-deb.sh > /dev/null
  test ! -e dist-deb/git-time_0.0.0-1_amd64.deb
  test "$(ls dist-deb/*.deb | wc -l)" -eq 1
'
```

Then, where `dpkg-buildpackage` does not exist (this macOS checkout):

```bash
env -i PATH=/usr/bin:/bin sh -c './scripts/build-deb.sh; echo exit=$?'
```
Expected: the one-line "build-deb.sh needs a Debian build environment (dpkg-buildpackage); run it in Debian" message and `exit=1`.

- [ ] **Step 13: Commit**

```bash
git add .gitignore debian scripts/build-deb.sh
git commit -m "build: add a debian/ tree and a vendored .deb build

One tree, two modes: the archive build uses dh-rust and the Debian registry,
the vendored build uses the crates Cargo.lock pins. The script builds in a copy
under build/deb so nothing lands outside the repository, and skips dpkg's clean
so the vendor tree survives until dh_auto_build."
```

---

### Task 3: Ship the vendored crates' licences inside the `.deb`

**Files:**
- Create: `scripts/vendor-licenses.sh`
- Modify: `scripts/build-deb.sh` (generate `debian/vendor-licenses` after vendoring)
- Modify: `debian/rules` (install it when present)
- Modify: `debian/copyright` (the `Files: docs/*` stanza and the `Files: vendor/*`
  stanza naming the local licence `vendored`, as design §8.4 asks; replaces the
  `Comment:` Task 2 wrote)
- Modify: `debian/README.source`
- Modify: `.gitignore`

**Interfaces:**
- Consumes: `vendor/` as produced by `cargo vendor` in Task 2's script.
- Produces: `scripts/vendor-licenses.sh <vendor-dir>` writing a plain-text list to stdout; `debian/vendor-licenses` installed at `/usr/share/doc/git-time/vendor-licenses`, which `dh_compress` ships as `/usr/share/doc/git-time/vendor-licenses.gz`.

- [ ] **Step 1: Write `scripts/vendor-licenses.sh`**

```sh
#!/bin/sh
# List every vendored crate with its declared licence and the text of the
# licence files next to it. Generated into the .deb's documentation; the
# archive build has no vendor/ and ships no such file.
set -eu

vendor=${1:-vendor}
[ -d "$vendor" ] || { echo "no such vendor directory: $vendor" >&2; exit 1; }

echo "Third-party crates vendored into this build."
echo "Each keeps its own licence; the first-party code is GPL-3.0-or-later."
echo
for crate in "$vendor"/*/; do
	name=$(basename "$crate")
	version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$crate/Cargo.toml" | head -n 1)
	license=$(sed -n 's/^license = "\(.*\)"$/\1/p' "$crate/Cargo.toml" | head -n 1)
	if [ -z "$license" ]; then
		license=$(sed -n 's/^license-file = "\(.*\)"$/\1/p' "$crate/Cargo.toml" | head -n 1)
	fi
	printf '%s %s: %s\n' "$name" "$version" "${license:-see the licence files below}"
	for file in "$crate"LICENSE* "$crate"COPYING* "$crate"NOTICE*; do
		[ -f "$file" ] || continue
		printf '\n--- %s ---\n' "${file#"$vendor"/}"
		cat "$file"
	done
	echo
done
```

- [ ] **Step 2: Generate it in the build script**

In `scripts/build-deb.sh`, after `cargo vendor --locked vendor > .cargo/config.toml`, add:

```sh
	scripts/vendor-licenses.sh vendor > debian/vendor-licenses
```

- [ ] **Step 3: Install it from `debian/rules`**

Extend `override_dh_auto_install`:

```make
override_dh_auto_install:
	install -Dm755 target/release/git-time debian/git-time/usr/bin/git-time
	if [ -f debian/vendor-licenses ]; then \
		install -Dm644 debian/vendor-licenses \
			debian/git-time/usr/share/doc/git-time/vendor-licenses; \
	fi
```

- [ ] **Step 4: Ignore the generated file**

Append to `.gitignore`:
```
/debian/vendor-licenses
```

- [ ] **Step 5: Run the generator alone against a real vendor tree**

```bash
docker run --rm -v "$PWD:/src:ro" debian:trixie bash -ceu '
  apt-get update && apt-get install -y --no-install-recommends cargo ca-certificates
  cp -a /src /w && cd /w
  cargo vendor --locked vendor > /dev/null
  scripts/vendor-licenses.sh vendor > /tmp/licenses
  grep -q "^sigstore-tsa " /tmp/licenses
  grep -q "Apache-2.0" /tmp/licenses
  wc -l /tmp/licenses
'
```
Expected: exit 0; the list names `sigstore-tsa` and contains `Apache-2.0`.

- [ ] **Step 6: Rebuild and assert the file is in the package**

```bash
docker run --rm -v "$PWD:/src:ro" -v "$PWD/dist-deb:/out" debian:trixie bash -ceu '
  apt-get update
  apt-get install -y --no-install-recommends build-essential ca-certificates cmake curl debhelper dpkg-dev git gnupg openssh-client openssl
  curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
  "$HOME/.cargo/bin/rustup" toolchain install 1.100.0 --profile minimal
  cp -a /src /build && cd /build && export PATH="$HOME/.cargo/bin:$PATH"
  scripts/build-deb.sh >/dev/null
  dpkg-deb --fsys-tarfile dist-deb/git-time_*.deb |
    tar -xO ./usr/share/doc/git-time/vendor-licenses.gz |
    gzip -dc | grep -q "Apache-2.0"
  cp dist-deb/*.deb /out/
'
```
Expected: exit 0, and the packaged file contains `Apache-2.0`.

- [ ] **Step 7: Commit**

```bash
git add .gitignore debian/rules debian/copyright debian/README.source \
  scripts/build-deb.sh scripts/vendor-licenses.sh \
  docs/superpowers/specs/2026-12-08-debian-packaging-design.md \
  docs/superpowers/plans/2026-12-08-debian-packaging.md
git commit -m "deb: list the vendored crates and their licences in the package

A vendored binary carries Apache-2.0, MIT and ISC code next to the GPLv3 first
party; the installed vendor-licenses file is what makes that inspectable without
unpacking the binary."
```

---

### Task 4: An autopkgtest that proves the installed tool works

**Files:**
- Create: `debian/tests/control`
- Create: `debian/tests/smoke`

**Interfaces:**
- Consumes: the `.deb` built by Task 2/3 (autopkgtest runs against the installed binary).
- Produces: `debian/tests/smoke`, executable, exits 0 on a correct install and non-zero otherwise.

- [ ] **Step 1: Write `debian/tests/control`**

```
Tests: smoke
Depends: git-time, git, man-db
Restrictions: allow-stderr
```

- [ ] **Step 2: Write `debian/tests/smoke`**

```sh
#!/bin/sh
# No network: the point is that the installed binary runs, finds git, can
# install its hooks into a throwaway repository, seals a commit, and leaves no
# panic behind.
set -eu

fail() {
	echo "smoke: $*" >&2
	exit 1
}

git time --version | grep -q '^git time ' || fail "git time --version does not identify the tool"
git time -h > /dev/null || fail "git time -h failed"
man -w git-time > /dev/null || fail "man -w git-time found no page"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp/home"
export XDG_CONFIG_HOME="$tmp/config"
export GIT_CONFIG_GLOBAL="$tmp/gitconfig"
export GIT_CONFIG_SYSTEM=/dev/null
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$tmp/repo"

cd "$tmp/repo"
git init -q
git config user.email test@example.invalid
git config user.name Test
git time install --no-tsa > /dev/null || fail "git time install failed"

# The subcommand has to exist and describe this repository. Its exit status is
# not the property: a repository with no TSA configured is a reported problem,
# not a broken install.
doctor=$(git time doctor --json 2>/dev/null || true)
printf '%s\n' "$doctor" | grep -q '"hooks_dir"' || fail "doctor --json printed no report"
printf '%s\n' "$doctor" | grep -q '"post-commit": "ours"' ||
	fail "doctor does not see the installed post-commit hook"

# git commit swallows a failing post-commit hook, so the seal is asserted from
# what the hook printed and from the trailer it wrote into the object.
out=$(git commit --allow-empty -m smoke 2>&1) || fail "git commit failed"
case $out in
*"rfc3161: sealed "*) ;;
*) fail "the post-commit hook did not seal the commit: $out" ;;
esac
git cat-file commit HEAD | grep -q '^X-RFC3161-Imprint: ' ||
	fail "the sealed commit carries no imprint trailer"

# With no TSA the verdict is `none`, but the commit has to be judged at all.
git time verify --json 2>/dev/null | grep -q '"verdict"' ||
	fail "verify --json printed no verdict"
```

- [ ] **Step 3: Run it against the installed package**

```bash
chmod +x debian/tests/smoke
docker run --rm -v "$PWD/dist-deb:/debs:ro" -v "$PWD/debian/tests:/tests:ro" debian:trixie bash -ceu '
  apt-get update >/dev/null
  apt-get install -y --no-install-recommends dpkg-dev git man-db
  dpkg -i /debs/git-time_*.deb
  sh /tests/smoke && echo SMOKE-OK
'
```
Expected: `SMOKE-OK`.

- [ ] **Step 4: Prove it fails when it should**

```bash
docker run --rm -v "$PWD/dist-deb:/debs:ro" -v "$PWD/debian/tests:/tests:ro" debian:trixie bash -ceu '
  apt-get update >/dev/null && apt-get install -y --no-install-recommends dpkg-dev git man-db
  dpkg -i /debs/git-time_*.deb
  chmod -x /usr/bin/git-time
  sh /tests/smoke; echo exit=$?
'
```
Expected: non-zero `exit=`, because the version call fails.

- [ ] **Step 5: Commit**

```bash
git add debian/tests
git commit -m "deb: add a hermetic autopkgtest smoke test

It runs the installed binary, installs hooks into a throwaway repo and looks
for a panic, which is what a packaging regression would show as."
```

---

### Task 5: The archive track — `dh-rust` mode, dependency inventory, watch

**Files:**
- Modify: `debian/rules` (only if `dh-rust`'s sequence needs a different invocation)
- Modify: `debian/control` (generated `Build-Depends`, `dh-rust`)
- Create: `scripts/debian-deps.sh`
- Create: `debian/missing-deps.txt` (generated)
- Create: `debian/watch`
- Create: `debian/upstream/metadata`
- Modify: `debian/README.source` (write it fully here)

**Interfaces:**
- Consumes: `Cargo.lock`, the sid `Sources` index.
- Produces: `scripts/debian-deps.sh` writing `debian/missing-deps.txt` and printing a `Build-Depends` block; the archive-mode branch of `debian/rules` that Task 6 ships. The inventory classifies each crate as `ok`, `old`, `incompatible` or `missing` and fails closed on an index it cannot read.

- [ ] **Step 1: Read what dh-rust actually provides**

```bash
docker run --rm debian:trixie bash -ceu '
  apt-get update >/dev/null && apt-get install -y --no-install-recommends dh-rust
  cat /usr/share/doc/dh-rust/README.Debian
  cat /usr/share/perl5/Debian/Debhelper/Sequence/rust.pm
'
```
Decide, per the spec: keep `dh $@ --with rust` if the sequence prepares `/usr/share/cargo/registry` and works with a workspace; otherwise configure the registry in `debian/rules` yourself (`.cargo/config.toml` with `directory = "/usr/share/cargo/registry"`) and call `cargo build --release --offline` in `override_dh_auto_build`.

- [ ] **Step 2: Write `scripts/debian-deps.sh`**

It reads `Cargo.lock` and the sid sources index, and writes `debian/missing-deps.txt` plus a `Build-Depends` block on stdout:

- index: `curl -fsSL https://deb.debian.org/debian/dists/sid/main/source/Sources.xz`, or `$DEBIAN_SOURCES` pointing at a `.xz`, `.gz`, `.bz2` or plain file (tests and offline runs). Reject any input that decompresses to nothing or parses to zero `rust-*` source packages, before anything is written;
- map source packages `rust-<crate>` (and their `rust-<crate>-<semver>` siblings) to crate names with
  `awk '/^Package: /{p=$2} /^Version: /{if (p ~ /^rust-/) print substr(p,6)"\t"$2}'`, sorted;
- collect the index's `Binary:` names too, so every emitted `librust-*-dev` is one the archive actually offers (drop the leading space on continuation lines);
- lock list: `awk '/^name = /{n=$3} /^version = /{print n"\t"$3}' Cargo.lock | tr -d '"' | sort -u`, underscores mapped to dashes;
- a crate whose name is absent (allowing a `-<semver>` suffix in the Debian name) is `missing`; present at a lower base version is `old`; present but with no candidate inside the locked line's semver window is `incompatible`; otherwise `ok`;
- `debian/missing-deps.txt` header line carries the index's own date (the `Release` file's `Date:` when the index has none, then the index's, then `unknown`), so the same index gives byte-identical output and no clock is read;
- stdout ends with a copy-pasteable block, `librust-<name>-dev` for every `ok` crate in lock order, comma-separated, wrapped at 78 columns, and `#` lines naming the `missing`, `old` and `incompatible` crates.

- [ ] **Step 3: Generate and inspect the inventory**

```bash
chmod +x scripts/debian-deps.sh
docker run --rm -v "$PWD:/src" debian:trixie bash -ceu '
  apt-get update >/dev/null && apt-get install -y --no-install-recommends curl xz-utils ca-certificates
  cd /src && scripts/debian-deps.sh > /tmp/deps
  grep -E "^(cms|sigstore-tsa|sigstore-types|sigstore-crypto|x509-cert|base64|zstd)\b" debian/missing-deps.txt
  scripts/debian-deps.sh > /tmp/deps2 && cmp /tmp/deps /tmp/deps2
  cat /tmp/deps
'
```
Expected: the seven crates appear with their locked and sid versions (or `absent`); the second run is byte-identical; and the command prints the `Build-Depends` block used in Step 5.

- [ ] **Step 4: Write `debian/watch` and `debian/upstream/metadata`**

`debian/watch`:
```
version=4
opts=filenamemangle=s%(?:.*?)?v?(\d[\d.]*)\.tar\.gz%git-time-$1.tar.gz% \
     https://github.com/rmoriz/git-time/tags .*/archive/refs/tags/v?(\d[\d.]*)\.tar\.gz
```

`debian/upstream/metadata`:
```
Bug-Database: https://github.com/rmoriz/git-time/issues
Bug-Submit: https://github.com/rmoriz/git-time/issues/new
Repository: https://github.com/rmoriz/git-time.git
Repository-Browse: https://github.com/rmoriz/git-time
```

- [ ] **Step 5: Paste the generated `Build-Depends` into `debian/control`**

Keep the source stanza's other fields; add `dh-rust`, `pkg-config` and `X-Cargo-Crates: git-time-cli` (dh-rust cannot pick a default crate in a workspace without it). Leave the `#` comment lines from the script in place above the `librust-*` entries, naming the missing, old and incompatible crates, so the file states why an archive build is blocked.

- [ ] **Step 6: Write `debian/README.source`**

Cover, in prose: the two modes and when `vendor/` exists; that `dpkg-buildpackage` by hand is archive mode; that `-d` skips the archive `Build-Depends` because missing/old crates are named in `control`; `missing-deps.txt` and how to regenerate it; that the archive upload waits on the sigstore family, `cms` (a release candidate at 0.3.0-rc.2), and newer `base64`/`zstd`/`x509-cert`; the submission sequence (ITP against `wnpp`, ITPs for crates, RFS); that `debian/watch` follows GitHub tags and a checksummed source tarball is a later release-asset addition; and that `debian/rules clean` deletes a hand-made `vendor/`.

- [ ] **Step 7: Prove the archive path is wired and blocked only on crates**

```bash
docker run --rm -v "$PWD:/src:ro" debian:trixie bash -ceu '
  apt-get update >/dev/null
  apt-get install -y --no-install-recommends build-essential debhelper dh-rust dpkg-dev fakeroot cmake cargo rustc git gnupg openssh-client openssl
  cp -a /src /work && cd /work
  mkdir -p vendor/example .cargo && touch vendor/example/x
  debian/rules clean
  test ! -d vendor
  test ! -d .cargo
  if dpkg-buildpackage -b -d -us -uc > /tmp/log 2>&1; then
    echo "unexpected success"; exit 1
  fi
  grep -qE "cms|sigstore|no matching package|failed to select a version" /tmp/log
'
```
Expected: exit 0; `clean` removed the hand-made `vendor/` and `.cargo/`, and the
build stopped at the crate resolution step naming `cms` or `sigstore-*` — not at
a missing rules target or a configure error before it.

- [ ] **Step 8: Prove a source package carries no build products, and watch works**

```bash
docker run --rm -v "$PWD:/src:ro" debian:trixie bash -ceu '
  apt-get update >/dev/null && apt-get install -y --no-install-recommends dpkg-dev debhelper devscripts xz-utils ca-certificates curl
  cp -a /src /work && cd /work && rm -rf .git
  # 3.0 (quilt) needs an orig tarball; build the realistic one first, as a
  # maintainer would from upstream, instead of letting dpkg-source guess.
  tar -C /work -cf /tmp/orig.tar --exclude=./debian .
  gzip -9c /tmp/orig.tar > ../git-time_0.3.1.orig.tar.gz
  mkdir -p vendor && touch vendor/placeholder && mkdir -p .cargo target build dist-deb
  dpkg-buildpackage -S -d -us -uc >/dev/null
  if tar -tf ../git-time_0.3.1-1.debian.tar.* | grep -E "(^|/)(vendor|target|build|dist-deb|\.cargo)/"; then
    echo "build products leaked into the debian tarball" >&2; exit 1
  fi
  # uscan exits 1 when there is nothing newer, which is success here.
  if uscan --no-download --report; then :; else test $? -eq 1; fi
'
```
Expected: no build-product path in the debian tarball, and `uscan` either reports
the current version (exit 0) or exits 1 meaning "no newer upstream version".

- [ ] **Step 9: Commit**

```bash
git add debian/control debian/README.source debian/watch debian/upstream debian/missing-deps.txt scripts/debian-deps.sh debian/rules
git commit -m "deb: record what the archive is missing and wire the dh-rust path

The archive build cannot resolve cms (only a release candidate upstream), the
sigstore family, or the newer base64/zstd/x509-cert, so control names them and
a generated inventory keeps the list honest as sid moves."
```

---

### Task 6: CI — the version guard and the release `.deb` jobs

**Files:**
- Create: `scripts/check-debian-version.sh`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/release.yml`

**Interfaces:**
- Consumes: `debian/changelog`, `Cargo.toml`, `scripts/build-deb.sh`.
- Produces: `scripts/check-debian-version.sh [root]`, exit 0 only when the changelog base version equals the workspace version; two release jobs that upload `dist-deb/*.deb`.

- [ ] **Step 1: Write the guard with its fixture test**

```sh
#!/bin/sh
# The tag's version, the manifest's version and the changelog's version are
# three statements about one release. The release preflight compares the first
# two; this compares the third, on every push.
set -eu

root=${1:-.}
version=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml")
[ -n "$version" ] || { echo "no workspace.package version in $root/Cargo.toml" >&2; exit 1; }
[ "$(printf '%s\n' "$version" | wc -l)" -eq 1 ] || {
	echo "expected exactly one workspace.package version, got: $version" >&2
	exit 1
}
changelog=$(sed -n '1s/^[^(]*(\([^)]*\)).*$/\1/p' "$root/debian/changelog")
[ -n "$changelog" ] || { echo "no version in $root/debian/changelog" >&2; exit 1; }
base=${changelog%-*}
if [ "$base" != "$version" ]; then
	echo "debian/changelog $changelog does not match Cargo.toml $version" >&2
	exit 1
fi
```

Test it with fixtures in a temp dir:

```bash
chmod +x scripts/check-debian-version.sh
t=$(mktemp -d); mkdir -p "$t/debian"
printf '[workspace.package]\nversion = "1.2.3"\n' > "$t/Cargo.toml"
printf 'git-time (1.2.3-1) unstable; urgency=medium\n\n  * x\n' > "$t/debian/changelog"
scripts/check-debian-version.sh "$t" && echo MATCH-OK
printf 'git-time (1.2.4-1) unstable; urgency=medium\n\n  * x\n' > "$t/debian/changelog"
scripts/check-debian-version.sh "$t"; echo "mismatch-exit=$?"
rm -rf "$t"
```
Expected: `MATCH-OK` and `mismatch-exit=1` with the two-version message.

- [ ] **Step 2: Call it from `ci.yml`**

In the `test` job, after `openssl version`:

```yaml
      - name: Debian changelog matches the manifest
        run: scripts/check-debian-version.sh
```

- [ ] **Step 3: Add the two build jobs to `release.yml`**

After the `test` job:

```yaml
  # The vendored build needs the pinned compiler, not Debian's: Debian 13 ships
  # 1.85.1 and the workspace needs 1.88. Both jobs run natively so the glibc
  # baseline is Debian 13's on each architecture.
  debian:
    needs: [preflight, test]
    strategy:
      fail-fast: false
      matrix:
        include:
          - runner: ubuntu-24.04
            arch: amd64
          - runner: ubuntu-24.04-arm
            arch: arm64
    runs-on: ${{ matrix.runner }}
    container: debian:trixie
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v7

      - name: Install the packaging tools
        run: |
          apt-get update
          apt-get install -y --no-install-recommends \
            build-essential ca-certificates cmake curl debhelper dpkg-dev fakeroot \
            git gnupg lintian man-db openssh-client openssl
          curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
            sh -s -- -y --profile minimal --default-toolchain none
          "$HOME/.cargo/bin/rustup" toolchain install 1.100.0 \
            --profile minimal --component clippy --component rustfmt
          echo "$HOME/.cargo/bin" >> "$GITHUB_PATH"

      - name: Build the .deb
        run: scripts/build-deb.sh

      - name: Lint the .deb
        run: lintian --fail-on error,warning dist-deb/*.deb

      - name: The vendored licences are in the package
        run: dpkg-deb --fsys-tarfile dist-deb/*.deb | tar -t | grep -x '\./usr/share/doc/git-time/vendor-licenses\.gz' > /dev/null

      - name: Install and smoke-test the package
        run: |
          dpkg -i dist-deb/*.deb
          sh debian/tests/smoke

      - uses: actions/upload-artifact@v7
        with:
          name: deb-${{ matrix.arch }}
          path: dist-deb/*.deb
```

- [ ] **Step 4: Fix the release job so it counts both kinds and waits for the builds**

Change the `release` job's `needs: [binaries, test]` to `needs: [binaries, debian, test]`.

In its `Check the assets` step, replace the current four-binary count with:

```yaml
          test "$(find . -maxdepth 1 -name 'git-time-*' -type f ! -name '*.deb' | wc -l)" -eq 4
          for binary in git-time-*; do
            case "$binary" in *.deb) continue ;; esac
            test -s "$binary"
            file "$binary" | grep -Eq 'Mach-O|ELF'
          done
          test "$(find . -maxdepth 1 -name 'git-time_*.deb' | wc -l)" -eq 2
          for deb in git-time_*.deb; do
            file "$deb" | grep -q 'Debian binary package'
          done
```

`files: dist/git-time-*` already matches the `.deb` names; leave it.

- [ ] **Step 5: Validate the workflows**

Run: `actionlint`
Expected: no output, exit 0.

- [ ] **Step 6: Rehearse the job's build commands on this machine**

```bash
docker run --rm -v "$PWD:/src:ro" debian:trixie bash -ceu '
  apt-get update
  apt-get install -y --no-install-recommends build-essential ca-certificates cmake curl debhelper dpkg-dev git gnupg lintian openssh-client openssl
  curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
  "$HOME/.cargo/bin/rustup" toolchain install 1.100.0 --profile minimal --component clippy --component rustfmt
  export PATH="$HOME/.cargo/bin:$PATH"
  cp -a /src /build && cd /build
  scripts/build-deb.sh
  lintian --fail-on error,warning dist-deb/*.deb
'
```
Expected: exit 0. The shipped job also runs as an unprivileged `builder` inside a
`--init` container (root makes one suite test fail, a non-reaping PID 1 leaves
`gpg-agent` as a zombie); reproduce that with `docker run --init` and `su builder`
when you want the exact environment rather than the root rehearsal.

- [ ] **Step 7: Commit**

```bash
git add scripts/check-debian-version.sh .github/workflows/ci.yml .github/workflows/release.yml
git commit -m "ci: build and lint the .deb on both architectures, and guard the changelog

The release check counted four binaries by glob, which would have counted the
two .debs as binaries; it now counts each kind explicitly. The changelog guard
runs on every push so a missing bump fails the branch, not the tag."
```

---

### Task 7: Docs and release coupling

**Files:**
- Modify: `README.md` (an install paragraph)
- Modify: `AGENTS.md` (commands block, releasing paragraph, test count if it moved)
- Modify: `docs/STATUS.md` (a Debian packaging section)
- Modify: `debian/README.source` (if anything from Task 5 became stale)

**Interfaces:**
- Consumes: everything above.
- Produces: user-facing and maintainer-facing text that names the `.deb`, the archive blockers and the release step.

- [ ] **Step 1: Add the install paragraph to `README.md`**

After the Quick start block, before the `git-time` on `PATH` paragraph:

````markdown
Debian 13 (trixie) and its derivatives, and Ubuntu 24.04 or newer, can install a `.deb` from the
release assets instead. The package needs `libc6` 2.39 or newer, and `amd64` and `arm64` are
published, named `git-time_<version>-1_<arch>.deb`:

```console
$ sudo apt install ./git-time_*.deb   # run where you saved the downloaded file
```

The package puts `git-time` in `/usr/bin`, so `git time` finds it. It is built
from the same tag as the bare binaries. A package in the Debian archive is not
available yet: it waits on the sigstore crate family and a released `cms`.
````

- [ ] **Step 2: Update `AGENTS.md`**

- In the commands block, add `scripts/build-deb.sh` with a one-line comment saying it needs a Debian container and writes `dist-deb/`.
- In `## Releasing`, add `debian/changelog` to the list of files the release commit carries, with the base-version rule.
- If the test count changes (it should not — no Rust tests are added), update the "745 tests" line only if `cargo test --offline` reports a different total.

- [ ] **Step 3: Add the `docs/STATUS.md` section**

A `## Debian packaging` section before `## Known gaps`, stating: the two modes; that the archive upload is blocked on `cms` (0.3.0-rc.2 upstream), the sigstore family and newer `base64`/`zstd`/`x509-cert`; that `debian/missing-deps.txt` is regenerated with `scripts/debian-deps.sh`; that the first `.deb` ships with the next tag; and that the licence is now GPL-3.0-or-later because of the Apache-2.0 dependencies.

- [ ] **Step 4: Run the whole gate**

```bash
cargo fmt --all --check
cargo clippy --offline --workspace --all-targets -- -D warnings
cargo test --offline
shellcheck scripts/*.sh debian/tests/smoke
actionlint
scripts/check-debian-version.sh
```
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add README.md AGENTS.md docs/STATUS.md debian/README.source
git commit -m "docs: tell users how to install the .deb and maintainers what blocks the archive

The release step now carries debian/changelog, and STATUS names the missing
crates instead of leaving the archive track as an intention."
```
