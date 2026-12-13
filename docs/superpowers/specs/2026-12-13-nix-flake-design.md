# Nix: a flake in the repository, a derivation nixpkgs can take later

Status: **APPROVED 2026-12-13** — flake + container CI job; image pinned at nixos/nix:2.36.0,
volume nix-store-git-time-nixos-nix-2.36.0; measured: sandbox=false, build-users-group=nixbld, git and man in the image profile.
Measured build: cold 272.60s, warm 27.86s; 2,907 live store paths versus a 9-path output closure.
Date: 2026-12-13
Author: design session (agent), for rmoriz

## 1. Intent

A flake in the repository, defining outputs for NixOS on `x86_64-linux` and
`aarch64-linux`, and for `aarch64-darwin`. CI builds and tests the runner's
`x86_64-linux` output; `aarch64-linux` and `aarch64-darwin` are evaluated but not
built. Install with `nix profile add` (Nix ≥ 2.30; `nix profile install` on older Nix):

```console
$ nix profile add github:rmoriz/git-time
$ git time install
```

The package's `buildRustPackage` shape, build inputs, and install steps can transfer
to nixpkgs as `pkgs/by-name/gi/git-time/package.nix`. Its source, version, and lockfile
handling are nixpkgs-specific and must be adapted. The second job shapes the first:
everything in `packages` uses nixpkgs alone, and the repo-specific conveniences live
in `devShells`, which nixpkgs never sees.

A flake is the only Nix surface this change adds. It does not change the binary, the
hooks, the config format, the Debian tree or the release assets.

The flake is only a claim until CI builds it, so the change also adds one job: Nix in
a pinned container on the existing self-hosted runner, with a persistent store volume
as its cache. GitHub retains only one pending run per concurrency group, so a newer
push can supersede an older pending commit. In the measured run, warm took 27.86 seconds
and cold took 272.60 seconds. That job is what keeps `main` honest when `Cargo.lock` or
`flake.lock` moves.

## 2. What ships

| Artifact | Where | Notes |
|---|---|---|
| `flake.nix` | `main` | `packages.<system>.{git-time,default}`, `devShells.<system>.default`, `formatter` |
| `flake.lock` | `main` | committed; `nixpkgs` + `rust-overlay` pinned |
| `.github/workflows/ci.yml` | `main` | one `nix` job, Docker on the self-hosted runner, persistent store volume |
| `README.md` | `main` | Nix install instructions, including supported systems and the PATH requirement |
| `AGENTS.md` | `main` | the flake commands next to the existing build/test block |

## 3. Goals

- G1 The flake exports `packages.<system>.default` for `x86_64-linux`, `aarch64-linux`,
  and `aarch64-darwin`; each package installs `bin/git-time` whose `--version` equals
  `[workspace.package] version`, plus the man page. `x86_64-darwin` is not an output:
  nixpkgs 26.11 refuses to evaluate it.
- G2 The version is read from `Cargo.toml` (`lib.importTOML`), never duplicated in the
  flake; a bump that misses it is impossible rather than merely unlikely.
- G3 The dependencies come from `Cargo.lock` via `cargoLock.lockFile`, so a dependency
  bump needs no hash edit in the flake.
- G4 On Linux the derivation runs the complete suite in `checkPhase`. The
  `doctor_problems_when_git_time_is_not_on_path` test removes directories containing
  `git-time` from the ambient `PATH`, so it works without FHS paths.
- G5 `nix develop` yields exactly the compiler CI uses (1.100.0 from
  `rust-toolchain.toml`) and, on Linux, the external programs the suite needs, so
  `cargo test` works inside the shell without installing anything by hand.
- G6 The `packages` output uses only `nixpkgs` (no rust-overlay, no fenix, no
  `fetchurl` of release assets). Its `buildRustPackage` shape, build inputs, and
  install steps transfer to nixpkgs; source, version, and lockfile handling are
  nixpkgs-specific.
- G7 CI builds the latest pending commit retained in its owner-scoped concurrency group on the
  existing self-hosted runner, and a warm run finishes in well under two minutes —
  so a `Cargo.lock` or `flake.lock` bump that reaches the build is caught before a
  user's next NixOS upgrade.

## 4. Non-goals

- No nixpkgs PR in this change. The derivation is shaped for it; filing it needs the
  owner's nixpkgs handle and a reviewer.
- No NixOS module, no overlay, no `nixosModules` output. A package is what NixOS
  consumes; a module would only wrap `environment.systemPackages`.
- No hosted-runner job and no Cachix/Attic binary cache: the runner's own store volume
  is the cache, and adding an external service is a different decision.
- No `nix flake check --all-systems` *build*; the Darwin outputs are evaluated, not
  built, on Linux.
- No `devShells` for Darwin-only tooling, and no `nix develop` job in CI (the suite
  already runs inside `checkPhase`).
- No `darwin` change to `release.yml`; the bare Darwin binaries stay as they are.
- No changes to `debian/` or the crates. The CI wrapper is the new
  `scripts/nix-check.sh`.

## 5. Anti-goals

- A1 The package derivation depending on an extra flake input (fenix, rust-overlay,
  a `git-time` src pin). That is exactly the delta a nixpkgs reviewer would reject.
- A2 A `cargoHash`/`vendorHash` that has to be hand-bumped on every dependency change
  while a lock file already carries the truth.
- A3 A devShell that hands out a compiler other than the pinned one, so a local
  `cargo test` and CI can disagree.
- A4 A flake that builds a GitHub tarball instead of the tree it sits in.
- A5 A `doCheck = false` on Linux to get the build green quickly. Tests off is a
  decision, written down with its reason, not a workaround for the first error.
- A6 A CI job that shares one store volume between two concurrent runs without
  serialising them, or that pulls `nixos/nix:latest`. Both make the job flaky in a way
  nobody can reproduce locally.
- A7 A CI job that "passes" because `nix build` was skipped by a `paths:` filter the
  flake itself is not under.

## 6. Constraints

- **No Nix on the development machine.** The Mac has no `/nix`; verification runs in
  `nixos/nix:2.36.0` (`aarch64-linux`, confirmed with `uname -m`) with the repo
  bind-mounted. Darwin evaluation is checked with `nix flake check --no-build
  --all-systems`; Darwin building is out of reach here and is named as a gap.
- **Docker on the runner.** Proven by the Debian jobs (`container: debian:trixie`), so
  the runner user may run `docker run` and mount `$GITHUB_WORKSPACE`.
- **A store volume is not a plain cache directory.** Docker seeds an *empty named
  volume* from the image's `/nix` on first use, which is what keeps the `nix` binary
  reachable after mounting over it. `scripts/nix-check.sh` derives the default name from
  `NIX_VOLUME_SCOPE` and the image tag; locally, the scope defaults to the sanitized
  checkout basename. A tag bump introduces a fresh, cold volume instead of a stale
  binary. `NIX_VOLUME_SCOPE` overrides the scope and `NIX_VOLUME` overrides the
  complete name.
- **One Nix container at a time.** Two containers sharing one store on different
  branches race the store database and any GC. A job-level `concurrency` group per
  repository serialises them; the cost is a queued job, not a corrupt store.
- **Store growth.** The script roots its output (`--out-link /nix/gcroots/git-time`)
  and runs `nix store gc` afterwards. `keep-derivations` and `keep-outputs` are enabled;
  the measured live set was 2,907 store paths for a 9-path output closure.
- **C dependencies.** `aws-lc` and `zstd` are `buildInputs`; nixpkgs' Cargo hook sets
  `AWS_LC_SYS_USE_SYSTEM`, so these system libraries are used instead of bundled copies.
  `cmake`, `perl`, and `pkg-config` are `nativeBuildInputs`.
- **The suite's external programs.** Tests call `git`, `gpg`, `gpgconf`,
  `gpg-connect-agent`, `openssh` (`ssh-keygen`, `ssh-agent`, `ssh-add`), `openssl`,
  `sh`, `script`, `pgrep`, `ps`, `id`, `kill`. On Linux that is
  `git gnupg openssh openssl util-linux procps` (`sh`, `id`, `kill` come from
  `stdenv`/coreutils). `util-linux` and `procps` are Linux-only in nixpkgs, which is
  why checks run on Linux only.
- **Container build identity and sandbox.** The image profile provides `git` and `man`;
  Nix sets `build-users-group = nixbld` and `sandbox = false`. The build runs as
  unprivileged `nixbld`, unsandboxed within the disposable container. Only
  `doctor_problems_when_git_time_is_not_on_path` previously required FHS paths; it now
  filters the ambient `PATH` and runs in both the package check and the minimal Nix image.
- **PATH is the interface.** The hooks look up `git-time` as a bare command at commit
  time. `nix run .` therefore cannot install hooks that later work; the documented
  routes put the binary in a profile or in `environment.systemPackages`.
- **`flake.lock` in the tree** means `nix build` from a clone is reproducible; update the
  pinned inputs with `nix flake update`.

## 7. Approaches

**A — one flake, nixpkgs-only package, rust-overlay in the devShell (chosen).**
`packages` is plain `rustPlatform.buildRustPackage` over the local tree;
`devShells` takes `rust-bin.fromRustupToolchainFile ./rust-toolchain.toml` from
`rust-overlay`. The package's build shape transfers to nixpkgs, with source, version,
and lockfile handling adapted there; the shell is exactly the CI compiler. Cost: one
extra input, dev-side only.

**B — no extra inputs at all; `rustup` in the devShell.** `rustup` reads the repo's
`rust-toolchain.toml` by itself, so the toolchain has one source of truth and the flake
has one input. Cost: the first `cargo` in the shell downloads 1.100.0 from
static.rust-lang.org, in a shell that otherwise promises to be sealed.

**C — no extra inputs; nixpkgs' Rust in the devShell.** Smallest flake. Cost: the
shell's compiler is nixpkgs-unstable's (≥ MSRV 1.88, almost certainly newer than
1.100.0), so a lint or diagnostic difference between local and CI is possible and
would be discovered late.

**D — rust-overlay/fenix for the package too.** Pins the compiler for the built
binary as well. Cost: A1; the nixpkgs port would have to re-resolve the toolchain
against nixpkgs' Rust anyway, and the whole point of the flake here is a package that
transfers.

A wins because G6 and G5 are both product requirements here: the derivation has to
transfer, and the shell has to match CI. B is the fallback if the extra input is
unwanted; it changes one line.

### 7.1 CI: where the Nix job runs

**A — Docker on the self-hosted runner, named volume for the store (chosen).** The
runner already runs Docker and the store volume makes a warm run seconds long, with no
external cache service. Cost: the volume is seeded from the image, so its name carries
the Nix version, and the job has to serialise itself.

**B — hosted runner, `cachix/install-nix-action` + `cache-nix-action`.** The standard,
reviewable route, and no Docker/volume details at all. Cost: leaves the self-hosted
runner, the store lives in the size-limited Actions cache with eviction, and a cold
run rebuilds the 278 crates.

**C — Docker on a hosted runner, no volume.** Simplest YAML, but it rebuilds on every
push; a `paths:` filter would be the only thing making that tolerable — which is A7.

**D — no CI job at all.** Cheapest today; the flake then breaks silently on the first
dependency or nixpkgs bump, which is the failure G7 exists to prevent.

A wins for this repository: Docker is already a hard dependency of the release jobs,
the machine is under the owner's control, and a warm store is what makes each retained
pending run cheap. B remains the documented fallback if the volume proves troublesome;
the job body changes, not the flake.

## 8. The design

### 8.1 `flake.nix`

Short transcription of the shipped `flake.nix`; see that file for the complete implementation.

```nix
{
  description = "RFC 3161 timestamp evidence for git commits";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay, ... }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      mkPkgs = { system, overlays ? [ ] }: import nixpkgs { inherit system overlays; };
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f {
        inherit system;
        pkgs = mkPkgs { inherit system; };
      });
      forAllSystemsWithRust = f: nixpkgs.lib.genAttrs systems (system: f {
        inherit system;
        pkgs = mkPkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        };
      });
      version = (nixpkgs.lib.importTOML ./Cargo.toml).workspace.package.version;
      suiteTools =
        pkgs:
        with pkgs;
        lib.optionals pkgs.stdenv.hostPlatform.isLinux [
          git
          gnupg
          openssh
          openssl
          util-linux
          procps
        ];
    in
    {
      packages = forAllSystems ({ pkgs, ... }: rec {
        git-time = pkgs.rustPlatform.buildRustPackage {
          pname = "git-time";
          inherit version;
          src = ./.;

          cargoLock.lockFile = ./Cargo.lock;

          nativeBuildInputs = with pkgs; [ cmake perl pkg-config installShellFiles ];
          buildInputs = with pkgs; [ aws-lc zstd ];

          # `util-linux` and `procps` are Linux-only, so package checks are Linux-only.
          doCheck = pkgs.stdenv.hostPlatform.isLinux;
          nativeCheckInputs = suiteTools pkgs;
          postInstall = ''
            installManPage docs/git-time.1
          '';

          meta = {
            description = "Seal git commits with RFC 3161 timestamps";
            homepage = "https://github.com/rmoriz/git-time";
            license = pkgs.lib.licenses.gpl3Plus;
            mainProgram = "git-time";
            platforms = pkgs.lib.platforms.linux ++ pkgs.lib.platforms.darwin;
          };
        };
        default = git-time;
      });

      devShells = forAllSystemsWithRust ({ pkgs, ... }: {
        default = pkgs.mkShell {
          packages =
            with pkgs;
            [
              (rust-bin.fromRustupToolchainFile ./rust-toolchain.toml)
              cmake perl pkg-config
            ]
            ++ suiteTools pkgs;
        };
      });

      formatter = forAllSystems ({ pkgs, ... }: pkgs.nixfmt);
    };
}
```

- `version` is read once, at the top, from the manifest the release preflight already
  guards. No `--version` string lives in the flake. `x86_64-darwin` was removed because
  nixpkgs 26.11 refuses to evaluate that system.
- `buildRustPackage` with `cargoLock` supplies `--locked` and a vendored, offline
  dependency tree; `Cargo.lock` is the only hash-bearing artefact.
- The package uses nixpkgs without overlays; only `devShells` applies
  `rust-overlay.overlays.default`. `aws-lc` and `zstd` are `buildInputs` because
  nixpkgs' Cargo hook sets `AWS_LC_SYS_USE_SYSTEM`.
- The complete suite runs from `checkPhase` on Linux. The PATH-related doctor test
  filters the `git-time` executable's directory from the ambient PATH, so no FHS path
  assumptions or test skips are needed.
- `installManPage` installs `docs/git-time.1`; Nix fixup ships it gzipped in the profile.
  There is no `dontGzipMan` override. The source man page is not generated, so nothing
  has to run before installation.

### 8.2 What the nixpkgs port looks like

The `buildRustPackage` shape, build inputs, and install steps transfer. To adapt them:
drop the overlay and the `forAllSystems` wrapper; move `version` next to `pname` as
`finalAttrs.version` read from `finalAttrs.src`; replace `cargoLock.lockFile` with
`useFetchCargoVendor = true; cargoHash = "sha256-…";` (computed by nixpkgs'
`nix-prefetch`/`nix-update` tooling); and move `meta` to `lib.maintainers.rmoriz` once
the entry exists. Source, version, and lockfile handling are nixpkgs-specific; the
package derivation is not copied unchanged.

### 8.3 Documentation

- `README.md`: Nix instructions after the Debian paragraph. The outputs are
  `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin` (Apple silicon). CI builds and
  tests the runner's `x86_64-linux` output; `aarch64-linux` and `aarch64-darwin` are
  evaluated with `nix flake check --no-build --all-systems`, not built by CI.
  The instructions cover `nix profile add` (Nix ≥ 2.30; `nix profile install` on older Nix),
  the NixOS `environment.systemPackages`/
  `inputs.git-time.packages.${pkgs.stdenv.hostPlatform.system}.default`
  route, local builds, and the required `PATH` lookup used by hooks. Git-backed flake
  refs include tracked edits but may omit untracked files; while iterating, commit new
  files or use `nix build path:.`.
- `AGENTS.md`: `scripts/nix-check.sh` and `nix build .# && nix develop` in the
  commands block, plus an invariant that `packages` stays nixpkgs-only, the version
  comes from `Cargo.toml`, and the `nix` CI job's image and store volume are named.
- `.gitignore`: `/result` (the `nix build` symlink).
- No `docs/STATUS.md` entry: nothing about shipped behaviour changes, and the flake
  is not a release artefact. The release note for the next tag can mention it in one
  bullet if the owner wants.

### 8.4 The CI job

The `nix` job in `.github/workflows/ci.yml` runs on `[self-hosted, linux, x64]`, has a
30-minute timeout, and sets `NIX_VOLUME_SCOPE` to
`${{ github.repository_owner }}-${{ github.event.repository.name }}`; CI therefore
uses `nix-store-rmoriz-git-time-nixos-nix-2.36.0`, while the local default remains
`nix-store-git-time-nixos-nix-2.36.0`. The same owner-and-repository expression keys
the concurrency group; GitHub groups are repository-scoped, so carrying the owner in
the shared volume name prevents separate same-named repositories on one runner from
sharing a store without serialization. The job uses `cancel-in-progress: false`;
GitHub retains only one pending run per concurrency group, so newer pushes can
supersede older pending commits. The workflow-level `paths` filter skips docs-only
changes except `docs/git-time.1`, which the package installs; changes to `flake.nix`,
`flake.lock`, `Cargo.lock`, and other build inputs run the job.

The script pins `nixos/nix:2.36.0` by default and derives its volume from the scope and
image tag. Locally, the checkout-basename default is
`nix-store-git-time-nixos-nix-2.36.0`; CI supplies the owner-scoped name above. It
force-removes a leftover container named
`${volume}-run`, then starts with `--init`, mounts the checkout read-only, and sets
`NIX_CONFIG` with the flake features plus `keep-derivations` and `keep-outputs`.
`NIX_IMAGE`, `NIX_VOLUME_SCOPE` and `NIX_VOLUME` allow local overrides.

Inside the container it marks `/src` safe for Git, evaluates all three exported systems
with `nix flake check --no-build --all-systems`, roots the built output at
`/nix/gcroots/git-time`, checks the version and installed man page, then runs
`nix store gc`. The man page is installed by `installManPage` and shipped gzipped.

- There is no job-level `paths:` filter, so a flake-only change runs the check. The
  workflow skips docs-only changes globally, except for `docs/git-time.1`.
- The image's `/nix` is preserved in the named volume, and the tag is part of the
  volume name so an image bump starts with a freshly seeded store.
- The measured cold build took 272.60 seconds and the warm build 27.86 seconds. The
  measured live set was 2,907 store paths, versus a 9-path output closure.

### 8.5 Verification (in a container, since the Mac has no Nix)

```sh
# The CI-equivalent build, suite and man-page check:
scripts/nix-check.sh

# Clone out of the read-only mount because Cargo writes target/; Cargo downloads crates.
# Run tests as an unprivileged Nix builder, not root.
docker run --rm --init -v "$PWD:/src:ro" -w /src \
  -v nix-store-git-time-nixos-nix-2.36.0:/nix \
  -e NIX_CONFIG="experimental-features = nix-command flakes" nixos/nix:2.36.0 \
  sh -eu -c '
    git config --global --add safe.directory /src
    # This local clone uses /src's committed HEAD, not its uncommitted edits.
    git clone -q /src /work
    builder_uid=$(id -u nixbld1)
    builder_gid=$(id -g nixbld1)
    chown -R "$builder_uid:$builder_gid" /work
    git config --global --add safe.directory /work
    mkdir -p /tmp/git-time-home /tmp/git-time-cargo
    chown -R "$builder_uid:$builder_gid" /tmp/git-time-home /tmp/git-time-cargo
    cd /work
    nix develop -c setpriv --reuid="$builder_uid" --regid="$builder_gid" --clear-groups \
      env HOME=/tmp/git-time-home CARGO_HOME=/tmp/git-time-cargo TMPDIR=/tmp \
      cargo test --workspace
  '

# The README's profile-add route, with the profile link kept outside the volume.
# Nix ≥ 2.30; use `nix profile install` on older Nix.
docker run --rm -v "$PWD:/src:ro" \
  -v nix-store-git-time-nixos-nix-2.36.0:/nix \
  -e NIX_CONFIG="experimental-features = nix-command flakes" nixos/nix:2.36.0 \
  sh -eu -c '
    git config --global --add safe.directory /src
    nix profile add --profile /tmp/git-time-profile /src
    /tmp/git-time-profile/bin/git-time --version
  '
```

- The image reports `build-users-group = nixbld` and `sandbox = false`; `git` and `man`
  are in its profile. The package check runs the complete suite, including the PATH
  test, which removes any directory containing `git-time`. The build remains
  unprivileged as `nixbld`.
- The devShell's compiler and tools come from the Nix store; Cargo obtains the crates
  from crates.io, so its test command needs network access. The PATH test is portable
  to the minimal Nix container and is not skipped.
- The profile-add check printed `git time 0.3.1`; its profile symlink is under
  `/tmp`, not the shared store volume.
- Darwin building is a named gap: all outputs evaluate where nixpkgs supports them, but
  the `aarch64-darwin` package has not been built on a Darwin host. `x86_64-darwin` is
  not exported because nixpkgs 26.11 refuses to evaluate it.

## 9. Remaining validation

- A real `aarch64-darwin` package build remains unverified because no Darwin host was
  available. `x86_64-darwin` is intentionally unsupported: nixpkgs 26.11 refuses to
  evaluate it.
