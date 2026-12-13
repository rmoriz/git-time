#!/bin/sh
# Build the flake, run its suite and check its man page — the way CI does.
#
# Usage: scripts/nix-check.sh (optionally set NIX_IMAGE, NIX_VOLUME_SCOPE and/or NIX_VOLUME)
# Defaults: NIX_IMAGE=nixos/nix:2.36.0; NIX_VOLUME_SCOPE=<sanitized checkout basename>
# (the image's ':' and '/' become '-' in the default NIX_VOLUME name).
#
# The scope and image tag determine the default volume, isolating repositories and
# ensuring an image bump starts from a correctly seeded store instead of keeping an
# older `nix` binary under a newer tag. Docker seeds an empty named volume from the
# image's /nix on first use; that is what keeps `nix` reachable after the mount, and
# why the name has to follow both. NIX_VOLUME overrides the complete default name.
#
# The image ships `sandbox = false` and `build-users-group = nixbld`, so the suite runs
# unsandboxed but unprivileged — which is what the root-sensitive test in `verify_cli`
# expects, and why root's writability of the checkout does not decide it.
set -eu

image=${NIX_IMAGE:-nixos/nix:2.36.0}
repo=$(git rev-parse --show-toplevel) || {
  echo "scripts/nix-check.sh must be run from inside a Git checkout" >&2
  exit 1
}
if [ ! -f "$repo/flake.nix" ]; then
  echo "scripts/nix-check.sh: flake.nix not found at Git root: $repo" >&2
  exit 1
fi
scope=${NIX_VOLUME_SCOPE:-$(basename "$repo" | sed 's/[^a-zA-Z0-9_.-]/-/g')}
volume=${NIX_VOLUME:-nix-store-${scope}-$(printf '%s' "$image" | tr ':/' '--')}

# A cancelled Actions client can leave its container running against the shared store.
docker rm -f "${volume}-run" >/dev/null 2>&1 || :

exec docker run --rm \
  --init \
  --name "${volume}-run" \
  --volume "$repo:/src:ro" --workdir /src \
  --volume "$volume:/nix" \
  --env NIX_CONFIG="experimental-features = nix-command flakes
keep-derivations = true
keep-outputs = true" \
  "$image" sh -eu -c '
    # The checkout belongs to the invoking user; the container reads it as root.
    git config --global --add safe.directory /src

    # Flake source is Git-based: untracked files are invisible in CI, so local and CI can differ. This is expected.
    # Evaluates every output of every system without building them: this is what
    # catches a Darwin package that a Linux build would never notice.
    nix flake check --no-build --all-systems

    # `checkPhase` runs the suite and `postInstall` proves the man page lands.
    # Keep the current output and its build graph; a flake.lock bump frees the previous graph.
    mkdir -p /nix/gcroots
    nix build .# -L --out-link /nix/gcroots/git-time
    /nix/gcroots/git-time/bin/git-time --version
    # fixup gzips the page; `find -L` follows the out-link.
    man_page=$(find -L /nix/gcroots/git-time -name "git-time.1*" -print -quit)
    if [ -z "$man_page" ]; then
      echo "no git-time man page found under /nix/gcroots/git-time" >&2
      exit 1
    fi
    printf "man page: %s\n" "$man_page"

    # Reachable-set GC retains this output and the build graph that produced it.
    nix store gc
  '
