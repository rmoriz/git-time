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
