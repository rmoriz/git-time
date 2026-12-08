#!/bin/sh
# Build an installable .deb from this working tree, without any crate being
# packaged in Debian.
#
# The tree is copied to build/deb and vendored there, so the checkout is never
# polluted and the artifacts cannot land in the repository's parent. `-d`
# skips the archive-shaped Build-Depends check (they name crates that are not
# in Debian yet); `-nc` skips the clean that would delete the vendor tree.
set -eu

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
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
# dpkg-buildpackage writes the .deb, .buildinfo and .changes into build/, the
# parent of build/deb. Clear it too, or a build at a bumped version would move
# the previous version's package into dist-deb/ beside the fresh one.
rm -f "$out"/*.deb "$repo/build"/*.deb "$repo/build"/*.buildinfo "$repo/build"/*.changes

tar -C "$repo" -cf - \
	--exclude=./.git --exclude=./target --exclude=./build --exclude=./dist-deb . |
	tar -C "$build" -xf -

(
	cd "$build"
	mkdir -p .cargo
	# --locked: vendor exactly the versions Cargo.lock names. Without it,
	# `cargo vendor` may rewrite the lock and silently build against crates the
	# lock never selected; the later `cargo build --locked` cannot notice,
	# because the rewrite already happened here.
	cargo vendor --locked vendor > .cargo/config.toml
	scripts/vendor-licenses.sh vendor > debian/vendor-licenses
	# One installable .deb per arch is the release asset. The automatic
	# -dbgsym package would double every artifact, and outside an archive with
	# a debug symbol server it is of no use to anyone.
	DEB_BUILD_OPTIONS="${DEB_BUILD_OPTIONS:+$DEB_BUILD_OPTIONS }noautodbgsym"
	export DEB_BUILD_OPTIONS
	dpkg-buildpackage -b -d -nc -us -uc
)

mv "$repo/build"/*.deb "$out"/
ls -l "$out"/*.deb
