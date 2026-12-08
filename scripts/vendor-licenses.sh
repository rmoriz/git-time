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
