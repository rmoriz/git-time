#!/bin/sh
# Regenerate debian/missing-deps.txt and the Build-Depends block for
# debian/control from Cargo.lock and Debian's sid Sources index.
#
# The archive build resolves every crate from /usr/share/cargo/registry, so
# each crate Cargo.lock names has to exist in Debian at a usable version. This
# script classifies every locked crate as ok, old, missing or incompatible,
# which is what keeps the blockers named in debian/control honest as sid moves.
# It fails rather than write an all-clear inventory from an index or a lock it
# cannot read, and it refuses to emit a librust-*-dev name the index does not
# offer.
#
# Usage:
#   scripts/debian-deps.sh                          # fetch the sid index
#   DEBIAN_SOURCES=/path/Sources.xz scripts/debian-deps.sh
#   DEBIAN_SOURCES=/path/Sources DEBIAN_RELEASE=/path/Release scripts/debian-deps.sh
#
# DEBIAN_SOURCES is the index in its .xz, .gz or .bz2 form, or decompressed; a
# local index makes the run offline and repeatable. The header date comes from
# the index or the suite Release file that published it, never from the clock,
# so the same index produces the same bytes.
set -eu

export LC_ALL=C

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
lockfile=$repo/Cargo.lock
output=$repo/debian/missing-deps.txt

sources_url=https://deb.debian.org/debian/dists/sid/main/source/Sources.xz
release_url=https://deb.debian.org/debian/dists/sid/Release

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM

index=$work/Sources
release=$work/Release

if [ -n "${DEBIAN_SOURCES:-}" ]; then
	case $DEBIAN_SOURCES in
	*.xz) xz -dc -- "$DEBIAN_SOURCES" > "$index" ;;
	*.gz) gzip -dc -- "$DEBIAN_SOURCES" > "$index" ;;
	*.bz2) bzip2 -dc -- "$DEBIAN_SOURCES" > "$index" ;;
	*) cat -- "$DEBIAN_SOURCES" > "$index" ;;
	esac
	if [ -n "${DEBIAN_RELEASE:-}" ]; then
		cat -- "$DEBIAN_RELEASE" > "$release"
	elif [ -f "${DEBIAN_SOURCES%/*}/Release" ]; then
		cat -- "${DEBIAN_SOURCES%/*}/Release" > "$release"
	fi
else
	curl -fsSL -- "$sources_url" | xz -dc > "$index"
	curl -fsSL -- "${DEBIAN_RELEASE:-$release_url}" > "$release"
fi

# Fail closed on an input that is not a Sources index: a failed download, an
# empty file, a wrong component, or a compressed format this script did not
# decompress all look the same from here, and none of them may turn into an
# "all clear" inventory.
if ! grep -q '^Package: ' "$index"; then
	echo "debian-deps.sh: no Package: field in the index; refusing to classify" >&2
	exit 1
fi

# Debian's per-suite Release carries the Date the index was published; the
# Sources file itself has no date field. Fall back to the index, then to a
# stable word, so a missing Release never makes the output time-dependent.
index_date=
if [ -f "$release" ]; then
	index_date=$(sed -n 's/^Date: //p' "$release" | head -n 1)
fi
if [ -z "$index_date" ]; then
	index_date=$(sed -n 's/^Date: //p' "$index" | head -n 1)
fi
[ -n "$index_date" ] || index_date=unknown

# Source package name (without the rust- prefix) and Debian version, one per
# line. Versioned source packages (rust-der-0.7) are candidates for the same
# crate as the unversioned one.
awk '
/^Package: / { pkg = $2; next }
/^Version: / { if (pkg ~ /^rust-/) print substr(pkg, 6) "\t" $2 }
' "$index" > "$work/index.tsv"

# A valid index without rust-* sources cannot classify anything, and an empty
# first file would also make the FNR == NR idiom below treat the lock as the
# index. Both must stop here rather than produce an all-clear inventory.
if [ ! -s "$work/index.tsv" ]; then
	echo "debian-deps.sh: no rust-* source package in the index; refusing to classify" >&2
	exit 1
fi

# Binary package names the index offers, so a produced librust-*-dev name can
# be checked against fact rather than against the naming convention.
awk '
function emit(line,   n, i, name) {
	# A wrapped Binary: field continues with leading whitespace; left in place
	# it becomes part of the first package name and the name check below
	# rejects a valid index.
	sub(/^ +/, "", line)
	n = split(line, name, ", *")
	for (i = 1; i <= n; i++)
		if (name[i] != "") print name[i]
}
/^Binary: / { emit(substr($0, 9)); collecting = 1; next }
collecting && /^ / { emit($0); next }
{ collecting = 0 }
' "$index" | sort -u > "$work/binaries.tsv"

# Names a workspace member depends on directly. Cargo.lock marks packages that
# come from a registry with a source line; the members have none, so their
# dependency arrays are the roots of the graph.
awk '
function flush() {
	if (name != "" && !foreign) {
		n = split(deps, dep, "\n")
		for (i = 1; i <= n; i++)
			if (dep[i] != "") print dep[i]
	}
	deps = ""; name = ""; foreign = 0; indeps = 0
}
function collect(line,   d) {
	while (match(line, /"[^"]+"/)) {
		d = substr(line, RSTART + 1, RLENGTH - 2)
		sub(/ .*/, "", d)
		deps = deps d "\n"
		line = substr(line, RSTART + RLENGTH)
	}
}
/^\[\[/ { flush(); inpkg = ($0 == "[[package]]"); next }
inpkg && /^name = / { name = $3; gsub(/"/, "", name); next }
inpkg && /^source = / { foreign = 1; next }
inpkg && /^dependencies = \[/ {
	indeps = 1
	line = $0
	sub(/^dependencies = \[/, "", line)
	collect(line)
	if (line ~ /\]/) indeps = 0
	next
}
inpkg && indeps {
	if ($0 ~ /^\]/) { indeps = 0; next }
	collect($0)
}
END { flush() }
' "$lockfile" > "$work/direct"

# Every registry crate the lock names, with its locked version and whether a
# workspace member depends on it directly.
awk -v direct_file="$work/direct" '
BEGIN { while ((getline d < direct_file) > 0) direct[d] = 1 }
function flush(   kind) {
	if (name != "" && foreign) {
		kind = (name in direct) ? "direct" : "transitive"
		print name "\t" version "\t" kind
	}
	name = ""; version = ""; foreign = 0
}
/^\[\[/ { flush(); inpkg = ($0 == "[[package]]"); next }
inpkg && /^name = / { name = $3; gsub(/"/, "", name); next }
inpkg && /^version = / { version = $3; gsub(/"/, "", version); next }
inpkg && /^source = / { foreign = 1; next }
END { flush() }
' "$lockfile" > "$work/lock.tsv"

# An empty or unparseable lock yields no crates; with no rows to classify, the
# inventory would read "no blockers" and the run would look successful. It is
# not: the lock is the input this script exists to read.
if [ ! -s "$work/lock.tsv" ]; then
	echo "debian-deps.sh: no registry crate in Cargo.lock; refusing to classify" >&2
	exit 1
fi

# Compare the lock against the index and write the inventory. A crate name
# resolves to the source package of that name or to a versioned sibling
# (rust-der-0.7 for crate der); the highest compatible version wins, so a
# locked 0.7 line reports the librust-der-0.7-dev package and not der 0.8.
awk -F'\t' -v out="$work/missing-deps.txt" -v index_date="$index_date" \
	-v binaries_file="$work/binaries.tsv" '
function norm_deb(v) {
	sub(/^[0-9]+:/, "", v)
	sub(/-[^-]*$/, "", v)
	if (v ~ /\+really/) sub(/^.*\+really/, "", v)
	else sub(/\+.*$/, "", v)
	sub(/~(dfsg|ds)[0-9]*.*$/, "", v)
	gsub(/~/, "-", v)
	return v
}

# Semver ordering, with Debian pre-release markers already turned into dashes.
function vcmp(a, b,   xa, xb, A, B, i, n, m, pa, pb, ca, cb) {
	n = split(a, xa, "-")
	pa = (n > 1) ? xa[2] : ""
	split(xa[1], A, ".")
	n = split(b, xb, "-")
	pb = (n > 1) ? xb[2] : ""
	split(xb[1], B, ".")
	for (i = 1; i <= 4; i++) {
		ca = (i in A) ? A[i] + 0 : 0
		cb = (i in B) ? B[i] + 0 : 0
		if (ca != cb) return (ca < cb) ? -1 : 1
	}
	if (pa == "" && pb == "") return 0
	if (pa == "") return 1
	if (pb == "") return -1
	n = split(pa, A, ".")
	m = split(pb, B, ".")
	for (i = 1; i <= n && i <= m; i++) {
		if (A[i] == B[i]) continue
		if (A[i] ~ /^[0-9]+$/ && B[i] ~ /^[0-9]+$/)
			return (A[i] + 0 < B[i] + 0) ? -1 : 1
		if (A[i] ~ /^[0-9]+$/) return -1
		if (B[i] ~ /^[0-9]+$/) return 1
		return (A[i] < B[i]) ? -1 : 1
	}
	return (n < m) ? -1 : ((n > m) ? 1 : 0)
}

# Cargo caret compatibility: the version a dependency may resolve to.
function compatible(locked, candidate,   l, c) {
	split(locked, l, ".")
	split(candidate, c, ".")
	if ((l[1] + 0) > 0) return (c[1] + 0) == (l[1] + 0)
	if ((l[1] + 0) == 0 && (l[2] + 0) > 0)
		return (c[1] + 0) == 0 && (c[2] + 0) == (l[2] + 0)
	return (c[1] + 0) == 0 && (c[2] + 0) == 0 && (c[3] + 0) == (l[3] + 0)
}

function comment(label, items, n,   line, i, full) {
	line = "# " label ": "
	if (n == 0) {
		print line "none"
		return
	}
	for (i = 1; i <= n; i++) {
		full = line ((line ~ /: $/) ? "" : " ") items[i] ((i < n) ? "," : "")
		if (length(full) > 78 && line !~ /: $/) {
			print line
			line = "#     " items[i] ((i < n) ? "," : "")
		} else {
			line = full
		}
	}
	print line
}

FNR == NR {
	if (!($1 in versions)) {
		versions[$1] = $2
	} else {
		versions[$1] = versions[$1] " " $2
	}
	base = $1
	if (base ~ /-[0-9]/) {
		sub(/-[0-9][^-]*$/, "", base)
		if (base != $1) bybase[base] = bybase[base] " " $1
	}
	bybase[$1] = bybase[$1] " " $1
	next
}

BEGIN {
	while ((getline binary < binaries_file) > 0) binaries[binary] = 1
	print "# Archive dependency inventory, generated by scripts/debian-deps.sh." > out
	print "# Debian sid/main source index, Date: " index_date > out
	print "# crate\tlocked\tsid\tstatus\tneeded-for" > out
}

{
	name = $1
	locked = $2
	needed = $3

	# Debian names crates with dashes; Cargo allows underscores.
	dname = name
	gsub(/_/, "-", dname)

	bestkey = ""; bestraw = ""; bestver = ""
	fallbackkey = ""; fallbackraw = ""; fallbackver = ""
	ncand = split(bybase[dname], matchkeys, " ")
	for (i = 1; i <= ncand; i++) {
		if (!(matchkeys[i] in versions)) continue
		nvers = split(versions[matchkeys[i]], vlist, " ")
		for (j = 1; j <= nvers; j++) {
			nv = norm_deb(vlist[j])
			if (fallbackver == "" || vcmp(nv, fallbackver) > 0) {
				fallbackver = nv; fallbackraw = vlist[j]; fallbackkey = matchkeys[i]
			}
			if (!compatible(locked, nv)) continue
			if (bestver == "" || vcmp(nv, bestver) > 0) {
				bestver = nv; bestraw = vlist[j]; bestkey = matchkeys[i]
			}
		}
	}
	if (bestkey == "") {
		if (fallbackkey == "") {
			status = "missing"
			sid = "absent"
		} else {
			# sid has the crate, but no version inside the semver
			# window of the locked line: a newer major/minor cannot
			# satisfy it.
			status = "incompatible"
			sid = fallbackraw
		}
	} else if (vcmp(locked, bestver) > 0) {
		status = "old"
		sid = bestraw
	} else {
		status = "ok"
		sid = bestraw
	}

	print name "\t" locked "\t" sid "\t" status "\t" needed > out

	if (status == "missing") {
		if (!(name in missing)) missorder[++nmiss] = name
		missing[name] = (name in missing) ? missing[name] ", " locked : locked
	} else if (status == "old") {
		old[++nold] = name " " locked " (sid " sid ")"
	} else if (status == "incompatible") {
		incompatible[++nincompat] = name " " locked " (sid " sid ")"
	} else if (!(bestkey in emitted)) {
		emitted[bestkey] = 1
		ok[++nok] = "librust-" bestkey "-dev"
	}
}

END {
	close(out)

	# Never emit a package name the index does not offer: the naming rule is a
	# convention, and a convention is not a fact. Nothing is printed and the
	# inventory is not moved into place when a name fails.
	unknown = 0
	for (i = 1; i <= nok; i++) {
		if (!(ok[i] in binaries)) {
			print "debian-deps.sh: " ok[i] " is not a Binary: package in the index" > "/dev/stderr"
			unknown = 1
		}
	}
	if (unknown) exit 1

	for (i = 1; i <= nmiss; i++)
		missitems[i] = missorder[i] " (" missing[missorder[i]] ")"
	print "# Archive blockers, from the sid index of " index_date "."
	comment("missing", missitems, nmiss)
	comment("old", old, nold)
	comment("incompatible", incompatible, nincompat)

	items[++ni] = "debhelper-compat (= 13)"
	items[++ni] = "cargo"
	items[++ni] = "rustc"
	items[++ni] = "dh-rust"
	items[++ni] = "cmake"
	items[++ni] = "pkg-config"
	items[++ni] = "git"
	items[++ni] = "gnupg"
	items[++ni] = "openssh-client"
	items[++ni] = "openssl"
	for (i = 1; i <= nok; i++) items[++ni] = ok[i]

	line = "Build-Depends: "
	for (i = 1; i <= ni; i++) {
		cand = line ((line == "Build-Depends: " || line == "               ") ? "" : " ") items[i] ((i < ni) ? "," : "")
		if (length(cand) > 78 && line != "Build-Depends: ") {
			print line
			line = "               " ((i < ni) ? items[i] "," : items[i])
		} else {
			line = cand
		}
	}
	print line
}
' "$work/index.tsv" "$work/lock.tsv"

mv "$work/missing-deps.txt" "$output"
