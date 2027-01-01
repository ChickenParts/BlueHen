#!/bin/sh
# usage: mutate.sh src/core/bound.h test_program...
# Switches off one mutation point at a time; some test program must then fail.
set -u
bounds=$1
shift
jobs=${MUTATE_JOBS:-8}

# The ids are numbered by the enum in bound.h; each test program can name them.
for t in "$@"; do
	if ! "$t" >/dev/null 2>&1; then
		echo "mutate: $t fails without a mutation" >&2
		exit 1
	fi
done
count=$(BH_MUTANT_COUNT=1 "$1") || exit 1
[ "$count" -gt 1 ] || { echo "mutate: no mutation points" >&2; exit 1; }

survivors=$(seq 1 $((count - 1)) | xargs -P "$jobs" -I{} sh -c '
	id=$1
	shift
	for t in "$@"; do
		BH_MUTANT=$id "$t" >/dev/null 2>&1 || exit 0
	done
	echo "$id"
' mutant {} "$@" | sort -n) || exit 1

names=$(sed -e 's://.*::' "$bounds" | grep -oE 'BH_B_[A-Z0-9_]+,' | tr -d , )
if [ -n "$survivors" ]; then
	for id in $survivors; do
		# BH_B_NONE is line 1 and id 0
		echo "SURVIVED $id $(echo "$names" | sed -n "$((id + 1))p")"
	done
	exit 1
fi
echo "mutate: all $((count - 1)) mutants killed"
