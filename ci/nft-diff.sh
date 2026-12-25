#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## Show how the generated nft scripts differ between two directories.
## Informational: rule changes do not fail, missing input does.
##
## Usage: nft-diff.sh BASE_DIR PR_DIR

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
shopt -s nullglob
export LC_ALL=C

base_dir="${1}"
pr_dir="${2}"

for dir in "${base_dir}" "${pr_dir}"; do
  nft_files=( "${dir}"/*.nft )
  if [ "${#nft_files[@]}" -eq 0 ]; then
    printf '%s\n' "$0: ERROR: no nft scripts in '${dir}'" >&2
    exit 1
  fi
done

has_diff=0

for pr_file in "${pr_dir}"/*.nft; do
  name="$(basename -- "${pr_file}")"
  base_file="${base_dir}/${name}"
  if [ ! -f "${base_file}" ]; then
    has_diff=1
    printf '%s\n' "NEW: ${name} (no baseline)"
    continue
  fi
  diff_exit=0
  diff_output="$(diff --unified -- "${base_file}" "${pr_file}")" || diff_exit="$?"
  case "${diff_exit}" in
    0)
      printf '%s\n' "UNCHANGED: ${name}"
      ;;
    1)
      has_diff=1
      printf '%s\n' "" "--- CHANGED: ${name} ---" "${diff_output}"
      ;;
    *)
      printf '%s\n' "$0: ERROR: diff failed for '${name}'" >&2
      exit 1
      ;;
  esac
done

for base_file in "${base_dir}"/*.nft; do
  name="$(basename -- "${base_file}")"
  if [ ! -f "${pr_dir}/${name}" ]; then
    has_diff=1
    printf '%s\n' "REMOVED: ${name}"
  fi
done

if [ "${has_diff}" -eq 0 ]; then
  printf '%s\n' "" "No nftables rule changes detected."
else
  printf '%s\n' "" "nftables rule changes detected. Review diffs above."
fi
