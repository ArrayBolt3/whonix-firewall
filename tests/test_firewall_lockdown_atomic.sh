#!/bin/bash

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## Regression test: the firewall fail-closed lockdown must load as ONE atomic
## nft transaction, not as many separate live nft commands.
##
## The buggy version ran nine separate `nft` processes in firewall_lockdown(),
## each its own transaction. Between `delete table inet filter` and the re-add
## of the output drop-policy chain the gateway's own output traffic was
## unfiltered -- a leak window on the fail-closed path, precisely when closure
## matters most. The fix loads a static ruleset with a single `nft --file`, so
## the drop policies atomically replace any still-loaded ruleset.
##
## Non-destructive: the invocation-count check stubs nft/mkdir/touch on PATH;
## the ruleset checks run nft against a throwaway isolated network namespace,
## never the host firewall. Requires the Whonix role markers in /usr/share to
## be absent (true in CI, the sandbox VM and a dev VM; a configured gateway is
## not a test host).

set -o errexit
set -o nounset
set -o pipefail
set -o errtrace
shopt -s inherit_errexit
shopt -s shift_verbose
export LC_ALL=C

## Run from the repository root regardless of the caller's working directory.
script_dir="$(dirname -- "$(readlink --canonicalize -- "$0")")"
cd -- "${script_dir}/.."

enable_firewall="usr/libexec/whonix-firewall/enable-firewall"
lockdown_nft="usr/libexec/whonix-firewall/lockdown.nft"
lockdown_nft_abs="${PWD}/${lockdown_nft}"

tests_failed=0
pass() {
  printf '%s\n' "$0: PASS: ${1}"
}
fail() {
  tests_failed=$((tests_failed + 1))
  printf '%s\n' "$0: FAIL: ${1}" >&2
}

stub_dir="$(mktemp --directory)"
cleanup() {
  safe-rm --recursive --force -- "${stub_dir}"
}
trap cleanup EXIT

## ---------------------------------------------------------------------------
## Preconditions
## ---------------------------------------------------------------------------

for marker in \
  /usr/share/anon-gw-base-files/gateway \
  /usr/share/anon-ws-base-files/workstation \
  /usr/share/libvirt-dist/marker; do
  if [ -e "${marker}" ]; then
    printf '%s\n' "$0: ERROR: ${marker} exists; refusing to run on a configured Whonix host (enable-firewall would load the real firewall instead of the fail-closed path)." >&2
    exit 1
  fi
done

## Run an nft script against a throwaway, isolated network namespace, so no
## check ever touches the host firewall. Prefers an unprivileged user+net
## namespace; falls back to a root-owned net namespace; fails loud otherwise
## (never a silent skip).
nft_isolate_file() {
  local snippet_file
  snippet_file="${1}"
  if [ "${EUID}" -eq 0 ]; then
    unshare --net -- bash "${snippet_file}"
  elif unshare --user --map-root-user --net -- true 2>/dev/null; then
    unshare --user --map-root-user --net -- bash "${snippet_file}"
  else
    printf '%s\n' "$0: ERROR: cannot create an isolated netns for nft (run as root, or enable unprivileged user namespaces)." >&2
    exit 1
  fi
}

## ---------------------------------------------------------------------------
## 1. Atomicity canary: the fail-closed path issues exactly one nft transaction
## ---------------------------------------------------------------------------

## Stub nft to log each invocation; stub mkdir/touch so the status-file writes
## stay non-destructive. The markers are absent (asserted above), so
## enable-firewall takes the else -> on_failure -> firewall_lockdown path.
nft_log="${stub_dir}/nft-invocations.log"
printf '%s' "" > "${nft_log}"
## Quoted heredoc + ${NFT_LOG} from the environment: never interpolate a path
## into the generated script body, so a checkout/TMPDIR path containing shell
## metacharacters cannot be re-evaluated when the stub runs.
cat > "${stub_dir}/nft" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${NFT_LOG}"
exit 0
EOF
printf '%s\n' "#!/bin/bash" "exit 0" > "${stub_dir}/mkdir"
printf '%s\n' "#!/bin/bash" "exit 0" > "${stub_dir}/touch"
chmod -- +x "${stub_dir}/nft" "${stub_dir}/mkdir" "${stub_dir}/touch"

run_exit=0
firewall_lockdown_nft="${lockdown_nft_abs}" NFT_LOG="${nft_log}" PATH="${stub_dir}:${PATH}" \
  bash "${enable_firewall}" >/dev/null 2>&1 || run_exit="$?"

if [ "${run_exit}" = "1" ]; then
  pass "on_failure path exits 1"
else
  fail "on_failure path: expected exit 1, got ${run_exit}"
fi

invocation_count="$(wc -l < "${nft_log}")"
if [ "${invocation_count}" = "1" ]; then
  pass "lockdown issues exactly one nft transaction"
else
  fail "lockdown issues ${invocation_count} nft invocation(s), expected 1 (non-atomic == leak window)"
  printf '%s\n' "--- nft invocations ---" >&2
  cat -- "${nft_log}" >&2
fi

if grep --quiet --fixed-strings --line-regexp -- "--file ${lockdown_nft_abs}" "${nft_log}"; then
  pass "lockdown loads the static ruleset via a single 'nft --file <path>'"
else
  fail "lockdown did not load the static ruleset via 'nft --file ${lockdown_nft_abs}'"
fi

## ---------------------------------------------------------------------------
## 2. The static ruleset matches the expected statement sequence
## ---------------------------------------------------------------------------

expected_rules="$(cat <<'EOF'
add table inet nat
add table inet filter
delete table inet nat
delete table inet filter
add table inet nat
add table inet filter
add chain inet filter input { type filter hook input priority 0; policy drop; }
add chain inet filter forward { type filter hook forward priority 0; policy drop; }
add chain inet filter output { type filter hook output priority 0; policy drop; }
EOF
)"
## Strip the shebang, comments and blank lines from the shipped ruleset.
actual_rules="$(grep --invert-match --extended-regexp -- '^(#|[[:space:]]*$)' "${lockdown_nft}")"
if [ "${actual_rules}" = "${expected_rules}" ]; then
  pass "lockdown.nft statements match the expected sequence"
else
  fail "lockdown.nft statements diverge from the expected sequence"
  diff <(printf '%s\n' "${expected_rules}") <(printf '%s\n' "${actual_rules}") >&2 || true
fi

## ---------------------------------------------------------------------------
## 3. Ruleset equivalence: the static load yields the same final ruleset as the
##    former per-command sequence (proves the refactor did not change behavior)
## ---------------------------------------------------------------------------

## Quoted heredoc: the ruleset path comes from ${LOCKDOWN_NFT} in the env, never
## interpolated into the script body. Prepend the sbin dirs so the real nft
## (/usr/sbin/nft on Debian) resolves even under a non-root PATH that omits them.
cat > "${stub_dir}/new-seq.sh" <<'EOF'
set -e
export PATH="/usr/sbin:/sbin:${PATH}"
nft --file "${LOCKDOWN_NFT}" >/dev/null
nft --stateless list ruleset
EOF

## The exact pre-refactor firewall_lockdown() body, per command.
cat > "${stub_dir}/old-seq.sh" <<'EOF'
set -e
export PATH="/usr/sbin:/sbin:${PATH}"
nft add table inet nat
nft add table inet filter
nft delete table inet nat 2>/dev/null || true
nft delete table inet filter 2>/dev/null || true
nft add table inet nat
nft add table inet filter
nft "add chain inet filter input { type filter hook input priority 0; policy drop; }"
nft "add chain inet filter forward { type filter hook forward priority 0; policy drop; }"
nft "add chain inet filter output { type filter hook output priority 0; policy drop; }"
nft --stateless list ruleset
EOF

export LOCKDOWN_NFT="${lockdown_nft_abs}"
new_ruleset="$(nft_isolate_file "${stub_dir}/new-seq.sh")"
old_ruleset="$(nft_isolate_file "${stub_dir}/old-seq.sh")"

if [ -z "${new_ruleset}" ]; then
  fail "static lockdown.nft produced an empty ruleset (load failed?)"
elif [ "${new_ruleset}" = "${old_ruleset}" ]; then
  pass "static lockdown.nft yields the same ruleset as the former per-command sequence"
else
  fail "static lockdown.nft ruleset differs from the former per-command sequence"
  diff <(printf '%s\n' "${old_ruleset}") <(printf '%s\n' "${new_ruleset}") >&2 || true
fi

## ---------------------------------------------------------------------------
## Results
## ---------------------------------------------------------------------------

if [ "${tests_failed}" -gt 0 ]; then
  printf '%s\n' "$0: ${tests_failed} test(s) failed" >&2
  exit 1
fi
printf '%s\n' "$0: all firewall lockdown atomicity tests passed"
