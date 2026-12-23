#!/usr/bin/env bash
set -euo pipefail
cd "${1:-$(dirname "$0")/..}"

allowed='^crates/(core/src/(inject|scrub)\.rs|secrets/src/|oauth/src/vault\.rs|oauth/src/token_exchange\.rs|ssh/src/key\.rs|aws/src/(resign|eks)\.rs|cli/src/(eks|op/item)\.rs|mitm/src/handover\.rs|aws/src/sso/(api|stored|notify)\.rs)'
crate_tests='^crates/[^/]+/tests/'

matches=$(grep -rnE --include='*.rs' '\bexpose_secret(_mut)?\b' crates || [[ $? == 1 ]])
violations=$(printf '%s\n' "$matches" | grep -Ev "$allowed" | grep -Ev "$crate_tests" | grep -v '^$' || [[ $? == 1 ]])

if [[ -n "$violations" ]]; then
  echo "expose_secret() is only allowed in the injection and secret-store modules:" >&2
  echo "$violations" >&2
  exit 1
fi
echo "OK: expose_secret confined to allowed modules"
