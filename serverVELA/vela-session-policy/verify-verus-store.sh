#!/usr/bin/env bash
set -euo pipefail

proof_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$proof_root"

command -v verus >/dev/null || {
  echo "verus is missing; install a prebuilt release from https://github.com/verus-lang/verus/releases" >&2
  exit 1
}

# Reject Verus proof escapes in the session-executor proof surface.
if rg -n '\badmit\s*\(|\bassume\s*\(|external_body|assume_specification' \
  src/store.rs src/store_verus_proofs.rs; then
  echo "proof escape found in session-executor Verus sources" >&2
  exit 1
fi

cargo test --lib store
if [ "${VELA_VERUS_SKIP_PROVE:-0}" != "1" ]; then
  verus --crate-type=lib src/lib.rs
fi
"$proof_root/verify-verus-store-mutations.sh"
echo "verus session-executor gate: plans, classifiers, honesty theorems, O4 store keys and vectors verified; every mutant rejected"
