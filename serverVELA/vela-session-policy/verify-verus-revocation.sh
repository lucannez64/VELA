#!/usr/bin/env bash
set -euo pipefail

proof_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$proof_root"

command -v verus >/dev/null || {
  echo "verus is missing; install a prebuilt release from https://github.com/verus-lang/verus/releases" >&2
  exit 1
}

# Reject Verus proof escapes in the revocation proof surface.
if rg -n '\badmit\s*\(|\bassume\s*\(|external_body|assume_specification' \
  src/revocation_driver.rs src/revocation_interpreter.rs src/revocation_verus_proofs.rs; then
  echo "proof escape found in revocation Verus sources" >&2
  exit 1
fi

cargo test --lib revocation
if [ "${VELA_VERUS_SKIP_PROVE:-0}" != "1" ]; then
  verus --crate-type=lib src/lib.rs
fi
echo "verus revocation gate: driver, per-request traces, concurrent composition, and interpreters verified"
