#!/usr/bin/env bash
set -euo pipefail

proof_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$proof_root"

command -v verus >/dev/null || {
  echo "verus is missing; install a prebuilt release from https://github.com/verus-lang/verus/releases" >&2
  exit 1
}

# Reject Verus proof escapes in the websession proof surface.
if rg -n '\badmit\s*\(|\bassume\s*\(|external_body|assume_specification' \
  src/websession_driver.rs src/websession_interpreter.rs src/websession_verus_proofs.rs; then
  echo "proof escape found in websession Verus sources" >&2
  exit 1
fi

cargo test --lib websession
verus --crate-type=lib src/lib.rs
echo "verus websession gate: start/grant/token/delete drivers, interpreters, and concurrent revocation composition verified"
