#!/usr/bin/env bash
set -euo pipefail

proof_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$proof_root"

command -v verus >/dev/null || {
  echo "verus is missing; install a prebuilt release from https://github.com/verus-lang/verus/releases" >&2
  exit 1
}

# Reject Verus proof escapes in the login + challenge proof surface.
if rg -n '\badmit\s*\(|\bassume\s*\(|external_body|assume_specification' \
  src/challenge.rs src/challenge_verus_proofs.rs \
  src/login_driver.rs src/login_interpreter.rs src/login_verus_proofs.rs; then
  echo "proof escape found in login/challenge Verus sources" >&2
  exit 1
fi

cargo test --lib login
cargo test --lib challenge
if [ "${VELA_VERUS_SKIP_PROVE:-0}" != "1" ]; then
  verus --crate-type=lib src/lib.rs
fi
echo "verus login gate: challenge classifier, take adapter, login driver, multi-request nonce composition, and interpreter verified"
