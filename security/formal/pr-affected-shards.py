#!/usr/bin/env python3
"""Compute which security.yml jobs and refinement shards a PR actually touches.

On push to main, workflow_dispatch, or when shared proof infrastructure changes,
sets `run_all=true` so every job and shard runs in full. On pull requests,
narrows `refinement`, `verus-revocation`, `formal-conformance`, `regression`,
`formal-rekey`, and `sharing-boundaries` to the paths touched by the PR diff.
"""

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SECURITY = ROOT / ".github/workflows/security.yml"

PROOF_INFRA_PREFIXES = (
    "security/assurance/install-hax.sh",
    "security/assurance/opam-lock/",
    "security/assurance/bounded.sh",
    "security/assurance/fstar-cache/",
    "security/assurance/proof-image/",
    "security/assurance/check-proof-boundary.py",
    "security/formal/check-driver-proof-sources.py",
    "security/formal/check-sync-chunk-proof.py",
    "security/formal/lock-closure.py",
)


def parse_refinement_matrix():
    lines = SECURITY.read_text().splitlines()
    job_line = next(i for i, l in enumerate(lines) if l.rstrip() == "  refinement:")
    inc_line = next(i for i in range(job_line, len(lines)) if lines[i].strip() == "include:")
    entries = []
    for line in lines[inc_line + 1:]:
        s = line.strip()
        if s.startswith("- {"):
            body = s[s.index("{") + 1:s.rindex("}")]
            fields = {}
            for part in body.split(","):
                k, _, v = part.partition(":")
                fields[k.strip()] = v.strip().strip("'\"")
            entries.append(fields)
        elif s and not s.startswith("#"):
            break
    return entries


def matches_any(path, prefixes):
    for p in prefixes:
        p_clean = p.rstrip("/")
        if path == p_clean or path.startswith(p_clean + "/"):
            return True
    return False


def changed_files_from_git(base_sha, head_sha):
    out = subprocess.check_output(
        ["git", "diff", "--name-only", f"{base_sha}...{head_sha}"],
        cwd=ROOT,
        text=True,
    )
    return [line.strip() for line in out.splitlines() if line.strip()]


def compute(event_name, files):
    entries = parse_refinement_matrix()
    all_names = [e["name"] for e in entries]

    if event_name != "pull_request":
        return {
            "run_all": "true",
            "refinement_shards": json.dumps(all_names),
            "verus_session": "true",
            "conformance": "true",
            "regression": "true",
            "formal_rekey": "true",
            "sharing_boundaries": "true",
        }

    if any(matches_any(f, PROOF_INFRA_PREFIXES) for f in files):
        return {
            "run_all": "true",
            "refinement_shards": json.dumps(all_names),
            "verus_session": "true",
            "conformance": "true",
            "regression": "true",
            "formal_rekey": "true",
            "sharing_boundaries": "true",
        }

    touched_shards = []
    for entry in entries:
        crate_dir = entry["dir"]
        root = crate_dir.split("/")[0]
        deps = entry.get("deps", "").split()
        covers = [crate_dir, *deps]
        if (ROOT / root / "Cargo.toml").exists():
            covers.append(f"{root}/Cargo.toml")
        if (ROOT / root / "Cargo.lock").exists():
            covers.append(f"{root}/Cargo.lock")
        if any(matches_any(f, covers) for f in files):
            touched_shards.append(entry["name"])

    workflow_touched = any(f == ".github/workflows/security.yml" for f in files)
    verus_session = workflow_touched or any(
        matches_any(f, ("serverVELA/vela-session-policy", "serverVELA/Cargo.toml", "serverVELA/Cargo.lock"))
        for f in files
    )
    conformance = workflow_touched or any(
        matches_any(f, ("serverVELA", "libVELA")) for f in files
    )
    regression = workflow_touched or any(
        matches_any(f, ("serverVELA", "libVELA", "security/exploits")) for f in files
    )
    formal_rekey = any(
        matches_any(f, ("security/formal", "serverVELA", "libVELA")) for f in files
    )
    sharing_boundaries = any(
        matches_any(f, ("desktopVELA", "libVELA", "serverVELA", "security/formal")) for f in files
    )

    return {
        "run_all": "false",
        "refinement_shards": json.dumps(touched_shards),
        "verus_session": "true" if verus_session else "false",
        "conformance": "true" if conformance else "false",
        "regression": "true" if regression else "false",
        "formal_rekey": "true" if formal_rekey else "false",
        "sharing_boundaries": "true" if sharing_boundaries else "false",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--event", required=True)
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--files", nargs="*", default=None)
    args = parser.parse_args()

    if args.files is not None:
        files = args.files
    elif args.event == "pull_request" and args.base:
        files = changed_files_from_git(args.base, args.head)
    else:
        files = []

    result = compute(args.event, files)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    for k, v in result.items():
        print(f"{k}={v}")
        if gh_out:
            with open(gh_out, "a", encoding="utf-8") as fh:
                fh.write(f"{k}={v}\n")


if __name__ == "__main__":
    main()
