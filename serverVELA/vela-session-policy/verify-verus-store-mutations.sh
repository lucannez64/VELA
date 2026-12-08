#!/usr/bin/env bash
set -euo pipefail

# Mutation checks for the Verus session-executor proofs (`src/store.rs` and
# `src/store_verus_proofs.rs`). verify-verus-store.sh calls this script last.
#
# Each mutant is a copy of `src/` under a temp directory with one change; the
# checked-in sources are never modified. Two kinds:
#
#   code  A one-line change to `src/store.rs` (a plan or limiter classifier).
#         The function's `ensures`, which pins it to its spec mirror, must fail.
#   spec  The same change made to the spec mirror in `store_verus_proofs.rs`
#         (what a code change that keeps its `ensures` amounts to). The named
#         honesty theorem must fail.
#
# A mutant counts as rejected only when Verus reaches its verification results
# with at least one error in the named function; a mutant that does not even
# type-check fails this script.
#
# Usage: verify-verus-store-mutations.sh [mutant-name]   (default: all)
# VELA_MUTANT_JOBS (default 4) mutants run at once.

proof_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$proof_root"

command -v verus >/dev/null || { echo "verus is missing" >&2; exit 1; }

mut=$(mktemp -d "${TMPDIR:-/tmp}/vela-verus-store-mut.XXXXXX")
# A fresh directory per run: CI runners and local runs share the build box.
trap 'rm -rf "$mut"' EXIT

python3 - "${1:-all}" "$proof_root/src" "$mut" "${VELA_MUTANT_JOBS:-4}" <<'PY'
import concurrent.futures as cf, pathlib, re, shutil, subprocess, sys

want, src, mut, jobs = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), int(sys.argv[4])
STORE, PROOFS = 'store.rs', 'store_verus_proofs.rs'
CODE, SPEC = 'store', 'store::verus_proofs'

# name -> (file, module, [functions that must fail], [(fn-or-None, old, new)])
# With a function name, `old` must occur exactly once inside that function's
# body (from its `fn name(` to the next top-level `fn`); otherwise in the file.
M = {}
def code(name, fn, old, new, expect=None):
    M[name] = (STORE, CODE, [expect or fn], [(fn, old, new)])
def spec(name, fn, old, new, *expect):
    M[name] = (PROOFS, SPEC, list(expect), [(fn, old, new)])

# Family A: revocation, deletion
spec('classify-logout-error', 'classify_logout_s',
     'StoreOutcome::Applied => LogoutObservation::Applied',
     'StoreOutcome::Applied => LogoutObservation::StorageFailed', 'logout_is_honest')
spec('classify-record-error', 'classify_record_s',
     'WriteOutcome::Applied(_) => RecordObservation::Updated',
     'WriteOutcome::Applied(_) => RecordObservation::Failed', 'revoke_record_is_honest')
spec('classify-delete-failed', 'classify_table_delete_s',
     'WriteOutcome::Failed => TableDeleteObservation::Failed',
     'WriteOutcome::Failed => TableDeleteObservation::Deleted', 'delete_table_is_honest')
spec('classify-users-absent', 'classify_users_delete_s',
     'UsersDeleteObservation::Absent', 'UsersDeleteObservation::Deleted', 'delete_users_is_honest')
spec('classify-target-owner', 'classify_target_s',
     'Some(owner) => owner@ == caller', 'Some(owner) => true', 'revoke_observe_is_honest')
spec('classify-commit-error', 'classify_commit_s',
     'WriteOutcome::Failed => CommitObservation::Failed',
     'WriteOutcome::Failed => CommitObservation::Committed', 'commit_is_honest')
code('plan-table-swap', 'plan_delete_table',
     'DeletionTable::WebSessions => SqlStmt::DeleteWebSessionsByUser { user }',
     'DeletionTable::WebSessions => SqlStmt::DeleteShareInboxByUser { user }')
code('plan-users-swap', 'plan_delete_users',
     'SqlStmt::DeleteUserById { user }', 'SqlStmt::DeleteDevicesByUser { user }')
code('plan-logout-ttl', 'plan_logout', 'ttl: TOKEN_MAX_LIFETIME_SECS', 'ttl: 901')
code('plan-sentinel-ttl', 'plan_lockout_device', 'ttl: TOKEN_MAX_LIFETIME_SECS', 'ttl: 901')

# Login
spec('classify-login-challenge-failed', 'classify_login_challenge_s',
     'TakeOutcome::Failed => ChallengeObservation::StorageFailed',
     'TakeOutcome::Failed => ChallengeObservation::Observed(ChallengeConsumption::Accepted)',
     'login_challenge_storage_failed')
spec('classify-login-device-failed', 'classify_login_device_s',
     'DeviceReadOutcome::Failed => DeviceObservation::QueryFailed',
     'DeviceReadOutcome::Failed => DeviceObservation::Present', 'login_device_is_honest')
spec('classify-failure-counter-error', 'classify_failure_counter_s',
     'o[0] == StoreOutcome::Applied', 'o[0] == StoreOutcome::Failed',
     'login_failure_counter_reports_its_run')
spec('classify-reset-error', 'classify_backoff_reset_s',
     'StoreOutcome::Failed => BackoffResetObservation::StorageFailed',
     'StoreOutcome::Failed => BackoffResetObservation::Reset', 'login_reset_is_honest')
spec('classify-track-error', 'classify_track_jti_s',
     'StoreOutcome::Failed => TokenTrackObservation::Failed',
     'StoreOutcome::Failed => TokenTrackObservation::Tracked', 'login_track_is_honest')
code('plan-counter-limit', 'plan_failure_counter', 'limit: VERIFY_FAIL_LIMIT', 'limit: 4')
code('plan-jti-ttl', 'plan_track_jti', 'ttl: JTI_SET_TTL_SECS', 'ttl: 1')

# Registration and challenge
spec('classify-store-nonce-failed', 'classify_store_nonce_s',
     'NxOutcome::Failed => StoreObservation::Failed',
     'NxOutcome::Failed => StoreObservation::Inserted', 'challenge_nonce_is_honest')
code('plan-store-nonce-ttl', 'plan_store_nonce', 'ttl: CHALLENGE_TTL_SECS', 'ttl: 61')
spec('classify-insert-error', 'classify_insert_s',
     'WriteOutcome::Failed => InsertObservation::Failed',
     'WriteOutcome::Failed => InsertObservation::Inserted', 'insert_account_is_honest')
spec('classify-budget-failed', 'classify_account_count_s',
     'CountOutcome::Failed => BudgetObservation::QueryFailed',
     'CountOutcome::Failed => BudgetObservation::Counted { count: 0 }', 'account_count_is_honest')
code('plan-registration-limit', 'plan_registration_rate_limit',
     'limit: REGISTER_RATE_LIMIT', 'limit: 6')
code('plan-insert-account-swap', 'plan_insert_account',
     'share_ek,\n        share_ek_since,',
     'share_ek: share_ek_since,\n        share_ek_since: share_ek,')

# Web sessions
spec('classify-start-insert-error', 'classify_start_insert_s',
     'WriteOutcome::Failed => StartInsertObservation::Failed',
     'WriteOutcome::Failed => StartInsertObservation::Inserted', 'insert_pending_is_honest')
code('plan-insert-pending-swap', 'plan_insert_pending',
     'approver,\n        poll_secret_hash,',
     'approver: poll_secret_hash,\n        poll_secret_hash: approver,')
spec('classify-grant-conflict', 'classify_grant_update_s',
     'GrantUpdateObservation::Conflict', 'GrantUpdateObservation::Updated', 'grant_update_is_honest')
spec('classify-grant-error', 'classify_grant_update_s',
     'WriteOutcome::Failed => GrantUpdateObservation::Failed',
     'WriteOutcome::Failed => GrantUpdateObservation::Updated', 'grant_update_is_honest')
code('plan-grant-swap', 'plan_grant_update',
     'mode,\n        capsule,', 'mode: capsule,\n        capsule: mode,')
spec('classify-claim-error', 'classify_token_claim_s',
     'NxOutcome::Failed => TokenClaimObservation::StorageFailed',
     'NxOutcome::Failed => TokenClaimObservation::Claimed', 'token_claim_is_honest')
code('plan-claim-ttl', 'plan_token_claim', 'ttl: WEB_SESSION_MAX_TTL_SECS', 'ttl: 86401')
spec('classify-issue-track', 'classify_token_issue_s',
     ' && tracked_outcome == StoreOutcome::Applied', '', 'token_issue_is_honest')
spec('classify-release-error', 'classify_token_release_s',
     'StoreOutcome::Failed => TokenReleaseObservation::StorageFailed',
     'StoreOutcome::Failed => TokenReleaseObservation::Released', 'token_release_is_honest')
code('plan-release-read', 'plan_token_release', 'StoreStmt::Delete {', 'StoreStmt::Exists {')
spec('classify-lockout-session-error', 'classify_lockout_session_s',
     'StoreOutcome::Failed => DeleteSentinelObservation::StorageFailed',
     'StoreOutcome::Failed => DeleteSentinelObservation::Applied', 'lockout_session_is_honest')
code('plan-revoke-session-key', 'plan_revoke_session',
     'SqlStmt::RevokeSessionById { session }',
     'SqlStmt::RevokeSessionById { session: String::new() }')
spec('classify-revoke-session-error', 'classify_revoke_session_s',
     'WriteOutcome::Failed => DeleteRecordObservation::Failed',
     'WriteOutcome::Failed => DeleteRecordObservation::Updated', 'revoke_session_is_honest')

# Reads, cleanup, limiters
code('plan-load-session-key', 'plan_load_session',
     'SqlStmt::SelectWebSessionById { session }',
     'SqlStmt::SelectWebSessionById { session: String::new() }')
code('plan-sessions-list-user', 'plan_sessions_list',
     'SqlStmt::SelectGrantedSessionsByUser { user }',
     'SqlStmt::SelectGrantedSessionsByUser { user: String::new() }')
code('plan-capsule-clear-key', 'plan_capsule_clear',
     'SqlStmt::ClearSessionCapsule { session }',
     'SqlStmt::ClearSessionCapsule { session: String::new() }')
code('plan-session-keys-user', 'plan_session_keys',
     'SqlStmt::SelectSessionKeys { session, user }',
     'SqlStmt::SelectSessionKeys { session, user: String::new() }')
code('plan-cleanup-expired-swap', 'plan_cleanup_expired',
     'SqlStmt::DeleteExpiredWebSessions { now, now_secs }', 'SqlStmt::DeleteRevokedWebSessions')
spec('classify-cleanup-error', 'cleaned_rows_s',
     'WriteOutcome::Failed => 0', 'WriteOutcome::Failed => 1', 'cleanup_revoked_fault')
# The five limiters share one spec classifier, so each limiter's own mutant is
# a code mutant, and `classify-limit-error` breaks the shared spec.
for lim in ('start_limit', 'login_limits', 'token_limits', 'poll_limit', 'keys_limit'):
    code(f"classify-{lim.replace('_', '-')}-error", f'classify_{lim}',
         'LimitObservation::Allowed', 'LimitObservation::Denied')
spec('classify-limit-error', 'classify_limit_s',
     'LimitObservation::Allowed\n', 'LimitObservation::Denied\n',
     'start_limit_is_honest', 'login_limits_is_honest', 'token_limits_is_honest',
     'poll_limit_is_honest', 'keys_limit_is_honest')
spec('classify-capsule-clear-error', 'classify_capsule_clear_s',
     'WriteOutcome::Failed => CapsuleClearObservation::StorageFailed',
     'WriteOutcome::Failed => CapsuleClearObservation::Cleared', 'capsule_clear_is_honest')
spec('classify-session-keys-error', 'classify_session_keys_s',
     'ReadOutcome::Failed => SessionKeysLookup::QueryFailed',
     'ReadOutcome::Failed => SessionKeysLookup::Absent', 'session_keys_is_honest')
code('plan-login-limit-budget', 'plan_login_limits', 'limit: 10,', 'limit: 11,')
code('plan-start-limit-budget', 'plan_start_limit', 'limit: 30,', 'limit: 31,')
code('plan-token-limit-budget', 'plan_token_limits', 'limit: 10,', 'limit: 11,')
code('plan-poll-limit-budget', 'plan_poll_limit', 'limit: 120,', 'limit: 121,')
code('plan-keys-limit-budget', 'plan_keys_limit', 'limit: 60,', 'limit: 61,')
# O4: the poll limiter keyed under the start namespace breaks the key-format
# link between the plans and the key builders.
spec('plan-share-token-prefix', 'plan_poll_limit_s',
     'key1("rl:websession:poll:ip:"@, ip)', 'key1("rl:websession:start:ip:"@, ip)', 'plan_key_eq')

names = list(M) if want == 'all' else [want]
if want != 'all' and want not in M:
    sys.exit(f'unknown mutant {want}; known: {" ".join(M)}')

FN = re.compile(r'^\s*(?:pub(?:\([^)]*\))?\s+)?(?:open\s+|closed\s+)?(?:spec\s+|proof\s+)?fn\s+(\w+)', re.M)

def body_span(text, fn):
    starts = [(m.start(), m.group(1)) for m in FN.finditer(text)]
    for i, (pos, name) in enumerate(starts):
        if name == fn:
            end = starts[i + 1][0] if i + 1 < len(starts) else len(text)
            return pos, end
    raise SystemExit(f'no function {fn}')

def mutate(name):
    file, module, expect, edits = M[name]
    d = mut / name
    shutil.copytree(src, d / 'src')
    path = d / 'src' / file
    text = path.read_text()
    for fn, old, new in edits:
        start, end = body_span(text, fn) if fn else (0, len(text))
        body = text[start:end]
        if body.count(old) != 1:
            return f'mutant {name}: expected one {old!r} in {fn or file}, found {body.count(old)}'
        text = text[:start] + body.replace(old, new) + text[end:]
    path.write_text(text)
    for target in expect:
        r = subprocess.run(
            ['verus', '--crate-type=lib', str(d / 'src' / 'lib.rs'),
             '--verify-only-module', module, '--verify-function', target],
            capture_output=True, text=True)
        out = r.stdout + r.stderr
        res = re.search(r'verification results:: (\d+) verified, (\d+) errors', out)
        if r.returncode == 0:
            return f'mutant {name}: {target} VERIFIED (the proof does not depend on it)'
        if not res or res.group(2) == '0':
            tail = '\n'.join(out.splitlines()[-20:])
            return f'mutant {name}: verus exited {r.returncode} before verifying {target}:\n{tail}'
    return None

with cf.ThreadPoolExecutor(jobs) as pool:
    results = dict(zip(names, pool.map(mutate, names)))
failures = 0
for name in names:
    if results[name]:
        print(results[name], file=sys.stderr)
        failures += 1
    else:
        print(f'mutant {name}: rejected at {" ".join(M[name][2])}')
if failures:
    sys.exit(f'{failures} mutation check(s) failed')
print(f'store executor mutations: all {len(names)} mutants rejected at their theorems')
PY
