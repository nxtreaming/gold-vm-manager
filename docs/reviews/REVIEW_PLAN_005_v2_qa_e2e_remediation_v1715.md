# REVIEW_PLAN_005 v2: v1.7.15 QA E2E Remediation — Re-Review

- **Plan under review**: `docs/plans/PLAN_005_qa_e2e_remediation_v1715.md` v2 (commit `c22dd65`, branch `fix/plan-005-qa-remediation`)
- **Previous review**: `docs/reviews/REVIEW_PLAN_005_qa_e2e_remediation_v1715.md` (v1: 2 Blocking / 3 High / 7 Medium / 9 Low)
- **Mode**: Read-only re-review. I checked every v1 item against the v2 text and the source tree. I also compared the protocol-1 `guest-release` contract with the extension-side counterpart contract, which is reviewed separately; only generic protocol terms are used here. No source file or plan was edited.

---

## Verdict: **NEEDS_REVISION (minor; no Blocking left)**

v2 resolves **all 2 Blocking, all 3 High and all 7 Medium** v1 findings in substance, and fixes every cited endpoint and symbol. What is left are **cross-repo contract gaps**, plus one fail-open ambiguity that v2 itself introduced.

The coordinator asked for 100% contract symmetry, and these gaps mean the contract is not yet fully symmetric. Each fix is a one- or two-sentence change. **A v3 that closes N-H1, N-H2 and N-M1..N-M4 can be accepted with a spot-check only; it does not need another full review.** The Low items can be closed during implementation.

| Severity | v1 remaining | New in v2 |
|---|---|---|
| Blocking | 0 | 0 |
| High | 0 | 2 |
| Medium | 0 | 4 |
| Low | 0 (L-5 partly, see N-L2) | 9 |

---

## 1. Status of v1 Findings

| v1 ID | Status | Evidence in v2 |
|---|---|---|
| B-1 L-6b placement | ✅ Closed | §2.7: filter only in `state()` L982. `bases()` and `registered_bases()` unchanged. The skip predicate uses `lexists`, inventory, config, children, operations, errors and `build_busy`. T-005-8 covers `_vm('gold')`, `_load_config`, and the Debian `name='gold'` reservation. |
| B-2 ABA race | ✅ Closed (see N-M3 for the delete edge case) | §3.1 per-`vm_key` `_alias_ops` guard returning `409 alias_operation_in_progress`. CAS kept as a second check. Lock held only for set operations. T-005-1(a) uses an `Event` to force the interleaving. |
| H-A legacy fail-open | ✅ Closed (see N-H1 for the probe-failure gap) | §2.1.2: `guest_release_v1` capability gate. If the capability is present, any non-zero exit is a hard failure. `rc=2` is never treated as "legacy". |
| H-B.1 bind rollback | ✅ Closed (see N-L5) | §3.2: wraps every step after live prepare and calls `--reason bind_rollback` (timeout 15 s) when the VM did not own an alias before. |
| H-B.2 orphaned slots | ✅ Closed (see N-M4) | §2.1.4 `orphaned_guests` in details, plus §2.1.5 `POST /api/addon/release-orphan` with a recheck under the lock and its own guard key. |
| H-C delete/unbind errors | ✅ Closed (see N-H2) | §3.3: delete catches `(AddonError, OSError)`, always removes the alias, uses ≤ 15 s, returns `addon_warning_code`, runs outside manager and debian locks. Unbind error matrix defined. |
| M-A endpoint/op | ✅ Closed | `POST /api/addon/unbind-alias`, payload subset rule, `type(force) is bool`, two-step UI confirmation. |
| M-B timeout precedence/CLI | ✅ Closed (see N-L1) | Single precedence rule. Builder gets `--build-timeout` with re-validation. TCG-dev handled. |
| M-C NativeApp/bootstrap | ✅ Closed (see N-L6, N-L8) | `GVM_BOOTSTRAP_ERROR=<code>` mapped to fixed templates. Version accepted only if it matches the strict regex. Concurrent drain with discard. Bidi and control characters stripped. Plain-text output. |
| M-D result validation | ✅ Closed (see N-M2) | Strict `ok is True`, protocol, `guest` echo, `action` allowlist, typed and bounded ints. Fixed HTTP table. `details` rebuilt by the bridge. |
| M-E prepare 409 loop | ✅ Closed (see N-L3) | `golden_operation` exposed. 900 s timeout for both modes. Polls on `timeout` / `busy`. |
| M-F diagnostics checkbox | ✅ Closed | New `#diag-include-runtime-logs`, unchecked and never persisted. Sidebar and addon buttons open the dialog and reset the checkbox. |
| M-G symlink mechanism | ✅ Closed (see N-L7) | `SymlinkPathError(ValueError)`, bootstrap ancestor preflight, `realpath` shown only as guidance. |
| L-1..L-4, L-6..L-9 | ✅ Closed | argv corrected, `DebianController.action`, `app.js:1208`, normative wording, cache invalidation plus `_install_lock`, platform-neutral banner, pyflakes, `engine_ready` semantics documented. |
| L-5 version bump | ⚠ Partly closed | The list is incomplete. See N-L2. |

---

## 2. Cross-Repo Contract Symmetry (`guest-release` protocol 1)

| Contract element | Open-source PLAN_005 v2 | Extension-side counterpart v2 | Symmetric? |
|---|---|---|---|
| Capability token | `'guest_release_v1' in status.capabilities`. Regex `^[a-z0-9_-]{1,32}$` accepts it. | `status` returns `"capabilities": ["guest_release_v1"]` | ✅ |
| Argv | `guest-release --protocol 1 --guest <alias> --reason <r> [--force] --json` | Same | ✅ |
| `--reason` enum | `unbind, delete, bind_rollback, orphan` | Same, and required | ✅ |
| Exit codes | Capability present: any non-zero is a hard failure | All policy, lock and validation errors return `rc=1` plus JSON. `rc=2` only for top-level protocol or unknown-subcommand errors. | ✅ |
| `action` enum | `disabled, already_disabled, removed, not_registered` | Same | ✅ |
| Policy error codes → 409 | `guest_has_uncollected, guest_has_inflight, guest_lock_timeout, guest_alias_case_conflict, guest_still_occupied` (plus the bind-prepare codes `guest_limit_exceeded`, `duplicate_mailbox`) | Same set, plus `guest_release_failed`, which maps to 502 on our side | ✅ |
| Required success fields | Strictly checks `ok, protocol, guest, action, still_occupies_slot, occupied_count, max_enabled_guests` on **every** success | The schema lists them. Neither plan says they are **mandatory for every action, including `not_registered`**. | ⚠ N-M2 |
| Meaning of `still_occupies_slot: true` on `rc=0` | Type-checked only. No behaviour defined. | Returned on success for: unbind with in-flight work, `unbind --force` with in-flight work, and delete with a shared peer. "App must not claim release". | ❌ N-M1 |
| Delete with in-flight work | `--force` not specified for delete | `delete` without `--force` and with in-flight work → `guest_has_inflight` / `rc=1`, slot kept. `delete --force` frees it (pending bundles moved aside, never deleted). | ❌ N-H2 |
| `orphan` without `--force` and with in-flight work | Maps to `409 guest_still_occupied` | `guest_still_occupied` / `rc=1` | ✅ (UI confirmation for force still missing, see N-M4) |

---

## 3. New Findings

### High

#### N-H1 — A failed status probe looks the same as "not installed", which makes unbind fail-open
§2.1.2 defines only two cases: capability present, or capability absent **with a successful probe**. The third case, where the probe fails, is undefined. The code makes it dangerous:
- `_get_entry_status` swallows **every** exception and returns `(False, {})` (`addon_bridge.py:936-944`). A probe timeout, unsafe permissions, malformed JSON and a missing entry file all look the same.
- The probe timeout is **5 s** (`addon_bridge.py:938`). The counterpart's guest-state lock timeout is 10 s, so lock contention (for example, a concurrent collect) can easily make the probe time out.
- §3.3 maps `addon_not_installed` → "clean local alias + warning". A natural implementation would send `installed == False` down that path, removing the alias **without** releasing the slot. That brings back H-2.

**Required (v3 wording)**:
- `addon_not_installed` means only that the entry file is absent, i.e. `not ep.is_file()` at `addon_bridge.py:878`.
- If the entry file is present and the probe fails, times out or returns malformed output:
  - **unbind / release-orphan**: fail closed (`502 addon_status_unavailable` or `504`) and keep the alias
  - **delete**: remove the alias and return `addon_warning_code`
- Release decisions use a fresh probe (`force=True`) and must never rely on a cached negative result.
- Add these cases to T-005-1(b).

#### N-H2 — The delete path must pass `--force`, or deleted VMs with in-flight work leave permanently stuck slots
Under the counterpart contract, `--reason delete` **without** `--force` returns `guest_has_inflight` (`rc=1`) and keeps the slot while in-flight work exists. Once the VM is destroyed that work can never finish. §3.3 would then remove the local alias with only a warning, so every such deletion leaves a stuck slot that only `release-orphan --force` can clear.

**Required**: after `confirm_name` and `acknowledge_erase` are satisfied, the delete paths (`manager.py:547-548`, `1238-1239`) call `guest-release --reason delete --force`. The delete confirmation copy should mention that the extension moves pending work for this VM aside (never deletes it).

For macOS, `vm_deletion.start` queues an asynchronous worker, so a forced release happens before deletion is confirmed. Either run the release when the job completes, or state in the plan that if async deletion fails, the VM is left unbound and its pending work moved aside, and the user can re-bind. Add a delete-with-in-flight-work case to T-005-1(e).

### Medium

#### N-M1 — No defined handling for success with `still_occupies_slot: true`
Required behaviour for `rc=0` with `still_occupies_slot is True`:
- **unbind / unbind --force**: remove the local alias, since the VM is now unbound locally. Return `ok: true, unbound: true, warning_code: 'slot_still_occupied'`. The UI must **not** say the slot was released. It must say the slot frees up when in-flight work finishes, or can be released later from the orphan list.
- **delete** (shared-peer case): remove the alias and return `addon_warning_code: 'slot_still_occupied'`.
- **release-orphan**: return `ok: true, still_occupies_slot: true` and the matching message.

Add these to the unbind matrix in §3.3 and to T-005-1.

#### N-M2 — Required success fields must be written as mandatory in both plans
v2 rejects any success missing one of the seven fields with `502 guest_release_failed`. The counterpart must therefore guarantee **all seven fields for every `action`, including `not_registered` and `already_disabled`**. Otherwise an idempotent retry of a guest that was never registered would fail with 502. Write this in §2.1.3 as "the counterpart MUST include …" and confirm the same wording exists in the counterpart contract.

Extra fields (`enabled_count`, `uncollected_tasks`, `peer_protected`) are **ignored and never forwarded**. If `uncollected_tasks` is ever shown, it must be validated as a list of at most 16 items, each matching a strict id regex.

#### N-M3 — The delete path must not fail on the in-flight alias guard after the VM is destroyed
§3.3 says delete removes the alias "under `_alias_ops` guard". A bind for the same VM may still be running, because bind checks `debian.operations` / `manager.operations` only at entry (`manager.py:467-468`, `487-488`) and does not hold them during its subprocess calls. If delete then hits `409 alias_operation_in_progress`, the user sees an error after their VM has already been erased.

**Required**:
- the delete-time cleanup waits a bounded time (for example ≤ 20 s, using a `threading.Condition` on `self.lock`) for the guard to clear, then proceeds
- if it times out, it returns `res` plus `addon_warning_code: 'alias_cleanup_deferred'` and never raises
- the in-flight bind's failure path (`save_shares_fn` raises because the VM is gone) triggers the existing `bind_rollback`

Add one interleaving test.

#### N-M4 — `release-orphan` details: capability gate, force confirmation, warning handling
- When `guest_release_v1` is absent: return `409 legacy_extension_manual_slot_release` (no extension call).
- `force: true` requires the same two-step UI confirmation as unbind. The message must name the consequence: pending work for that guest is moved aside by the extension; host files are never deleted.
- Handle `still_occupies_slot` / `peer_protected` as in N-M1.
- Validate the `alias` exactly as received, **case-preserving**, so it matches the `occupied_guests` entry. Use casefold only for the "is bound locally" check.

### Low

| ID | Finding | Fix |
|---|---|---|
| N-L1 | §2.2.1 says to persist `timeout_seconds` "inside `_write_status(...)`". No such function exists. The builder status writer is `_report_progress` (`debian_builder.py:563-599`). | Add a `timeout_seconds` parameter to `_report_progress` and pass it on every call. |
| N-L2 | The version checklist misses `debian_artifacts.py:32` (`USER_AGENT = 'GoldVMManager/1.7.14'`), `windows/installer.iss:7` and `windows/GoldVMManager/GoldVMManager.csproj:11`. `CFBundleVersion` is a build number (`'29'`, `install_app.py:96`), not a semver. | Add the three files. Bump `CFBundleVersion` to `'30'`, not `'1.7.15'`. |
| N-L3 | Location of `golden_operation` is inconsistent: §2.2.2 says "inside the returned state dict", then "`state.engine` reports". `engine` is the raw `golden_status()` output (`debian_engine.py:909`). | Put it at the top level next to `golden_build`. |
| N-L4 | T-005-5 cites `tests/test_bootstrap.py`, which does not exist. | Mark it as a **new** file. |
| N-L5 | `bind_rollback` runs only when the VM "did NOT own an alias before". If the bind-time status probe failed, `known_guests` is empty (`addon_bridge.py:1665-1666`). The candidate alias may then equal a guest that already exists in the extension, and rollback would disable it. | If the bind-time probe fails, refuse the bind (`502 addon_status_unavailable`) instead of guessing an alias. |
| N-L6 | The `port_conflict_gvm` template says "旧版", but bootstrap triggers on "older **or mismatched**" (`bootstrap.py:80-81`), which includes a newer instance. | Use "其他版本的 Gold VM". |
| N-L7 | Mapping `SymlinkPathError` → `symlink_home_unsupported` in `_inventory_tart` can also fire for a symlinked tool path under `~/Applications` (`manager.py:68`). | Use a neutral message: "路径包含符号链接（主目录、状态目录或工具路径）". |
| N-L8 | (a) Capturing `_run_entry` stderr is no longer needed once capability negotiation is in place. If it is kept, it must never be logged or returned over HTTP. (b) In Swift, Foundation already closes the parent's copy of a `Pipe` write end after `run()`. Do not close raw descriptors again; use only `FileHandle` APIs. | Note both in §2.1.1 and §2.4. |
| N-L9 | The L-6b predicate uses `config_vms`. `_load_config()` can raise `AppError`. | Compute it once per `state()` call. If it raises, show all legacy cards (fail-visible) rather than hiding them. |

---

## 4. Required v3 Delta (spot-check scope)

1. §2.1.2 / §3.3: separate "entry absent" from "probe failed"; probe failures fail closed for unbind and orphan release (N-H1).
2. §3.3: delete always calls `--reason delete --force`; state macOS async semantics (N-H2).
3. §3.3 unbind/delete/orphan matrix: handle `still_occupies_slot: true` with `warning_code: slot_still_occupied` and no "released" wording (N-M1).
4. §2.1.3: the seven success fields are mandatory for every `action`; extra fields ignored (N-M2). Confirm the same wording in the extension-side contract.
5. §3.3: delete-time guard uses a bounded wait and never raises (N-M3).
6. §2.1.5: `release-orphan` capability gate, force confirmation, case-preserving alias (N-M4).
7. T-005-1: add probe-timeout fail-closed, delete-with-in-flight `--force`, `still_occupies_slot` warning, delete-during-bind interleaving, and orphan release on a legacy extension.

---

## 5. Commercial Isolation

v2 and this review contain only open-source identifiers and generic protocol-1 terms. Grep found no private repository names, private file paths or internal workflow names. The extension-side contract is referenced only by its public protocol surface (capability token, argv, exit codes, action and error enums).
