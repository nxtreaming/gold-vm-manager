# REVIEW_PLAN_005 v3: Delta Spot-Check

- **Plan**: `docs/plans/PLAN_005_qa_e2e_remediation_v1715.md` v3 (commit `fbf3964`)
- **Scope**: Only the items raised in `REVIEW_PLAN_005_v2_qa_e2e_remediation_v1715.md` (N-H1, N-H2, N-M1..N-M4, N-L1..N-L9). I re-checked them against the source tree and against the public protocol-1 surface of the extension-side counterpart contract (v3). Read-only; nothing else was edited.

## Verdict: **PASS**

There are no Blocking, High or Medium findings left. The four Low notes below are things to settle during implementation (Step 3) and code review (Step 4). They do not require another plan revision.

---

## 1. Closure of v2 Findings

| ID | Status | Evidence in v3 |
|---|---|---|
| N-H1 probe failure vs. not installed | ✅ Closed | §2.1.1: `addon_not_installed` means only `not ep.is_file()`. §2.1.2: fresh `force=True` probe with a 12 s timeout, longer than the extension's 10 s lock wait. If the entry exists and the probe fails, unbind and orphan release fail closed (`502 addon_status_unavailable` / `504` / `500`, alias kept). bind refuses. delete only warns. §3.3 matrix and T-005-1(b) match. |
| N-H2 delete `--force` | ✅ Closed | §3.3: delete always calls `--reason delete --force` when the capability is present. The macOS async case is written down (release happens when deletion is scheduled; the user can re-bind if erase fails; pending work is moved aside, never deleted). Confirmation copy updated. T-005-1(e). |
| N-M1 `still_occupies_slot: true` | ✅ Closed | §2.1.3 / §3.3: unbind and delete remove the alias and return `slot_still_occupied`. The UI never says "released". release-orphan returns the flag plus a warning. T-005-1(f). |
| N-M2 mandatory fields | ✅ Closed and symmetric | §2.1.3: the counterpart MUST send all 7 fields on every success, including `not_registered` and `already_disabled`. Extra fields are ignored and never forwarded. The counterpart v3 says the same: 7 required fields on every success, and `removed` is reserved and not produced. |
| N-M3 delete vs. in-flight guard | ✅ Closed | §3.1: `threading.Condition(self.lock)` with `notify_all()` in `finally`. §3.3: bounded wait of ≤ 20 s, then `alias_cleanup_deferred`. Never raises after erase. A concurrent bind fails and rolls back. |
| N-M4 release-orphan details | ✅ Closed | §2.1.5: capability gate (`409 legacy_extension_manual_slot_release`), probe fail-closed, case-preserving alias, casefold check against the local alias map, `orphan:` guard key, two-step force confirmation, `slot_still_occupied`. |
| N-L1 `_report_progress` | ✅ Closed | §2.2.1 now cites `debian_builder.py:563-599`. |
| N-L2 version checklist | ✅ Closed (line-number nit, see S-2) | Adds `debian_artifacts.py:32`, `windows/installer.iss:7`, `GoldVMManager.csproj:11`, and `CFBundleVersion` `'29'`→`'30'`. |
| N-L3 `golden_operation` location | ✅ Closed | Top level, next to `golden_build`. The UI reads `data.golden_operation`. |
| N-L4 test file | ✅ Closed | `tests/test_bootstrap.py` marked as a **new file**. |
| N-L5 bind with failed probe | ✅ Closed | bind refuses on probe failure, so `known_guests` is always valid before the rollback precondition is evaluated. |
| N-L6 wording | ✅ Closed | "其他版本的 Gold VM". |
| N-L7 neutral symlink message | ✅ Closed | "路径包含符号链接（主目录、状态目录或工具路径）". |
| N-L8 stderr / Swift fd | ✅ Closed | Raw stderr is never logged or returned. No manual raw-fd double close; only `FileHandle` APIs. |
| N-L9 `config_vms` fail-visible | ✅ Closed | Computed once per `state()`. If `_load_config()` raises `AppError`, no legacy cards are hidden. |

## 2. Cross-Repo Contract Symmetry (public protocol-1 surface)

| Element | Result |
|---|---|
| Capability token `guest_release_v1` in `status.capabilities` | ✅ Symmetric |
| Argv, `--reason ∈ {unbind, delete, bind_rollback, orphan}`, optional `--force`, `--json` | ✅ Symmetric |
| `rc=1` + JSON for every policy or lock error. With the capability present, the bridge treats **any** non-zero exit as a hard failure, so the extension's remaining argparse `rc=2` cases are still fail-closed. | ✅ Symmetric |
| 7 mandatory success fields on every action; extra fields ignored | ✅ Symmetric |
| `action` enum (`removed` reserved) | ✅ Symmetric. The bridge allowlist accepting `removed` is harmless. |
| Error-code → HTTP mapping (409 / 504 / 502; never 500 for policy) | ✅ Consistent with the counterpart's error enum |
| `delete --force` frees the slot; `still_occupies_slot` is recomputed by the counterpart rather than hardcoded | ✅ Symmetric. The bridge already handles `true` as a warning. |
| Unbind force copy: "未收卷结果仍保留在宿主机，之后仍可收卷" | ✅ Matches the counterpart's keep-the-record behaviour (fixes the wording mismatch the counterpart review raised) |

## 3. Residual Low Notes (settle in Steps 3–4; no re-review needed)

| ID | Note |
|---|---|
| S-1 | **README `--effort` claim: direction conflicts between the two reviews.** §2.7 says to *remove* the `--effort` and `opus` default claims in `README.md` / `README.en.md` L62. The extension-side review verified the `--effort` claim as **accurate** and flagged only the default-model claim and the auto-installed base version. Under the project's evidence rule, check the claims in Step 5 against the shipped extension build: keep `--model` / `--effort` if verified, fix the default-model wording, and change the auto-installed base version to `v1.7.15` **only after** the downstream installer actually pins the published `v1.7.15` hash (release-ordering rule in §4). |
| S-2 | Line reference: `CFBundleShortVersionString` is at `install_app.py:99`, not 95-96. `CFBundleVersion` is at L96. |
| S-3 | After the bounded wait, the delete-time cleanup should put `vm_key` into `_alias_ops` (removing it in `finally`) for the duration of its own `guest-release` + alias removal, so it is mutually exclusive by construction. The manager-level checks (Debian registry entry gone; macOS deletion job makes `build_busy` true) already close the window today. This is defense in depth. |
| S-4 | `_get_entry_status` currently hardcodes `timeout=5` and swallows every error (`addon_bridge.py:936-944`). Implement the 12 s fresh probe as a separate, non-swallowing helper (for example `_probe_entry_status_strict()`), so the UI's cached `status()` polling keeps its fast, error-tolerant behaviour. |

## 4. Commercial Isolation

v3 and this report use only open-source identifiers and the public protocol-1 surface. No private repository names, private paths or internal workflow names were found.
