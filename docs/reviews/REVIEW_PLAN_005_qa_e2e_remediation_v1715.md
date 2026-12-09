# REVIEW_PLAN_005: v1.7.15 QA E2E Remediation — Independent Plan & Security Review

- **Plan under review**: `docs/plans/PLAN_005_qa_e2e_remediation_v1715.md` (commit `f57633e`, branch `fix/plan-005-qa-remediation`)
- **Review mode**: Read-only, adversarial. Every claim was checked against the source tree at `f57633e`. No source file or the plan was changed.
- **Scope**: `addon_bridge.py`, `manager.py`, `debian_engine.py`, `debian_builder.py`, `debian_artifacts.py`, `diagnostics.py`, `managed_registry.py`, `debian_registry.py`, `bootstrap.py`, `NativeApp.swift`, `static/addon-bridge.js`, `static/debian.js`, `static/app.js`, `static/github-star.js`, `static/diagnostics.js`, `static/index.html`, plus the existing tests these files are tied to.

---

## Verdict: **NEEDS_REVISION**

The defect analysis is mostly accurate and the security direction is right: subprocesses run outside the lock, symlink handling stays fail-closed, the timeout value must be an `int` and `bool` is rejected, and Windows keys stay out of macOS diagnostics. Implementation should still wait. The plan has **2 Blocking** and **3 High** findings. Two of them would bring back the H-2 slot leak this plan is meant to fix (an ABA race, and leak paths the plan does not cover). One would cause a wide functional regression (L-6b filter placement). One is a fail-open legacy fallback. One leaves deletion failures uncontained. Several cited endpoints and symbols are also wrong.

| Severity | Count |
|---|---|
| Blocking | 2 |
| High | 3 |
| Medium | 7 |
| Low | 9 |

---

## 1. Verified-Accurate Claims (no action needed)

| Plan claim | Evidence |
|---|---|
| `create_vm` refers to an undefined `act` (M-4) | `debian_engine.py:1263`, inside `create_vm` (L1243). `act` is defined only in `action()` (L1557). It is the only stray use. |
| `DEFAULT/MIN/MAX_BUILD_TIMEOUT_SECONDS = 1800/300/7200` | `debian_builder.py:51-53`. The env clamp is in `_build_timeout_seconds()` L372-380. |
| `build_golden_template(..., build_timeout_seconds=...)` already overrides the env default | `debian_builder.py:1581-1582` (QEMU path) and L2010-2014 (VZ path) |
| `start_golden_build` `allowed` keys and env pass-through | `debian_engine.py:966`, L1030-1032 |
| `handlePrepareTools` uses `timeoutMs: 180000` | `static/debian.js:480` |
| `prepare_golden(mode='ensure-tools')` holds `operations['__golden__']` and runs synchronously | `debian_engine.py:1186-1231` |
| `export_diagnostics` reads `eng['ready']` / `dstate['golden']`, which do not exist, and sets Windows keys unconditionally | `manager.py:260-270`. The real keys are in `debian_artifacts.golden_status()`: `helper_ready` / `golden_ready` (L1567-1569, L1591-1593). Windows-only keys appear only in the `IS_WINDOWS` branch (L1571-1573). |
| `diagnostics.py:1248-1250` copies only keys whose value is a `bool` | Confirmed. Leaving keys out in `manager.py` is enough for M-6. |
| `NativeApp.swift` discards stderr | `NativeApp.swift:99` (`p.standardError = FileHandle.nullDevice`) |
| `app.js` mounts Star with `autoOpen: true` | `static/app.js:1208`. The default in `github-star.js:9` is already `autoOpen = false`. |
| `registered_bases()` returns unretired legacy names | `managed_registry.py:156-161`. `VM_BASES` is at `manager.py:70-74`. |
| `bind_vm` collapses dry-run failures into a 500 | `addon_bridge.py:1679-1680`. The live failure at L1721-1722 is also a 500. |
| `unbind_vm_alias` / `remove_vm_alias` touch only the local alias file | `addon_bridge.py:1530-1552` |
| `_run_entry` never takes `self.lock` | `addon_bridge.py:875-907`. The current delete callers `manager.py:547-548` and `1238-1239` also run outside `manager.lock` and `debian.lock`. |
| Reserved legacy names are enforced separately from `bases()` for macOS creation | `oneclick.py:312`, `oneclick.py:1087`, `lifecycle.py:292`, `vm_disk_growth.py:212` |
| Download size in the M-3 banner | Podman pkg is 76,730,429 B (`host_artifacts.py:74`). mihomo arm64 is 20,684,679 B (`debian_artifacts.py:104`). Together that is about 97.4 MB, so "约 98 MB" holds **for macOS only** (see L-7). |
| Every test file named in §6 exists | `tests/test_addon_bridge.py`, `test_addon_bridge_ui.js`, `test_debian_engine.py`, `test_debian_builder_and_launcher.py`, `test_debian_ui_regressions.js`, `test_diagnostics.py`, `test_diagnostics_ui.js`, `test_manager.py`, `test_v1714_regressions.py`, `test_github_star_ui.js` |
| No commercial or private identifiers in the plan | Grep of the plan found only generic `entry.py --protocol 1` / `addon_bridge` contract terms |

---

## 2. Blocking Findings

### B-1 — L-6b filter placement: filtering `bases()` breaks the allowlist, inventory, name reservation and share config (must be display-only)
§2.4 lets the filter go into `registered_bases(...)` **or** `manager.py:bases()` / `state()`. Only a `state()` display filter is safe. `bases()` is not a display list. It is the security allowlist and the name-reservation set:

- `manager.py:652` `_vm()`: legacy VMs without a directory become `unknown_vm` 404 for every action (shares, start, delete). The existing `tests/test_manager.py` fixtures (L77, L117-190) use legacy names with directories that do not exist, so they would fail broadly.
- `manager.py:660` `_load_config()`: a `config.json` that already has a `gold` share entry hits `set(d['vms']) - set(self.bases())` and raises `invalid_config` **500**. That turns every `state()` call into an error.
- `manager.py:709` `inventory()`: the tart list is filtered by `x.get('Name') in self.bases()`. If `bases()` uses tart inventory to decide whether a legacy VM exists, the two depend on each other. Any legacy VM found only in tart (no `~/Applications/Gold*Network`) disappears for good.
- `manager.py:1118`: Debian `create_vm(existing_other_names=set(self.bases()))`. `debian_registry.py:281/322` has **no** `LEGACY_NAMES` check, so filtering would let users create a Debian VM named `gold`. It would collide with a legacy VM that is later restored through `integrate_launchers.py`.
- `manager.py:544` (`vm_deletion.start(..., set(self.bases()))`), `manager.py:556` (`lifecycle.start` known names) and `manager.py:364` (`_all_vm_shares_map`, which feeds the cross-VM mailbox overlap check in `bind_vm`) also depend on the full set.

**Required revision**: Leave `managed_registry.registered_bases()` and `manager.bases()` **unchanged**. Filter only inside the `state()` loop at `manager.py:982`. Skip a legacy name `vm ∈ LEGACY_NAMES` **only if all of the following are false**:
- `vm in inventory`
- `VM_BASES[vm].exists()` (use `os.path.lexists` so a dangling symlink still shows up as an anomaly)
- `(VM_ROOT / vm).exists()`
- `vm in self._load_config()['vms']`
- `vm in self.children` / `self.operations` / `self.errors`
- `build_busy(vm)`

Also remove "`registry.json (d['vms'])`" from §2.4: legacy names are never managed `d['vms']` entries. Add a test to T-005-8 asserting that `controller._vm('gold')`, `_load_config()` with a legacy share entry, and the Debian `existing_other_names` reservation all behave the same before and after the change.

### B-2 — Bind/unbind ABA race: a CAS on the alias value does not stop the H-2 slot leak
§3.1 Lock Order step 2 says to "re-acquire `self.lock` to conditionally `pop(vm_key)` if the alias still matches". For one VM the alias is deterministic: `_compute_alias_candidate` reuses `aliases[vm_key]` (L1559-1560). A concurrent `bind_vm` therefore writes back **the same value**, and the CAS cannot see the change:

1. unbind: snapshot alias `A` → `guest-release A` (slot disabled)
2. bind (same VM): dry-run → live `bind-prepare A` (**slot re-enabled**) → saves alias `A` (no visible change)
3. unbind: CAS sees `A == A` → `pop` → **extension slot enabled, local alias missing**. This is exactly the H-2 orphaned-slot state.

The opposite interleaving gives "bind reported success, but the VM is actually unbound".

**Required revision**: Add a per-`vm_key` in-flight guard inside `AddonUpgradeService`, for example `self._alias_ops: set[str]`. Check and insert under `self.lock`, remove in `finally`, and return `409 alias_operation_in_progress` when the key is taken. Apply it to `bind_vm`, `unbind_vm_alias` and the delete-time release. Keep the CAS as a second check. The `self.lock` is still held only for the set operations, never across `_run_entry`. Add a deterministic interleaving test (a mock `_run_entry` that blocks on an `Event`) to T-005-1.

---

## 3. High Findings

### H-A — Legacy-extension fallback is fail-open: `exit 2` alone is not a reliable signal
§2.1.2 treats "`exit 2` **or** output containing `invalid choice`" as a legacy extension and goes ahead with local unbind. Problems:
- `_run_entry` captures stderr but **throws it away** (`addon_bridge.py:888`, only stdout is returned). argparse writes `invalid choice` to stderr, so the plan as written can only test `rc == 2`.
- A **new** extension also exits `2` for any argparse usage error, for example an unknown `--reason` value or a rejected `--force`. Its own policy code may use 2 as well. All of these would be misread as "legacy" and the local alias removed, leaving the slot occupied. That is fail-open on the exact defect being fixed.
- The argparse message wording changes between Python versions.

**Required revision**: Use capability negotiation. Extend `_sanitize_status_payload` (L709-751) to pass through a validated `capabilities` list (strings matching `^[a-z0-9-]{1,32}$`, at most 32 entries). Call `guest-release` only when `'guest-release' in capabilities`. Use the legacy fallback (`warning_code: legacy_extension_manual_slot_release`) only when the capability is absent **and** `status` succeeded. If the capability is advertised, any non-zero or malformed result is a hard failure: keep the alias for unbind, warn for delete. If the plan keeps stderr detection anyway, `_run_entry` must return stderr capped at ≤ 4 KiB, and detection must require `rc == 2` **and** empty or non-JSON stdout **and** an exact `invalid choice: 'guest-release'` match.

### H-B — Slot-leak paths outside the plan: bind rollback and slots already leaked under v1.7.14
1. **Bind failure after live `bind-prepare`**: in `bind_vm` the slot is taken at L1717-1722, but each of these can still raise afterwards with no compensation:
   - `_validate_bind_dirs(dry, live)` mismatch (L1723)
   - `_validate_guest_command` (L1724)
   - `shares_changed_concurrently` / `unexpected_write_escalation` (L1743-1760)
   - an exception from `save_shares_fn` (L1763), for example a VM-state or permission error
   
   Each leaves the extension slot enabled and no local alias, which is the same symptom as H-2. **Required**: wrap everything after a successful live prepare. On failure, run a best-effort `guest-release --reason bind_rollback` (with an extra allowlisted reason value), only when the alias was *not* already in `aliases` before this call, and report a `warning_code` when the rollback itself fails.
2. **Slots already orphaned by v1.7.14**: users who unbound or deleted under v1.7.14 have enabled extension guests **with no local alias**. In the plan, `unbind_vm_alias` calls `guest-release` only "If alias exists". Those users get `unbound: false` and stay stuck behind `guest_limit_exceeded`. The 409 message tells them to "解绑不用的虚拟机", but there is nothing left to unbind. **Required**: add a remediation path. Recommended:
   - The `guest_limit_exceeded` details mark each validated `occupied_guests` entry that is **not** a value in `_read_aliases()` as `orphaned`.
   - The UI offers "释放此占用" for orphaned entries only.
   - A new op, `release-orphan-guest {alias}`, re-checks `SAFE_ALIAS_RE`, then re-checks under `self.lock` that the alias is not mapped locally, then calls `guest-release --reason orphan` without `--force`.
   
   At minimum, the plan must document a manual recovery procedure and cover it in T-005-1.

### H-C — Delete-path error handling is not fully specified; `_run_entry` raises, it does not only return non-zero
§3.1 covers "non-zero return" for delete only. `_run_entry` also **raises** `AddonError`:
- `addon_not_installed` 404 (L879)
- `unsafe_entry_permissions` 500 (L882)
- `entry_timeout` 504 (L893)
- `entry_exec_failed` (L895)
- `entry_output_too_large` 502 (L899)

`manager.debian_delete` (L1237-1240) calls the alias step **after** the disk is already erased. If that exception propagates, the user sees an error for a deletion that succeeded and the alias is never cleaned up.

**Required revision**:
- **delete paths** (`manager.py:547-548`, `1238-1239`): catch every `AddonError` and `OSError`. Always remove the local alias (under the B-2 guard). Return the original `res` plus a fixed `addon_warning_code`. Use a shorter release timeout (≤ 15 s). Keep the current order: Debian releases **only after** `delete_vm` returns success. For macOS, `vm_deletion.start` only queues an async worker (`vm_deletion.py:245`), so either release on job completion or document that a failed async deletion leaves the VM unbound and the user can re-bind.
- **unbind path**: define the behaviour for each error class:
  - `addon_not_installed` → remove locally with a warning
  - `unsafe_entry_permissions` → fail closed, keep the alias, never execute the entry
  - `entry_timeout` → 504, keep the alias (a retry is idempotent through `not_registered`)
  - malformed or non-JSON output → 502, keep the alias
- Never hold `manager.lock` or `debian.lock` while calling the release. Write this down as an invariant, because a future refactor that moves the call inside `delete_vm`'s `with self.lock:` would stall all VM operations for up to 45 s.

---

## 4. Medium Findings

### M-A — Wrong endpoint, op and validation pattern for unbind (§2.1.4)
The plan says `POST /api/addon/mailbox` with `op='unbind-vm'` and adding `force` to `allowed_keys`. The code has:
- route `POST /api/addon/<op>` (`manager.py:1734-1737`)
- op **`unbind-alias`** (`manager.py:422`), called from `static/addon-bridge.js:575` as `/api/addon/unbind-alias`
- an **exact-set** check `set(payload) != {'vm_type', 'vm_name'}` (L423). `allowed_keys` belongs to `bind-vm` (L444).

**Required**: rewrite the spec as: required keys `{'vm_type','vm_name'}` ⊆ payload ⊆ `{'vm_type','vm_name','force'}`, with `force` absent or `type(force) is bool` (reject `0`, `1` and `"true"`). Only a second, explicit confirmation step in the UI may send `force: true`, and the UI must name the consequence (results not yet collected inside the extension stop being tracked; host files are not deleted).

### M-B — H-3 timeout precedence contradicts itself, and the builder CLI flag does not exist
- §2.2 has two conflicting precedence rules in one sentence ("operator env var wins only when UI omitted it … env var override default"). **Required**: state one rule: valid request value > `GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS` (clamped as today) > platform default (QEMU TCG-dev 3600, otherwise 1800).
- `debian_builder.main()` (L2255-2280) has **no `--build-timeout`** argument. The plan must say to add `ap.add_argument('--build-timeout', type=int)`, re-validate `MIN ≤ v ≤ MAX` in the builder (defense in depth, so an out-of-range value fails rather than being clamped), and pass it as `build_timeout_seconds=` to `build_golden_template`.
- Putting `timeout_seconds` in the job JSON written by the engine (L1036-1046) will not last: the builder rewrites the status file in place. Either have the builder write it into every status update, or drop that claim.
- On Windows TCG-dev an explicit UI choice of `1800` overrides the current 3600 default. Disable that option in the UI or document it.

### M-C — M-5 cites a function and output surface that do not exist; the sanitization model is wrong
- There is no `fail(...)` and no "HTML error page" in `NativeApp.swift`. Errors go to `placeholder.stringValue` on an `NSTextField` (L139-140), which is plain text. HTML-escaping would show a literal `&amp;`. What matters is stripping C0/C1 controls **and Unicode bidi or format characters** (U+202A-202E, U+2066-2069, U+200B-200F), plus capping the length.
- `bootstrap.py` stderr messages are **English** (L80-87, L94, L99, L110, L128). The Chinese triggers `"已运行"` / `"旧版"` will never match.
- `old_ver` in `_port_conflict_message` comes from **whatever process answers on :18765** (`/api/health`). It is untrusted.
- **Required**: have `bootstrap.py` print one stable machine line to stderr, for example `GVM_BOOTSTRAP_ERROR=port_conflict_gvm|port_conflict_other|symlink_state|state_not_private|controller_not_ready`. Swift maps that code to **fixed** Chinese templates and never shows raw stderr. Version strings, if shown at all, must match `^[0-9]{1,3}(\.[0-9]{1,3}){2}$`.
- Pipe handling: drain stdout and stderr **concurrently**, keep the first 8 KiB of stderr and **discard the rest while still reading** to EOF. If the reader stops at 8 KiB, the child blocks until the 15 s watchdog. Redact `token=` if the raw-text path is ever kept.

### M-D — `guest-release` / `bind-prepare` result validation and HTTP mapping are not specified tightly enough
- A success must be rejected unless:
  - `ok is True` (strict identity)
  - `protocol == 1` (`type is int`)
  - `guest == alias` (exact)
  - `action ∈ {'disabled','removed','not_registered'}`
  
  Any other result is treated as `guest_release_failed`: fail closed for unbind.
- Integers in details (`max_enabled_guests`, `*_count`) must satisfy `type(x) is int` (which rejects `bool`) and be bounded, for example `1 ≤ max ≤ 64` and `0 ≤ count ≤ 1024`. Invalid values fall back to a message template without numbers.
- Replace "409 or 502 based on validation class" with a fixed table:
  - allowlisted policy codes (`guest_limit_exceeded`, `guest_lock_timeout`, `guest_alias_case_conflict`, `duplicate_mailbox`, `guest_has_uncollected`, `guest_has_inflight`) → 409
  - `entry_timeout` → 504
  - malformed, non-JSON or unknown codes → 502 `bind_prepare_failed`
  - never 500
- `details` must be **rebuilt by the bridge** from validated fields only. Never forward the extension's dict.

### M-E — M-3: a longer client timeout alone does not stop the 409 loop
After a timeout or a page reload, the UI has no idea an `ensure-tools` job is still running: `debian.state()` (L907-912) does not expose `operations['__golden__']`. The next click still gets `409 busy`.

**Required**:
- expose an allowlisted `golden_operation: 'prepare-ensure-tools'|'prepare-import'|'build-golden'|null` in the debian state
- disable the button and show the progress banner while it is set
- on `err.code === 'timeout'` (`debian.js:219-221`), poll instead of showing an error

Also note that `prepare` in `import` mode (`debian.js:550`, 180 s) can exceed the timeout when copying large disks. Raise it in the same change or list it as a known limitation.

### M-F — M-6: the runtime-logs checkbox does not exist yet, and some export triggers would skip it
`static/index.html:277-295` has no runtime-logs checkbox. `diagnostics.js:178/195` is only the option plumbing, and **every** trigger (L228, L232, L236, L252) calls `exportNow` without `includeRuntimeLogs`. The sidebar and addon-error buttons export as soon as they are clicked, so a checkbox inside the dialog would never be read on the first export.

**Required**:
- add `<input type="checkbox" id="diag-include-runtime-logs">`, **unchecked by default and not persisted**
- read it in the desktop and private handlers
- make the sidebar and addon-error buttons open the dialog without exporting, or document that they always use `false`
- assert this in `test_diagnostics_ui.js`

Remove "already exists" from §2.3.

### M-G — L-5: no detection mechanism specified (string-matching would be fragile)
The plan names a new code (`symlink_home_unsupported`) but not how to detect the case. The rejections currently surface as generic `ValueError('不接受符号链接路径')` from `managed_registry.safe_path` (L37). They are caught as `(ValueError, OSError)` in `debian_registry.py:93`, `manager.py:520` and `manager.py:685`.

**Required**:
- add `class SymlinkPathError(ValueError)` in `managed_registry` and raise it at L37, so every existing `except ValueError` stays fail-closed
- map that subclass to `symlink_home_unsupported` (409) in `debian_registry.load_debian_registry`, `manager.bases()` and `_inventory_tart`
- add a one-time startup preflight that walks the ancestors of `HOME` and `STATE_DIR` with `pcompat.is_reparse_or_symlink`
- show `os.path.realpath` **only as guidance, never use it automatically**

Wire `bootstrap.py:94` into the M-C code `symlink_state`. Add tests that check both the new code **and** that the operation is still refused.

---

## 5. Low Findings

| ID | Finding | Fix |
|---|---|---|
| L-1 | §2.1.1 shows the argv as `<python> -B <entry.py>`. The code runs `/usr/bin/python3 -I <entry>` under `minimal_env` with owner and permission checks (`addon_bridge.py:878-889`). | Correct the text and require `_run_entry` for every new call. |
| L-2 | §3.2 says "outside `_vm_action`". The method is `DebianController.action` (`debian_engine.py:1554`). | Rename in the plan. |
| L-3 | §5 says "`autoOpen: false` in `github-star.js` mount". The default there is already `false`. The only change is at `static/app.js:1208`. Existing `test_github_star_ui.js` cases that pass `autoOpen: true` (L145/159/242) remain valid component tests. | Correct the wording. Add the app-level assertion to T-005-8. |
| L-4 | The normative sections contain exploratory wording ("Wait:", "Actually", "let's make…", "or document…") in §2.2, §2.3, §2.4 and §3.3. | Rewrite as firm decisions. A plan with two alternatives is not reviewable. |
| L-5 | No version-bump checklist. `manager.py:52 VERSION` and `bootstrap.py:21 CONTROLLER_VERSION` are both `'1.7.14'` and must match, or bootstrap reports a port or version conflict. | List every version location, and the bundle Info.plist, in the plan. |
| L-6 | No status-cache refresh after a release, and no guard against a concurrent extension install or update. | Call `_invalidate_status_cache()` after any release. Refuse alias ops with 409 while `_install_lock` is held. |
| L-7 | The banner text "首次约 98 MB" is true only on macOS arm64. Windows downloads different artifacts. | Make the text depend on platform, or use neutral wording. |
| L-8 | T-005-9 cannot catch another M-4-style bug, and the leakage grep pattern is not defined. | Add `python3 -m pyflakes` (or an equivalent undefined-name check) on changed `.py` files. Keep the deny-list pattern file **outside** the public repo. |
| L-9 | On macOS, `engine_ready` would mean only "helper binary present" (`debian_artifacts.py:1584`). On Windows it means the full QEMU/OVMF/WHPX/gvproxy chain (L1559-1562). | Document this in the diagnostics schema notes so support staff read it correctly. |

---

## 6. Matrix Additions Required Before Approval

1. **T-005-1**:
   - ABA interleaving test (B-2)
   - capability-gated legacy fallback, including "new extension exits 2 for a bad flag → alias kept" (H-A)
   - bind rollback after `save_shares_fn` raises (H-B.1)
   - orphan-slot remediation (H-B.2)
   - delete returns success plus a warning when release raises `entry_timeout` / `addon_not_installed`, and the alias is always removed (H-C)
   - `force` rejects non-`bool` values (M-A)
   - strict `guest` echo validation (M-D)
2. **T-005-2**: the builder `--build-timeout` argparse flag and the builder-side range rejection. The precedence matrix: request, env, TCG default (M-B).
3. **T-005-3**: `golden_operation` is exposed, and the UI does not hit 409 after a timeout (M-E).
4. **T-005-5**: a stable `GVM_BOOTSTRAP_ERROR` code maps to a fixed template. Hostile `old_ver` and bidi or control characters are never rendered. Draining a 1 MiB stderr does not deadlock (M-C).
5. **T-005-6**: the checkbox exists, is unchecked by default, and is honoured by the desktop and private exports (M-F).
6. **T-005-7**: the `SymlinkPathError` subclass maps to `symlink_home_unsupported`, **and** the operation is still refused (M-G).
7. **T-005-8**: `bases()` and `_vm('gold')` are unchanged. Debian `create_vm(name='gold')` is still rejected. `config.json` with a legacy share entry does not raise. Only the `state()` card list changes (B-1).

---

## 7. Commercial Isolation Check

- The plan and this review contain only generic open-source identifiers (`addon_bridge.py`, `entry.py --protocol 1`, public file paths and public error codes). No private repository names, private workflow internals or proprietary paths were found.
- Recommendation: keep the T-005-9 leakage deny-list outside the public repository (L-8), so the scan itself does not leak the terms it looks for.
