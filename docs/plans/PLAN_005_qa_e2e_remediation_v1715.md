# PLAN_005 (v2): Gold VM Manager v1.7.15 — Real-User E2E Defect Remediation & UX Hardening

- **Target Repository**: `gold-vm-manager` (open-source public repository)
- **Target Release**: `v1.7.15` (following `v1.7.14`, branch `fix/plan-005-qa-remediation`)
- **Date**: 2026-12-09 (Revised per `REVIEW_PLAN_005` closing all Blocking B-1..B-2, High H-A..H-C, Medium M-A..M-G, Low L-1..L-9)
- **Commercial Isolation**: This document specifies **only** open-source `gold-vm-manager` and generic protocol-v1 extension bridge (`addon_bridge.py`) contracts. It contains **zero** commercial-only identifiers, private workflow internals, or proprietary paths.

---

## 1. Objectives & Defect Mapping

| Defect ID | Severity | Component(s) | Summary of Defect & Resolution |
|---|---|---|---|
| **H-2** | High | `addon_bridge.py`, `manager.py`, `static/addon-bridge.js` | Unbinding (`POST /api/addon/unbind-alias`) or deleting (`delete_vm` / `debian_delete`) never invokes extension `guest-release` to free occupied guest slots; `bind_vm` collapses structured `dry-run`/`live` errors (`guest_limit_exceeded`, etc.) into HTTP `500` `"信箱路径预检失败"`; ABA races, post-prepare rollback leaks, and pre-v1.7.15 orphaned slots have no recovery path. |
| **H-3** | High | `debian_engine.py`, `debian_builder.py`, `static/debian.js`, `static/index.html` | Debian 13 golden image build uses hardcoded `1800s` timeout without a UI timeout selector (`1800`/`3600`/`5400`) or `--build-timeout` builder CLI flag. |
| **M-3** | Medium | `debian_engine.py`, `static/debian.js` | `handlePrepareTools` (`debian.js:480`) and `import` prepare (`debian.js:550`) time out at `180000ms` while first-run downloads take ~411s; `debian.state()` does not expose `golden_operation`, leaving reloaded UIs unaware of background work and hitting `409 busy`. |
| **M-4** | Medium | `debian_engine.py` | Stray `if act == 'open-vnc' ...:` (`debian_engine.py:1263`, outside `DebianController.action`) raises `NameError` (`HTTP 500`) on concurrent duplicate `create_vm`. |
| **M-5** | Medium | `NativeApp.swift`, `bootstrap.py` | `NativeApp.swift:99` sets `p.standardError = FileHandle.nullDevice`, discarding `bootstrap.py --emit-url` port/version/symlink diagnostics instead of surfacing structured errors to `placeholder.stringValue`. |
| **M-6** | Medium | `manager.py`, `diagnostics.py`, `static/diagnostics.js`, `static/index.html` | `export_diagnostics()` reads nonexistent `eng.get('ready')` / `dstate.get('golden')` instead of `eng.get('helper_ready')` / `eng.get('golden_ready')`, and leaks Windows `False` flags on macOS; `#diagnostics-dialog` lacks an explicit `include_runtime_logs` checkbox and sidebar/addon buttons bypass the modal. |
| **L-5** | Low | `managed_registry.py`, `debian_registry.py`, `manager.py`, `bootstrap.py` | Symlinked `HOME`/`STATE_DIR` (e.g. `/tmp -> /private/tmp`) fails safely but reports misleading `"不可读或已损坏"` (`500`) / `"tart_unavailable"` (`409`) instead of `symlink_home_unsupported` (`409`) / `symlink_state` with canonical-path guidance. |
| **L-6** | Low | `static/app.js`, `manager.py` | (a) `static/app.js:1208` passes `autoOpen: true` to `GoldProjectStar.mount`, covering first paint with a modal; (b) `manager.py:state()` (`L982`) shows non-existent `LEGACY_NAMES` (`gold`, `gold-backup`, `gold-fresh`) as phantom `missing` sidebar cards on clean machines. |

---

## 2. Normative Design & Interface Contracts

### 2.1 Protocol-1 Extension Slot-Release Contract (`H-2`)

The canonical protocol-1 contract between `addon_bridge.py` and the signed extension's `entry.py` uses **identical schema definitions** across both repositories (`capabilities: ["guest_release_v1"]` + `rc=1` JSON errors).

1. **Extension Invocation Invariant**:
   - Every invocation of the signed extension **MUST** go through `AddonUpgradeService._run_entry(argv, timeout=...)`, which executes `/usr/bin/python3 -I <entry>` under `minimal_env` after owner/regular-file/non-symlink verification (`addon_bridge.py:878-889`).
   - `_run_entry` captures stdout (capped cleanly) and stderr (capped at `<= 4096` bytes for diagnostics); stdout MUST NOT contain unparsed exceptions before parsing JSON.
   - `self.lock` in `AddonUpgradeService` **MUST NEVER** be held while calling `_run_entry(...)` or blocking on subprocess I/O.

2. **Capability Negotiation (`_sanitize_status_payload`)**:
   - `_sanitize_status_payload` (`addon_bridge.py:709-751`) validates an optional `capabilities` array: every element must match `^[a-z0-9_-]{1,32}$` (max 32 elements). Default `[]` if absent.
   - `'guest_release_v1' in status['capabilities']` determines whether the installed extension supports `guest-release`:
     - **If capability is present**: ANY non-zero exit, timeout, or invalid JSON response from `guest-release` is a **hard failure** (unbind preserves local alias; delete cleans local alias + attaches `addon_warning_code`). It **never** silently falls back to legacy mode on exit code `2` or argparse output.
     - **If capability is absent AND `status` probe succeeded (`ok is True`)**: Treat as a pre-`guest_release_v1` extension cleanly during `unbind-alias` / `delete`, skip `guest-release`, remove the local alias, and return `warning_code: "legacy_extension_manual_slot_release"`.

3. **`guest-release` Command & Response Validation**:
   - Argv passed to `_run_entry`:
     ```text
     ['guest-release', '--protocol', '1', '--guest', alias, '--reason', reason, ('--force' optional), '--json']
     ```
     where `alias` matches `SAFE_ALIAS_RE` and `reason in ('unbind', 'delete', 'bind_rollback', 'orphan')`.
   - **Strict success validation** (reject with `502 guest_release_failed` if ANY check fails):
     - Parsed object is `dict` and `res.get('ok') is True` (strict identity)
     - `type(res.get('protocol')) is int and res.get('protocol') == 1`
     - `res.get('guest') == alias` (exact echo match)
     - `res.get('action') in ('disabled', 'already_disabled', 'removed', 'not_registered')`
     - `type(res.get('still_occupies_slot')) is bool`
     - `type(res.get('occupied_count')) is int and 0 <= res['occupied_count'] <= 1024`
     - `type(res.get('max_enabled_guests')) is int and 1 <= res['max_enabled_guests'] <= 64`
   - **Cache invalidation**: Call `self._invalidate_status_cache()` unconditionally after any `guest-release` attempt that runs the extension.

4. **Strict HTTP Status Mapping & Safe `details` Reconstruction**:
   - Neither `bind_vm`, `unbind_vm_alias`, nor `release_orphan_guest` ever returns HTTP `500` for an extension policy failure, and **NEVER** forwards raw dicts/strings from the extension:
     - Policy/slot errors `{guest_limit_exceeded, guest_lock_timeout, guest_alias_case_conflict, duplicate_mailbox, guest_has_uncollected, guest_has_inflight, guest_still_occupied}` -> HTTP **`409`**
     - `entry_timeout` -> HTTP **`504`**
     - `unsafe_entry_permissions` -> HTTP **`500`** (fail-closed; keep local alias; do not execute entry)
     - Malformed JSON, schema violation, invalid `guest` echo, or unknown error code -> HTTP **`502`** (`bind_prepare_failed` or `guest_release_failed`)
   - `details` reconstruction for `guest_limit_exceeded`:
     - Validate every name in `enabled_guests` & `occupied_guests` against `SAFE_ALIAS_RE.fullmatch(...)` (cap list length `<= 16`, discard non-matching items).
     - Validate integers `enabled_count`, `occupied_count` (`type is int`, `0 <= x <= 1024`) and `max_enabled_guests` (`type is int`, `1 <= x <= 64`). If invalid, omit counts from message template.
     - Compute `orphaned_guests = [g for g in occupied_guests if g.casefold() not in local_alias_set_cf]` (`local_alias_set_cf` read from `addon_aliases.json` under `self.lock`) and include `'orphaned_guests': orphaned_guests` in the newly built `details` dict so the UI highlights pre-v1.7.15 orphaned slots.

5. **Exact Endpoints & Request Payloads (`manager.py`, `static/addon-bridge.js`)**:
   - **`POST /api/addon/unbind-alias`** (`manager.py:422`):
     - Exact payload contract: `{'vm_type', 'vm_name'} <= set(payload) <= {'vm_type', 'vm_name', 'force'}`.
     - Validate `'force'` if present: `type(payload['force']) is bool` (`0`, `1`, `'true'` rejected with `400`).
     - UI sends `force: true` **only** after a second explicit confirmation step naming the consequence (`extension stops tracking uncollected results for this guest; host directory and files on disk are never deleted`).
   - **`POST /api/addon/release-orphan`** (`manager.py` new addon op `release-orphan`):
     - Payload contract: `{'alias'} <= set(payload) <= {'alias', 'force'}`, `type(alias) is str` matching `SAFE_ALIAS_RE`, `'force'` absent or `type(force) is bool`.
     - Under `self.lock`: reject with `409 alias_is_bound` if `alias.casefold()` matches any active local alias value in `_read_aliases()`, and acquire per-key in-flight guard `'orphan:' + alias.casefold()`.
     - Invoke `guest-release --protocol 1 --guest <alias> --reason orphan [--force] --json` outside `self.lock`, invalidate status cache, and return validated `{ok, alias, still_occupies_slot, occupied_count, max_enabled_guests}` (or `409 guest_still_occupied` if inflight work prevents freeing without force).

### 2.2 Debian Golden Build Timeout & Prepare State (`H-3`, `M-3`)

1. **`build_timeout_seconds` Precedence & Validation (`H-3`)**:
   - Precedence order (single unambiguous rule):
     `valid request payload build_timeout_seconds > GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS env (clamped [300, 7200]) > platform default (3600 when Windows TCG-dev is active, 1800 otherwise)`.
   - `debian_engine.start_golden_build`: add `'build_timeout_seconds'` to `allowed` (`debian_engine.py:966`). Validate strictly: `if 'build_timeout_seconds' in payload: type(v) is int and 300 <= v <= 7200` (rejects `bool`, `str`, out-of-range with `400`). Pass `--build-timeout <N>` CLI flag to `debian_builder.py`.
   - `debian_builder.main()`: add `ap.add_argument('--build-timeout', type=int, default=None)`. Re-validate `300 <= v <= 7200` inside `debian_builder.py` (fail non-zero on out-of-range rather than silent clamping; defense in depth), resolve effective timeout using the single precedence rule, pass `build_timeout_seconds=` to `build_golden_template(...)`, and persist `'timeout_seconds': int(eff_timeout)` inside `_write_status(...)` on every builder update so status polling displays accurate timeout metadata without getting overwritten.
   - UI (`static/debian.js`, `static/index.html`): Add a select field `build_timeout_seconds` in `handleBuildGolden` with options `3600` (`60 分钟 · 推荐/一般代理`, default), `5400` (`90 分钟 · 慢速网络/APT 重试`), `1800` (`30 分钟 · 高速直连`; omitted or annotated when Windows TCG-dev defaults to `3600`).

2. **`ensure-tools` & `import` Client Recovery (`M-3`)**:
   - `debian_engine.state()`: expose `'golden_operation': op_name` inside the returned state dict (`'prepare-ensure-tools' | 'prepare-import' | 'build-golden' | None`), derived from allowlisted `self.operations.get('__golden__', {}).get('action')`.
   - `static/debian.js`:
     - Raise `timeoutMs` from `180000` to `900000` (15 minutes) for BOTH `/api/debian/golden/prepare` `mode='ensure-tools'` (`debian.js:480`) AND `mode='import'` (`debian.js:550`).
     - Replace macOS-only size wording (`"约 98 MB"`) with platform-neutral `"正在准备并校验运行组件（首次下载在慢速网络下可能需要 5–10 分钟）…"`.
     - Disable prepare/import action triggers when `state.engine` reports `golden_operation` non-null and display an active progress notice.
     - If client request hits `err.code === 'timeout'` (or `409 busy` while `golden_operation` is non-null), call `refresh(true)` and start status polling until `golden_operation` returns to `null` rather than stranding the user in repeated `409` retries.

### 2.3 Concurrent `create_vm` Fix & Undefined-Name Gate (`M-4`)
- Remove the copy-pasted `if act == 'open-vnc' ...:` lines from `DebianController.create_vm` (`debian_engine.py:1263-1264`), leaving `raise DebianControllerError('此 VM 正在执行操作', 'busy', 409)` directly. Verify `python3 -m pyflakes` passes across all modified `.py` files.

### 2.4 `NativeApp.swift` & `bootstrap.py` Structured Startup Errors (`M-5`)
1. **`bootstrap.py` Stable Machine Error Codes**:
   - On failure before emitting the localhost URL, emit a single machine-parseable line on `stderr`:
     `GVM_BOOTSTRAP_ERROR=<code_key>` (`code_key ∈ {'port_conflict_gvm', 'port_conflict_other', 'symlink_state', 'state_not_private', 'controller_not_ready'}`), plus `;version=<x.y.z>` **only** when `/api/health` returned a version matching `^[0-9]{1,3}(\.[0-9]{1,3}){2}$`.
2. **`NativeApp.swift:connect()` Pipe Drain & Plain-Text Sanitization**:
   - Keep `p.standardOutput = outPipe` and `p.standardError = errPipe`. Close write ends in the parent after `p.run()` and **drain stdout and stderr concurrently** on separate background queues with `DispatchGroup` to EOF (preventing 64 KiB pipe deadlock even on >1 MiB stderr), storing stdout (`<= 8 KiB`) and stderr (`<= 8 KiB`, discarding excess bytes while still reading to EOF).
   - **Never** treat `placeholder.stringValue` as HTML and **never** display raw arbitrary stderr or unredacted `token=`.
   - Parse only the line matching `GVM_BOOTSTRAP_ERROR=([a-z0-9_]+)(?:;version=([0-9]{1,3}(?:\.[0-9]{1,3}){2}))?` after stripping C0/C1 controls (`U+0000..U+001F`, `U+007F..U+009F`) and Unicode bidi/format characters (`U+200B..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`).
   - Map `code_key` to fixed plain-text Chinese remediation strings in `placeholder.stringValue`:
     - `port_conflict_gvm`: `本机服务端口 18765 已被旧版 Gold VM（<version>）占用，请先完全退出旧版 App 后重新打开`
     - `port_conflict_other`: `本机端口 18765 已被其他进程占用，请释放该端口后按 ⌘R 重连`
     - `symlink_state`: `主目录或状态目录包含符号链接，出于安全限制已拒绝启动；请从真实规范路径运行`
     - `state_not_private`: `私有状态目录权限异常，已拒绝启动；请检查应用支持目录归属与 0700 权限`
     - `controller_not_ready`: `本机服务启动失败，请按 ⌘R 重试；不会关闭网络防护`

### 2.5 Diagnostics Readiness & UI Runtime-Logs Toggle (`M-6`)
- **`manager.py:export_diagnostics()` (`L256-272`)**:
  - Map `eng = dstate.get('engine') or {}` cleanly:
    - `'engine_ready': bool(eng.get('helper_ready'))` (macOS: `GoldDebianVM` helper ready; Windows: full QEMU/OVMF/WHPX/gvproxy helper chain ready — documented explicitly in schema comments).
    - `'golden_ready': bool(eng.get('golden_ready'))`
    - `'mihomo_ready': bool(eng.get('mihomo_ready'))`
    - `'gvproxy_ready': bool(eng.get('gvproxy_ready'))`
    - Add `'qemu_ready'`, `'ovmf_ready'`, `'whpx_available'` **only** when `pcompat.IS_WINDOWS`.
- **UI Checkbox & Dialog Trigger (`static/index.html`, `static/diagnostics.js`)**:
  - Add `<label class="checkbox-label"><input id="diag-include-runtime-logs" type="checkbox"><span>包含脱敏后的 Debian 运行日志（排查启动或构建卡住时勾选）</span></label>` inside `#diagnostics-dialog` (`static/index.html:277-295`), **unchecked by default** and **never persisted**.
  - Desktop and private export buttons inside `#diagnostics-dialog` read `document.getElementById('diag-include-runtime-logs')?.checked === true` and pass it as `includeRuntimeLogs` to `exportNow`.
  - Sidebar diagnostics button and addon-error diagnostics button open `#diagnostics-dialog` (resetting checkbox to `false` on open) instead of firing an immediate background export, giving the user a clear toggle choice before export.

### 2.6 Fail-Closed Symlink `HOME` Guidance (`L-5`)
- Add `class SymlinkPathError(ValueError): pass` in `managed_registry.py` and raise `SymlinkPathError('不接受符号链接路径')` in `safe_path` (`managed_registry.py:37`). Every existing `except ValueError` handler remains fail-closed identically.
- Add startup preflight in `bootstrap.py` inspecting `HOME` and `STATE_DIR` ancestors with `pcompat.is_reparse_or_symlink`: refuse startup and emit `GVM_BOOTSTRAP_ERROR=symlink_state`.
- Explicitly catch `SymlinkPathError` in `debian_registry.load_debian_registry`, `manager.bases()`, and `manager._inventory_tart` -> raise `AppError(..., 'symlink_home_unsupported', 409)` showing `os.path.realpath(...)` **strictly as user guidance only** (never substituting the resolved path inside security path checks).

### 2.7 First-Screen Polish (`L-6`) & Version Bump Checklist
- **L-6a (`static/app.js:1208`)**: Change `autoOpen: true` -> `autoOpen: false` when mounting `window.GoldProjectStar`. The sidebar `☆ Star 支持项目` button remains visible and clickable.
- **L-6b (`manager.py:state()` `L982` ONLY)**: Leave `managed_registry.registered_bases()` and `manager.bases()` completely untouched so `_vm()`, `_load_config()`, `inventory()`, `existing_other_names` (preventing Debian `name='gold'`), `vm_deletion`, and `lifecycle` remain intact. Inside `manager.state()` card loop (`L982`), skip `vm` if `vm in managed_registry.LEGACY_NAMES` AND ALL of the following are false:
  `vm in inventory`, `os.path.lexists(base)`, `os.path.lexists(VM_ROOT / vm)`, `vm in config_vms`, `vm in self.children`, `vm in self.operations`, `vm in self.errors`, `self.build_busy(vm)`.
- **Version Bump Checklist (`v1.7.15`)**:
  - `manager.py` `VERSION = '1.7.15'`
  - `bootstrap.py` `CONTROLLER_VERSION = '1.7.15'`
  - `install_app.py` / app bundle `Info.plist` (`CFBundleShortVersionString` & `CFBundleVersion` `'1.7.15'`)
  - `README.md` & `README.en.md` version references updated in Step 5 to match shipped `v1.7.15` & `v1.0.5` capabilities accurately (removing stale unsupported flags).

---

## 3. Concurrency Control & Lock Ordering (`H-2` & `H-C`)

1. **Per-`vm_key` In-Flight Alias Guard (`AddonUpgradeService`)**:
   - Maintain `self._alias_ops: set[str]` and `self._install_lock` check inside `AddonUpgradeService`.
   - Under `self.lock`: reject if `self._install_lock` active OR `vm_key in self._alias_ops` -> raise `409 alias_operation_in_progress`. Insert `vm_key` into `self._alias_ops`, snapshot `aliases.get(vm_key)`, release `self.lock`.
   - Execute `_run_entry(...)` & share operations **outside `self.lock`**.
   - Re-acquire `self.lock` ONLY for atomic `aliases` update (preserving CAS verify-on-write as secondary check), and always remove `vm_key` from `self._alias_ops` in `finally`.
2. **Post-Prepare Rollback in `bind_vm` (`H-B.1`)**:
   - Wrap all steps after live `bind-prepare` (`_validate_bind_dirs`, `_validate_guest_command`, CAS `read_current_shares_fn`, `unexpected_write_escalation`, `save_shares_fn`, `_save_aliases`) in `try ... except`. If any failure occurs AND `vm_key` did NOT own an alias before this call, execute best-effort `_run_entry(['guest-release', '--protocol', '1', '--guest', alias, '--reason', 'bind_rollback', '--json'], timeout=15)` outside `self.lock` before re-raising (recording `rollback_warning_code` if rollback warns).
3. **Delete & Unbind Invariants (`H-C`)**:
   - **Invariant**: `manager.delete_vm` and `manager.debian_delete` MUST call `addon.remove_vm_alias` **only after** synchronous delete succeeds (`debian_delete`) or deletion job starts (`delete_vm`), and **strictly outside** `manager.lock` and `debian.lock`.
   - **Delete error handling**: Catch `(AddonError, OSError)`; always remove local alias under `_alias_ops` guard; use timeout `<= 15s`; return `res` plus `addon_warning_code` if extension release warned/failed.
   - **Unbind error matrix**: `addon_not_installed` -> clean local alias + return `warning_code`; `unsafe_entry_permissions` -> HTTP 500 fail-closed, keep alias; `entry_timeout` -> HTTP 504, keep alias; malformed/policy `409` (`guest_has_uncollected`, `guest_has_inflight`) -> preserve local alias + return HTTP `502`/`409`.

---

## 4. Rollback Strategy

- Feature isolated on `fix/plan-005-qa-remediation`. Single revert restores `v1.7.14`.
- Protocol-1 capability check ensures old extension versions continue working cleanly without silent slot loss.
- Release ordering invariant: `gold-vm-manager v1.7.15` `.dmg` MUST be built, signed/verified, published to GitHub Release, and its exact byte size & SHA-256 measured BEFORE any downstream extension installer pins it.

---

## 5. Acceptance Test Matrix

| Check ID | Scope & File | Assertions Required |
|---|---|---|
| **T-005-1 (H-2)** | `tests/test_addon_bridge.py`, `tests/test_addon_bridge_ui.js` | (a) Deterministic ABA interleaving test using threading `Event` proves `bind`/`unbind` concurrency returns `409 alias_operation_in_progress`; (b) Capability negotiation: `guest_release_v1` absent + `status ok` -> fallback warning; `guest_release_v1` present + `rc=2` bad flag -> fail-closed & alias kept; (c) Bind failure inside `save_shares_fn` triggers `guest-release --reason bind_rollback`; (d) `guest_limit_exceeded` surfaces `orphaned_guests` & `POST /api/addon/release-orphan` frees orphan slot; (e) Delete catches `entry_timeout` & `addon_not_installed`, removes local alias, returns `ok` + `addon_warning_code`; (f) `POST /api/addon/unbind-alias` rejects non-bool `force`, checks `ok is True`, exact `guest` echo, valid `action`, `still_occupies_slot`. |
| **T-005-2 (H-3)** | `tests/test_debian_builder_and_launcher.py`, `tests/test_debian_engine.py`, `tests/test_debian_ui_regressions.js` | `debian_builder` `--build-timeout` flag parses `int`, rejects out-of-range (`<300` or `>7200`), writes `timeout_seconds` into status updates; precedence matrix (`request > env > platform default`); UI exposes `build_timeout_seconds` selector. |
| **T-005-3 (M-3)** | `tests/test_debian_engine.py`, `tests/test_debian_ui_regressions.js` | `debian.state()` exposes `golden_operation`; `handlePrepareTools` and `import` use `900000ms` timeout and disable/poll cleanly across `timeout` / `busy` without triggering `409` loops. |
| **T-005-4 (M-4)** | `tests/test_debian_engine.py` | Concurrent `create_vm` with duplicate VM name while `operations[name]` is active raises `DebianControllerError(..., 'busy', 409)` rather than `NameError`. |
| **T-005-5 (M-5)** | `tests/test_bootstrap.py` / `NativeApp.swift` check | `bootstrap.py` emits stable `GVM_BOOTSTRAP_ERROR`; `NativeApp.swift` concurrent pipe drain survives >1 MiB stderr without deadlock; hostile `old_ver` / bidi / control chars never render; `swiftc -typecheck` passes. |
| **T-005-6 (M-6)** | `tests/test_diagnostics.py`, `tests/test_diagnostics_ui.js` | macOS `export_diagnostics` reads `helper_ready`/`golden_ready`, omits Windows keys; `#diag-include-runtime-logs` exists unchecked by default, honoured by desktop/private buttons, and sidebar trigger opens dialog without skipping checkbox. |
| **T-005-7 (L-5)** | `tests/test_manager.py`, `tests/test_v1714_regressions.py` | `SymlinkPathError` maps to `409 symlink_home_unsupported` & `bootstrap.py` emits `symlink_state`; operations remain strictly refused (never auto-resolved). |
| **T-005-8 (L-6)** | `tests/test_github_star_ui.js`, `tests/test_manager.py` | App boot sets `autoOpen: false` (Star button still works on click); `manager.bases()`, `_vm('gold')`, `_load_config()` with legacy share, and Debian `create_vm(name='gold')` rejection are unchanged; clean machine `state().vms` omits nonexistent legacy `missing` cards while existing legacy VMs stay visible. |
| **T-005-9 (Full)** | Full Python + Node + Swift + `pyflakes` + external leakage scan | `python3 -m unittest discover -s tests`, `node --test tests/*.js`, `python3 -m pyflakes` on changed `.py` files, `swiftc` check, and external redline leakage check all pass 100%. |
