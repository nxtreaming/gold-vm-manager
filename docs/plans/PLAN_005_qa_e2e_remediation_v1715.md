# PLAN_005 (v2): Gold VM Manager v1.7.15 — Real-User E2E Defect Remediation & UX Hardening

- **Target Repository**: `gold-vm-manager` (open-source public repository)
- **Target Release**: `v1.7.15` (following `v1.7.14`, branch `fix/plan-005-qa-remediation`)
- **Date**: 2026-12-09 (v3: Closed `REVIEW_PLAN_005 v2` N-H1, N-H2, N-M1..N-M4, and N-L1..N-L9; zero Blocking remaining)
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
   - `_run_entry` discards stderr (or avoids logging/returning raw stderr over HTTP — `N-L8a`). `addon_not_installed` means **strictly** that the entry file does not exist (`not ep.is_file()`, distinguishing missing entry from probe failure/timeout/permissions).
   - `self.lock` in `AddonUpgradeService` **MUST NEVER** be held while calling `_run_entry(...)` or blocking on subprocess I/O.

2. **Capability Negotiation & Fresh Probe (`_sanitize_status_payload`, `N-H1`, `N-L5`)**:
   - `_sanitize_status_payload` (`addon_bridge.py:709-751`) validates an optional `capabilities` array: every element must match `^[a-z0-9_-]{1,32}$` (max 32 elements). Default `[]` if absent.
   - `bind_vm`, `unbind_vm_alias`, and `release_orphan_guest` **MUST** obtain a **fresh** status probe (`_get_entry_status(force=True)`, timeout `12s` so extension `10s` lock wait never triggers a false client timeout — **never** rely on cached negative status or swallow probe failure!). Distinguish missing entry file (`installed == False` because entry path absent) from probe failure (entry exists, timeout/malformed/error -> raise `504` / `502 addon_status_unavailable` or `500 unsafe_entry_permissions`):
     - **`bind_vm` (`N-L5`)**: If entry exists and probe fails, **refuse** bind (`502 addon_status_unavailable` / `504`) instead of guessing an alias with empty `known_guests`.
     - **`unbind-alias` & `release-orphan` (`N-H1`)**: If entry file is missing -> `unbind` cleans local alias with `warning_code: "addon_not_installed"`, `release-orphan` returns `404 addon_not_installed`. If entry file exists and probe fails -> **fail closed** (`502 addon_status_unavailable` / `504`, keep local alias!).
     - **`guest_release_v1` in `status['capabilities']`**:
       - **Present**: ANY non-zero exit, timeout, or invalid JSON from `guest-release` is a **hard failure** (unbind/release-orphan keep local alias; delete removes local alias + attaches `addon_warning_code`).
       - **Absent (and probe succeeded `ok is True`)**: Legacy extension -> `unbind` cleans local alias + returns `warning_code: "legacy_extension_manual_slot_release"`; `release-orphan` refuses without running extension (`409 legacy_extension_manual_slot_release`, `N-M4`).

3. **`guest-release` Command & Response Validation (`N-M1`, `N-M2`)**:
   - Argv passed to `_run_entry`:
     ```text
     ['guest-release', '--protocol', '1', '--guest', alias, '--reason', reason, ('--force' optional), '--json']
     ```
     where `alias` matches `SAFE_ALIAS_RE` and `reason in ('unbind', 'delete', 'bind_rollback', 'orphan')`.
   - **Mandatory Response Contract (`N-M2`)**: Counterpart **MUST** include all 7 mandatory fields on **every** success response (including `not_registered` and `already_disabled`). Bridge rejects with `502 guest_release_failed` unless ALL hold:
     - Parsed object is `dict` and `res.get('ok') is True` (strict identity)
     - `type(res.get('protocol')) is int and res.get('protocol') == 1`
     - `res.get('guest') == alias` (exact echo match)
     - `res.get('action') in ('disabled', 'already_disabled', 'removed', 'not_registered')`
     - `type(res.get('still_occupies_slot')) is bool`
     - `type(res.get('occupied_count')) is int and 0 <= res['occupied_count'] <= 1024`
     - `type(res.get('max_enabled_guests')) is int and 1 <= res['max_enabled_guests'] <= 64`
     Extra extension fields (`enabled_count`, `uncollected_tasks`, `peer_protected`) are ignored by the bridge and never forwarded.
   - **Handling `ok: true` with `still_occupies_slot: true` (`N-M1`)**:
     - `unbind-alias`: remove local alias (`unbound: true`), return `warning_code: 'slot_still_occupied'`. UI **MUST NOT** display "released"; UI states that the VM is unbound and the slot will free once inflight work completes or via orphan release.
     - `delete`: remove local alias and include `addon_warning_code: 'slot_still_occupied'`.
     - `release-orphan`: return `ok: true, still_occupies_slot: true` with the same non-released UI message.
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

5. **Exact Endpoints & Request Payloads (`manager.py`, `static/addon-bridge.js`, `N-M4`)**:
   - **`POST /api/addon/unbind-alias`** (`manager.py:422`):
     - Exact payload contract: `{'vm_type', 'vm_name'} <= set(payload) <= {'vm_type', 'vm_name', 'force'}`.
     - Validate `'force'` if present: `type(payload['force']) is bool` (`0`, `1`, `'true'` rejected with `400`).
     - UI sends `force: true` **only** after a second explicit confirmation step naming the exact consequence (`停用该客机以释放槽位；未收卷结果仍保留在宿主机，之后仍可收卷；绝不删除宿主目录或文件`).
   - **`POST /api/addon/release-orphan`** (`manager.py` new addon op `release-orphan`, `N-M4`):
     - Payload contract: `{'alias'} <= set(payload) <= {'alias', 'force'}`, `type(alias) is str` matching `SAFE_ALIAS_RE` (**case-preserving**, so exact casing passes to `--guest <alias>`), `'force'` absent or `type(force) is bool`.
     - Requires fresh probe with `'guest_release_v1' in capabilities` (if absent -> `409 legacy_extension_manual_slot_release`; if entry exists & probe fails -> fail closed `502`/`504`).
     - Under `self.lock`: check case-insensitively (`casefold()`) against active `_read_aliases()` values (reject `409 alias_is_bound` if bound locally), acquire in-flight guard key `'orphan:' + alias.casefold()`.
     - UI requires two-step confirmation for `force: true` (explaining pending work for that guest is moved aside by the extension; host files on disk are never deleted).
     - Invoke `guest-release --protocol 1 --guest <alias> --reason orphan [--force] --json` outside `self.lock`, invalidate status cache, and return validated `{ok, alias, still_occupies_slot, occupied_count, max_enabled_guests}` (plus `warning_code: 'slot_still_occupied'` if `still_occupies_slot` is `True`).

### 2.2 Debian Golden Build Timeout & Prepare State (`H-3`, `M-3`)

1. **`build_timeout_seconds` Precedence & Validation (`H-3`)**:
   - Precedence order (single unambiguous rule):
     `valid request payload build_timeout_seconds > GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS env (clamped [300, 7200]) > platform default (3600 when Windows TCG-dev is active, 1800 otherwise)`.
   - `debian_engine.start_golden_build`: add `'build_timeout_seconds'` to `allowed` (`debian_engine.py:966`). Validate strictly: `if 'build_timeout_seconds' in payload: type(v) is int and 300 <= v <= 7200` (rejects `bool`, `str`, out-of-range with `400`). Pass `--build-timeout <N>` CLI flag to `debian_builder.py`.
   - `debian_builder.main()`: add `ap.add_argument('--build-timeout', type=int, default=None)`. Re-validate `300 <= v <= 7200` inside `debian_builder.py` (fail non-zero on out-of-range rather than silent clamping; defense in depth), resolve effective timeout using the single precedence rule, pass `build_timeout_seconds=` to `build_golden_template(...)`, and add a `timeout_seconds` parameter to `_report_progress` (`debian_builder.py:563-599`) persisted on every builder update so status polling displays accurate timeout metadata.
   - UI (`static/debian.js`, `static/index.html`): Add a select field `build_timeout_seconds` in `handleBuildGolden` with options `3600` (`60 分钟 · 推荐/一般代理`, default), `5400` (`90 分钟 · 慢速网络/APT 重试`), `1800` (`30 分钟 · 高速直连`; omitted or annotated when Windows TCG-dev defaults to `3600`).

2. **`ensure-tools` & `import` Client Recovery (`M-3`, `N-L3`)**:
   - `debian_engine.state()`: expose top-level `'golden_operation': op_name` alongside `'golden_build'` (`'prepare-ensure-tools' | 'prepare-import' | 'build-golden' | None`), derived from allowlisted `self.operations.get('__golden__', {}).get('action')`.
   - `static/debian.js`:
     - Raise `timeoutMs` from `180000` to `900000` (15 minutes) for BOTH `/api/debian/golden/prepare` `mode='ensure-tools'` (`debian.js:480`) AND `mode='import'` (`debian.js:550`).
     - Replace macOS-only size wording (`"约 98 MB"`) with platform-neutral `"正在准备并校验运行组件（首次下载在慢速网络下可能需要 5–10 分钟）…"`.
     - Disable prepare/import action triggers when top-level `data.golden_operation` is non-null and display an active progress notice.
     - If client request hits `err.code === 'timeout'` (or `409 busy` while `golden_operation` is non-null), call `refresh(true)` and start status polling until `golden_operation` returns to `null` rather than stranding the user in repeated `409` retries.

### 2.3 Concurrent `create_vm` Fix & Undefined-Name Gate (`M-4`)
- Remove the copy-pasted `if act == 'open-vnc' ...:` lines from `DebianController.create_vm` (`debian_engine.py:1263-1264`), leaving `raise DebianControllerError('此 VM 正在执行操作', 'busy', 409)` directly. Verify `python3 -m pyflakes` passes across all modified `.py` files.

### 2.4 `NativeApp.swift` & `bootstrap.py` Structured Startup Errors (`M-5`)
1. **`bootstrap.py` Stable Machine Error Codes**:
   - On failure before emitting the localhost URL, emit a single machine-parseable line on `stderr`:
     `GVM_BOOTSTRAP_ERROR=<code_key>` (`code_key ∈ {'port_conflict_gvm', 'port_conflict_other', 'symlink_state', 'state_not_private', 'controller_not_ready'}`), plus `;version=<x.y.z>` **only** when `/api/health` returned a version matching `^[0-9]{1,3}(\.[0-9]{1,3}){2}$`.
2. **`NativeApp.swift:connect()` Pipe Drain & Plain-Text Sanitization**:
   - Keep `p.standardOutput = outPipe` and `p.standardError = errPipe`. Rely on `Foundation.Process` closing parent's pipe write descriptors after `p.run()` (**no manual raw fd double-close**, `N-L8b`) and **drain stdout and stderr concurrently** using only `FileHandle` APIs on separate background queues with `DispatchGroup` to EOF (preventing 64 KiB pipe deadlock even on >1 MiB stderr), storing bounded stdout (`<= 8 KiB`) and stderr (`<= 8 KiB`, discarding excess bytes while still reading to EOF).
   - **Never** treat `placeholder.stringValue` as HTML and **never** display raw arbitrary stderr or unredacted `token=`.
   - Parse only the line matching `GVM_BOOTSTRAP_ERROR=([a-z0-9_]+)(?:;version=([0-9]{1,3}(?:\.[0-9]{1,3}){2}))?` after stripping C0/C1 controls (`U+0000..U+001F`, `U+007F..U+009F`) and Unicode bidi/format characters (`U+200B..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`).
   - Map `code_key` to fixed plain-text Chinese remediation strings in `placeholder.stringValue`:
     - `port_conflict_gvm`: `本机服务端口 18765 已被其他版本的 Gold VM（<version>）占用，请先完全退出该版本 App 后重新打开` (`N-L6`)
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
- Explicitly catch `SymlinkPathError` in `debian_registry.load_debian_registry`, `manager.bases()`, and `manager._inventory_tart` -> raise `AppError(..., 'symlink_home_unsupported', 409)` using neutral wording (`"路径包含符号链接（主目录、状态目录或工具路径）..."`, `N-L7`) showing `os.path.realpath(...)` **strictly as user guidance only** (never substituting the resolved path inside security path checks).

### 2.7 First-Screen Polish (`L-6`) & Version Bump Checklist
- **L-6a (`static/app.js:1208`)**: Change `autoOpen: true` -> `autoOpen: false` when mounting `window.GoldProjectStar`. The sidebar `☆ Star 支持项目` button remains visible and clickable.
- **L-6b (`manager.py:state()` `L982` ONLY, `N-L9`)**: Leave `managed_registry.registered_bases()` and `manager.bases()` completely untouched so `_vm()`, `_load_config()`, `inventory()`, `existing_other_names` (preventing Debian `name='gold'`), `vm_deletion`, and `lifecycle` remain intact. Compute `config_vms` once per `state()` call via `self._load_config()` (if `_load_config()` raises `AppError`, fail-visible by NOT hiding legacy cards). Otherwise inside `manager.state()` card loop (`L982`), skip `vm` if `vm in managed_registry.LEGACY_NAMES` AND ALL of the following are false:
  `vm in inventory`, `os.path.lexists(base)`, `os.path.lexists(VM_ROOT / vm)`, `vm in config_vms`, `vm in self.children`, `vm in self.operations`, `vm in self.errors`, `self.build_busy(vm)`.
- **Version Bump Checklist (`v1.7.15`, `N-L2`)**:
  - `manager.py:52` `VERSION = '1.7.15'`
  - `bootstrap.py:21` `CONTROLLER_VERSION = '1.7.15'`
  - `debian_artifacts.py:32` `USER_AGENT = 'GoldVMManager/1.7.15'`
  - `install_app.py:95-96` bundle `Info.plist`: `CFBundleShortVersionString = '1.7.15'`, increment build number `CFBundleVersion` (`'29'` -> `'30'`)
  - `windows/installer.iss:7` & `windows/GoldVMManager/GoldVMManager.csproj:11` (`1.7.15`)
  - `README.md` & `README.en.md` L62/L60: update base version to `v1.7.15`, extension to `v1.0.5`, remove unsupported `--effort` & `opus` default claims (`default_model` is `null` = guest default).

---

## 3. Concurrency Control & Lock Ordering (`H-2` & `H-C`)

1. **Per-`vm_key` In-Flight Alias Guard (`AddonUpgradeService`)**:
   - Maintain `self._alias_ops: set[str]`, `self._alias_cond = threading.Condition(self.lock)`, and `self._install_lock` check inside `AddonUpgradeService`.
   - For `bind_vm`, `unbind_vm_alias`, and `release_orphan_guest`: under `self.lock`, reject if `self._install_lock` active OR `key in self._alias_ops` -> raise `409 alias_operation_in_progress`. Insert `key` into `self._alias_ops`, snapshot state, release `self.lock`.
   - Execute `_run_entry(...)` & share operations **outside `self.lock`**.
   - Re-acquire `self.lock` ONLY for atomic `aliases` update (preserving CAS verify-on-write as secondary check), remove `key` from `self._alias_ops` and `self._alias_cond.notify_all()` in `finally`.
2. **Post-Prepare Rollback in `bind_vm` (`H-B.1`)**:
   - Because `bind_vm` refuses on failed fresh status probe (`N-L5`), `known_guests` is guaranteed valid before computing `alias`. Wrap all steps after live `bind-prepare` (`_validate_bind_dirs`, `_validate_guest_command`, CAS `read_current_shares_fn`, `unexpected_write_escalation`, `save_shares_fn`, `_save_aliases`) in `try ... except`. If any failure occurs AND `vm_key` did NOT own an alias before this call, execute best-effort `_run_entry(['guest-release', '--protocol', '1', '--guest', alias, '--reason', 'bind_rollback', '--json'], timeout=15)` outside `self.lock` before re-raising (recording `rollback_warning_code` if rollback warns).
3. **Delete & Unbind Invariants (`H-C`, `N-H1`, `N-H2`, `N-M1`, `N-M3`)**:
   - **Invariant**: `manager.delete_vm` and `manager.debian_delete` MUST call `addon.remove_vm_alias` **only after** synchronous Debian deletion succeeds (`debian_delete`) or macOS deletion confirmation (`confirm_name` + `acknowledge_erase`) starts the async deletion job (`delete_vm`), and **strictly outside** `manager.lock` and `debian.lock`.
   - **Delete path behavior (`N-H2`, `N-M3`)**:
     - Under `self._alias_cond`, wait bounded time (`<= 20s`) for any concurrent `_alias_ops` on `vm_key` to finish; if still held after 20s, return delete `res` plus `addon_warning_code: 'alias_cleanup_deferred'` without EVER raising `409` after the VM is erased (meanwhile any concurrent `bind_vm` hits `save_shares_fn` failure and executes `bind_rollback`).
     - Always call `guest-release --protocol 1 --guest <alias> --reason delete --force --json` (timeout `<= 15s`) when `guest_release_v1` is supported (fallback cleanup if entry file missing or pre-capability extension). For macOS async `vm_deletion.start`, note explicitly that forced slot release happens upon scheduling deletion: if async disk erase fails later, the VM remains unbound with pending work moved aside and the user may re-bind it cleanly; update delete confirmation copy to explain that pending extension work is moved aside and never deleted.
     - Catch `(AddonError, OSError)`; always remove local alias, invalidate status cache, return `res` plus `addon_warning_code` (including `'slot_still_occupied'` if `still_occupies_slot` is `True`).
   - **Unbind & Orphan error matrix (`N-H1`, `N-M1`)**:
     - Entry file absent (`not ep.is_file()`): unbind removes local alias + returns `warning_code: 'addon_not_installed'`; orphan release returns `404`.
     - Entry file exists, status probe fails/times out/malformed: fail closed (`502 addon_status_unavailable` / `504` / `500 unsafe_entry_permissions`), keep local alias.
     - `guest-release` errors when capability is present: policy codes `{guest_has_uncollected, guest_has_inflight, guest_still_occupied, guest_lock_timeout, guest_alias_case_conflict}` -> `409` (keep alias); `entry_timeout` -> `504` (keep alias); malformed/non-JSON/`guest_release_failed` -> `502` (keep alias).
     - `guest-release` `ok: true` with `still_occupies_slot: true`: unbind removes local alias + returns `warning_code: 'slot_still_occupied'` (UI never says released).

---

## 4. Rollback Strategy

- Feature isolated on `fix/plan-005-qa-remediation`. Single revert restores `v1.7.14`.
- Protocol-1 capability check ensures old extension versions continue working cleanly without silent slot loss.
- Release ordering invariant: `gold-vm-manager v1.7.15` `.dmg` MUST be built, signed/verified, published to GitHub Release, and its exact byte size & SHA-256 measured BEFORE any downstream extension installer pins it.

---

## 5. Acceptance Test Matrix

| Check ID | Scope & File | Assertions Required |
|---|---|---|
| **T-005-1 (H-2)** | `tests/test_addon_bridge.py`, `tests/test_addon_bridge_ui.js` | (a) Deterministic ABA interleaving test using threading `Event` proves `bind`/`unbind` concurrency returns `409 alias_operation_in_progress`; (b) Capability & probe failure tests: `guest_release_v1` absent + `status ok` -> fallback warning & `409 legacy_extension_manual_slot_release` on orphan; entry present + probe timeout -> fail-closed `502`/`504` (keep alias) for bind/unbind/orphan; `guest_release_v1` present + `rc=2` bad flag -> fail-closed & alias kept; (c) Bind failure inside `save_shares_fn` triggers `guest-release --reason bind_rollback`; (d) `guest_limit_exceeded` surfaces `orphaned_guests` & `POST /api/addon/release-orphan` frees orphan slot (case-preserving alias); (e) Delete sends `--reason delete --force` with inflight work, waits bounded `<=20s` for concurrent bind (`alias_cleanup_deferred` on timeout, bind triggers `bind_rollback`), catches `entry_timeout` & `addon_not_installed`, removes local alias, returns `ok` + `addon_warning_code`; (f) `POST /api/addon/unbind-alias` rejects non-bool `force`, checks all 7 mandatory fields, handles `still_occupies_slot: true` with `slot_still_occupied` warning and non-"released" UI message. |
| **T-005-2 (H-3)** | `tests/test_debian_builder_and_launcher.py`, `tests/test_debian_engine.py`, `tests/test_debian_ui_regressions.js` | `debian_builder` `--build-timeout` flag parses `int`, rejects out-of-range (`<300` or `>7200`), writes `timeout_seconds` into status updates; precedence matrix (`request > env > platform default`); UI exposes `build_timeout_seconds` selector. |
| **T-005-3 (M-3)** | `tests/test_debian_engine.py`, `tests/test_debian_ui_regressions.js` | `debian.state()` exposes `golden_operation`; `handlePrepareTools` and `import` use `900000ms` timeout and disable/poll cleanly across `timeout` / `busy` without triggering `409` loops. |
| **T-005-4 (M-4)** | `tests/test_debian_engine.py` | Concurrent `create_vm` with duplicate VM name while `operations[name]` is active raises `DebianControllerError(..., 'busy', 409)` rather than `NameError`. |
| **T-005-5 (M-5)** | `tests/test_bootstrap.py` (**new file**) / `NativeApp.swift` check | `bootstrap.py` emits stable `GVM_BOOTSTRAP_ERROR`; `NativeApp.swift` concurrent pipe drain survives >1 MiB stderr without deadlock; hostile `old_ver` / bidi / control chars never render; `swiftc -typecheck` passes. |
| **T-005-6 (M-6)** | `tests/test_diagnostics.py`, `tests/test_diagnostics_ui.js` | macOS `export_diagnostics` reads `helper_ready`/`golden_ready`, omits Windows keys; `#diag-include-runtime-logs` exists unchecked by default, honoured by desktop/private buttons, and sidebar trigger opens dialog without skipping checkbox. |
| **T-005-7 (L-5)** | `tests/test_manager.py`, `tests/test_v1714_regressions.py` | `SymlinkPathError` maps to `409 symlink_home_unsupported` & `bootstrap.py` emits `symlink_state`; operations remain strictly refused (never auto-resolved). |
| **T-005-8 (L-6)** | `tests/test_github_star_ui.js`, `tests/test_manager.py` | App boot sets `autoOpen: false` (Star button still works on click); `manager.bases()`, `_vm('gold')`, `_load_config()` with legacy share, and Debian `create_vm(name='gold')` rejection are unchanged; clean machine `state().vms` omits nonexistent legacy `missing` cards while existing legacy VMs stay visible. |
| **T-005-9 (Full)** | Full Python + Node + Swift + `pyflakes` + external leakage scan | `python3 -m unittest discover -s tests`, `node --test tests/*.js`, `python3 -m pyflakes` on changed `.py` files, `swiftc` check, and external redline leakage check all pass 100%. |
