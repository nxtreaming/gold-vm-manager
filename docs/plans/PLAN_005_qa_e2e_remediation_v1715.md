# PLAN_005: Gold VM Manager v1.7.15 — Real-User E2E Defect Remediation & UX Hardening

- **Target Repository**: `gold-vm-manager` (open-source public repository)
- **Target Release**: `v1.7.15` (following `v1.7.14`, branch `fix/plan-005-qa-remediation`)
- **Date**: 2026-12-09
- **Commercial Isolation**: This document specifies **only** open-source `gold-vm-manager` and generic protocol-v1 extension bridge (`addon_bridge.py`) contracts. It contains **zero** commercial-only identifiers, private workflow internals, or proprietary paths.

---

## 1. Objectives & Defect Mapping

Following real-user end-to-end verification of `v1.7.14` (macOS Apple Silicon arm64, `WKWebView` real DOM clicks, Debian 13 VZ + Tart macOS flows, and protocol-v1 signed extension bridge), this plan resolves **all** open-source defects found without regressing existing security invariants:

| Defect ID | Severity | Component(s) | Summary of Defect |
|---|---|---|---|
| **H-2** | High | `addon_bridge.py`, `manager.py`, `static/addon-bridge.js` | Unbinding an alias (`unbind_vm_alias`) or deleting a VM (`remove_vm_alias`) only removes `addon_aliases.json` and never invokes extension `entry.py` to release the occupied guest slot; meanwhile `bind_vm` collapses `dry-run` `guest_limit_exceeded` (and other structured extension errors) into generic `HTTP 500` `"信箱路径预检失败"`. |
| **H-3** | High | `debian_engine.py`, `debian_builder.py`, `static/debian.js`, `static/index.html` | Debian 13 golden image build hardcodes `DEFAULT_BUILD_TIMEOUT_SECONDS = 1800`; on slow/retry proxies (e.g., dual `claude-desktop` APT download at ~0.3 MiB/s), builds reliably hit 88% timeout with no UI option to choose a longer timeout (`3600s` / `5400s`). |
| **M-3** | Medium | `static/debian.js` (and `debian_engine.py`) | `handlePrepareTools` calls `POST /api/debian/golden/prepare` (`ensure-tools`) with `timeoutMs: 180000` (3 min), whereas clean first-run download of Podman pkg (~77 MB) + `mihomo` (~21 MB) takes ~411s; premature client timeout leaves background work active and causes subsequent clicks to hit `HTTP 409 busy`. |
| **M-4** | Medium | `debian_engine.py` | `create_vm` contains a stray copy-pasted check `if act == 'open-vnc' ...:` referencing undefined `act`, causing concurrent duplicate `create_vm` requests to raise `NameError` (`HTTP 500 internal_error`) instead of `HTTP 409 busy`. |
| **M-5** | Medium | `NativeApp.swift` | `connect()` assigns `p.standardError = FileHandle.nullDevice` when spawning `bootstrap.py --emit-url`, discarding actionable port/version-conflict diagnostics on stderr when an older instance owns `:18765`. |
| **M-6** | Medium | `manager.py`, `diagnostics.py`, `static/diagnostics.js`, `static/index.html` | `export_diagnostics()` reads non-existent `dstate['engine']['ready']` and `dstate['golden']` keys (actual keys in `debian_artifacts.golden_status()` are `dstate['engine']['helper_ready']` and `dstate['engine']['golden_ready']`) and unconditionally includes Windows-only keys (`qemu_ready`, `ovmf_ready`, `whpx_available`) on macOS; UI also lacks a clear checkbox for `include_runtime_logs`. |
| **L-5** | Low | `managed_registry.py`, `debian_registry.py`, `manager.py` | Rejecting symlinked `HOME` / `STATE_DIR` paths (e.g. `/tmp -> /private/tmp`) produces misleading errors (`"不可读或已损坏"` 500 or `"tart_unavailable"` 409) instead of explaining that symlinked home/state directories are unsupported and suggesting the canonical path. |
| **L-6** | Low | `static/app.js`, `managed_registry.py`, `manager.py` | (a) `static/app.js` passes `autoOpen: true` to `GoldProjectStar.mount`, blocking the first screen with a modal dialog; (b) `managed_registry.registered_bases()` unconditionally emits unretired legacy names (`gold`, `gold-backup`, `gold-fresh`) as `missing` sidebar VM cards on brand-new installations that have never created them. |

---

## 2. Data Structures & Interface Contracts

### 2.1 Protocol-v1 Extension Slot-Release Contract (`addon_bridge.py` <-> `entry.py`)
1. **New Protocol-1 Subcommand (`guest-release`)**:
   - Invoked by `addon_bridge.py` when unbinding or deleting a bound VM:
     ```text
     <python> -B <entry.py> guest-release --protocol 1 --guest <alias> --reason <unbind|delete> [--force] --json
     ```
   - Expected JSON response schema (strictly validated; untrusted strings sanitized before display):
     ```json
     {
       "ok": true,
       "protocol": 1,
       "guest": "<alias>",
       "action": "disabled | removed | not_registered",
       "occupied_count": 1,
       "max_enabled_guests": 2
     }
     ```
   - Structured failure response schema (`exit != 0` or `ok == false`):
     ```json
     {
       "ok": false,
       "protocol": 1,
       "error_code": "guest_has_uncollected | guest_has_inflight | guest_lock_timeout | guest_release_failed",
       "error": "<human-readable message>",
       "occupied_guests": ["vm-alpha", "vm-beta"],
       "max_enabled_guests": 2
     }
     ```
2. **Backward Compatibility with Pre-v1.0.5 Extensions**:
   - If `<entry.py>` exits `2` (`argparse` unrecognized subcommand `'guest-release'`) or outputs `"invalid choice"` for `guest-release`:
     - Log a sanitized warning (`legacy_extension_no_guest_release`) and proceed with local `addon_aliases.json` removal so users running an older signed extension are never wedged.
     - Surface `warning_code: "legacy_extension_manual_slot_release"` in the `unbind` JSON response so the UI can remind the user if needed.
3. **Structured Error Propagation in `bind_vm` (`addon_bridge.py`)**:
   - Preserve specific sanitized `error_code` and safe structured `details` from `bind-prepare` (`--dry-run` and live) instead of collapsing to HTTP `500` `"信箱路径预检失败"`:
     - `guest_limit_exceeded` -> HTTP `409`, message: `f"已达到同时启用客机上限（最多 {max_n} 台，当前占用：{names_str}）；请先在列表解绑不用的虚拟机后重试"`, details: `{ "enabled_guests": [...], "occupied_guests": [...], "enabled_count": int, "occupied_count": int, "max_enabled_guests": int }`. (Validate every element of `enabled_guests` / `occupied_guests` against `SAFE_ALIAS_RE`, capped at `<= 16` items; reject/drop malformed strings.)
     - `guest_lock_timeout` -> HTTP `409`, clear busy retry message.
     - `guest_alias_case_conflict` / `duplicate_mailbox` -> HTTP `409`.
     - Other non-zero exits -> HTTP `409` or `502` based on validation class, never misleading `500` when the guest slot policy rejected the request cleanly.
4. **Unbind Payload (`POST /api/addon/mailbox` with `op='unbind-vm'`)**:
   - Allow optional boolean `'force'` (`default: False`) in `allowed_keys` so when `guest-release` refuses due to uncollected results (`409 guest_has_uncollected`), the UI can offer an explicit two-step force-unbind option (still never deleting host mailbox files on disk).

### 2.2 Debian Golden Build Timeout Contract (`H-3`)
- `POST /api/debian/golden/build` (`debian_engine.py:start_golden_build`):
  - Expand `allowed` keys to include optional `'build_timeout_seconds'`.
  - Validation: `type(val) is int and 300 <= val <= 7200` (matching `MIN_BUILD_TIMEOUT_SECONDS = 300`, `MAX_BUILD_TIMEOUT_SECONDS = 7200` in `debian_builder.py`). Wait: `type(val) is int` strictly rejects `bool` (`isinstance(True, int)` pitfall).
  - Precedence: If `payload.get('build_timeout_seconds')` is supplied and valid, pass it via `--build-timeout <N>` (and set in job status JSON as `timeout_seconds`) so `debian_builder.py` uses it unless operator explicitly pinned a lower/override env `GOLD_DEBIAN_BUILD_TIMEOUT_SECONDS` (or document: explicit UI choice overrides default `1800s`; operator env var wins only when UI omitted it—let's make UI parameter explicit when sent, and env var override default!).
  - Default value in UI selector (`static/index.html` / `static/debian.js`): offer presets `1800` (`30 分钟 · 高速直连`), `3600` (`60 分钟 · 推荐/一般代理`), `5400` (`90 分钟 · 慢速节点/APT 重试`) — default selected `3600` in UI (or `1800` backend API default for compatibility). Defaulting UI selector to `3600` prevents the 88% timeout on typical proxy connections while preserving API backward compatibility.

### 2.3 Diagnostics Readiness Schema (`M-6`)
- In `manager.py:export_diagnostics()`:
  ```python
  readiness = {
      'engine_ready': bool(eng.get('helper_ready')),
      'golden_ready': bool(eng.get('golden_ready')),
      'mihomo_ready': bool(eng.get('mihomo_ready')),
      'gvproxy_ready': bool(eng.get('gvproxy_ready')),
  }
  if pcompat.IS_WINDOWS:
      readiness.update({
          'qemu_ready': bool(eng.get('qemu_ready')),
          'ovmf_ready': bool(eng.get('ovmf_ready')),
          'whpx_available': bool(eng.get('whpx_available')),
      })
  ```
- In `diagnostics.py:1248`: check `clean_readiness` only copies keys present as `bool` (already true in L1249!), so omitting Windows keys in `manager.py` on macOS keeps `summary.json` platform-accurate.
- In `static/index.html` & `static/diagnostics.js`: ensure the `"包含 Debian 运行日志（用于排查构建或启动问题，已完成本地脱敏）"` checkbox (`id="diag-include-runtime-logs"`, default unchecked or synced with `includeRuntimeLogs` which already exists in `diagnostics.js:195`!) is rendered cleanly in the diagnostics modal. Let's inspect `static/index.html` & `static/diagnostics.js` during Step 3 so existing element IDs match cleanly.

### 2.4 Legacy Missing VM Cards Filter (`L-6b`)
- `managed_registry.registered_bases(legacy, *, state_dir=None, existing_legacy=None)` (or filtered cleanly in `manager.py:bases()` / `state()`):
  - Keep `allowed_vm_ids()` / security allowlists unchanged where needed, OR distinguish **displayable VM cards** from registered names:
    - Actually inspect how `LEGACY_NAMES` (`gold`, `gold-backup`, `gold-fresh`) are used:
      - If a user HAS an existing legacy VM directory (`vm in existing_tart_vms` or `(VM_BASES[vm]).exists()` or `(VM_ROOT / vm).exists()`), it MUST remain visible in `bases()` and UI!
      - If a user is on a clean machine where `VM_BASES[vm]` does NOT exist AND `tart list` has never seen `vm` (and it has no per-VM shares/config files in `STATE_DIR`), `state()` or `bases()` should NOT fabricate phantom `missing` sidebar cards!
      - Wait: `oneclick.py:312` and security checks still treat `LEGACY_NAMES` as reserved names if referenced, which is safe! Filtering phantom missing legacy cards that exist **neither** in `tart` inventory **nor** in `~/Applications/Gold*Network` **nor** in `registry.json` (`d['vms']`) solves `L-6b` cleanly with zero impact on legacy VM owners!

---

## 3. State Machines & Concurrency Control

### 3.1 Bind / Unbind / Delete State Machine (`H-2`)
```text
[Unbound VM]
   |-- UI bind-vm (acknowledge_write=true) --> dry-run entry.py bind-prepare
   |      |-- error_code=guest_limit_exceeded --> HTTP 409 (preserve details + hints; NO local alias write)
   |      |-- ok=true --> cross-VM overlap check --> share conflict check --> CAS save shares
   |                      --> live entry.py bind-prepare --> persist addon_aliases.json
   |                      --> [Bound VM (active slot in extension)]
   |
[Bound VM]
   |-- UI unbind-vm OR delete_vm / debian_delete -->
   |      1. Look up alias in addon_aliases.json (under lock; do NOT pop yet if unbind can fail on uncollected work!)
   |      2. If alias exists & extension installed:
   |            call entry.py guest-release --protocol 1 --guest <alias> --reason <unbind|delete> [--force]
   |            - For unbind: if extension returns guest_has_uncollected / guest_has_inflight and !force ->
   |              return HTTP 409 (keep local alias & shares intact so user isn't desynced!).
   |            - For delete_vm / debian_delete: disk & VM are already being deleted -> pass --force or log
   |              explicit warning on non-zero return, then ALWAYS clean local alias so registry stays consistent.
   |            - If legacy entry.py lacks guest-release -> warn & proceed with local unbind.
   |      3. Remove alias from addon_aliases.json cleanly (do NOT auto-delete VM shares unless user edits shares;
   |         optional future UX note: clarify in UI that unbinding frees the guest slot; host share entries remain editable).
```
**Lock Order**:
1. Never hold `self.lock` in `addon_bridge.py` while spawning `entry.py` subprocess (`_run_entry` runs outside `self.lock`), preventing lock inversion or head-of-line stalls!
2. Read alias snapshot under `self.lock`, run `_run_entry(...)` unlocked, then re-acquire `self.lock` to conditionally `pop(vm_key)` if the alias still matches (CAS check on alias value).

### 3.2 `debian_engine.py` Concurrent `create_vm` (`M-4`) & `ensure-tools` (`M-3`)
- In `create_vm`: under `with self.lock:`, `if name in self.operations: raise DebianControllerError('此 VM 正在执行操作', 'busy', 409)`. Scan `debian_engine.py` for any other copy-pasted `act` variable outside `_vm_action`.
- In `static/debian.js:handlePrepareTools`:
  - Increase `timeoutMs` from `180000` to `900000` (15 minutes).
  - Display a non-blocking status banner while pending (`"正在下载并校验运行组件（首次约 98 MB，慢速网络可能需要 5–10 分钟）…"`).
  - Note: Backend `prepare_golden(mode='ensure-tools')` already uses `self.operations['__golden__']` under lock; no extra server background thread complexity needed unless download cancellation is required, and 900s cleanly covers the observed 411s first-run duration with >2x headroom.

### 3.3 `NativeApp.swift` Bootstrap Diagnostic Pipe (`M-5`)
- Replace `p.standardError = FileHandle.nullDevice` with an isolated `Pipe()` read up to `8192` bytes (closing write end before `readToEnd()` / `availableData` after `waitUntilExit()` to avoid pipe deadlock on large stderr).
- Wait until `waitUntilExit()` after closing parent's write handle (and read stdout + stderr concurrently using `DispatchGroup` or reading bounded `4096`/`8192` bytes cleanly so neither pipe fills a 64 KB buffer). Actually `bootstrap.py --emit-url` emits at most 1 URL line to stdout and short diagnostics to stderr, yet reading asynchronously or draining bounded pipes before/around `waitUntilExit()` guarantees zero deadlock!
- Sanitize extracted stderr before placing in HTML error page: escape `& < > " '`, strip non-printable control chars, cap to 300 chars, and surface explicit remediation when `"18765"` / `"已运行"` / `"旧版"` appears.

---

## 4. Security Boundaries

1. **Zero Commercial Leakage**: `PLAN_005` and all edits in `gold-vm-manager` use only generic `addon_bridge` / `entry.py --protocol 1` contracts. Pre-commit & final diff checks verify zero third-party or private-repo symbols are introduced into the public repository.
2. **Untrusted Extension Output Sanitization (`addon_bridge.py`)**:
   - `occupied_guests` / `enabled_guests` returned by `entry.py` MUST be filtered through `SAFE_ALIAS_RE.fullmatch(...)` and list length bounded (`<= 16`).
   - Error messages built in `bind_vm` / `unbind_vm_alias` use allowlisted templates parameterized only by validated integers and validated aliases — NEVER pass raw arbitrary stderr or filesystem paths from `entry.py` directly into HTML.
3. **No Arbitrary Subprocess Flags**: `_run_entry` always builds fixed argv lists (`['guest-release', '--protocol', '1', '--guest', alias, ...]`), where `alias` already passed `SAFE_ALIAS_RE`.
4. **Symlink `HOME` Hard-Fail Preserved (`L-5`)**: We MUST NOT relax `managed_registry.safe_path` symlink rejection! Improving error specificity (`symlink_home_unsupported`, HTTP `400`/`409` with canonical-path guidance instead of misreporting `"registry corrupted"` or `"tart_unavailable"`) preserves 100% of the TOCTOU/symlink security guarantee while fixing the misleading diagnostics.
5. **macOS Key Isolation (`M-6`)**: Do not report fake `false` Windows virtualization flags in macOS diagnostics bundles.
6. **Build Timeout Upper Bound (`H-3`)**: Enforce strict `type(val) is int and 300 <= val <= 7200` on `build_timeout_seconds` so an invalid payload cannot disable build timeouts (`0` / `None` / huge int) or pass booleans.

---

## 5. Rollback Strategy

- All changes reside on isolated feature branch `fix/plan-005-qa-remediation` in `gold-vm-manager` (`v1.7.15`).
- Single-PR clean revert (`git revert` or dropping `v1.7.15` tag before promotion) restores `v1.7.14` cleanly:
  - Protocol-v1 `guest-release` is additive and falls back gracefully on older extension packages.
  - `build_timeout_seconds` is optional (omitting it preserves `1800s` behavior).
  - `autoOpen: false` in `github-star.js` mount is a 1-boolean revert; manual `☆ Star 支持项目` button remains functional.
- Cross-repo sequencing rule: `gold-vm-manager` `v1.7.15` `.dmg` MUST be built, signed/verified, published to GitHub Release, and its exact byte size & SHA-256 measured BEFORE any downstream extension installer updates its pinned base hash.

---

## 6. Acceptance Test Matrix

| Check ID | Scope & File | Scenario & Assertion |
|---|---|---|
| **T-005-1 (H-2)** | `tests/test_addon_bridge.py`, `tests/test_addon_bridge_ui.js` | Mock `entry.py` returns `guest_limit_exceeded` (HTTP 409 + validated `occupied_guests` rendered cleanly in UI); `unbind` & `debian_delete` / `delete_vm` invoke `guest-release --protocol 1 --guest <alias>` and release slot before clearing `addon_aliases.json`; `guest_has_uncollected` returns HTTP 409 on non-forced unbind and preserves local alias; legacy `entry.py` without `guest-release` gracefully falls back with warning. |
| **T-005-2 (H-3)** | `tests/test_debian_builder_and_launcher.py`, `tests/test_debian_engine.py`, `tests/test_debian_ui_regressions.js` | `start_golden_build` validates `build_timeout_seconds` (`int` in `[300, 7200]`, rejects `bool`/out-of-range with 400), propagates `--build-timeout` to `debian_builder.py`; UI modal exposes timeout selector (`1800`/`3600`/`5400`). |
| **T-005-3 (M-3)** | `tests/test_debian_ui_regressions.js` | `handlePrepareTools` invokes `/api/debian/golden/prepare` with `timeoutMs >= 900000` (15 min). |
| **T-005-4 (M-4)** | `tests/test_debian_engine.py` | Concurrent `create_vm` with duplicate VM name while `operations[name]` is active returns `DebianControllerError(..., 'busy', 409)` instead of `NameError` (`500`). |
| **T-005-5 (M-5)** | `NativeApp.swift` + Swift compile / script test | `swiftc` syntax/typecheck passes; piped stderr from failing `bootstrap.py --emit-url` surfaces escaped version-conflict guidance in `fail(...)`. |
| **T-005-6 (M-6)** | `tests/test_diagnostics.py`, `tests/test_diagnostics_ui.js` | macOS `export_diagnostics` reads `helper_ready`/`golden_ready` -> sets `engine_ready: true, golden_ready: true` when ready, omits Windows `qemu_ready`/`ovmf_ready`/`whpx_available` on macOS, includes them on Windows; UI exposes `include_runtime_logs` checkbox. |
| **T-005-7 (L-5)** | `tests/test_manager.py`, `tests/test_v1714_regressions.py` | Symlinked `HOME`/`STATE_DIR` returns explicit symlink guidance error code/message instead of misleading `"不可读或已损坏"` or `"tart_unavailable"`. |
| **T-005-8 (L-6)** | `tests/test_github_star_ui.js`, `tests/test_manager.py` | First render does NOT auto-open Star modal (`autoOpen: false`) while sidebar button still opens modal on click; clean empty machine does NOT show phantom `gold`/`gold-backup` `missing` cards, whereas machine with an existing `~/Applications/GoldNetwork` or `tart` VM still displays it. |
| **T-005-9 (Full)** | Full Python + Node + Swift test suite + Isolation scan | `python3 -m unittest discover -s tests` (excluding OS-gated skips) + `node --test tests/*.js` + `swiftc` pass 100%; commercial-leakage grep returns 0 hits. |
