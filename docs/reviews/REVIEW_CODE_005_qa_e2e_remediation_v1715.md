# REVIEW_CODE_005: Gold VM Manager v1.7.15 QA E2E Remediation (`cb743bf..a418de7`)

- **Branch / Commit Range**: `fix/plan-005-qa-remediation`, `git diff cb743bf..a418de7` (`HEAD` `a418de7`)
- **Specifications Audited Against**:
  - `docs/plans/PLAN_005_qa_e2e_remediation_v1715.md` (v3)
  - `docs/reviews/REVIEW_PLAN_005_v3_spotcheck.md`
- **Commercial Isolation**: Zero commercial-only identifiers, private repository names, private paths, or internal workflow names appear in code, tests, or this report.

## Verdict: **PASS (Post-Remediation)**

> **Remediation Verified (2026-12-09)**: Fixed both `CR-M1` (`static/addon-bridge.js` standard DOM row removal via `Array.from(...)/remove()` + `clearBindTransientUI()` on bind success, and `tests/test_addon_bridge_ui.js` read-only `HTMLCollection`-like mock asserting `orphan-box.hidden === true`) and `CR-L1` (`NativeApp.swift:drainBounded` tail-preserving bounded ring). Re-verified `node --test tests/*.js`, Python T-005 & core suites, `swiftc -typecheck`, and `commercial/check_opensource_redline.sh`.

All Python/Swift/Debian/Diagnostics/Symlink/First-Screen backend & concurrency invariants in `cb743bf..HEAD` are implemented cleanly and match `PLAN_005` v3.

---

## Findings Summary

| ID | Severity | Location | Summary |
|---|---|---|---|
| **CR-M1** | **Medium** | `static/addon-bridge.js:525-536` (and `L388-396`) | `releaseOrphan` guards row removal behind `Array.isArray(olist.children)` and assigns `olist.children = remaining`. In a real browser DOM (`WKWebView`), `Element.children` is a read-only `HTMLCollection` (`Array.isArray(...) === false`), so released orphan rows and `#addon-orphan-box` are **never** removed/hidden in production. |
| **CR-L1** | **Low** | `NativeApp.swift:90-101` | `drainBounded` retains the **first** 8 KiB of stderr and discards bytes beyond 8 KiB while draining to EOF. Safe for `bootstrap.py` (which emits `GVM_BOOTSTRAP_ERROR=` immediately before exit), but any >8 KiB stderr warning before the marker would cause fallback to the generic message. |
| **CR-L2** | **Low (Release Gate)** | `README.md:7,45-46,60-62,87,89`, `README.en.md:7,47-48,60-62,87,89` | Per `PLAN_005` §4 & `REVIEW_PLAN_005_v3_spotcheck.md` `S-1`, `v1.7.15` / `v1.0.5` download links and auto-install version claims must not be published/merged until `gold-vm-manager v1.7.15` `.dmg` is built, hashed, and released and downstream `v1.0.5` pins its SHA-256. |

---

## Detailed Findings

### [Medium] CR-M1: `releaseOrphan` DOM cleanup is dead code in real browsers (`static/addon-bridge.js:525-536`)

- **Evidence**:
  - `static/addon-bridge.js:525-536`:
    ```js
    const olist = $('orphan-list');
    if (olist && Array.isArray(olist.children)) {
      const remaining = [];
      for (const ch of olist.children) {
        if (ch?.dataset?.alias !== alias) remaining.push(ch);
      }
      olist.children = remaining;
      if (typeof olist.textContent === 'string' && !remaining.length) {
        const obox = $('orphan-box');
        if (obox) obox.hidden = true;
      }
    }
    ```
  - `static/addon-bridge.js:388-396`: On `bind-vm` success, `lastConflict = null;` is cleared, but `clearBindTransientUI()` is not called (so `#addon-orphan-box` and `#addon-unbind-force-box` are not hidden).
  - `tests/test_addon_bridge_ui.js:24`: Fake DOM `makeEl()` initializes `children: []` as a plain mutable JavaScript `Array`, allowing the test to pass despite the browser incompatibility.
- **Impact**:
  - In `WKWebView` (and any standard browser), `olist.children` is an `HTMLCollection` (and `Element.prototype.children` is read-only). `Array.isArray(olist.children)` always evaluates to `false`, so clicking **「释放此占用」** succeeds on the backend and shows a toast, yet the released orphan row and `#addon-orphan-box` remain visible on screen—even after all orphans are released and even after a subsequent `bind-vm` succeeds.
- **Required Fix**:
  1. In `static/addon-bridge.js:525-536`, support standard DOM nodes (`Array.from(olist.children || [])` + `ch.remove()` when `typeof ch.remove === 'function'`, falling back to array replacement only when `Array.isArray(olist.children)`), and hide `#addon-orphan-box` when `olist.children.length === 0`.
  2. On `bind-vm` success (`static/addon-bridge.js:388-396`), hide `#addon-orphan-box` and `#addon-unbind-force-box` (or call `clearBindTransientUI()` before showing `#addon-bind-result`).
  3. Update `tests/test_addon_bridge_ui.js` to also verify row removal via `child.remove()` / non-Array `HTMLCollection`-like `children` so the regression cannot recur.

### [Low] CR-L1: `NativeApp.swift:drainBounded` keeps head 8 KiB rather than tail (`NativeApp.swift:90-101`)

- **Evidence**: `NativeApp.swift:96-98` appends `chunk.prefix(maxBytes - buf.count)` while `buf.count < maxBytes`, then drains remaining bytes to EOF without storing them.
- **Assessment**: Works cleanly with `bootstrap.py` because `bootstrap.py` writes `GVM_BOOTSTRAP_ERROR=...` immediately before `SystemExit`. If a future Python/dyld warning ever emits >8 KiB on stderr before `GVM_BOOTSTRAP_ERROR=`, `parseBootstrapErrorMessage` would miss the trailing marker and fall back to `"本机服务未就绪..."`. Optional hardening: keep a bounded tail ring or scan line-by-line during drain for `GVM_BOOTSTRAP_ERROR=`.

### [Low / Release Ordering] CR-L2: `README.md` / `README.en.md` `v1.7.15` & `v1.0.5` claims (`S-1`)

- **Evidence**: `README.md:7,45-46,60-62,87,89` and `README.en.md:7,47-48,60-62,87,89` remove the unsupported `--effort` and `opus` default claims (`L62`, matching `PLAN_005` §2.7) and bump links to `v1.7.15` / `v1.0.5` (passing `tests/test_clipboard_defaults.py:TestReleaseVersionConsistency`).
- **Release Gate (`S-1`)**: Keep the §4 release-ordering invariant in Step 5/6: publish and SHA-256-verify `gold-vm-manager v1.7.15` `.dmg` before any downstream `v1.0.5` installer pins its hash or goes live.

---

## Audit Verification Matrix

### 1. Concurrency & Locking (`addon_bridge.py`, `manager.py`) — **PASS**

- **`_run_entry` never holds `self.lock`, `manager.lock`, or `debian.lock`**: Verified all callers in `addon_bridge.py` (`_probe_entry_status_strict` L982, `_get_entry_status` L1010, `_install_worker` L1493, `configure_hosts` L1530, `check_update` L1537, `apply_update` L1564, `remove_vm_alias` L1628, `unbind_vm_alias` L1767, `release_orphan_guest` L1824, `bind_vm` L1973/2015/2079). None execute inside `with self.lock:`.
- **`manager.delete_vm` (`manager.py:558-574`) & `manager.debian_delete` (`manager.py:1275-1289`)**: Both call `self.addon.remove_vm_alias(...)` strictly **after** `vm_deletion.start` / `self._debian_call(self.debian.delete_vm, ...)` and strictly outside `manager.lock` and `debian.lock`.
- **ABA guard (`_alias_ops` + `_alias_cond`) & bounded delete wait (`S-3`)**:
  - `addon_bridge.py:851-852`: `self._alias_ops = set()`, `self._alias_cond = threading.Condition(self.lock)`.
  - `bind_vm` (`L1961-1967, 2113-2116`), `unbind_vm_alias` (`L1722-1729, 1792-1795`), and `release_orphan_guest` (`L1803-1809, 1841-1844`) reject concurrent ops on the same guard key with `409 alias_operation_in_progress` and discard + `notify_all()` in `finally`.
  - `remove_vm_alias` (`L1600-1666`): waits boundedly up to `min(float(wait_timeout), 20.0)` seconds on `_alias_ops` / `_install_lock`, returns `{'removed': False, 'alias': None, 'addon_warning_code': 'alias_cleanup_deferred'}` without raising after erase, and holds `vm_key` in `_alias_ops` during its own `guest-release` + alias cleanup (`S-3` closed).
- **Strict 12s probe vs cached 5s UI polling (`S-4`)**:
  - `_probe_entry_status_strict()` (`addon_bridge.py:979-993`) uses `timeout=12`, never reads `_status_cache`, never swallows probe errors.
  - `_get_entry_status()` (`addon_bridge.py:995-1020`) keeps `STATUS_CACHE_TTL_SECONDS = 5.0` and `timeout=5` for UI polling.
  - `_run_entry()` (`addon_bridge.py:932-935`) distinguishes `ep.is_symlink()` (`500 unsafe_entry_permissions`) before `not ep.is_file()` (`404 addon_not_installed`).

### 2. H-2 Logic & Validation (`addon_bridge.py`, `manager.py`, `static/addon-bridge.js`, `static/app.js`) — **PASS (except CR-M1)**

- **7 mandatory fields (`addon_bridge.py:782-803`)**: `_validate_guest_release_result` enforces `isinstance(res, dict)`, `res.get('ok') is True`, `type(protocol) is int and protocol == 1`, `guest == alias` (exact case), `action in ('disabled', 'already_disabled', 'removed', 'not_registered')`, `type(still_occupies_slot) is bool`, `type(occupied_count) is int and 0 <= occupied_count <= 1024`, `type(max_enabled_guests) is int and 1 <= max_enabled_guests <= 64`, stripping all extra fields.
- **Post-prepare rollback (`addon_bridge.py:2018-2099`)**: Failures after live `bind-prepare` when `not had_alias_before` execute best-effort `guest-release --protocol 1 --guest <alias> --reason bind_rollback --json` outside `self.lock` and attach `rollback_warning_code` if rollback warns.
- **`orphaned_guests` & `release-orphan` (`addon_bridge.py:1691-1719, 1797-1844`)**: `_rebuild_limit_details` sanitizes aliases via `SAFE_ALIAS_RE.fullmatch` (cap 16), validates bounded ints (`type is int`), computes `orphaned_guests` via `casefold()` while preserving exact guest casing; `release_orphan_guest` gates on `'guest_release_v1'` (`409 legacy_extension_manual_slot_release`), checks `casefold()` against local aliases (`409 alias_is_bound`), and passes case-preserving `alias` to `--guest`.
- **Delete `--force` (`addon_bridge.py:1628-1631`)**: Passes `--reason delete --force --json`; `static/index.html:254` and `static/debian.js:940` explain that pending work is moved aside and never deleted.
- **`still_occupies_slot=true` wording (`addon_bridge.py:1638,1789,1838`, `static/addon-bridge.js:485-486,522-523`, `static/app.js:1121-1125`, `static/debian.js:951-955`)**: Returns `slot_still_occupied` and UI avoids "released"/"已释放".
- **Strict `force` bool validation (`manager.py:433-434,456-457`, `addon_bridge.py:1720-1721,1800-1801`)**: `type(force) is not bool` rejected with `400`.
- **Bug**: See **CR-M1** (`static/addon-bridge.js:525-536`).

### 3. H-3, M-3, M-4, M-5, M-6, L-5, L-6 — **PASS**

- **H-3 (`debian_engine.py`, `debian_builder.py`, `static/debian.js`)**:
  - Single precedence `request > env [300, 7200] > platform default (3600 TCG-dev else 1800)` in `debian_engine.py:1042-1047` and `debian_builder.py:372-393`.
  - Strict `type(build_timeout_seconds) is int and 300 <= build_timeout_seconds <= 7200` in `debian_engine.py:978-981` (rejects `bool`, `str`, `None`, out-of-range); `--build-timeout` CLI check in `debian_builder.py:2286-2293` exits `2` on out-of-range.
  - `_report_progress(..., timeout_seconds=...)` (`debian_builder.py:593,617-618`) persists `timeout_seconds`.
- **M-3 & M-4 (`debian_engine.py`, `static/debian.js`)**:
  - `golden_operation` exposed top-level in `debian_engine.state()` (`L907-912`), allowlisted to `('prepare-ensure-tools', 'prepare-import', 'build-golden')`.
  - `static/debian.js` raises `timeoutMs` to `900000` for both `ensure-tools` (`L500`) and `import` (`L610`), disables conflicting triggers on `goldenBusy`, and starts `startGoldenRecoveryPolling()` on `timeout`/`busy` (`L335-347, 503-509, 570-576, 614-620`).
  - Stray `if act == 'open-vnc' ...:` removed from `create_vm` (`debian_engine.py:1276-1279`).
  - `ast.parse` + `symtable` undefined-name scan across all 9 modified `.py` files found zero undefined identifiers.
- **M-5 (`NativeApp.swift`, `bootstrap.py`)**:
  - Concurrent `DispatchGroup` pipe drain via `FileHandle.read(upToCount: 4096)` (`NativeApp.swift:90-101, 191-205`), zero manual fd `close()`.
  - `parseBootstrapErrorMessage` strips C0/C1 controls and Unicode bidi/format chars (`L103-116`), matches strict regex (`L121`), and renders fixed plain-text Chinese templates (`L140-156`) with zero raw stderr/token exposure.
- **M-6 (`manager.py`, `static/index.html`, `static/diagnostics.js`, `static/debian.js`)**:
  - `manager.py:260-273` reads `eng.get('helper_ready')` and `eng.get('golden_ready')`, gating `qemu_ready`, `ovmf_ready`, `whpx_available` on `if pcompat.IS_WINDOWS:`.
  - `#diag-include-runtime-logs` (`static/index.html:294-297`) is unchecked by default and never persisted; `openDialog` resets it (`static/diagnostics.js:254-260`); sidebar, addon, and Debian buttons open `#diagnostics-dialog` instead of bypassing it.
- **L-5 & L-6 (`managed_registry.py`, `debian_registry.py`, `manager.py`, `bootstrap.py`, `static/app.js`)**:
  - `SymlinkPathError(ValueError)` raised by `safe_path` (`managed_registry.py:28-30,41`) keeps all `except ValueError` handlers fail-closed; `debian_registry.load_debian_registry` (`L93-99`), `manager.bases` (`L536-542`), and `manager._inventory_tart` (`L710-716`) map it to `409 symlink_home_unsupported` with neutral guidance; `bootstrap.py:26-28,111-112` emits `symlink_state`.
  - `L-6a`: `autoOpen: false` in `static/app.js:1214`.
  - `L-6b`: Filter applied ONLY in `manager.state()` (`L1009-1029`), leaving `bases()` and `registered_bases()` untouched, with fail-visible fallback (`config_vms = None`) when `_load_config()` raises `AppError`.

---

## Automated Checks Observed

- `node --test tests/*.js`: **85/85 passed** (`0` failed).
- `swiftc -typecheck -swift-version 5 -parse-as-library -target arm64-apple-macos14.0 -sdk "$(xcrun --sdk macosx --show-sdk-path)" NativeApp.swift GuestInitialization.swift`: **exit 0**.
- Python `ast.parse` + `symtable` undefined-name check on all 9 modified `.py` files (`addon_bridge.py`, `bootstrap.py`, `debian_artifacts.py`, `debian_builder.py`, `debian_engine.py`, `debian_registry.py`, `install_app.py`, `managed_registry.py`, `manager.py`): **0 undefined names** (`pyflakes` module not installed in `/Library/Developer/CommandLineTools/usr/bin/python3`).
- Targeted PLAN_005 Python tests (`test_addon_bridge`, `test_bootstrap` incl. real Swift harness compile+run, `test_debian_builder_and_launcher`, `test_debian_engine`, `test_diagnostics`, `test_manager`, `test_clipboard_defaults`): **all PLAN_005 suites passed**; in `test_host_tools` (`242/243` passed), 1 pre-existing environment-sensitive test (`tests/test_host_tools.py:539`) failed because `TMPDIR` on this host is under `/private/var/folders/`.
- Full `python3 -m unittest discover -s tests`: **968 passed, 9 skipped, 100 errors, 1 failure** — the 100 errors in `test_discard_state`, `test_runtime_shares`, and `test_vm_deletion` were caused by host `$HOME/Library/Application Support/GoldVMManager/registry.json` retiring `gold`/`gold-backup` on this machine; re-running those 3 suites under a clean canonical `HOME` passed **82/82**.
- Commercial leakage scan (`git diff origin/main..a418de7 -- ':(exclude)docs/'`): **0 commercial leaks** (only generic sample VM name `linux-1` in `tests/test_addon_bridge_ui.js`).
