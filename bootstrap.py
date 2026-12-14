#!/usr/bin/env python3
"""Double-click entry: reuse the authenticated local controller, or start it."""
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from urllib.error import URLError
from urllib.request import Request, urlopen, ProxyHandler, build_opener
import webbrowser

import platform_compat as pcompat
import process_identity

HERE=Path(__file__).resolve().parent
HOME=Path.home()
STATE=pcompat.default_state_dir(HOME)
PORT=18765
CONTROLLER_VERSION='1.7.19'
# Monotonic positive release build number; must equal install_app CFBundleVersion,
# windows/installer.iss MyAppBuildNumber and the csproj FileVersion 4th segment.
BUILD_NUMBER = 35
OPENER=build_opener(ProxyHandler({}))
_VERSION_RE = re.compile(r'^[0-9]{1,3}(?:\.[0-9]{1,3}){2}$')


def _has_symlink_ancestor(path):
    p = Path(path)
    return any(pcompat.is_reparse_or_symlink(parent) for parent in (p,) + tuple(p.parents))


def _emit_bootstrap_error(code_key, *, version=None, message=''):
    line = f'GVM_BOOTSTRAP_ERROR={code_key}'
    if isinstance(version, str) and _VERSION_RE.fullmatch(version):
        line += f';version={version}'
    print(line, file=sys.stderr, flush=True)
    raise SystemExit(message or line)


def _matches_required_source(argv, required_source):
    expected = str(Path(required_source) / 'manager.py')
    # Accept manager.py directly after python flags (-E / -s / -B).
    idx = 1
    while idx < len(argv) and argv[idx] in ('-E', '-s', '-B'):
        idx += 1
    if idx >= len(argv):
        return False
    if pcompat.IS_WINDOWS:
        return os.path.normcase(argv[idx]) == os.path.normcase(expected)
    return argv[idx] == expected


def running_info(*, required_version=None, required_star=False, required_debian=False, required_source=None,
                 required_build=None):
    path=STATE/'server.json'
    if pcompat.is_reparse_or_symlink(path) or not path.exists():return None
    try:
        s=path.stat()
        if not pcompat.is_owned_private_stat(s, is_dir=False, path=path):return None
        info=json.loads(path.read_text(encoding='utf-8'))
        if type(info) is not dict:return None
        if info.get('app')!='gold-vm-manager' or type(info.get('port')) is not int or info['port']!=PORT:return None
        if type(info.get('pid')) is not int or info['pid']<=1 or not isinstance(info.get('token'),str) or not info['token']:return None
        if not isinstance(info.get('instance'),str) or not info['instance']:return None
        if pcompat.is_pid_alive(info['pid']) != 'alive':return None
        if required_source is not None:
            argv = process_identity.arguments(info['pid'])
            if not argv or not _matches_required_source(argv, required_source):return None
        base='http://127.0.0.1:'+str(PORT)
        # Handshake via /api/health + instance check so a stuck/unavailable Tart binary
        # never blocks launching the App or Debian control plane.
        req=Request(base+'/api/health',headers={'Origin':base})
        with OPENER.open(req,timeout=3) as response:data=json.load(response)
        if type(data) is not dict or data.get('ok') is not True:return None
        if data.get('app')!='gold-vm-manager' or data.get('instance')!=info['instance']:return None
        if required_version is not None and data.get('version') != required_version:return None
        # A hotfix controller with the same version but a different (or missing) build
        # number must never be silently reused; fall through to port_conflict_gvm.
        if required_build is not None and (type(data.get('build_number')) is not int or data['build_number'] != required_build):
            return None
        caps = data.get('capabilities')
        debian_ok = isinstance(caps, dict) and (caps.get('debian_vz') is True or caps.get('debian_qemu') is True)
        if required_debian and not debian_ok:return None
        if required_star:
            req=Request(base+'/api/project-star',headers={'Authorization':'Bearer '+info['token'],'Origin':base})
            with OPENER.open(req,timeout=3) as response:feature=json.load(response)
            if type(feature) is not dict or feature.get('ok') is not True or feature.get('repository')!='wbw20000/gold-vm-manager':return None
        return info
    except (OSError,ValueError,URLError):return None


def _port_conflict_error():
    base='http://127.0.0.1:'+str(PORT)
    try:
        req=Request(base+'/api/health',headers={'Origin':base})
        with OPENER.open(req,timeout=2) as response:data=json.load(response)
        if isinstance(data,dict) and data.get('app')=='gold-vm-manager':
            old_ver=data.get('version') if isinstance(data.get('version'), str) else None
            raw_build=data.get('build_number')
            old_build=raw_build if type(raw_build) is int and 0 < raw_build <= 65535 else None
            msg = (
                f'Port {PORT} is already in use by an older or mismatched Gold VM Manager controller '
                f'(version {old_ver or "unknown"} build {old_build if old_build is not None else "unknown"}, '
                f'expected {CONTROLLER_VERSION} build {BUILD_NUMBER}); close it normally before using this version'
            )
            return 'port_conflict_gvm', old_ver, msg
    except (OSError,ValueError,URLError):
        pass
    return (
        'port_conflict_other',
        None,
        f'Port {PORT} is already in use by another program (not Gold VM Manager); '
        'stop the conflicting local service before launching Gold VM Manager',
    )


def _port_conflict_message():
    return _port_conflict_error()[2]


def main():
    if not pcompat.IS_WINDOWS:
        os.umask(0o077)
    if _has_symlink_ancestor(HOME) or _has_symlink_ancestor(STATE):
        _emit_bootstrap_error('symlink_state', message='Refusing symlinked home or application state')
    STATE.mkdir(parents=True,mode=0o700,exist_ok=True)
    if pcompat.IS_WINDOWS:
        pcompat.harden_private_path(STATE, is_dir=True)
    s=STATE.stat()
    if not pcompat.is_owned_private_stat(s, is_dir=True, path=STATE):
        _emit_bootstrap_error('state_not_private', message='Application state must be private')
    info=running_info(required_version=CONTROLLER_VERSION,required_star=True,required_debian=True,required_source=HERE,
                      required_build=BUILD_NUMBER)
    if info is None:
        test=socket.socket()
        pcompat.exclusive_socket_options(test)
        try:
            test.bind(('127.0.0.1',PORT))
        except OSError:
            code_key, old_ver, msg = _port_conflict_error()
            _emit_bootstrap_error(code_key, version=old_ver, message=msg)
        finally:test.close()
        logpath=STATE/'controller.log'
        if pcompat.is_reparse_or_symlink(logpath):
            _emit_bootstrap_error('symlink_state', message='Unsafe controller log path')
        if pcompat.IS_WINDOWS:
            if not logpath.exists():
                lfd = pcompat.open_nofollow(logpath, os.O_WRONLY | os.O_CREAT, 0o600)
                os.close(lfd)
            pcompat.harden_private_path(logpath, is_dir=False)
        python_exe = sys.executable if pcompat.IS_WINDOWS else '/usr/bin/python3'
        py_flags = ['-E', '-s', '-B'] if pcompat.IS_WINDOWS else ['-B']
        with logpath.open('a',encoding='utf-8') as log:
            env=pcompat.clean_subprocess_env()
            subprocess.Popen([python_exe,*py_flags,str(HERE/'manager.py'),'--port',str(PORT)],
                             cwd=str(HERE),env=env,stdin=subprocess.DEVNULL,stdout=log,
                             stderr=subprocess.STDOUT,**pcompat.popen_detached_kwargs())
        deadline=time.monotonic()+12
        while time.monotonic()<deadline:
            info=running_info(required_version=CONTROLLER_VERSION,required_star=True,required_debian=True,required_source=HERE,
                              required_build=BUILD_NUMBER)
            if info:break
            time.sleep(.2)
        if info is None:
            _emit_bootstrap_error('controller_not_ready', message='Controller did not become ready; see private controller.log')
    url='http://127.0.0.1:'+str(PORT)+'/#token='+info['token']
    if '--emit-url' in sys.argv[1:]:
        # Only the native wrapper consumes this captured pipe; never write it to logs.
        print(url)
        if '--emit-native-nonce' in sys.argv[1:] and isinstance(info.get('native_nonce'), str) and info['native_nonce']:
            print('NATIVE_NONCE=' + info['native_nonce'])
    elif pcompat.IS_WINDOWS:
        # On Windows, launch native WebView2 shell only; never leak #token= into default browser history (P2-9).
        win_exe = HERE.parent / 'GoldVMManager.exe'
        if win_exe.is_file():
            subprocess.Popen([str(win_exe)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print('Opened native Gold VM Manager (WebView2); no external browser required')
        else:
            raise SystemExit(
                'GoldVMManager.exe not found next to app/; install Gold VM Manager and Microsoft Edge WebView2 Runtime'
            )
    elif '--browser' in sys.argv[1:]:
        webbrowser.open(url)
        print('Opened Gold VM Manager in default browser')
    else:
        subprocess.run(['/usr/bin/open','/Applications/Gold VM 管理器.app'],check=True)
        print('Opened native Gold VM Manager; no Terminal or external browser required')

if __name__=='__main__':main()
