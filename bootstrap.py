#!/usr/bin/env python3
"""Double-click entry: reuse the authenticated local controller, or start it."""
import json
import os
from pathlib import Path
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
CONTROLLER_VERSION='1.7.5'
OPENER=build_opener(ProxyHandler({}))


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


def running_info(*, required_version=None, required_star=False, required_debian=False, required_source=None):
    path=STATE/'server.json'
    if pcompat.is_reparse_or_symlink(path) or not path.exists():return None
    try:
        s=path.stat()
        if not pcompat.is_owned_private_stat(s, is_dir=False, path=path):return None
        info=json.loads(path.read_text(encoding='utf-8'))
        if type(info) is not dict:return None
        if info.get('app')!='gold-vm-manager' or type(info.get('port')) is not int or info['port']!=PORT:return None
        if type(info.get('pid')) is not int or info['pid']<=1 or not isinstance(info.get('token'),str):return None
        if pcompat.is_pid_alive(info['pid']) != 'alive':return None
        if required_source is not None:
            argv = process_identity.arguments(info['pid'])
            if not argv or not _matches_required_source(argv, required_source):return None
        base='http://127.0.0.1:'+str(PORT)
        req=Request(base+'/api/state',headers={'Authorization':'Bearer '+info['token'],'Origin':base})
        with OPENER.open(req,timeout=3) as response:data=json.load(response)
        if type(data) is not dict or type(data.get('app')) is not dict:return None
        if data.get('ok') is not True or data['app'].get('name')!='Gold VM Manager':return None
        if required_version is not None and data['app'].get('version') != required_version:return None
        caps = data.get('capabilities')
        debian_ok = isinstance(caps, dict) and (caps.get('debian_vz') is True or caps.get('debian_qemu') is True)
        if required_debian and not debian_ok:return None
        if required_star:
            req=Request(base+'/api/project-star',headers={'Authorization':'Bearer '+info['token'],'Origin':base})
            with OPENER.open(req,timeout=3) as response:feature=json.load(response)
            if type(feature) is not dict or feature.get('ok') is not True or feature.get('repository')!='wbw20000/gold-vm-manager':return None
        return info
    except (OSError,ValueError,URLError):return None


def main():
    if not pcompat.IS_WINDOWS:
        os.umask(0o077)
    if pcompat.is_reparse_or_symlink(STATE):raise SystemExit('Refusing symlinked application state')
    STATE.mkdir(parents=True,mode=0o700,exist_ok=True)
    if pcompat.IS_WINDOWS:
        pcompat.harden_private_path(STATE, is_dir=True)
    s=STATE.stat()
    if not pcompat.is_owned_private_stat(s, is_dir=True, path=STATE):raise SystemExit('Application state must be private')
    info=running_info(required_version=CONTROLLER_VERSION,required_star=True,required_debian=True,required_source=HERE)
    if info is None:
        test=socket.socket()
        pcompat.exclusive_socket_options(test)
        try:
            test.bind(('127.0.0.1',PORT))
        except OSError:
            raise SystemExit('Port 18765 is already in use by a different controller or process; close it normally before using this version')
        finally:test.close()
        logpath=STATE/'controller.log'
        if pcompat.is_reparse_or_symlink(logpath):raise SystemExit('Unsafe controller log path')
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
            info=running_info(required_version=CONTROLLER_VERSION,required_star=True,required_debian=True,required_source=HERE)
            if info:break
            time.sleep(.2)
        if info is None:raise SystemExit('Controller did not become ready; see private controller.log')
    url='http://127.0.0.1:'+str(PORT)+'/#token='+info['token']
    if '--emit-url' in sys.argv[1:]:
        # Only the native wrapper consumes this captured pipe; never write it to logs.
        print(url)
    elif '--browser' in sys.argv[1:] or pcompat.IS_WINDOWS:
        # On Windows, prefer launching GoldVMManager.exe if present unless --browser explicitly requested.
        win_exe = HERE.parent / 'GoldVMManager.exe'
        if pcompat.IS_WINDOWS and '--browser' not in sys.argv[1:] and win_exe.is_file():
            subprocess.Popen([str(win_exe)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print('Opened native Gold VM Manager (WebView2); no external browser required')
        else:
            webbrowser.open(url)
            print('Opened Gold VM Manager in default browser')
    else:
        subprocess.run(['/usr/bin/open','/Applications/Gold VM 管理器.app'],check=True)
        print('Opened native Gold VM Manager; no Terminal or external browser required')

if __name__=='__main__':main()
