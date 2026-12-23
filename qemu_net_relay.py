"""QEMU stream Ethernet packet relay and QMP client for Windows Debian VMs.

Bridges QEMU's `-netdev socket,connect=127.0.0.1:<relay_port>` (4-byte big-endian
length-prefixed Ethernet frames) to Red Hat `gvproxy --listen-qemu tcp://127.0.0.1:<gv_port>`,
enforcing `DebianPacketPolicy` on every frame in both directions.

Security invariants:
- Loopback (`127.0.0.1`) only.
- One-shot listener accept (listening socket closes immediately after QEMU connects).
- Optional peer PID verification (required on Windows via `GetExtendedTcpTable`) so
  a rogue local process cannot attach to the relay socket before QEMU.
- Strict Ethernet frame length bounds (14..1514 bytes) and bounded send queues.
"""
from __future__ import annotations

from collections import deque
import errno
import json
from pathlib import Path
import selectors
import socket
import struct
import threading
import time
from typing import Callable

import platform_compat as pcompat

MIN_ETH_FRAME_LEN = 14
MAX_ETH_FRAME_LEN = 1514
MAX_PENDING_FRAMES = 512
MAX_RECV_BUFFER = 256 * 1024


class ProtocolError(RuntimeError):
    """Raised when a QEMU stream peer violates length-prefixed Ethernet framing."""


def encode_qemu_frame(frame: bytes) -> bytes:
    """Encode a raw Ethernet frame with QEMU's 4-byte big-endian length prefix."""
    n = len(frame)
    if n < MIN_ETH_FRAME_LEN or n > MAX_ETH_FRAME_LEN:
        raise ProtocolError(f'Ethernet frame length out of bounds: {n}')
    return struct.pack('>I', n) + frame


class QemuStreamDecoder:
    """Incremental decoder for QEMU 4-byte big-endian length-prefixed frames."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, chunk: bytes) -> list[bytes]:
        if not chunk:
            return []
        if len(self._buf) + len(chunk) > MAX_RECV_BUFFER:
            raise ProtocolError('QEMU stream receive buffer overflow')
        self._buf.extend(chunk)
        frames: list[bytes] = []
        offset = 0
        buf_len = len(self._buf)
        while buf_len - offset >= 4:
            frame_len = struct.unpack_from('>I', self._buf, offset)[0]
            if frame_len < MIN_ETH_FRAME_LEN or frame_len > MAX_ETH_FRAME_LEN:
                raise ProtocolError(f'Invalid QEMU Ethernet frame length: {frame_len}')
            if buf_len - offset < 4 + frame_len:
                break
            start = offset + 4
            end = start + frame_len
            frames.append(bytes(self._buf[start:end]))
            offset = end
        if offset:
            del self._buf[:offset]
        return frames


class _SendQueue:
    """Bounded non-blocking TCP send queue; drops excess frames rather than OOMing."""

    def __init__(self, max_frames: int = MAX_PENDING_FRAMES) -> None:
        self._chunks: deque[memoryview] = deque()
        self._max_frames = max_frames
        self.dropped = 0

    def enqueue(self, payload: bytes) -> bool:
        if len(self._chunks) >= self._max_frames:
            self.dropped += 1
            return False
        self._chunks.append(memoryview(payload))
        return True

    def pending(self) -> bool:
        return bool(self._chunks)

    def clear(self) -> None:
        self._chunks.clear()

    def flush(self, sock: socket.socket) -> None:
        while self._chunks:
            head = self._chunks[0]
            try:
                sent = sock.send(head)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS, 10035, 10055):
                    return
                raise
            if sent == 0:
                raise ConnectionResetError('Peer closed during send')
            if sent < len(head):
                self._chunks[0] = head[sent:]
                return
            self._chunks.popleft()


class QemuPacketRelay:
    """Loopback TCP relay enforcing an optional packet policy between QEMU and gvproxy."""

    def __init__(
        self,
        *,
        gvproxy_port: int,
        policy=None,
        expected_peer_pid_fn: Callable[[], int | None] | None = None,
        peer_pid_lookup_fn: Callable[[int, int], int | None] | None = None,
    ) -> None:
        self._gvproxy_port = int(gvproxy_port)
        self._policy = policy
        self._expected_peer_pid_fn = expected_peer_pid_fn
        self._peer_pid_lookup_fn = peer_pid_lookup_fn

        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        pcompat.exclusive_socket_options(self._listener)
        self._listener.bind(('127.0.0.1', 0))
        self._listener.listen(1)
        self._listener.setblocking(False)
        self.listen_port: int = int(self._listener.getsockname()[1])

        self._sel = selectors.DefaultSelector()
        self._sel.register(self._listener, selectors.EVENT_READ, 'accept')

        self._vm_sock: socket.socket | None = None
        self._gv_sock: socket.socket | None = None
        self._vm_dec = QemuStreamDecoder()
        self._gv_dec = QemuStreamDecoder()
        self._to_gv = _SendQueue()
        self._to_vm = _SendQueue()
        self.connected = False
        self.vm_closed = False
        self.vm_closed_at: float | None = None
        self.bytes_from_gv = 0
        self.bytes_from_vm = 0

    def connect_backend(self, timeout: float = 15.0, *, expected_backend_pid: int | None = None) -> None:
        """Connect to gvproxy's `--listen-qemu tcp://127.0.0.1:<gvproxy_port>`, verifying owner PID on Windows."""
        deadline = time.monotonic() + timeout
        last_err: OSError | None = None
        while time.monotonic() < deadline:
            if expected_backend_pid is not None and pcompat.IS_WINDOWS:
                if not pcompat.verify_loopback_listener_pid(expected_backend_pid, self._gvproxy_port):
                    time.sleep(0.05)
                    continue
            try:
                sock = socket.create_connection(('127.0.0.1', self._gvproxy_port), timeout=1.0)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setblocking(False)
                self._gv_sock = sock
                self._sel.register(sock, selectors.EVENT_READ, 'gv')
                return
            except OSError as exc:
                last_err = exc
                time.sleep(0.05)
        raise RuntimeError(f'Failed to connect to gvproxy QEMU port {self._gvproxy_port}: {last_err}')

    def _update_interest(self, sock: socket.socket, tag: str, write_needed: bool) -> None:
        events = selectors.EVENT_READ | (selectors.EVENT_WRITE if write_needed else 0)
        try:
            key = self._sel.get_key(sock)
            if key.events != events:
                self._sel.modify(sock, events, tag)
        except KeyError:
            pass

    def _accept_vm(self) -> None:
        assert self._listener is not None
        try:
            conn, peer = self._listener.accept()
        except BlockingIOError:
            return
        peer_ip, peer_port = peer[0], int(peer[1])
        if peer_ip != '127.0.0.1':
            conn.close()
            raise RuntimeError('Rejected non-loopback QEMU netdev peer')

        # Enforce peer PID binding when available (mandatory on Windows; fail closed if expected PID unset).
        if callable(self._peer_pid_lookup_fn):
            expected_pid = self._expected_peer_pid_fn() if callable(self._expected_peer_pid_fn) else None
            if expected_pid is None:
                conn.close()
                raise RuntimeError('Rejected QEMU netdev connection before child PID was bound')
            actual_pid = self._peer_pid_lookup_fn(self.listen_port, peer_port)
            if actual_pid != expected_pid:
                conn.close()
                raise RuntimeError(
                    f'Rejected unauthorized QEMU netdev peer PID {actual_pid} (expected {expected_pid})'
                )

        # One-shot accept: immediately close listening socket!
        self._sel.unregister(self._listener)
        self._listener.close()
        self._listener = None

        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn.setblocking(False)
        self._vm_sock = conn
        self._sel.register(conn, selectors.EVENT_READ, 'vm')
        self.connected = True

    def _close_vm_peer(self) -> None:
        if self._vm_sock is not None:
            try:
                self._sel.unregister(self._vm_sock)
            except (KeyError, ValueError):
                pass
            try:
                self._vm_sock.close()
            except OSError:
                pass
            self._vm_sock = None
        self._to_vm.clear()
        if not self.vm_closed:
            self.vm_closed = True
            self.vm_closed_at = time.monotonic()

    def _close_gv_peer(self) -> None:
        if self._gv_sock is not None:
            try:
                self._sel.unregister(self._gv_sock)
            except (KeyError, ValueError):
                pass
            try:
                self._gv_sock.close()
            except OSError:
                pass
            self._gv_sock = None
        self._to_gv.clear()

    def step(self, timeout: float = 0.05) -> int:
        """Pump one non-blocking selector iteration. Returns bytes received from gvproxy."""
        if not self._sel.get_map():
            time.sleep(max(0.0, timeout))
            return 0
        received_gv = 0
        for key, mask in self._sel.select(timeout=timeout):
            tag = key.data
            if tag == 'accept':
                self._accept_vm()
                continue

            sock: socket.socket = key.fileobj  # type: ignore[assignment]
            if mask & selectors.EVENT_READ:
                try:
                    data = sock.recv(65536)
                except BlockingIOError:
                    data = None
                except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
                    if tag == 'vm':
                        self._close_vm_peer()
                        continue
                    if self.vm_closed:
                        self._close_gv_peer()
                        continue
                    raise ConnectionResetError(f'QEMU relay peer ({tag}) reset connection: {exc}') from None
                if data == b'':
                    if tag == 'vm':
                        self._close_vm_peer()
                        continue
                    if self.vm_closed:
                        self._close_gv_peer()
                        continue
                    raise ConnectionResetError(f'QEMU relay peer ({tag}) closed connection')
                if data:
                    if tag == 'vm':
                        for frame in self._vm_dec.feed(data):
                            self.bytes_from_vm += len(frame)
                            if self._policy is None or self._policy.allow_outbound(frame):
                                self._to_gv.enqueue(encode_qemu_frame(frame))
                    elif tag == 'gv':
                        for frame in self._gv_dec.feed(data):
                            self.bytes_from_gv += len(frame)
                            received_gv += len(frame)
                            if self._vm_sock is not None and (
                                self._policy is None or self._policy.allow_inbound(frame)
                            ):
                                self._to_vm.enqueue(encode_qemu_frame(frame))

            if mask & selectors.EVENT_WRITE:
                if tag == 'gv' and self._gv_sock is not None:
                    try:
                        self._to_gv.flush(sock)
                    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
                        if self.vm_closed:
                            self._close_gv_peer()
                        else:
                            raise ConnectionResetError(f'QEMU relay peer (gv) send failed: {exc}') from None
                elif tag == 'vm' and self._vm_sock is not None:
                    try:
                        self._to_vm.flush(sock)
                    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                        self._close_vm_peer()

        if self._gv_sock is not None:
            if self._to_gv.pending():
                try:
                    self._to_gv.flush(self._gv_sock)
                except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as exc:
                    if self.vm_closed:
                        self._close_gv_peer()
                    else:
                        raise ConnectionResetError(f'QEMU relay peer (gv) send failed: {exc}') from None
            if self._gv_sock is not None:
                self._update_interest(self._gv_sock, 'gv', self._to_gv.pending())
        if self._vm_sock is not None:
            if self._to_vm.pending():
                try:
                    self._to_vm.flush(self._vm_sock)
                except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                    self._close_vm_peer()
            if self._vm_sock is not None:
                self._update_interest(self._vm_sock, 'vm', self._to_vm.pending())
        return received_gv

    def close(self) -> None:
        for sock in (self._listener, self._vm_sock, self._gv_sock):
            if sock is not None:
                try:
                    self._sel.unregister(sock)
                except (KeyError, ValueError):
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
        self._listener = self._vm_sock = self._gv_sock = None
        self._sel.close()


class QmpClient:
    """Minimal QEMU Machine Protocol (QMP) JSON client over private AF_UNIX or loopback TCP.

    Thread-safe: all socket I/O, timeout changes, buffer consumption, and close() calls
    are serialized under `self._lock`.
    """

    def __init__(self, endpoint: int | Path, *, timeout: float = 5.0) -> None:
        self._unix_path: Path | None = Path(endpoint) if isinstance(endpoint, (str, Path)) else None
        self._port: int | None = int(endpoint) if self._unix_path is None else None
        self._timeout = float(timeout)
        self._sock: socket.socket | None = None
        self._buf = bytearray()
        self._lock = threading.RLock()
        self.saw_guest_shutdown: bool = False
        self.saw_eof: bool = False
        self.last_drain_error: str | None = None
        self.events: list[dict] = []

    def _record_event(self, msg: dict) -> None:
        ev = msg.get('event')
        if not isinstance(ev, str):
            return
        if len(self.events) < 256:
            self.events.append(msg)
        if ev == 'SHUTDOWN':
            data = msg.get('data')
            if isinstance(data, dict) and data.get('guest') is True:
                self.saw_guest_shutdown = True

    def _consume_buffered_lines(self, max_events: int) -> int:
        consumed = 0
        while consumed < max_events and b'\n' in self._buf:
            nl = self._buf.find(b'\n')
            line = bytes(self._buf[:nl]).decode('utf-8', errors='replace').strip()
            del self._buf[:nl + 1]
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict) and 'event' in obj:
                self._record_event(obj)
                consumed += 1
        return consumed

    def drain_events(self, *, max_events: int = 256) -> bool:
        """Non-blocking drain of pending asynchronous QMP events (e.g. guest SHUTDOWN).

        Returns True when drained cleanly (idle or EOF), False on socket/buffer error.
        """
        with self._lock:
            sock = self._sock
            if sock is None:
                return True
            prev_timeout = sock.gettimeout()
            try:
                sock.settimeout(0.0)
                consumed = self._consume_buffered_lines(max_events)
                while consumed < max_events:
                    try:
                        chunk = sock.recv(4096)
                    except (BlockingIOError, TimeoutError):
                        return True
                    except OSError as exc:
                        self.last_drain_error = f'socket_error:{exc.__class__.__name__}'
                        return False
                    if not chunk:
                        self.saw_eof = True
                        return True
                    if len(self._buf) + len(chunk) > 1024 * 1024:
                        self.last_drain_error = 'qmp_buffer_overflow'
                        return False
                    self._buf.extend(chunk)
                    consumed += self._consume_buffered_lines(max_events - consumed)
                return True
            finally:
                try:
                    if self._sock is sock:
                        sock.settimeout(prev_timeout)
                except OSError:
                    pass

    def drain_events_until_eof(self, *, timeout_sec: float = 2.0, max_events: int = 4096) -> bool:
        """Bounded final drain after QEMU exit/shutdown to capture late SHUTDOWN events until EOF or idle."""
        with self._lock:
            sock = self._sock
            if sock is None:
                return True
            deadline = time.monotonic() + max(0.05, float(timeout_sec))
            prev_timeout = sock.gettimeout()
            try:
                consumed = self._consume_buffered_lines(max_events)
                while consumed < max_events:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return True
                    sock.settimeout(min(0.1, rem))
                    try:
                        chunk = sock.recv(4096)
                    except TimeoutError:
                        # Socket idle; if we already saw guest shutdown or no more bytes arrive, finish cleanly.
                        if self.saw_guest_shutdown:
                            return True
                        continue
                    except BlockingIOError:
                        continue
                    except OSError as exc:
                        if self.saw_eof or self.saw_guest_shutdown:
                            return True
                        self.last_drain_error = f'socket_error:{exc.__class__.__name__}'
                        return False
                    if not chunk:
                        self.saw_eof = True
                        consumed += self._consume_buffered_lines(max_events - consumed)
                        return True
                    if len(self._buf) + len(chunk) > 1024 * 1024:
                        self.last_drain_error = 'qmp_buffer_overflow'
                        return False
                    self._buf.extend(chunk)
                    consumed += self._consume_buffered_lines(max_events - consumed)
                return True
            finally:
                try:
                    if self._sock is sock:
                        sock.settimeout(prev_timeout)
                except OSError:
                    pass

    def attach(self, sock: socket.socket) -> dict:
        """Attach an already-connected (e.g. peer-PID-verified) socket and complete QMP handshake."""
        with self._lock:
            self.close()
            sock.settimeout(self._timeout)
            self._sock = sock
            try:
                greeting = self._read_msg()
                if 'QMP' not in greeting:
                    raise RuntimeError('Unexpected QMP greeting')
                self.execute('qmp_capabilities')
                return greeting
            except Exception:
                self.close()
                raise

    def connect(self, *, deadline_seconds: float = 10.0) -> dict:
        deadline = time.monotonic() + deadline_seconds
        last_err: OSError | None = None
        while time.monotonic() < deadline:
            try:
                if self._unix_path is not None:
                    if not hasattr(socket, 'AF_UNIX'):
                        raise RuntimeError('AF_UNIX QMP sockets are not supported on this Python build')
                    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    sock.settimeout(1.0)
                    sock.connect(str(self._unix_path))
                else:
                    assert self._port is not None
                    sock = socket.create_connection(('127.0.0.1', self._port), timeout=1.0)
                return self.attach(sock)
            except OSError as exc:
                last_err = exc
                self.close()
                time.sleep(0.1)
        target = str(self._unix_path) if self._unix_path is not None else f'127.0.0.1:{self._port}'
        raise RuntimeError(f'Failed to connect to QMP on {target}: {last_err}')

    def _read_msg(self) -> dict:
        assert self._sock is not None
        while True:
            nl = self._buf.find(b'\n')
            if nl >= 0:
                line = bytes(self._buf[:nl]).decode('utf-8', errors='strict')
                del self._buf[:nl + 1]
                if not line.strip():
                    continue
                obj = json.loads(line)
                if not isinstance(obj, dict):
                    raise RuntimeError('Invalid QMP JSON message')
                return obj
            chunk = self._sock.recv(4096)
            if not chunk:
                self.saw_eof = True
                raise ConnectionResetError('QMP socket closed')
            if len(self._buf) + len(chunk) > 1024 * 1024:
                raise RuntimeError('QMP message too large')
            self._buf.extend(chunk)

    def execute(self, command: str, arguments: dict | None = None) -> dict:
        with self._lock:
            assert self._sock is not None
            payload: dict = {'execute': command}
            if arguments is not None:
                payload['arguments'] = arguments
            raw = (json.dumps(payload, separators=(',', ':')) + '\r\n').encode('utf-8')
            self._sock.sendall(raw)
            # Record async QMP events while waiting for the command reply.
            for _ in range(64):
                msg = self._read_msg()
                if 'event' in msg:
                    self._record_event(msg)
                    continue
                if 'return' in msg:
                    return msg
                if 'error' in msg:
                    raise RuntimeError(f'QMP command {command!r} failed: {msg["error"]}')
            raise RuntimeError(f'QMP command {command!r} timed out waiting for response')

    def cont(self) -> None:
        self.execute('cont')

    def system_powerdown(self) -> None:
        self.execute('system_powerdown')

    def eject_device(self, device_id: str, *, force: bool = True) -> None:
        self.execute('eject', {'id': device_id, 'force': bool(force)})

    def quit(self) -> None:
        self.execute('quit')

    def close(self) -> None:
        with self._lock:
            if self._sock is not None:
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
            self._buf.clear()


class QmpReverseServer:
    """Private reverse-connect QMP listener on 127.0.0.1 with SO_EXCLUSIVEADDRUSE + peer-PID verification.

    Instead of QEMU opening an unauthenticated listening QMP port (or relying on AF_UNIX which
    CPython on Windows does not expose), the launcher binds a single-use exclusive loopback
    listener BEFORE starting QEMU, QEMU connects out to it (`-chardev socket,host=127.0.0.1,port=...`),
    the launcher verifies the connecting PID matches the spawned QEMU child, closes the listener
    immediately, and performs the QMP handshake.
    """

    def __init__(self, *, timeout: float = 5.0, peer_pid_lookup_fn=None) -> None:
        self._timeout = float(timeout)
        self._peer_pid_lookup_fn = peer_pid_lookup_fn
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        pcompat.exclusive_socket_options(self._listener)
        self._listener.bind(('127.0.0.1', 0))
        self._listener.listen(4)
        self._listener.settimeout(0.25)
        self.listen_port = int(self._listener.getsockname()[1])

    def accept_client(
        self,
        *,
        expected_pid: int | None = None,
        deadline_seconds: float = 15.0,
    ) -> QmpClient:
        if self._listener is None:
            raise RuntimeError('QmpReverseServer listener is already closed')
        deadline = time.monotonic() + deadline_seconds
        while time.monotonic() < deadline:
            try:
                conn, addr = self._listener.accept()
            except socket.timeout:
                continue
            if addr[0] != '127.0.0.1':
                conn.close()
                continue
            if self._peer_pid_lookup_fn is not None:
                if expected_pid is None:
                    conn.close()
                    self.close()
                    raise RuntimeError('expected_pid is required when peer_pid_lookup_fn is set')
                actual_pid = self._peer_pid_lookup_fn(self.listen_port, int(addr[1]))
                if actual_pid != expected_pid:
                    conn.close()
                    continue
            self.close()
            client = QmpClient(self.listen_port, timeout=self._timeout)
            client.attach(conn)
            return client
        self.close()
        raise RuntimeError(f'Timed out waiting for QEMU QMP reverse connection on 127.0.0.1:{self.listen_port}')

    def close(self) -> None:
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
            self._listener = None


def reserve_loopback_port() -> int:
    """Reserve an ephemeral loopback TCP port (best-effort for gvproxy/QMP args)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return int(s.getsockname()[1])
