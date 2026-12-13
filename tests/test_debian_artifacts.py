"""Unit tests for G06 disk preflight, HTTP Range/If-Range resume, and cache cleanup."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import debian_artifacts as artifacts
import platform_compat as pcompat


class _RangeResp:
    def __init__(self, data: bytes, *, status: int = 200, headers: dict | None = None, url: str = ''):
        self._data = data
        self._pos = 0
        self.status = status
        self.headers = dict(headers or {})
        self._url = url

    def geturl(self) -> str:
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read1(self, n: int) -> bytes:
        chunk = self._data[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk


class _InterruptedRangeResp(_RangeResp):
    def __init__(self, data: bytes, *, fail_after: int, exc_factory, status: int = 200, headers: dict | None = None, url: str = ''):
        super().__init__(data, status=status, headers=headers, url=url)
        self._fail_after = fail_after
        self._exc_factory = exc_factory

    def read1(self, n: int) -> bytes:
        if self._pos >= self._fail_after:
            raise self._exc_factory()
        allow = min(n, self._fail_after - self._pos)
        return super().read1(allow)


class DebianArtifactsG06Tests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='gvm-deb-art-test-', dir='/tmp')).resolve(strict=True)
        self.root.chmod(0o700)
        self.state_dir = self.root / 'state'
        self.state_dir.mkdir(mode=0o700)
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        self.assertFalse(self.root.is_symlink())
        self.assertEqual(self.root.parent, Path('/tmp').resolve(strict=True))
        shutil.rmtree(self.root)

    def _make_artifact(self, body: bytes) -> artifacts.PinnedArtifact:
        return artifacts.PinnedArtifact(
            key='debian-13-genericcloud-arm64',
            version='13-test-1',
            url='https://cloud.debian.org/images/cloud/trixie/test/img.tar.xz',
            size_bytes=len(body),
            sha256=hashlib.sha256(body).hexdigest(),
            filename='debian-13-genericcloud-arm64-test.tar.xz',
            allowed_hosts=('cloud.debian.org',),
        )

    def test_check_disk_space_strict_and_macos_important_fallback(self):
        stat_low = os.statvfs_result((4096, 4096, 100000, 1000, 100, 0, 0, 0, 0, 255))  # bavail*frsize = 409600
        with patch.object(artifacts.os, 'statvfs', return_value=stat_low, create=True), \
                patch.object(artifacts.pcompat, 'IS_WINDOWS', False), \
                patch.object(artifacts.sys, 'platform', 'darwin'), \
                patch.object(artifacts, '_helper_important_free_bytes', return_value=None):
            with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                artifacts.check_disk_space(
                    self.state_dir,
                    10 * 1024 * 1024,
                    state_dir=self.state_dir,
                    allow_macos_important_usage=True,
                )
            self.assertEqual(ctx.exception.code, 'insufficient_disk_space')

        with patch.object(artifacts.os, 'statvfs', return_value=stat_low, create=True), \
                patch.object(artifacts.pcompat, 'IS_WINDOWS', False), \
                patch.object(artifacts.sys, 'platform', 'darwin'), \
                patch.object(artifacts, '_helper_important_free_bytes', return_value=50 * 1024 * 1024):
            res = artifacts.check_disk_space(
                self.state_dir,
                10 * 1024 * 1024,
                state_dir=self.state_dir,
                allow_macos_important_usage=True,
            )
            self.assertTrue(res['ok'])
            self.assertTrue(res['warning'])
            self.assertEqual(res['available_bytes'], 50 * 1024 * 1024)
            self.assertEqual(res['strict_available_bytes'], 409600)

        # allow_macos_important_usage=False must NOT consult helper fallback.
        with patch.object(artifacts.os, 'statvfs', return_value=stat_low, create=True), \
                patch.object(artifacts.pcompat, 'IS_WINDOWS', False), \
                patch.object(artifacts.sys, 'platform', 'darwin'), \
                patch.object(artifacts, '_helper_important_free_bytes', return_value=50 * 1024 * 1024) as mock_help:
            with self.assertRaises(artifacts.DebianArtifactError) as ctx2:
                artifacts.check_disk_space(
                    self.state_dir,
                    10 * 1024 * 1024,
                    state_dir=self.state_dir,
                    allow_macos_important_usage=False,
                )
            self.assertEqual(ctx2.exception.code, 'insufficient_disk_space')
            mock_help.assert_not_called()

    def test_download_artifact_resumable_interrupt_retains_and_resumes_206(self):
        body = (b'R' * 70000) + (b'S' * 40000)
        art = self._make_artifact(body)
        cdir = artifacts.cache_dir(self.state_dir)
        artifacts.registry.private_dir(artifacts.debian_root(self.state_dir))
        artifacts.registry.private_dir(cdir)
        part_p, meta_p = artifacts.part_paths_for_debian_image(cdir, arch='arm64', source_key='ustc')
        target_p = cdir / art.filename

        seen_headers: list[dict | None] = []

        def open_fail_once(a, **kw):
            seen_headers.append(kw.get('extra_headers'))
            return _InterruptedRangeResp(
                body,
                fail_after=70000,
                exc_factory=lambda: http.client.IncompleteRead(b'part'),
                status=200,
                headers={'Content-Length': str(len(body)), 'ETag': '"etag-v1"', 'Last-Modified': 'Wed, 01 Dec 2026 00:00:00 GMT'},
                url=a.url,
            )

        with patch.object(artifacts, 'pinned_urlopen', side_effect=open_fail_once):
            with self.assertRaises(http.client.IncompleteRead):
                artifacts.download_artifact_resumable(
                    art, state_dir=self.state_dir, cdir=cdir,
                    part_path=part_p, meta_path=meta_p, target_path=target_p,
                    source_key='ustc', skip_disk_check=True,
                )
        self.assertIsNone(seen_headers[0])
        self.assertTrue(part_p.is_file())
        self.assertEqual(part_p.stat().st_size, 70000)
        self.assertTrue(meta_p.is_file())
        meta = json.loads(meta_p.read_text(encoding='utf-8'))
        self.assertEqual(meta['downloaded_bytes'], 70000)
        self.assertEqual(meta['etag'], '"etag-v1"')
        self.assertEqual(meta['source_key'], 'ustc')

        # Resume MUST send Range: bytes=70000- and If-Range: "etag-v1".
        def open_resume_206(a, **kw):
            seen_headers.append(kw.get('extra_headers'))
            return _RangeResp(
                body[70000:],
                status=206,
                headers={'Content-Range': f'bytes 70000-{len(body) - 1}/{len(body)}', 'ETag': '"etag-v1"'},
                url=a.url,
            )

        with patch.object(artifacts, 'pinned_urlopen', side_effect=open_resume_206):
            out_path, st_code, _ = artifacts.download_artifact_resumable(
                art, state_dir=self.state_dir, cdir=cdir,
                part_path=part_p, meta_path=meta_p, target_path=target_p,
                source_key='ustc', skip_disk_check=True,
            )
        self.assertEqual(st_code, 206)
        self.assertEqual(seen_headers[1], {'Range': 'bytes=70000-', 'If-Range': '"etag-v1"'})
        self.assertEqual(out_path.read_bytes(), body)
        self.assertFalse(part_p.exists())
        self.assertFalse(meta_p.exists())

    def test_download_artifact_resumable_200_fallback_416_retry_and_bad_range(self):
        body = b'T' * 80000
        art = self._make_artifact(body)
        cdir = artifacts.cache_dir(self.state_dir)
        artifacts.registry.private_dir(artifacts.debian_root(self.state_dir))
        artifacts.registry.private_dir(cdir)
        part_p, meta_p = artifacts.part_paths_for_debian_image(cdir, arch='arm64', source_key='official')
        target_p = cdir / art.filename

        # Pre-seed valid partial file (< 80000)
        part_p.write_bytes(b'X' * 65536)
        artifacts._write_part_meta_atomic(meta_p, artifact=art, source_key='official', etag='"old"', last_modified=None, downloaded_bytes=65536)

        # Case 1: Server returns HTTP 200 full body (If-Range miss) -> truncates & rewrites cleanly.
        with patch.object(artifacts, 'pinned_urlopen', return_value=_RangeResp(
            body, status=200, headers={'Content-Length': str(len(body))}, url=art.url,
        )):
            out_p, st, _ = artifacts.download_artifact_resumable(
                art, state_dir=self.state_dir, cdir=cdir,
                part_path=part_p, meta_path=meta_p, target_path=target_p,
                source_key='official', skip_disk_check=True,
            )
        self.assertEqual(st, 200)
        self.assertEqual(out_p.read_bytes(), body)
        target_p.unlink()

        # Case 2: HTTP 416 followed by clean retry -> removes stale part and downloads full 200.
        part_p.write_bytes(b'Y' * 65536)
        artifacts._write_part_meta_atomic(meta_p, artifact=art, source_key='official', etag='"old"', last_modified=None, downloaded_bytes=65536)
        calls = []

        def open_416_then_200(a, **kw):
            calls.append(kw.get('extra_headers'))
            if len(calls) == 1:
                raise urllib.error.HTTPError(a.url, 416, 'Range Not Satisfiable', {}, None)
            return _RangeResp(body, status=200, headers={'Content-Length': str(len(body))}, url=a.url)

        with patch.object(artifacts, 'pinned_urlopen', side_effect=open_416_then_200):
            out_p, st, _ = artifacts.download_artifact_resumable(
                art, state_dir=self.state_dir, cdir=cdir,
                part_path=part_p, meta_path=meta_p, target_path=target_p,
                source_key='official', skip_disk_check=True,
            )
        self.assertEqual(len(calls), 2)
        self.assertIsNotNone(calls[0])
        self.assertIsNone(calls[1])
        self.assertEqual(out_p.read_bytes(), body)
        target_p.unlink()

        # Case 3: Malicious multipart/byteranges on 206 -> fails closed & unlinks .part.
        part_p.write_bytes(b'Y' * 65536)
        artifacts._write_part_meta_atomic(meta_p, artifact=art, source_key='official', etag=None, last_modified=None, downloaded_bytes=65536)
        with patch.object(artifacts, 'pinned_urlopen', return_value=_RangeResp(
            b'bad', status=206,
            headers={'Content-Type': 'multipart/byteranges; boundary=abc', 'Content-Range': f'bytes 65536-{len(body)-1}/{len(body)}'},
            url=art.url,
        )):
            with self.assertRaises(artifacts.DebianArtifactError) as ctx:
                artifacts.download_artifact_resumable(
                    art, state_dir=self.state_dir, cdir=cdir,
                    part_path=part_p, meta_path=meta_p, target_path=target_p,
                    source_key='official', skip_disk_check=True,
                )
        self.assertEqual(ctx.exception.code, 'debian_bad_response')
        self.assertFalse(part_p.exists())
        self.assertFalse(meta_p.exists())

    def test_prioritize_resumable_candidates_prefers_valid_part_and_ignores_corrupt(self):
        cands = artifacts.debian_cloud_image_candidates('ustc', arch='arm64')
        cdir = artifacts.cache_dir(self.state_dir)
        artifacts.registry.private_dir(artifacts.debian_root(self.state_dir))
        artifacts.registry.private_dir(cdir)
        # Valid .part for 'official' pushes 'official' ahead of 'ustc'.
        off_part, off_meta = artifacts.part_paths_for_debian_image(cdir, arch='arm64', source_key='official')
        off_art = dict(cands)['official']
        off_part.write_bytes(b'A' * 70000)
        artifacts._write_part_meta_atomic(off_meta, artifact=off_art, source_key='official', etag=None, last_modified=None, downloaded_bytes=70000)

        ordered = artifacts.prioritize_resumable_candidates(cdir, cands, arch='arm64')
        self.assertEqual([k for k, _ in ordered], ['official', 'ustc'])

        # Symlink or wrong metadata falls back to default order.
        off_meta.write_text(json.dumps({'url': 'https://evil.example/x', 'size_bytes': off_art.size_bytes}), encoding='utf-8')
        ordered2 = artifacts.prioritize_resumable_candidates(cdir, cands, arch='arm64')
        self.assertEqual([k for k, _ in ordered2], ['ustc', 'official'])

    def test_inspect_or_clear_download_cache_protects_locked_dirs_and_symlinks(self):
        cdir = artifacts.cache_dir(self.state_dir)
        tdir = artifacts.tmp_root(self.state_dir)
        artifacts.registry.private_dir(artifacts.debian_root(self.state_dir))
        artifacts.registry.private_dir(cdir)
        artifacts.registry.private_dir(tdir)

        part = cdir / '.debian13-arm64-ustc.tar.xz.part'
        meta = cdir / '.debian13-arm64-ustc.tar.xz.part.json'
        kept_img = cdir / 'debian-13-genericcloud-arm64-20261130-2678.tar.xz'
        part.write_bytes(b'1' * 4096)
        meta.write_text('{"downloaded_bytes":4096}', encoding='utf-8')
        kept_img.write_bytes(b'K' * 1024)

        stale = tdir / 'gold-deb-builder-stale'
        stale.mkdir(mode=0o700)
        (stale / 'disk.raw').write_bytes(b'D' * 2048)

        active = tdir / 'gold-deb-builder-active'
        active.mkdir(mode=0o700)
        (active / 'disk.raw').write_bytes(b'A' * 2048)
        lock_fd = pcompat.open_nofollow(active / 'build.lock', os.O_RDWR | os.O_CREAT, 0o600)
        pcompat.lock_fd_exclusive(lock_fd, blocking=False)
        try:
            # Symlink trap inside tmp_root must never be followed/deleted.
            victim = self.root / 'outside-dir'
            victim.mkdir()
            (victim / 'keep.txt').write_text('safe', encoding='utf-8')
            (tdir / 'gold-deb-builder-sym').symlink_to(victim)

            dry = artifacts.inspect_or_clear_download_cache(self.state_dir, dry_run=True)
            self.assertTrue(dry['dry_run'])
            self.assertEqual(dry['part_files_count'], 2)
            self.assertEqual(dry['stale_dirs_count'], 1)
            self.assertEqual(dry['cleared_bytes'], 0)
            self.assertGreater(dry['total_reclaimable_bytes'], 4096)
            self.assertTrue(part.exists() and stale.exists())

            cleared = artifacts.inspect_or_clear_download_cache(self.state_dir, dry_run=False)
            self.assertFalse(cleared['dry_run'])
            self.assertEqual(cleared['part_files_count'], 2)
            self.assertEqual(cleared['stale_dirs_count'], 1)
            self.assertEqual(cleared['cleared_bytes'], dry['total_reclaimable_bytes'])
            self.assertFalse(part.exists())
            self.assertFalse(meta.exists())
            self.assertFalse(stale.exists())
            self.assertTrue(kept_img.exists())
            self.assertTrue(active.exists())
            self.assertTrue((victim / 'keep.txt').exists())
        finally:
            pcompat.unlock_fd(lock_fd)
            os.close(lock_fd)

    def test_download_artifact_resumable_retains_part_on_preconnect_5xx_and_disk_preflight_and_handles_short_write(self):
        body = (b'C' * 70000) + (b'D' * 50000)
        art = self._make_artifact(body)
        cdir = artifacts.cache_dir(self.state_dir)
        artifacts.registry.private_dir(artifacts.debian_root(self.state_dir))
        artifacts.registry.private_dir(cdir)
        part_p, meta_p = artifacts.part_paths_for_debian_image(cdir, arch='arm64', source_key='official')
        target_p = cdir / art.filename

        part_p.write_bytes(body[:70000])
        artifacts._write_part_meta_atomic(meta_p, artifact=art, source_key='official', etag='"e1"', last_modified=None, downloaded_bytes=70000)

        # G06-H1: Pre-connection URLError & HTTPError 503 MUST NOT delete existing >=64KiB .part or .part.json!
        with patch.object(artifacts, 'pinned_urlopen', side_effect=urllib.error.URLError('connect timed out')):
            with self.assertRaises(urllib.error.URLError):
                artifacts.download_artifact_resumable(
                    art, state_dir=self.state_dir, cdir=cdir, part_path=part_p, meta_path=meta_p,
                    target_path=target_p, source_key='official', skip_disk_check=True,
                )
        self.assertTrue(part_p.is_file() and meta_p.is_file())
        self.assertEqual(artifacts.valid_partial_bytes(part_p, meta_p, artifact=art, source_key='official'), 70000)

        with patch.object(artifacts, 'pinned_urlopen', side_effect=urllib.error.HTTPError(art.url, 503, 'Busy', {}, None)):
            with self.assertRaises(urllib.error.HTTPError):
                artifacts.download_artifact_resumable(
                    art, state_dir=self.state_dir, cdir=cdir, part_path=part_p, meta_path=meta_p,
                    target_path=target_p, source_key='official', skip_disk_check=True,
                )
        self.assertTrue(part_p.is_file() and meta_p.is_file())

        # G06-H1: Disk preflight failure BEFORE opening fd MUST NOT delete existing >=64KiB .part!
        with patch.object(artifacts, 'check_disk_space', side_effect=artifacts.DebianArtifactError('insufficient_disk_space', 'low')):
            with self.assertRaises(artifacts.DebianArtifactError) as ctx_disk:
                artifacts.download_artifact_resumable(
                    art, state_dir=self.state_dir, cdir=cdir, part_path=part_p, meta_path=meta_p,
                    target_path=target_p, source_key='official', skip_disk_check=False,
                )
        self.assertEqual(ctx_disk.exception.code, 'insufficient_disk_space')
        self.assertTrue(part_p.is_file() and meta_p.is_file())

        # G06-M5: Short write retries loop cleanly and finishes resume via 206!
        real_write = artifacts.os.write

        def short_once_write(fd, data):
            if len(data) > 100:
                return real_write(fd, bytes(data)[:100])
            return real_write(fd, data)

        with patch.object(artifacts, 'pinned_urlopen', return_value=_RangeResp(
            body[70000:], status=206, headers={'Content-Range': f'bytes 70000-{len(body)-1}/{len(body)}', 'ETag': '"e1"'}, url=art.url,
        )), patch.object(artifacts.os, 'write', side_effect=short_once_write):
            out_p, st, _ = artifacts.download_artifact_resumable(
                art, state_dir=self.state_dir, cdir=cdir, part_path=part_p, meta_path=meta_p,
                target_path=target_p, source_key='official', skip_disk_check=True,
            )
        self.assertEqual(st, 206)
        self.assertEqual(out_p.read_bytes(), body)
        target_p.unlink()

        # G06-M5: Truncated .part (st_size < checkpoint) resets cleanly instead of creating hole!
        part_p.write_bytes(body[:1000])
        artifacts._write_part_meta_atomic(meta_p, artifact=art, source_key='official', etag='"e1"', last_modified=None, downloaded_bytes=70000)
        self.assertEqual(artifacts.valid_partial_bytes(part_p, meta_p, artifact=art, source_key='official'), 0)
        calls = []

        def open_fresh(a, **kw):
            calls.append(kw.get('extra_headers'))
            return _RangeResp(body, status=200, headers={'Content-Length': str(len(body))}, url=a.url)

        with patch.object(artifacts, 'pinned_urlopen', side_effect=open_fresh):
            out_p2, st2, _ = artifacts.download_artifact_resumable(
                art, state_dir=self.state_dir, cdir=cdir, part_path=part_p, meta_path=meta_p,
                target_path=target_p, source_key='official', skip_disk_check=True,
            )
        self.assertEqual(calls, [None])
        self.assertEqual(st2, 200)
        self.assertEqual(out_p2.read_bytes(), body)


if __name__ == '__main__':
    unittest.main()
