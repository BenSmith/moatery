"""moathut/archive.take: what a hut sends cannot fill the host's disk.

The hut chooses how much it sends, and the destination can share a
filesystem with everything else the host runs, so the free space is
looked at as the archive is read, and a refusal leaves nothing behind.
"""

import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from moathut import archive


def _big_archive(size):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        info = tarfile.TarInfo("base/blob")
        info.size = size
        tar.addfile(info, io.BytesIO(b"\0" * size))
    out.seek(0)
    return out


def _statvfs(free_bytes):
    """A filesystem of 100 GiB blocks with `free_bytes` free and plenty of
    inodes."""
    return os.statvfs_result((4096, 4096, 100 << 18, free_bytes // 4096,
                              free_bytes // 4096, 1 << 20, 1 << 19,
                              1 << 19, 0, 255))


class TestTheFreeSpaceIsKept(unittest.TestCase):

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.into = Path(tmp.name)

    def _take(self, answers):
        with mock.patch.object(archive.os, "statvfs",
                               side_effect=answers) as looked, \
                mock.patch.object(archive, "CHECK_EVERY", 1 << 16):
            try:
                return archive.take(_big_archive(1 << 18), str(self.into),
                                    "base", "base", lambda _said: None)
            finally:
                self.looked = looked.call_count

    def test_an_archive_that_runs_the_disk_down_is_refused_whole(self):
        roomy, full = _statvfs(50 << 30), _statvfs(2 << 30)
        with self.assertRaisesRegex(archive.ArchiveRefused, "nearly full"):
            self._take([roomy, roomy, full, full, full, full])
        self.assertEqual(list(self.into.iterdir()), [],
                         "what was unpacked before the refusal is left")

    def test_one_that_leaves_the_reserve_is_taken(self):
        target = self._take([_statvfs(50 << 30)] * 16)
        self.assertEqual(os.path.getsize(Path(target) / "blob"), 1 << 18)
        self.assertGreater(self.looked, 1, "looked at once, not as read")

    def test_a_full_destination_is_refused_before_anything_is_read(self):
        with self.assertRaisesRegex(archive.ArchiveRefused, "nearly full"):
            self._take([_statvfs(1 << 20)])
        self.assertEqual(list(self.into.iterdir()), [])

    def test_running_out_of_inodes_is_refused_too(self):
        no_inodes = os.statvfs_result((4096, 4096, 100 << 18, 50 << 18,
                                       50 << 18, 1 << 20, 10, 10, 0, 255))
        with self.assertRaisesRegex(archive.ArchiveRefused, "inodes"):
            self._take([no_inodes])


if __name__ == "__main__":
    unittest.main()
