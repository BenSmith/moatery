"""The full-log request filter: the whole body, one line, and no body
unlogged."""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests import REPO_ROOT, script_env

SCRIPT = REPO_ROOT / "examples/request-filter/full-log"
LIMIT = 256 << 20
ENV = {
    "MOAT_ID": "5c0e81a2f4d3",
    "MOAT_REQ": "2",
    "MOAT_HOST": "api.example.com",
    "MOAT_METHOD": "POST",
    "MOAT_PATH": "/v1/messages",
    "MOAT_CONTENT_TYPE": "application/json",
    "MOAT_LENGTH": "1",
}


def run(body, cwd):
    env = script_env()
    env.update(ENV)
    return subprocess.run([sys.executable, "-I", str(SCRIPT)],
                          input=body, cwd=cwd, env=env,
                          capture_output=True)


class TestFullLog(unittest.TestCase):

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def records(self):
        log = self.root / "full-log.jsonl"
        return [json.loads(line) for line in log.read_text().splitlines()]

    def test_a_utf8_body_is_logged_whole_and_sent_unchanged(self):
        body = ('{"prompt": "héllo"}\n' * 100).encode()
        result = run(body, self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, body)
        [record] = self.records()
        self.assertEqual(record["encoding"], "utf-8")
        self.assertEqual(record["body"], body.decode())
        self.assertEqual(record["length"], len(body))
        self.assertEqual(record["sha256"],
                         hashlib.sha256(body).hexdigest())
        for key, value in (("id", ENV["MOAT_ID"]),
                           ("req", ENV["MOAT_REQ"]),
                           ("host", ENV["MOAT_HOST"]),
                           ("method", ENV["MOAT_METHOD"]),
                           ("path", ENV["MOAT_PATH"]),
                           ("content_type", ENV["MOAT_CONTENT_TYPE"])):
            self.assertEqual(record[key], value)
        self.assertRegex(record["time"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d"
                                         r"\.\d{3}Z$")

    def test_a_body_that_is_not_utf8_is_logged_as_base64(self):
        body = b"\xff\x00\xfe"
        result = run(body, self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, body)
        [record] = self.records()
        self.assertEqual(record["encoding"], "base64")
        self.assertNotIn("body", record)
        self.assertEqual(base64.b64decode(record["body_base64"]), body)

    def test_each_request_appends_its_own_line(self):
        first = b"one\n"
        second = b"two\n"
        self.assertEqual(run(first, self.root).returncode, 0)
        self.assertEqual(run(second, self.root).returncode, 0)
        self.assertEqual([r["body"] for r in self.records()],
                         ["one\n", "two\n"])

    def test_a_full_log_moves_aside_before_the_next_line(self):
        with open(self.root / "full-log.jsonl", "wb") as log:
            log.truncate(LIMIT)
        result = run(b"{}", self.root)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "full-log.jsonl.1").stat().st_size,
                         LIMIT)
        self.assertEqual([r["body"] for r in self.records()], ["{}"])

    @unittest.skipIf(os.geteuid() == 0,
                     "root writes into a directory it cannot")
    def test_a_line_it_cannot_write_fails_the_request(self):
        os.chmod(self.root, 0o500)
        self.addCleanup(os.chmod, self.root, 0o700)
        result = run(b"{}", self.root)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(result.stderr.startswith(b"full-log: "))


if __name__ == "__main__":
    unittest.main()
