#!/usr/bin/env python3
"""What docs/INTERFACE.md publishes is what the code provides.

Three lists: the published names, each defined in its module, and the
two status files' paths, each present in a file the inspector or the
responder wrote. A name or a key renamed without the list following
would pass every other test and break a program built on moatery (as
workloadctl is): an import error for a name, a figure that silently
reads zero for a key.
"""

import importlib
import io
import json
import re
import shutil
import struct
import tempfile
import unittest
from pathlib import Path

from moatery.egress_mint import mint_ca
from moatery.egress_record import DROP_REASONS, NOTE_KINDS, SUSPECT_REASONS
from moatery.inspect_listener import Listener, build_minter
from moatery.resolve_policy import Policy as ResolvePolicy
from moatery.resolve_serve import Counters, emit_status
from tests import REPO_ROOT
from tests.policy_document import policy as rules_policy

INTERFACE = Path(REPO_ROOT) / "docs" / "INTERFACE.md"
LOGGING = Path(REPO_ROOT) / "docs" / "LOGGING.md"


def _block(heading):
    """The lines of the first fenced block under `heading`."""
    section = INTERFACE.read_text().split(f"## {heading}\n", 1)[1]
    return re.search(r"```\n(.*?)```", section, re.S).group(1).splitlines()


def published():
    """{module: [names]} from the block under "Imported names"."""
    names, module = {}, None
    for line in _block("Imported names"):
        words = line.split()
        if not words:
            continue
        if not line[0].isspace():
            module, words = words[0], words[1:]
        names.setdefault(module, []).extend(words)
    return names


def status_paths(heading="The inspector's status file"):
    """Each path, as a tuple of keys, from a status file's block."""
    return [tuple(line.split()[0].split("."))
            for line in _block(heading)
            if line.strip()]


class TestTheBrokersHeader(unittest.TestCase):
    """The header the inspector and the broker agree by, as published:
    a broker run apart from the inspector is written to these words."""

    def test_the_header_and_its_keyless_word_are_the_code_s(self):
        from moatery import broker_request, http_request
        lines = _block("The broker's request header")
        said = {tuple(line.split()[:2]) for line in lines if line.strip()}
        self.assertEqual(said, {
            (http_request.CREDENTIAL_HEADER + ":", "ID"),
            (broker_request.CREDENTIAL_HEADER + ":",
             broker_request.KEYLESS)})


class TestPublishedInterface(unittest.TestCase):

    def test_the_list_is_read(self):
        """A parser that found nothing would pass the check below."""
        names = published()
        self.assertIn("moatery.egress_ca", names)
        self.assertIn("matching_rules", names["moatery.inspect_document"])
        self.assertGreater(sum(map(len, names.values())), 40)

    def test_every_published_name_is_defined(self):
        for module, names in published().items():
            mod = importlib.import_module(module)
            for name in names:
                with self.subTest(module=module, name=name):
                    self.assertTrue(hasattr(mod, name),
                                    f"{module}.{name} is published and "
                                    f"not defined")

    def test_the_policy_members_named_are_defined(self):
        """The prose names the Policy, Decision and Rule members a program
        may use, each class in a sentence of its own; each member is in
        its class's sentence and defined. The classes share member names,
        so the prose as a whole would hold a name dropped from one."""
        from moatery.inspect_document import Rule
        from moatery.inspect_policy import Decision, Policy
        prose = INTERFACE.read_text().split("## Imported names\n", 1)[1]
        prose = prose.split("\n## ", 1)[0]
        for cls, members in (
                (Policy, ("tls", "rules", "default", "credentials",
                          "decide", "may_allow", "sole")),
                (Decision, ("action", "status", "rule", "rule_split",
                            "reason", "credential", "keyed")),
                (Rule, ("name", "rank", "method", "host", "path", "action",
                        "status", "credential", "default"))):
            said = re.search(rf"Of (?:the|a)\s+`{cls.__name__}`[^.]*\.",
                             prose)
            self.assertIsNotNone(said, cls.__name__)
            for member in members:
                with self.subTest(cls=cls.__name__, member=member):
                    self.assertIn(f"`{member}`", said.group(0))
                    self.assertTrue(hasattr(cls, member))


class TestPublishedStatusPaths(unittest.TestCase):
    """The file a terminating inspector writes, read back as JSON, has
    every published path: the counters' own keys and the two the listener
    adds (the digest and the minter's)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def _written(self):
        state = self.tmp / "state"
        mint_ca("demo", state)
        policy = rules_policy(
            "* pypi.org * allow",
            "POST api.example.com /v1/messages allow credential=example")
        status = self.tmp / "status.json"
        listener = Listener([], io.StringIO(), policy=policy,
                            status_path=str(status),
                            minter=build_minter("demo", state, policy))
        listener.write_status()
        return json.loads(status.read_text())

    def test_the_list_is_read(self):
        paths = status_paths()
        self.assertIn(("ech", "alarm"), paths)
        self.assertIn(("mint", "denials"), paths)
        self.assertGreater(len(paths), 25)

    def test_every_published_path_is_in_the_file(self):
        _assert_paths(self, self._written(), status_paths())



def _assert_paths(case, doc, paths):
    """Each path is in `doc`; a key ending `[]` is a list, the path going
    on into its first element."""
    for path in paths:
        with case.subTest(path=".".join(path)):
            cur = doc
            for key in path:
                listed = key.endswith("[]")
                key = key.removesuffix("[]")
                if key:
                    case.assertIsInstance(cur, dict)
                    case.assertIn(key, cur)
                    cur = cur[key]
                if listed:
                    case.assertIsInstance(cur, list)
                    case.assertTrue(cur)
                    cur = cur[0]


class TestPublishedResolverStatusPaths(unittest.TestCase):
    """The file the responder writes, after one answer of each source."""

    HEADING = "The responder's status file"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def test_the_list_is_read(self):
        paths = status_paths(self.HEADING)
        self.assertIn(("queries", "static"), paths)
        self.assertIn(("unlisted_names",), paths)

    def test_every_published_path_is_in_the_file(self):
        from moatery import resolve_wire
        resolve_wire.log = lambda _line: None
        counters = Counters()
        policy = ResolvePolicy("192.0.2.1",
                               static={"a.example": ["192.0.2.9"]})
        for label in (b"a", b"b"):
            # One A query for <label>.example, id 1, RD set.
            question = (struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0)
                        + b"\x01" + label + b"\x07example\x00"
                        + struct.pack("!HH", 1, 1))
            resolve_wire.build_answer(question, policy, counters=counters)
        status = self.tmp / "status.json"
        emit_status(str(status), counters)
        doc = json.loads(status.read_text())
        self.assertEqual(doc["queries"]["static"], 1)
        _assert_paths(self, doc, status_paths(self.HEADING))


class TestLoggingDocument(unittest.TestCase):
    """docs/LOGGING.md is where an operator looks a reason up, so a reason
    it lacks is one they cannot, and a suspect mark it misplaces sends
    them after the wrong thing."""

    def _rows(self):
        """{reason: row text} from the refusals table, a row naming several
        reasons giving each the row."""
        section = LOGGING.read_text().split("### Refusals\n", 1)[1]
        section = section.split("\n### ", 1)[0]
        rows = {}
        for line in section.splitlines():
            if not line.startswith("| `"):
                continue
            first = line.split(" | ", 1)[0]
            for reason in re.findall(r"`([^`]+)`", first):
                rows[reason] = line
        return rows

    def test_every_reason_is_in_the_table_and_no_other(self):
        self.assertEqual(set(self._rows()), set(DROP_REASONS))

    def test_the_suspect_reasons_are_the_ones_marked(self):
        marked = {reason for reason, row in self._rows().items()
                  if "(suspect)" in row}
        self.assertEqual(marked, set(SUSPECT_REASONS))

    def test_every_note_kind_is_described(self):
        section = LOGGING.read_text().split("### Notes\n", 1)[1]
        section = section.split("\n## ", 1)[0]
        self.assertEqual(set(re.findall(r"^- `([^`]+)`:", section, re.M)),
                         set(NOTE_KINDS))


if __name__ == "__main__":
    unittest.main()
