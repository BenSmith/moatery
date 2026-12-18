#!/usr/bin/env python3
"""moathut: the units it writes name each other and hand the programs
flags their parsers take; the rules are the netns placement's; what a
mount may not touch; and each command against a fake podman and systemctl.

The units are joined only by names, and a dependency on a name nothing
provides is one systemd drops without a word. The programs' flags are
parsed by the programs' own parsers, so a flag renamed there fails here.
"""

import contextlib
import datetime
import fcntl
import io
import ipaddress
import os
import json
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import types
import unittest
from functools import partial
from pathlib import Path
from unittest import mock

from tests import REPO_ROOT, load_script
from tests.policy_document import policy_document
from tests.test_quadlet_example import _ruleset

from moatery.egress_ca import ca_cert_path
from moatery.egress_mint import pem_fingerprint
from moatery.egress_record import (
    DROP_BLOCKED, DROP_FILTER_REFUSED, DROP_MISDIRECTED,
    DROP_READINGS_SPLIT, DROP_SPLICED_SINCE,
)
from moatery.inspect_document import INSPECT_DIGEST_KEY, inspect_policy_digest
from moatery.inspect_policy import load_policy, policy_from_document
from moatery.resolve_policy import load_static
from moatery.request_filter import REQUEST_FILTERS_DIGEST_KEY
from moatery import rule_draft, rule_writes
from moathut import (credential_commands, doctor, huts, lifecycle, netns,
                     policy_edit, process, record, seccomp, transfer,
                     unit_commands, views)
from moathut.rule_wording import edit_policy, remove_rule, wording
from moathut.cli import main, parse
from moathut.credentials import (Broker, Credential, CredentialError,
                                     brokering, describe)
from moathut.mounts import Mount, MountRefused, parse_mount, refuse
from moathut.policy_edit import Applied
from moathut.paths import (Hut, huts_root, credentials_root, described,
                               protected, sealed, user_dirs, valid_name)
from moathut.units import (ALL_CAPABILITIES, ANSWER, BROKER_HARDENING,
                           CA_VARIABLES, CAPABILITIES, LISTENER_HARDENING,
                           MARK_PATH, PROMPT_PATH, Settings, container_unit,
                           containers_conf, interpreter, prompt, render)

DESIGN = Path(REPO_ROOT) / "docs" / "DESIGN.md"


# moatery's rule_writes and rule_draft, called with moathut's wording as
# moathut's policy_edit calls them.
document = types.SimpleNamespace(
    RuleRefused=rule_writes.RuleRefused, kept_keys=rule_writes.kept_keys,
    allow=partial(rule_writes.allow, edit_policy=edit_policy("agent")),
    block=rule_writes.block,
    splice=partial(rule_writes.splice, edit_policy=edit_policy("agent"),
                   remove_rule=remove_rule("agent")),
    remove=rule_writes.remove,
    host_name=partial(rule_writes.host_name, edit_policy=edit_policy("agent")),
    dumps=policy_edit._dumps)
hut_rules = types.SimpleNamespace(
    groups=rule_draft.groups, decided=rule_draft.decided,
    replay=rule_draft.replay, said=rule_draft.said,
    outcome=rule_draft.outcome, word=rule_draft.word,
    draft=partial(rule_draft.draft, wording=wording("agent")),
    written=partial(rule_draft.written, wording=wording("agent")))

def setUpModule():
    """The host enforces SELinux, whatever this one does."""
    tmp = tempfile.TemporaryDirectory()
    enforce = Path(tmp.name) / "enforce"
    enforce.write_text("1")
    patch = mock.patch.object(huts, "SELINUX_ENFORCE", enforce)
    patch.start()
    unittest.addModuleCleanup(patch.stop)
    unittest.addModuleCleanup(tmp.cleanup)

# The CA the fake mint writes, a certificate's PEM framing around bytes
# enough to be fingerprinted.
HUT_CA = ("-----BEGIN CERTIFICATE-----\nSFVUIENB\n"
          "-----END CERTIFICATE-----\n")

DEPENDENCIES = ("Wants", "Requires", "After", "BindsTo", "PartOf")
TRUST = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"


def _settings(home, **over):
    values = dict(image="registry.example/image:1", trust_path=TRUST,
                  home_path=str(home), uid=1000, gid=1000, mounts=(),
                  tool=("/usr/bin/python3", "/opt/cb/bin/moathut"),
                  python="/usr/bin/python3", libexec="/opt/cb/libexec",
                  pythonpath=None)
    values.update(over)
    return Settings(**values)


def _credential(id="anthropic", hosts=("api.anthropic.com",),
                env="ANTHROPIC_API_KEY"):
    return Credential(id, tuple(hosts), env, "x-api-key", "{secret}",
                      f"moatery-placeholder-{id}")


def _policy(case, *rules, **document):
    """The policy those rules make, written and loaded as the inspector
    loads it."""
    path = Path(case.enterContext(tempfile.TemporaryDirectory())) / "p.json"
    path.write_text(json.dumps(policy_document(*rules, **document)))
    return load_policy(path)


def _document(*rules, **document):
    """A policy document's text, as a writer renders it."""
    return json.dumps(policy_document(*rules, **document))


def _keys(text, key):
    text = text.replace("\\\n", " ")
    return [word for value in re.findall(rf"^{key}=(.*)$", text, re.M)
            for word in value.split()]


def _section(text, name):
    """The keys of one [name] section, each with its values' words."""
    body = re.search(rf"^\[{name}\]\n(.*?)(?=^\[|\Z)", text,
                     re.M | re.S)
    return {} if body is None else {
        key: _keys(body.group(1), key)
        for key in re.findall(r"^(\w+)=", body.group(1), re.M)}


def _exec_words(text, key):
    """An Exec line's words as systemd hands them over: continuations
    joined, quotes removed, `%%` and `$$` undone."""
    text = text.replace("\\\n", " ")
    value = re.search(rf"^{key}=(.*)$", text, re.M).group(1)
    return [w.replace("%%", "%").replace("$$", "$")
            for w in shlex.split(value.removeprefix("-"))]


class TestNamesAndPaths(unittest.TestCase):
    def test_a_name_is_a_hostname_and_a_unit_fragment(self):
        for good in ("a", "agent", "my-agent-2", "x" * 48):
            self.assertTrue(valid_name(good), good)
        for bad in ("", "-a", "a-", "A", "a.b", "a_b", "a b", "x" * 49,
                    "../a"):
            self.assertFalse(valid_name(bad), bad)

    def test_paths_follow_the_xdg_variables(self):
        dirs = user_dirs({"HOME": "/h", "XDG_CONFIG_HOME": "/c",
                          "XDG_STATE_HOME": "relative",
                          "XDG_RUNTIME_DIR": "/run/user/7"})
        hut = Hut("a", dirs)
        self.assertEqual(hut.policy, Path("/c/moatery/hut/a/policy.json"))
        self.assertEqual(hut.state, Path("/h/.local/state/moatery/hut/a"))
        self.assertEqual(hut.home, Path("/h/.local/share/moatery/hut/a/home"))
        self.assertEqual(hut.pod_file,
                         Path("/c/containers/systemd/moathut-a.pod"))
        self.assertIn(Path("/run/user/7"), protected(dirs))
        self.assertEqual(hut.namespace, Path("/run/user/7/moathut-netns/a"))

    def test_the_credentials_are_beside_the_huts_and_protected(self):
        """Among them, a hut named `credentials` would be their
        directory."""
        dirs = user_dirs({"HOME": "/h"})
        root = credentials_root(dirs)
        self.assertFalse(root.is_relative_to(huts_root(dirs)))
        self.assertTrue(any(root.is_relative_to(p) for p in protected(dirs)))
        self.assertEqual(sealed(dirs, "k"), root / "k.cred")
        self.assertEqual(described(dirs, "k"), root / "k.json")


class TestMounts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name).resolve()
        self.home = root / "home" / "u"
        self.run_dir = root / "run"
        for d in (self.home / "projects" / "p", self.home / ".config"
                  / "containers" / "systemd", self.home / ".config"
                  / "moatery" / "hut" / "a", self.home / ".local" / "share"
                  / "moatery" / "hut" / "b" / "home", self.run_dir):
            d.mkdir(parents=True)
        self.dirs = user_dirs({"HOME": str(self.home),
                               "XDG_RUNTIME_DIR": str(self.run_dir)})
        self.covered = (str(self.home), TRUST)

    def _refused(self, spec):
        mount = parse_mount(spec, self.home, self.home)
        with self.assertRaises(MountRefused) as caught:
            refuse(mount, self.dirs, self.covered)
        return str(caught.exception)

    def test_a_project_directory_is_allowed(self):
        mount = parse_mount("~/projects/p", self.home, self.home)
        refuse(mount, self.dirs, self.covered)
        self.assertEqual(mount.target, str(self.home / "projects" / "p"))
        self.assertFalse(mount.readonly)
        self.assertTrue(parse_mount("projects/p:/w:ro", self.home,
                                    self.home).readonly)

    def test_a_mount_under_a_linked_home_is_at_its_place_in_it(self):
        """As on an ostree host, where /home is a link to /var/home: the
        source is the resolved path, the target the one under HOME."""
        linked = self.home.parent / "linked"
        linked.symlink_to(self.home)
        for spec, cwd in (("~/projects/p", self.home), ("projects/p", linked)):
            with self.subTest(spec=spec):
                mount = parse_mount(spec, cwd, linked)
                self.assertEqual(mount.source, self.home / "projects" / "p")
                self.assertEqual(mount.target, str(linked / "projects" / "p"))
        outside = parse_mount(str(self.home.parent), self.home, linked)
        self.assertEqual(outside.target, str(self.home.parent))
        self.assertEqual(parse_mount("~/projects/p:/w", self.home,
                                     linked).target, "/w")

    def test_home_and_what_contains_it_are_refused(self):
        for spec in (str(self.home), str(self.home.parent), "/"):
            self.assertIn("home directory", self._refused(spec))

    def test_what_holds_units_keys_and_sockets_is_refused(self):
        for spec in (".config", ".config/containers/systemd",
                     ".config/moatery/hut/a",
                     ".local/share/moatery/hut/b/home", str(self.run_dir)):
            with self.subTest(spec=spec):
                self.assertIn("overlaps", self._refused(spec))

    def test_a_target_may_not_cover_the_home_or_the_trust_store(self):
        self.assertIn("would cover", self._refused("projects/p:/etc"))
        self.assertIn("would cover",
                      self._refused(f"projects/p:{self.home.parent}"))

    def test_malformed_specs(self):
        for spec in ("", ":x", "a:b:c:d", "a:relative"):
            with self.subTest(spec=spec), self.assertRaises(MountRefused):
                parse_mount(spec, self.home, self.home)


class TestUnits(unittest.TestCase):
    def setUp(self):
        self.dirs = user_dirs({"HOME": "/home/u",
                               "XDG_RUNTIME_DIR": "/run/user/1000"})
        self.hut = Hut("agent", self.dirs)
        self.settings = _settings(
            "/home/u", mounts=(Mount(Path("/home/u/p"), "/w", True),))
        self.units = {p.name: t for p, t in
                      render(self.hut, self.settings, None).items()}
        self.netns = self.units["moathut-agent-netns.service"]
        self.pod = self.units["moathut-agent.pod"]
        self.work = self.units["moathut-agent.container"]
        self.inspect = self.units["moathut-agent-inspect.service"]
        self.resolve = self.units["moathut-agent-resolve.service"]

    def test_every_unit_named_is_one_the_hut_provides(self):
        for name, text in self.units.items():
            for key in DEPENDENCIES:
                for unit in _keys(text, key):
                    with self.subTest(file=name, key=key, unit=unit):
                        self.assertIn(unit, self.hut.services)

    def test_a_hut_with_no_network_policy_has_no_listeners_or_ca(self):
        """The namespace's unit, the pod and the workload, which name no
        unit the hut does not have: systemd drops a dependency on one
        without a word."""
        settings = self.settings._replace(inspected=False, trust_path=None)
        units = render(self.hut, settings, None)
        self.assertEqual(set(units), {self.hut.netns_file, self.hut.pod_file,
                                      self.hut.container_file})
        own = {self.hut.netns_service, self.hut.pod_service,
               self.hut.service}
        for path, text in units.items():
            for key in DEPENDENCIES:
                for unit in _keys(text, key):
                    with self.subTest(file=path.name, key=key, unit=unit):
                        self.assertIn(unit, own)
        # No responder to ask, so the image's hosts file stays.
        args = _keys(units[self.hut.pod_file], "PodmanArgs")
        self.assertIn("--hosts-file=image", args)
        self.assertNotIn("--no-hosts", args)
        work = units[self.hut.container_file]
        self.assertFalse([v for v in _keys(work, "Volume")
                          if v.startswith(str(self.hut.bundle))])
        self.assertFalse([e for e in _keys(work, "Environment")
                          if e.startswith(CA_VARIABLES)])
        self.assertEqual(_exec_words(units[self.hut.netns_file], "ExecStart"),
                         _exec_words(self.netns, "ExecStart"))

    def test_the_pod_starts_the_listeners_and_the_workload_waits(self):
        """Wants=, not Requires=: a new policy restarts the listeners, and
        a restart of a unit the workload required would restart it."""
        for unit in (self.hut.inspect_service, self.hut.resolve_service):
            with self.subTest(unit=unit):
                self.assertIn(unit, _keys(self.pod, "Wants"))
                self.assertIn(unit, _keys(self.work, "Wants"))
                self.assertIn(unit, _keys(self.work, "After"))
                for text in self.units.values():
                    self.assertNotIn(unit, _keys(text, "Requires"))
                    self.assertNotIn(unit, _keys(text, "BindsTo"))
        self.assertEqual(_keys(self.work, "Pod"), ["moathut-agent.pod"])

    def test_the_listeners_are_bound_to_the_pod_and_notify(self):
        """As Type=simple a listener unit is started when forked, and the
        workload's first dial can find nothing bound. One that dies is
        started again, since nothing it serves would notice."""
        for text in (self.inspect, self.resolve):
            self.assertEqual(_keys(text, "BindsTo"), [self.hut.pod_service])
            self.assertIn(self.hut.pod_service, _keys(text, "After"))
            self.assertEqual(_keys(text, "Type"), ["notify"])
            self.assertEqual(_keys(text, "Restart"), ["on-failure"])

    def test_a_listener_reload_is_the_signal_its_program_reads_again_on(self):
        """ExecReload= sends the main process, the program the launcher
        execs, the signal the inspector and the responder read the policy
        again on; the examples' units send the same."""
        units = [self.inspect, self.resolve] + [
            (REPO_ROOT / "examples" / d / f).read_text()
            for d, f in (("systemd", "moat-inspect.service"),
                         ("systemd", "moat-resolve.service"),
                         ("quadlet", "moat-inspect-example.service"),
                         ("quadlet", "moat-resolve-example.service"))]
        for text in units:
            self.assertEqual(_keys(text, "ExecReload"),
                             ["kill", "-USR1", "$MAINPID"])
        for program in ("moat-inspect", "moat-resolve"):
            self.assertIn("signal.signal(signal.SIGUSR1, lambda",
                          (REPO_ROOT / "libexec" / program).read_text())

    def test_the_pod_starts_the_rotation_which_stops_with_it(self):
        """The timer starts its service by their shared name, and that
        runs `unit rotate` on this hut, as the command line takes it."""
        timer = self.units["moathut-agent-rotate.timer"]
        service = self.units["moathut-agent-rotate.service"]
        self.assertIn(self.hut.rotate_timer, _keys(self.pod, "Wants"))
        self.assertEqual(_keys(timer, "PartOf"), [self.hut.pod_service])
        self.assertEqual(_keys(timer, "Unit"), [])
        self.assertEqual(self.hut.rotate_timer.removesuffix(".timer"),
                         self.hut.rotate_service.removesuffix(".service"))
        self.assertEqual(_keys(service, "Type"), ["oneshot"])
        words = _exec_words(service, "ExecStart")
        self.assertEqual(words[:2], list(self.settings.tool))
        from moathut import cli
        with mock.patch.object(cli, "unit_rotate") as rotate:
            cli.run_command(parse(words[2:]), tool=(), environ={},
                            cwd="/", isatty=False)
        rotate.assert_called_once_with("agent", dirs=mock.ANY)

    def test_only_an_autostarted_hut_is_installed(self):
        """The workload's unit, the one `enter` starts, so a login starts
        the pod and the listeners the way `enter` would."""
        for name, text in self.units.items():
            with self.subTest(file=name):
                self.assertNotIn("[Install]", text)
        units = {p.name: t for p, t in render(
            self.hut, self.settings._replace(autostart=True),
            None).items()}
        for name, text in units.items():
            with self.subTest(file=name, autostart=True):
                self.assertEqual(
                    _keys(text, "WantedBy"),
                    ["default.target"]
                    if name == "moathut-agent.container" else [])
                self.assertEqual(text.count("[Install]"),
                                 name == "moathut-agent.container")

    def test_the_pod_joins_the_namespace_the_holder_holds(self):
        """By the path `unit netns` binds it at, %t being the runtime
        directory; bound to the unit that holds it, and after it, so the
        rules are in before anything of the pod runs."""
        (network,) = _keys(self.pod, "Network")
        kind, _, path = network.partition(":")
        self.assertEqual(kind, "ns")
        self.assertEqual(path.replace("%t", str(self.dirs.runtime)),
                         str(self.hut.namespace))
        self.assertEqual(_keys(self.pod, "BindsTo"), [self.hut.netns_service])
        self.assertIn(self.hut.netns_service, _keys(self.pod, "After"))
        self.assertNotIn("ExecStartPost", self.pod)
        self.assertEqual(_keys(self.pod, "UserNS"), ["keep-id"])

    def test_neither_quadlet_unit_waits_for_the_hosts_network(self):
        """Quadlet's default wait is on a system target nothing need
        start, and the start enter makes would wait its timeout out; the
        pasta the hut's traffic leaves by is the netns unit's."""
        for text in (self.pod, self.work):
            self.assertEqual(_section(text, "Quadlet"),
                             {"DefaultDependencies": ["false"]})
        self.assertNotIn("[Quadlet]", self.netns)

    def test_the_pod_has_no_cgroup_or_host_names_and_pastas_resolver(self):
        args = _keys(self.pod, "PodmanArgs")
        self.assertIn("--share-parent=false", args)
        self.assertIn("--no-hosts", args)
        self.assertNotIn("--hosts-file", args)
        forwarded = netns.PASTA[netns.PASTA.index("--dns-forward") + 1]
        self.assertEqual(_keys(self.pod, "DNS"), [forwarded])

    def test_the_pod_reads_the_override_without_default_sysctls(self):
        """Its infra container cannot set a net sysctl in a namespace its
        user namespace does not own; the workload joins the pod's, which
        podman sets none in."""
        self.assertEqual(_keys(self.pod, "Environment"), [
            f"CONTAINERS_CONF_OVERRIDE={self.hut.containers_conf}"])
        self.assertEqual(tomllib.loads(containers_conf(self.hut)),
                         {"containers": {"default_sysctls": []}})
        self.assertNotIn("CONTAINERS_CONF_OVERRIDE", self.work)

    def test_the_namespace_is_held_under_podman_unshare_and_notifies(self):
        """The holder is podman's child, so it sends READY=1 and is not
        the main process until it says so; `unit netns` on this hut, as
        the command line takes it."""
        self.assertEqual(_keys(self.netns, "Type"), ["notify"])
        self.assertEqual(_keys(self.netns, "NotifyAccess"), ["all"])
        for key in DEPENDENCIES:
            self.assertEqual(_keys(self.netns, key), [], key)
        words = _exec_words(self.netns, "ExecStart")
        tool = len(self.settings.tool)
        self.assertEqual(words[:2 + tool],
                         ["podman", "unshare", *self.settings.tool])
        from moathut import cli
        with mock.patch.object(cli, "unit_netns") as unit_netns, \
                mock.patch.object(cli.signal, "signal"):
            cli.run_command(parse(words[2 + tool:]), tool=(), environ={},
                            cwd="/", isatty=False)
        unit_netns.assert_called_once_with("agent", dirs=mock.ANY)

    def test_the_workload_cannot_touch_its_namespace(self):
        """Root holds podman's default set at most, and the user nothing:
        podman gives the user what a unit adds, and root's set when the
        unit does not name the user."""
        dropped = set(_keys(self.work, "DropCapability"))
        self.assertEqual(dropped, set(ALL_CAPABILITIES) - set(CAPABILITIES))
        self.assertNotIn("NET_ADMIN", CAPABILITIES)
        self.assertNotIn("AddCapability", self.work)
        settings = self.settings._replace(uid=1001, gid=1002)
        work = container_unit(self.hut, settings, None)
        self.assertEqual((_keys(work, "User"), _keys(work, "Group")),
                         (["1001"], ["1002"]))
        self.assertNotIn("PodmanArgs", self.work)
        self.assertNotIn("Network=", self.work)

    def test_the_workload_keeps_the_hosts_time_zone(self):
        zone = Path(self.enterContext(
            tempfile.TemporaryDirectory())) / "localtime"
        zone.symlink_to("/usr/share/zoneinfo/Europe/Paris")
        with mock.patch("moathut.units.LOCALTIME", zone):
            work = container_unit(self.hut, self.settings, None)
        self.assertEqual(_keys(work, "Timezone"), ["local"])

    def test_a_host_without_a_zone_gives_the_workload_utc(self):
        """A host with no /etc/localtime is UTC, and podman's
        Timezone=local finds no file to read there, so the hut would not
        start. A link to a zone the host lacks is the same."""
        gone = Path(self.enterContext(tempfile.TemporaryDirectory()))
        dangling = gone / "dangling"
        dangling.symlink_to(gone / "nowhere")
        for zone in (gone / "localtime", dangling):
            with mock.patch("moathut.units.LOCALTIME", zone):
                work = container_unit(self.hut, self.settings, None)
            self.assertEqual(_keys(work, "Timezone"), ["UTC"], zone)

    def test_the_prompt_is_mounted_read_only(self):
        self.assertIn(f"{self.hut.prompt}:{PROMPT_PATH}:ro,Z",
                      _keys(self.work, "Volume"))

    def _prompted(self, ps1, times=1):
        script = Path(self.enterContext(
            tempfile.TemporaryDirectory())) / "prompt.sh"
        script.write_text(prompt(self.hut))
        reads = f'. "{script}"; ' * times
        # bash unsets an inherited PS1 when it is not interactive.
        return subprocess.run(
            ["bash", "--norc", "-c", f'PS1=$P; {reads}printf %s "$PS1"'],
            env={"P": ps1, "PATH": "/usr/bin:/bin"}, capture_output=True,
            text=True, check=True).stdout

    def test_the_prompt_names_the_hut_once(self):
        """The profile and the home's .bashrc both read it. Root's is
        red: a test run as root sees that instead."""
        colour = "1;31" if os.geteuid() == 0 else "35"
        want = f"\\[\\e[{colour}m\\]\u2b22 agent\\[\\e[0m\\] [\\u]\\$ "
        self.assertEqual(self._prompted("[\\u]\\$ ", times=2), want)

    def test_a_shell_with_no_prompt_is_given_none(self):
        self.assertEqual(self._prompted(""), "")

    def test_the_namespace_mark_is_mounted_read_only(self):
        self.assertIn(f"{self.hut.netns_mark}:{MARK_PATH}:ro,Z",
                      _keys(self.work, "Volume"))

    def _interactive(self, mark=None, times=1, inspected=True):
        """An interactive bash reading the prompt `times` times, with the
        mark given: (stderr, PS1)."""
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        mark_file = tmp / "mark"
        if mark is not None:
            mark_file.write_text(mark and mark + "\n")
        script = tmp / "prompt.sh"
        script.write_text(prompt(self.hut, inspected).replace(
            MARK_PATH, str(mark_file)))
        reads = f'. "{script}"; ' * times
        done = subprocess.run(
            ["bash", "--norc", "--noprofile", "-i", "-c",
             f'PS1="$ "; {reads}printf %s "$PS1"'],
            env={"PATH": "/usr/bin:/bin"}, capture_output=True,
            text=True, check=True, stdin=subprocess.DEVNULL,
            # With a controlling terminal it does not hold the foreground
            # of (a microVM's console), bash -i stops on job control.
            start_new_session=True)
        return done.stderr, done.stdout

    def test_a_shell_in_the_rules_namespace_is_not_warned(self):
        """Whoever opened it: the rules are where it is, and a shell
        `podman exec --privileged` opens holds its capabilities in a user
        namespace that does not own the network namespace. An empty mark
        is one no rules step has written yet."""
        here = os.readlink("/proc/self/ns/net")
        for mark in (here, None, ""):
            with self.subTest(mark=mark):
                said, ps1 = self._interactive(mark)
                self.assertNotIn("not protected", said)
                self.assertNotIn("UNPROTECTED", ps1)
                self.assertIn("\u2b22 agent", ps1)
        self.assertNotIn("CapBnd", prompt(self.hut))

    def test_a_shell_in_another_namespace_is_warned_once(self):
        """The mark names the namespace the rules went into; a container
        started by hand from the hut's files is in another. The profile
        and the home's .bashrc both read the prompt."""
        said, ps1 = self._interactive("net:[1]", times=2)
        self.assertEqual(said.count(
            "moathut: hut agent is not protected by the moat."), 1)
        self.assertIn("moathut stop agent", said)
        self.assertIn("\u2b22 agent UNPROTECTED", ps1)
        self.assertEqual(ps1.count("\u2b22"), 1)

    def test_a_hut_with_no_network_policy_says_so_and_warns_of_nothing(
            self):
        """It has no rules for another namespace to lack."""
        said, ps1 = self._interactive("net:[1]", inspected=False)
        self.assertNotIn("not protected", said)
        self.assertNotIn("UNPROTECTED", ps1)
        self.assertIn("\u2b22 agent uninspected", ps1)
        self.assertNotIn("uninspected", self._interactive("net:[1]")[1])

    def test_a_shell_not_interactive_is_not_warned(self):
        """`bash -c`, `podman exec NAME CMD`: a script's stderr is not
        for a person."""
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (tmp / "mark").write_text("net:[1]\n")
        (tmp / "prompt.sh").write_text(
            prompt(self.hut).replace(MARK_PATH, str(tmp / "mark")))
        said = subprocess.run(
            ["bash", "--norc", "-c", f'. "{tmp / "prompt.sh"}"'],
            env={"PATH": "/usr/bin:/bin"}, capture_output=True,
            text=True, check=True).stderr
        self.assertEqual(said, "")

    def test_every_capability_this_kernel_has_is_named(self):
        last = int(Path("/proc/sys/kernel/cap_last_cap").read_text())
        self.assertGreaterEqual(len(ALL_CAPABILITIES), last + 1)
        self.assertEqual(len(set(ALL_CAPABILITIES)), len(ALL_CAPABILITIES))

    def test_the_workload_mounts_its_own_home_and_trusts_the_bundle(self):
        """The working directory is the home podman gives the user."""
        self.assertEqual(_keys(self.work, "WorkingDir"), ["/home/u"])
        volumes = _keys(self.work, "Volume")
        self.assertIn(f"{self.hut.home}:/home/u:Z", volumes)
        self.assertIn(f"{self.hut.bundle}:{TRUST}:ro,Z", volumes)
        self.assertIn("/home/u/p:/w:ro,z", volumes)
        self.assertFalse([v for v in volumes if v.startswith("/home/u:")])
        env = _keys(self.work, "Environment")
        self.assertIn(f"SSL_CERT_FILE={TRUST}", env)

    def test_a_hut_runs_at_its_level_and_only_it_reads_its_files(self):
        """Its pod and its workload at one level, since the workload
        joins the pod's IPC namespace and its /dev/shm is labelled at the
        pod's; its own files relabelled to it; a mount shared."""
        settings = self.settings._replace(level="s0:c3,c5")
        units = render(self.hut, settings, None)
        pod = units[self.hut.pod_file]
        work = units[self.hut.container_file]
        self.assertIn("--security-opt=label=level:s0:c3,c5",
                      _keys(pod, "PodmanArgs"))
        self.assertEqual(_keys(work, "SecurityLabelLevel"), ["s0:c3,c5"])
        volumes = _keys(work, "Volume")
        own = (self.hut.home, self.hut.bundle, self.hut.prompt,
               self.hut.netns_mark)
        self.assertEqual(
            sorted(v.rsplit(":", 1)[1] for v in volumes
                   if v.startswith(tuple(map(str, own)))),
            ["Z", "ro,Z", "ro,Z", "ro,Z"])
        self.assertIn("/home/u/p:/w:ro,z", volumes)
        rw = settings._replace(mounts=(Mount(Path("/home/u/p"), "/w",
                                             False),))
        self.assertIn("/home/u/p:/w:z", _keys(
            container_unit(self.hut, rw, None), "Volume"))

    def test_with_no_level_podman_picks_one(self):
        self.assertNotIn("label", " ".join(_keys(self.pod, "PodmanArgs")))
        self.assertNotIn("SecurityLabelLevel", self.work)

    def _handed(self, unit_text):
        """What the launcher runs, with the pod's pid substituted, parsed by
        the launcher's own parser."""
        words = _exec_words(unit_text, "ExecStart")
        tool = len(self.settings.tool)
        self.assertEqual(words[:tool], list(self.settings.tool))
        args = parse(words[tool:])
        self.assertEqual((args.command, args.unit_command, args.name),
                         ("unit", "exec", "agent"))
        argv = [w.replace(netns.PID, "4242") for w in args.argv]
        self.assertEqual(argv[:2], interpreter(self.settings))
        listen = load_script("libexec/moat-netns-listen")
        return listen.parse_args(argv[2:])

    def test_the_inspector_is_handed_flags_its_parser_takes(self):
        launched = self._handed(self.inspect)
        self.assertEqual(launched.pid, 4242)
        self.assertFalse(launched.resolver)
        self.assertEqual(launched.command[:2], interpreter(self.settings))
        args = load_script("libexec/moat-inspect").parse_args(
            launched.command[2:])
        self.assertEqual(args.netns_pid, 4242)
        self.assertEqual(args.name, "agent")
        self.assertEqual(args.policy, str(self.hut.policy))
        self.assertEqual(args.state_dir, str(self.hut.state))
        self.assertEqual(args.record, str(self.hut.record))
        self.assertIsNone(args.request_filters)

    def test_a_filtered_hut_hands_its_inspector_the_filter_document(self):
        settings = self.settings._replace(filtered=True)
        unit = render(self.hut, settings, None)[self.hut.inspect_file]
        launched = self._handed(unit)
        args = load_script("libexec/moat-inspect").parse_args(
            launched.command[2:])
        self.assertEqual(args.request_filters, str(self.hut.request_filters))
        self.assertEqual(self.hut.request_filters.parent, self.hut.config)

    def test_the_responder_is_handed_flags_its_parser_takes(self):
        launched = self._handed(self.resolve)
        self.assertEqual(launched.pid, 4242)
        self.assertTrue(launched.resolver)
        self.assertEqual(launched.command[:2], interpreter(self.settings))
        args = load_script("libexec/moat-resolve").parse_args(
            launched.command[2:])
        self.assertEqual(args.policy, str(self.hut.policy))
        self.assertEqual(args.static, str(self.hut.resolve_static))
        self.assertEqual(self.hut.resolve_static.parent, self.hut.config)
        self.assertEqual(args.address, ANSWER)
        self.assertFalse(ipaddress.ip_address(args.address).is_loopback)

    def test_awkward_paths_survive_the_unit_files(self):
        hut = Hut("agent", user_dirs({"HOME": "/home/a b%c$d"}))
        settings = _settings("/home/a b%c$d",
                             pythonpath="/src/a b", tool=("/py", "/t x"))
        units = {p.name: t for p, t in render(hut, settings, None).items()}
        held = units["moathut-agent-netns.service"]
        self.assertEqual(_exec_words(held, "ExecStart"),
                         ["podman", "unshare", "/py", "/t x", "unit",
                          "netns", "agent"])
        self.assertIn('Environment="PYTHONPATH=/src/a b"', held)
        self.assertIn('\nEnvironment="CONTAINERS_CONF_OVERRIDE=/home/a b%%c$d'
                      '/.config/moatery/hut/agent/containers.conf"\n',
                      units["moathut-agent.pod"])
        inspect = units["moathut-agent-inspect.service"]
        self.assertIn("/home/a b%c$d/.config/moatery/hut/agent/policy.json",
                      _exec_words(inspect, "ExecStart"))
        work = units["moathut-agent.container"]
        self.assertIn(
            "\nVolume=/home/a b%%c$d/.local/share/moatery/hut/agent/home:"
            "/home/a b%%c$d:Z\n", work)


class TestCredentials(unittest.TestCase):
    """A credential is checked as its broker will check it, and a policy
    sends it to no host its `credential add` did not name."""

    def _describe(self, **over):
        values = dict(credential="k", hosts=["API.x.com:443", "api.x.com"],
                      env="K", auth_header="Authorization",
                      auth_format="Bearer {secret}", fiction="fake",
                      secret="sk-real", reserved=credential_commands.RESERVED)
        values.update(over)
        return describe(values.pop("credential"), values.pop("hosts"),
                        values.pop("env"), values.pop("auth_header"),
                        values.pop("auth_format"), values.pop("fiction"),
                        values.pop("secret"), **values)

    def test_a_credential_is_described_with_its_hosts_normalised(self):
        c = self._describe()
        self.assertEqual(c.hosts, ("api.x.com",))
        self.assertEqual(Credential.from_json("k", c.to_json()), c)
        self.assertNotIn("sk-real", c.to_json())

    def test_what_its_broker_would_refuse_is_refused_here(self):
        cases = {"host name": dict(hosts=["*.x.com"]),
                 "needs a --host": dict(hosts=[]),
                 "variable": dict(env="1K"),
                 "may set": dict(env="SSL_CERT_FILE"),
                 "no {secret}": dict(auth_format="Bearer"),
                 "empty": dict(secret=""),
                 "byte-identical": dict(fiction="sk-real"),
                 "not a header name": dict(auth_header="a b"),
                 "U\\+000A": dict(secret="sk\nreal"),
                 "credential's id": dict(credential="../k")}
        for words, over in cases.items():
            with self.subTest(words), \
                    self.assertRaisesRegex(CredentialError, words):
                self._describe(**over)

    def _brokering(self, credentials, *held):
        held = {c.id: c for c in held}

        def load(credential):
            if credential not in held:
                raise CredentialError(f"no credential {credential}")
            return held[credential]
        rules = [f"* {host} /v1/* allow credential={credential}"
                 for host, credential in credentials.items()]
        return brokering(_policy(self, "* pypi.org * allow", *rules), load)

    def test_a_policy_with_no_credential_has_no_broker(self):
        self.assertIsNone(self._brokering({}))

    def test_the_broker_holds_the_names_the_policy_gives_each(self):
        a = _credential("a", ["api.a.com", "up.a.com"], "A")
        b = _credential("b", ["api.b.com"], "B")
        broker = self._brokering({"up.a.com": "a", "api.b.com": "b",
                                  "api.a.com": "a"}, a, b)
        self.assertEqual(broker.hosts, (("api.a.com", "a"),
                                        ("api.b.com", "b"),
                                        ("up.a.com", "a")))
        self.assertEqual(broker.credentials, (a, b))

    def test_a_name_the_credential_does_not_name_is_refused(self):
        with self.assertRaisesRegex(CredentialError, "for api.a.com only"):
            self._brokering({"evil.example": "a"},
                            _credential("a", ["api.a.com"]))

    def test_a_name_is_one_of_its_hosts_exactly(self):
        """A credential for api.a.com is not one for its subdomains."""
        with self.assertRaisesRegex(CredentialError, "for api.a.com only"):
            self._brokering({"x.api.a.com": "a"},
                            _credential("a", ["api.a.com"]))

    def test_a_credential_given_only_some_of_its_hosts(self):
        a = _credential("a", ["api.a.com", "up.a.com"], "A")
        broker = self._brokering({"api.a.com": "a"}, a)
        self.assertEqual(broker.hosts, (("api.a.com", "a"),))

    def test_two_credentials_may_not_set_one_variable(self):
        with self.assertRaisesRegex(CredentialError, "both set K"):
            self._brokering({"api.a.com": "a", "api.b.com": "b"},
                            _credential("a", ["api.a.com"], "K"),
                            _credential("b", ["api.b.com"], "K"))

    def test_an_unknown_credential_is_refused(self):
        with self.assertRaisesRegex(CredentialError, "no credential a"):
            self._brokering({"api.a.com": "a"})


class TestBrokerUnits(unittest.TestCase):
    """A hut whose policy names credentials has a broker, which the
    inspector waits for and dials, and whose credentials are the ones
    systemd loads for it."""

    def setUp(self):
        self.dirs = user_dirs({"HOME": "/home/u",
                               "XDG_RUNTIME_DIR": "/run/user/1000"})
        self.hut = Hut("agent", self.dirs)
        self.settings = _settings("/home/u")
        a = _credential("a", ["api.a.com"], "A_KEY")
        b = _credential("b", ["api.b.com", "up.b.com"], "B_KEY")
        self.broker = Broker((("api.a.com", "a"), ("up.b.com", "b")), (a, b))
        self.units = {p.name: t for p, t in render(
            self.hut, self.settings, self.broker).items()}
        self.inspect = self.units["moathut-agent-inspect.service"]
        self.work = self.units["moathut-agent.container"]
        self.unit = self.units["moathut-agent-broker.service"]

    def test_every_unit_named_is_one_the_hut_provides(self):
        for name, text in self.units.items():
            for key in DEPENDENCIES:
                for unit in _keys(text, key):
                    with self.subTest(file=name, key=key, unit=unit):
                        self.assertIn(unit, self.hut.services)

    def test_the_inspector_waits_for_the_broker_and_does_not_need_it(self):
        """Wants=, not Requires=: a broker restarted for a new key would
        restart the inspector, and the inspector the workload."""
        self.assertIn(self.hut.broker_service, _keys(self.inspect, "Wants"))
        self.assertIn(self.hut.broker_service, _keys(self.inspect, "After"))
        self.assertNotIn(self.hut.broker_service,
                         _keys(self.inspect, "Requires"))
        self.assertEqual(_keys(self.unit, "Type"), ["notify"])
        self.assertNotIn("[Install]", self.unit)

    def test_the_broker_is_not_bound_to_the_pod(self):
        """A restart of the pod is a new namespace, which is nothing to the
        broker; and systemd leaves a credentialed unit it stops while it
        starts unable to start again."""
        for key in ("PartOf", "BindsTo", "Requires", "After"):
            self.assertEqual(_keys(self.unit, key), [], key)

    def test_the_inspector_dials_the_socket_the_broker_binds(self):
        broker = load_script("libexec/moat-broker").parse_args(
            _exec_words(self.unit, "ExecStart")[2:])
        words = [w.replace(netns.PID, "4242")
                 for w in _exec_words(self.inspect, "ExecStart")]
        command = words[words.index("--", words.index("--") + 1) + 1:]
        self.assertEqual(command[:2], interpreter(self.settings))
        inspect = load_script("libexec/moat-inspect").parse_args(
            command[2:])
        self.assertEqual(broker.listen, f"unix:{self.hut.broker_socket}")
        self.assertEqual(inspect.broker, str(self.hut.broker_socket))
        self.assertEqual(broker.caller_uid, self.settings.uid)
        (runtime,) = _keys(self.unit, "RuntimeDirectory")
        self.assertEqual(self.dirs.runtime / runtime,
                         self.hut.broker_socket.parent)

    def test_the_broker_loads_each_credential_its_hosts_name(self):
        """It reads $CREDENTIALS_DIRECTORY/ID for each --host's ID."""
        broker = load_script("libexec/moat-broker").parse_args(
            _exec_words(self.unit, "ExecStart")[2:])
        self.assertEqual(broker.host, ["api.a.com=a", "up.b.com=b"])
        loaded = dict(v.split(":", 1)
                      for v in _keys(self.unit, "LoadCredentialEncrypted"))
        self.assertEqual(loaded, {c: str(sealed(self.dirs, c))
                                  for c in ("a", "b")})
        self.assertIn("a=moatery-placeholder-a", broker.placeholder)
        self.assertIn("b=x-api-key", broker.auth_header)

    def test_the_workload_holds_each_placeholder(self):
        env = _keys(self.work, "Environment")
        self.assertIn("A_KEY=moatery-placeholder-a", env)
        self.assertIn("B_KEY=moatery-placeholder-b", env)

    def test_the_listeners_and_the_broker_are_hardened(self):
        """hut_rig's hardening rows read what the kernel holds."""
        resolve = self.units["moathut-agent-resolve.service"]
        for name, text, lines in (
                ("inspector", self.inspect, LISTENER_HARDENING),
                ("responder", resolve, LISTENER_HARDENING),
                ("broker", self.unit, BROKER_HARDENING)):
            with self.subTest(unit=name):
                self.assertIn("\n[Service]\n", text)
                self.assertIn(lines, text.split("\n[Service]\n", 1)[1])

    def test_a_hut_without_credentials_has_no_broker(self):
        units = render(self.hut, self.settings, None)
        self.assertNotIn(self.hut.broker_file, units)
        inspect = units[self.hut.inspect_file]
        self.assertNotIn("broker", inspect)


class TestRules(unittest.TestCase):
    def test_the_rules_are_the_netns_placements(self):
        design = DESIGN.read_text().split(
            "## Netns:", 1)[1].split("\n## ", 1)[0]
        self.assertEqual(_ruleset(netns.ruleset("$DEV")), _ruleset(design))

    def _runner(self, outputs):
        calls = []

        def runner(argv, *, input=None, check=True, env=None):
            calls.append((argv, input))
            for match, (code, out) in outputs.items():
                if match in " ".join(argv):
                    return subprocess.CompletedProcess(argv, code, out, "")
            return subprocess.CompletedProcess(argv, 0, "", "")
        return runner, calls

    HELD = Path("/run/user/1000/moathut-netns/agent")

    def test_the_rules_go_in_with_the_device_read_inside(self):
        """From the user namespace the namespace is held in, by its
        path."""
        runner, calls = self._runner({
            "route show default": (0, json.dumps([{"dev": "enp9s0"}]))})
        netns.load_rules(self.HELD, runner)
        self.assertEqual([c[0][:2] for c in calls],
                         [["nsenter", f"--net={self.HELD}"]] * 2)
        (argv, text), = [c for c in calls if "nft" in c[0]]
        self.assertEqual(argv[2:], ["nft", "-f", "-"])
        self.assertIn('device "enp9s0"', text)

    def test_the_namespace_is_made_connected_and_let_go(self):
        """A bind mount over an empty file, pasta on it with podman's
        arguments, then the mount lazily (pasta has it open) and the
        file, whose removal ends pasta; letting go of nothing is not an
        error."""
        held = Path(self.enterContext(tempfile.TemporaryDirectory())) \
            / "moathut-netns" / "agent"
        runner, calls = self._runner({})
        netns.make(held, runner)
        self.assertTrue(held.is_file())
        self.assertEqual(held.parent.stat().st_mode & 0o777, 0o700)
        netns.connect(held, runner)
        self.assertEqual([c[0] for c in calls], [
            ["unshare", f"--net={held}", "true"],
            [*netns.PASTA, "--netns", str(held)]])
        self.assertEqual(netns.PASTA[0], "pasta")
        self.assertNotIn("--netns", netns.PASTA)
        self.assertNotIn("--no-netns-quit", netns.PASTA)
        refusing, calls = self._runner({"umount": (32, "")})
        netns.release(held, refusing)
        netns.release(held, refusing)
        self.assertEqual([c[0] for c in calls],
                         [["umount", "-l", str(held)]] * 2)
        self.assertFalse(held.exists())

    def test_no_single_sane_device_is_an_error(self):
        for routes in ([], [{"dev": "a"}, {"dev": "b"}],
                       [{"dev": 'x" priority'}]):
            runner, _ = self._runner({
                "route show default": (0, json.dumps(routes))})
            with self.subTest(routes=routes), \
                    self.assertRaises(netns.NetnsError):
                netns.load_rules(self.HELD, runner)

    def test_the_namespace_is_named_as_proc_names_it(self):
        runner, calls = self._runner({"readlink": (0, "net:[4026532424]\n")})
        self.assertEqual(netns.netns_id(self.HELD, runner),
                         "net:[4026532424]")
        self.assertEqual(calls[0][0], ["nsenter", f"--net={self.HELD}",
                                       "readlink", "/proc/self/ns/net"])
        for name in ("", "mnt:[4026532424]", "net:[1] x"):
            runner, _ = self._runner({"readlink": (0, name)})
            with self.subTest(name=name), \
                    self.assertRaises(netns.NetnsError):
                netns.netns_id(self.HELD, runner)

    def test_loaded_means_both_tables(self):
        runner, _ = self._runner({"netdev moatery": (1, "")})
        self.assertFalse(netns.rules_loaded(5, runner))
        runner, _ = self._runner({})
        self.assertTrue(netns.rules_loaded(5, runner))

    def test_the_pid_words_become_the_infra_pid(self):
        runner, _ = self._runner({"InfraContainerID": (0, "abc\n"),
                                  "State.Pid": (0, "31337\n")})
        seen = []
        netns.exec_with_pid("agent", ["/py", "x", "--pid", netns.PID],
                            runner, lambda path, argv: seen.append(argv))
        self.assertEqual(seen, [["/py", "x", "--pid", "31337"]])
        runner, _ = self._runner({"InfraContainerID": (0, "abc\n"),
                                  "State.Pid": (0, "0\n")})
        with self.assertRaises(netns.NetnsError):
            netns.exec_with_pid("agent", ["/py"], runner, None)


class TestAllowDocument(unittest.TestCase):
    """allow writes an allow rule for each method and path asked, and
    edits no other: whatever the policy allowed, the new one allows
    too, and it allows what was asked."""

    DOC = policy_document("* pypi.org * allow", "* *.github.com * allow",
                          "POST api.x /v1/* allow credential=k",
                          "GET api.y * allow", "POST api.y /x block")

    def _load(self, doc):
        path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (path / "p.json").write_text(document.dumps(doc))
        return load_policy(path / "p.json")

    def _allow(self, host, methods=(), paths=(), doc=None):
        doc = doc or self.DOC
        before = self._load(doc)
        doc = document.allow(doc, before, document.host_name(host),
                             methods, paths)
        if doc is None:
            return None, before
        after = self._load(doc)
        for probe in (("GET", "pypi.org", "/x"), ("PUT", "a.github.com", "/"),
                      ("POST", "api.x", "/v1/m"), ("GET", "api.y", "/z")):
            with self.subTest(still=probe):
                self.assertFalse(after.decide(*probe).blocked)
        return doc, after

    def _rules(self, doc):
        return [(r["method"], r["host"], r["path"], r["action"])
                for r in doc["rules"]]

    def test_a_new_host_is_a_rule_of_every_method_and_path(self):
        doc, after = self._allow("Example.COM.")
        self.assertEqual(self._rules(doc)[-1],
                         ("*", "example.com", "*", "allow"))
        self.assertEqual(self._rules(doc)[:-1], self._rules(self.DOC))
        self.assertFalse(after.decide("DELETE", "example.com",
                                      "/any").blocked)

    def test_a_rule_for_each_method_and_path(self):
        doc, after = self._allow("example.com", ["get", "post"],
                                 ["/a/*", "/b"])
        self.assertEqual(self._rules(doc)[-4:], [
            ("GET", "example.com", "/a/*", "allow"),
            ("GET", "example.com", "/b", "allow"),
            ("POST", "example.com", "/a/*", "allow"),
            ("POST", "example.com", "/b", "allow")])
        self.assertFalse(after.decide("GET", "example.com", "/a/c").blocked)
        self.assertTrue(after.decide("PUT", "example.com", "/a/c").blocked)

    def test_the_one_not_given_is_star(self):
        doc, _ = self._allow("example.com", paths=["/a"])
        self.assertEqual(self._rules(doc)[-1],
                         ("*", "example.com", "/a", "allow"))
        doc, _ = self._allow("example.com", methods=["GET"])
        self.assertEqual(self._rules(doc)[-1],
                         ("GET", "example.com", "*", "allow"))

    def test_every_rule_asked_for_already_an_allow_is_none(self):
        for host, methods in (("pypi.org", ()), ("api.y", ["get"])):
            with self.subTest(host=host, methods=methods):
                self.assertIsNone(self._allow(host, methods)[0])

    def test_a_name_a_pattern_allows_still_gets_its_rule(self):
        """allow writes the rule asked for; that a broader one decides the
        same today is not a promise it will tomorrow."""
        doc, _ = self._allow("a.github.com")
        self.assertEqual(self._rules(doc)[-1],
                         ("*", "a.github.com", "*", "allow"))

    def test_a_rule_with_the_same_three_is_replaced(self):
        doc, after = self._allow("api.y", ["POST"], ["/x"])
        self.assertEqual(
            [r for r in self._rules(doc) if r[1] == "api.y"],
            [("GET", "api.y", "*", "allow"),
             ("POST", "api.y", "/x", "allow")])
        self.assertFalse(after.decide("POST", "api.y", "/x").blocked)
        self.assertTrue(after.decide("POST", "api.y", "/y").blocked)

    def test_a_brokered_host_takes_a_keyless_rule_of_every_path(self):
        """Without a credential the rule is keyless, every path or not:
        the broker sends its requests without the key."""
        doc, after = self._allow("api.x", ["GET"])
        self.assertIn({"method": "GET", "host": "api.x", "path": "*",
                       "action": "allow"}, doc["rules"])
        d = after.decide("GET", "api.x", "/anything")
        self.assertEqual((d.action, d.credential, d.keyed),
                         ("allow", "k", False))
        self.assertTrue(after.decide("POST", "api.x", "/v1/m").keyed)

    def test_a_credential_keys_the_rule(self):
        doc = self.DOC
        before = self._load(doc)
        doc = document.allow(doc, before, "api.x", ["GET"], ["/v1/models"],
                             "k")
        self.assertIn({"method": "GET", "host": "api.x",
                       "path": "/v1/models", "action": "allow",
                       "credential": "k"}, doc["rules"])
        self.assertTrue(self._load(doc).decide(
            "GET", "api.x", "/v1/models").keyed)
        self.assertIsNone(document.allow(doc, self._load(doc), "api.x",
                                         ["GET"], ["/v1/models"], "k"))

    def test_a_keyed_rule_of_every_path_is_written(self):
        doc = document.allow(self.DOC, self._load(self.DOC), "api.z",
                             (), (), "z")
        self.assertIn({"method": "*", "host": "api.z", "path": "*",
                       "action": "allow", "credential": "z"}, doc["rules"])

    def test_a_second_credential_for_a_host_is_refused(self):
        with self.assertRaisesRegex(document.RuleRefused,
                                    "brokered with k"):
            document.allow(self.DOC, self._load(self.DOC), "api.x",
                           ["GET"], ["/v2/*"], "other")

    def test_a_keyless_allow_over_a_keyed_rule_keeps_its_key(self):
        """Its own method, host and path, asked again without one, is an
        allow already: dropping the key would end the brokering unasked.
        The rules beside it are written keyless."""
        self.assertIsNone(self._allow("api.x", ["POST"], ["/v1/*"])[0])
        doc, after = self._allow("api.x", ["POST"], ["/v1/*", "/v3"])
        self.assertIn({"method": "POST", "host": "api.x", "path": "/v1/*",
                       "action": "allow", "credential": "k"}, doc["rules"])
        self.assertTrue(after.decide("POST", "api.x", "/v1/m").keyed)
        self.assertFalse(after.decide("POST", "api.x", "/v3").keyed)

    def test_a_path_with_an_encoded_slash_is_allowed_both_ways(self):
        """A request whose readings are decided differently is blocked, so
        the rule for the other reading is written too: npm asks for a
        scoped package with its slash encoded."""
        doc, after = self._allow("registry.example", ["GET"],
                                 ["/@types%2Fnode"])
        self.assertEqual(self._rules(doc)[-2:], [
            ("GET", "registry.example", "/@types%2Fnode", "allow"),
            ("GET", "registry.example", "/@types/node", "allow")])
        self.assertFalse(after.decide("GET", "registry.example",
                                      "/@types%2Fnode").blocked)

    def test_a_keyed_rules_other_reading_is_keyed_too(self):
        """A keyless allow over a keyed rule keeps its key, and so does
        every rule written for a reading it shares, in any order:
        readings keyed differently block the request."""
        doc = policy_document("POST api.x /v1/a%2Fb/c allow credential=k")
        for paths in (["/v1/a%2Fb/c"], ["/v1/a/b/c", "/v1/a%2Fb/c"],
                      ["/v1/a/b%2Fc", "/v1/a%2Fb/c"]):
            with self.subTest(paths=paths):
                written = document.allow(doc, self._load(doc), "api.x",
                                         ["POST"], paths)
                after = self._load(written)
                for path in paths + ["/v1/a/b/c"]:
                    d = after.decide("POST", "api.x", path)
                    self.assertEqual((d.blocked, d.keyed), (False, True),
                                     path)

    def test_under_tls_splice_it_says_to_write_a_splice(self):
        doc = policy_document("* pypi.org * splice", tls="splice")
        with self.assertRaisesRegex(document.RuleRefused, "splice rule"):
            document.allow(doc, self._load(doc), "example.com")

    def test_what_is_not_a_name_or_a_path(self):
        for host in ("*.example.com", "a b", "", "ex[am]ple.com", "a..b"):
            with self.subTest(host=host), \
                    self.assertRaises(document.RuleRefused):
                document.host_name(host)
        for host in ("127.1", "2130706433", "0x7f.0.0.1"):
            with self.subTest(host=host), \
                    self.assertRaisesRegex(document.RuleRefused,
                                           "written 127.0.0.1$"):
                document.host_name(host)
        self.assertEqual(document.host_name("127.0.0.1"), "127.0.0.1")
        for path, words in (("v1/x", "begins with /"),
                            ("/repos/*/pulls", "prefix rule"),
                            ("/a/./b", "'/a/b'"),
                            ("/v1/m%3Agenerate", "'/v1/m:generate'")):
            with self.subTest(path=path), \
                    self.assertRaisesRegex(document.RuleRefused, words):
                self._allow("example.com", paths=[path])


class TestBlockDocument(unittest.TestCase):
    """block writes a block rule for each method and path asked, and
    edits no other: what it asks is blocked, with its status, and the
    rest is decided as before."""

    DOC = TestAllowDocument.DOC

    _load = TestAllowDocument._load
    _rules = TestAllowDocument._rules

    def _block(self, host, methods=(), paths=(), status=None, doc=None):
        doc = doc or self.DOC
        before = self._load(doc)
        doc = document.block(doc, before, host, methods, paths, status)
        if doc is None:
            return None, before
        return doc, self._load(doc)

    def test_a_block_under_an_allow_with_its_status(self):
        doc, after = self._block("pypi.org", ["POST"], ["/legacy/*"], 202)
        self.assertEqual(doc["rules"][-1],
                         {"method": "POST", "host": "pypi.org",
                          "path": "/legacy/*", "action": "block",
                          "status": 202})
        d = after.decide("POST", "pypi.org", "/legacy/upload")
        self.assertEqual((d.action, d.status), ("block", 202))
        self.assertFalse(after.decide("GET", "pypi.org",
                                      "/legacy/x").blocked)

    def test_a_path_with_an_encoded_slash_is_blocked_with_its_status(self):
        """Its other reading is blocked alike: decided differently, the
        request would be blocked 403, whatever status was asked."""
        doc, after = self._block("pypi.org", ["POST"], ["/a%2Fb"], 202)
        self.assertIn({"method": "POST", "host": "pypi.org", "path": "/a/b",
                       "action": "block", "status": 202}, doc["rules"])
        d = after.decide("POST", "pypi.org", "/a%2Fb")
        self.assertEqual((d.action, d.status), ("block", 202))

    def test_a_pattern_and_403_unwritten(self):
        doc, after = self._block("*.Datadoghq.com")
        self.assertEqual(doc["rules"][-1],
                         {"method": "*", "host": "*.datadoghq.com",
                          "path": "*", "action": "block"})
        self.assertEqual(after.decide("GET", "a.datadoghq.com", "/").status,
                         403)

    def test_a_rule_with_the_same_three_is_replaced(self):
        doc, after = self._block("api.y", ["GET"])
        self.assertEqual(
            [r for r in self._rules(doc) if r[1] == "api.y"],
            [("POST", "api.y", "/x", "block"),
             ("GET", "api.y", "*", "block")])
        self.assertTrue(after.decide("GET", "api.y", "/z").blocked)

    def test_every_rule_asked_for_already_that_block_is_none(self):
        self.assertIsNone(self._block("api.y", ["POST"], ["/x"])[0])
        doc, _ = self._block("api.y", ["POST"], ["/x"], 404)
        self.assertEqual(doc["rules"][-1]["status"], 404)

    def test_what_is_not_a_host_or_a_path(self):
        for host in ("a b", "", "ex[am]ple.com", "a.*.com"):
            with self.subTest(host=host), \
                    self.assertRaises(document.RuleRefused):
                self._block(host)
        with self.assertRaisesRegex(document.RuleRefused, "prefix rule"):
            self._block("example.com", paths=["/repos/*/pulls"])


class TestSpliceDocument(unittest.TestCase):
    """splice writes one rule of every method and path, and edits no
    other but one of HOST's every method and path, which it replaces: a
    rule a splice would leave unread is the person's to delete, so it
    is named and the splice refused."""

    DOC = policy_document("* pypi.org * allow", "GET api.y * allow",
                          "POST api.y /x block", "* *.cdn.z * allow",
                          "* ads.cdn.z * block")

    _load = TestAllowDocument._load

    def _splice(self, host, internal=False, doc=None):
        doc = doc or self.DOC
        doc = document.splice(doc, self._load(doc), host, internal)
        return doc, doc and self._load(doc)

    def test_a_name_is_spliced_and_the_rest_decided_as_before(self):
        doc, after = self._splice("Git.Example")
        self.assertEqual(doc["rules"][:-1], self.DOC["rules"])
        self.assertEqual(doc["rules"][-1],
                         {"method": "*", "host": "git.example", "path": "*",
                          "action": "splice"})
        self.assertEqual(after.decide("GET", "git.example", "/").action,
                         "splice")
        self.assertFalse(after.decide("GET", "pypi.org", "/x").blocked)

    def test_a_whole_host_rule_of_its_own_is_replaced(self):
        doc, _ = self._splice("pypi.org")
        pypi = [r for r in doc["rules"] if r["host"] == "pypi.org"]
        self.assertEqual(pypi, [{"method": "*", "host": "pypi.org",
                                 "path": "*", "action": "splice"}])

    def test_a_block_of_a_whole_name_inside_it_stays(self):
        doc, after = self._splice("*.cdn.z")
        self.assertIn({"method": "*", "host": "ads.cdn.z", "path": "*",
                       "action": "block"}, doc["rules"])
        self.assertTrue(after.decide("GET", "ads.cdn.z", "/").blocked)
        self.assertEqual(after.decide("GET", "img.cdn.z", "/").action,
                         "splice")

    def test_every_rule_it_would_leave_unread_is_named(self):
        """Both of api.y's: deleting one, the splice still would not load."""
        with self.assertRaisesRegex(
                document.RuleRefused,
                r"^rules GET api\.y \*, POST api\.y /x are at or inside "
                r"api\.y, .* Delete them first, with moathut rule rm agent"):
            self._splice("api.y")
        with self.assertRaisesRegex(document.RuleRefused,
                                    r"^rule \* pypi\.org \* is at or inside "
                                    r"\*\.org"):
            self._splice("*.org")

    def test_spliced_so_already_is_none(self):
        doc, _ = self._splice("git.example")
        self.assertEqual(self._splice("git.example", doc=doc), (None, None))

    def test_a_host_inside_a_splice_is_spliced_already(self):
        doc, _ = self._splice("*.git.example")
        with self.assertRaisesRegex(document.RuleRefused,
                                    r"inside splice \* \*\.git\.example \*"):
            self._splice("a.git.example", doc=doc)

    def test_every_host_is_tls_splice(self):
        with self.assertRaisesRegex(document.RuleRefused, "tls \"splice\""):
            self._splice("*")

    def test_internal_lists_a_name_and_never_a_pattern(self):
        doc, _ = self._splice("nas.lan", internal=True)
        self.assertEqual(doc["internal_expected"], ["nas.lan"])
        self.assertEqual(self._splice("nas.lan", True, doc), (None, None))
        with self.assertRaisesRegex(document.RuleRefused, "never a pattern"):
            self._splice("*.lan", internal=True)

    def test_under_tls_splice_it_is_the_rule_to_write(self):
        doc = policy_document("* a.example * splice", tls="splice",
                              default="block")
        doc, after = self._splice("b.example", doc=doc)
        self.assertEqual(after.decide("GET", "b.example", "/").action,
                         "splice")

    def test_what_is_not_a_host(self):
        for host in ("a b", "", "a.*.com"):
            with self.subTest(host=host), \
                    self.assertRaises(document.RuleRefused):
                self._splice(host)


class TestRemoveDocument(unittest.TestCase):
    """rm takes out the rules asked for, whatever their action, and no
    other, so a request they decided is decided by the next rule; a
    rule asked for that is not there is refused, naming the host's."""

    DOC = policy_document("* pypi.org * allow", "* *.pypi.org * block",
                          "GET api.y * allow", "POST api.y /x block 202",
                          "PUT api.y /x allow credential=k",
                          "GET reg.x /@t%2Fn allow", "GET reg.x /@t/n allow",
                          "* nas.lan * allow", internal_expected=["nas.lan"])

    _load = TestAllowDocument._load
    _rules = TestAllowDocument._rules

    def _rm(self, host, methods=(), paths=(), internal=False, doc=None):
        doc = doc or self.DOC
        doc, removed, delisted = document.remove(doc, self._load(doc), host,
                                                 methods, paths, internal)
        return doc, removed, delisted, self._load(doc)

    def test_a_host_s_rule_of_every_method_and_path(self):
        doc, removed, delisted, after = self._rm("PyPI.org")
        self.assertEqual(removed, ["* pypi.org *"])
        self.assertFalse(delisted)
        self.assertEqual(self._rules(doc), self._rules(self.DOC)[1:])
        self.assertEqual(after.decide("GET", "pypi.org", "/").rule.name,
                         "default")
        self.assertTrue(after.decide("GET", "a.pypi.org", "/").blocked)

    def test_a_pattern_a_method_and_a_path_whatever_the_action(self):
        for host, methods, paths, gone in (
                ("*.pypi.org", (), (), "* *.pypi.org *"),
                ("api.y", ("post",), ("/x",), "POST api.y /x"),
                ("api.y", ("PUT",), ("/x",), "PUT api.y /x")):
            with self.subTest(gone=gone):
                doc, removed, _, _ = self._rm(host, methods, paths)
                self.assertEqual(removed, [gone])
                self.assertEqual(len(doc["rules"]),
                                 len(self.DOC["rules"]) - 1)

    def test_the_last_keyed_rule_takes_the_credential_with_it(self):
        _, _, _, after = self._rm("api.y", ["PUT"], ["/x"])
        self.assertIsNone(after.credential_for("api.y"))

    def test_a_path_s_twin_goes_whichever_reading_is_given(self):
        """A twin left alone would block every request whose readings it
        splits."""
        for path in ("/@t%2Fn", "/@t/n"):
            with self.subTest(path=path):
                _, removed, _, after = self._rm("reg.x", ["GET"], [path])
                self.assertEqual(set(removed), {"GET reg.x /@t%2Fn",
                                                "GET reg.x /@t/n"})
                self.assertFalse(after.named("reg.x"))

    def test_a_reading_that_says_otherwise_is_no_twin(self):
        doc = policy_document("GET reg.x /@t%2Fn block",
                              "GET reg.x /@t/n allow", "* reg.x * allow")
        _, removed, _, after = self._rm("reg.x", ["GET"], ["/@t/n"],
                                        doc=doc)
        self.assertEqual(removed, ["GET reg.x /@t/n"])
        self.assertTrue(after.decide("GET", "reg.x", "/@t%2Fn").blocked)

    def test_internal_takes_the_name_out_of_internal_expected(self):
        doc, removed, delisted, after = self._rm("nas.lan", internal=True)
        self.assertEqual((removed, delisted), (["* nas.lan *"], True))
        self.assertEqual(doc["internal_expected"], [])
        self.assertEqual(after.internal_expected, ())
        doc = policy_document("* pypi.org * allow",
                              internal_expected=["nas.lan"])
        doc, removed, delisted, after = self._rm("nas.lan", internal=True,
                                                 doc=doc)
        self.assertEqual((removed, delisted), ([], True))
        self.assertEqual(self._rules(doc), [("*", "pypi.org", "*",
                                             "allow")])

    def test_without_internal_the_name_stays_listed(self):
        _, _, delisted, after = self._rm("nas.lan")
        self.assertFalse(delisted)
        self.assertEqual(after.internal_expected, ("nas.lan",))

    def test_what_is_not_there_is_refused_naming_the_host_s_rules(self):
        for host, methods, paths, internal, words in (
                ("api.y", ("DELETE",), (), False,
                 "no rule DELETE api.y \\*; api.y has GET api.y \\*, "
                 "POST api.y /x, PUT api.y /x"),
                ("api.y", ("GET", "PATCH"), (), False, "PATCH api.y"),
                ("nowhere.example", (), (), False,
                 "no rule has the host nowhere.example"),
                ("nowhere.example", (), (), True,
                 "no rule \\* nowhere.example \\*, and nowhere.example is "
                 "not in internal_expected"),
                ("*.pypi.org", (), (), True, "never a pattern"),
                ("a b", (), (), False, "host"),
                ("api.y", (), ("x",), False, "begins with /")):
            with self.subTest(host=host, methods=methods, paths=paths), \
                    self.assertRaisesRegex(document.RuleRefused, words):
                self._rm(host, methods, paths, internal)
        # Its rule is there, so an unlisted name is no refusal.
        _, removed, delisted, _ = self._rm("pypi.org", internal=True)
        self.assertEqual((removed, delisted), (["* pypi.org *"], False))


def _line(**fields):
    doc = dict.fromkeys(("ts", "host", "method", "path", "decision",
                         "reason", "status", "credential", "rule",
                         "rule_split"))
    doc.update(ts="2026-09-30T01:02:03.456Z", mode="terminate")
    doc.update(fields)
    return doc


class TestRecordWindow(unittest.TestCase):
    def test_a_window_is_a_count_of_minutes_hours_days_or_weeks(self):
        self.assertEqual([record.window(w) for w in
                          ("90m", "12h", "7d", "2w")],
                         [5400, 43200, 604800, 1209600])
        for bad in ("", "7", "d", "0d", "07d", "7 d", "-7d", "7y", "1.5h"):
            with self.subTest(bad=bad), self.assertRaisesRegex(
                    ValueError, "not a window"):
                record.window(bad)

    def test_since_keeps_the_lines_at_or_after_the_start(self):
        start = datetime.datetime(2026, 9, 30, 1, 2, 3, 456000,
                                  datetime.UTC).timestamp()
        docs = [_line(host="a"), _line(host="b", ts="2026-09-30T01:02:03.455Z"),
                _line(host="c", ts="2026-10-01T00:00:00.000Z"),
                _line(host="d", ts=None), _line(host="e", ts="soon"),
                _line(host="f", ts=7)]
        self.assertEqual([d["host"] for d in record.since(docs, start)],
                         ["a", "c"])


class TestRecordRotation(unittest.TestCase):
    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.dir / "requests.log"

    def _write(self, n):
        # As the inspector creates it.
        self.path.write_text(json.dumps(_line(host=f"h{n}")) + "\n")
        self.path.chmod(0o600)

    def test_a_record_under_its_size_stays(self):
        self._write(0)
        self.assertFalse(record.rotate(self.path, max_bytes=1 << 20))
        self.assertFalse(record.rotate(self.dir / "none", max_bytes=0))
        self.assertEqual(record.records(self.path), [self.path])

    def test_rotations_keep_the_newest_and_compress_the_rest(self):
        """Every rotated record read back, the oldest first; the newest is
        left as the inspector may still be writing its last line."""
        for n in range(record.KEEP + 3):
            self._write(n)
            self.assertTrue(record.rotate(self.path, max_bytes=1))
        self._write(record.KEEP + 3)
        files = record.records(self.path)
        self.assertEqual([p.name for p in files], [
            "requests.log.4.gz", "requests.log.3.gz", "requests.log.2.gz",
            "requests.log.1", "requests.log"])
        self.assertEqual(
            [doc["host"] for p in files for doc in record.lines(p)],
            ["h3", "h4", "h5", "h6", "h7"])
        for p in files:
            self.assertEqual(p.stat().st_mode & 0o777, 0o600, p)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()),
                         sorted(p.name for p in files))


class TestRecordReading(unittest.TestCase):
    def test_a_line_as_a_person_reads_it(self):
        self.assertEqual(
            record.format_line(_line(host="api.x", method="POST",
                                     path="/v1/m", decision="allowed",
                                     status=200, credential="k",
                                     rule="POST api.x /v1/*")),
            "2026-09-30T01:02:03.456Z  allowed 200  POST    api.x/v1/m  [k]"
            "  rule=POST api.x /v1/*")
        self.assertEqual(
            record.format_line(_line(host="evil.example", decision="blocked",
                                     status=403, reason=DROP_BLOCKED,
                                     rule="default")),
            "2026-09-30T01:02:03.456Z  blocked 403  terminate "
            "evil.example  (blocked by rule)  rule=default")
        self.assertEqual(
            record.format_line(_line(host="evil.example", decision="blocked",
                                     status=421, method="GET", path="/",
                                     reason=DROP_MISDIRECTED)),
            "2026-09-30T01:02:03.456Z  blocked 421  GET     evil.example/  "
            "(host does not match the server name)  suspect")
        self.assertTrue(
            record.format_line(_line(host="a.example", decision="blocked",
                                     status=403, method="GET", path="/a%2Fb",
                                     reason=DROP_READINGS_SPLIT,
                                     rule="default",
                                     rule_split="* a.example /a/*"))
            .endswith("rule=default  rule_split=* a.example /a/*"))
        self.assertTrue(record.format_line(
            _line(host="a.example", method="POST", path="/r",
                  method_override=["DELETE", "PUT"]))
            .endswith("  override=DELETE,PUT"))

    def test_the_refusals_the_policy_still_makes(self):
        """A refusal the policy no longer makes is not one to act on: a
        request is asked of decide, and a connection blocked at its
        ClientHello of sole."""
        policy = _policy(self, "GET api.y * allow", "* now.listed * allow")
        docs = [_line(host="evil.example", decision="blocked",
                      reason=DROP_BLOCKED, rule="default")] * 3 + [
            _line(host="now.listed", decision="blocked",
                  reason=DROP_BLOCKED, rule="default"),
            _line(host="api.y", method="POST", path="/p",
                  decision="blocked", reason=DROP_BLOCKED, rule="default"),
            _line(host="api.y", method="GET", path="/p", decision="blocked",
                  reason=DROP_BLOCKED, rule="default"),
            _line(host=None, decision="blocked", reason="not TLS"),
            _line(host="pypi.org", decision="allowed", status=200)]
        self.assertEqual(record.refusals(docs, policy), [
            (3, "evil.example", DROP_BLOCKED, ()),
            (1, "-", "not TLS", ()),
            (1, "api.y", DROP_BLOCKED, ("POST", "/p", ()))])

    def test_a_connection_blocked_where_requests_are_decided_one_by_one(self):
        """A name with no rule deciding all of it has no `sole`: its
        ClientHello block still stands while no request to it could be
        allowed, and goes once one could."""
        policy = _policy(self, "GET shut.example /x block",
                         "POST shut.example /y block",
                         "GET open.example /x allow")
        docs = [_line(host="shut.example", decision="blocked",
                      reason=DROP_BLOCKED, rule="* shut.example *"),
                _line(host="open.example", decision="blocked",
                      reason=DROP_BLOCKED, rule="* open.example *")]
        self.assertEqual(record.refusals(docs, policy), [
            (1, "shut.example", DROP_BLOCKED, ())])

    def test_a_split_still_made(self):
        policy = _policy(self, "* a.example /a/* allow")
        docs = [_line(host="a.example", method="GET", path="/a%2Fb",
                      decision="blocked", reason=DROP_READINGS_SPLIT)]
        self.assertEqual(record.refusals(docs, policy), [
            (1, "a.example", DROP_READINGS_SPLIT,
             ("GET", "/a%2Fb", ()))])

    def test_an_override_is_asked_of_the_policy_again(self):
        policy = _policy(self, "* a.example * allow",
                         "DELETE a.example /r/* block")
        docs = [_line(host="a.example", method="POST", path="/r/x",
                      decision="blocked", reason=DROP_READINGS_SPLIT,
                      method_override=["DELETE"]),
                _line(host="a.example", method="POST", path="/r/x",
                      decision="blocked", reason=DROP_READINGS_SPLIT,
                      method_override=["PUT"])]
        self.assertEqual(record.refusals(docs, policy), [
            (1, "a.example", DROP_READINGS_SPLIT,
             ("POST", "/r/x", ("DELETE",)))])

    def test_a_split_noted_on_a_request_refused_otherwise_stands(self):
        """`rule_split` is written on every request whose readings two
        rules decided, allowed ones too. A filter's refusal of one is not
        the rules' decision, so the policy allowing it hides nothing."""
        policy = _policy(self, "* a.example * allow")
        docs = [_line(host="a.example", method="GET", path="/a%2Fb",
                      decision="blocked", reason=DROP_FILTER_REFUSED,
                      rule="* a.example *", rule_split="* a.example /a/*")]
        self.assertEqual(record.refusals(docs, policy), [
            (1, "a.example", DROP_FILTER_REFUSED, ())])

    def test_a_request_sent_to_dial_again_is_no_refusal(self):
        """A 421 for a name a splice rule loaded since the session began
        now decides: the guest dials again, and that dial is spliced."""
        policy = _policy(self, "* a.example * splice")
        docs = [_line(host="a.example", method="GET", path="/",
                      decision="blocked", reason=DROP_SPLICED_SINCE)]
        self.assertEqual(record.refusals(docs, policy), [])

    def test_lines_written_before_rules_are_skipped(self):
        """Their reasons name lists no policy has, so whether the policy
        still makes them cannot be asked."""
        policy = _policy(self)
        docs = [_line(host="evil.example", decision="drop",
                      reason="not allowlisted"),
                _line(host="api.y", method="GET", path="/", decision="drop",
                      reason="not permitted by policy")]
        self.assertEqual(record.refusals(docs, policy), [])

    def test_the_names_no_rule_names(self):
        policy = _policy(self, "* pypi.org * allow", "* * /x block")
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        status = tmp / "resolve-status.json"
        self.assertEqual(record.unlisted(status, policy), [])
        status.write_text(json.dumps({"unlisted_names": {
            "a.example": 2, "pypi.org": 1, "b.example": 5}}))
        self.assertEqual(record.unlisted(status, policy),
                         [(5, "b.example"), (2, "a.example")])

    def test_a_name_asked_for_is_left_out_once_it_could_be_allowed(self):
        """Refusals only: under an allow `default` a name no rule names is
        let through, and a name only a rule blocks is still refused."""
        policy = _policy(self, "* shut.example * block", default="allow")
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        status = tmp / "resolve-status.json"
        status.write_text(json.dumps({"unlisted_names": {
            "a.example": 2, "shut.example": 1}}))
        self.assertEqual(record.unlisted(status, policy),
                         [(1, "shut.example")])

    def test_follow_shows_the_last_lines_then_new_ones_and_rotations(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = tmp / "requests.log"
        old = [_line(host=f"h{i}.example", decision="allowed", status=200)
               for i in range(5)]
        path.write_text("".join(json.dumps(d) + "\n" for d in old))
        seen, steps = [], []

        def pause(_interval):
            steps.append(len(seen))
            if len(steps) == 1:
                with path.open("a") as f:
                    f.write(json.dumps(_line(host="new.example")) + "\n")
                    f.write('{"half')
            elif len(steps) == 2:
                # Renamed away, and a new record already longer than the
                # old one was when read.
                path.rename(tmp / "requests.log.1")
                path.write_text("".join(
                    json.dumps(_line(host=f"r{i}.example")) + "\n"
                    for i in range(9)))
            elif len(steps) == 3:
                # Truncated where it is.
                path.write_text(json.dumps(_line(host="cut.example")) + "\n")
            else:
                raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            record.follow(path, seen.append, last=2, pause=pause)
        self.assertEqual([line.split()[4] for line in seen],
                         ["h3.example", "h4.example", "new.example"]
                         + [f"r{i}.example" for i in range(9)]
                         + ["cut.example"])


class TestRulesDraft(unittest.TestCase):
    """The draft `moathut rules` opens: the record grouped by request,
    each line's action and `decided by` from the policy now."""

    def _groups(self, *lines):
        return hut_rules.groups(
            _line(host=host, method=method, path=path)
            for n, method, host, path in lines for _ in range(n))

    def test_groups_are_counted_and_sorted_by_host_path_method(self):
        groups = self._groups((2, "POST", "b.example", "/a"),
                              (1, "GET", "b.example", "/a"),
                              (3, "GET", "a.example", "/z"),
                              (1, None, "a.example", None),
                              (1, "GET", None, "/"))
        self.assertEqual([(g.method, g.host, g.path, g.n) for g in groups],
                         [(None, "a.example", None, 1),
                          ("GET", "a.example", "/z", 3),
                          ("GET", "b.example", "/a", 1),
                          ("POST", "b.example", "/a", 2)])

    def test_an_override_set_is_its_own_group(self):
        policy = _policy(self, "* a.example * allow",
                         "DELETE a.example /r/* block")
        lines = [_line(host="a.example", method="POST", path="/r/x",
                       method_override=over)
                 for over in (None, ["DELETE"], ["DELETE"], ["PUT"])]
        groups = hut_rules.groups(lines)
        self.assertEqual([(g.n, g.overrides) for g in groups],
                         [(1, ()), (2, ("DELETE",)), (1, ("PUT",))])
        text, original = hut_rules.draft(policy, groups)
        self.assertRegex(text, r"(?m)^block\s+POST\s+a\.example\s+/r/x\s+"
                               r"2  override=DELETE  \* a\.example \* "
                               r"DELETE a\.example /r/\*$")
        self.assertRegex(text, r"(?m)^allow\s+POST\s+a\.example\s+/r/x\s+"
                               r"1  override=PUT  \* a\.example \*$")
        self.assertEqual(original, {
            (("allow", "POST", "a.example", "/r/x"), ()),
            (("block", "POST", "a.example", "/r/x"), ("DELETE",)),
            (("allow", "POST", "a.example", "/r/x"), ("PUT",))})
        doc = {"rules": []}
        self.assertIsNone(hut_rules.written(doc, text, original, groups))
        # Each line's edit is its own, though another line has its words.
        for old, new in (("allow", "block"), ("block", "allow")):
            line = next(t for t in text.splitlines()
                        if t.startswith(old) and "PUT" not in t)
            edited = text.replace(line, line.replace(old, new, 1))
            written = hut_rules.written(doc, edited, original, groups)
            self.assertEqual(written["rules"], [
                {"method": "POST", "host": "a.example", "path": "/r/x",
                 "action": new}])
        self.assertIn("# too, but writes a rule for the method as sent "
                      "alone.\n", text)
        plain, _ = hut_rules.draft(policy, groups[:1])
        self.assertNotIn("override=", plain)
        after = _policy(self, "* a.example * allow")
        self.assertEqual(hut_rules.replay(policy, after, groups), [
            (2, "POST override=DELETE", "a.example/r/x", "blocked 403",
             "allowed")])

    def test_a_host_line_shows_sole_or_that_requests_decide(self):
        policy = _policy(self, "* *.apple.com * splice",
                         "GET forge.local /x allow")
        groups = self._groups((1, None, "gs.apple.com", None),
                              (1, None, "forge.local", None))
        text, _ = hut_rules.draft(policy, groups)
        self.assertRegex(text, r"(?m)^splice\s+-\s+gs\.apple\.com\s+-\s+"
                               r"1\s+\* \*\.apple\.com \*$")
        self.assertRegex(text, r"(?m)^\?\s+-\s+forge\.local\s+-\s+1\s+"
                               r"each request$")

    def test_a_split_names_both_rules(self):
        policy = _policy(self, "* a.example /a/* allow")
        text, _ = hut_rules.draft(
            policy, self._groups((1, "GET", "a.example", "/a%2Fb")))
        self.assertRegex(text, r"(?m)^block\s+GET\s+a\.example\s+/a%2Fb"
                               r"\s+1\s+default \* a\.example /a/\*$")

    def test_a_block_with_another_status_shows_the_status(self):
        policy = _policy(self, "POST *.example /logs block 202")
        text, _ = hut_rules.draft(
            policy, self._groups((1, "POST", "i.example", "/logs")))
        self.assertRegex(text, r"(?m)^202\s+POST\s+i\.example")

    def test_a_host_and_its_rule_show_the_twenty_with_most_lines(self):
        groups = self._groups(*((i + 1, "GET", "files.example", f"/p/{i}")
                                for i in range(23)),
                              (1, "GET", "other.example", "/"))
        policy = _policy(self, "* files.example /p/* allow")
        text, _ = hut_rules.draft(policy, groups)
        self.assertNotRegex(text, r"(?m)\s/p/[012]\s")
        self.assertRegex(text, r"(?m)\s/p/22\s")
        self.assertIn("# 3 more under * files.example /p/*\nblock", text)
        self.assertIn("moathut review agent HOST, shows every line", text)

    def test_another_program_s_wording_is_its_own(self):
        """moatery's draft and refusals name the calling program's
        commands, from its Wording, and none of moathut's."""
        wording = rule_draft.Wording(
            edit_policy="tool edit W", write_rule="tool suggest W",
            keyed_rule="tool suggest W --credential",
            one_host="tool draft W HOST")
        groups = self._groups(*((i + 1, "GET", "files.example", f"/p/{i}")
                                for i in range(23)),
                              (1, "*", "odd.example", "/"))
        policy = _policy(self, "* files.example /p/* allow")
        text, original = rule_draft.draft(policy, groups, wording=wording)
        for said in ("# with tool suggest W --credential.",
                     "# one host, tool draft W HOST, shows every line.",
                     "# nothing: tool suggest W writes a rule."):
            self.assertIn(said, text)
        self.assertNotIn("moathut", text)
        edited = text + "allow GET never.example / \n"
        with self.assertRaisesRegex(ValueError, "written with tool edit W$"):
            rule_draft.written({"rules": []}, edited, original, groups,
                               wording=wording)
        with self.assertRaisesRegex(rule_writes.RuleRefused,
                                    "written with tool edit W$"):
            rule_writes.host_name("*.example", edit_policy="tool edit W")

    def test_a_draft_narrowed_to_a_host_shows_every_line(self):
        """A `# N more` line writes nothing, so a draft that folds can't
        say what every request should get; narrowed to a host, it can."""
        groups = self._groups(*((i + 1, "GET", "files.example", f"/p/{i}")
                                for i in range(23)))
        policy = _policy(self, "* files.example /p/* allow")
        text, original = hut_rules.draft(policy, groups, "files.example")
        self.assertRegex(text, r"(?m)\s/p/0\s")
        self.assertNotIn("more under", text)
        self.assertNotIn("shows every line", text)
        self.assertEqual(len(original), 23)

    def test_a_keyed_host_line_says_the_key(self):
        """A host line agrees with the request lines under it: a pattern
        or default that allows a brokered name allows it keyless, and a
        keyed rule of every path keys it."""
        before = _policy(self, "* api.x * allow credential=k")
        after = _policy(self, "GET api.x /v1/* allow credential=k",
                        default="allow")
        groups = self._groups((1, None, "api.x", None),
                              (1, "GET", "api.x", "/"))
        self.assertEqual(hut_rules.replay(before, after, groups), [
            (1, "-", "api.x", "allowed with k", "per request"),
            (1, "GET", "api.x/", "allowed with k", "allowed")])
        self.assertEqual(hut_rules.decided(after, groups[1]),
                         ("allow", ("default",)))

    def test_the_replay_says_allowed_without_a_status(self):
        before = _policy(self)
        after = _policy(self, "* a.example * allow",
                        "* *.apple.com * splice")
        groups = self._groups((2, "GET", "a.example", "/"),
                              (1, None, "gs.apple.com", None),
                              (1, "GET", "b.example", "/"))
        self.assertEqual(hut_rules.replay(before, after, groups), [
            (2, "GET", "a.example/", "blocked 403", "allowed"),
            (1, "-", "gs.apple.com", "blocked 403", "spliced")])
        self.assertEqual(hut_rules.said([]), [
            "no request in the record would be decided differently"])


    KEYED = ("GET api.x /repos/* allow credential=k",
             "* api.x * allow")

    def _keyed_draft(self):
        policy = _policy(self, *self.KEYED)
        groups = self._groups((2, "GET", "api.x", "/repos/a"),
                              (1, "GET", "api.x", "/user"),
                              (1, "GET", "api.x", "/repos/*"))
        return policy, groups, hut_rules.draft(policy, groups)

    def test_decided_by_shows_the_credential(self):
        _, _, (text, _) = self._keyed_draft()
        self.assertRegex(text, r"(?m)^allow\s+GET\s+api\.x\s+/repos/a\s+"
                               r"2\s+GET api\.x /repos/\* credential=k$")
        self.assertRegex(text, r"(?m)^allow\s+GET\s+api\.x\s+/user\s+"
                               r"1\s+\* api\.x \*$")
        # A request whose path holds a * is not the rule's own line, which
        # its words spell: a comment, naming the rule.
        self.assertRegex(text, r"(?m)^# allow\s+GET\s+api\.x\s+/repos/\*\s+"
                               r"1\s+GET api\.x /repos/\* credential=k  "
                               r"literal$")

    def test_a_literal_star_or_dash_the_workload_sent_writes_nothing(self):
        """`*` and `-` are methods, `-` a host and `/admin/*` a path a
        request can carry, and a rule spelt with the same words reads
        each as any: a line for one is a comment, so changing its action
        cannot write every method, every host or a prefix."""
        policy = _policy(self)
        groups = self._groups((1, "*", "a.example", "/admin/*"),
                              (1, "-", "a.example", "/x"),
                              (1, "GET", "-", "/x"),
                              (1, None, "-", None),
                              (1, "GET", "a.example", "/y"))
        text, original = hut_rules.draft(policy, groups)
        for fields in (r"\*\s+a\.example\s+/admin/\*", r"-\s+a\.example\s+/x",
                       r"GET\s+-\s+/x", r"-\s+-\s+-"):
            with self.subTest(fields=fields):
                self.assertRegex(text, rf"(?m)^# block\s+{fields}\s+1\s+"
                                       r"default  literal$")
        self.assertRegex(text, r"(?m)^block\s+GET\s+a\.example\s+/y\s+1\s+"
                               r"default$")
        self.assertIn("# A line ending literal", text)
        self.assertEqual(original, {(("block", "GET", "a.example", "/y"),
                                     ())})
        allowed = re.sub(r"(?m)block(?=\s+\S+\s+\S+\s+\S+\s+1\s)", "allow",
                         text)
        self.assertEqual(len(re.findall(r"(?m)^(# )?allow ", allowed)), 5)
        written = hut_rules.written(policy_document(), allowed, original,
                                    groups)
        self.assertEqual(written["rules"], [
            {"method": "GET", "host": "a.example", "path": "/y",
             "action": "allow"}])

    def test_a_draft_without_one_says_nothing_of_literals(self):
        text, _ = hut_rules.draft(_policy(self), self._groups(
            (1, "GET", "a.example", "/y")))
        self.assertNotIn("literal", text)

    def test_an_unchanged_line_keeps_its_rule_and_its_credential(self):
        policy, groups, (text, original) = self._keyed_draft()
        doc = policy_document(*self.KEYED)
        self.assertIsNone(hut_rules.written(doc, text, original, groups))
        edited = re.sub(r"(?m)^allow(?=.*/user)", "block", text)
        written = hut_rules.written(doc, edited, original, groups)
        self.assertIn(doc["rules"][0], written["rules"])

    def test_a_line_spelling_a_keyed_allow_keeps_its_key(self):
        """A line changed to the method, host and path of a keyed allow
        that has no line of its own rewrites that rule; written keyless,
        it would take the key off a rule the draft never showed."""
        policy = _policy(self, *self.KEYED)
        groups = self._groups((1, "GET", "api.x", "/repos/a"))
        _, original = hut_rules.draft(policy, groups)
        doc = policy_document(*self.KEYED)
        written = hut_rules.written(doc, "allow GET api.x /repos/*\n",
                                    original, groups)
        self.assertIn(doc["rules"][0], written["rules"])

    def test_a_line_spelling_a_keyed_allow_keys_its_other_reading(self):
        """The rule a line writes for its path's other reading takes the
        key of the keyed allow it spells: readings keyed differently
        block the request."""
        doc = policy_document("GET api.x /a%2Fb/* allow credential=k",
                              "* api.x * allow")
        policy = policy_from_document(doc)
        groups = self._groups((1, "GET", "api.x", "/a%2Fb/c"))
        _, original = hut_rules.draft(policy, groups)
        written = hut_rules.written(doc, "allow GET api.x /a%2Fb/*\n",
                                    original, groups)
        self.assertIn({"method": "GET", "host": "api.x", "path": "/a/b/*",
                       "action": "allow", "credential": "k"},
                      written["rules"])
        d = policy_from_document(written).decide("GET", "api.x", "/a%2Fb/c")
        self.assertEqual((d.blocked, d.keyed), (False, True))

    def test_a_prefix_ending_in_an_encoded_slash_is_refused_as_written(self):
        """Its other reading is no rule's path, so the refusal names the
        line's own and the form to write."""
        doc = policy_document("* api.x * allow")
        policy = policy_from_document(doc)
        groups = self._groups((1, "GET", "api.x", "/a%2F"))
        _, original = hut_rules.draft(policy, groups)
        with self.assertRaises(ValueError) as caught:
            hut_rules.written(doc, "block GET api.x /a%2F/*\n", original,
                              groups)
        self.assertRegex(str(caught.exception),
                         r"^line 1: rule GET api\.x /a%2F/\*: .*"
                         r"written '/a%2F'$")

    def test_a_widened_keyed_line_is_written_keyless(self):
        """A key is added only by allow --credential or network-policy:
        a line widened to a prefix under the keyed one writes a keyless
        rule, the requests it covers lose the key, and the replay says
        so."""
        policy, groups, (_, original) = self._keyed_draft()
        doc = policy_document(*self.KEYED)
        written = hut_rules.written(doc, "allow GET api.x /repos/a/*\n",
                                    original, groups)
        self.assertIn({"method": "GET", "host": "api.x",
                       "path": "/repos/a/*", "action": "allow"},
                      written["rules"])
        after = policy_from_document(written)
        self.assertFalse(after.decide("GET", "api.x", "/repos/a").keyed)
        self.assertEqual(hut_rules.replay(policy, after, groups), [
            (2, "GET", "api.x/repos/a", "allowed with k", "allowed")])

    def test_a_keyed_rules_own_line_blocked_drops_its_key(self):
        policy, groups, (text, original) = self._keyed_draft()
        doc = policy_document(*self.KEYED)
        written = hut_rules.written(doc, "block GET api.x /repos/*\n",
                                    original, groups)
        self.assertIn({"method": "GET", "host": "api.x", "path": "/repos/*",
                       "action": "block"}, written["rules"])
        after = policy_from_document(written)
        self.assertEqual(after.credentials, ())
        self.assertEqual(hut_rules.replay(policy, after, groups), [
            (2, "GET", "api.x/repos/a", "allowed with k", "blocked 403"),
            (1, "GET", "api.x/repos/*", "allowed with k", "blocked 403")])

    def test_a_line_whose_rule_matches_its_requests_loosely(self):
        """A line rewritten to another spelling of its path writes the
        rule: its loose reading decides the record's requests."""
        groups = self._groups((1, "POST", "a.example", "/x/"))
        doc = policy_document()
        written = hut_rules.written(doc, "block POST a.example /X\n",
                                    set(), groups)
        self.assertEqual(written["rules"], [
            {"method": "POST", "host": "a.example", "path": "/X",
             "action": "block"}])
        with self.assertRaisesRegex(ValueError, "matches no request"):
            hut_rules.written(doc, "block POST a.example /y\n", set(),
                              groups)

    def test_a_splice_allows_what_port_80_read(self):
        """A splice rule's https connections are never read, and its
        requests over port 80 are read and allowed: each part of a group
        is replayed as what happens to it."""
        before = _policy(self)
        after = _policy(self, "* *.apple.com * splice")
        docs = [_line(host="gs.apple.com", method="GET", path="/x",
                      mode=mode) for mode in ("terminate", "forward",
                                              "forward")]
        groups = hut_rules.groups(docs)
        self.assertEqual([(g.n, g.forwarded) for g in groups], [(3, 2)])
        self.assertEqual(hut_rules.replay(before, after, groups), [
            (2, "GET", "http://gs.apple.com/x", "blocked 403", "allowed"),
            (1, "GET", "gs.apple.com/x", "blocked 403", "spliced")])


class FakeHost:
    """podman, systemctl and moat-mint-ca, as far as the commands ask."""

    def __init__(self, state_root, rules=True, load_state="loaded",
                 unshare=True, broker=True, broker_state="active",
                 listeners=True, listener_state="active", dirs=None,
                 reloads=True, pod=False, pod_state="inactive", up=(),
                 raced=False, stops=True, counted=(0, 0), resolved=None,
                 bash=True, sshd=True):
        self.calls = []
        # Whether the image has /bin/bash and /usr/sbin/sshd.
        self.bash = bash
        self.sshd = sshd
        self.inputs = []
        self.state_root = state_root
        self.rules = rules
        self.load_state = load_state
        self.unshare = unshare
        self.broker = broker
        self.broker_state = broker_state
        self.listeners = listeners
        self.listener_state = listener_state
        # With the dirs, a reload of an inspector writes the digest of its
        # hut's policy to its status file, as the inspector does.
        self.dirs = dirs
        self.reloads = reloads
        # What each internal_expected name resolves to when the inspector
        # reloads, which it writes as the addresses pinned.
        self.resolved = resolved or {}
        # Whether `podman pod exists` finds the hut's pod, and what its
        # unit's state is.
        self.pod = pod
        self.pod_state = pod_state
        # The units an is-active of all a hut's reports up; with RACED, a
        # start cancelled the first stop of them, and without STOPS no
        # stop takes.
        self.up = set(up)
        self.raced = raced
        self.stops = stops
        # The packets the egress chain's rules counted: QUIC, and every
        # one it dropped.
        self.counted = counted

    def __call__(self, argv, *, input=None, check=True, env=None):
        self.calls.append(argv)
        self.inputs.append(input)
        line = " ".join(argv)
        code, out = 0, ""
        if argv[:3] == ["podman", "container", "exists"]:
            code = 1
        elif argv[-3:-1] == ["test", "-d"]:
            code = 0 if Path(argv[-1]).is_dir() else 1
        elif argv[:3] == ["podman", "pod", "exists"]:
            code = 0 if self.pod else 1
        elif argv[:3] == ["systemd-creds", "--user", "encrypt"]:
            Path(argv[-1]).write_text("SEALED\n")
        elif argv[:3] == ["systemctl", "--user", "start"] and \
                argv[-1].endswith("-broker.service"):
            code = 0 if self.broker else 1
        elif argv[:3] == ["systemctl", "--user", "is-active"] and \
                len(argv) > 4:
            out = "".join("active\n" if unit in self.up else "inactive\n"
                          for unit in argv[3:])
        elif argv[:3] == ["systemctl", "--user", "stop"]:
            if self.raced:
                self.raced = False
            elif self.stops:
                self.up -= set(argv[3:])
        elif argv[:3] == ["systemctl", "--user", "is-active"] and \
                argv[-1].endswith("-broker.service"):
            out = self.broker_state + "\n"
        elif argv[:3] == ["systemctl", "--user", "is-active"] and \
                argv[-1].endswith(("-inspect.service", "-resolve.service")):
            out = self.listener_state + "\n"
        elif argv[:3] == ["systemctl", "--user", "is-active"] and \
                argv[-1].endswith("-pod.service"):
            out = self.pod_state + "\n"
        elif argv[:3] == ["systemctl", "--user", "is-active"] and \
                len(argv) == 4 and argv[-1] in self.up:
            out = "active\n"
        elif argv[:3] == ["systemctl", "--user", "try-restart"] or (
                argv[:3] == ["systemctl", "--user", "start"] and argv[-1]
                .endswith(("-inspect.service", "-resolve.service"))):
            code = 0 if self.listeners else 1
        elif argv[:3] == ["systemctl", "--user", "reload"] and \
                argv[-1].endswith("-inspect.service"):
            if self.dirs and self.reloads:
                hut = Hut(argv[-1].removeprefix("moathut-")
                          .removesuffix("-inspect.service"), self.dirs)
                status = {INSPECT_DIGEST_KEY:
                          inspect_policy_digest(hut.policy.read_text())}
                if hut.request_filters.exists():
                    status[REQUEST_FILTERS_DIGEST_KEY] = (
                        inspect_policy_digest(
                            hut.request_filters.read_text()))
                listed = json.loads(hut.policy.read_text()).get(
                    "internal_expected") or []
                status["lists"] = {"internal_addresses": {
                    n: self.resolved.get(n, []) for n in listed}}
                hut.status.write_text(json.dumps(status))
        elif "moat-mint-ca" in line:
            ca = ca_cert_path(argv[argv.index("--state-dir") + 1])
            ca.parent.mkdir(exist_ok=True)
            ca.write_text(HUT_CA)
            out = f"{ca}\n"
        elif argv[:3] == ["podman", "run", "--rm"] and \
                argv[-1] == "test -x /bin/bash":
            code = 0 if self.bash else 1
        elif argv[:3] == ["podman", "run", "--rm"] and \
                argv[-1] == "test -x /usr/sbin/sshd":
            code = 0 if self.sshd else 1
        elif argv[:3] == ["podman", "run", "--rm"]:
            out = TRUST + "\n"
        elif "LoadState" in line:
            out = self.load_state + "\n"
        elif "InfraContainerID" in line:
            out = "infra\n"
        elif "State.Pid" in line:
            out = "999\n"
        elif "nft list table" in line:
            code = 0 if self.rules else 1
        elif "nft -j list table netdev moatery" in line:
            out = json.dumps({"nftables": [
                {"table": {"family": "netdev", "name": "moatery"}},
                *({"rule": {"chain": "egress", "comment": comment,
                            "expr": [{"counter": {"packets": n,
                                                  "bytes": 100 * n}}]}}
                  for comment, n in zip(("quic", "dropped"),
                                        self.counted))]})
        elif "exec echo" in line:
            out = "/bin/bash\n"
        elif argv[:4] == ["podman", "unshare", "rm", "-rf"] and self.unshare:
            shutil.rmtree(argv[-1], ignore_errors=True)
        if check and code:
            raise process.CommandFailed(line)
        return subprocess.CompletedProcess(argv, code, out, "")


class _Pipe(io.BytesIO):
    """A pipe's end, whose bytes outlast its close."""

    def close(self):
        self.sent = self.getvalue()
        super().close()


class FakeTar:
    """The hut's tar, as cp runs it by podman exec: its argv kept, and the
    archive read or written with tarfile at the paths it names, which
    here are the host's. With SENDS, those bytes are what it writes
    instead; SAYS is what it writes to stderr, and CODE its exit
    status."""

    def __init__(self, sends=None, code=0, says=b""):
        self.calls, self.sends, self.code = [], sends, code
        self.says = says

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        tar = argv[argv.index("tar"):]
        done = mock.Mock()
        done.stderr = io.BytesIO(self.says)
        if tar[:2] == ["tar", "-x"]:
            done.stdin = _Pipe()

            def wait():
                with tarfile.open(fileobj=io.BytesIO(done.stdin.sent)) as t:
                    t.extractall(tar[-1], filter="fully_trusted")
                return self.code
            done.wait.side_effect = wait
            return done
        sent = self.sends
        if sent is None:
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w", dereference=True) as t:
                t.add(os.path.join(tar[tar.index("-C") + 1], tar[-1]),
                      arcname=tar[-1])
            sent = out.getvalue()
        done.stdout = io.BytesIO(sent)
        done.wait.return_value = self.code
        return done


def _archive(*members):
    """A tar archive of (name, type, content): a file's bytes, or a link's
    target."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, kind, content in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname = content
            elif kind == tarfile.REGTYPE:
                info.size = len(content)
            else:
                info.mode = 0o755
            archive.addfile(info, io.BytesIO(content) if kind ==
                            tarfile.REGTYPE else None)
    return out.getvalue()


class TestCommands(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name).resolve()
        self.home = root / "home"
        (self.home / "projects" / "p").mkdir(parents=True)
        self.env = {"HOME": str(self.home),
                    "XDG_RUNTIME_DIR": str(root / "run"), "TERM": "xterm"}
        self.dirs = user_dirs(self.env)
        self.policy = root / "policy.json"
        self.policy.write_text(_document("* pypi.org * allow"))
        host_bundle = root / "system.pem"
        host_bundle.write_text("SYSTEM CAS\n")
        patcher = mock.patch.object(lifecycle, "HOST_BUNDLES",
                                    (str(host_bundle),))
        patcher.start()
        self.addCleanup(patcher.stop)

    def _create(self, name="agent", host=None, policy=None, mounts=(),
                autostart=False, **kwargs):
        host = host or FakeHost(self.home)
        hut = lifecycle.create(
            name, policy or self.policy, "img", list(mounts),
            dirs=self.dirs, tool=("/py", "/cb"), python="/py",
            libexec="/lx", pythonpath=None, uid=1000, gid=1000,
            cwd=self.home, environ=self.env, autostart=autostart,
            runner=host, **kwargs)
        return hut, host

    def _like(self, name, other, **kwargs):
        return lifecycle.create(
            name, None, None, [], dirs=self.dirs, tool=("/py", "/cb"),
            python="/py", libexec="/lx", pythonpath=None, uid=1000,
            gid=1000, cwd=self.home, environ=self.env, like=other,
            runner=FakeHost(self.home), **kwargs)

    def _own_profile(self, text='{"defaultAction": "SCMP_ACT_ALLOW"}\n'):
        path = self.home / "mine.json"
        path.write_text(text)
        return path

    def test_a_hut_runs_under_the_strict_profile_by_default(self):
        """The workload's unit names the file, which is the profile as
        seccomp renders it; a hut.json from before the setting reads as
        strict."""
        hut, _ = self._create()
        settings = Settings.from_json(hut.settings.read_text())
        self.assertEqual(settings.seccomp, "strict")
        self.assertEqual(hut.seccomp.read_text(), seccomp.render("strict"))
        self.assertEqual(_keys(hut.container_file.read_text(),
                               "SeccompProfile"), [str(hut.seccomp)])
        doc = json.loads(hut.settings.read_text())
        del doc["seccomp"]
        self.assertEqual(Settings.from_json(json.dumps(doc)).seccomp,
                         "strict")
        self.assertEqual(views.ls(dirs=self.dirs,
                                  runner=FakeHost(self.home))[0][3:], ())

    def test_a_hut_can_run_under_debug_or_a_profile_of_its_own(self):
        """Its own is copied in, and what becomes of the file after is
        nothing to the hut; `ls` says which a hut has but the default."""
        hut, _ = self._create(profile="debug")
        self.assertEqual(hut.seccomp.read_text(), seccomp.render("debug"))
        mine = self._own_profile()
        own, _ = self._create("own", profile="mine.json")
        self.assertIsNone(Settings.from_json(own.settings.read_text())
                          .seccomp)
        mine.write_text("changed\n")
        self.assertEqual(own.seccomp.read_text(),
                         '{"defaultAction": "SCMP_ACT_ALLOW"}\n')
        self.assertEqual(_keys(own.container_file.read_text(),
                               "SeccompProfile"), [str(own.seccomp)])
        rows = views.ls(dirs=self.dirs, runner=FakeHost(self.home))
        self.assertEqual([r[3:] for r in rows],
                         [("seccomp:debug",), ("seccomp:own",)])

    def test_a_profile_that_is_not_one_is_refused_and_nothing_laid_out(
            self):
        for given, text, said in (
                ("missing.json", None, "No such file"),
                ("mine.json", "not json\n", "Expecting value"),
                ("mine.json", '["defaultAction"]\n', "a defaultAction"),
                ("mine.json", '{"syscalls": []}\n', "a defaultAction")):
            if text is not None:
                self._own_profile(text)
            with self.subTest(text=text), \
                    self.assertRaisesRegex(huts.HutError, said):
                self._create(profile=given)
            self.assertFalse(Hut("agent", self.dirs).config.exists())

    def test_a_like_hut_runs_under_the_others_profile_unless_given_one(
            self):
        self._create(profile="debug")
        self._own_profile()
        self._create("own", profile="mine.json")
        for name, other, given, want in (
                ("a", "agent", None, "debug"),
                ("b", "agent", "strict", "strict"),
                ("c", "own", None, None),
                ("d", "own", "debug", "debug")):
            hut = self._like(name, other, profile=given)
            with self.subTest(hut=name):
                self.assertEqual(
                    Settings.from_json(hut.settings.read_text()).seccomp,
                    want)
                self.assertEqual(hut.seccomp.read_text(),
                                 Hut(other, self.dirs).seccomp.read_text()
                                 if want is None else seccomp.render(want))

    def test_enter_writes_a_stopped_huts_profile_as_this_moathut_would(
            self):
        """A profile from another moathut is not the one a hut starts
        under; one of its own is kept."""
        hut, _ = self._create()
        hut.seccomp.write_text("{}\n")
        lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                        cwd=self.home, environ=self.env, isatty=False,
                        runner=FakeHost(self.home), execvp=lambda f, a: None)
        self.assertEqual(hut.seccomp.read_text(), seccomp.render("strict"))
        self._own_profile()
        own, _ = self._create("own", profile="mine.json")
        lifecycle.enter("own", ["id"], root=False, dirs=self.dirs,
                        cwd=self.home, environ=self.env, isatty=False,
                        runner=FakeHost(self.home), execvp=lambda f, a: None)
        self.assertEqual(own.seccomp.read_text(),
                         '{"defaultAction": "SCMP_ACT_ALLOW"}\n')

    def test_a_hut_naming_a_profile_this_moathut_has_not_is_refused(self):
        hut, _ = self._create()
        doc = json.loads(hut.settings.read_text())
        hut.settings.write_text(json.dumps({**doc, "seccomp": "lax"}))
        with self.assertRaisesRegex(huts.HutError,
                                    "hut agent: no seccomp profile 'lax'"):
            lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                            cwd=self.home, environ=self.env, isatty=False,
                            runner=FakeHost(self.home),
                            execvp=lambda f, a: None)

    def test_the_command_line_hands_the_profile_on(self):
        from moathut import cli
        for words, want in ((["--seccomp", "debug"], "debug"), ([], None)):
            args = parse(["create", "agent", "--network-policy", "p", *words])
            with mock.patch.object(cli, "create") as create, \
                    mock.patch("sys.stdout"):
                cli.run_command(args, tool=(), environ=self.env,
                                cwd=self.home, isatty=False)
            self.assertEqual(create.call_args.kwargs["profile"], want)

    def test_a_dry_run_shows_a_profile_of_the_huts_own(self):
        self._own_profile()
        written = lifecycle.create(
            "agent", self.policy, "img", [], dirs=self.dirs,
            tool=("/py", "/cb"), python="/py", libexec="/lx",
            pythonpath=None, uid=1000, gid=1000, cwd=self.home,
            environ=self.env, dry_run=True, profile="mine.json",
            runner=FakeHost(self.home))
        hut = Hut("agent", self.dirs)
        self.assertEqual(written[hut.seccomp],
                         '{"defaultAction": "SCMP_ACT_ALLOW"}\n')
        self.assertFalse(hut.config.exists())

    def test_each_hut_runs_at_a_level_no_other_hut_has(self):
        """A hut like another is given its own."""
        picks = iter([[5, 3], [3, 5], [9, 7]])
        with mock.patch.object(huts, "_sample",
                               lambda population, k: next(picks)):
            hut, _ = self._create()
            twin = self._like("twin", "agent")
        levels = [Settings.from_json(b.settings.read_text()).level
                  for b in (hut, twin)]
        self.assertEqual(levels, ["s0:c3,c5", "s0:c7,c9"])
        work = twin.container_file.read_text()
        self.assertEqual(_keys(work, "SecurityLabelLevel"), ["s0:c7,c9"])
        self.assertIn("--security-opt=label=level:s0:c7,c9",
                      _keys(twin.pod_file.read_text(), "PodmanArgs"))

    def test_a_hut_with_no_level_is_given_one_it_starts_at(self):
        hut, _ = self._create()
        doc = json.loads(hut.settings.read_text())
        del doc["level"]
        hut.settings.write_text(json.dumps(doc))
        with mock.patch.object(huts, "_sample",
                               lambda population, k: [8, 4]):
            lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                            cwd=self.home, environ=self.env, isatty=False,
                            runner=FakeHost(self.home),
                            execvp=lambda f, a: None)
        self.assertEqual(
            Settings.from_json(hut.settings.read_text()).level, "s0:c4,c8")
        self.assertEqual(_keys(hut.container_file.read_text(),
                               "SecurityLabelLevel"), ["s0:c4,c8"])

    def test_autostart_is_kept_and_rendered(self):
        """Kept in hut.json, since `network-policy` and `credential add`
        write the units again; a hut.json from before it was a setting
        reads as off."""
        hut, _ = self._create(autostart=True)
        self.assertTrue(
            Settings.from_json(hut.settings.read_text()).autostart)
        self.assertIn("WantedBy=default.target",
                      hut.container_file.read_text())
        rows = views.ls(dirs=self.dirs, runner=FakeHost(self.home))
        self.assertEqual(rows[0][3:], ("autostart",))
        doc = json.loads(hut.settings.read_text())
        del doc["autostart"]
        self.assertFalse(Settings.from_json(json.dumps(doc)).autostart)

    def test_the_ca_is_minted_with_the_user_site_off(self):
        """The mint runs as the user, like every program a hut starts;
        units.interpreter says why the flag."""
        _, host = self._create()
        (mint,) = [a for a in host.calls if "moat-mint-ca" in " ".join(a)]
        self.assertEqual(mint[:3], ["/py", "-s", "/lx/moat-mint-ca"])

    def test_the_units_call_moathut_with_the_user_site_off(self):
        from moathut import cli
        with mock.patch.object(cli, "run_command",
                               return_value=0) as run_command:
            cli.main(["/opt/cb/moathut", "ls"], environ=self.env)
        tool = run_command.call_args.kwargs["tool"]
        self.assertEqual(tool[1:], ("-s", "/opt/cb/moathut"))

    def test_the_command_line_hands_autostart_on(self):
        from moathut import cli
        for words, want in ((["--autostart"], True), ([], False)):
            args = parse(["create", "agent", "--network-policy", "p", *words])
            with mock.patch.object(cli, "create") as create, \
                    mock.patch("sys.stdout"):
                cli.run_command(args, tool=(), environ=self.env,
                                cwd=self.home, isatty=False)
            self.assertIs(create.call_args.kwargs["autostart"], want)

    def test_create_lays_the_hut_out(self):
        hut, host = self._create(mounts=["projects/p"])
        for path in hut.unit_files:
            if path != hut.broker_file:
                self.assertTrue(path.is_file(), path)
        self.assertFalse(hut.broker_file.exists())
        self.assertEqual(hut.policy.read_text(), self.policy.read_text())
        self.assertEqual(hut.policy.stat().st_mode & 0o777, 0o600)
        self.assertEqual(hut.bundle.read_text(), HUT_CA + "SYSTEM CAS\n")
        # The pod has no hosts file, so its own name is the responder's.
        self.assertEqual(load_static(hut.resolve_static),
                         {hut.name: ["127.0.0.1"]})
        self.assertTrue(hut.home.is_dir())
        self.assertTrue((hut.home / "projects" / "p").is_dir())
        settings = Settings.from_json(hut.settings.read_text())
        self.assertEqual(settings.trust_path, TRUST)
        self.assertEqual(settings.mounts[0].source,
                         self.home / "projects" / "p")
        self.assertIn(["systemctl", "--user", "daemon-reload"], host.calls)

    def test_a_hut_of_a_linked_home_has_its_mount_in_its_home(self):
        """Its mount point is made in the hut's home, and enter from the
        source starts there."""
        linked = self.home.parent / "linked"
        linked.symlink_to(self.home)
        env = {**self.env, "HOME": str(linked)}
        hut = lifecycle.create(
            "agent", self.policy, "img", ["~/projects/p"],
            dirs=user_dirs(env), tool=("/py", "/cb"), python="/py",
            libexec="/lx", pythonpath=None, uid=1000, gid=1000,
            cwd=linked, environ=env, runner=FakeHost(self.home))
        settings = Settings.from_json(hut.settings.read_text())
        target = str(linked / "projects" / "p")
        self.assertEqual(settings.mounts[0].target, target)
        self.assertTrue((hut.home / "projects" / "p").is_dir())
        self.assertIn(f"{self.home / 'projects' / 'p'}:{target}:z",
                      hut.container_file.read_text())
        self.assertEqual(lifecycle._workdir(
            settings, linked / "projects" / "p", root=False), target)

    def test_a_hut_has_ssh_unless_created_without_it(self):
        """A hut.json from before the setting has it; a hut like another
        keeps its, unless given --no-ssh."""
        hut, _ = self._create()
        settings = Settings.from_json(hut.settings.read_text())
        self.assertTrue(settings.ssh)
        doc = json.loads(hut.settings.read_text())
        del doc["ssh"]
        self.assertTrue(Settings.from_json(json.dumps(doc)).ssh)
        closed, _ = self._create("closed", ssh=False)
        self.assertFalse(
            Settings.from_json(closed.settings.read_text()).ssh)
        for name, other, kwargs, want in (
                ("twin", "agent", {}, True),
                ("shut", "agent", {"ssh": False}, False),
                ("closed-twin", "closed", {}, False)):
            with self.subTest(name=name):
                like = self._like(name, other, **kwargs)
                self.assertEqual(
                    Settings.from_json(like.settings.read_text()).ssh, want)

    def test_an_image_without_sshd_is_warned_of_unless_no_ssh(self):
        """moathut ssh fails without the image's sshd, so create warns;
        a hut made --no-ssh isn't checked."""
        for name, host, kwargs, warned in (
                ("bare", FakeHost(self.home, sshd=False), {}, True),
                ("closed", FakeHost(self.home, sshd=False),
                 {"ssh": False}, False),
                ("served", FakeHost(self.home), {}, False)):
            with self.subTest(name=name):
                said = []
                self._create(name, host=host, warn=said.append, **kwargs)
                self.assertEqual(
                    [s for s in said if "/usr/sbin/sshd" in s],
                    ["img has no /usr/sbin/sshd: moathut ssh to hut "
                     f"{name} fails until the image has openssh-server"]
                    if warned else [])
                self.assertEqual(
                    ["test -x /usr/sbin/sshd" in c for c in host.calls
                     if c[:3] == ["podman", "run", "--rm"]].count(True),
                    0 if kwargs else 1)

    def test_the_users_login_shell_is_bash_where_the_image_has_it(self):
        """The passwd entry sshd and an IDE's terminal read, written
        whole: podman's template would name the user by User=, its uid,
        and sshd would know no such user. Without bash, without USER,
        and in a hut.json from before the setting, podman's own entry."""
        self.env["USER"] = "ben"
        hut, _ = self._create()
        want = f"ben:*:1000:1000::{self.home}:/bin/bash"
        self.assertEqual(
            Settings.from_json(hut.settings.read_text()).passwd, want)
        self.assertEqual(
            _keys(hut.container_file.read_text(), "PodmanArgs"),
            [f"--passwd-entry={want}", "--group-entry=ben:x:1000:"])
        bare, _ = self._create("bare", host=FakeHost(self.home, bash=False))
        del self.env["USER"]
        nameless, _ = self._create("nameless")
        for other in (bare, nameless):
            self.assertIsNone(
                Settings.from_json(other.settings.read_text()).passwd)
            self.assertNotIn("passwd-entry",
                             other.container_file.read_text())
        doc = json.loads(hut.settings.read_text())
        del doc["passwd"]
        self.assertIsNone(Settings.from_json(json.dumps(doc)).passwd)

    def test_the_users_group_is_named_for_the_user(self):
        """In a pod podman names the user's group by its gid; the entry
        given names it for $USER, with or without bash. Without USER,
        and in a hut.json from before the setting, podman's own."""
        self.env["USER"] = "ben"
        hut, _ = self._create()
        bare, _ = self._create("bare", host=FakeHost(self.home, bash=False))
        for named in (hut, bare):
            self.assertEqual(
                Settings.from_json(named.settings.read_text()).group,
                "ben:x:1000:")
            self.assertIn("PodmanArgs=--group-entry=ben:x:1000:\n",
                          named.container_file.read_text())
        del self.env["USER"]
        nameless, _ = self._create("nameless")
        self.assertIsNone(
            Settings.from_json(nameless.settings.read_text()).group)
        self.assertNotIn("group-entry", nameless.container_file.read_text())
        doc = json.loads(hut.settings.read_text())
        del doc["group"]
        self.assertIsNone(Settings.from_json(json.dumps(doc)).group)

    def test_the_command_line_hands_no_ssh_on(self):
        from moathut import cli
        for words, want in (([], None), (["--no-ssh"], False)):
            args = parse(["create", "twin", "--like", "agent", *words])
            with mock.patch.object(cli, "create") as create, \
                    mock.patch("builtins.print"):
                cli.run_command(args, tool=(), environ=self.env,
                                cwd=self.home, isatty=False)
            self.assertIs(create.call_args.kwargs["ssh"], want)

    def test_create_gives_a_new_home_a_bashrc_that_reads_the_prompt(self):
        hut, _ = self._create()
        self.assertEqual(hut.prompt.read_text(), prompt(hut))
        lines = (hut.home / ".bashrc").read_text().splitlines()
        self.assertEqual(lines[0], "[ -f /etc/bashrc ] && . /etc/bashrc")
        self.assertEqual(lines[-1],
                         f"[ -f {PROMPT_PATH} ] && . {PROMPT_PATH}")

    def test_a_login_shell_in_a_new_home_has_its_local_bin_on_path(self):
        """enter starts a login shell, which reads .bash_profile and not
        .bashrc; an installer run in the hut puts its tools in
        ~/.local/bin."""
        hut, _ = self._create()
        env = {"HOME": str(hut.home), "PATH": "/usr/bin:/bin"}
        for _ in range(2):
            out = subprocess.run(["bash", "-l", "-c", "echo $PATH"],
                                 env=env, capture_output=True, text=True,
                                 cwd=hut.home, timeout=30).stdout.strip()
            self.assertEqual(out.split(":").count(
                f"{hut.home}/.local/bin"), 1, out)
            env["PATH"] = out

    def test_the_shell_files_the_home_has_are_kept(self):
        kept = Hut("agent", self.dirs).home
        kept.mkdir(parents=True)
        for name in (".bashrc", ".bash_profile"):
            (kept / name).write_text("mine\n")
        self._create()
        for name in (".bashrc", ".bash_profile"):
            self.assertEqual((kept / name).read_text(), "mine\n")

    def test_a_link_a_kept_home_has_in_a_shell_files_place_is_kept(self):
        """The home outlives its hut, and was that hut's workload to
        write, as the user: a link it left is not followed out of the
        home, whether or not its target exists."""
        kept = Hut("agent", self.dirs).home
        kept.mkdir(parents=True)
        absent = self.home / ".bashrc.d" / "planted"
        absent.parent.mkdir()
        present = self.home / ".profile"
        present.write_text("the user's\n")
        (kept / ".bashrc").symlink_to(absent)
        (kept / ".bash_profile").symlink_to(present)
        self._create()
        self.assertFalse(os.path.lexists(absent))
        self.assertEqual(present.read_text(), "the user's\n")
        self.assertEqual(os.readlink(kept / ".bashrc"), str(absent))

    def test_a_mount_point_through_a_link_in_a_kept_home_is_refused(self):
        kept = Hut("agent", self.dirs).home
        kept.mkdir(parents=True)
        outside = self.home / "outside"
        outside.mkdir()
        (kept / "projects").symlink_to(outside)
        with self.assertRaisesRegex(huts.HutError,
                                    f"{kept}/projects is a link"):
            self._create(mounts=["projects/p"])
        self.assertEqual(list(outside.iterdir()), [])
        self.assertTrue((kept / "projects").is_symlink())

    def test_a_hut_from_before_the_prompt_gains_it_when_written_again(self):
        """Its workload's unit is written again, so the file it mounts
        is."""
        hut, _ = self._create()
        hut.prompt.unlink()
        hut.container_file.write_text("from before the prompt\n")
        policy_edit.allow("agent", "example.com", methods=[], paths=[],
                          dirs=self.dirs, runner=self._host(), pause=self.fail)
        self.assertEqual(hut.prompt.read_text(), prompt(hut))

    @mock.patch.object(huts, "_sample", lambda population, k: [3, 5])
    def test_a_dry_run_writes_nothing_and_says_what_create_would(self):
        """The level is drawn at each, and here the same."""
        written = lifecycle.create(
            "agent", self.policy, "img", ["projects/p"], dirs=self.dirs,
            tool=("/py", "/cb"), python="/py", libexec="/lx",
            pythonpath=None, uid=1000, gid=1000, cwd=self.home,
            environ=self.env, dry_run=True, runner=(host := FakeHost(
                self.home)))
        hut = Hut("agent", self.dirs)
        self.assertFalse(hut.config.exists())
        self.assertFalse(hut.share.exists())
        self.assertFalse(any(p.exists() for p in hut.unit_files))
        self.assertFalse([c for c in host.calls if c[0] == "systemctl"
                          or "moat-mint-ca" in " ".join(c)])
        self._create(mounts=["projects/p"])
        self.assertEqual(written, {p: p.read_text() for p in written})
        self.assertIn(hut.prompt, written)

    def test_the_command_line_prints_a_dry_run(self):
        from moathut import cli
        args = parse(["create", "agent", "--network-policy", "p", "--dry-run"])
        files = {Path("/u/a.pod"): "[Pod]\n", Path("/u/p.sh"): "x\n"}
        with mock.patch.object(cli, "create", return_value=files) as create, \
                mock.patch("builtins.print") as printed:
            cli.run_command(args, tool=(), environ=self.env, cwd=self.home,
                            isatty=False)
        self.assertIs(create.call_args.kwargs["dry_run"], True)
        self.assertEqual([c.args[0] for c in printed.call_args_list],
                         ["# /u/a.pod\n[Pod]\n", "# /u/p.sh\nx\n"])

    def test_a_hut_like_another_starts_from_its_policy_image_and_mounts(
            self):
        """Its policy as it is now, edits and all; not its home, nor its
        autostart."""
        (self.home / "projects" / "q").mkdir()
        hut, _ = self._create(mounts=["projects/p", "projects/q:/q"],
                              autostart=True)
        (hut.home / "notes").write_text("mine")
        policy_edit.allow("agent", "example.com", methods=[], paths=[],
                          dirs=self.dirs, runner=self._host(), pause=self.fail)
        settings = Settings.from_json(hut.settings.read_text())
        like = lifecycle.create(
            "twin", None, None, [], dirs=self.dirs, tool=("/py", "/cb"),
            python="/py", libexec="/lx", pythonpath=None, uid=1000,
            gid=1000, cwd=self.home, environ=self.env, like="agent",
            runner=FakeHost(self.home))
        twin = Settings.from_json(like.settings.read_text())
        self.assertEqual(like.policy.read_text(), hut.policy.read_text())
        self.assertIn("example.com", like.policy.read_text())
        self.assertEqual(twin.image, "img")
        self.assertEqual(twin.mounts, settings.mounts)
        self.assertFalse(twin.autostart)
        self.assertFalse((like.home / "notes").exists())

    def test_a_host_not_enforcing_selinux_is_warned_of_for_a_mount(self):
        """Only SELinux keeps a hut from a socket the user's own process
        serves in a mount, whenever it appears; a hut with no mount
        has none of the user's sockets to reach."""
        for enforce in ("0\n", None):
            with self.subTest(enforce=enforce), \
                    tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "enforce"
                if enforce is not None:
                    path.write_text(enforce)
                said = []
                with mock.patch.object(huts, "SELINUX_ENFORCE", path):
                    name = f"m{len(enforce or '')}"
                    self._create(name, mounts=["projects/p"],
                                 warn=said.append)
                    self._create(f"{name}x", warn=said.append)
                    lifecycle.enter(name, ["id"], root=False, dirs=self.dirs,
                                    cwd=self.home, environ=self.env,
                                    isatty=False, runner=self._host(),
                                    execvp=lambda f, a: None,
                                    warn=said.append)
                self.assertEqual(len(said), 2)
                for line in said:
                    self.assertIn(f"SELinux is not enforcing on this host, "
                                  f"so hut {name} can connect", line)
        said = []
        self._create("on", mounts=["projects/p"], warn=said.append)
        self.assertEqual(said, [])

    def test_a_mount_shared_under_another_policy_is_warned_of(self):
        """What one workload leaves there, the other can send where its
        own policy lets it; under one policy, or with neither hut able
        to write, nothing passes that either could not send itself."""
        (self.home / "projects" / "p" / "sub").mkdir()
        (self.home / "projects" / "q").mkdir()
        other = self.policy.with_name("other.json")
        other.write_text(_document("* example.org * allow"))
        source = self.home / "projects" / "p"

        def made(name, policy=None, mounts=("projects/p",)):
            said = []
            self._create(name, policy=policy, mounts=mounts,
                         warn=said.append)
            return said
        self.assertEqual(made("agent"), [])
        self.assertEqual(made("same"), [])
        self.assertEqual(made("other", policy=other), [
            f"hut agent shares {source}, under another network policy: "
            "what either hut's workload leaves there, the other's can "
            "send where its own policy lets it",
            f"hut same shares {source}, under another network policy: "
            "what either hut's workload leaves there, the other's can "
            "send where its own policy lets it"])
        said = made("open", policy=huts.NO_POLICY,
                    mounts=("projects/p/sub:/s",))
        self.assertEqual([line.split()[1] for line in said],
                         ["agent", "other", "same"])
        self.assertIn(f"hut agent shares {source / 'sub'}, under another "
                      "network policy", said[0])
        self.assertFalse(Settings.from_json(
            Hut("open", self.dirs).settings.read_text()).inspected)
        said = made("inside", mounts=("projects/p/sub:/s:ro",))
        self.assertEqual([line.split()[1] for line in said],
                         ["open", "other"])
        self.assertIn(f"under --network-policy {huts.NO_POLICY}:",
                      said[0])
        self.assertEqual(made("reads", mounts=("projects/q:/q:ro",)), [])
        self.assertEqual(made("reader", policy=other,
                              mounts=("projects/q:/q:ro",)), [])
        self.assertEqual([line.split()[1] for line in made(
            "writer", policy=other, mounts=("projects/q:/q",))],
            ["reads"])

    def test_what_is_given_replaces_or_joins_what_a_like_hut_has(self):
        (self.home / "projects" / "q").mkdir()
        (self.home / "projects" / "r").mkdir()
        self._create(mounts=["projects/p", "projects/q:/q"])
        other = self.policy.with_name("other.json")
        other.write_text(_document("* example.org * allow"))
        like = lifecycle.create(
            "twin", other, "other-img", ["projects/r:/q:ro"],
            dirs=self.dirs, tool=("/py", "/cb"), python="/py",
            libexec="/lx", pythonpath=None, uid=1000, gid=1000,
            cwd=self.home, environ=self.env, like="agent",
            runner=FakeHost(self.home))
        twin = Settings.from_json(like.settings.read_text())
        self.assertEqual(like.policy.read_text(), other.read_text())
        self.assertEqual(twin.image, "other-img")
        self.assertEqual([(m.source.name, m.target, m.readonly)
                          for m in twin.mounts],
                         [("p", str(self.home / "projects" / "p"), False),
                          ("r", "/q", True)])

    def test_a_hut_like_none_or_like_nothing_is_refused(self):
        gone = self.home / "projects" / "gone"
        gone.mkdir()
        self._create(mounts=["projects/gone"])
        gone.rmdir()
        cases = {"--network-policy FILE or --like HUT": dict(like=None),
                 "no hut nosuch": dict(like="nosuch"),
                 "hut agent's mount .*gone: not a directory": dict(
                     like="agent")}
        for words, kwargs in cases.items():
            with self.subTest(words), \
                    self.assertRaisesRegex(huts.HutError, words):
                lifecycle.create(
                    "twin", None, None, [], dirs=self.dirs,
                    tool=("/py", "/cb"), python="/py", libexec="/lx",
                    pythonpath=None, uid=1000, gid=1000, cwd=self.home,
                    environ=self.env, runner=FakeHost(self.home), **kwargs)
            self.assertFalse(Hut("twin", self.dirs).config.exists())

    def test_the_command_line_hands_like_on(self):
        from moathut import cli
        for words, like, policy in (
                (["--like", "agent"], "agent", None),
                (["--network-policy", "p"], None, "p")):
            args = parse(["create", "twin", *words])
            with mock.patch.object(cli, "create") as create, \
                    mock.patch("builtins.print"):
                cli.run_command(args, tool=(), environ=self.env,
                                cwd=self.home, isatty=False)
            self.assertEqual(create.call_args.kwargs["like"], like)
            self.assertEqual(create.call_args.args[1:3], (policy, None))

    def test_create_refuses(self):
        self._create()
        bad_policy = self.policy.with_name("bad.json")
        bad_policy.write_text('{"default": {"action": "allow"}, '
                              '"rules": {}}')
        brokered = self.policy.with_name("brokered.json")
        brokered.write_text(_document("* api.x /v1/* allow credential=k"))
        cases = {"exists": dict(name="agent"),
                 "name": dict(name="Agent"),
                 "policy": dict(name="b", policy=bad_policy),
                 "no credential k": dict(name="c", policy=brokered),
                 "home directory": dict(name="d", mounts=[str(self.home)]),
                 "would cover /etc/profile.d": dict(
                     name="e", mounts=["projects/p:/etc/profile.d"]),
                 "would cover /run/moathut/netns": dict(
                     name="f", mounts=["projects/p:/run"])}
        for words, kwargs in cases.items():
            with self.subTest(words), \
                    self.assertRaisesRegex(huts.HutError, words):
                self._create(**kwargs)
        self.assertFalse(Hut("d", self.dirs).config.exists())

    def test_every_source_the_workload_mounts_is_there_once_written(self):
        """podman will not start the workload with a source missing: the
        mark is made empty with the units, before any rules step, kept
        when they are written again, and made for a hut from before it
        when its units are."""
        hut, _ = self._create(mounts=["projects/p"])
        sources = [v.split(":")[0]
                   for v in _keys(hut.container_file.read_text(), "Volume")]
        self.assertIn(str(hut.netns_mark), sources)
        for source in sources:
            with self.subTest(source=source):
                self.assertTrue(Path(source).exists())
        self.assertEqual(hut.netns_mark.read_text(), "")
        hut.netns_mark.write_text("net:[7]\n")
        policy_edit.allow("agent", "example.com", methods=[], paths=[],
                          dirs=self.dirs, runner=self._host(), pause=self.fail)
        self.assertEqual(hut.netns_mark.read_text(), "net:[7]\n")
        hut.netns_mark.unlink()
        hut.container_file.write_text("from before the mark\n")
        policy_edit.allow("agent", "example.org", methods=[], paths=[],
                          dirs=self.dirs, runner=self._host(), pause=self.fail)
        self.assertTrue(hut.netns_mark.exists())
        self.assertIn(str(hut.netns_mark), hut.container_file.read_text())

    def _holder_runner(self, hut, fail=None):
        """What `unit netns` runs, recorded; `fail` names the word whose
        command exits 1. The namespace's file is there before unshare
        binds over it."""
        calls = []
        outputs = {"route show default": json.dumps([{"dev": "eth0"}]),
                   "readlink": "net:[4026532424]\n"}

        def runner(argv, *, input=None, check=True, env=None):
            calls.append(argv)
            if argv[0] == "unshare":
                self.assertTrue(hut.namespace.is_file())
            if fail and fail in argv and check:
                raise process.CommandFailed(" ".join(argv))
            out = next((v for k, v in outputs.items()
                        if k in " ".join(argv)), "")
            return subprocess.CompletedProcess(argv, 0, out, "")
        return runner, calls

    def test_the_namespace_is_made_and_handed_to_a_holder(self):
        """The rules and the mark before the fork, and ready after it,
        naming the holder the unit's main process; the mark written in
        place, since the hut mounts the file; what a killed holder left
        let go first. This process lets go of nothing: the holder has
        it."""
        hut, _ = self._create()
        hut.netns_mark.write_text("net:[1]\n")
        inode = hut.netns_mark.stat().st_ino
        runner, calls = self._holder_runner(hut)
        seen = []

        def fork():
            seen.append(("fork", len(calls), hut.netns_mark.read_text()))
            return 4242

        unit_commands.unit_netns("agent", dirs=self.dirs, runner=runner,
                                 ready=lambda **kw: seen.append(("ready", kw)),
                                 wait=self.fail, fork=fork)
        held = str(hut.namespace)
        self.assertEqual(calls, [
            ["umount", "-l", held],
            ["unshare", f"--net={held}", "true"],
            [*netns.PASTA, "--netns", held],
            ["nsenter", f"--net={held}", "ip", "-j", "route", "show",
             "default"],
            ["nsenter", f"--net={held}", "nft", "-f", "-"],
            ["nsenter", f"--net={held}", "readlink", "/proc/self/ns/net"]])
        self.assertEqual(seen, [("fork", 6, "net:[4026532424]\n"),
                                ("ready", {"main_pid": 4242})])
        self.assertEqual(hut.netns_mark.stat().st_ino, inode)
        self.assertTrue(hut.namespace.exists())

    def test_the_holder_holds_until_stopped_then_lets_go(self):
        hut, _ = self._create()
        runner, calls = self._holder_runner(hut)
        seen = []

        def stopped():
            seen.append(hut.namespace.exists())
            raise SystemExit(0)

        with self.assertRaises(SystemExit):
            unit_commands.unit_netns("agent", dirs=self.dirs, runner=runner,
                                     ready=self.fail, wait=stopped,
                                     fork=lambda: 0)
        self.assertEqual(seen, [True])
        self.assertEqual(calls[-1], ["umount", "-l", str(hut.namespace)])
        self.assertFalse(hut.namespace.exists())

    def test_a_namespace_whose_making_fails_is_let_go(self):
        """Neither forked nor ready."""
        hut, _ = self._create()
        runner, calls = self._holder_runner(hut, fail="nft")
        with self.assertRaises(process.CommandFailed):
            unit_commands.unit_netns("agent", dirs=self.dirs, runner=runner,
                                     ready=self.fail, wait=self.fail,
                                     fork=self.fail)
        self.assertEqual(calls[-1], ["umount", "-l", str(hut.namespace)])
        self.assertFalse(hut.namespace.exists())
        self.assertEqual(hut.netns_mark.read_text(), "")

    def test_a_holder_needs_the_runtime_directory(self):
        self._create()
        dirs = self.dirs._replace(runtime=None)
        with self.assertRaisesRegex(huts.HutError, "XDG_RUNTIME_DIR"):
            unit_commands.unit_netns("agent", dirs=dirs, runner=self.fail)

    def test_the_managers_stop_unwinds_the_holder_once(self):
        """SIGTERM, which systemd stops a unit with, becomes an exit the
        holder lets go on, with status 0; a second while it does is
        ignored."""
        script = """
import signal
from unittest import mock
from moathut import cli
def held(name, *, dirs):
    try:
        print("held", flush=True)
        signal.pause()
    finally:
        signal.raise_signal(signal.SIGTERM)
        print("let go", flush=True)
with mock.patch.object(cli, "unit_netns", held):
    cli.run_command(cli.parse(["unit", "netns", "agent"]), tool=(),
                    environ={}, cwd="/", isatty=False)
"""
        child = subprocess.Popen(
            [sys.executable, "-c", script], cwd=REPO_ROOT, text=True,
            stdout=subprocess.PIPE,
            env={**os.environ, "PYTHONPATH": str(REPO_ROOT)})
        self.addCleanup(child.kill)
        self.assertEqual(child.stdout.readline(), "held\n")
        child.send_signal(15)
        out, _ = child.communicate(timeout=10)
        self.assertEqual((child.returncode, out), (0, "let go\n"))

    def test_ls_marks_a_hut_whose_pod_runs_without_its_rules(self):
        self._create()
        cases = ((dict(pod=False), ()), (dict(pod=True, rules=True), ()),
                 (dict(pod=True, rules=False), ("unprotected",)))
        for kwargs, marks in cases:
            with self.subTest(**kwargs):
                (row,) = views.ls(dirs=self.dirs,
                                  runner=FakeHost(self.home, **kwargs))
                self.assertEqual(row[3:], marks)

    def test_the_command_line_warns_of_an_unprotected_hut(self):
        from moathut import cli
        rows = [("agent", "active", "img", "unprotected"),
                ("other", "active", "img")]
        with mock.patch.object(cli, "ls", return_value=rows), \
                mock.patch("sys.stderr", new_callable=io.StringIO) as err, \
                mock.patch("sys.stdout", new_callable=io.StringIO):
            cli.run_command(parse(["ls"]), tool=(), environ=self.env,
                            cwd=self.home, isatty=False)
        said = err.getvalue()
        self.assertIn("hut agent is not protected by the moat", said)
        self.assertIn("moathut stop agent", said)
        self.assertNotIn("other", said)

    def test_a_failed_create_leaves_nothing_but_a_home_it_found(self):
        kept = Hut("agent", self.dirs).home
        kept.mkdir(parents=True)
        (kept / "notes").write_text("mine")
        with self.assertRaisesRegex(huts.HutError, "did not generate"):
            self._create(host=FakeHost(self.home, load_state="not-found"))
        hut = Hut("agent", self.dirs)
        self.assertFalse(hut.config.exists())
        self.assertFalse(any(p.exists() for p in hut.unit_files))
        self.assertEqual((kept / "notes").read_text(), "mine")

    def test_enter_runs_podman_exec_in_the_hut(self):
        self._create(mounts=["projects/p"])
        host, ran = FakeHost(self.home), []
        lifecycle.enter("agent", [], root=False, dirs=self.dirs,
                        cwd=self.home / "projects" / "p", environ=self.env,
                        isatty=True, runner=host,
                        execvp=lambda f, argv: ran.append(argv))
        self.assertIn(["systemctl", "--user", "start",
                       "moathut-agent.service"], host.calls)
        (argv,) = ran
        self.assertEqual(argv[:4], ["podman", "exec", "-i", "-t"])
        self.assertEqual(argv[argv.index("--user") + 1], "1000:1000")
        self.assertEqual(argv[argv.index("--workdir") + 1],
                         str(self.home / "projects" / "p"))
        self.assertIn("TERM", argv)
        self.assertEqual(argv[-3:], ["agent", "/bin/bash", "-l"])
        self.assertNotIn("--preserve-fds", argv)

    def test_enter_into_a_running_hut_starts_nothing_of_it(self):
        """A start of a running unit still queues a job, which waits on
        all the unit is ordered after, holding the lock: every enter
        behind it waits too."""
        self._create()
        host, ran = FakeHost(self.home, up={"moathut-agent.service"}), []
        lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                        cwd=self.home, environ=self.env, isatty=False,
                        runner=host, execvp=lambda f, argv: ran.append(argv))
        self.assertNotIn(["systemctl", "--user", "start",
                          "moathut-agent.service"], host.calls)
        self.assertEqual(ran[0][-2:], ["agent", "id"])

    def test_enter_passes_the_descriptors_it_is_asked_to(self):
        """podman exec passes on descriptors 3 to N+2 only when told: a
        pipe the caller gave moathut is the command's in the hut."""
        self._create()
        ran = []
        lifecycle.enter("agent", ["/opt/part"], root=False, preserve_fds=1,
                        dirs=self.dirs, cwd=self.home, environ=self.env,
                        isatty=False, runner=FakeHost(self.home),
                        execvp=lambda f, argv: ran.append(argv))
        (argv,) = ran
        at = argv.index("--preserve-fds")
        self.assertEqual(argv[at + 1], "1")
        self.assertLess(at, argv.index("agent"))
        self.assertEqual(argv[-2:], ["agent", "/opt/part"])

    def test_enter_refuses_a_hut_without_its_rules(self):
        self._create()
        with self.assertRaisesRegex(huts.HutError, "no moatery rules"):
            lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                            cwd=self.home, environ=self.env, isatty=False,
                            runner=FakeHost(self.home, rules=False),
                            execvp=self.fail)

    def test_rm_keeps_the_home_unless_asked(self):
        hut, _ = self._create()
        (hut.home / "notes").write_text("mine")
        kept = lifecycle.rm("agent", home=False, dirs=self.dirs,
                            runner=FakeHost(self.home))
        self.assertIn(str(hut.home), kept)
        self.assertTrue((hut.home / "notes").exists())
        self.assertFalse(hut.config.exists())
        self.assertFalse(any(p.exists() for p in hut.unit_files))
        self._create()
        lifecycle.rm("agent", home=True, dirs=self.dirs,
                     runner=FakeHost(self.home))
        self.assertFalse(hut.home.exists())
        self._create()
        with self.assertRaisesRegex(huts.HutError, "home is not"):
            lifecycle.rm("agent", home=True, dirs=self.dirs,
                         runner=FakeHost(self.home, unshare=False))

    def test_rm_stops_what_a_start_that_raced_it_brought_back(self):
        """The start pulled the namespace's unit in again, which cancelled
        the stop the manager had queued for it; with the files gone,
        nothing else stops it, and it holds the namespace with pasta in
        it."""
        hut, _ = self._create()
        up = {hut.netns_service, hut.inspect_service}
        host = FakeHost(self.home, up=up, raced=True)
        lifecycle.rm("agent", home=True, dirs=self.dirs, runner=host)
        again = ["systemctl", "--user", "stop", hut.netns_service,
                 hut.inspect_service]
        self.assertIn(again, host.calls)
        self.assertLess(
            host.calls.index(["systemctl", "--user", "daemon-reload"]),
            host.calls.index(again))
        self.assertLess(
            host.calls.index(again),
            host.calls.index(["podman", "pod", "rm", "-f", "-i", "agent"]))
        self.assertEqual(host.up, set())

    def test_rm_names_the_units_it_could_not_stop(self):
        hut, _ = self._create()
        with self.assertRaisesRegex(
                huts.HutError,
                f"units still run: systemctl --user stop "
                f"{hut.netns_service}$"):
            lifecycle.rm("agent", home=False, dirs=self.dirs,
                         runner=FakeHost(self.home, up={hut.netns_service},
                                         stops=False))

    def test_rm_lets_go_of_what_a_killed_holder_held(self):
        """The holder lets the namespace go when it is stopped; one killed
        first leaves the bind and the file, which only a later start of
        a hut of the same name would let go, and the broker's directory
        too."""
        hut, _ = self._create()
        hut.namespace.parent.mkdir(parents=True)
        hut.namespace.touch()
        hut.runtime.mkdir(parents=True)
        (hut.runtime / "broker.sock").touch()
        host = FakeHost(self.home)
        lifecycle.rm("agent", home=False, dirs=self.dirs, runner=host)
        umount = ["podman", "unshare", "umount", "-l", str(hut.namespace)]
        self.assertIn(umount, host.calls)
        self.assertLess(
            host.calls.index(["systemctl", "--user", "daemon-reload"]),
            host.calls.index(umount))
        self.assertFalse(hut.namespace.exists())
        self.assertFalse(hut.runtime.exists())
        host = FakeHost(self.home)
        self._create()
        lifecycle.rm("agent", home=False, dirs=self.dirs, runner=host)
        self.assertNotIn(umount, host.calls)

    def _locked(self, hut):
        fd = os.open(hut.config, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    def _behind(self, call):
        """CALL in a thread, while the test holds the hut's lock: what
        it raised, once it has run."""
        raised = []

        def run():
            try:
                call()
            except huts.HutError as exc:
                raised.append(exc)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(0.2)
        self.assertTrue(thread.is_alive())
        return thread, raised

    def test_a_start_waits_on_a_removal_and_finds_no_hut(self):
        """An IDE's connection, retried while rm stops the hut, is an
        enter: had it run, its start would have brought the hut back. A
        cp into a hut starts it too."""
        source = self.home / "notes"
        source.write_text("mine")
        starts = {
            "agent": lambda host: lifecycle.enter(
                "agent", ["id"], root=False, dirs=self.dirs, cwd=self.home,
                environ=self.env, isatty=False, runner=host,
                execvp=lambda *a: None),
            "copied": lambda host: transfer.cp(
                [str(source)], "copied:~", dirs=self.dirs, runner=host,
                spawn=FakeTar(), warn=self.fail)}
        for name, start in starts.items():
            with self.subTest(name):
                hut, _ = self._create(name)
                fd = self._locked(hut)
                host = FakeHost(self.home)
                thread, raised = self._behind(partial(start, host))
                self.assertEqual(host.calls, [])
                shutil.rmtree(hut.config)
                os.close(fd)
                thread.join(5)
                self.assertEqual([str(e) for e in raised],
                                 [f"no hut {name}"])
                self.assertEqual(host.calls, [])

    @staticmethod
    def _hold(hut):
        with huts.locked(hut):
            pass

    def test_a_command_waiting_on_the_lock_says_so(self):
        """Nothing else shows why it has not returned; one that finds
        the lock free says nothing."""
        hut, _ = self._create()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            with huts.locked(hut):
                pass
            self.assertEqual(err.getvalue(), "")
            fd = self._locked(hut)
            thread, _ = self._behind(partial(self._hold, hut))
            os.close(fd)
            thread.join(5)
        self.assertEqual(err.getvalue(), "moathut: waiting for another "
                         "moathut command on hut agent to finish\n")

    def test_a_removal_waits_on_a_start(self):
        hut, _ = self._create()
        fd = self._locked(hut)
        host = FakeHost(self.home)
        thread, raised = self._behind(lambda: lifecycle.rm(
            "agent", home=False, dirs=self.dirs, runner=host))
        self.assertEqual(host.calls, [])
        os.close(fd)
        thread.join(5)
        self.assertEqual(raised, [])
        self.assertFalse(hut.config.exists())

    def _free(self, hut):
        """Whether nothing holds the hut's lock."""
        fd = os.open(hut.config, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        finally:
            os.close(fd)
        return True

    def test_a_policy_change_waits_on_another_and_reads_what_it_wrote(
            self):
        """Two at once would each write the policy they read, and the
        later would drop the earlier's rules."""
        for change in (policy_edit.allow, policy_edit.block):
            with self.subTest(change.__name__):
                hut, _ = self._create(change.__name__)
                fd = self._locked(hut)
                host = self._host()
                thread, raised = self._behind(partial(
                    change, change.__name__, "b.example", methods=[],
                    paths=[], dirs=self.dirs, runner=host,
                    pause=self.fail))
                self.assertEqual(host.calls, [])
                hut.policy.write_text(_document("* c.example * allow"))
                os.close(fd)
                thread.join(5)
                self.assertEqual(raised, [])
                rules = json.loads(hut.policy.read_text())["rules"]
                self.assertEqual([r["host"] for r in rules],
                                 ["c.example", "b.example"])

    def test_a_draft_is_put_in_place_holding_the_hut_and_edited_without(
            self):
        """Held from the check that the hut is as the draft was made
        from to its replacement, so no other change lands between; not
        while the editor is open or the question waits, which would hold
        every other change up."""
        hut, _ = self._create()
        self._requests(hut, (1, "GET", "a.example", "/x"))
        seen, host = [], self._host()

        def runner(argv, **kwargs):
            seen.append(("runner", self._free(hut)))
            return host(argv, **kwargs)

        def editing(edit):
            def run(argv):
                seen.append(("editor", self._free(hut)))
                return edit(argv)
            return run

        def asking(_question):
            seen.append(("question", self._free(hut)))
            return "y"
        policy_edit.edit_policy(
            "agent", dirs=self.dirs, environ=self.env, isatty=False,
            runner=runner,
            edit=editing(self._editor(_document("* b.example * allow"))[0]),
            ask=self.fail, pause=self.fail)
        policy_edit.review(
            "agent", dirs=self.dirs, environ=self.env, isatty=True,
            runner=runner,
            edit=editing(self._rewriter(self._set("/x", "allow"))),
            ask=asking, pause=self.fail, write=lambda _line: None)
        self.assertIn('"path": "/x"', hut.policy.read_text())
        self.assertEqual(sorted(set(seen)), [("editor", True),
                                             ("question", True),
                                             ("runner", False)])

    def test_rm_home_removes_the_home_a_removed_hut_left(self):
        """Without it, the home a plain rm keeps could be removed only
        by hand, under podman unshare."""
        hut, _ = self._create()
        (hut.home / "notes").write_text("mine")
        lifecycle.rm("agent", home=False, dirs=self.dirs,
                     runner=FakeHost(self.home))
        with self.assertRaisesRegex(huts.HutError, "no hut agent"):
            lifecycle.rm("agent", home=False, dirs=self.dirs,
                         runner=FakeHost(self.home))
        self.assertTrue(hut.home.exists())
        lifecycle.rm("agent", home=True, dirs=self.dirs,
                     runner=FakeHost(self.home))
        self.assertFalse(hut.share.exists())
        with self.assertRaisesRegex(huts.HutError, "no hut agent"):
            lifecycle.rm("agent", home=True, dirs=self.dirs,
                         runner=FakeHost(self.home))

    def test_ls_lists_each_hut_and_its_state(self):
        self._create("a")
        self._create("b")
        rows = views.ls(dirs=self.dirs, runner=FakeHost(self.home))
        self.assertEqual([r[0] for r in rows], ["a", "b"])

    def test_what_follows_the_first_separator_is_the_command(self):
        args = parse(["enter", "agent", "--root", "--", "id", "--root",
                      "--", "x"])
        self.assertEqual((args.name, args.root), ("agent", True))
        self.assertEqual(args.argv, ["id", "--root", "--", "x"])
        self.assertEqual(parse(["enter", "agent"]).argv, [])
        self.assertEqual(parse(["enter", "agent"]).preserve_fds, 0)
        self.assertEqual(parse(["enter", "agent", "--preserve-fds", "2",
                                "--", "x"]).preserve_fds, 2)
        with mock.patch("sys.stderr"):
            for words in (["stop", "agent", "--", "x"], ["enter", "a", "x"],
                          ["enter", "a", "--preserve-fds", "-1"],
                          ["enter", "a", "--preserve-fds", "x"]):
                with self.subTest(words), self.assertRaises(SystemExit):
                    parse(words)

    def test_enter_is_given_the_descriptors_typed(self):
        from moathut import cli
        with mock.patch.object(cli, "enter") as enter:
            cli.run_command(parse(["enter", "agent", "--preserve-fds", "1",
                                   "--", "x"]), tool=(), environ=self.env,
                            cwd=self.home, isatty=False)
        self.assertEqual(enter.call_args.kwargs["preserve_fds"], 1)
        self.assertEqual(enter.call_args.args, ("agent", ["x"]))

    def test_the_version_is_the_release_s(self):
        out = io.StringIO()
        with mock.patch("sys.stdout", out), \
                self.assertRaises(SystemExit) as exited:
            parse(["--version"])
        self.assertEqual(exited.exception.code, 0)
        release = (Path(REPO_ROOT) / "VERSION").read_text().strip()
        self.assertEqual(out.getvalue(), f"moathut {release}\n")

    def _add(self, credential="k", secret="sk-real", host=None, **over):
        values = dict(hosts=["api.x"], env="K", auth_header="Authorization",
                      auth_format="Bearer {secret}")
        values.update(over)
        host = host or FakeHost(self.home)
        return credential_commands.credential_add(
            credential, secret, dirs=self.dirs, runner=host,
            **values), host

    def _brokered(self, name="brokered.json", host="api.x"):
        path = self.policy.with_name(name)
        path.write_text(_document(f"* {host} /v1/* allow credential=k"))
        return path

    def test_a_secret_is_sealed_by_its_standard_input(self):
        (replaced, _), host = self._add(secret="sk-real\n")
        (argv,) = [c for c in host.calls if c[0] == "systemd-creds"]
        self.assertEqual(argv, ["systemd-creds", "--user", "encrypt",
                                "--name=k", "-", argv[-1]])
        self.assertEqual(host.inputs[host.calls.index(argv)], "sk-real")
        self.assertFalse([c for c in host.calls if "sk-real" in " ".join(c)])
        self.assertEqual(sealed(self.dirs, "k").stat().st_mode & 0o777,
                         0o600)
        self.assertNotIn("sk-real", described(self.dirs, "k").read_text())
        self.assertEqual(replaced, [])
        self.assertEqual(credential_commands.credential_ls(dirs=self.dirs),
                         [("k", "K", "api.x", "-")])

    def test_a_new_credential_needs_its_hosts_and_variable(self):
        with self.assertRaisesRegex(huts.HutError, "needs --host"):
            self._add(hosts=[])
        with self.assertRaisesRegex(huts.HutError, "no {secret}"):
            self._add(auth_format="Bearer")
        self.assertFalse(credentials_root(self.dirs).exists())

    def test_a_token_prefix_reaches_the_workload_and_survives_rotation(self):
        from moathut import cli
        args = parse(["credential", "add", "k", "--host", "api.x",
                      "--env", "K", "--placeholder-prefix", "gho_"])
        host = FakeHost(self.home)
        add = credential_commands.credential_add
        with mock.patch.object(cli, "credential_add",
                               side_effect=lambda *a, **kw: add(
                                   *a, runner=host, **kw)), \
                mock.patch("sys.stdout"):
            cli.run_credential(args, dirs=self.dirs,
                               stdin=io.StringIO("sk-real"))
        hut, _ = self._create(policy=self._brokered())
        before = json.loads(described(self.dirs, "k").read_text())
        self.assertRegex(before["placeholder"], r"^gho_[0-9a-f]{32}$")
        self.assertIn(f"Environment=K={before['placeholder']}",
                      hut.container_file.read_text())
        (replaced, moved), _ = self._add(secret="sk-new",
                                         placeholder_prefix="gho_")
        self.assertEqual((replaced, moved), (["agent"], False))
        after = json.loads(described(self.dirs, "k").read_text())
        self.assertEqual(after["placeholder"], before["placeholder"])

    def test_changing_a_prefix_reports_a_workload_restart(self):
        self._add()
        hut, _ = self._create(policy=self._brokered())
        (replaced, moved), _ = self._add(placeholder_prefix="gho_")
        self.assertEqual((replaced, moved), (["agent"], True))
        self.assertIn("Environment=K=gho_", hut.container_file.read_text())

    def test_an_invalid_prefix_changes_nothing(self):
        self._add()
        before = described(self.dirs, "k").read_bytes()
        for prefix in ("", "gho_\n", "a" * 49, "{secret}", "-bad"):
            with self.subTest(prefix=prefix), self.assertRaisesRegex(
                    huts.HutError, "placeholder prefix"):
                self._add(placeholder_prefix=prefix)
            self.assertEqual(described(self.dirs, "k").read_bytes(), before)

    def test_a_hut_naming_a_credential_has_a_broker_holding_it(self):
        self._add()
        hut, _ = self._create(policy=self._brokered())
        self.assertTrue(hut.broker_file.is_file())
        unit = hut.broker_file.read_text()
        self.assertIn(f"LoadCredentialEncrypted=k:{sealed(self.dirs, 'k')}",
                      unit)
        placeholder = json.loads(
            described(self.dirs, "k").read_text())["placeholder"]
        self.assertIn(f"Environment=K={placeholder}",
                      hut.container_file.read_text())
        self.assertNotIn("sk-real", unit + hut.container_file.read_text())
        self.assertEqual(credential_commands.credential_ls(dirs=self.dirs),
                         [("k", "K", "api.x", "agent")])
        self.assertEqual(
            credential_commands.credential_ls_document(dirs=self.dirs),
            {"credentials": [{"id": "k", "env": "K", "hosts": ["api.x"],
                              "huts": ["agent"]}]})

    def test_credential_ls_json_has_every_published_path(self):
        from moathut import cli
        from tests.test_interface import _assert_paths, status_paths
        self._add()
        self._create(policy=self._brokered())

        def said(words):
            with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                cli.run_command(parse(words), tool=(), environ=self.env,
                                cwd=self.home, isatty=False)
            return out.getvalue()

        doc = json.loads(said(["credential", "ls", "--json"]))
        _assert_paths(self, doc,
                      status_paths("moathut credential ls --json"))
        self.assertEqual(doc["credentials"][0]["huts"], ["agent"])
        self.assertEqual(said(["credential", "ls"]), "k  K  api.x  agent\n")

    def test_allow_on_a_brokered_host_says_whether_it_is_keyed(self):
        self._add()
        hut, _ = self._create(policy=self._brokered())
        stopped = FakeHost(self.home, dirs=self.dirs,
                           listener_state="inactive")
        applied = policy_edit.allow("agent", "api.x", methods=["GET"],
                                    paths=["/user"], dirs=self.dirs,
                                    runner=stopped)
        self.assertEqual(applied, Applied(False, keyless="k"))
        applied = policy_edit.allow("agent", "api.x", methods=["GET"],
                                    paths=["/v2/*"], credential="k",
                                    dirs=self.dirs, runner=stopped)
        self.assertEqual(applied, Applied(False))
        rules = json.loads(hut.policy.read_text())["rules"]
        self.assertIn({"method": "GET", "host": "api.x", "path": "/user",
                       "action": "allow"}, rules)
        self.assertIn({"method": "GET", "host": "api.x", "path": "/v2/*",
                       "action": "allow", "credential": "k"}, rules)
        from moathut import cli
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            cli._applied("agent", "api.x allowed", "",
                         Applied(False, keyless="k"))
        self.assertIn("the rule is keyless: its requests go through the "
                      "broker without k", out.getvalue())

    def test_a_keyed_allow_of_every_path_warns(self):
        """A keyed allow with no --path keys every path of the host, any
        that echoes headers included, so it says so; one with a path
        doesn't."""
        from moathut import cli
        for paths, warned in (([], True), (["/v1/*"], False)):
            args = cli.build_parser().parse_args(
                ["rule", "allow", "agent", "api.x", "--credential", "k"]
                + [a for p in paths for a in ("--path", p)])
            out = io.StringIO()
            with mock.patch.object(cli, "allow",
                                   return_value=Applied(False)), \
                    mock.patch("sys.stdout", out):
                cli.run_rule(args, dirs=self.dirs)
            self.assertEqual(
                "warning: every path of api.x is keyed with k"
                in out.getvalue(), warned, paths)

    def test_a_keyless_allow_of_the_only_keyed_rule_keeps_it_brokered(
            self):
        """Asked over its own method, host and path, the keyed rule
        stands, so the policy allows it already and nothing is written."""
        self._add()
        hut, _ = self._create(policy=self._brokered())
        before = hut.policy.read_text()
        applied = policy_edit.allow(
            "agent", "api.x", methods=[], paths=["/v1/*"], dirs=self.dirs,
            runner=FakeHost(self.home, dirs=self.dirs,
                            listener_state="inactive"))
        self.assertIsNone(applied)
        self.assertEqual(hut.policy.read_text(), before)

    def test_an_allow_whose_rules_all_keep_their_key_is_not_keyless(self):
        """A path with an encoded slash is written both ways, its other
        reading keyed as the rule it is written over is: nothing it
        wrote goes without the key, so nothing says it does."""
        self._add()
        slashed = self.policy.with_name("slashed.json")
        slashed.write_text(_document("GET api.x /a%2Fb allow credential=k"))
        hut, _ = self._create(policy=slashed)
        applied = policy_edit.allow(
            "agent", "api.x", methods=["GET"], paths=["/a%2Fb"],
            dirs=self.dirs, runner=FakeHost(self.home, dirs=self.dirs,
                                            listener_state="inactive"))
        self.assertEqual(applied, Applied(False))
        self.assertIn({"method": "GET", "host": "api.x", "path": "/a/b",
                       "action": "allow", "credential": "k"},
                      json.loads(hut.policy.read_text())["rules"])

    def test_create_refuses_a_credential_sent_where_it_was_not_added_for(
            self):
        self._add()
        with self.assertRaisesRegex(huts.HutError, "for api.x only"):
            self._create(policy=self._brokered(host="evil.example"))
        env = {k: v for k, v in self.env.items() if k != "XDG_RUNTIME_DIR"}
        self.dirs = user_dirs(env)
        with self.assertRaisesRegex(huts.HutError, "XDG_RUNTIME_DIR"):
            self._create(policy=self._brokered())
        self.assertFalse(Hut("agent", self.dirs).config.exists())

    def test_a_credential_added_again_is_replaced_in_each_hut(self):
        """Its secret, and what is given; the placeholder stays. The hut's
        broker is restarted, and the workload's unit written again."""
        self._add()
        hut, _ = self._create(policy=self._brokered())
        before = json.loads(described(self.dirs, "k").read_text())
        (replaced, moved), host = self._add(secret="sk-new", hosts=[],
                                            env="K2", auth_header=None,
                                            auth_format=None)
        after = json.loads(described(self.dirs, "k").read_text())
        self.assertEqual((replaced, moved), (["agent"], True))
        self.assertEqual(after, {**before, "env": "K2"})
        self.assertIn(f"K2={before['placeholder']}",
                      hut.container_file.read_text())
        start = ["systemctl", "--user", "start", hut.broker_service]
        self.assertLess(
            host.calls.index(["systemctl", "--user", "daemon-reload"]),
            host.calls.index(["systemctl", "--user", "stop",
                              hut.broker_service]))
        self.assertLess(
            host.calls.index(["systemctl", "--user", "reset-failed",
                              hut.broker_service]), host.calls.index(start))
        host = FakeHost(self.home, broker_state="inactive")
        self._add(secret="sk-newer", hosts=[], env=None, host=host)
        self.assertNotIn(start, host.calls)
        with self.assertRaisesRegex(huts.HutError,
                                    "broker of agent did not start"):
            self._add(secret="sk-newest", hosts=[], env=None,
                      host=FakeHost(self.home, broker=False))

    def test_a_replacement_a_hut_could_not_hold_changes_nothing(self):
        self._add()
        self._create(policy=self._brokered())
        before = described(self.dirs, "k").read_text()
        with self.assertRaisesRegex(huts.HutError,
                                    "hut agent: .*for api.y only"):
            self._add(hosts=["api.y"], drop_hosts=["API.x:443"])
        self.assertEqual(described(self.dirs, "k").read_text(), before)

    def test_a_host_given_again_is_added_to_its_hosts(self):
        """So a hut keying one of them keeps it while another is keyed;
        a host dropped is taken away, and one it lacks refused."""
        self._add()
        self._create(policy=self._brokered())
        self._add(hosts=["api.y", "api.x"])
        self.assertEqual(
            json.loads(described(self.dirs, "k").read_text())["hosts"],
            ["api.x", "api.y"])
        self._add(hosts=[], drop_hosts=["api.y"])
        self.assertEqual(
            json.loads(described(self.dirs, "k").read_text())["hosts"],
            ["api.x"])
        before = described(self.dirs, "k").read_text()
        with self.assertRaisesRegex(huts.HutError,
                                    "--drop-host 'api.z' is not one"):
            self._add(hosts=["api.y"], drop_hosts=["api.z"])
        self.assertEqual(described(self.dirs, "k").read_text(), before)

    def test_a_broken_policy_stops_an_add_only_if_its_broker_holds_it(self):
        """Its broker's unit cannot be written again until the policy
        loads, and would keep a dropped host and the old key; a hut whose
        broker lacks the credential is passed over, the others written."""
        self._add()
        brokered, _ = self._create(policy=self._brokered())
        plain, _ = self._create("plain")
        hut, _ = self._create("other", policy=self._brokered())
        brokered.policy.write_text('{"rules": ')
        before = described(self.dirs, "k").read_text()
        with self.assertRaisesRegex(
                huts.HutError, "hut agent: policy: .*its broker holds k, "
                               "so fix it first with moathut "
                               "network-policy agent"):
            self._add(secret="sk-new", hosts=[], env="K2")
        self.assertEqual(described(self.dirs, "k").read_text(), before)
        brokered.policy.write_text(self._brokered().read_text())
        plain.policy.write_text('{"rules": [{"credential": "k"}]}')
        (replaced, _), _ = self._add(secret="sk-new", hosts=[], env="K2")
        self.assertEqual(replaced, ["agent", "other"])
        self.assertIn("K2=", hut.container_file.read_text())

    def test_a_credential_a_hut_names_is_not_removed(self):
        self._add()
        self._create(policy=self._brokered())
        with self.assertRaisesRegex(huts.HutError, "named by"):
            credential_commands.credential_rm("k", dirs=self.dirs)
        lifecycle.rm("agent", home=True, dirs=self.dirs,
                     runner=FakeHost(self.home))
        credential_commands.credential_rm("k", dirs=self.dirs)
        self.assertEqual(list(credentials_root(self.dirs).iterdir()), [])
        with self.assertRaisesRegex(huts.HutError, "no credential"):
            credential_commands.credential_rm("k", dirs=self.dirs)

    def test_a_broken_policy_whose_broker_holds_a_credential_keeps_it(self):
        """Whatever the policy's text: the broker's unit loads it, and
        its next start would fail without it."""
        self._add()
        hut, _ = self._create(policy=self._brokered())
        said = []
        for text in ('{"rules": [{"host": "api.x", "credential": "k"}]}',
                     '{"rules": []}', '{"rules": '):
            hut.policy.write_text(text)
            with self.subTest(text=text), self.assertRaisesRegex(
                    huts.HutError, "^credential k is held by the broker of "
                                   "agent, whose policy does not load; fix "
                                   "it first with moathut network-policy "
                                   "agent$"):
                credential_commands.credential_rm("k", dirs=self.dirs,
                                                  warn=said.append)
        self.assertEqual(said, [])
        self.assertTrue(described(self.dirs, "k").exists())

    def test_a_refusal_names_each_hut_keeping_it_and_why(self):
        """A readable policy that names it, and two broken ones whose
        brokers hold it: each said, with its own remedy."""
        self._add()
        self._create(policy=self._brokered())
        for name in ("b1", "b2"):
            hut, _ = self._create(name, policy=self._brokered())
            hut.policy.write_text('{"rules": ')
        with self.assertRaisesRegex(
                huts.HutError,
                "^credential k is named by the policy of agent; and held by "
                "the brokers of b1, b2, whose policies do not load; fix each "
                "first with moathut network-policy NAME$"):
            credential_commands.credential_rm("k", dirs=self.dirs,
                                              warn=[].append)
        self.assertTrue(described(self.dirs, "k").exists())

    def test_a_broken_policy_whose_broker_lacks_it_is_passed_over(self):
        """With a warning naming the hut: a hut that cannot start does
        not keep every credential, its policy's text included."""
        self._add()
        hut, _ = self._create()
        hut.policy.write_text('{"rules": [{"host": "api.x", '
                              '"credential": "k"}')
        said = []
        credential_commands.credential_rm("k", dirs=self.dirs,
                                          warn=said.append)
        self.assertFalse(described(self.dirs, "k").exists())
        (line,) = said
        self.assertRegex(line, r"^hut agent: policy: .*broker does not "
                               r"hold k$")

    def test_ls_counts_a_broken_policy_by_its_broker(self):
        """With a warning naming the hut, whatever the policy's text."""
        self._add()
        hut, _ = self._create(policy=self._brokered())
        hut.policy.write_text('{"rules": []')
        said = []
        self.assertEqual(
            credential_commands.credential_ls(dirs=self.dirs,
                                              warn=said.append),
            [("k", "K", "api.x", "agent")])
        (line,) = said
        self.assertRegex(line, r"^hut agent: policy: .*broker holds$")
        hut.broker_file.unlink()
        self.assertEqual(
            credential_commands.credential_ls(dirs=self.dirs,
                                              warn=said.append),
            [("k", "K", "api.x", "-")])

    def test_enter_starts_a_stopped_broker_and_says_if_it_did_not(self):
        self._add()
        self._create(policy=self._brokered())
        for works in (True, False):
            host, ran, said = FakeHost(self.home, broker=works), [], []
            lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                            cwd=self.home, environ=self.env, isatty=False,
                            runner=host, execvp=lambda f, a: ran.append(a),
                            warn=said.append)
            with self.subTest(works=works):
                self.assertIn(["systemctl", "--user", "start",
                               "moathut-agent-broker.service"],
                              host.calls)
                self.assertEqual(len(ran), 1)
                self.assertEqual(bool(said), not works)

    def test_stop_and_rm_stop_the_namespace_and_the_broker(self):
        """And the pod, which a hut whose units have no namespace's unit
        yet is stopped by."""
        self._add()
        hut, _ = self._create(policy=self._brokered())
        host = FakeHost(self.home)
        lifecycle.stop("agent", dirs=self.dirs, runner=host)
        lifecycle.rm("agent", home=False, dirs=self.dirs, runner=host)
        stops = [c for c in host.calls if c[:3] == ["systemctl", "--user",
                                                    "stop"]]
        self.assertEqual(len(stops), 2)
        for argv in stops:
            self.assertEqual(argv[3:], [hut.pod_service, hut.netns_service,
                                        hut.broker_service])
        self.assertFalse(hut.broker_file.exists())
        self._create()
        host = FakeHost(self.home)
        lifecycle.stop("agent", dirs=self.dirs, runner=host)
        self.assertIn(["systemctl", "--user", "stop", hut.pod_service,
                       hut.netns_service], host.calls)
        hut.netns_file.unlink()
        host = FakeHost(self.home)
        lifecycle.stop("agent", dirs=self.dirs, runner=host)
        self.assertIn(["systemctl", "--user", "stop", hut.pod_service],
                      host.calls)

    def test_a_running_pods_files_wait_for_its_next_enter(self):
        """A hut whose files this moathut would write otherwise: while
        its pod runs, a rewrite of its units keeps the pod's, its
        namespace's, the override and the prompt; stopped, enter writes
        every one, and the manager reloads them, before it starts the
        hut. One this moathut wrote is not written again, nor one whose
        pod runs."""
        hut, _ = self._create()
        old = {hut.pod_file: "[Pod]\nNetwork=pasta\n",
               hut.prompt: "# the prompt it started with\n"}
        for path, text in old.items():
            path.write_text(text)
        hut.netns_file.unlink()
        hut.containers_conf.unlink()
        hut.container_file.write_text("from before\n")
        policy_edit.allow("agent", "example.com", methods=[], paths=[],
                          dirs=self.dirs, pause=self.fail,
                          runner=self._host(pod_state="active"))
        self.assertEqual({p: p.read_text() for p in old}, old)
        self.assertFalse(hut.netns_file.exists())
        self.assertFalse(hut.containers_conf.exists())
        self.assertNotEqual(hut.container_file.read_text(), "from before\n")
        host = FakeHost(self.home)
        lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                        cwd=self.home, environ=self.env, isatty=False,
                        runner=host, execvp=lambda f, a: None)
        settings = Settings.from_json(hut.settings.read_text())
        for path, text in huts.rendered_files(hut, settings, None).items():
            with self.subTest(path=path.name):
                self.assertEqual(path.read_text(), text)
        reload = ["systemctl", "--user", "daemon-reload"]
        start = ["systemctl", "--user", "start", hut.service]
        self.assertLess(host.calls.index(reload), host.calls.index(start))
        host = FakeHost(self.home)
        lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                        cwd=self.home, environ=self.env, isatty=False,
                        runner=host, execvp=lambda f, a: None)
        self.assertNotIn(reload, host.calls)
        hut.prompt.write_text("# the prompt it started with\n")
        host = FakeHost(self.home, pod_state="active")
        lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                        cwd=self.home, environ=self.env, isatty=False,
                        runner=host, execvp=lambda f, a: None)
        self.assertNotIn(reload, host.calls)
        self.assertEqual(hut.prompt.read_text(),
                         "# the prompt it started with\n")

    def test_enter_clears_what_a_stop_while_starting_left(self):
        """A broker that is not active, which after a failed start is
        `activating` while it waits to restart; before the start that
        would fail on it; and a workspace left read-only."""
        self._add()
        hut, _ = self._create(policy=self._brokered())
        left = (self.dirs.runtime / "systemd" / "temporary-credentials"
                / hut.broker_service)
        for state, cleared in (("failed", True), ("inactive", True),
                               ("activating", True), ("active", False)):
            left.mkdir(parents=True, exist_ok=True)
            (left / "k").write_text("SECRET")
            left.chmod(0o500)
            self.addCleanup(lambda: left.exists() and left.chmod(0o700))
            host = FakeHost(self.home, broker_state=state)
            lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                            cwd=self.home, environ=self.env, isatty=False,
                            runner=host, execvp=lambda f, a: None,
                            warn=lambda m: None)
            with self.subTest(state=state):
                self.assertEqual(not left.exists(), cleared)
                stop = ["systemctl", "--user", "stop", hut.broker_service]
                reset = ["systemctl", "--user", "reset-failed",
                         hut.broker_service]
                start = ["systemctl", "--user", "start", hut.service]
                self.assertEqual(reset in host.calls, cleared)
                self.assertEqual(stop in host.calls, cleared)
                if cleared:
                    self.assertLess(host.calls.index(stop),
                                    host.calls.index(reset))
                    self.assertLess(host.calls.index(reset),
                                    host.calls.index(start))

    def test_the_command_line_takes_a_credential(self):
        args = parse(["credential", "add", "k", "--host", "a", "--host",
                      "b", "--drop-host", "c", "--env", "K"])
        self.assertEqual((args.credential_command, args.id, args.host,
                          args.drop_host, args.env, args.auth_header),
                         ("add", "k", ["a", "b"], ["c"], "K", None))

    def test_the_secret_is_read_from_a_pipe_or_asked_for(self):
        """Asked without echo at a terminal; never an argument."""
        from moathut import cli
        pipe = mock.Mock(isatty=lambda: False, read=lambda: "sk-piped\n")
        self.assertEqual(cli._secret("k", pipe), "sk-piped\n")
        tty = mock.Mock(isatty=lambda: True)
        with mock.patch.object(cli.getpass, "getpass",
                               return_value="sk-typed") as asked:
            self.assertEqual(cli._secret("k", tty), "sk-typed")
        asked.assert_called_once_with("k: ")

    def test_credential_add_says_which_huts_hold_it(self):
        from moathut import cli
        args = parse(["credential", "add", "k"])
        stdin = mock.Mock(isatty=lambda: False, read=lambda: "sk-new")
        with mock.patch.object(cli, "credential_add",
                               return_value=(["a", "b"], True)) as added, \
                mock.patch("sys.stdout") as out:
            cli.run_credential(args, dirs=self.dirs, stdin=stdin)
        self.assertEqual(added.call_args.args, ("k", "sk-new"))
        said = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertIn("credential k sealed", said)
        self.assertIn("hut b: its broker holds it; the new variable", said)

    def test_the_command_line_says_an_interrupt_and_exits_130(self):
        """A Ctrl-C at a question ends the command as a shell's job does,
        with a line on stderr, not a traceback."""
        from moathut import cli
        with mock.patch.object(cli, "run_command",
                               side_effect=KeyboardInterrupt), \
                mock.patch("sys.stderr") as err:
            code = main(["moathut", "stop", "agent"], environ=self.env)
        self.assertEqual(code, 130)
        said = "".join(c.args[0] for c in err.write.call_args_list)
        self.assertEqual(said.strip(), "moathut: interrupted")

    def test_the_command_line_reports_a_refusal_and_exits_1(self):
        with mock.patch("sys.stderr") as err:
            code = main(["moathut", "stop", "nosuch"], environ=self.env)
        self.assertEqual(code, 1)
        self.assertIn("no hut nosuch",
                      "".join(c.args[0] for c in err.write.call_args_list))

    def _restarts(self, host):
        return [c for c in host.calls if c[:3] == ["systemctl", "--user",
                                                   "try-restart"]]

    def _reloads(self, host):
        return [c[-1] for c in host.calls
                if c[:3] == ["systemctl", "--user", "reload"]]

    def _host(self, **kwargs):
        return FakeHost(self.home, dirs=self.dirs, **kwargs)

    def test_allow_reloads_the_listeners_and_restarts_nothing(self):
        hut, _ = self._create()
        host = self._host()
        self.assertEqual(policy_edit.allow("agent", "Example.com", methods=[],
                                           paths=[], dirs=self.dirs,
                                           runner=host, pause=self.fail),
                         Applied(True))
        self.assertIn({"method": "*", "host": "example.com", "path": "*",
                       "action": "allow"},
                      json.loads(hut.policy.read_text())["rules"])
        self.assertEqual(hut.policy.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self._reloads(host), [hut.resolve_service,
                                               hut.inspect_service])
        self.assertEqual(self._restarts(host), [])
        for argv in host.calls:
            self.assertNotIn(hut.service, argv)
            self.assertNotIn(hut.pod_service, argv)
        self.assertEqual(sorted(p.name for p in hut.config.iterdir()),
                         ["bundle.pem", "containers.conf", "hut.json",
                          "policy.json", "prompt.sh", "resolve-static.json",
                          "seccomp.json"])

    def test_allow_on_a_stopped_hut_applies_from_its_next_start(self):
        hut, _ = self._create()
        host = self._host(listener_state="inactive")
        self.assertEqual(policy_edit.allow("agent", "example.com", methods=[],
                                           paths=[], dirs=self.dirs,
                                           runner=host),
                         Applied(False))
        self.assertIn("example.com", hut.policy.read_text())
        self.assertEqual(self._restarts(host), [])
        self.assertEqual(self._reloads(host), [])

    def test_allow_internal_lists_the_host_and_says_where_it_is_pinned(self):
        """The addresses said are the running inspector's, from its status
        file after the reload, not a lookup of moathut's own."""
        hut, _ = self._create()
        host = self._host(resolved={"nas.lan": ["192.168.0.5"]})
        self.assertEqual(
            policy_edit.allow("agent", "nas.lan", methods=[], paths=[],
                              internal=True, dirs=self.dirs, runner=host,
                              pause=self.fail),
            Applied(True, pinned=("192.168.0.5",)))
        doc = json.loads(hut.policy.read_text())
        self.assertEqual(doc["internal_expected"], ["nas.lan"])
        self.assertIn({"method": "*", "host": "nas.lan", "path": "*",
                       "action": "allow"}, doc["rules"])
        self.assertIsNone(policy_edit.allow(
            "agent", "nas.lan", methods=[], paths=[], internal=True,
            dirs=self.dirs, runner=host))

    def test_allow_internal_of_a_host_allowed_already_lists_it(self):
        """The rule is there; the listing is the change asked for."""
        hut, _ = self._create()
        host = self._host()
        policy_edit.allow("agent", "nas.lan", methods=[], paths=[],
                          dirs=self.dirs, runner=host, pause=self.fail)
        rules = json.loads(hut.policy.read_text())["rules"]
        applied = policy_edit.allow("agent", "nas.lan", methods=[], paths=[],
                                    internal=True, dirs=self.dirs,
                                    runner=host, pause=self.fail)
        self.assertEqual(applied, Applied(True, pinned=()))
        doc = json.loads(hut.policy.read_text())
        self.assertEqual(doc["rules"], rules)
        self.assertEqual(doc["internal_expected"], ["nas.lan"])

    def test_allow_internal_on_a_stopped_hut_pins_at_its_next_start(self):
        hut, _ = self._create()
        host = self._host(listener_state="inactive")
        self.assertEqual(
            policy_edit.allow("agent", "nas.lan", methods=[], paths=[],
                              internal=True, dirs=self.dirs, runner=host),
            Applied(False))
        self.assertEqual(
            json.loads(hut.policy.read_text())["internal_expected"],
            ["nas.lan"])

    def test_the_command_line_says_where_an_internal_allow_is_pinned(self):
        from moathut import cli
        for applied, said in (
                (Applied(True, pinned=("10.0.0.5",)),
                 "nas.lan is dialled in private space at 10.0.0.5"),
                (Applied(True, pinned=()),
                 "nas.lan resolved to no address in private space"),
                (Applied(False),
                 "nas.lan is pinned to the addresses it resolves to when "
                 "the hut starts")):
            with self.subTest(said=said):
                out = io.StringIO()
                with mock.patch("sys.stdout", out):
                    cli._applied("agent", "nas.lan allowed", "", applied,
                                 internal="nas.lan")
                self.assertIn(said, out.getvalue())
        with mock.patch.object(cli, "allow", return_value=None) as asked, \
                mock.patch("sys.stdout", io.StringIO()):
            main(["moathut", "rule", "allow", "agent", "nas.lan",
                  "--internal"],
                 environ=self.env)
        self.assertIs(asked.call_args.kwargs["internal"], True)

    def test_an_inspector_that_does_not_take_the_reload_is_restarted(self):
        """Its status file names the document it enforces; one that still
        names the old after the wait is restarted, and read at start."""
        hut, _ = self._create()
        host, waits = self._host(reloads=False), []
        self.assertEqual(policy_edit.allow("agent", "example.com", methods=[],
                                           paths=[], dirs=self.dirs,
                                           runner=host, pause=waits.append),
                         Applied(True,
                                 "it did not take the reload"))
        self.assertEqual(sum(waits), policy_edit._RELOAD_WAIT)
        self.assertLess(
            host.calls.index(["systemctl", "--user", "reload",
                              hut.inspect_service]),
            host.calls.index(["systemctl", "--user", "try-restart",
                              hut.inspect_service]))

    def test_a_change_of_tls_restarts_the_inspector(self):
        """The minter was built for the `tls` it started with, so the
        inspector refuses to reload into another."""
        hut, _ = self._create()
        host = self._host()
        self.assertEqual(
            self._edit(self._editor(_document(tls="splice"))[0],
                       host=host),
            Applied(True, '"tls" changed'))
        self.assertEqual(self._reloads(host), [hut.resolve_service])
        self.assertEqual(self._restarts(host), [[
            "systemctl", "--user", "try-restart", hut.inspect_service]])

    def test_an_allow_allowed_already_or_refused_changes_nothing(self):
        hut, _ = self._create()
        before = hut.policy.read_text()
        host = FakeHost(self.home)
        self.assertIsNone(policy_edit.allow("agent", "pypi.org", methods=[],
                                            paths=[], dirs=self.dirs,
                                            runner=host))
        with self.assertRaisesRegex(huts.HutError, "not a host name"):
            policy_edit.allow("agent", "*.x", methods=[], paths=[],
                              dirs=self.dirs, runner=host)
        self.assertEqual(hut.policy.read_text(), before)
        self.assertEqual(host.calls, [])

    def test_block_reloads_the_listeners_and_restarts_nothing(self):
        hut, _ = self._create()
        host = self._host()
        self.assertEqual(policy_edit.block("agent", "*.datadoghq.com",
                                           methods=["post"],
                                           paths=["/api/v2/logs"], status=202,
                                           dirs=self.dirs, runner=host,
                                           pause=self.fail),
                         Applied(True))
        self.assertIn({"method": "POST", "host": "*.datadoghq.com",
                       "path": "/api/v2/logs", "action": "block",
                       "status": 202},
                      json.loads(hut.policy.read_text())["rules"])
        self.assertEqual(self._reloads(host), [hut.resolve_service,
                                               hut.inspect_service])
        self.assertEqual(self._restarts(host), [])

    def test_rule_rm_reloads_the_listeners_and_names_what_it_removed(self):
        hut, _ = self._create()
        hut.policy.write_text(_document(
            "* pypi.org * allow", "GET api.y * allow", "* nas.lan * allow",
            internal_expected=["nas.lan"]))
        host = self._host()
        self.assertEqual(policy_edit.rm("agent", "API.y", methods=["get"],
                                        paths=[], dirs=self.dirs,
                                        runner=host, pause=self.fail),
                         Applied(True, removed=("GET api.y *",)))
        self.assertEqual([r["host"] for r in
                          json.loads(hut.policy.read_text())["rules"]],
                         ["pypi.org", "nas.lan"])
        self.assertEqual(self._reloads(host), [hut.resolve_service,
                                               hut.inspect_service])
        self.assertEqual(self._restarts(host), [])
        self.assertEqual(
            policy_edit.rm("agent", "nas.lan", methods=[], paths=[],
                           internal=True, dirs=self.dirs, runner=host,
                           pause=self.fail),
            Applied(True, removed=("* nas.lan *",), delisted=True))
        self.assertEqual(huts.policy_at(hut.policy).internal_expected, ())

    def test_a_rule_rm_refused_changes_nothing(self):
        hut, _ = self._create()
        hut.policy.write_text(_document("* pypi.org * allow"))
        before, host = hut.policy.read_text(), self._host()
        for host_name, words in (
                ("api.y", "rule rm: there is no rule \\* api.y \\*; no "
                          "rule has the host api.y"),
                ("pypi.org --path", "rule rm: host")):
            with self.subTest(host=host_name), \
                    self.assertRaisesRegex(huts.HutError, words):
                policy_edit.rm("agent", host_name, methods=[], paths=[],
                               dirs=self.dirs, runner=host)
        self.assertEqual(hut.policy.read_text(), before)
        self.assertEqual(host.calls, [])

    def test_the_command_line_takes_a_rule_rm(self):
        """The flags reach rm, and what then decides the host is read
        from the policy on disk, as rm leaves it, with the name a rule no
        longer names still in internal_expected pointed out."""
        from moathut import cli
        hut, _ = self._create()
        hut.policy.write_text(_document("* *.lan * allow",
                                        internal_expected=["nas.lan"]))
        args = parse(["rule", "rm", "agent", "nas.lan", "--method", "GET",
                      "--path", "/a"])
        with mock.patch.object(cli, "rule_rm", return_value=Applied(
                True, removed=("GET nas.lan /a",))) as call, \
                mock.patch("sys.stdout", io.StringIO()) as out:
            cli.run_command(args, tool=(), environ=self.env, cwd=self.home,
                            isatty=False)
        call.assert_called_once_with("agent", "nas.lan", methods=["GET"],
                                     paths=["/a"], internal=False,
                                     dirs=mock.ANY)
        said = out.getvalue()
        self.assertIn("hut agent: rule GET nas.lan /a removed; its "
                      "inspector and responder reloaded\n", said)
        self.assertIn("nas.lan is decided by, most specific first:\n"
                      "  * *.lan *  allow\n"
                      "  default    block 403\n", said)
        self.assertIn("nas.lan is in internal_expected still, though no "
                      "rule names it; moathut rule rm agent nas.lan "
                      "--internal takes it out", said)
        with mock.patch.object(cli, "rule_rm", return_value=Applied(
                False, delisted=True)) as call, \
                mock.patch("sys.stdout", io.StringIO()) as out:
            cli.run_command(parse(["rule", "rm", "agent", "x.lan",
                                   "--internal"]), tool=(),
                            environ=self.env, cwd=self.home, isatty=False)
        call.assert_called_once_with("agent", "x.lan", methods=[], paths=[],
                                     internal=True, dirs=mock.ANY)
        self.assertIn("hut agent: x.lan out of internal_expected; it "
                      "applies from the hut's next start", out.getvalue())

    def test_rule_ls_lists_each_host_s_rules_then_default(self):
        from moathut import cli
        hut, _ = self._create()
        hut.policy.write_text(_document(
            "* * /health allow", "* *.pypi.org * block", "* pypi.org * allow",
            "POST api.x /v1/* allow credential=k", "GET api.x * allow",
            default="block 202", internal_expected=["nas.lan"]))
        with mock.patch("sys.stdout", io.StringIO()) as out:
            cli.run_command(parse(["rule", "ls", "agent"]), tool=(),
                            environ=self.env, cwd=self.home, isatty=False)
        self.assertEqual(out.getvalue(), (
            "  POST api.x /v1/*  allow credential=k\n"
            "  GET api.x *       allow\n"
            "  * pypi.org *      allow\n"
            "  * *.pypi.org *    block 403\n"
            "  * * /health       allow\n"
            "  default           block 202\n"
            "  internal_expected  nas.lan\n"))
        with mock.patch("sys.stdout", io.StringIO()) as out:
            cli.run_command(parse(["rule", "ls", "agent", "--json"]),
                            tool=(), environ=self.env, cwd=self.home,
                            isatty=False)
        doc = json.loads(out.getvalue())
        from tests.test_interface import _assert_paths, status_paths
        _assert_paths(self, doc, status_paths("moathut rule ls --json"))
        self.assertEqual(doc["tls"], "inspect")
        self.assertEqual([r["name"] for r in doc["rules"]], [
            "POST api.x /v1/*", "GET api.x *", "* pypi.org *",
            "* *.pypi.org *", "* * /health", "default"])
        self.assertEqual(doc["rules"][0]["credential"], "k")
        self.assertIs(doc["rules"][-1]["default"], True)
        self.assertEqual(doc["internal_expected"], ["nas.lan"])

    def test_a_block_blocked_already_or_refused_changes_nothing(self):
        hut, _ = self._create()
        host = FakeHost(self.home)
        policy_edit.block("agent", "x.example", methods=[], paths=[],
                          dirs=self.dirs, runner=host, pause=lambda s: None)
        before = hut.policy.read_text()
        calls = len(host.calls)
        self.assertIsNone(policy_edit.block("agent", "x.example", methods=[],
                                            paths=[], dirs=self.dirs,
                                            runner=host))
        for kwargs, words in (
                ({"host": "a b"}, "rule block: host"),
                ({"host": "x.example", "status": 302}, "status 302"),
                ({"host": "x.example", "status": 101}, "status 101")):
            with self.subTest(**kwargs), \
                    self.assertRaisesRegex(huts.HutError, words):
                policy_edit.block("agent", methods=[], paths=[],
                                  dirs=self.dirs, runner=host, **kwargs)
        self.assertEqual(hut.policy.read_text(), before)
        self.assertEqual(len(host.calls), calls)
        self.assertEqual(
            [p.name for p in hut.config.iterdir() if p.name.endswith(".new")],
            [])

    def test_a_block_inside_a_splice_is_of_the_whole_name(self):
        hut, _ = self._create()
        hut.policy.write_text(_document("* *.apple.com * splice"))
        host = FakeHost(self.home)
        with self.assertRaisesRegex(huts.HutError, "inside splice"):
            policy_edit.block("agent", "tracking.apple.com", methods=["GET"],
                              paths=[], dirs=self.dirs, runner=host)
        policy_edit.block("agent", "tracking.apple.com", methods=[], paths=[],
                          dirs=self.dirs, runner=host, pause=lambda s: None)
        self.assertIn({"method": "*", "host": "tracking.apple.com",
                       "path": "*", "action": "block"},
                      json.loads(hut.policy.read_text())["rules"])

    def test_splice_reloads_the_listeners_and_restarts_nothing(self):
        hut, _ = self._create()
        host = self._host()
        self.assertEqual(policy_edit.splice("agent", "*.apple.com",
                                            dirs=self.dirs, runner=host,
                                            pause=self.fail),
                         Applied(True))
        self.assertIn({"method": "*", "host": "*.apple.com", "path": "*",
                       "action": "splice"},
                      json.loads(hut.policy.read_text())["rules"])
        self.assertEqual(self._reloads(host), [hut.resolve_service,
                                               hut.inspect_service])
        self.assertEqual(self._restarts(host), [])

    def test_a_splice_spliced_already_or_refused_changes_nothing(self):
        hut, _ = self._create()
        host = FakeHost(self.home)
        hut.policy.write_text(_document("GET git.example * allow",
                                        "* ok.example * splice"))
        before = hut.policy.read_text()
        self.assertIsNone(policy_edit.splice("agent", "ok.example",
                                             dirs=self.dirs, runner=host))
        for name, words in (("git.example",
                             "rule splice: rule GET git.example "
                             r"\* is at or inside.* with "
                             "moathut rule rm agent$"),
                            ("a b", "rule splice: host")):
            with self.subTest(name=name), \
                    self.assertRaisesRegex(huts.HutError, words):
                policy_edit.splice("agent", name, dirs=self.dirs,
                                   runner=host)
        self.assertEqual(hut.policy.read_text(), before)
        self.assertEqual(host.calls, [])

    def test_a_rule_a_splice_replaces_is_named_and_replaced_if_asked(self):
        hut, _ = self._create()
        for rule in ("* api.x * allow", "* api.x * allow credential=agent",
                     "* api.x * block 202"):
            with self.subTest(rule=rule):
                hut.policy.write_text(_document(rule))
                before, host = hut.policy.read_text(), self._host()
                with self.assertRaisesRegex(
                        huts.HutError,
                        f"rule splice: api.x has the rule {re.escape(rule)}, "
                        "which a splice replaces.*--replace"):
                    policy_edit.splice("agent", "API.x", dirs=self.dirs,
                                       runner=host, pause=self.fail)
                self.assertEqual(hut.policy.read_text(), before)
                self.assertEqual(host.calls, [])
                self.assertEqual(
                    policy_edit.splice("agent", "API.x", replace=True,
                                       dirs=self.dirs, runner=self._host(),
                                       pause=self.fail),
                    Applied(True, replaced=rule))
                self.assertEqual(
                    json.loads(hut.policy.read_text())["rules"],
                    [{"method": "*", "host": "api.x", "path": "*",
                      "action": "splice"}])

    def test_splice_internal_says_where_it_is_pinned(self):
        hut, _ = self._create()
        host = self._host(resolved={"nas.lan": ["192.168.0.5"]})
        self.assertEqual(
            policy_edit.splice("agent", "NAS.lan", internal=True,
                               dirs=self.dirs, runner=host, pause=self.fail),
            Applied(True, pinned=("192.168.0.5",)))
        self.assertEqual(
            json.loads(hut.policy.read_text())["internal_expected"],
            ["nas.lan"])

    def test_the_command_line_takes_a_splice(self):
        from moathut import cli
        args = parse(["rule", "splice", "agent", "*.apple.com"])
        with mock.patch.object(cli, "splice",
                               return_value=Applied(True)) as call, \
                mock.patch("sys.stdout") as out:
            cli.run_command(args, tool=(), environ=self.env, cwd=self.home,
                            isatty=False)
        call.assert_called_once_with("agent", "*.apple.com", internal=False,
                                     replace=False, dirs=mock.ANY)
        said = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertIn("*.apple.com spliced; its inspector and responder "
                      "reloaded", said)
        self.assertNotIn("replaced", said)

    def test_the_command_line_says_which_rule_a_splice_replaced(self):
        from moathut import cli
        args = parse(["rule", "splice", "agent", "api.x", "--replace"])
        with mock.patch.object(cli, "splice", return_value=Applied(
                True, replaced="* api.x * allow")) as call, \
                mock.patch("sys.stdout") as out:
            cli.run_command(args, tool=(), environ=self.env, cwd=self.home,
                            isatty=False)
        call.assert_called_once_with("agent", "api.x", internal=False,
                                     replace=True, dirs=mock.ANY)
        said = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertIn("hut agent: it replaced the rule * api.x * allow; its "
                      "requests are relayed unread now", said)

    def _editor(self, *texts):
        """An editor writing each text in turn, and what it was run as."""
        texts, runs = list(texts), []

        def edit(argv):
            runs.append(argv)
            text = texts.pop(0)
            if text is not None:
                Path(argv[-1]).write_text(text)
            return subprocess.CompletedProcess(argv, 0)
        return edit, runs

    def _edit(self, edit, *, isatty=False, ask=None, host=None, env=None):
        return policy_edit.edit_policy(
            "agent", dirs=self.dirs, environ=env or self.env, isatty=isatty,
            runner=host or self._host(), edit=edit,
            ask=ask or self.fail, pause=self.fail)

    def test_policy_opens_a_copy_in_the_editor_and_applies_it(self):
        hut, _ = self._create()
        edit, runs = self._editor(_document("* example.com * allow"))
        host = self._host()
        self.assertEqual(self._edit(edit, host=host,
                                    env={**self.env,
                                         "EDITOR": "code --wait"}),
                         Applied(True))
        (argv,) = runs
        self.assertEqual(argv[:2], ["code", "--wait"])
        self.assertNotEqual(Path(argv[-1]), hut.policy)
        self.assertEqual(hut.policy.read_text(),
                         _document("* example.com * allow"))
        self.assertEqual(len(self._reloads(host)), 2)
        self.assertIsNone(self._edit(self._editor(None)[0]))

    def test_a_policy_that_does_not_load_changes_nothing(self):
        """Refused at the command, and not by an inspector that will not
        start; the hut keeps its listeners, and nothing is left beside
        the policy."""
        hut, _ = self._create()
        before = hut.policy.read_text()
        for bad, words in (('{"hosts": "x"}', "'hosts'"),
                           ('{"rules": []}', "'default' is missing"),
                           ("{", "policy: Expecting"),
                           (_document("* api.x /v1/* allow "
                                      "credential=nosuch"),
                            "no credential")):
            host = FakeHost(self.home)
            with self.subTest(bad), \
                    self.assertRaisesRegex(huts.HutError, words):
                self._edit(self._editor(bad)[0], host=host)
            self.assertEqual(hut.policy.read_text(), before)
            self.assertEqual(host.calls, [])
            self.assertNotIn(".policy.json.new", str(host.calls))
        self.assertEqual(sorted(p.name for p in hut.config.iterdir()),
                         ["bundle.pem", "containers.conf", "hut.json",
                          "policy.json", "prompt.sh", "resolve-static.json",
                          "seccomp.json"])
        failing = lambda argv: subprocess.CompletedProcess(argv, 1)
        with self.assertRaisesRegex(huts.HutError, "exited 1"):
            self._edit(failing)
        self.assertEqual(hut.policy.read_text(), before)

    def test_an_editor_that_is_not_installed_is_named(self):
        """A host with no vi and neither variable set, which subprocess
        reports as FileNotFoundError: a refusal naming the editor, not a
        traceback, and nothing left beside the policy."""
        hut, _ = self._create()
        before = hut.policy.read_text()

        def missing(argv):
            raise FileNotFoundError(2, "No such file or directory", argv[0])
        with self.assertRaisesRegex(huts.HutError,
                                    "no editor vi: set VISUAL or EDITOR"):
            self._edit(missing)
        self.assertEqual(hut.policy.read_text(), before)
        self.assertFalse(list(hut.config.glob(".*")))

    def test_at_the_end_of_its_input_a_bad_edit_is_not_edited_again(self):
        """No answer to edit it again? is no, not the yes it defaults to:
        asked again, it would get no answer again."""
        hut, _ = self._create()
        before = hut.policy.read_text()
        edit, runs = self._editor('{"hosts": "x"}')

        def ended(_question):
            raise EOFError
        with mock.patch("sys.stderr"), mock.patch("sys.stdout"), \
                self.assertRaisesRegex(huts.HutError, "unchanged"):
            self._edit(edit, isatty=True, ask=ended)
        self.assertEqual(len(runs), 1)
        self.assertEqual(hut.policy.read_text(), before)

    def test_at_a_terminal_a_policy_that_does_not_load_is_edited_again(self):
        hut, _ = self._create()
        asked = []
        edit, runs = self._editor('{"hosts": "x"}',
                                  _document("* y.z * allow"))
        with mock.patch("sys.stderr"):
            self._edit(edit, isatty=True,
                       ask=lambda q: asked.append(q) or "")
        self.assertEqual((len(runs), len(asked)), (2, 1))
        self.assertIn("y.z", hut.policy.read_text())
        before = hut.policy.read_text()
        with mock.patch("sys.stderr"), \
                self.assertRaisesRegex(huts.HutError, "unchanged"):
            self._edit(self._editor('{"hosts": "x"}')[0], isatty=True,
                       ask=lambda q: "n")
        self.assertEqual(hut.policy.read_text(), before)

    def test_a_policy_naming_a_credential_gains_a_broker_and_loses_it(self):
        """Its units are written again, the broker started before the
        inspector restarts with its new --broker, and the workload told of
        its new variable."""
        self._add()
        hut, _ = self._create()
        brokered = self._brokered().read_text()
        host = self._host()
        self.assertEqual(self._edit(self._editor(brokered)[0], host=host),
                         Applied(True, "its broker is new"))
        self.assertTrue(hut.broker_file.is_file())
        self.assertIn(f"unix:{hut.broker_socket}",
                      hut.inspect_file.read_text())
        self.assertIn("Environment=K=", hut.container_file.read_text())
        reload = ["systemctl", "--user", "daemon-reload"]
        start = ["systemctl", "--user", "start", hut.broker_service]
        (restart,) = self._restarts(host)
        self.assertLess(host.calls.index(reload), host.calls.index(start))
        self.assertLess(host.calls.index(start), host.calls.index(restart))
        host = self._host()
        self.assertEqual(
            self._edit(self._editor(_document("* pypi.org * allow"))[0],
                       host=host),
            Applied(True, "its broker is gone"))
        self.assertFalse(hut.broker_file.exists())
        self.assertNotIn("--broker", hut.inspect_file.read_text())
        self.assertIn(["systemctl", "--user", "stop", hut.broker_service],
                      host.calls)

    def _requests(self, hut, *lines):
        """The hut's record, holding each (n, method, host, path) n
        times; a method and path None is a connection's line."""
        hut.record.write_text("".join(
            json.dumps(_line(host=host, method=method, path=path,
                             decision="blocked", reason=DROP_BLOCKED))
            + "\n" for n, method, host, path in lines for _ in range(n)))

    def _rewriter(self, *edits, seen=None):
        """An editor applying each edit to the draft it is opened on."""
        edits = list(edits)

        def edit(argv):
            draft = Path(argv[-1])
            text = draft.read_text()
            if seen is not None:
                seen.append(text)
            draft.write_text(edits.pop(0)(text))
            return subprocess.CompletedProcess(argv, 0)
        return edit

    def _rules(self, edit, *, answers=("y",), host=None, narrow=None,
               written=None, isatty=True, **window):
        answers = list(answers)
        return policy_edit.review(
            "agent", narrow, **window, dirs=self.dirs, environ=self.env,
            isatty=isatty, runner=host or self._host(), edit=edit,
            ask=lambda _q: answers.pop(0), pause=self.fail,
            write=(written.append if written is not None
                   else lambda _line: None))

    @staticmethod
    def _set(path, action):
        """An edit setting the action of the draft line for `path`."""
        def edit(text):
            return re.sub(rf"^\S+(\s+\S+\s+\S+\s+{re.escape(path)}\s)",
                          rf"{action}\1", text, count=1, flags=re.M)
        return edit

    def test_rules_opens_the_record_as_a_draft_and_applies_a_change(self):
        hut, _ = self._create()
        self._requests(hut, (4, "GET", "pypi.org", "/simple/"),
                       (12, "POST", "intake.example", "/logs"),
                       (1, None, "evil.example", None))
        seen, written, host = [], [], self._host()
        self.assertEqual(
            self._rules(self._rewriter(self._set("/logs", "202"),
                                       seen=seen),
                        written=written, host=host),
            Applied(True))
        (draft,) = seen
        self.assertRegex(draft, r"(?m)^# action\s+method\s+host\s+path"
                                r"\s+n\s+decided by$")
        self.assertRegex(draft, r"(?m)^allow\s+GET\s+pypi\.org\s+"
                                r"/simple/\s+4\s+\* pypi\.org \*$")
        self.assertRegex(draft, r"(?m)^block\s+POST\s+intake\.example\s+"
                                r"/logs\s+12\s+default$")
        self.assertRegex(draft, r"(?m)^block\s+-\s+evil\.example\s+-"
                                r"\s+1\s+default$")
        self.assertEqual(len(written), 1)
        self.assertRegex(written[0], r"^12\s+POST\s+intake\.example/logs"
                                     r"\s+blocked 403 -> blocked 202$")
        self.assertIn({"method": "POST", "host": "intake.example",
                       "path": "/logs", "action": "block", "status": 202},
                      json.loads(hut.policy.read_text())["rules"])
        self.assertEqual(self._reloads(host), [hut.resolve_service,
                                               hut.inspect_service])
        self.assertFalse(list(hut.config.glob(".*")))

    def test_rules_writes_a_widened_line_and_never_a_broader_rule(self):
        hut, _ = self._create()
        self._requests(hut, (2, "GET", "files.pythonhosted.org", "/p/a"),
                       (1, "GET", "files.pythonhosted.org", "/p/b"))
        before = json.loads(hut.policy.read_text())["rules"]

        def widen(text):
            return re.sub(r"(?m)^block\s+GET\s+files\S+\s+/p/a\s.*$",
                          "allow - *.pythonhosted.org /p/*", text)
        self._rules(self._rewriter(widen))
        rules = json.loads(hut.policy.read_text())["rules"]
        self.assertEqual(rules, before + [
            {"method": "*", "host": "*.pythonhosted.org", "path": "/p/*",
             "action": "allow"}])

    def test_rules_left_alone_or_deleted_writes_nothing(self):
        hut, _ = self._create()
        self._requests(hut, (1, "GET", "a.example", "/"),
                       (1, "GET", "b.example", "/"))
        before = hut.policy.read_text()
        host = self._host()
        self.assertIsNone(self._rules(self._rewriter(lambda t: t),
                                      host=host))

        def drop_a(text):
            return re.sub(r"(?m)^.*a\.example.*\n", "", text)
        self.assertIsNone(self._rules(self._rewriter(drop_a), host=host))
        self.assertEqual(hut.policy.read_text(), before)
        self.assertEqual(host.calls, [])

    def test_rules_asks_and_a_no_writes_nothing(self):
        hut, _ = self._create()
        self._requests(hut, (1, "GET", "a.example", "/x"))
        before = hut.policy.read_text()
        host = self._host()
        self.assertIsNone(self._rules(self._rewriter(self._set("/x",
                                                               "allow")),
                                      answers=("",), host=host))
        self.assertEqual(hut.policy.read_text(), before)
        self.assertEqual(host.calls, [])
        self.assertEqual(sorted(p.name for p in hut.config.iterdir()),
                         ["bundle.pem", "containers.conf", "hut.json",
                          "policy.json", "prompt.sh", "resolve-static.json",
                          "seccomp.json"])

    def test_rules_reopens_a_draft_that_does_not_load(self):
        """A rule for requests never seen, a line too short to read, two
        actions for one rule, and a rule the loader refuses: each is
        refused and the draft opened again."""
        hut, _ = self._create()
        self._requests(hut, (1, "GET", "a.example", "/x"),
                       (1, "GET", "a.example", "/y"))
        bad = (lambda t: t + "allow GET never.example /\n",
               lambda t: t + "allow GET\n",
               lambda t: t + "allow - a.example *\nblock - a.example *\n",
               lambda t: t + "allow GET a.example /x/./y\n")
        def mended(text):
            """The draft without what was added under its notes, and the
            /x line allowed."""
            notes = "- is *.\n"
            return self._set("/x", "allow")(text.split(notes)[0] + notes)
        before = hut.policy.read_text()
        for edit, words in zip(bad, ("matches no request", "is not ACTION",
                                     "written allow and block",
                                     "'/x/y'")):
            with self.subTest(words), mock.patch("sys.stderr") as err:
                self.assertIsNone(self._rules(
                    self._rewriter(edit, mended), answers=("", "n")))
                said = "".join(c.args[0] for c in err.write.call_args_list)
                self.assertIn(words, said)
            self.assertEqual(hut.policy.read_text(), before)
        self.assertEqual(self._rules(self._rewriter(edit, mended),
                                     answers=("", "y")),
                         Applied(True))
        self.assertIn('"path": "/x"', hut.policy.read_text())

    def test_rules_writes_both_readings_of_an_encoded_slash(self):
        hut, _ = self._create()
        self._requests(hut, (1, "GET", "a.example", "/a%2Fb"))
        self._rules(self._rewriter(self._set("/a%2Fb", "allow")))
        rules = json.loads(hut.policy.read_text())["rules"]
        self.assertIn({"method": "GET", "host": "a.example",
                       "path": "/a%2Fb", "action": "allow"}, rules)
        self.assertIn({"method": "GET", "host": "a.example",
                       "path": "/a/b", "action": "allow"}, rules)

    def test_rules_narrowed_to_a_host_still_replays_every_group(self):
        hut, _ = self._create()
        self._requests(hut, (1, "GET", "x.a.example", "/"),
                       (3, "GET", "b.example", "/"))
        seen, written = [], []

        def widen(text):
            return re.sub(r"(?m)^block\s+GET\s+x\.a\.example\s+/\s.*$",
                          "allow GET * /", text)
        self._rules(self._rewriter(widen, seen=seen), narrow="*.a.example",
                    written=written)
        self.assertIn("x.a.example", seen[0])
        self.assertNotIn("b.example ", seen[0])
        self.assertEqual([w.split()[:2] for w in written],
                         [["3", "GET"], ["1", "GET"]])
        with self.assertRaisesRegex(huts.HutError, "review: host"):
            self._rules(self.fail, narrow="a.*.example")

    def test_rules_since_drafts_and_replays_only_the_window(self):
        hut, _ = self._create()
        old = _line(host="old.example", method="GET", path="/",
                    decision="blocked", reason=DROP_BLOCKED)
        new = dict(old, host="new.example", ts="2026-10-07T00:00:00.000Z")
        hut.record.write_text(json.dumps(old) + "\n" + json.dumps(new)
                              + "\n")
        at = datetime.datetime(2026, 10, 8, tzinfo=datetime.UTC).timestamp()
        seen, written = [], []

        def widen(text):
            return re.sub(r"(?m)^block\s+GET\s+new\.example\s+/\s.*$",
                          "allow GET * /", text)
        self._rules(self._rewriter(widen, seen=seen), written=written,
                    since="2d", now=lambda: at)
        self.assertIn("new.example", seen[0])
        self.assertNotIn("old.example", seen[0])
        self.assertEqual([w.split()[2] for w in written], ["new.example/"])
        written.clear()
        self.assertIsNone(self._rules(self.fail, written=written,
                                      since="90m", now=lambda: at))
        self.assertEqual(written, ["hut agent: its record holds no request "
                                   "in the last 90m"])
        with self.assertRaisesRegex(huts.HutError,
                                    "review: --since '7' is not a window"):
            self._rules(self.fail, since="7")

    def test_rules_with_no_request_opens_nothing(self):
        self._create()
        written = []
        self.assertIsNone(self._rules(self.fail, written=written))
        self.assertEqual(written, ["hut agent: its record holds no "
                                   "request"])

    def test_rules_needs_a_terminal(self):
        hut, _ = self._create()
        self._requests(hut, (1, "GET", "a.example", "/"))
        with self.assertRaisesRegex(huts.HutError, "needs a terminal"):
            self._rules(self.fail, isatty=False)

    def test_rules_writes_nothing_over_a_policy_changed_meanwhile(self):
        """An allow while the editor was open would be lost under the
        draft, so the draft is refused, not written over it."""
        hut, _ = self._create()
        self._requests(hut, (1, "GET", "a.example", "/x"))
        host = self._host()

        def meanwhile(text):
            policy_edit.allow("agent", "b.example", methods=[], paths=[],
                              dirs=self.dirs, runner=self._host(),
                              pause=self.fail)
            return self._set("/x", "allow")(text)
        with self.assertRaisesRegex(huts.HutError,
                                    "changed while the draft was open"):
            self._rules(self._rewriter(meanwhile), host=host)
        between = json.loads(hut.policy.read_text())["rules"]
        self.assertIn({"method": "*", "host": "b.example", "path": "*",
                       "action": "allow"}, between)
        self.assertNotIn("a.example", json.dumps(between))
        self.assertEqual(host.calls, [])
        self.assertFalse(list(hut.config.glob(".*")))

    def test_rules_stages_apart_from_an_allow_while_it_asks(self):
        """An allow the loader refuses while rules waits at its question
        unstages the policy's own staged file, never the draft's."""
        spliced = self.policy.with_name("spliced.json")
        spliced.write_text(_document("* pypi.org * allow",
                                     "* *.apple.com * splice"))
        hut, _ = self._create(policy=spliced)
        self._requests(hut, (1, "GET", "a.example", "/x"))

        def answer(_question):
            with self.assertRaisesRegex(huts.HutError,
                                        "inside splice"):
                policy_edit.allow("agent", "gs.apple.com", methods=[],
                                  paths=[], dirs=self.dirs,
                                  runner=self._host(), pause=self.fail)
            return "y"
        self.assertEqual(policy_edit.review(
            "agent", dirs=self.dirs, environ=self.env, isatty=True,
            runner=self._host(), edit=self._rewriter(self._set("/x",
                                                               "allow")),
            ask=answer, pause=self.fail, write=lambda _line: None),
            Applied(True))
        self.assertIn('"path": "/x"', hut.policy.read_text())

    def test_rules_stages_apart_from_another_rules_while_it_asks(self):
        """A second rules answered no while the first waits at its
        question takes its own draft and staged policy away, never the
        first's, which is what the first writes."""
        hut, _ = self._create()
        self._requests(hut, (1, "GET", "a.example", "/x"),
                       (1, "GET", "b.example", "/y"))

        def answer(_question):
            self.assertIsNone(self._rules(
                self._rewriter(self._set("/y", "allow")), answers=("n",)))
            return "y"
        self.assertEqual(policy_edit.review(
            "agent", dirs=self.dirs, environ=self.env, isatty=True,
            runner=self._host(), edit=self._rewriter(self._set("/x",
                                                               "allow")),
            ask=answer, pause=self.fail, write=lambda _line: None),
            Applied(True))
        rules = json.loads(hut.policy.read_text())["rules"]
        self.assertIn({"method": "GET", "host": "a.example", "path": "/x",
                       "action": "allow"}, rules)
        self.assertNotIn("b.example", json.dumps(rules))
        self.assertFalse(list(hut.config.glob(".*")))

    def test_rules_writes_nothing_for_a_hut_removed_while_it_asks(self):
        hut, _ = self._create()
        self._requests(hut, (1, "GET", "a.example", "/x"))

        def answer(_question):
            lifecycle.rm("agent", home=False, dirs=self.dirs,
                         runner=FakeHost(self.home))
            return "y"
        host = self._host()
        with self.assertRaisesRegex(huts.HutError, "^no hut agent$"):
            policy_edit.review(
                "agent", dirs=self.dirs, environ=self.env, isatty=True,
                runner=host, edit=self._rewriter(self._set("/x", "allow")),
                ask=answer, pause=self.fail, write=lambda _line: None)
        self.assertEqual(host.calls, [])
        self.assertFalse(hut.config.exists())

    def test_rules_at_the_end_of_its_input_applies_nothing(self):
        """No answer to apply? is no: the policy and the hut's directory
        are as they were."""
        hut, _ = self._create()
        self._requests(hut, (1, "GET", "a.example", "/x"))

        def ended(_question):
            raise EOFError
        before = hut.policy.read_text()
        host = self._host()
        with mock.patch("sys.stdout"):
            applied = policy_edit.review(
                "agent", dirs=self.dirs, environ=self.env, isatty=True,
                runner=host, edit=self._rewriter(self._set("/x", "allow")),
                ask=ended, pause=self.fail, write=lambda _line: None)
        self.assertIsNone(applied)
        self.assertEqual(host.calls, [])
        self.assertEqual(hut.policy.read_text(), before)
        self.assertFalse(list(hut.config.glob(".*")))

    def test_rules_interrupted_at_its_question_leaves_nothing(self):
        hut, _ = self._create()
        self._requests(hut, (1, "GET", "a.example", "/x"))

        def interrupt(_question):
            raise KeyboardInterrupt
        before = hut.policy.read_text()
        with self.assertRaises(KeyboardInterrupt):
            policy_edit.review(
                "agent", dirs=self.dirs, environ=self.env, isatty=True,
                runner=self._host(), edit=self._rewriter(self._set(
                    "/x", "allow")), ask=interrupt, pause=self.fail,
                write=lambda _line: None)
        self.assertEqual(hut.policy.read_text(), before)
        self.assertEqual(sorted(p.name for p in hut.config.iterdir()),
                         ["bundle.pem", "containers.conf", "hut.json",
                          "policy.json", "prompt.sh", "resolve-static.json",
                          "seccomp.json"])

    def test_network_policy_drafts_apart_from_another_opened_meanwhile(
            self):
        """A second opened while the first's editor is open, and left
        unchanged, takes its own draft away, never the first's."""
        hut, _ = self._create()

        def edit(argv):
            Path(argv[-1]).write_text(_document("* c.example * allow"))
            self.assertIsNone(self._edit(self._editor(None)[0]))
            return subprocess.CompletedProcess(argv, 0)
        self.assertEqual(self._edit(edit), Applied(True))
        self.assertIn("c.example", hut.policy.read_text())
        self.assertFalse(list(hut.config.glob(".*")))

    def test_network_policy_writes_nothing_over_a_policy_changed_meanwhile(
            self):
        hut, _ = self._create()

        def edit(argv):
            policy_edit.allow("agent", "b.example", methods=[], paths=[],
                              dirs=self.dirs, runner=self._host(),
                              pause=self.fail)
            Path(argv[-1]).write_text(_document("* c.example * allow"))
            return subprocess.CompletedProcess(argv, 0)
        with self.assertRaisesRegex(huts.HutError,
                                    "changed while the draft was open"):
            self._edit(edit)
        self.assertIn("b.example", hut.policy.read_text())
        self.assertNotIn("c.example", hut.policy.read_text())
        self.assertFalse(list(hut.config.glob(".*")))

    def test_the_command_line_takes_review(self):
        from moathut import cli
        args = parse(["review", "agent", "*.example.com", "--since", "7d"])
        self.assertEqual((args.name, args.host, args.since),
                         ("agent", "*.example.com", "7d"))
        self.assertIsNone(parse(["review", "agent"]).host)
        self.assertIsNone(parse(["review", "agent"]).since)
        with mock.patch.object(cli, "review",
                               return_value=Applied(True)) as run, \
                mock.patch("sys.stdout") as out:
            cli.run_command(args, tool=(), environ=self.env, cwd=self.home,
                            isatty=True)
        self.assertEqual(run.call_args.args, ("agent", "*.example.com"))
        self.assertTrue(run.call_args.kwargs["isatty"])
        self.assertEqual(run.call_args.kwargs["since"], "7d")
        said = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertIn("hut agent: rules written", said)

    def test_enter_starts_a_listener_that_is_not_running(self):
        """Nothing requires them, so the workload starts without them."""
        self._create()
        for works in (True, False):
            host, ran, said = FakeHost(self.home, listener_state="failed",
                                       listeners=works), [], []
            lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                            cwd=self.home, environ=self.env, isatty=False,
                            runner=host, execvp=lambda f, a: ran.append(a),
                            warn=said.append)
            with self.subTest(works=works):
                for unit in ("moathut-agent-inspect.service",
                             "moathut-agent-resolve.service"):
                    self.assertLess(
                        host.calls.index(["systemctl", "--user",
                                          "reset-failed", unit]),
                        host.calls.index(["systemctl", "--user", "start",
                                          unit]))
                self.assertEqual(len(ran), 1)
                self.assertEqual(len(said), 0 if works else 2)
        host = FakeHost(self.home)
        lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                        cwd=self.home, environ=self.env, isatty=False,
                        runner=host, execvp=lambda f, a: None,
                        warn=self.fail)
        self.assertNotIn("reset-failed", str(host.calls))

    def test_log_refused_reads_the_record_against_the_policy(self):
        hut, _ = self._create()
        hut.record.write_text("".join(json.dumps(d) + "\n" for d in (
            _line(host="pypi.org", decision="blocked", reason=DROP_BLOCKED),
            _line(host="evil.example", decision="blocked",
                  reason=DROP_BLOCKED))))
        hut.resolve_status.write_text(json.dumps(
            {"unlisted_names": {"evil.example": 1}}))
        self.assertEqual(views.refused("agent", dirs=self.dirs,
                                       runner=self._host()),
                         ([(1, "evil.example", DROP_BLOCKED, ())],
                          [(1, "evil.example")], None))

    def test_log_refused_counts_what_the_namespace_dropped(self):
        """The egress chain's dropped counter holds its QUIC one too, so
        the rest is the difference; with no pod running there is no
        namespace to read, and with no rules nothing counts."""
        self._create()
        for host, drops in (
                (self._host(pod=True, counted=(4, 7)), (4, 3)),
                (self._host(pod=False, counted=(4, 7)), None),
                (self._host(pod=True, rules=False), None)):
            with self.subTest(drops=drops):
                self.assertEqual(views.refused(
                    "agent", dirs=self.dirs, runner=host)[2], drops)
        with self.assertRaisesRegex(netns.NetnsError, "egress counters"):
            views.refused("agent", dirs=self.dirs,
                          runner=self._host(pod=True, counted=(4,)))

    def test_log_refused_reads_the_rotated_records_too(self):
        hut, _ = self._create()
        refusal = json.dumps(_line(host="evil.example", decision="blocked",
                                   reason=DROP_BLOCKED)) + "\n"
        hut.record.write_text(refusal)
        record.rotate(hut.record, max_bytes=1)
        hut.record.write_text(refusal)
        record.rotate(hut.record, max_bytes=1)
        hut.record.write_text(refusal)
        self.assertEqual(views.refused("agent", dirs=self.dirs,
                                       runner=self._host())[0],
                         [(3, "evil.example", DROP_BLOCKED, ())])

    def test_a_rotation_has_the_inspector_reopen_the_record(self):
        hut, _ = self._create()
        host = FakeHost(self.home)
        hup = ["systemctl", "--user", "kill", "--kill-whom=main", "-s",
               "HUP", hut.inspect_service]
        hut.record.write_text("{}\n")
        unit_commands.unit_rotate("agent", dirs=self.dirs, runner=host)
        self.assertEqual(host.calls, [])
        with hut.record.open("r+") as handle:
            handle.truncate(record.ROTATE_BYTES)
        unit_commands.unit_rotate("agent", dirs=self.dirs, runner=host)
        self.assertEqual(host.calls, [hup])
        self.assertFalse(hut.record.exists())

    def test_explain_reads_the_huts_policy_and_refuses_a_pattern(self):
        self._create()
        host = self._host(listener_state="inactive")
        self.assertEqual(
            views.explain("agent", "PyPI.org.", method="GET",
                          dirs=self.dirs, runner=host)[-1],
            "              allowed")
        for name, path, over, words in (
                ("*.example", None, (), "not a host name"),
                ("pypi.org", "v1", (), "begins with /"),
                ("pypi.org", None, ("PUT\r\nX-A: b",), "on one line"),
                ("pypi.org", None, (" , ",), "names no method")):
            with self.subTest(host=name), self.assertRaisesRegex(
                    huts.HutError, words):
                views.explain("agent", name, path=path, overrides=over,
                              dirs=self.dirs, runner=host)
        for asked in ({"path": "/v1\r\nX-A: b"}, {"method": "GET\nX-A: b"}):
            with self.subTest(**asked), self.assertRaisesRegex(
                    huts.HutError, "on one line"):
                views.explain("agent", "pypi.org", dirs=self.dirs,
                              runner=host, **asked)
        from moathut import cli
        with mock.patch("sys.stdout") as out, \
                mock.patch.object(views, "unit_state",
                                  return_value="inactive"):
            cli.run_command(parse(["explain", "agent", "pypi.org",
                                   "--path", "/simple/", "--override",
                                   "PUT", "--override", "patch"]), tool=(),
                            environ=self.env, cwd=self.home, isatty=False)
        said = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertIn("* pypi.org *  allow", said)
        self.assertIn("request     GET /simple/ overriding as PUT, PATCH\n",
                      said)
        self.assertTrue(said.endswith("              allowed\n"))

    def test_the_command_line_takes_the_policy_loop(self):
        from moathut import cli
        args = parse(["rule", "allow", "agent", "api.x", "--method", "GET",
                      "--method", "post", "--path", "/v1/*"])
        self.assertEqual((args.name, args.host, args.method, args.path),
                         ("agent", "api.x", ["GET", "post"], ["/v1/*"]))
        self.assertTrue(parse(["log", "agent", "--refused"]).refused)
        for applied, words in (
                (Applied(True),
                 "api.x allowed; its inspector and responder reloaded"),
                (Applied(True, '"tls" changed'),
                 'its inspector restarted, since "tls" changed, and its '
                 'responder reloaded'),
                (Applied(False),
                 "it applies from the hut's next start")):
            with mock.patch.object(cli, "allow", return_value=applied), \
                    mock.patch("sys.stdout") as out:
                cli.run_command(args, tool=(), environ=self.env,
                                cwd=self.home, isatty=False)
            said = "".join(c.args[0] for c in out.write.call_args_list)
            self.assertIn(words, said)
        with mock.patch.object(cli, "refused", return_value=(
                [(3, "evil.example", DROP_BLOCKED, ())], [], (2, 5))), \
                mock.patch("sys.stdout") as out:
            cli.run_command(parse(["log", "agent", "--refused"]), tool=(),
                            environ=self.env, cwd=self.home, isatty=False)
        said = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertIn("evil.example  (blocked by rule)", said)
        self.assertIn("moathut rule allow agent HOST", said)
        self.assertNotIn("literal", said)
        self.assertIn("namespace was made: 2 QUIC, 5 other\n", said)
        with mock.patch.object(cli, "refused",
                               return_value=([], [], (0, 0))), \
                mock.patch("sys.stdout") as out:
            cli.run_command(parse(["log", "agent", "--refused"]), tool=(),
                            environ=self.env, cwd=self.home, isatty=False)
        said = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertNotIn("dropped", said)
        self.assertIn("its policy refuses nothing", said)
        # `--method '*' --path /admin/*` copied from the line would allow
        # every method under /admin.
        with mock.patch.object(cli, "refused", return_value=(
                [(1, "a.example", DROP_BLOCKED, ("*", "/admin/*", ())),
                 (1, "a.example", DROP_BLOCKED, ("GET", "/x", ()))], [],
                None)), \
                mock.patch("sys.stdout") as out:
            cli.run_command(parse(["log", "agent", "--refused"]), tool=(),
                            environ=self.env, cwd=self.home, isatty=False)
        said = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertIn("* /admin/*  (blocked by rule)  literal\n", said)
        self.assertIn("GET /x  (blocked by rule)\n", said)
        self.assertIn("a line ending literal holds a * the workload sent",
                      said)

    def test_the_command_line_takes_a_block(self):
        from moathut import cli
        args = parse(["rule", "block", "agent", "*.datadoghq.com", "--method",
                      "POST", "--path", "/api/v2/logs", "--status", "202"])
        with mock.patch.object(cli, "block",
                               return_value=Applied(True)) as call, \
                mock.patch("sys.stdout") as out:
            cli.run_command(args, tool=(), environ=self.env, cwd=self.home,
                            isatty=False)
        call.assert_called_once_with(
            "agent", "*.datadoghq.com", methods=["POST"],
            paths=["/api/v2/logs"], status=202, dirs=mock.ANY)
        said = "".join(c.args[0] for c in out.write.call_args_list)
        self.assertIn("*.datadoghq.com blocked; its inspector and responder "
                      "reloaded", said)
        self.assertIsNone(parse(["rule", "block", "agent", "x.example"]).status)

    def test_a_starter_policy_is_written_by_create_itself(self):
        """block-all and allow-all are a policy of that default alone,
        which no file stands in for: a file of that name is ./block-all."""
        (self.home / "block-all").write_text(_document("* pypi.org * allow"))
        for word, action in (("block-all", "block"), ("allow-all", "allow")):
            hut, _ = self._create(word, policy=word)
            self.assertEqual(json.loads(hut.policy.read_text()),
                             {"default": {"action": action}})
            self.assertTrue(Settings.from_json(
                hut.settings.read_text()).inspected)
        file, _ = self._create("file", policy=self.home / "block-all")
        self.assertIn("pypi.org", file.policy.read_text())

    def test_the_policy_copied_is_the_policy_checked(self):
        """The file is read once: one rewritten after create checked it
        is not what the hut gets."""
        checked = self.policy.read_text()
        shared = lifecycle._shared

        def rewritten(*args, **kwargs):
            self.policy.write_text(_document("* * * allow"))
            return shared(*args, **kwargs)

        with mock.patch.object(lifecycle, "_shared", rewritten):
            hut, _ = self._create()
        self.assertEqual(hut.policy.read_text(), checked)

    def _uninspected(self, name="agent", **kwargs):
        return self._create(name, policy=huts.NO_POLICY, **kwargs)

    def test_a_hut_with_no_network_policy_is_laid_out_without_one(self):
        """No policy, CA, bundle or trust store; the image is still
        pulled, and the hut has its namespace's unit, its pod and its
        workload alone."""
        hut, host = self._uninspected()
        settings = Settings.from_json(hut.settings.read_text())
        self.assertFalse(settings.inspected)
        self.assertIsNone(settings.trust_path)
        self.assertFalse(hut.policy.exists())
        self.assertFalse(hut.bundle.exists())
        self.assertFalse(hut.resolve_static.exists())
        self.assertEqual({p for p in hut.unit_files if p.exists()},
                         {hut.netns_file, hut.pod_file, hut.container_file})
        self.assertIn(["podman", "image", "exists", "img"], host.calls)
        self.assertFalse([c for c in host.calls if "moat-mint-ca" in
                          " ".join(c) or c[:3] == ["podman", "run", "--rm"]
                          and c[-1] not in ("test -x /bin/bash",
                                            "test -x /usr/sbin/sshd")])
        self.assertEqual(hut.prompt.read_text(), prompt(hut, False))

    def test_the_namespace_of_a_hut_with_no_network_policy_has_no_rules(
            self):
        """The namespace's unit reads the hut's settings: connected, and
        its mark written, but no rules loaded."""
        hut, _ = self._uninspected()
        runner, calls = self._holder_runner(hut)
        unit_commands.unit_netns("agent", dirs=self.dirs, runner=runner,
                                 ready=lambda **kw: None, wait=self.fail,
                                 fork=lambda: 4242)
        held = str(hut.namespace)
        self.assertEqual(calls, [
            ["umount", "-l", held],
            ["unshare", f"--net={held}", "true"],
            [*netns.PASTA, "--netns", held],
            ["nsenter", f"--net={held}", "readlink", "/proc/self/ns/net"]])
        self.assertEqual(hut.netns_mark.read_text(), "net:[4026532424]\n")

    def test_enter_asks_a_hut_with_no_network_policy_for_no_rules(self):
        """Nor starts listeners it does not have, nor warns of them."""
        self._uninspected()
        host, ran = FakeHost(self.home, rules=False, listeners=False,
                             listener_state="inactive"), []
        lifecycle.enter("agent", ["id"], root=False, dirs=self.dirs,
                        cwd=self.home, environ=self.env, isatty=False,
                        runner=host, execvp=lambda f, argv: ran.append(argv),
                        warn=self.fail)
        self.assertEqual(ran[0][-2:], ["agent", "id"])
        self.assertFalse([c for c in host.calls if "nft" in c or c[-1]
                          .endswith(("-inspect.service", "-resolve.service"))])

    def test_ls_marks_a_hut_with_no_network_policy_and_not_unprotected(
            self):
        self._uninspected()
        (row,) = views.ls(dirs=self.dirs, runner=FakeHost(
            self.home, pod=True, rules=False))
        self.assertEqual(row[3:], ("network-policy:none",))

    def test_what_needs_a_network_policy_refuses_a_hut_without_one(self):
        self._uninspected()
        host = self._host()
        for what, call in (
                ("log", lambda: views.log(
                    "agent", dirs=self.dirs, write=self.fail,
                    pause=self.fail)),
                ("log --refused", lambda: views.refused(
                    "agent", dirs=self.dirs)),
                ("explain", lambda: views.explain(
                    "agent", "example.com", dirs=self.dirs,
                    runner=host)),
                ("allow", lambda: policy_edit.allow(
                    "agent", "example.com", methods=[], paths=[],
                    dirs=self.dirs, runner=host, pause=self.fail)),
                ("network-policy", lambda: policy_edit.edit_policy(
                    "agent", dirs=self.dirs, environ=self.env,
                    isatty=False, runner=host, edit=self.fail))):
            with self.subTest(what), self.assertRaisesRegex(
                    huts.HutError,
                    "hut agent has no network policy: it was created with "
                    "--network-policy none"):
                call()
        self.assertEqual(host.calls, [])

    def test_credentials_pass_a_hut_with_no_network_policy_by(self):
        """It names none, and has no policy to read for them."""
        self._uninspected()
        (replaced, _), _ = self._add()
        self.assertEqual(replaced, [])
        self.assertEqual(credential_commands.credential_ls(dirs=self.dirs),
                         [("k", "K", "api.x", "-")])
        credential_commands.credential_rm("k", dirs=self.dirs)

    def test_a_hut_like_one_with_no_network_policy_has_none_unless_given(
            self):
        self._uninspected()

        def like(name, other, policy=None):
            made = lifecycle.create(
                name, policy, None, [], dirs=self.dirs, tool=("/py", "/cb"),
                python="/py", libexec="/lx", pythonpath=None, uid=1000,
                gid=1000, cwd=self.home, environ=self.env, like=other,
                runner=FakeHost(self.home))
            return (Settings.from_json(made.settings.read_text()).inspected,
                    made.policy.exists())

        self.assertEqual(like("twin", "agent"), (False, False))
        self.assertEqual(like("ward", "agent", str(self.policy)),
                         (True, True))
        self.assertEqual(like("open", "ward", huts.NO_POLICY),
                         (False, False))

    def test_none_is_the_word_and_a_file_so_named_is_a_policy(self):
        from moathut import cli
        with mock.patch.object(cli, "create") as create, \
                mock.patch("builtins.print"):
            cli.run_command(parse(["create", "x", "--network-policy",
                                   "none"]), tool=(), environ=self.env,
                            cwd=self.home, isatty=False)
        self.assertEqual(create.call_args.args[1], huts.NO_POLICY)
        named = self.policy.with_name("none")
        named.write_text(self.policy.read_text())
        hut, _ = self._create(policy=str(named))
        self.assertTrue(Settings.from_json(hut.settings.read_text())
                        .inspected)

    def _cp(self, sources, destination, *, host=None, tar=None, warn=None):
        tar = tar or FakeTar()
        transfer.cp(sources, destination, dirs=self.dirs,
                    runner=host or FakeHost(self.home), spawn=tar,
                    warn=warn or self.fail)
        return tar

    def _host_files(self):
        """notes, and a directory with a file and a link to it, on the
        host outside the user's home, which here is the hut's too."""
        root = self.home.parent / "host"
        (root / "dir").mkdir(parents=True)
        (root / "notes").write_text("mine\n")
        (root / "dir" / "file").write_text("deep\n")
        (root / "dir" / "link").symlink_to("file")
        return root

    def test_cp_copies_host_files_in_by_the_huts_own_tar_as_its_user(self):
        """Started as enter starts it; a link inside is sent as a link,
        and a fifo not at all."""
        self._create()
        src = self._host_files()
        os.mkfifo(src / "dir" / "pipe")
        host, warned = FakeHost(self.home), []
        tar = self._cp([str(src / "notes"), str(src / "dir")], "agent:",
                       host=host, warn=warned.append)
        self.assertIn(["systemctl", "--user", "start",
                       "moathut-agent.service"], host.calls)
        self.assertIn(["podman", "exec", "--user", "1000:1000", "agent",
                       "test", "-d", str(self.home)], host.calls)
        self.assertEqual(tar.calls, [[
            "podman", "exec", "-i", "--user", "1000:1000", "agent", "tar",
            "-x", "-f", "-", "-C", str(self.home)]])
        self.assertEqual((self.home / "notes").read_text(), "mine\n")
        self.assertEqual((self.home / "dir" / "file").read_text(), "deep\n")
        self.assertEqual(os.readlink(self.home / "dir" / "link"), "file")
        self.assertFalse((self.home / "dir" / "pipe").exists())
        self.assertEqual(warned, ["'dir/pipe' is not a file, a directory "
                                  "or a link; not sent"])

    def test_cp_names_one_source_anew_in_a_hut_where_no_directory_is(self):
        """And a source named through a link is what it points to."""
        self._create()
        src = self._host_files()
        (src / "named").symlink_to(src / "notes")
        tar = self._cp([str(src / "named")], "agent:~/kept")
        self.assertEqual(tar.calls[0][-1], str(self.home))
        self.assertEqual((self.home / "kept").read_text(), "mine\n")
        self.assertFalse((self.home / "kept").is_symlink())
        self._cp([str(src / "notes")], "agent:projects")
        self.assertTrue((self.home / "projects" / "notes").exists())

    def test_cp_copies_a_huts_files_out_as_what_its_links_point_to(self):
        self._create()
        made = self.home / "made"
        made.mkdir()
        (made / "file").write_text("hut's\n")
        (made / "link").symlink_to("file")
        out = self.home.parent / "out"
        out.mkdir()
        tar = self._cp(["agent:made"], str(out))
        self.assertEqual(tar.calls, [[
            "podman", "exec", "--user", "1000:1000", "agent", "tar", "-c",
            "-h", "-f", "-", "-C", str(self.home), "--", "made"]])
        self.assertEqual((out / "made" / "file").read_text(), "hut's\n")
        self.assertEqual((out / "made" / "link").read_text(), "hut's\n")
        self.assertFalse((out / "made" / "link").is_symlink())
        self.assertEqual([p.name for p in out.iterdir()], ["made"])
        self._cp(["agent:~/made/file"], str(out / "copy"))
        self.assertEqual((out / "copy").read_text(), "hut's\n")

    def test_what_a_hut_sends_reaches_nothing_but_what_was_asked_for(self):
        """Unpacked apart from what the destination holds, with no link
        taken, a link the archive plants and a file it then writes
        through it reach nothing outside."""
        self._create()
        out = self.home.parent / "out"
        (out / ".ssh").mkdir(parents=True)
        keys = out / ".ssh" / "authorized_keys"
        keys.write_text("mine\n")
        sent = _archive(("made", tarfile.DIRTYPE, None),
                        ("made/x", tarfile.SYMTYPE, "../.ssh/authorized_keys"),
                        ("made/x", tarfile.REGTYPE, b"theirs\n"))
        # The premise: unpacked where it lands, under tarfile's data
        # filter alone, the archive writes through its link.
        premise = self.home.parent / "premise"
        shutil.copytree(out, premise)
        with tarfile.open(fileobj=io.BytesIO(sent)) as archive:
            archive.extractall(premise, filter="data")
        self.assertEqual((premise / ".ssh" / "authorized_keys").read_text(),
                         "theirs\n")
        warned = []
        self._cp(["agent:made"], str(out), tar=FakeTar(sends=sent),
                 warn=warned.append)
        self.assertEqual(keys.read_text(), "mine\n")
        self.assertEqual((out / "made" / "x").read_text(), "theirs\n")
        self.assertFalse((out / "made" / "x").is_symlink())
        self.assertEqual(warned, ["hut agent sent 'made/x', a link; not "
                                  "taken"])

    def test_an_archive_that_holds_more_than_was_asked_for_is_not_taken(
            self):
        self._create()
        out = self.home.parent / "out"
        out.mkdir()
        made = ("made", tarfile.DIRTYPE, None)
        for sent, said in (
                (_archive(("other", tarfile.REGTYPE, b"x")),
                 "'other', which is not under 'made'"),
                (_archive(("/made", tarfile.REGTYPE, b"x")),
                 "not under 'made'"),
                (_archive(made, ("made/../loose", tarfile.REGTYPE, b"x")),
                 "not under 'made'"),
                (_archive(made, ("made/h", tarfile.LNKTYPE, "elsewhere")),
                 "a link to 'elsewhere', which is not under 'made'"),
                (_archive(("made", tarfile.FIFOTYPE, None)),
                 "it sent no 'made'"),
                (_archive(), "it sent no 'made'"),
                (b"\xff" * 1024, "")):
            with self.subTest(said):
                with self.assertRaisesRegex(
                        huts.HutError,
                        f"{self.home / 'made'} in hut agent is not copied: "
                        ".*" + re.escape(said)):
                    self._cp(["agent:made"], str(out),
                             tar=FakeTar(sends=sent), warn=lambda said: None)
                self.assertEqual(list(out.iterdir()), [])

    def test_cp_puts_what_a_hut_sends_in_place_of_nothing(self):
        self._create()
        out = self.home.parent / "out"
        (out / "made").mkdir(parents=True)
        tar = FakeTar()
        with self.assertRaisesRegex(huts.HutError,
                                    f"{out / 'made'} exists"):
            self._cp(["agent:made"], str(out), tar=tar)
        self.assertEqual(tar.calls, [])

    def test_cp_refuses_what_it_cannot_copy(self):
        self._create()
        src = self._host_files()
        notes = str(src / "notes")
        for sources, destination, said in (
                ([notes], str(src), "with the hut's side NAME:PATH"),
                (["agent:a"], "agent:b", "NAME:PATH"),
                (["agent:a", notes], str(src), "NAME:PATH"),
                (["agent:a", "other:b"], str(src), "NAME:PATH"),
                ([str(src / "absent")], "agent:", "absent: no such file"),
                (["/"], "agent:", "not /"),
                (["agent:/"], str(src), "not /"),
                ([notes, notes], "agent:", "two sources named notes"),
                ([notes, str(src / "dir")], "agent:absent",
                 f"hut agent has no directory {self.home / 'absent'}"),
                ([notes], "agent:absent/", "no directory"),
                (["agent:a", "agent:b"], str(src / "absent"),
                 "absent: no such directory"),
                (["agent:a"], str(src / "absent" / "b"),
                 "absent: no such directory"),
                (["nohut:a"], str(src), "no hut nohut")):
            tar = FakeTar()
            with self.subTest(sources=sources, destination=destination):
                with self.assertRaisesRegex(huts.HutError, said):
                    self._cp(sources, destination, tar=tar)
                self.assertEqual(tar.calls, [])

    def test_cp_says_why_the_huts_tar_failed(self):
        self._create()
        src = self._host_files()
        (self.home / "made").write_text("hut's\n")
        out = self.home.parent / "out"
        out.mkdir()
        for call, said in (
                (lambda: self._cp([str(src / "notes")], "agent:",
                                  tar=FakeTar(code=127)),
                 "hut agent's image has no tar, which cp runs in it"),
                (lambda: self._cp(["agent:made"], str(out),
                                  tar=FakeTar(code=2)),
                 f"hut agent's tar exited 2; what it sent is at "
                 f"{out / 'made'}"),
                (lambda: self._cp(["agent:absent"], str(out),
                                  tar=FakeTar(sends=_archive(), code=127)),
                 "it sent no 'absent'; hut agent's image has no tar")):
            with self.subTest(said), self.assertRaisesRegex(
                    huts.HutError, re.escape(said)):
                call()

    def test_cp_refuses_a_hut_without_its_rules_as_enter_does(self):
        """Either way: it starts the hut as enter does first."""
        self._create()
        out = self.home.parent / "out"
        out.mkdir()
        for sources, destination in (
                ([str(self._host_files() / "notes")], "agent:"),
                (["agent:made"], str(out))):
            tar = FakeTar()
            with self.subTest(destination), self.assertRaisesRegex(
                    huts.HutError, "no moatery rules"):
                self._cp(sources, destination,
                         host=FakeHost(self.home, rules=False), tar=tar)
            self.assertEqual(tar.calls, [])

    def test_cp_copies_into_a_hut_with_no_network_policy(self):
        self._uninspected()
        self._cp([str(self._host_files() / "notes")], "agent:",
                 host=FakeHost(self.home, rules=False, listeners=False,
                               listener_state="inactive"))
        self.assertTrue((self.home / "notes").exists())

    @unittest.skipUnless(shutil.which("tar"), "needs tar")
    def test_the_words_cp_gives_tar_are_a_real_tars(self):
        """In and out through the system's tar, run by the words cp gives
        podman exec, past podman's own."""
        self._create()
        src = self._host_files()

        def spawn(argv, **kwargs):
            # A guest kernel can stamp a file a little past its own clock,
            # and tar warns of a time stamp in the future; an hour back,
            # no clock is that far off.
            past = time.time() - 3600
            for root in (src, self.home):
                for path in (root, *root.rglob("*")):
                    os.utime(path, (past, past), follow_symlinks=False)
            return subprocess.Popen(argv[argv.index("tar"):], **kwargs)

        self._cp([str(src / "dir")], "agent:", tar=spawn)
        self.assertEqual(os.readlink(self.home / "dir" / "link"), "file")
        out = self.home.parent / "out"
        out.mkdir()
        self._cp(["agent:dir"], str(out), tar=spawn)
        self.assertEqual((out / "dir" / "link").read_text(), "deep\n")
        self.assertFalse((out / "dir" / "link").is_symlink())
        # A name tar would read as an option, but for the -- before it.
        (self.home / "-x").write_text("dashed\n")
        self._cp(["agent:-x"], str(out), tar=spawn)
        self.assertEqual((out / "-x").read_text(), "dashed\n")

    def test_cp_refuses_a_place_a_hut_can_write(self):
        """A writable mount, a hut's home on the host, or a path reached
        through either: the hut could swap a link in on the way. Its link
        in a shared project, named like an output directory, would
        otherwise send what cp writes into a directory of bash's own."""
        (self.home / "ro").mkdir()
        hut, _ = self._create(mounts=["projects/p", "ro:/srv/ro:ro"])
        shared = self.home / "projects" / "p"
        (shared / "f").write_text("shared\n")
        bashrc_d = self.home.parent / "bashrc.d"
        bashrc_d.mkdir()
        (shared / "out").symlink_to(bashrc_d)
        via = self.home.parent / "via"
        via.symlink_to(shared / "out")
        (self.home / "report.txt").write_text("hut's\n")
        for sources, destination in (
                (["agent:report.txt"], f"{shared / 'out'}/"),
                (["agent:report.txt"], str(shared)),
                (["agent:report.txt"], str(shared / "new")),
                (["agent:report.txt"], str(via)),
                (["agent:report.txt"], str(hut.home)),
                ([str(shared / "f")], "agent:"),
                ([str(self.home / "projects")], "agent:"),
                ([str(hut.home / ".bashrc")], "agent:")):
            tar = FakeTar()
            with self.subTest(sources=sources, destination=destination):
                with self.assertRaisesRegex(huts.HutError,
                                            "where a hut can write"):
                    self._cp(sources, destination, tar=tar)
                self.assertEqual(tar.calls, [])
        self.assertEqual(list(bashrc_d.iterdir()), [])
        self._cp(["agent:report.txt"], str(self.home / "ro"))
        self.assertEqual((self.home / "ro" / "report.txt").read_text(),
                         "hut's\n")

    def test_what_the_huts_tar_says_is_shown_with_nothing_a_terminal_acts_on(
            self):
        self._create()
        (self.home / "made").write_text("hut's\n")
        out = self.home.parent / "out"
        out.mkdir()
        says = b"tar: \x1b]52;c;ZXZpbA==\x07done\n\xe2\x80\xaeevil\n"
        for sources, destination in ((["agent:made"], str(out)),
                                     ([str(out / "made")], "agent:x")):
            warned = []
            self._cp(sources, destination, tar=FakeTar(says=says),
                     warn=warned.append)
            self.assertEqual(warned, [
                "hut agent's tar: tar: \\x1b]52;c;ZXZpbA==\\x07done",
                "hut agent's tar: \\u202eevil"])

    def test_the_command_line_hands_cp_its_sources_and_destination(self):
        from moathut import cli
        with mock.patch.object(cli, "cp") as cp:
            cli.run_command(parse(["cp", "a", "b", "agent:x"]), tool=(),
                            environ=self.env, cwd=self.home, isatty=False)
        self.assertEqual(cp.call_args.args, (["a", "b"], "agent:x"))
        with mock.patch("sys.stderr"), self.assertRaises(SystemExit):
            parse(["cp", "a"])


class TestRequestFilters(unittest.TestCase):
    """A hut's request-filter document: copied in, named to its inspector,
    checked as the inspector loads it, with no `run` a hut can write."""

    setUp = TestCommands.setUp
    _create = TestCommands._create
    _like = TestCommands._like
    _editor = TestCommands._editor
    _reloads = TestCommands._reloads
    _restarts = TestCommands._restarts
    _host = TestCommands._host
    _free = TestCommands._free

    def _program(self, path=None):
        path = path or self.home.parent / "filter"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\nexec cat\n")
        path.chmod(0o755)
        return path

    def _document(self, run=None, host="api.example.com", name="f.json"):
        path = self.home.parent / name
        path.write_text(json.dumps({"filters": [
            {"host": host, "run": str(run or self._program())}]}) + "\n")
        return path

    def _flag(self, hut):
        return _exec_words(hut.inspect_file.read_text(), "ExecStart")

    def _edit(self, edit, *, host=None, isatty=False, ask=None):
        return policy_edit.edit_request_filters(
            "agent", dirs=self.dirs, environ=self.env, isatty=isatty,
            runner=host or self._host(), edit=edit, ask=ask or self.fail,
            pause=self.fail)

    def test_create_copies_the_document_in_and_names_it_to_the_inspector(self):
        doc = self._document()
        hut, _ = self._create(request_filters=doc)
        self.assertEqual(hut.request_filters.read_text(), doc.read_text())
        self.assertEqual(hut.request_filters.stat().st_mode & 0o777, 0o600)
        self.assertTrue(
            Settings.from_json(hut.settings.read_text()).filtered)
        words = self._flag(hut)
        self.assertEqual(words[words.index("--request-filters") + 1],
                         str(hut.request_filters))
        plain, _ = self._create("plain")
        self.assertNotIn("--request-filters", self._flag(plain))
        self.assertFalse(plain.request_filters.exists())

    def test_explain_reads_the_huts_filters_and_its_running_inspector(self):
        """The filters are the hut's on disk, loaded beside its policy; a
        running inspector holding another digest is said, a stopped one
        not."""
        self.policy.write_text(_document("* pypi.org * allow",
                                         "* api.example.com * allow"))
        run = self._program()
        hut, _ = self._create(request_filters=self._document(run))
        stopped = self._host(listener_state="inactive")
        said = "\n".join(views.explain(
            "agent", "api.example.com", method="POST", dirs=self.dirs,
            runner=stopped))
        self.assertIn(f"filter      {run}, on each request with a body",
                      said)
        self.assertTrue(said.endswith(f"through {run}, which may refuse "
                                      "or rewrite it"))
        hut.status.write_text(json.dumps({
            INSPECT_DIGEST_KEY: inspect_policy_digest(
                hut.policy.read_text()),
            REQUEST_FILTERS_DIGEST_KEY: "older"}))
        self.assertNotIn("inspector", "\n".join(views.explain(
            "agent", "pypi.org", dirs=self.dirs, runner=stopped)))
        self.assertEqual(
            views.explain("agent", "pypi.org", dirs=self.dirs,
                          runner=self._host())[-1],
            "  inspector   holds other request filters than the hut's on "
            "disk, which this reads; it enforces these once it reloads")
        hut.status.write_text(json.dumps({
            INSPECT_DIGEST_KEY: inspect_policy_digest(
                hut.policy.read_text()),
            REQUEST_FILTERS_DIGEST_KEY: inspect_policy_digest(
                hut.request_filters.read_text())}))
        self.assertNotIn("inspector", "\n".join(views.explain(
            "agent", "pypi.org", dirs=self.dirs, runner=self._host())))

    def _json(self, words, **patches):
        """moathut WORDS, run through the command line with `patches` on
        it, its stdout parsed."""
        from moathut import cli
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out, \
                (mock.patch.multiple(cli, **patches) if patches
                 else contextlib.nullcontext()):
            cli.run_command(parse(words), tool=(), environ=self.env,
                            cwd=self.home, isatty=False)
        return json.loads(out.getvalue())

    def test_explain_json_has_every_published_path(self):
        """A program reads these, and a key renamed would read as absent;
        `report`'s text is left as it was."""
        from tests.test_interface import _assert_paths, status_paths
        run = self._program()
        hut, _ = self._create(request_filters=self._document(run))
        hut.policy.write_text(_document(
            "* *.example.com * allow",
            "POST api.example.com /v1/* allow credential=k",
            internal_expected=["api.example.com"]))
        hut.status.write_text(json.dumps({INSPECT_DIGEST_KEY: "older"}))
        words = ["explain", "agent", "api.example.com", "--method", "POST",
                 "--path", "/v1/x", "--override", "PUT"]
        with mock.patch.object(views, "unit_state", return_value="active"):
            doc = self._json(words + ["--json"])
            text = self._text(words)
        _assert_paths(self, doc, status_paths(
            "inspect_explain.document and moathut explain --json"))
        self.assertEqual(doc["inspector_differs"], ["policy"])
        self.assertEqual(doc["request"]["decision"] | {"reason": None}, {
            "action": "block", "status": 403, "reason": None,
            "rule": "POST api.example.com /v1/*",
            "rule_split": "* *.example.com *", "credential": None,
            "keyed": False})
        self.assertEqual(doc["credential"]["id"], "k")
        self.assertEqual(doc["filter"], {"run": str(run)})
        self.assertEqual(doc["tls"], {"connection": "terminated",
                                      "by": None})
        self.assertEqual(text, "\n".join(views.explain(
            "agent", "api.example.com", method="POST", path="/v1/x",
            overrides=["PUT"], dirs=self.dirs,
            runner=self._host())) + "\n")

    def _text(self, words):
        from moathut import cli
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            cli.run_command(parse(words), tool=(), environ=self.env,
                            cwd=self.home, isatty=False)
        return out.getvalue()

    def test_ls_and_log_json_have_every_published_path(self):
        from tests.test_interface import _assert_paths, status_paths
        hut, _ = self._create()
        host = self._host()
        _assert_paths(self, self._json(
            ["ls", "--json"],
            ls_document=partial(views.ls_document, runner=host)),
            status_paths("moathut ls --json"))
        hut.record.write_text("".join(json.dumps(d) + "\n" for d in (
            _line(host="evil.example", decision="blocked",
                  reason=DROP_BLOCKED),
            _line(host="pypi.org", method="GET", path="/x",
                  decision="blocked", reason=DROP_BLOCKED,
                  method_override=["PUT"]))))
        hut.policy.write_text(_document("GET pypi.org /x block"))
        hut.resolve_status.write_text(json.dumps(
            {"unlisted_names": {"evil.example": 1}}))
        doc = self._json(["log", "agent", "--refused", "--json"],
                         refused=partial(views.refused,
                                         runner=self._host(pod=True,
                                                           counted=(1, 3))))
        _assert_paths(self, doc, status_paths("moathut log --json"))
        self.assertEqual(doc["dropped"], {"quic": 1, "other": 2})
        self.assertIn({"count": 1, "host": "pypi.org",
                       "reason": DROP_BLOCKED, "method": "GET",
                       "path": "/x", "overrides": ["PUT"]},
                      doc["refused"])

        def stop(_seconds):
            raise KeyboardInterrupt
        from moathut import cli
        with mock.patch("sys.stdout", new_callable=io.StringIO) as out, \
                mock.patch.object(cli, "log",
                                  partial(views.log, pause=stop)):
            cli.run_command(parse(["log", "agent", "--json"]), tool=(),
                            environ=self.env, cwd=self.home, isatty=False)
        self.assertEqual([json.loads(line) for line in
                          out.getvalue().splitlines()],
                         [json.loads(line) for line in
                          hut.record.read_text().splitlines()])

    def test_a_relative_document_is_read_from_the_working_directory(self):
        self._document(name="home/rel.json")
        hut, _ = self._create(request_filters="rel.json")
        self.assertTrue(hut.request_filters.exists())
        with self.assertRaisesRegex(huts.HutError,
                                    "--request-filters nosuch.json"):
            self._create("other", request_filters="nosuch.json")

    def test_a_dry_run_lists_the_document_and_writes_nothing(self):
        doc = self._document()
        files = self._create(request_filters=doc, dry_run=True)[0]
        hut = Hut("agent", self.dirs)
        self.assertEqual(files[hut.request_filters], doc.read_text())
        self.assertIn("--request-filters", files[hut.inspect_file])
        self.assertFalse(hut.config.exists())

    def test_a_hut_like_another_has_its_filters_unless_given_its_own(self):
        self._create(request_filters=self._document())
        other = self._document(host="api.other.com", name="g.json")
        like = self._like("like", "agent")
        self.assertEqual(like.request_filters.read_text(),
                         Hut("agent", self.dirs).request_filters.read_text())
        self.assertIn("--request-filters", self._flag(like))
        own = self._like("own", "agent", request_filters=other)
        self.assertEqual(own.request_filters.read_text(), other.read_text())
        plain, _ = self._create("plain")
        self.assertFalse(self._like("bare", "plain").request_filters
                         .exists())

    def _refused(self, doc, words, **kwargs):
        with self.assertRaisesRegex(huts.HutError, words):
            self._create("refused", request_filters=doc, **kwargs)
        self.assertFalse(Hut("refused", self.dirs).config.exists())

    def test_a_run_a_hut_can_write_is_refused_directly_or_by_a_link(self):
        """A hut that could replace the program would choose what the
        inspector runs, as the inspector's uid, outside the moat."""
        shared = self.home / "projects" / "p"
        self._create(mounts=[str(shared)])
        in_mount = self._program(shared / "filter")
        self._refused(self._document(in_mount), "where a hut can write")
        link = self.home.parent / "link"
        link.symlink_to(shared)
        self._refused(self._document(link / "filter"),
                      f"reached through {shared}")
        home = Hut("agent", self.dirs).home
        self._refused(self._document(self._program(home / "f")),
                      "a filter's run, and what it runs, go where no hut")
        # Its own mount, which no hut has yet.
        mine = self.home / "mine"
        self._refused(self._document(self._program(mine / "f")),
                      f"reached through {mine}", mounts=[str(mine)])
        # A read-only mount is no hut's to write.
        hut, _ = self._create("ro", mounts=[f"{mine}:/m:ro"],
                              request_filters=self._document(mine / "f"))
        self.assertTrue(hut.request_filters.exists())

    def test_a_document_that_does_not_load_is_refused_before_a_hut_is(self):
        bad = self.home.parent / "bad.json"
        for text, words in (('{"filters": [], "x": 1}', "unknown key 'x'"),
                            ("{", "request filters: Expecting"),
                            (json.dumps({"filters": [{"host": "a.x",
                                                      "run": "rel"}]}),
                             "not an absolute path")):
            bad.write_text(text)
            with self.subTest(text):
                self._refused(bad, words)

    def test_filters_beside_no_network_policy_are_refused(self):
        with self.assertRaisesRegex(huts.HutError,
                                    "no inspector to run them"):
            self._create(policy=huts.NO_POLICY,
                         request_filters=self._document())
        self._create(request_filters=self._document())
        bare = lifecycle.create(
            "bare", huts.NO_POLICY, None, [], dirs=self.dirs,
            tool=("/py", "/cb"), python="/py", libexec="/lx",
            pythonpath=None, uid=1000, gid=1000, cwd=self.home,
            environ=self.env, like="agent", runner=FakeHost(self.home))
        self.assertFalse(bare.request_filters.exists())
        self.assertFalse(
            Settings.from_json(bare.settings.read_text()).filtered)
        with self.assertRaisesRegex(huts.HutError, "no network policy"):
            policy_edit.edit_request_filters(
                "bare", dirs=self.dirs, environ=self.env, isatty=False,
                runner=self._host(), edit=self.fail)

    def test_a_hut_json_without_the_setting_reads_as_unfiltered(self):
        hut, _ = self._create()
        doc = json.loads(hut.settings.read_text())
        del doc["filtered"]
        self.assertFalse(Settings.from_json(json.dumps(doc)).filtered)

    def test_an_edit_is_applied_by_a_reload(self):
        hut, _ = self._create(request_filters=self._document())
        text = json.dumps({"filters": [{"host": "*.example.com",
                                        "run": str(self._program())}]})
        host = self._host()
        self.assertEqual(self._edit(self._editor(text)[0], host=host),
                         Applied(True))
        self.assertEqual(hut.request_filters.read_text(), text)
        self.assertEqual(hut.request_filters.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self._reloads(host), [hut.inspect_service])
        self.assertEqual(self._restarts(host), [])
        self.assertEqual(
            json.loads(hut.status.read_text())[REQUEST_FILTERS_DIGEST_KEY],
            inspect_policy_digest(text))
        self.assertFalse(any(p.name.startswith(".")
                             for p in hut.config.iterdir()))
        self.assertIsNone(self._edit(self._editor(None)[0]))

    def test_an_inspector_that_does_not_take_the_reload_is_restarted(self):
        hut, _ = self._create(request_filters=self._document())
        host, waits = self._host(reloads=False), []
        text = '{"filters": []}'
        self.assertEqual(
            policy_edit.edit_request_filters(
                "agent", dirs=self.dirs, environ=self.env, isatty=False,
                runner=host, edit=self._editor(text)[0], ask=self.fail,
                pause=waits.append),
            Applied(True, "it did not take the reload"))
        self.assertEqual(sum(waits), policy_edit._RELOAD_WAIT)
        self.assertEqual(self._restarts(host), [[
            "systemctl", "--user", "try-restart", hut.inspect_service]])

    def test_new_filters_restart_the_inspector_with_the_flag(self):
        """An inspector started without the flag has no document to
        reload; the hut now has one, and its unit names it."""
        hut, _ = self._create()
        edit, runs = self._editor(json.dumps({"filters": [
            {"host": "api.example.com", "run": str(self._program())}]}))
        seen = []
        host = self._host()
        self.assertEqual(
            self._edit(lambda argv: (seen.append(Path(argv[-1])
                                                 .read_text()),
                                     edit(argv))[1], host=host),
            Applied(True, "it had no request filters"))
        self.assertEqual(seen, [policy_edit._NO_FILTERS])
        self.assertTrue(
            Settings.from_json(hut.settings.read_text()).filtered)
        self.assertIn("--request-filters", self._flag(hut))
        self.assertIn(["systemctl", "--user", "daemon-reload"], host.calls)
        self.assertEqual(self._reloads(host), [])
        self.assertEqual(self._restarts(host), [[
            "systemctl", "--user", "try-restart", hut.inspect_service]])

    def test_new_filters_on_a_stopped_hut_apply_from_its_next_start(self):
        hut, _ = self._create()
        host = self._host(listener_state="inactive")
        self.assertEqual(
            self._edit(self._editor('{"filters": []}')[0], host=host),
            Applied(False))
        self.assertIn("--request-filters", self._flag(hut))
        self.assertEqual(self._restarts(host), [])

    def test_an_edit_that_does_not_load_changes_nothing(self):
        hut, _ = self._create(request_filters=self._document())
        before = hut.request_filters.read_text()
        shared = Hut("agent", self.dirs).home
        for text, words in (
                ("{", "request filters: Expecting"),
                (json.dumps({"filters": [
                    {"host": "a.x", "run": str(self._program(shared / "f"))}
                ]}), "where a hut can write")):
            host = self._host()
            with self.subTest(text), \
                    self.assertRaisesRegex(huts.HutError, words):
                self._edit(self._editor(text)[0], host=host)
            self.assertEqual(hut.request_filters.read_text(), before)
            self.assertEqual(host.calls, [])
            self.assertFalse(any(p.name.startswith(".")
                                 for p in hut.config.iterdir()))

    def test_a_policy_edit_that_would_strand_a_filter_is_refused(self):
        """The inspector reloads the pair, and refuses a policy whose
        splice rule covers a filtered host; so does the command."""
        hut, _ = self._create(request_filters=self._document())
        before = hut.policy.read_text()
        host = self._host()
        with self.assertRaisesRegex(huts.HutError,
                                    "request filters would not load "
                                    "beside it: filter 'api.example.com' "
                                    "is covered by"):
            policy_edit.edit_policy(
                "agent", dirs=self.dirs, environ=self.env, isatty=False,
                runner=host, edit=self._editor(_document(
                    "* pypi.org * allow", "* *.example.com * splice"))[0],
                ask=self.fail, pause=self.fail)
        self.assertEqual(hut.policy.read_text(), before)
        self.assertEqual(host.calls, [])
        plain, _ = self._create("plain")
        self.assertEqual(
            policy_edit.edit_policy(
                "plain", dirs=self.dirs, environ=self.env, isatty=False,
                runner=self._host(), edit=self._editor(_document(
                    "* pypi.org * allow", "* *.example.com * splice"))[0],
                ask=self.fail, pause=self.fail),
            Applied(True))

    def test_a_draft_of_either_is_refused_over_the_other_changed_meanwhile(
            self):
        """The inspector reloads the pair, and a draft of one is checked
        beside the other as it was: the other changed while the editor
        was open might not load beside it."""
        hut, _ = self._create(request_filters=self._document())
        filters = json.dumps({"filters": [{"host": "*.example.com",
                                           "run": str(self._program())}]})

        def allowing(argv):
            policy_edit.allow("agent", "b.example", methods=[], paths=[],
                              dirs=self.dirs, runner=self._host(),
                              pause=self.fail)
            Path(argv[-1]).write_text(filters)
            return subprocess.CompletedProcess(argv, 0)
        with self.assertRaisesRegex(huts.HutError,
                                    "the policy changed while the draft"):
            self._edit(allowing)
        self.assertNotEqual(hut.request_filters.read_text(), filters)

        def filtering(argv):
            self._edit(self._editor(filters)[0])
            Path(argv[-1]).write_text(_document("* c.example * allow"))
            return subprocess.CompletedProcess(argv, 0)
        with self.assertRaisesRegex(huts.HutError,
                                    "the request filters changed while "
                                    "the draft"):
            policy_edit.edit_policy(
                "agent", dirs=self.dirs, environ=self.env, isatty=False,
                runner=self._host(), edit=filtering, ask=self.fail,
                pause=self.fail)
        self.assertNotIn("c.example", hut.policy.read_text())
        self.assertEqual(hut.request_filters.read_text(), filters)
        self.assertFalse(list(hut.config.glob(".*")))

    def test_an_edit_is_put_in_place_holding_the_hut_and_edited_without(
            self):
        hut, _ = self._create(request_filters=self._document())
        text = json.dumps({"filters": [{"host": "*.example.com",
                                        "run": str(self._program())}]})
        seen, host = [], self._host()

        def runner(argv, **kwargs):
            seen.append(("runner", self._free(hut)))
            return host(argv, **kwargs)
        edit = self._editor(text)[0]

        def editing(argv):
            seen.append(("editor", self._free(hut)))
            return edit(argv)
        self.assertEqual(self._edit(editing, host=runner),
                         Applied(True))
        self.assertEqual(sorted(set(seen)), [("editor", True),
                                             ("runner", False)])

    def test_the_command_line_hands_both_on(self):
        from moathut import cli
        args = parse(["create", "agent", "--network-policy", "p.json",
                      "--request-filters", "f.json"])
        with mock.patch.object(cli, "create") as create, \
                mock.patch("sys.stdout"):
            cli.run_command(args, tool=(), environ=self.env, cwd=self.home,
                            isatty=False)
        self.assertEqual(create.call_args.kwargs["request_filters"],
                         "f.json")
        out = io.StringIO()
        with mock.patch.object(cli, "edit_request_filters",
                               return_value=Applied(True)) as edit, \
                mock.patch("sys.stdout", out):
            cli.run_command(parse(["request-filters", "agent"]), tool=(),
                            environ=self.env, cwd=self.home, isatty=False)
        self.assertEqual(edit.call_args.args, ("agent",))
        self.assertEqual(out.getvalue(), "hut agent: request filters "
                                         "replaced; its inspector reloaded\n")



class TestDoctor(unittest.TestCase):
    """moathut doctor: a verdict for each part a hut needs working, read
    from where the units and the inspector write, and nothing changed."""

    setUp = TestCommands.setUp
    _create = TestCommands._create
    _uninspected = TestCommands._uninspected
    _host = TestCommands._host
    _json = TestRequestFilters._json

    NOW = 1_800_000_000

    def _up(self, name="agent", states=(), status=None, **kwargs):
        """A host where the hut NAME runs, its units' states as STATES
        overrides them, and its inspector's status file STATUS, or one
        that matches the hut on disk."""
        host = self._host(pod=True, **kwargs)
        hut = Hut(name, self.dirs)
        units = dict.fromkeys(
            (hut.service, hut.netns_service, hut.inspect_service,
             hut.resolve_service, hut.broker_service), "active")
        units.update(states)
        if hut.policy.exists():
            hut.status.write_text(json.dumps(
                self._status(hut) if status is None else status))

        def runner(argv, **kw):
            if argv[:3] == ["systemctl", "--user", "is-active"] and \
                    len(argv) == 4 and argv[3] in units:
                host.calls.append(argv)
                return subprocess.CompletedProcess(
                    argv, 0, units[argv[3]] + "\n", "")
            return host(argv, **kw)
        runner.calls = host.calls
        return runner

    def _status(self, hut, **over):
        policy = huts.filtered_policy(hut)
        return {INSPECT_DIGEST_KEY: policy.digest,
                REQUEST_FILTERS_DIGEST_KEY: policy.request_filters.digest,
                "drop_reasons": {}, "credential_unauthorized": 0,
                "per_credential": {},
                "mint": {"ca": {
                    "sha256": pem_fingerprint(ca_cert_path(hut.state)),
                    "not_after": self.NOW + 5 * 365 * 86400}}} | over

    def _rows(self, name=None, runner=None, enforcing=True):
        (huts_found, host) = doctor.doctor(
            name, dirs=self.dirs, runner=runner or self._host(),
            now=lambda: self.NOW, enforcing=lambda: enforcing)
        return huts_found, host

    def _one(self, runner, name="agent"):
        (found,), _ = self._rows(name, runner)
        self.assertEqual(found[0], name)
        return found[1]

    def _verdicts(self, rows):
        return {(r.check, r.subject): r.verdict for r in rows}

    def test_a_healthy_hut_is_ok_throughout(self):
        """Every row ok, read from the files the units and the mint
        write: the inspector's --status, and the CA its --state-dir
        holds, which the trust bundle begins with."""
        hut, _ = self._create()
        words = _exec_words(hut.inspect_file.read_text(), "ExecStart")
        self.assertEqual(words[words.index("--status") + 1],
                         str(hut.status))
        self.assertEqual(words[words.index("--state-dir") + 1],
                         str(hut.state))
        rows = self._one(self._up())
        self.assertEqual({r.verdict for r in rows}, {doctor.OK},
                         rows)
        self.assertEqual([r.check for r in rows], [
            "state", "namespace", "inspector", "responder", "protected",
            "policy", "request_filters", "ca", "ca_expiry"])
        self.assertFalse(doctor.failed(self._rows(runner=self._up())))

    def test_doctor_changes_nothing(self):
        """Read only: no start, stop, reload or write, and a hut with no
        level is not given one."""
        hut, _ = self._create()
        doc = json.loads(hut.settings.read_text())
        doc.pop("level", None)
        hut.settings.write_text(json.dumps(doc))
        runner = self._up()
        before = {p: p.read_bytes() for p in Path(self.tmp.name).rglob("*")
                  if p.is_file()}
        self._rows(runner=runner)
        self.assertEqual(
            {p: p.read_bytes() for p in Path(self.tmp.name).rglob("*")
             if p.is_file()}, before)
        self.assertEqual({tuple(c[:3]) for c in runner.calls
                          if c[0] == "systemctl"},
                         {("systemctl", "--user", "is-active")})

    def test_a_stopped_hut_is_one_row_and_a_failed_one_fails(self):
        """A hut whose state systemctl cannot give fails: without the
        user's manager, doctor read nothing, so it says nothing is
        well."""
        self._create()
        self.assertEqual(self._one(self._up(states={
            "moathut-agent.service": "inactive"})), [doctor.Row(
                "state", doctor.OK, "stopped")])
        (row,) = self._one(self._host())
        self.assertEqual(row.verdict, doctor.FAIL)
        self.assertIn("systemctl --user could not say", row.detail)
        (row,) = self._one(self._up(states={
            "moathut-agent.service": "failed"}))
        self.assertEqual(row.verdict, doctor.FAIL)
        self.assertIn("journalctl --user -u moathut-agent.service",
                      row.detail)

    def test_a_stopped_hut_whose_policy_does_not_load_fails(self):
        """Its next start would: said while it is stopped, not only once
        it runs."""
        hut, _ = self._create()
        runner = self._up(states={"moathut-agent.service": "inactive"})
        hut.policy.write_text('{"rules": ')
        stopped = self._one(runner)
        self.assertEqual([(r.check, r.verdict) for r in stopped],
                         [("state", doctor.OK), ("policy", doctor.FAIL)])
        self.assertIn("will not start; moathut network-policy agent",
                      stopped[1].detail)
        self.assertTrue(doctor.failed(self._rows(runner=runner)))

    def test_a_stopped_huts_broken_request_filters_fail_without_its_start(self):
        """Its start reads only the policy, so it starts; its inspector
        loads the filters too, and does not start without them."""
        hut, _ = self._create()
        runner = self._up(states={"moathut-agent.service": "inactive"})
        hut.request_filters.write_text("{")
        (_, row) = self._one(runner)
        self.assertEqual((row.check, row.verdict), ("policy", doctor.FAIL))
        self.assertTrue(row.detail.startswith("request filters: "), row.detail)
        self.assertIn("the hut starts without its inspector", row.detail)

    def test_a_companion_unit_down_fails_naming_it_and_its_symptom(self):
        hut, _ = self._create()
        for unit, check, said in (
                (hut.inspect_service, "inspector", "refused"),
                (hut.resolve_service, "responder", "do not resolve"),
                (hut.netns_service, "namespace", "no network namespace")):
            with self.subTest(unit):
                rows = self._one(self._up(states={unit: "failed"}))
                (row,) = [r for r in rows if r.check == check]
                self.assertEqual((row.verdict, row.subject),
                                 (doctor.FAIL, unit))
                self.assertIn(said, row.detail)
                self.assertIn(f"systemctl --user restart {unit}",
                              row.detail)
        rows = self._one(self._up(states={hut.inspect_service:
                                          "activating"}))
        self.assertEqual(self._verdicts(rows)[
            ("inspector", hut.inspect_service)], doctor.WARN)

    def test_the_broker_is_checked_where_a_rule_is_keyed(self):
        self._add_credential()
        hut, _ = self._create(policy=self._keyed())
        rows = self._one(self._up(states={hut.broker_service: "failed"}))
        self.assertEqual(self._verdicts(rows)[
            ("broker", hut.broker_service)], doctor.FAIL)
        self.assertEqual(self._verdicts(rows)[("credential", "k")],
                         doctor.OK)

    def _add_credential(self, id="k"):
        credential_commands.credential_add(
            id, "secret", hosts=["api.x"], env="K", auth_header=None,
            auth_format=None, dirs=self.dirs, runner=FakeHost(self.home))

    def _keyed(self):
        path = self.home / "keyed.json"
        path.write_text(_document("* api.x * allow credential=k"))
        return path

    def test_a_namespace_without_the_rules_fails(self):
        self._create()
        rows = self._one(self._up(rules=False))
        (row,) = [r for r in rows if r.check == "protected"]
        self.assertEqual(row.verdict, doctor.FAIL)
        self.assertIn("moathut stop agent, then moathut enter agent",
                      row.detail)

    def test_a_policy_on_disk_the_inspector_does_not_hold_fails(self):
        hut, _ = self._create()
        runner = self._up()
        hut.policy.write_text(_document("* example.com * allow"))
        rows = self._one(runner)
        (row,) = [r for r in rows if r.check == "policy"]
        self.assertEqual(row.verdict, doctor.FAIL)
        self.assertIn(f"systemctl --user reload {hut.inspect_service}",
                      row.detail)
        self.assertEqual(self._verdicts(rows)[("request_filters", None)],
                         doctor.OK)

    def test_a_policy_that_does_not_load_is_a_row_not_an_error(self):
        hut, _ = self._create()
        runner = self._up()
        hut.policy.write_text("{")
        rows = self._one(runner)
        (row,) = [r for r in rows if r.check == "policy"]
        self.assertEqual(row.verdict, doctor.FAIL)
        self.assertIn("policy:", row.detail)

    def test_an_unreadable_status_file_fails(self):
        hut, _ = self._create()
        runner = self._up()
        hut.status.write_text("not json")
        self.assertEqual(self._verdicts(self._one(runner))[
            ("status", None)], doctor.FAIL)

    def test_the_ca_rows(self):
        """The hut must trust the CA the inspector signs with; its expiry
        within a year warns, since only a new hut renews it, and once it
        has expired it fails."""
        hut, _ = self._create()
        ca = pem_fingerprint(ca_cert_path(hut.state))
        for mint, verdicts in (
                ({"ca": {"sha256": "AB:CD", "not_after": self.NOW}},
                 {"ca": doctor.FAIL}),
                ({"ca": {"sha256": ca,
                         "not_after": self.NOW + 300 * 86400}},
                 {"ca": doctor.OK, "ca_expiry": doctor.WARN}),
                ({"ca": {"sha256": ca, "not_after": self.NOW - 86400}},
                 {"ca": doctor.OK, "ca_expiry": doctor.FAIL}),
                ({"ca": {"sha256": None, "not_after": None}},
                 {"ca": doctor.WARN, "ca_expiry": doctor.WARN}),
                (None, {"ca": doctor.OK})):
            with self.subTest(mint):
                status = self._status(hut, mint=mint)
                if mint is None:
                    del status["mint"]
                rows = self._one(self._up(status=status))
                self.assertEqual(
                    {r.check: r.verdict for r in rows
                     if r.check.startswith("ca")}, verdicts)
        hut.bundle.write_text("SYSTEM CAS\n")
        rows = self._one(self._up())
        (row,) = [r for r in rows if r.check == "ca"]
        self.assertEqual(row.verdict, doctor.FAIL)
        self.assertIn("moathut rm agent, keeping its home", row.detail)

    def test_a_keyed_credential_missing_fails_and_refusals_warn(self):
        self._add_credential()
        hut, _ = self._create(policy=self._keyed())
        described(self.dirs, "k").rename(self.home / "k.json")
        rows = self._one(self._up())
        (row,) = [r for r in rows if r.check == "credential"]
        self.assertEqual((row.verdict, row.subject), (doctor.FAIL, "k"))
        self.assertIn("no credential k", row.detail)
        (self.home / "k.json").rename(described(self.dirs, "k"))
        rows = self._one(self._up(status=self._status(
            hut, credential_unauthorized=3,
            per_credential={"k": 9, "(other)": 1})))
        (row,) = [r for r in rows if r.check == "unauthorized"]
        self.assertEqual(row.verdict, doctor.WARN)
        self.assertIn("3 keyed requests", row.detail)
        self.assertIn("since the inspector started", row.detail)
        self.assertTrue(row.detail.endswith("the key of k"), row.detail)
        # per_credential counts all keyed requests, so of two it names
        # neither as the one refused.
        rows = self._one(self._up(status=self._status(
            hut, credential_unauthorized=1, per_credential={"k": 9, "j": 2})))
        (row,) = [r for r in rows if r.check == "unauthorized"]
        self.assertTrue(row.detail.endswith("the key of one of j, k"),
                        row.detail)

    def test_drop_reasons_with_a_cause_warn_and_the_rest_count(self):
        hut, _ = self._create()
        rows = self._one(self._up(status=self._status(hut, drop_reasons={
            DROP_READINGS_SPLIT: 2, DROP_MISDIRECTED: 1, DROP_BLOCKED: 5,
            DROP_FILTER_REFUSED: 1, DROP_SPLICED_SINCE: 0})))
        drops = [r for r in rows if r.check == "drops"]
        self.assertEqual([(r.verdict, r.subject) for r in drops], [
            (doctor.WARN, DROP_MISDIRECTED),
            (doctor.WARN, DROP_READINGS_SPLIT),
            (doctor.OK, None)])
        self.assertIn("moathut explain agent HOST --path PATH",
                      drops[1].detail)
        self.assertIn("1 refused since the inspector started",
                      drops[0].detail)
        self.assertIn("6 refused", drops[2].detail)
        self.assertIn("moathut log agent --refused", drops[2].detail)
        self.assertFalse(doctor.failed(self._rows(runner=self._up(
            status=self._status(hut, drop_reasons={DROP_MISDIRECTED: 1})))))

    def test_no_name_is_every_hut_in_ls_order_and_a_name_one(self):
        self._create("b")
        self._create("a")
        self._uninspected("c")
        found, host = self._rows(runner=self._host())
        self.assertEqual([n for n, _ in found], ["a", "b", "c"])
        self.assertEqual([n for n, _ in self._rows(
            "b", runner=self._host())[0]], ["b"])
        with self.assertRaisesRegex(huts.HutError, "no hut d"):
            self._rows("d")
        with self.assertRaisesRegex(huts.HutError, "a hut's name"):
            self._rows("../a")
        self.assertEqual(self._one(self._up("c"), "c")[1:], [doctor.Row(
            "inspected", doctor.OK,
            "not inspected: created with --network-policy none")])

    def test_selinux_not_enforcing_warns_once_and_fails_nothing(self):
        self._create("a")
        self._create("b")
        report = self._rows(runner=self._up("a", states={
            "moathut-b.service": "inactive"}), enforcing=False)
        self.assertEqual([(r.check, r.verdict) for r in report[1]],
                         [("selinux", doctor.WARN)])
        self.assertFalse(doctor.failed(report))
        self.assertTrue(all(r.check != "selinux"
                            for _, rows in report[0] for r in rows))

    def test_the_command_line_exits_1_on_a_failing_row(self):
        """Through cli, which dispatches the command to doctor: text by
        default, and a warning alone exits 0."""
        from moathut import cli
        self._create()
        for runner, code in ((self._up(), 0),
                             (self._up(rules=False), 1)):
            with self.subTest(code=code), \
                    mock.patch("sys.stdout", new_callable=io.StringIO) \
                    as out, mock.patch.object(
                        cli, "doctor", partial(doctor.doctor,
                                               runner=runner)):
                self.assertEqual(cli.run_command(
                    parse(["doctor"]), tool=(), environ=self.env,
                    cwd=self.home, isatty=False), code)
            self.assertTrue(out.getvalue().startswith("hut agent\n  OK"),
                            out.getvalue())

    def test_doctor_json_has_every_published_path(self):
        from tests.test_interface import _assert_paths, status_paths
        self._create()
        doc = self._json(["doctor", "--json"], doctor=partial(
            doctor.doctor, runner=self._up(rules=False)))
        _assert_paths(self, doc, status_paths("moathut doctor --json"))
        self.assertTrue(doc["failed"])
        self.assertIn({"check": "protected", "verdict": "fail",
                       "detail": doc["huts"][0]["rows"][4]["detail"],
                       "subject": None}, doc["huts"][0]["rows"])


if __name__ == "__main__":
    unittest.main()
