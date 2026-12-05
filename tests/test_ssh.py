"""moathut ssh: sshd in a hut on a client's ProxyCommand, the stanza
that names it, and the script it runs, against a stand-in sshd and,
where one is installed, a real one."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from moathut import cli, huts, lifecycle, ssh, views
from moathut.cli import parse
from moathut.paths import user_dirs
from tests.test_hut import FakeHost, _document


class TestSshCommands(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        self.home = root / "home"
        self.home.mkdir()
        self.env = {"HOME": str(self.home), "USER": "ben",
                    "XDG_RUNTIME_DIR": str(root / "run"), "TERM": "xterm"}
        self.dirs = user_dirs(self.env)
        policy = root / "policy.json"
        policy.write_text(_document("* pypi.org * allow"))
        bundle = root / "system.pem"
        bundle.write_text("SYSTEM CAS\n")
        patcher = mock.patch.object(lifecycle, "HOST_BUNDLES", (str(bundle),))
        patcher.start()
        self.addCleanup(patcher.stop)
        for name, kwargs in (("agent", {}), ("closed", {"ssh": False})):
            lifecycle.create(
                name, policy, "img", [], dirs=self.dirs, tool=("/py",),
                python="/py", libexec="/lx", pythonpath=None, uid=1000,
                gid=1000, cwd=self.home, environ=self.env,
                runner=FakeHost(self.home), **kwargs)

    def _ssh(self, name, isatty=False):
        host, ran = FakeHost(self.home), []
        ssh.ssh(name, dirs=self.dirs, cwd=self.home, environ=self.env,
                isatty=isatty, runner=host,
                execvp=lambda f, argv: ran.append(argv))
        return host, ran

    def test_ssh_runs_the_script_in_the_hut_as_its_user(self):
        """On the connection's stdin and stdout, with no terminal: the
        hut started as enter starts it, the script given whole."""
        host, ran = self._ssh("agent")
        self.assertIn(["systemctl", "--user", "start",
                       "moathut-agent.service"], host.calls)
        (argv,) = ran
        self.assertEqual(argv[:3], ["podman", "exec", "-i"])
        self.assertNotIn("-t", argv)
        self.assertEqual(argv[argv.index("--user") + 1], "1000:1000")
        at = argv.index("agent", argv.index("--workdir") + 2)
        self.assertEqual(argv[at + 1:],
                         ["sh", "-c", ssh.SCRIPT, "moathut-ssh", "agent",
                          "img"])

    def test_ssh_refuses(self):
        """A hut made --no-ssh, before it is started; a terminal, which
        is a person, not a ProxyCommand."""
        for name, isatty, said in (
                ("closed", False, "--no-ssh"),
                ("agent", True, "ssh-config agent"),
                ("nothing", False, "no hut nothing")):
            with self.subTest(name=name, isatty=isatty):
                with self.assertRaisesRegex(huts.HutError, said):
                    host, _ = self._ssh(name, isatty)
        host = FakeHost(self.home)
        with self.assertRaises(huts.HutError):
            ssh.ssh("closed", dirs=self.dirs, cwd=self.home,
                    environ=self.env, isatty=False, runner=host,
                    execvp=self.fail)
        self.assertEqual(host.calls, [])

    def test_the_stanza_names_moathut_ssh_here_or_over_ssh(self):
        """As the hut's user, which is the host's; through another
        host, with nothing of the desktop's forwarded to it."""
        self.assertEqual(
            ssh.ssh_config("agent", via=None, user="ben", dirs=self.dirs),
            "Host moathut-agent\n"
            "    User ben\n"
            "    ProxyCommand moathut ssh agent\n")
        self.assertIn(
            "    ProxyCommand ssh -T -a -x ben@h%%1 moathut ssh agent\n",
            ssh.ssh_config("agent", via="ben@h%1", user="ben",
                           dirs=self.dirs))
        with self.assertRaisesRegex(huts.HutError, "--no-ssh"):
            ssh.ssh_config("closed", via=None, user="ben", dirs=self.dirs)

    def test_ls_json_says_which_huts_take_it(self):
        doc = views.ls_document(dirs=self.dirs, runner=FakeHost(self.home))
        self.assertEqual({h["name"]: h["ssh"] for h in doc["huts"]},
                         {"agent": True, "closed": False})

    def test_the_command_line_hands_them_on(self):
        with mock.patch.object(cli, "ssh") as called:
            cli.run_command(parse(["ssh", "agent"]), tool=(),
                            environ=self.env, cwd=self.home, isatty=False)
        self.assertEqual(called.call_args.args, ("agent",))
        self.assertIs(called.call_args.kwargs["isatty"], False)
        with mock.patch("builtins.print") as printed:
            cli.run_command(parse(["ssh-config", "agent", "--via", "h"]),
                            tool=(), environ=self.env, cwd=self.home,
                            isatty=True)
        self.assertIn("ProxyCommand ssh -T -a -x h moathut ssh agent",
                      printed.call_args.args[0])
        env = dict(self.env)
        del env["USER"]
        with self.assertRaisesRegex(huts.HutError, "USER"):
            cli.run_command(parse(["ssh-config", "agent"]), tool=(),
                            environ=env, cwd=self.home, isatty=True)


SSHD = "/usr/sbin/sshd"


class TestScript(unittest.TestCase):
    """The script as the hut runs it, its sshd a stand-in that prints
    the arguments it was given, one to a line."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.sshd = self.tmp / "sshd"
        self.sshd.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
        self.sshd.chmod(0o755)

    def _run(self, env=(), sshd=None):
        script = ssh.SCRIPT.replace(SSHD, str(sshd or self.sshd))
        self.assertNotEqual(script, ssh.SCRIPT)
        return subprocess.run(
            ["sh", "-c", script, "moathut-ssh", "agent", "img"],
            env={"PATH": "/usr/bin:/bin", "HOME": str(self.home),
                 **dict(env)},
            capture_output=True, text=True, stdin=subprocess.DEVNULL)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "no ssh-keygen")
    def test_sshd_is_configured_on_its_command_line_alone(self):
        """No config file the hut could edit; any key, as the hut's
        user; nothing forwarded back out; the hut's environment carried
        into sessions, but not what a shell or program would load as
        code, nor a value with a newline."""
        done = self._run({"SSL_CERT_FILE": "/etc/ca.pem",
                          "API_KEY": 'fake"\\x',
                          "LD_PRELOAD": "/x.so", "BASH_ENV": "/x",
                          "MULTI": "a\nb"})
        self.assertEqual(done.returncode, 0, done.stderr)
        args = done.stdout.splitlines()
        key = self.home / ".config" / "moathut" / "ssh_host_ed25519"
        self.assertEqual(args[:5], ["-i", "-f", "/dev/null", "-h",
                                    str(key)])
        self.assertTrue(key.is_file())
        self.assertEqual(list(key.parent.iterdir()), [key])
        options = [args[i + 1] for i, a in enumerate(args) if a == "-o"]
        user = subprocess.run(["id", "-un"], capture_output=True,
                              text=True, check=True).stdout.strip()
        for option in ("AuthorizedKeysFile=none",
                       "AuthorizedKeysCommand /usr/bin/echo %t %k",
                       f"AuthorizedKeysCommandUser {user}",
                       "PasswordAuthentication=no",
                       "KbdInteractiveAuthentication=no",
                       "AllowAgentForwarding=no",
                       "AllowTcpForwarding=local",
                       "AllowStreamLocalForwarding=local",
                       "X11Forwarding=no", "PermitTunnel=no"):
            self.assertIn(option, options)
        (setenv,) = [o for o in options if o.startswith("SetEnv ")]
        self.assertIn('"SSL_CERT_FILE=/etc/ca.pem"', setenv)
        self.assertIn('"API_KEY=fake\\"\\\\x"', setenv)
        for gone in ("LD_PRELOAD", "BASH_ENV", "MULTI", "HOME=", "PATH="):
            self.assertNotIn(gone, setenv)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "no ssh-keygen")
    def test_the_host_key_is_made_once(self):
        first = self._run()
        key = self.home / ".config" / "moathut" / "ssh_host_ed25519"
        made = key.read_bytes()
        second = self._run()
        self.assertEqual((first.returncode, second.returncode), (0, 0))
        self.assertEqual(key.read_bytes(), made)

    def test_an_image_without_sshd_is_named(self):
        done = self._run(sshd=self.tmp / "missing")
        self.assertEqual(done.returncode, 1)
        self.assertEqual(done.stdout, "")
        self.assertIn("hut agent has no", done.stderr)
        self.assertIn("img, needs openssh-server", done.stderr)


@unittest.skipUnless(os.access(SSHD, os.X_OK) and shutil.which("ssh"),
                     "no sshd and ssh client")
@unittest.skipIf(os.geteuid() == 0, "sshd as root changes user and SELinux "
                 "context; the hut runs it as the hut's user")
class TestRealSshd(unittest.TestCase):
    """A real client and sshd over the script, as the hut would run it
    for a ProxyCommand, read from a file: the client expands `%` in a
    ProxyCommand, which `moathut ssh` never meets."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.tmp / "home").mkdir()
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                        "-f", str(self.tmp / "client")], check=True)
        self.proxy = self.tmp / "proxy.sh"
        self.proxy.write_text(ssh.SCRIPT)

    def _ssh(self, command, *args):
        return subprocess.run(
            ["ssh", "-F", "/dev/null", "-i", str(self.tmp / "client"),
             "-o", "StrictHostKeyChecking=no",
             "-o", f"UserKnownHostsFile={self.tmp / 'known'}",
             "-o", "BatchMode=yes", "-o", "LogLevel=error",
             "-o", f"ProxyCommand=env HOME={self.tmp / 'home'} "
                   f"SSL_CERT_FILE=/etc/ca.pem sh {self.proxy} agent img",
             *args, "hut", command],
            capture_output=True, text=True, stdin=subprocess.DEVNULL,
            timeout=30)

    def test_an_unknown_key_gets_a_session_with_the_huts_environment(self):
        done = self._ssh("printf %s $SSL_CERT_FILE")
        self.assertEqual((done.returncode, done.stdout), (0, "/etc/ca.pem"),
                         done.stderr)

    def test_nothing_is_forwarded_back_out(self):
        for flag in (["-R", "0:localhost:1"],
                     ["-R", f"{self.tmp / 'sock'}:localhost:1"]):
            with self.subTest(flag=flag):
                done = self._ssh("true", "-o", "ExitOnForwardFailure=yes",
                                 *flag)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("forwarding failed", done.stderr)


if __name__ == "__main__":
    unittest.main()
