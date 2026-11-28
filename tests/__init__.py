"""Test-package bootstrap: puts the code under test on sys.path.

Test modules are imported as ``tests.<name>``, so this runs before any of them
and is the one place that knows the checkout layout.

Shipped code is the ``moatery`` package. Installed, it is in
site-packages; from a checkout the checkout root goes on the path.
``tests/`` itself goes on the path too, so sibling helpers (e.g.
``covhelper``) import by bare name. The entrypoints under ``libexec/``
have no ``.py`` extension and so cannot be imported by name -- use
:func:`load_script`. Subprocess launches of those scripts need the same
path handed down in the child env -- use :func:`script_env`.
"""

import contextlib
import importlib.machinery
import importlib.util
import os
import sys
import warnings
from pathlib import Path

# Keep the suite safe however it is launched, `just test` or a bare
# `python3 -m unittest`. The justfile's test recipe passes -B AND exports
# PYTHONDONTWRITEBYTECODE, but only the export reaches the subprocesses, which
# is the half that matters: this suite mutation-tests moatery/ deliberately
# (perturb a file, run, restore it inside the same second), and a child that
# writes a .pyc during a perturbation window records the original mtime, which
# a later import then trusts and executes as stale bytecode -- a false failure
# that reads as a real one (a tar that exits 2 for no reason). -B alone cannot
# fix it: sys.dont_write_bytecode is per-interpreter and is not inherited. So
# this package pins both, for the parent (in case it was started without -B)
# and -- via os.environ -- for every child script_env() launches.
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = REPO_ROOT / "tests"

# str, not Path: it is spelled straight into os.path.join() and env["PYTHONPATH"].
PACKAGE_ROOT = str(REPO_ROOT)

for _dir in (PACKAGE_ROOT, str(TESTS_DIR)):
    if _dir not in sys.path:
        sys.path.insert(0, _dir)


def load_script(relpath, name=None):
    """Import an extension-less entrypoint, e.g. ``libexec/moat-broker``.

    The scripts guard execution behind ``if __name__ == "__main__"``, so importing
    one under any other name is side-effect free beyond its top-level imports.
    `name` defaults to the filename with dashes turned into underscores.
    """
    path = REPO_ROOT / relpath
    name = name or path.name.replace("-", "_")
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def script_env(**overrides):
    """A copy of os.environ with PYTHONPATH set, for running a script as a subprocess.

    Overrides are stringified, so callers can pass Paths and ints directly.

    NO_COLOR is forced on, and it is not cosmetic. Python 3.14's argparse
    colourises its own help, and it decides that from the ENVIRONMENT
    (FORCE_COLOR) as well as from isatty -- so a developer or runner with
    FORCE_COLOR set gets ANSI escapes on a captured pipe, where every earlier
    Python emitted plain text. A test that reads a line out of `--help` then
    sees a line beginning with an escape sequence rather than the verb, and
    fails somewhere unrelated to what it was checking. That is what happened to
    test_cli_docs's `egress` check the first time this suite ran in an
    environment with FORCE_COLOR=3.

    Set centrally rather than per test because the property wanted is not
    "this test does not want colour" but "our scripts' output is parsed by
    machine here", which is true of every caller. NO_COLOR wins over
    FORCE_COLOR in CPython's resolution, so this holds regardless of what the
    ambient environment asked for, and an override still wins over both for a
    test that genuinely wants to see colour.
    """
    env = os.environ.copy()
    # TESTS_DIR goes on too, so a child finds tests/sitecustomize.py and,
    # under `just coverage`, measures itself (COVERAGE_PROCESS_START is
    # already in this environment when it is set). PACKAGE_ROOT is what
    # the child needs to import moatery from a checkout, as before.
    env["PYTHONPATH"] = os.pathsep.join([PACKAGE_ROOT, str(TESTS_DIR)])
    env["NO_COLOR"] = "1"
    env.update({key: str(value) for key, value in overrides.items()})
    return env


def assert_bare_refusal(case, response, status, phrase, *,
                        to_head=False):
    """`response` is one refusal of ours that says nothing about us.

    Checked field by field against what an origin's own refusal looks like:
    the status line, a `Date`, no `Server`, and the reason phrase as the whole
    body. Anything more in the body is a sentence of ours reaching the guest.
    An answer to HEAD (`to_head`) has no body.
    """
    head, sep, body = response.partition(b"\r\n\r\n")
    case.assertTrue(sep, f"no complete head in {response!r}")
    lines = head.split(b"\r\n")
    case.assertEqual(lines[0], f"HTTP/1.1 {status} {phrase}".encode())
    names = {line.split(b":", 1)[0].strip().lower() for line in lines[1:]}
    case.assertIn(b"date", names)
    case.assertNotIn(b"server", names)
    case.assertEqual(body, b"" if to_head else f"{phrase}\n".encode())


@contextlib.contextmanager
def suppress_fork_warning():
    """Run a fork whose `os.fork()` multi-threaded warning is not ours.

    The suite runs every module in one interpreter, so by the time a
    module forks, daemon threads left by earlier modules are still alive
    and `os.fork()` warns. The forking module starts no thread of its
    own, and its child only does what the one test needs -- a pipe write,
    a mocked call -- then exits, so it cannot wait on a lock those
    threads hold. The warning is true of the interpreter and false of the
    program.
    """
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", category=DeprecationWarning,
                                message=r".*multi-threaded.*fork.*")
        yield


# Where resolve_publicly() puts each name but localhost, one address
# each: outside the ranges the inspector dials only when pinned (TEST-NET-3
# is not among them).
_PUBLIC = {}


def name_at(address):
    """The name resolve_publicly() gave `address`, or `address` itself."""
    return next((n for n, a in _PUBLIC.items() if a == address), address)


def resolve_publicly():
    """For a module's setUpModule: every name the inspector dials resolves
    to an address in TEST-NET-3 of its own (name_at), localhost to
    127.0.0.1 and an address to itself, with no lookup made, and loopback
    is dialled unpinned, since the stand-in origins listen there.
    tests/test_upstream_internal.py tests the check itself."""
    import ipaddress
    import unittest
    import unittest.mock
    from moatery import egress_upstream

    def addresses(host, port=None):
        if host == "localhost":
            host = "127.0.0.1"
        try:
            return [ipaddress.ip_address(host)]
        except ValueError:
            return [ipaddress.ip_address(_PUBLIC.setdefault(
                host, f"203.0.113.{len(_PUBLIC) % 254 + 1}"))]

    loopback = ipaddress.ip_network("127.0.0.0/8")
    for patcher in (
            unittest.mock.patch.object(
                egress_upstream, "_addresses", side_effect=addresses),
            unittest.mock.patch.object(
                egress_upstream, "INTERNAL_NETWORKS",
                tuple(n for n in egress_upstream.INTERNAL_NETWORKS
                      if n != loopback))):
        patcher.start()
        unittest.addModuleCleanup(patcher.stop)
