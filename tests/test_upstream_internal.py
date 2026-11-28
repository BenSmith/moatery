"""The inspector dials a name in private space only at an address the
policy's `internal_expected` pinned it to at load, and dials the address it
checked, so no answer can change between the check and the dial."""

import contextlib
import io
import ipaddress
import json
import shutil
import socket
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from moatery import egress_upstream
from moatery.egress_record import DROP_INTERNAL, DROP_UNREACHABLE
from moatery.egress_upstream import (
    InternalDestination, Upstream, internal, pin_internal,
)
from moatery.inspect_http import serve_cleartext
from moatery.inspect_listener import Listener
from moatery.inspect_policy import load_policy, policy_from_document
from moatery.inspect_tls import serve_tls
from tests.policy_document import policy as make_policy, policy_document
from tests.test_inspect_listener import _hello_bytes, _mod, _where


class _Resolver:
    """Names to addresses, which a test changes between loads and dials."""

    def __init__(self, **names):
        self.names = {k.replace("_", "."): v for k, v in names.items()}

    def __call__(self, host, port=None):
        try:
            return [ipaddress.ip_address(host)]
        except ValueError:
            pass
        if host not in self.names:
            raise socket.gaierror(socket.EAI_NONAME, "Name not known")
        return [ipaddress.ip_address(a) for a in self.names[host]]


class _Case(unittest.TestCase):

    def resolving(self, **names):
        resolver = _Resolver(**names)
        patcher = unittest.mock.patch.object(
            egress_upstream, "_addresses", side_effect=resolver)
        patcher.start()
        self.addCleanup(patcher.stop)
        return resolver

    def dialling(self):
        """Every connect recorded and answered by a socketpair whose far end
        holds a 200; returns the list of (address, port) dialled."""
        dialled = []

        def dial(addr, timeout=None):
            near, far = socket.socketpair()
            self.addCleanup(near.close)
            self.addCleanup(far.close)
            far.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            dialled.append(addr)
            return near

        patcher = unittest.mock.patch.object(
            socket, "create_connection", side_effect=dial)
        patcher.start()
        self.addCleanup(patcher.stop)
        return dialled


class TestTheRanges(unittest.TestCase):

    def test_every_internal_range_is_refused(self):
        for address in ("0.1.2.3", "10.1.2.3", "100.64.0.1", "127.0.0.1",
                        "169.254.1.2", "172.16.5.5", "192.0.2.1",
                        "192.168.0.1", "255.255.255.255", "::", "::1",
                        "fd00::1", "fe80::1", "::ffff:10.0.0.1",
                        "64:ff9b::a00:1", "64:ff9b:1::1", "2002:a00:1::1"):
            with self.subTest(address=address):
                self.assertTrue(internal(address))

    def test_public_space_and_the_responders_answer_are_not(self):
        """198.18.0.1 is the responder's answer, which the inspector never
        dials: it dials the name, resolved on its own side."""
        for address in ("93.184.216.34", "203.0.113.10", "198.18.0.1",
                        "100.128.0.1", "2606:4700::1"):
            with self.subTest(address=address):
                self.assertFalse(internal(address))


class TestConnect(_Case):

    def test_an_unpinned_name_in_private_space_is_never_dialled(self):
        self.resolving(nas_example=["192.168.0.5"])
        dialled = self.dialling()
        with self.assertRaises(InternalDestination) as caught:
            Upstream().connect("nas.example", 443)
        self.assertEqual(dialled, [])
        self.assertIn("192.168.0.5", str(caught.exception))

    def test_a_pinned_address_is_dialled_and_it_is_the_address(self):
        """The socket is connected to the address checked, not the name,
        which create_connection would resolve again."""
        self.resolving(nas_example=["192.168.0.5"])
        dialled = self.dialling()
        Upstream(pinned=lambda h: ("192.168.0.5",)).connect(
            "nas.example", 443)
        self.assertEqual(dialled, [("192.168.0.5", 443)])

    def test_a_pinned_name_moved_elsewhere_in_private_space_is_refused(self):
        self.resolving(nas_example=["127.0.0.1"])
        dialled = self.dialling()
        with self.assertRaises(InternalDestination):
            Upstream(pinned=lambda h: ("192.168.0.5",)).connect(
                "nas.example", 443)
        self.assertEqual(dialled, [])

    def test_a_name_with_a_public_address_too_is_dialled_only_there(self):
        self.resolving(mixed_example=["10.0.0.1", "93.184.216.34"])
        dialled = self.dialling()
        Upstream().connect("mixed.example", 80)
        self.assertEqual(dialled, [("93.184.216.34", 80)])

    def test_a_refused_connect_is_raised_as_it_was(self):
        """Not InternalDestination: the address passed, and the host is
        down."""
        self.resolving(down_example=["93.184.216.34"])
        with unittest.mock.patch.object(
                socket, "create_connection",
                side_effect=ConnectionRefusedError("refused")):
            with self.assertRaises(ConnectionRefusedError):
                Upstream().connect("down.example", 443)


class TestPinning(_Case):

    def _policy(self, *names):
        return make_policy("* * * allow",
                           internal_expected=list(names))

    def test_each_name_is_pinned_to_its_internal_addresses_and_logged(self):
        self.resolving(nas_example=["10.0.0.5", "93.184.216.34"],
                       git_example=["192.168.0.9"])
        lines = []
        policy = pin_internal(self._policy("nas.example", "git.example"),
                              lines.append)
        self.assertEqual(policy.pinned("nas.example"), ("10.0.0.5",))
        self.assertEqual(policy.pinned("git.example"), ("192.168.0.9",))
        self.assertEqual(policy.pinned("other.example"), ())
        self.assertIn("internal_expected nas.example pinned to 10.0.0.5",
                      lines)

    def test_a_name_resolving_to_nothing_internal_is_pinned_to_nothing(self):
        self.resolving(public_example=["93.184.216.34"])
        lines = []
        policy = pin_internal(
            self._policy("public.example", "gone.example"), lines.append)
        self.assertEqual(policy.pinned("public.example"), ())
        self.assertEqual(policy.pinned("gone.example"), ())
        self.assertEqual(len([ln for ln in lines if "WARNING" in ln]), 2)

    def test_a_pattern_is_refused_at_load(self):
        """A pattern names no host to resolve, so there is nothing to pin
        it to."""
        with self.assertRaisesRegex(ValueError, "a pattern"):
            policy_from_document(policy_document(
                "* * * allow",
                internal_expected=["*.example"]))


class TestThePlanes(_Case):
    """Each dial the inspector makes goes through the check."""

    def _listener(self, policy):
        out = io.StringIO()
        return Listener([], out, policy=policy), out

    def _exchange(self, serve, listener, payload, plane):
        guest, ours = socket.socketpair()
        self.addCleanup(guest.close)
        self.addCleanup(ours.close)
        guest.sendall(payload)
        guest.shutdown(socket.SHUT_WR)
        ours.settimeout(2.0)
        serve(listener.inspection, ours, _where(plane))
        guest.settimeout(2.0)
        try:
            return guest.recv(65536)
        except OSError:
            return b""

    def test_an_address_in_host_on_port_80_under_an_open_default(self):
        """The case the check is for: nothing names 127.0.0.1, and an open
        default would otherwise send the request to the host's loopback."""
        self.resolving()
        dialled = self.dialling()
        listener, out = self._listener(make_policy(
            default="allow"))
        answer = self._exchange(
            serve_cleartext, listener,
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "cleartext")
        self.assertEqual(dialled, [])
        self.assertTrue(answer.startswith(b"HTTP/1.1 502"), answer)
        self.assertIn(DROP_INTERNAL, out.getvalue())

    def test_a_pinned_name_on_port_80_is_dialled_at_its_pin(self):
        self.resolving(nas_example=["192.168.0.5"])
        dialled = self.dialling()
        policy = pin_internal(make_policy(
            default="allow",
            internal_expected=["nas.example"]), lambda line: None)
        listener, out = self._listener(policy)
        self._exchange(
            serve_cleartext, listener,
            b"GET / HTTP/1.1\r\nHost: nas.example\r\n\r\n", "cleartext")
        self.assertEqual(dialled, [("192.168.0.5", 80)])
        self.assertNotIn(DROP_INTERNAL, out.getvalue())

    def test_a_spliced_name_in_private_space_is_not_dialled(self):
        self.resolving(example_com=["10.1.1.1"])
        dialled = self.dialling()
        listener, out = self._listener(make_policy(
            "* example.com * splice", tls="splice"))
        self._exchange(serve_tls, listener, _hello_bytes(), "tls")
        self.assertEqual(dialled, [])
        self.assertIn(DROP_INTERNAL, out.getvalue())

    def test_a_terminated_name_in_private_space_is_not_dialled(self):
        self.resolving(example_com=["10.1.1.1"])
        dialled = self.dialling()
        listener, _ = self._listener(make_policy(
            "* example.com * allow", tls="inspect"))
        with self.assertRaises(InternalDestination):
            listener.inspection.upstream.dial_tls("example.com")
        self.assertEqual(dialled, [])

    def test_a_public_name_is_unreachable_not_internal(self):
        self.resolving(down_example=["93.184.216.34"])
        listener, out = self._listener(make_policy(
            default="allow"))
        with unittest.mock.patch.object(
                socket, "create_connection",
                side_effect=ConnectionRefusedError("refused")):
            self._exchange(
                serve_cleartext, listener,
                b"GET / HTTP/1.1\r\nHost: down.example\r\n\r\n",
                "cleartext")
        self.assertIn(DROP_UNREACHABLE, out.getvalue())
        self.assertNotIn(DROP_INTERNAL, out.getvalue())


class TestLoadAndReloadPin(_Case):
    """What starts the pinning: the entrypoint's load and every reload."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        self.dir = Path(d)
        self.path = self.dir / "policy.json"
        self.path.write_text(json.dumps(policy_document(
            "* nas.example * splice", tls="splice",
            internal_expected=["nas.example"])))

    def test_the_entrypoint_pins_before_the_listener_is_built(self):
        self.resolving(nas_example=["10.0.0.5"])
        mod = _mod()
        seen = []

        class Built(Exception):
            pass

        def capture(*args, policy, **kwargs):
            seen.append(policy)
            raise Built

        patch = unittest.mock.patch.object
        with patch(mod, "inherited_listening_sockets", return_value=[]), \
                patch(mod, "Listener", side_effect=capture), \
                contextlib.redirect_stdout(io.StringIO()) as out, \
                self.assertRaises(Built):
            mod.main(["x", "--name", "wl", "--policy", str(self.path),
                      "--state-dir", str(self.dir),
                      "--status", str(self.dir / "status.json"),
                      "--record", str(self.dir / "requests.log")])
        self.assertEqual(seen[0].pinned("nas.example"), ("10.0.0.5",))
        self.assertIn("nas.example pinned to 10.0.0.5", out.getvalue())

    def test_a_reload_pins_again(self):
        """A host whose address changed is reached again after a reload,
        and the status file names the pins enforced."""
        resolver = self.resolving(nas_example=["10.0.0.5"])
        out = io.StringIO()
        status = self.dir / "status.json"
        pinned = pin_internal(load_policy(self.path), lambda line: None)
        listener = Listener([], out, policy=pinned, status_path=str(status),
                            policy_path=str(self.path))
        resolver.names["nas.example"] = ["10.0.0.6"]
        listener.reload_policy()
        self.assertEqual(listener.inspection.policy.pinned("nas.example"),
                         ("10.0.0.6",))
        self.assertEqual(
            json.loads(status.read_text())["lists"]["internal_addresses"],
            {"nas.example": ["10.0.0.6"]})


if __name__ == "__main__":
    unittest.main()
