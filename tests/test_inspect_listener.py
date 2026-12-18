"""moat-inspect: the socket-activated listener.

The listener's shape, which everything else rides on: that the plane comes
from getsockname() and not the fd name, that the socket is never opened by
the process itself, that the connection ceiling rejects rather than
queues, that the policy document round-trips through the reader, and the
TLS and cleartext planes' decisions.
"""

import argparse
import contextlib
import io
import json
import os
import shutil
import resource
import select
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

from tests import (
    assert_bare_refusal, load_script, name_at, resolve_publicly,
)
from moatery.inspect_document import (
    INSPECT_DIGEST_KEY,
    TLS_DEFAULT,
    inspect_policy_digest,
    hostname_match,
    normalize_hostname,
    DROP_BLOCKED,
    DROP_READINGS_SPLIT,
    RequestFilter,
    RequestFilters,
    Rule,
    path_readings,
)
from moatery.egress_plane import CLEARTEXT, TLS, plane_for_port
from moatery.http_request import parse_request
from tests.policy_document import policy as make_policy, policy_document
from moatery.inspect_policy import Policy, load_policy
from moatery.request_filter import load_request_filters
from moatery.sd_listen import NotSocketActivated
from moatery.tls_hello import (
    ALPN_KEPT, HelloUnreadable, TLS_EXT_ECH, read_client_hello,
)
from moatery.http_target import (
    host_from_authority, normalise_path, normalise_target)
from moatery.http_framing import (
    DRAIN_MAX, MAX_TRAILER_LINES, RELAY_CHUNK, BodyTooLarge, BudgetSpent,
    Framing, RequestUnreadable, _Stream, copy_body, copy_chunked, read_body,
)
from moatery import egress_mint
from moatery import egress_record
from moatery import egress_relay
from moatery import egress_upstream
from moatery import inspect_http
from moatery import inspect_listener
from moatery import inspect_tls
from moatery import peer_identity
from moatery.inspect_tls import serve_tls, serve_terminated
from moatery.inspect_http import INTERIM_MAX, serve_cleartext
from moatery.inspect_listener import Ceiling, Listener, build_minter
from moatery.inspect_scope import Inspection
from moatery import sd_listen
from moatery.egress_upstream import (
    BROKER_UPSTREAM_KEY, UPSTREAM_ALPN, UPSTREAMS_MAX,
)
from moatery.egress_record import (
    DROP_CEILING,
    DROP_CLIENT_CERT,
    DROP_CLOSED_AT_RELOAD,
    DROP_CALLER_CLOSED,
    DROP_CALLER_UNRESOLVED,
    DROP_ECH_SPLICED,
    DROP_NO_SOCKET_TABLE,
    DROP_FOREIGN_CALLER,
    DROP_MISDIRECTED,
    DROP_MISDIRECTED_LISTED,
    DROP_NOT_HTTP,
    DROP_REASONS,
    DROP_UNCLASSIFIED,
    DROP_UNVERIFIED,
    LOG_ID_FIELD,
    NOTE_ECH,
    NOTE_KINDS,
    PER_HOST_REASONS,
    Where,
    format_endpoint,
)


def setUpModule():
    resolve_publicly()

ROOT = Path(__file__).resolve().parent.parent
LISTENER_FILE = ROOT / "libexec" / "moat-inspect"
LISTENER_LIB = ROOT / "moatery" / "inspect_listener.py"
TLS_LIB = ROOT / "moatery" / "inspect_tls.py"
HTTP_LIB = ROOT / "moatery" / "inspect_http.py"


_MOD = None


def _mod():
    """The listener module, loaded once.

    `load_script` re-execs the file on every call, which would make each call
    return a fresh module with a fresh `NotSocketActivated` class — so the
    exception one call raises is not the class another call's assertRaises
    checks for. Caching keeps the class identity stable across the test."""
    global _MOD
    if _MOD is None:
        _MOD = load_script("libexec/moat-inspect")
    return _MOD


def _where(plane="tls", cid="0" * 12):
    """A connection key of the shape _serve builds.

    A plain string will not do since T1c: `where` is a _Where, and the request
    loops ask it for each request's ordinal. Tests that enter at serve_tls or
    serve_cleartext skip _serve, so they build one here.
    """
    return Where(f"{LOG_ID_FIELD}={cid} plane={plane}",
                         cid=cid, plane=plane)


# The real class, kept before any test patches it: inspect_listener's
# `threading` is this module's, so the patch replaces it everywhere.
_REAL_THREAD = threading.Thread


class _InlineThread:
    """threading.Thread whose start() runs the target in the caller. The
    listener looks its caller up in the connection's thread; these tests
    read the log straight after _handle, so they run that thread inline."""

    def __init__(self, target, args=(), daemon=None):
        self._target = target
        self._args = args

    def start(self):
        self._target(*self._args)


def _inline_threads(case):
    patcher = unittest.mock.patch.object(
        inspect_listener.threading, "Thread", _InlineThread)
    patcher.start()
    case.addCleanup(patcher.stop)


def _named_callers(case):
    """The caller lookup names this process's uid: a mock connection has
    no row in any table, and a caller no read names is refused."""
    patcher = unittest.mock.patch.object(
        inspect_listener, "peer_caller",
        return_value=(os.getuid(), False))
    patcher.start()
    case.addCleanup(patcher.stop)


def _mock_conn():
    """A stand-in for an accepted socket: records settimeout and close.

    Its recv answers b"" -- a peer that closed without sending anything. The
    planes both read now, so a mock that answered a MagicMock to recv would
    raise inside the daemon thread _handle spawns, where nothing would fail a
    test and everything would print a traceback.
    """
    m = unittest.mock.MagicMock()
    m.recv.return_value = b""
    # Answer getsockname/getsockopt the way a real accepted socket does. A
    # MagicMock returns a MagicMock for both, which is not a bytes-like object
    # and not an address -- the peer-identity lookup reads them, and a mock
    # that lied about their TYPE made every _handle test raise where the
    # product cannot.
    m.getsockname.return_value = ("198.18.0.1", 8080)
    # OSError is what a socket with no conntrack entry gives, i.e. nothing
    # translated this connection -- the ordinary local case.
    m.getsockopt.side_effect = OSError
    return m


def _listener_with(local):
    """A stand-in for an inherited listener whose getsockname() answers `local`."""
    m = unittest.mock.Mock()
    m.getsockname.return_value = local
    return m


def _serve_line(test, local, peer=("192.0.2.1", 1024)):
    """One connection's log line, driven synchronously through _serve.

    _handle spawns a daemon thread for an admitted connection, which would make
    an assertion on the buffer a race; _serve is what that thread calls, so
    driving it directly is the same line, deterministically.

    Both planes read bytes now, so the connection is a real socketpair carrying
    one request the empty policy refuses -- the refusal is what produces the
    line whose plane, local and peer are under test.
    """
    out = io.StringIO()
    listener = Listener([_listener_with(local)], out)
    ours, guest = socket.socketpair()
    test.addCleanup(ours.close)
    test.addCleanup(guest.close)
    ours.settimeout(2.0)
    guest.sendall(b"GET / HTTP/1.1\r\nHost: nobody.example\r\n\r\n")
    guest.shutdown(socket.SHUT_WR)
    plane = plane_for_port(local[1])
    where = Where(f"id={'0' * 12} plane={plane.label} "
                  f"local={format_endpoint(local)} "
                  f"peer={format_endpoint(peer)}",
                  cid="0" * 12, plane=plane.label)
    listener._serve(ours, where, plane)
    return out.getvalue()


# Policy fields that are deliberately NOT keys of the policy document. See
# test_every_key_the_helper_writes_is_a_key_the_listener_reads. The request
# filters are a document of their own.
NON_DOCUMENT_FIELDS = {"digest", "request_filters", "credentials",
                       "internal_addresses"}


def _spliced(hosts):
    """A whole-workload splice policy: each host a splice rule, every other
    name blocked."""
    return make_policy(*(f"* {h} * splice" for h in hosts), tls="splice")


def _allowed(hosts, *rules, tls="inspect", **kwargs):
    """A terminating policy: each host allowed whole, beside `rules`, every
    other name blocked."""
    return make_policy(*(f"* {h} * allow" for h in hosts), *rules, tls=tls,
                       **kwargs)

class TestPlaneDetection(unittest.TestCase):
    """The plane is the accepting port, from getsockname() on the inherited fd.

    The fd name cannot tell the planes apart under Accept=no, so the port is
    the only honest source; a port that is neither of ours names no plane.
    """

    def test_the_cleartext_port_is_the_cleartext_plane(self):
        self.assertIs(plane_for_port(CLEARTEXT.inspect_port), CLEARTEXT)

    def test_the_tls_port_is_the_tls_plane(self):
        self.assertIs(plane_for_port(TLS.inspect_port), TLS)

    def test_a_third_port_is_neither(self):
        """A port that is not one of the two the socket unit binds names no
        plane: naming it one would be a guess, and a guess here is a
        misdirected policy decision in a later rung."""
        self.assertIsNone(plane_for_port(9999))

    def test_a_connection_on_a_third_port_is_refused_unserved(self):
        """Not a listener of ours, so nothing is read from it and no record
        names it: closed, and the line says why."""
        conn = _mock_conn()
        out = io.StringIO()
        listener = Listener([_listener_with(("198.18.0.1", 9999))], out)
        listener._handle(conn, ("192.0.2.1", 1024),
                         _listener_with(("198.18.0.1", 9999)))
        self.assertIn("rejected", out.getvalue())
        self.assertIn('reason="not an inspect port"', out.getvalue())
        self.assertIn("local=198.18.0.1:9999", out.getvalue())
        conn.close.assert_called_once()
        conn.recv.assert_not_called()

    def test_the_plane_in_the_logged_line_comes_from_getsockname(self):
        """Driven on the cleartext plane over a real connection.

        Both planes read bytes off the socket now, so the line comes from a
        request the policy refuses rather than from the bare accept. The
        property under test is unchanged -- the plane in the line is the
        accepting port, not the fd name.
        """
        local = ("198.18.0.1", CLEARTEXT.inspect_port)
        log = _serve_line(self, local)
        self.assertIn(_where("cleartext"), log)
        self.assertIn(f"local=198.18.0.1:{CLEARTEXT.inspect_port}", log)
        self.assertIn("peer=192.0.2.1:1024", log)


class TestExplicitTimeout(unittest.TestCase):
    """Every accepted socket gets a stated timeout, none of them the default.

    It is set before anything touches the socket -- before the ceiling is even
    consulted -- so the peek and the request head both inherit it rather than
    blocking on a guest that says nothing.
    """

    def setUp(self):
        _inline_threads(self)


    def test_the_accepted_socket_is_set_to_the_stated_timeout(self):
        """The FIRST call, not the only one.

        The cleartext plane returns the socket to this same number at the top
        of every request it serves, so a `called_once` assertion here would be
        an assertion about how many requests the connection carried.
        """
        conn = _mock_conn()
        out = io.StringIO()
        listener = Listener([_listener_with(
            ("198.18.0.1", CLEARTEXT.inspect_port))], out)
        listener._handle(conn, ("192.0.2.1", 1024),
                         _listener_with(("198.18.0.1", CLEARTEXT.inspect_port)))
        self.assertEqual(conn.settimeout.call_args_list[0],
                         unittest.mock.call(egress_relay.CONNECTION_TIMEOUT))
        self.assertIsInstance(egress_relay.CONNECTION_TIMEOUT, float)

    def test_the_timeout_is_set_even_when_the_connection_is_rejected(self):
        """The timeout is a ceiling the peek inherits, so it lands on the socket
        before the ceiling is consulted — a rejected socket carries it too."""
        conn = _mock_conn()
        out = io.StringIO()
        listener = Listener([_listener_with(
            ("198.18.0.1", TLS.inspect_port))], out, limit=0)
        listener._handle(conn, ("192.0.2.1", 1024),
                         _listener_with(("198.18.0.1", TLS.inspect_port)))
        conn.settimeout.assert_called_once_with(
            egress_relay.CONNECTION_TIMEOUT)
        conn.close.assert_called()


class TestCeiling(unittest.TestCase):
    """Above the ceiling a connection is refused, not queued.

    An unbounded accept queue turns a guest's connection storm into
    memory growth; a refused connection is a fast, countable failure. The
    connection's thread is run inline, so these drive _handle directly and
    read the log without a thread race.
    """

    def setUp(self):
        _inline_threads(self)
        _named_callers(self)


    def test_at_the_ceiling_the_next_connection_is_rejected_not_queued(self):
        # limit=0 makes every connection over capacity immediately, so the
        # reject path runs with no admitted thread to race a slot release.
        out = io.StringIO()
        local = ("198.18.0.1", CLEARTEXT.inspect_port)
        listener = Listener([_listener_with(local)], out, limit=0)
        conns = [_mock_conn() for _ in range(2)]
        for c in conns:
            listener._handle(c, ("192.0.2.1", 1024), _listener_with(local))
        text = out.getvalue()
        # The reason names the ceiling, and a rejected connection is closed
        # immediately — not held in an unbounded accept queue.
        self.assertEqual(text.count("connection ceiling reached"), 2)
        self.assertEqual(text.count("rejected"), 2)
        conns[0].close.assert_called()
        conns[1].close.assert_called()

    def test_a_rejected_connection_reaches_the_counters_too(self):
        """The log line and the counter are two separate statements and only
        one of them was being checked. A refused connection is closed on the
        guest exactly as every other drop is, so a disposition total that
        omitted it would not account for every connection the guest saw end."""
        local = ("198.18.0.1", CLEARTEXT.inspect_port)
        listener = Listener([_listener_with(local)], io.StringIO(), limit=0)
        for _ in range(2):
            listener._handle(_mock_conn(), ("192.0.2.1", 1024),
                             _listener_with(local))
        snap = listener.status()
        self.assertEqual(snap["dispositions"]["blocked"], 2)
        self.assertEqual(snap["drop_reasons"]["connection ceiling reached"], 2)
        self.assertEqual(snap["concurrency"]["refused"], 2)

    def test_a_rejected_connection_leaves_a_record_line(self):
        """Counted and not recorded, the record would hold fewer refusals
        than the status file, with nothing to say which were missing."""
        record = Path(tempfile.mkdtemp()) / "requests.log"
        self.addCleanup(shutil.rmtree, record.parent)
        local = ("198.18.0.1", CLEARTEXT.inspect_port)
        listener = Listener([_listener_with(local)], io.StringIO(), limit=0,
                            record_path=record)
        listener._handle(_mock_conn(), ("192.0.2.1", 1024),
                         _listener_with(local))
        listener.inspection.record.close()
        [line] = [json.loads(x) for x in record.read_text().splitlines()]
        self.assertEqual((line["decision"], line["reason"], line["mode"]),
                         ("blocked", "connection ceiling reached", "forward"))

    def test_releasing_an_admission_opens_a_slot(self):
        ceiling = Ceiling(1)
        self.assertTrue(ceiling.admit())
        self.assertFalse(ceiling.admit())
        self.assertEqual(ceiling.rejected, 1)
        ceiling.release()
        self.assertTrue(ceiling.admit())


class TestThreadStartFailure(unittest.TestCase):
    """A slot admitted for a thread that never started has to come back.

    The admission happens before the thread exists, so if Thread.start() raises
    the slot is held by nothing. Nothing ever returns it: _serve's release only
    runs for a thread that ran. Each failure therefore lowers the effective
    ceiling for the life of the process, and the condition that causes it —
    the process being unable to get another thread — is precisely a connection
    storm, so the listener degrades to refusing everything at exactly the
    moment the ceiling is supposed to be doing its job, while still reporting
    itself active.
    """

    def _listener_that_cannot_start_threads(self, out, limit=1):
        mod = _mod()
        local = ("198.18.0.1", CLEARTEXT.inspect_port)
        listener = Listener([_listener_with(local)], out, limit=limit)
        return mod, listener, local

    def test_a_thread_that_cannot_start_gives_its_slot_back(self):
        out = io.StringIO()
        mod, listener, local = self._listener_that_cannot_start_threads(out)
        boom = unittest.mock.Mock(side_effect=RuntimeError("can't start new thread"))
        with unittest.mock.patch.object(inspect_listener.threading, "Thread") as thread:
            thread.return_value.start = boom
            for _ in range(5):
                listener._handle(_mock_conn(), ("192.0.2.1", 1024),
                                 _listener_with(local))
        # Five failures against a ceiling of one. Without the release, the
        # first would consume the only slot and the other four would be
        # refused by the cap instead — so the ceiling still having a free slot
        # is what proves the give-back.
        self.assertTrue(listener._ceiling.admit())

    def test_the_connection_is_closed_and_the_reason_is_logged(self):
        out = io.StringIO()
        mod, listener, local = self._listener_that_cannot_start_threads(out)
        conn = _mock_conn()
        with unittest.mock.patch.object(inspect_listener.threading, "Thread") as thread:
            thread.return_value.start = unittest.mock.Mock(
                side_effect=RuntimeError("can't start new thread"))
            listener._handle(conn, ("192.0.2.1", 1024), _listener_with(local))
        text = out.getvalue()
        self.assertIn("rejected", text)
        self.assertIn("cannot start thread", text)
        # Closed, not leaked: an unserved connection the guest holds open is
        # an fd this process never gets back.
        conn.close.assert_called()

    def test_a_failed_start_counts_as_a_rejection(self):
        out = io.StringIO()
        mod, listener, local = self._listener_that_cannot_start_threads(out)
        with unittest.mock.patch.object(inspect_listener.threading, "Thread") as thread:
            thread.return_value.start = unittest.mock.Mock(
                side_effect=RuntimeError("can't start new thread"))
            listener._handle(_mock_conn(), ("192.0.2.1", 1024),
                             _listener_with(local))
        # The guest saw a closed connection, same as a cap hit. A tally that
        # counted only cap hits would report zero here and understate it.
        self.assertEqual(listener.rejected, 1)


class TestRejectionTally(unittest.TestCase):
    """The count is surfaced, because a ceiling nobody can read is
    indistinguishable from one that never fires."""

    def setUp(self):
        _inline_threads(self)
        _named_callers(self)


    def test_the_shutdown_line_names_the_count(self):
        out = io.StringIO()
        local = ("198.18.0.1", CLEARTEXT.inspect_port)
        listener = Listener([_listener_with(local)], out, limit=0)
        for _ in range(3):
            listener._handle(_mock_conn(), ("192.0.2.1", 1024),
                             _listener_with(local))
        listener.log_summary()
        self.assertIn("stopped: 3 connection(s) rejected", out.getvalue())

    def test_a_quiet_run_still_reports_its_zero(self):
        # The zero is the useful reading: it separates "the ceiling never
        # fired" from "nothing was logged about it".
        out = io.StringIO()
        listener = Listener(
            [_listener_with(("198.18.0.1", CLEARTEXT.inspect_port))], out)
        listener.log_summary()
        self.assertIn("stopped: 0 connection(s) rejected", out.getvalue())

    def test_the_summary_is_emitted_when_the_accept_loop_ends(self):
        # Wired into main's finally, so a SIGTERM shutdown reports it.
        src = Path(_mod().__file__).read_text()
        self.assertIn("listener.log_summary()", src)


class TestSocketActivation(unittest.TestCase):
    """The process takes its sockets from the .socket unit, and fails loudly
    if not: a fallback bind would move the bind back into the workload SELinux
    domain."""

    def _recover(self, env):
        mod = _mod()
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            return mod.inherited_listening_sockets()

    def test_a_pid_that_is_not_ours_is_refused(self):
        with self.assertRaises(NotSocketActivated) as ctx:
            self._recover({"LISTEN_PID": "999999", "LISTEN_FDS": "4"})
        self.assertIn("999999", str(ctx.exception))
        self.assertIn(str(os.getpid()), str(ctx.exception))

    def test_an_absent_listen_fds_is_refused(self):
        with self.assertRaises(NotSocketActivated) as ctx:
            self._recover({"LISTEN_PID": str(os.getpid())})
        self.assertIn("LISTEN_FDS", str(ctx.exception))

    def test_an_absent_listen_pid_is_refused(self):
        with self.assertRaises(NotSocketActivated) as ctx:
            self._recover({"LISTEN_FDS": "4"})
        self.assertIn("LISTEN_PID", str(ctx.exception))

    def test_a_non_integer_listen_fds_is_refused(self):
        with self.assertRaises(NotSocketActivated):
            self._recover({"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "four"})

    def test_listening_sockets_are_recovered_from_the_fd_range(self):
        mod = _mod()
        with unittest.mock.patch.dict(
                os.environ,
                {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "4"}, clear=True), \
                unittest.mock.patch.object(sd_listen.socket, "socket",
                                           return_value=unittest.mock.Mock()) as m:
            result = mod.inherited_listening_sockets()
            self.assertEqual(len(result), 4)
            # The fds are 3 .. 3+LISTEN_FDS, in order, and family/type come
            # back from the fd rather than being spelled.
            self.assertEqual([c.kwargs["fileno"] for c in m.call_args_list],
                             [3, 4, 5, 6])


class _Writes(io.StringIO):
    """A stream that keeps each write() call apart, so a test can see
    whether a line and its newline went out together."""

    def __init__(self):
        super().__init__()
        self.calls = []

    def write(self, text):
        self.calls.append(text)
        return super().write(text)


class TestALogLineIsOneWrite(unittest.TestCase):
    """print() writes a line and its newline in two calls, and a connection
    thread logging between them joins two decisions into one journal
    line."""

    def test_a_decision_line_is_one_write(self):
        out = _Writes()
        Listener([], out).inspection.log("drop id=1 reason='x'")
        self.assertEqual(out.calls, ["drop id=1 reason='x'\n"])

    def test_the_record_warning_is_one_write(self):
        out = _Writes()
        log = egress_record.RequestLog("/nonexistent/dir/record", out=out)
        log.write({"a": 1})
        self.assertEqual(len(out.calls), 1, out.calls)
        self.assertTrue(out.calls[0].startswith("WARNING:"))
        self.assertTrue(out.calls[0].endswith("\n"))


class TestListenerSource(unittest.TestCase):

    def test_the_listener_source_has_no_literal_listener_ports(self):
        """The plane comes from the package constants, never a hardcoded 8080 or
        8443: a literal would let the port drift from the constant the redirect
        and the socket unit both key on."""
        for f in (LISTENER_FILE, LISTENER_LIB, TLS_LIB, HTTP_LIB):
            source = f.read_text()
            self.assertNotIn("8080", source)
            self.assertNotIn("8443", source)


# --- the TLS plane ---


def _hello_bytes(extensions=b"", *, server_name="example.com"):
    """A ClientHello, wrapped in one TLS record.

    Built by hand rather than taken from a capture so each test can state the
    one thing it varies -- a GREASE extension, an oversized block, a name in a
    different case -- against an otherwise ordinary hello.
    """
    ext = b""
    if server_name is not None:
        host = server_name.encode()
        entry = b"\x00" + len(host).to_bytes(2, "big") + host
        sni = len(entry).to_bytes(2, "big") + entry
        ext += b"\x00\x00" + len(sni).to_bytes(2, "big") + sni
    ext += extensions
    body = (
        b"\x03\x03"                    # legacy_version
        + b"\xaa" * 32                  # random
        + b"\x00"                      # legacy_session_id (empty)
        + b"\x00\x02\x13\x01"         # cipher_suites
        + b"\x01\x00"                  # legacy_compression_methods
        + len(ext).to_bytes(2, "big") + ext
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def _grease_extension(value=0x0a0a):
    """One GREASE extension (RFC 8701), which every ECH-capable client sends
    with no ECH config at all."""
    return value.to_bytes(2, "big") + b"\x00\x00"


def _with_tail(record, tail):
    """A one-record hello with `tail` appended to its body, past the
    extension block, and both lengths grown to cover it."""
    body = record[9:] + tail
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return record[:3] + len(handshake).to_bytes(2, "big") + handshake


def _sni_extension(*entries):
    """A server_name extension (RFC 6066) holding `entries`, each a
    (name_type, name) pair, in order."""
    body = b"".join(bytes([kind]) + len(n).to_bytes(2, "big") + n
                    for kind, n in entries)
    body = len(body).to_bytes(2, "big") + body
    return b"\x00\x00" + len(body).to_bytes(2, "big") + body


def _alpn_extension(*names):
    """An ALPN extension (RFC 7301) offering `names`, in order."""
    body = b"".join(len(n).to_bytes(1, "big") + n for n in names)
    body = len(body).to_bytes(2, "big") + body
    return b"\x00\x10" + len(body).to_bytes(2, "big") + body


class TestClientHelloParser(unittest.TestCase):
    """Enough of RFC 8446 §4.1.2 to read a name and an offer, and nothing
    more."""

    def test_the_alpn_offer_is_read_in_the_clients_order(self):
        raw = _hello_bytes(_alpn_extension(b"h2", b"http/1.1"))
        hello = read_client_hello(_FakeSocket([raw]))
        self.assertEqual(hello.alpn, ("h2", "http/1.1"))

    def test_a_hello_with_no_alpn_offers_nothing(self):
        hello = read_client_hello(_FakeSocket([_hello_bytes()]))
        self.assertEqual(hello.alpn, ())

    def test_a_long_offer_is_kept_to_its_first_names(self):
        """The list is the guest's to fill, and it goes into journal lines."""
        names = [f"p{i}".encode() for i in range(ALPN_KEPT + 5)]
        raw = _hello_bytes(_alpn_extension(*names))
        hello = read_client_hello(_FakeSocket([raw]))
        self.assertEqual(hello.alpn, tuple(f"p{i}" for i in range(ALPN_KEPT)))

    def test_a_name_outside_ascii_is_kept_escaped(self):
        raw = _hello_bytes(_alpn_extension(b"h\xff2"))
        hello = read_client_hello(_FakeSocket([raw]))
        self.assertEqual(hello.alpn, ("h\\xff2",))

    def test_an_alpn_name_longer_than_its_list_is_refused(self):
        bad = b"\x00\x10\x00\x03\x00\x01\x09"
        with self.assertRaises(HelloUnreadable):
            read_client_hello(_FakeSocket([_hello_bytes(bad)], timeout=0.2))

    def test_a_plain_hello_yields_its_server_name(self):
        raw = _hello_bytes()
        hello = read_client_hello(_FakeSocket([raw]))
        self.assertEqual(hello.server_name, "example.com")

    def test_a_grease_hello_parses(self):
        """GREASE gets no special case and must not need one: a reserved
        extension type is a well-formed extension, skipped by its length like
        any other. Code that enumerated the reserved values could get the list
        wrong; code that ignores them cannot."""
        raw = _hello_bytes(_grease_extension() + _grease_extension(0x1a1a))
        hello = read_client_hello(_FakeSocket([raw]))
        self.assertEqual(hello.server_name, "example.com")
        self.assertIn(0x0a0a, hello.extensions)

    def test_a_three_hundred_byte_extension_block_parses(self):
        """A hello with a large extension block -- a post-quantum key share is
        the case that made this ordinary -- must parse, and must parse when it
        spans more than one TLS record."""
        big = b"\x00\x2a" + (300).to_bytes(2, "big") + b"\x00" * 300
        raw = _hello_bytes(big)
        hello = read_client_hello(_FakeSocket([raw]))
        self.assertEqual(hello.server_name, "example.com")

    def test_a_hello_split_across_reads_is_reassembled(self):
        """The peek must not assume one recv is one record: TCP is a stream,
        and a hello that arrives in two segments is the common case for the
        large ones above."""
        raw = _hello_bytes(b"\x00\x2a" + (300).to_bytes(2, "big") + b"\x00" * 300)
        sock = _FakeSocket([raw[:20], raw[20:100], raw[100:]])
        hello = read_client_hello(sock)
        self.assertEqual(hello.server_name, "example.com")

    def test_a_second_server_name_extension_is_refused(self):
        """A spliced origin reads the hello itself. OpenSSL refuses this
        one, but which name another stack would serve is the origin's
        choice, and the name checked has to be the only one."""
        raw = _hello_bytes(_sni_extension((0, b"second.example")),
                           server_name="first.example")
        with self.assertRaisesRegex(HelloUnreadable, "twice"):
            read_client_hello(_FakeSocket([raw]))

    def test_a_second_host_name_in_one_extension_is_refused(self):
        raw = _hello_bytes(
            _sni_extension((0, b"first.example"), (0, b"second.example")),
            server_name=None)
        with self.assertRaisesRegex(HelloUnreadable, "second host_name"):
            read_client_hello(_FakeSocket([raw]))

    def test_a_second_alpn_extension_is_refused(self):
        raw = _hello_bytes(_alpn_extension(b"http/1.1")
                           + _alpn_extension(b"h2"))
        with self.assertRaisesRegex(HelloUnreadable, "twice"):
            read_client_hello(_FakeSocket([raw]))

    def test_bytes_past_a_lists_end_are_refused(self):
        """A reader that goes on to the extension's or the hello's end
        finds a second name here; OpenSSL refuses all three
        (BAD_EXTENSION, BAD_EXTENSION, LENGTH_MISMATCH, 3.5.9)."""
        name = b"\x00\x00\x09b.example"
        lst = b"\x00\x00\x09a.example"
        sni = len(lst).to_bytes(2, "big") + lst + name
        sni = b"\x00\x00" + len(sni).to_bytes(2, "big") + sni
        alpn = b"\x00\x09\x08http/1.1\x02h2"
        alpn = b"\x00\x10" + len(alpn).to_bytes(2, "big") + alpn
        tail = _hello_bytes(_sni_extension((0, b"b.example")),
                            server_name=None)
        for what, raw in (
                ("server_name", _hello_bytes(sni, server_name=None)),
                ("ALPN", _hello_bytes(alpn)),
                ("ClientHello", _with_tail(_hello_bytes(), tail[-18:]))):
            with self.subTest(what=what):
                with self.assertRaisesRegex(HelloUnreadable,
                                            f"{what}.* past its end"):
                    read_client_hello(_FakeSocket([raw]))

    def test_a_host_name_beside_another_name_type_still_reads(self):
        """RFC 6066 allows one name per type; only a second host_name has
        two readings."""
        raw = _hello_bytes(
            _sni_extension((7, b"opaque"), (0, b"example.com")),
            server_name=None)
        hello = read_client_hello(_FakeSocket([raw]))
        self.assertEqual(hello.server_name, "example.com")

    def test_a_hello_with_no_sni_reads_but_names_nothing(self):
        """Legal TLS, and simply unallowlistable: there is no name to match."""
        raw = _hello_bytes(server_name=None)
        hello = read_client_hello(_FakeSocket([raw]))
        self.assertIsNone(hello.server_name)

    def test_a_truncated_length_is_refused_not_silently_short(self):
        """Every length in a ClientHello is written by the peer. Python's
        slicing returns a short result rather than raising, so a parser that
        sliced would accept a field the peer said was longer than it sent."""
        raw = _hello_bytes()
        # Keep the record header honest, cut the body.
        cut = raw[:5] + raw[5:20]
        cut = cut[:3] + (15).to_bytes(2, "big") + cut[5:]
        with self.assertRaises(HelloUnreadable):
            read_client_hello(_FakeSocket([cut], timeout=0.2))

    def test_a_non_handshake_first_byte_is_refused(self):
        with self.assertRaises(HelloUnreadable):
            read_client_hello(_FakeSocket([b"GET / HTTP/1.1\r\n\r\n"]))

    def test_an_oversized_hello_is_refused_rather_than_buffered(self):
        """The read loop is driven by lengths the guest writes, so it needs a
        bound that is not one of them."""
        raw = b"\x16\x03\x01" + (60000).to_bytes(2, "big")
        with self.assertRaises(HelloUnreadable):
            read_client_hello(_FakeSocket([raw]), max_bytes=1024)


class _FakeSocket:
    """A socket that yields a fixed script of reads. Returns b"" when spent,
    which is what a real socket does at EOF. A peek sees every chunk
    arrived so far, one more per peek, and consumes none."""

    def __init__(self, chunks, timeout=None):
        self._chunks = list(chunks)
        self._queued = b""
        self._timeout = timeout

    def recv(self, n, flags=0):
        if flags & socket.MSG_PEEK:
            if self._chunks:
                self._queued += self._chunks.pop(0)
            return self._queued[:n]
        return self._chunks.pop(0) if self._chunks else b""

    def gettimeout(self):
        return self._timeout            # None: a blocking socket, no deadline


class TestHostnameMatching(unittest.TestCase):
    """One matcher for the fnmatch host patterns a request filter is keyed
    by, normalising both sides before it compares."""

    def test_a_name_differing_only_in_case_matches(self):
        """DNS is case-insensitive and fnmatchcase is not, which is exactly
        why both sides are normalised before it is called."""
        self.assertTrue(hostname_match("EXAMPLE.COM", ["example.com"]))
        self.assertTrue(hostname_match("example.com", ["Example.COM"]))

    def test_a_trailing_root_dot_matches(self):
        """`example.com.` and `example.com` are the same name; a guest that
        writes either spelling gets the same decision, or the spelling is the
        bypass."""
        self.assertTrue(hostname_match("example.com.", ["example.com"]))

    def test_the_apex_trap_is_preserved(self):
        """`*.example.com` does not match `example.com`, as a rule's
        `*.example.com` does not: widening either would grant a
        destination its operator did not write down."""
        self.assertFalse(hostname_match("example.com", ["*.example.com"]))
        self.assertTrue(hostname_match("a.example.com", ["*.example.com"]))

    def test_an_empty_list_authorises_nothing(self):
        self.assertFalse(hostname_match("example.com", []))


class TestPolicyLoading(unittest.TestCase):
    """The rules are read at start, out of the runtime directory."""

    def _write(self, doc):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "inspect.json")
        with open(path, "w") as f:
            f.write(doc)
        return path

    def test_the_document_the_helper_writes_is_the_one_the_listener_reads(self):
        """The two halves are tested against each other, not against a literal:
        a listener reading a key the helper does not write is a policy that
        loads clean and decides nothing."""
        path = self._write(json.dumps(policy_document(
            "* example.com * splice", tls="splice")))
        policy = load_policy(path)
        self.assertEqual(policy.rules,
                         (Rule("*", "example.com", "*", "splice"),))
        self.assertEqual(policy.default.action, "block")
        self.assertEqual(policy.tls, "splice")

    def test_every_key_the_helper_writes_is_a_key_the_listener_reads(self):
        """The forward half of the sentence above, which the per-key tests
        below do not cover.

        Each of those asserts that a key the LISTENER reads survives the
        trip, so a helper that stopped writing one fails. This is the other
        direction: a key added to the document and never wired into the
        listener would be refused as unknown at start, or, were the refusal
        ever loosened, load clean and decide nothing -- across two
        processes, which is the seam a unit gate is least likely to see.

        Policy._fields is the source of truth for the reader, the way
        DROP_REASONS and PER_HOST_REASONS are for the counters. A key added to
        the document with no field behind it fails here, and the fix is to
        decide deliberately whether the listener should be reading it.

        The writer here is tests/policy_document.py, standing in for
        whatever renders a workload's configuration; what this pins is the
        document's vocabulary, which every writer has to emit and the
        reader has to take, key for key.

        NON_DOCUMENT_FIELDS is the one exemption and it is enumerated rather
        than tolerated, so a field added later without thought still fails
        here. `digest` is in it because the digest goes in the STATUS file
        and never in the policy document: a document carrying its own digest
        would stop being a pure function of the configuration, and every
        comparison against the file on disk would then have to know to
        ignore one of its own keys.
        """
        doc = policy_document(
            "GET api.example.com * allow credential=k",
            "* pinned.example.com * splice",
            internal_expected=["nas.example.com"])
        self.assertEqual(set(doc), set(Policy._fields) - NON_DOCUMENT_FIELDS)
        # The other direction of the exemption: a digest that leaked INTO the
        # document would pass the line above unnoticed.
        for field in NON_DOCUMENT_FIELDS:
            self.assertNotIn(field, doc)

    def test_the_minter_is_built_on_the_state_dir_it_was_handed(self):
        """build_minter derives nothing from the name. The state directory
        is an argument, so a unit that keeps its CA somewhere unusual is a
        `--state-dir`, not a patch."""
        state = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, state)
        for path in (os.path.join(state, "ca.crt"),
                     os.path.join(state, "ca.key")):
            with open(path, "w"):
                pass
        built = {}
        with unittest.mock.patch.object(
                inspect_listener, "ca_cert_path",
                lambda d: os.path.join(d, "ca.crt")), \
                unittest.mock.patch.object(
                    inspect_listener, "ca_key_path",
                    lambda d: os.path.join(d, "ca.key")), \
                unittest.mock.patch.object(
                    inspect_listener, "Minter",
                    lambda name, state_dir, **kw: built.update(
                        name=name, state_dir=state_dir, **kw)):
            build_minter("w", state, make_policy(tls="inspect"))
        self.assertEqual(built["state_dir"], state)
        self.assertEqual(built["name"], "w")
        # Name and state directory, and nothing about the guest: no hook,
        # no substrate flag. What the guest on the other end can or cannot
        # verify is the keeper's business (workload-<name>-clock.timer).
        self.assertEqual(set(built), {"name", "state_dir"}, built)

    def test_the_document_carries_the_internal_list_through(self):
        """The listener's copy of `internal_expected` allows nothing -- it
        is what tells a wildcard-trap refusal apart from a host that is
        simply down. Dropped on load, every internal-destination refusal is
        misfiled as 'upstream unreachable' and the counter that exists to name
        the wildcard trap never moves."""
        path = self._write(json.dumps(policy_document(
            "* nas.example.com * splice", tls="splice",
            internal_expected=["nas.example.com"])))
        policy = load_policy(path)
        self.assertEqual(policy.internal_expected, ("nas.example.com",))

    def test_the_document_carries_the_rules_through(self):
        """Both halves against each other, not against a literal: a listener
        reading a key the helper does not write decides nothing while the
        config says every request is constrained."""
        path = self._write(json.dumps(policy_document(
            "GET a.example /v2/* allow",
            "POST a.example /v2/logs block 202", default="allow")))
        loaded = load_policy(path)
        self.assertEqual(
            set(loaded.rules),
            {Rule("GET", "a.example", "/v2/*", "allow"),
             Rule("POST", "a.example", "/v2/logs", "block", 202)})
        self.assertEqual(loaded.default.action, "allow")

    def test_an_http2_list_is_an_unknown_key(self):
        """HTTP/2 is not relayed, so there is no list of its hosts; an
        empty one is refused as any other unknown key is."""
        for value in ([], ["grpc.example.com"]):
            with self.subTest(value=value):
                path = self._write(json.dumps(
                    {"default": {"action": "block"}, "http2": value}))
                with self.assertRaises(ValueError) as cm:
                    load_policy(path)
                self.assertIn("'http2'", str(cm.exception))

    def test_a_malformed_rule_is_an_error(self):
        with self.assertRaises(ValueError):
            load_policy(self._write(
                '{"default": {"action": "block"}, "rules": "a.example"}'))
        with self.assertRaises(ValueError):
            load_policy(self._write(
                '{"default": {"action": "block"}, "rules": [{"m": 1}]}'))

    def test_a_lowercase_method_in_the_document_is_normalised_on_load(self):
        """The reader normalises as well as the writer. A request's method
        is matched uppercase, so a document carrying `get` would block
        every GET on that host -- fails closed, and therefore in silence,
        on a file that reads as allowing it."""
        path = self._write(json.dumps({
            "tls": "inspect", "default": {"action": "block"},
            "rules": [{"method": "get", "host": "a.example",
                       "path": "/v1/*", "action": "allow"}]}))
        loaded = load_policy(path)
        self.assertEqual(loaded.rules[0].method, "GET")
        self.assertFalse(loaded.decide("GET", "a.example", "/v1/x").blocked)

    def test_a_non_string_method_is_refused_not_carried(self):
        """Carried, it reaches a comparison and raises out of the request
        path; dropped, it changes the rule to something the file does not
        say. Refused at start, naming it, like every other key of the wrong
        type."""
        path = self._write(json.dumps({
            "tls": "inspect", "default": {"action": "block"},
            "rules": [{"method": 7, "host": "a.example",
                       "path": "/v1/*", "action": "allow"}]}))
        with self.assertRaises(ValueError) as caught:
            load_policy(path)
        self.assertIn("7", str(caught.exception))

    def test_a_missing_document_is_an_error_not_an_empty_policy(self):
        """A document with no rules is a legal configuration, so a listener
        that fell back to one could not tell "the operator allowed nothing"
        from "the file was not there" -- and would enforce the strictest
        reading of a policy it never read while reporting itself healthy."""
        with self.assertRaises(OSError):
            load_policy("/nonexistent/inspect.json")

    def test_a_malformed_document_is_an_error(self):
        with self.assertRaises(ValueError):
            load_policy(self._write("[]"))
        with self.assertRaises(ValueError):
            load_policy(self._write('{"default": "block"}'))

    def test_main_refuses_without_its_flags(self):
        """The flags are how the listener knows which policy is its own and
        where everything else is; without them there is nothing on four
        identically-named fds to recover any of it from, and no default is
        allowed to guess. Each required flag missing on its own is a usage
        error, not a start."""
        mod = _mod()
        full = ["x", "--name", "wl", "--policy", "/p", "--state-dir", "/s",
                "--status", "/st", "--record", "/r"]
        for i in range(1, len(full), 2):
            argv = full[:i] + full[i + 2:]
            with contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(mod.main(argv), 2, argv)
            self.assertIn(full[i], err.getvalue(), argv)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(mod.main(["x"]), 2)

    def test_a_bare_name_is_a_usage_error_naming_the_flags(self):
        """A unit that passes a name and nothing else gets argparse's own
        line naming the flags it is missing, and exit status 2."""
        mod = _mod()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(mod.main(["x", "wl"]), 2)
        self.assertIn("--policy", err.getvalue())

    def test_the_broker_flag_is_optional_and_parsed(self):
        """None when absent (the inspector refuses brokered requests
        legibly, at the request), a pair when given, a usage error when
        malformed -- never a start with a pair the listener guessed at."""
        mod = _mod()
        self.assertIsNone(mod.broker_endpoint(None))
        self.assertEqual(mod.broker_endpoint("127.129.0.7:8081"),
                         ("127.129.0.7", 8081))
        for bad in ("127.129.0.7", ":8081", "127.129.0.7:x"):
            with self.assertRaises(argparse.ArgumentTypeError, msg=bad):
                mod.broker_endpoint(bad)

    def test_the_broker_flag_takes_a_socket_path(self):
        """`unix:PATH`, spelled as the broker's --listen spells it, is the
        bare path; a relative one is a usage error, not a dial from
        wherever the unit's cwd happens to be."""
        mod = _mod()
        self.assertEqual(mod.broker_endpoint("unix:/run/moatery/broker.sock"),
                         "/run/moatery/broker.sock")
        for bad in ("unix:broker.sock", "unix:", "unix:@moatery"):
            with self.assertRaises(argparse.ArgumentTypeError, msg=bad):
                mod.broker_endpoint(bad)

    def test_the_caller_uid_flag_is_optional_and_an_integer(self):
        mod = _mod()
        full = ["x", "--name", "wl", "--policy", "/p", "--state-dir", "/s",
                "--status", "/st", "--record", "/r"]
        self.assertIsNone(mod.parse_args(full).caller_uid)
        self.assertEqual(
            mod.parse_args(full + ["--caller-uid", "10007"]).caller_uid,
            10007)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                mod.parse_args(full + ["--caller-uid", "agent"])


class TestPolicyRefusals(unittest.TestCase):
    """What load_policy refuses at start rather than reading.

    Every case here is a document that would load clean and then do
    something other than it says: splice everything under a misspelled
    mode, read a key as absent, or carry the vocabulary of a document this
    reader does not take. The reader is the only check between a
    hand-written document and the listener, so each is refused, naming
    what it found. The rule grammar's own refusals are tests/test_rules.py's.
    """

    BLOCK = {"action": "block"}

    def _load(self, doc):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "inspect.json")
        with open(path, "w") as f:
            json.dump(doc, f)
        return load_policy(path)

    def _refused(self, doc, *words):
        with self.assertRaises(ValueError) as ctx:
            self._load(doc)
        for word in words:
            self.assertIn(word, str(ctx.exception))
        return str(ctx.exception)

    def test_an_unknown_tls_is_refused_naming_it(self):
        """The case that splices everything: `tls != "inspect"` skips the
        missing-CA refusal and then takes the splice branch."""
        for tls in ("Inspect", "inspct", "", 5, True):
            with self.subTest(tls=tls):
                self._refused({"tls": tls, "default": self.BLOCK},
                              repr(tls))

    def test_an_absent_tls_is_the_default(self):
        self.assertEqual(self._load({"default": self.BLOCK}).tls,
                         TLS_DEFAULT)

    def test_a_missing_default_is_refused(self):
        """The document says plainly whether the hut is open; a reader that
        assumed either answer would decide every unmatched request on a
        guess."""
        self._refused({"tls": "inspect", "rules": []}, "'default'")

    def test_a_key_the_document_does_not_take_is_refused(self):
        """Refused with the keys it does take, never read as absent: a
        list under another key would leave a policy that allows nothing
        it lists."""
        for key, value in (("hosts", ["a.example"]),
                           ("splice", ["a.example"]),
                           ("comment", "x")):
            with self.subTest(key=key):
                self._refused(
                    {"tls": "inspect", "default": {"action": "block"},
                     key: value},
                    repr(key), "default, rules")

    def test_internal_expected_holding_a_non_string_is_refused(self):
        for bad in (443, None, "", "  ", ["a.example"]):
            with self.subTest(bad=bad):
                self._refused({"default": self.BLOCK,
                               "internal_expected": [bad]},
                              "'internal_expected'", repr(bad))

    def test_a_key_of_the_wrong_type_is_refused_even_when_falsy(self):
        """`{}`, `""`, `0` and `false` would read as empty."""
        for key, bads in (("internal_expected", ({}, "", 0, False)),
                          ("rules", ({}, "", 0, False))):
            for bad in bads:
                with self.subTest(key=key, bad=bad):
                    self._refused({"default": self.BLOCK, key: bad},
                                  repr(key))

    def test_absent_lists_are_empty(self):
        loaded = self._load({"default": self.BLOCK})
        self.assertEqual(
            (loaded.rules, loaded.credentials, loaded.internal_expected),
            ((), (), ()))

    def test_an_unknown_key_is_refused_naming_it(self):
        """A misspelt key read as absent says something the file does not:
        `"rule"` for `"rules"` loads a document with no rules at all."""
        rule_ = {"method": "*", "host": "a.example", "path": "*",
                 "action": "allow"}
        for doc, word in (
                ({"default": self.BLOCK, "rule": [rule_]}, "'rule'"),
                ({"default": self.BLOCK, "comment": "x"}, "'comment'"),
                ({"default": {"action": "block", "reason": "x"}},
                 "'reason'"),
                ({"default": self.BLOCK,
                  "rules": [dict(rule_, methods=["GET"])]}, "'methods'")):
            with self.subTest(doc=doc):
                self._refused(doc, word)

    def test_a_refusal_names_the_file(self):
        message = self._refused({"default": {"action": "deny"}})
        self.assertIn("inspect.json", message)

    def test_every_known_key_loads(self):
        loaded = self._load(
            {"tls": "inspect", "default": {"action": "block", "status": 451},
             "rules": [{"method": "GET", "host": "b.example", "path": "/",
                        "action": "allow", "credential": "k"}],
             "internal_expected": ["a.example"]})
        self.assertEqual(loaded.credential_for("b.example"), "k")
        self.assertEqual(loaded.default.status, 451)
        self.assertEqual(loaded.internal_expected, ("a.example",))

    def test_the_rules_are_read_under_the_document_s_tls(self):
        """The loader hands its `tls` to the rules' reading: under splice
        nothing is decrypted, so an allow there would say something the
        record never shows. The same rule loads under inspect."""
        doc = {"default": self.BLOCK,
               "rules": [{"method": "*", "host": "a.example", "path": "*",
                          "action": "allow"}]}
        self._load(dict(doc, tls="inspect"))
        self._refused(dict(doc, tls="splice"), "'splice'")

    def test_the_default_is_read_under_the_document_s_tls(self):
        doc = {"default": {"action": "allow"}}
        self._load(dict(doc, tls="inspect"))
        self._refused(dict(doc, tls="splice"), "'splice'")


class TestTheBrokerLegOverASocketPath(unittest.TestCase):
    """dial_broker with a path: a real AF_UNIX listener stands in for the
    broker, so the dial that reaches it and the one that finds no file are
    both measured on the socket and not on a mock."""

    def _path(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        return os.path.join(d, "broker.sock")

    def test_a_path_is_dialled_af_unix_and_carries_bytes(self):
        path = self._path()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(path)
        srv.listen(1)
        upstream = egress_upstream.Upstream(broker_endpoint=path)
        stream = upstream.dial_broker("api.example")
        self.addCleanup(stream.sock.close)
        conn, _peer = srv.accept()
        self.addCleanup(conn.close)
        self.assertEqual(conn.family, socket.AF_UNIX)
        stream.sock.sendall(b"GET / HTTP/1.1\r\n\r\n")
        self.assertEqual(conn.recv(64), b"GET / HTTP/1.1\r\n\r\n")

    def test_a_path_with_nothing_at_it_is_a_failed_dial(self):
        """ENOENT, the same OSError family as a refused address, so it lands
        in the broker arm as a 502 and not as a thread's traceback. This is
        the unit half of the rig's probe: from the workload's mount
        namespace the broker's path does not exist."""
        upstream = egress_upstream.Upstream(broker_endpoint=self._path())
        with self.assertRaises(FileNotFoundError):
            upstream.dial_broker("api.example")

    def test_no_endpoint_is_still_the_legible_refusal(self):
        upstream = egress_upstream.Upstream(broker_endpoint=None)
        with self.assertRaises(OSError) as caught:
            upstream.dial_broker("api.example")
        self.assertIn("without a broker endpoint", str(caught.exception))

    def test_the_record_names_the_path_the_request_went_to(self):
        """`upstream` is the other half of the join; a request that went
        to the broker over a path and recorded null would read as never
        forwarded. Spelled as the flag spells it."""
        path = self._path()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(path)
        srv.listen(1)
        stream = egress_upstream.Upstream(
            broker_endpoint=path).dial_broker("api.example")
        self.addCleanup(stream.sock.close)
        record = egress_record.Record(
            egress_record.RequestLog(None),
            egress_record.Where("t", cid="c0", plane="tls"), "terminate")
        record.dialled(stream.sock)
        self.assertEqual(record.fields["upstream"], f"unix:{path}")


class TestAnFdShortageIsWaitedOut(unittest.TestCase):
    """accept() failing with EMFILE leaves the connection queued, so the
    listener stays readable and select() returns at once: the loop spun a
    core retrying it."""

    def test_the_loop_does_not_spin_on_emfile(self):
        import errno as errno_mod
        calls = []

        class Starved(socket.socket):
            def accept(self):
                calls.append(1)
                raise OSError(errno_mod.EMFILE, "Too many open files")

        srv = Starved(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        client = socket.create_connection(srv.getsockname())
        self.addCleanup(client.close)
        out = io.StringIO()
        listener = Listener([srv], out)
        loop = threading.Thread(target=listener.accept_loop, daemon=True)
        loop.start()
        time.sleep(0.5)
        listener.stop()
        loop.join(5)
        self.assertFalse(loop.is_alive())
        self.assertLess(len(calls), 20, "the accept loop spun on EMFILE")
        self.assertEqual(out.getvalue().count("cannot accept"), 1)

    def test_the_entrypoint_raises_its_soft_fd_limit(self):
        mod = _mod()
        with unittest.mock.patch.object(
                mod.resource, "getrlimit", return_value=(1024, 524288)), \
                unittest.mock.patch.object(mod.resource,
                                           "setrlimit") as setrlimit:
            mod.raise_fd_limit()
        setrlimit.assert_called_once_with(mod.resource.RLIMIT_NOFILE,
                                          (524288, 524288))

    def test_a_limit_that_cannot_be_raised_is_left_alone(self):
        mod = _mod()
        with unittest.mock.patch.object(
                mod.resource, "getrlimit", return_value=(1024, 4096)), \
                unittest.mock.patch.object(mod.resource, "setrlimit",
                                           side_effect=ValueError("no")):
            mod.raise_fd_limit()   # must not raise


class TestTheRecordHasACap(unittest.TestCase):
    """A refusal costs a guest almost nothing and writes a line; without a
    cap, a guest pipelining refused requests fills the host's disk between
    rotations."""

    def _log(self, max_bytes):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        path = os.path.join(d, "requests.log")
        failures = []
        out = io.StringIO()
        log = egress_record.RequestLog(
            path, out=out, on_failure=lambda: failures.append(1),
            max_bytes=max_bytes)
        self.addCleanup(log.close)
        return log, path, failures, out

    def test_past_the_cap_lines_are_dropped_and_counted(self):
        log, path, failures, out = self._log(max_bytes=100)
        for i in range(10):
            log.write({"n": i, "pad": "x" * 20})
        self.assertLessEqual(os.path.getsize(path), 100)
        self.assertGreater(len(failures), 0)
        self.assertIn("reached its cap", out.getvalue())
        # Whole lines only: the cap never cuts one in half.
        with open(path) as fh:
            for line in fh:
                json.loads(line)

    def test_a_rotation_starts_a_new_allowance(self):
        log, path, failures, _out = self._log(max_bytes=100)
        for i in range(10):
            log.write({"n": i, "pad": "x" * 20})
        os.rename(path, path + ".1")
        log.reopen()
        dropped = len(failures)
        log.write({"n": "after"})
        self.assertEqual(len(failures), dropped)
        with open(path) as fh:
            self.assertIn('"after"', fh.read())

    def test_a_path_that_cannot_be_opened_warns_once(self):
        """Every write retries the open; a warning per retry would put the
        volume the private sink keeps out of the journal back into it."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        out = io.StringIO()
        log = egress_record.RequestLog(os.path.join(d, "nope", "r.log"),
                                       out=out)
        for _ in range(5):
            log.write({"id": "a"})
        self.assertEqual(out.getvalue().count("WARNING"), 1)

    def test_the_cap_counts_what_the_file_already_holds(self):
        """A restart appends to the same file; the allowance is the file's,
        not the process's."""
        log, path, failures, _out = self._log(max_bytes=100)
        with open(path, "w") as fh:
            fh.write("x" * 95)
        log.write({"n": 1})
        self.assertEqual(len(failures), 1)

    def test_refusals_stop_short_and_leave_room_for_what_was_let_through(self):
        """A guest that floods refusals to the cap would blind the record to
        every request it makes after them until the rotation."""
        log, path, failures, out = self._log(max_bytes=400)
        for i in range(40):
            log.write({"decision": "blocked", "n": i})
        self.assertLessEqual(os.path.getsize(path), 300)
        self.assertIn("for refusals", out.getvalue())
        dropped = len(failures)
        log.write({"decision": "allowed", "n": "let through"})
        self.assertEqual(len(failures), dropped)
        with open(path) as fh:
            self.assertIn('"let through"', fh.read())

    def test_the_whole_cap_still_warns_after_the_refusal_one(self):
        log, _path, _failures, out = self._log(max_bytes=400)
        for i in range(40):
            log.write({"decision": "blocked", "n": i})
        for i in range(40):
            log.write({"decision": "allowed", "n": i})
        self.assertEqual(out.getvalue().count("WARNING"), 2)

    def test_a_refused_request_is_the_line_the_cap_holds_back(self):
        """The cap keys on the decision the planes write: a refusal flood
        through a real listener, then an allowed request, which is
        recorded."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        path = os.path.join(d, "requests.log")
        listener = Listener([], io.StringIO(),
                            policy=make_policy("* a.example * splice",
                                               tls="splice"))
        listener.inspection.record = egress_record.RequestLog(
            path, max_bytes=8000)
        self.addCleanup(listener.inspection.record.close)
        refused = b"GET /no HTTP/1.1\r\nHost: b.example\r\n\r\n" * 40
        allowed = b"GET /yes HTTP/1.1\r\nHost: a.example\r\n\r\n"
        ours, guest = socket.socketpair()
        self.addCleanup(ours.close)
        self.addCleanup(guest.close)
        ours.settimeout(2.0)
        guest.settimeout(2.0)
        answer = threading.Thread(target=_read_all, args=(guest,),
                                  daemon=True)
        answer.start()
        guest.sendall(refused + allowed)
        guest.shutdown(socket.SHUT_WR)

        def dial(addr, timeout=None):
            near, far = socket.socketpair()
            self.addCleanup(near.close)
            self.addCleanup(far.close)
            far.sendall(_OK)
            return near

        with unittest.mock.patch.object(
                socket, "create_connection", side_effect=dial), \
                unittest.mock.patch.object(
                    egress_relay, "RELAY_IDLE_TIMEOUT", 2.0):
            serve_cleartext(listener.inspection, ours, _where("cleartext"))
        with open(path) as fh:
            lines = [json.loads(ln) for ln in fh]
        self.assertLess(len(lines), 41, "the flood never reached the cap")
        self.assertEqual(lines[-1]["decision"], "allowed")
        self.assertEqual(lines[-1]["path"], "/yes")


class TestEntrypointWiring(unittest.TestCase):
    """main() past the argv check, with a real Listener and no sockets.

    Every other row enters below main(): at the Listener, at a plane, or at
    the policy reader. The three lines main() owns outright -- the SIGTERM
    handler, the SIGHUP handler and the exit path -- reach the record and the
    accept loop by attribute, and a wrong attribute there is a listener that
    starts, serves, and then dies on logrotate's HUP or at its own shutdown.
    Only running main() sees that."""

    def test_hup_reopens_the_record_and_exit_closes_it(self):
        mod = _mod()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        seen = {}

        class Capture(Listener):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                seen["listener"] = self

        def poke():
            while "listener" not in seen:
                time.sleep(0.01)
            os.kill(os.getpid(), signal.SIGHUP)
            time.sleep(0.05)
            os.kill(os.getpid(), signal.SIGTERM)

        saved = {s: signal.getsignal(s) for s in (signal.SIGHUP, signal.SIGTERM)}
        self.addCleanup(lambda: [signal.signal(s, h) for s, h in saved.items()])
        patch = unittest.mock.patch.object
        with patch(mod, "load_policy",
                   return_value=make_policy(tls="splice")), \
                patch(mod, "build_minter", return_value=None), \
                patch(mod, "inherited_listening_sockets", return_value=[]), \
                patch(mod, "Listener", Capture), \
                patch(egress_record.RequestLog, "reopen", autospec=True) as reopen, \
                patch(egress_record.RequestLog, "close", autospec=True) as close, \
                contextlib.redirect_stdout(io.StringIO()):
            poker = threading.Thread(target=poke)
            poker.start()
            rc = mod.main(["x", "--name", "wl", "--policy", "/unread",
                           "--state-dir", d,
                           "--status", os.path.join(d, "status.json"),
                           "--record", os.path.join(d, "requests.log")])
            poker.join()
        self.assertEqual(rc, 0)
        record = seen["listener"].inspection.record
        reopen.assert_called_once_with(record)
        close.assert_called_once_with(record)
        self.assertTrue(os.path.exists(os.path.join(d, "status.json")),
                        "the exit path did not write the status file")

    def test_usr1_reloads_the_policy_on_the_accept_loop(self):
        """The unit's ExecReload= sends USR1; the handler only asks, and
        the accept loop reads the file and writes the status file."""
        mod = _mod()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        policy = Path(d, "policy.json")
        policy.write_text(json.dumps(policy_document(
            "* a.example * splice", tls="splice")))
        status = Path(d, "status.json")
        seen = {}

        class Capture(Listener):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                seen["listener"] = self

        def digest():
            try:
                return json.loads(status.read_text())[INSPECT_DIGEST_KEY]
            except (OSError, ValueError, KeyError):
                return None

        def poke():
            while digest() is None:
                time.sleep(0.01)
            text = json.dumps(policy_document(
                "* b.example * splice", tls="splice"))
            policy.write_text(text)
            os.kill(os.getpid(), signal.SIGUSR1)
            deadline = time.monotonic() + 5
            while (digest() != inspect_policy_digest(text)
                   and time.monotonic() < deadline):
                time.sleep(0.01)
            os.kill(os.getpid(), signal.SIGTERM)

        saved = {s: signal.getsignal(s)
                 for s in (signal.SIGHUP, signal.SIGTERM, signal.SIGUSR1)}
        self.addCleanup(lambda: [signal.signal(s, h)
                                 for s, h in saved.items()])
        patch = unittest.mock.patch.object
        with patch(mod, "inherited_listening_sockets", return_value=[]), \
                patch(mod, "Listener", Capture), \
                contextlib.redirect_stdout(io.StringIO()):
            poker = threading.Thread(target=poke)
            poker.start()
            rc = mod.main(["x", "--name", "wl", "--policy", str(policy),
                           "--state-dir", d, "--status", str(status),
                           "--record", os.path.join(d, "requests.log")])
            poker.join()
        self.assertEqual(rc, 0)
        self.assertTrue(
            seen["listener"].inspection.policy.listed("b.example"))

    def test_a_hup_or_usr1_before_the_listener_exists_is_ignored(self):
        """logrotate's HUP, or a reload's USR1, can land while the inspector
        is still reading its policy; the default action would end the
        process it meant to keep writing, or reload."""
        mod = _mod()
        for sig in (signal.SIGHUP, signal.SIGUSR1):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))
        during = []

        def load(path):
            during.append(signal.getsignal(signal.SIGHUP))
            during.append(signal.getsignal(signal.SIGUSR1))
            raise ValueError("stop here")

        with unittest.mock.patch.object(mod, "load_policy", load), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = mod.main(["x", "--name", "wl", "--policy", "/unread",
                           "--state-dir", "/unread", "--status", "/unread",
                           "--record", "/unread"])
        self.assertEqual(rc, 1)
        self.assertEqual(during, [signal.SIG_IGN, signal.SIG_IGN])

    def _started(self, extra, **more):
        """main() past the parser, with a Listener that does not accept."""
        mod = _mod()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        seen = {}

        class Capture(Listener):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                seen["listener"] = self

            def accept_loop(self):
                pass

        patch = unittest.mock.patch.object
        with patch(mod, "load_policy",
                   return_value=make_policy(tls="splice")), \
                patch(mod, "build_minter", return_value=None), \
                patch(mod, "inherited_listening_sockets", return_value=[]), \
                patch(mod, "Listener", Capture), \
                contextlib.ExitStack() as stack, \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            for target, value in more.items():
                stack.enter_context(patch(mod, target, value))
            rc = mod.main(["x", "--name", "wl", "--policy", "/unread",
                           "--state-dir", d,
                           "--status", os.path.join(d, "status.json"),
                           "--record", os.path.join(d, "requests.log")]
                          + extra)
        return rc, seen.get("listener"), err.getvalue()

    def test_the_caller_uid_reaches_the_listener(self):
        """The flag is the sidecar's whole reason to exist; a value parsed
        and not handed on is an inspector that refuses the workload it was
        started for, with the unit looking right."""
        rc, listener, _ = self._started(["--caller-uid", "10007"])
        self.assertEqual(rc, 0)
        self.assertEqual(listener._caller_uid, 10007)
        rc, listener, _ = self._started([])
        self.assertEqual(rc, 0)
        self.assertIsNone(listener._caller_uid)

    def test_the_broker_path_reaches_the_upstream(self):
        rc, listener, _ = self._started(
            ["--broker", "unix:/run/moatery/broker.sock"])
        self.assertEqual(rc, 0)
        self.assertEqual(listener.inspection.upstream._broker_endpoint,
                         "/run/moatery/broker.sock")

    def _bound(self):
        sock = socket.socket()
        self.addCleanup(sock.close)
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        return sock

    def test_a_listener_in_this_namespace_starts_on_its_own_table(self):
        sock = self._bound()
        rc, listener, err = self._started(
            [], inherited_listening_sockets=lambda: [sock])
        self.assertEqual(rc, 0, err)
        self.assertIs(listener._peer_tables, peer_identity.OWN_TABLES)

    def test_the_netns_pid_reaches_the_lookup(self):
        """This process's own pid names this namespace, whose table holds
        the listener; the lookups must be handed that table, not the
        default, and the one the start checked, not the same path opened
        again."""
        sock = self._bound()
        pid = os.getpid()
        checked = []

        def listed_in(s, tables):
            checked.append(tables)
            return peer_identity.listed_in(s, tables)

        rc, listener, err = self._started(
            ["--netns-pid", str(pid)],
            inherited_listening_sockets=lambda: [sock],
            listed_in=listed_in,
            namespace_uids=lambda pid: [(524288, 65536)])
        self.assertEqual(rc, 0, err)
        self.assertEqual(listener._peer_tables.directory, f"/proc/{pid}")
        self.assertEqual(len(checked), 1)
        self.assertIs(checked[0], listener._peer_tables)

    def test_a_netns_pid_that_has_exited_refuses_to_start(self):
        sock = self._bound()
        holder = subprocess.Popen(["sleep", "60"])
        holder.kill()
        holder.wait()
        rc, listener, err = self._started(
            ["--netns-pid", str(holder.pid)],
            inherited_listening_sockets=lambda: [sock],
            namespace_uids=lambda pid: [(524288, 65536)])
        self.assertEqual(rc, 1)
        self.assertIsNone(listener)
        self.assertIn("cannot be read", err)

    def test_the_netns_pid_serves_its_namespaces_uids(self):
        """Listeners in the workload's network namespace are reachable only
        from it, so its whole uid range is the workload: its user, and root
        under sudo, which is another uid on the host. The ranges handed on
        are the ones read for that pid."""
        sock = self._bound()
        asked = []
        ranges = [(524288, 1000), (1000, 1), (525289, 64536)]
        rc, listener, err = self._started(
            ["--netns-pid", "4242"],
            inherited_listening_sockets=lambda: [sock],
            listed_in=lambda s, tables: True,
            namespace_uids=lambda pid: asked.append(pid) or ranges)
        self.assertEqual(rc, 0, err)
        self.assertEqual(asked, [4242])
        self.assertEqual(listener._caller_ranges, tuple(ranges))

    def test_the_served_uids_are_logged_with_adjacent_ranges_joined(self):
        mod = _mod()
        self.assertEqual(
            mod.spans([(525288, 64536), (1000, 1), (524288, 1000)]),
            "1000, 524288-589823")
        self.assertEqual(mod.spans([(0, 1), (2, 3)]), "0, 2-4")

    def test_a_told_caller_uid_is_served_alone_under_netns_pid(self):
        sock = self._bound()
        rc, listener, err = self._started(
            ["--netns-pid", "4242", "--caller-uid", "10007"],
            inherited_listening_sockets=lambda: [sock],
            listed_in=lambda s, tables: True,
            namespace_uids=lambda pid: self.fail("the map was read"))
        self.assertEqual(rc, 0, err)
        self.assertIsNone(listener._caller_ranges)
        self.assertEqual(listener._caller_uid, 10007)

    def test_a_namespace_that_cannot_bound_the_uids_refuses_to_start(self):
        """Unreadable, empty, or mapping every uid: none of them names the
        workload, and the last would serve anyone at all."""
        for ranges, said in ((None, "cannot read"),
                             ([], "maps no uid"),
                             ([(0, 4294967295)], "maps every uid")):
            with self.subTest(said=said):
                rc, listener, err = self._started(
                    ["--netns-pid", "4242"],
                    namespace_uids=lambda pid, r=ranges: r)
                self.assertEqual(rc, 1)
                self.assertIsNone(listener)
                self.assertIn(said, err)

    def test_a_listener_the_lookups_cannot_see_refuses_to_start(self):
        """Bound in a container's namespace and started without
        --netns-pid, every caller would be looked up in the wrong table
        and admitted unnamed, by a listener that looks healthy."""
        sock = self._bound()
        rc, listener, err = self._started(
            [], inherited_listening_sockets=lambda: [sock],
            listed_in=lambda s, tables: False)
        self.assertEqual(rc, 1)
        self.assertIsNone(listener)
        self.assertIn("--netns-pid left out", err)
        rc, listener, err = self._started(
            ["--netns-pid", "4242"], inherited_listening_sockets=lambda: [sock],
            listed_in=lambda s, tables: None,
            namespace_uids=lambda pid: [(524288, 65536)])
        self.assertEqual(rc, 1)
        self.assertIsNone(listener)
        self.assertIn("pid 4242", err)
        self.assertIn("cannot be read", err)

    def test_an_unmappable_caller_uid_refuses_to_start(self):
        """The broker's refusal, for the inspector's reason: every
        connection would read as the overflow uid and be dropped as
        foreign, by a listener that is up and writing its status."""
        rc, listener, err = self._started(
            ["--caller-uid", "10007"],
            unmappable_uids=lambda uids, uid_map: list(uids))
        self.assertEqual(rc, 1)
        self.assertIsNone(listener, "the listener was built anyway")
        self.assertIn("10007", err)
        self.assertIn("foreign", err)


class TestTlsPlane(unittest.TestCase):
    """Peek, match, splice -- driven over real sockets, because the plane now
    reads and writes bytes and a mock cannot stand in for one."""

    def _listener(self, hosts):
        mod = _mod()
        out = io.StringIO()
        listener = Listener(
            [], out, policy=_spliced(hosts))
        return mod, listener, out

    def _client(self, payload):
        """A connected socketpair with `payload` already queued from the guest
        side. Returns the end the listener is given."""
        guest, ours = socket.socketpair()
        self.addCleanup(guest.close)
        self.addCleanup(ours.close)
        guest.sendall(payload)
        ours.settimeout(2.0)
        return ours, guest

    def test_an_unreadable_hello_is_a_distinct_reason_from_a_name_miss(self):
        """Both fail the guest's connection identically. An operator with one
        bucket for the two cannot tell a guest reaching for a host it may not
        have from a guest speaking something that is not TLS at the TLS port,
        which is the tunnelling signature."""
        mod, listener, out = self._listener(["example.com"])
        conn, _ = self._client(b"GET / HTTP/1.1\r\n\r\n")
        serve_tls(listener.inspection, conn, _where("tls"))
        unreadable = out.getvalue()

        mod, listener, out = self._listener(["allowed.example"])
        conn, _ = self._client(_hello_bytes(server_name="denied.example"))
        serve_tls(listener.inspection, conn, _where("tls"))
        miss = out.getvalue()

        self.assertIn('reason="not TLS', unreadable)
        self.assertIn("suspect=yes", unreadable)
        self.assertIn("blocked by rule", miss)
        self.assertNotIn("blocked by rule", unreadable)
        self.assertNotIn("not TLS", miss)
        self.assertNotIn("suspect", miss)

    def test_a_hello_with_no_name_is_a_suspect_drop(self):
        """A client given a name sends it. One that sends none reached an
        address, which no list names."""
        _, listener, out = self._listener(["example.com"])
        conn, _ = self._client(_hello_bytes(server_name=None))
        serve_tls(listener.inspection, conn, _where("tls"))
        self.assertIn('suspect=yes reason="no server name', out.getvalue())
        self.assertEqual(listener.status()["suspects"], 1)

    def test_a_hello_cut_short_is_not_suspect(self):
        """A client that gave up, or a network that dropped it: closed
        before the hello, or partway through it until the time ran out."""
        for payload in (b"", _hello_bytes()[:20]):
            with self.subTest(sent=len(payload)):
                _, listener, out = self._listener(["example.com"])
                conn, guest = self._client(payload)
                guest.shutdown(socket.SHUT_WR)
                conn.settimeout(0.3)
                serve_tls(listener.inspection, conn, _where("tls"))
                self.assertIn('reason="ClientHello incomplete',
                              out.getvalue())
                self.assertNotIn("suspect", out.getvalue())
                status = listener.status()
                self.assertEqual(
                    status["drop_reasons"]["ClientHello incomplete"], 1)
                self.assertEqual(status["suspects"], 0)

    def test_an_unlisted_name_never_reaches_an_upstream(self):
        """The drop is the point: a connection that got as far as dialling
        upstream has already told the network which host the guest wanted."""
        _, listener, out = self._listener(["allowed.example"])
        conn, _ = self._client(_hello_bytes(server_name="denied.example"))
        with unittest.mock.patch.object(socket, "create_connection") as dial:
            serve_tls(listener.inspection, conn, _where("tls"))
        dial.assert_not_called()
        self.assertIn("host=denied.example", out.getvalue())

    def test_the_bytes_replayed_upstream_are_the_bytes_read(self):
        """The splice property, and the only test that holds it.

        A ClientHello re-serialised from a parse is a different ClientHello --
        different extension order, different GREASE, a different fingerprint --
        so the server would complete a handshake with a client that is not the
        guest. Byte-identical is the whole claim of `tls = "splice"`.
        """
        mod, listener, _ = self._listener(["example.com"])
        raw = _hello_bytes(_grease_extension())
        conn, guest = self._client(raw)
        upstream, far = socket.socketpair()
        self.addCleanup(upstream.close)
        self.addCleanup(far.close)
        with unittest.mock.patch.object(
                socket, "create_connection", return_value=upstream) as dial:
            # Close the guest end after the hello so the relay ends promptly;
            # the assertion is about what reached the far side first.
            guest.shutdown(socket.SHUT_WR)
            serve_tls(listener.inspection, conn, _where("tls"))
        far.settimeout(2.0)
        self.assertEqual(far.recv(len(raw)), raw)
        host, port = dial.call_args.args[0]
        self.assertEqual((name_at(host), port), ("example.com", 443))

    def test_the_upstream_is_dialled_by_name_not_by_address(self):
        """The address the guest aimed at is this inspector's own
        listener -- the redirect already rewrote it -- so resolving the
        authorised name here is what makes the destination the one the policy
        named rather than one the guest chose."""
        _, listener, _ = self._listener(["*.example.com"])
        conn, guest = self._client(_hello_bytes(server_name="a.example.com"))
        guest.shutdown(socket.SHUT_WR)
        upstream, far = socket.socketpair()
        self.addCleanup(upstream.close)
        self.addCleanup(far.close)
        with unittest.mock.patch.object(
                socket, "create_connection", return_value=upstream) as dial:
            serve_tls(listener.inspection, conn, _where("tls"))
        host, port = dial.call_args.args[0]
        self.assertEqual(name_at(host), "a.example.com")
        self.assertEqual(port, 443)

    def test_an_unreachable_upstream_is_its_own_reason(self):
        """The name does not resolve, for the reason's lookup as well: in
        a hut, whose responder answers every name with a reserved
        address, a real lookup would make it an internal one."""
        _, listener, out = self._listener(["example.com"])
        conn, _ = self._client(_hello_bytes())
        unresolved = OSError("Name or service not known")
        with unittest.mock.patch.object(
                socket, "create_connection", side_effect=unresolved), \
                unittest.mock.patch.object(
                    socket, "getaddrinfo", side_effect=unresolved):
            serve_tls(listener.inspection, conn, _where("tls"))
        self.assertIn("upstream unreachable", out.getvalue())
        self.assertNotIn("blocked by rule", out.getvalue())


class TestPerHostSplice(unittest.TestCase):
    """Splice rules, decided at the ClientHello.

    Every non-HTTP refusal this rung writes tells the operator to write a
    splice rule for the host, so a splice rule has to splice: a remedy the
    listener ignores is worse than no remedy at all.
    """

    def _listener(self, *rules, tls="inspect", default="block"):
        mod = _mod()
        out = io.StringIO()
        listener = Listener(
            [], out, policy=make_policy(*rules, tls=tls, default=default),
            minter=unittest.mock.Mock())
        return mod, listener, out

    def _client(self, payload):
        guest, ours = socket.socketpair()
        self.addCleanup(guest.close)
        self.addCleanup(ours.close)
        guest.sendall(payload)
        ours.settimeout(2.0)
        return ours, guest

    def _hello(self, listener, name):
        """One hello for `name`, with terminating and dialling recorded
        rather than done. (terminate mock, dial mock)."""
        conn, guest = self._client(_hello_bytes(server_name=name))
        guest.shutdown(socket.SHUT_WR)
        upstream, far = socket.socketpair()
        self.addCleanup(upstream.close)
        self.addCleanup(far.close)
        with unittest.mock.patch.object(
                inspect_tls, "_serve_tls_inspect") as term, \
                unittest.mock.patch.object(
                    socket, "create_connection",
                    return_value=upstream) as dial:
            serve_tls(listener.inspection, conn, _where("tls"))
        return term, dial

    def test_the_whole_workload_mode_terminates_nothing(self):
        """Under tls `splice` a splice rule's name is spliced and every
        other name closed at the hello; none reaches the terminating path,
        which has no CA here to answer with."""
        _, listener, out = self._listener("* a.example * splice",
                                          tls="splice")
        term, dial = self._hello(listener, "a.example")
        term.assert_not_called()
        dial.assert_called_once()
        self.assertIn("splice ", out.getvalue())
        term, dial = self._hello(listener, "anything.at.all")
        term.assert_not_called()
        dial.assert_not_called()
        self.assertIn("blocked by rule", out.getvalue())
        self.assertIn('rule="default"', out.getvalue())

    def test_a_splice_rule_is_matched_as_a_pattern(self):
        _, listener, _ = self._listener("* *.golang.org * splice",
                                        "* github.com * allow")
        term, dial = self._hello(listener, "sum.golang.org")
        term.assert_not_called()
        dial.assert_called_once()
        term, dial = self._hello(listener, "github.com")
        term.assert_called_once()

    def test_a_spliced_host_on_a_terminating_listener_is_not_terminated(self):
        mod, listener, out = self._listener("* sum.golang.org * splice")
        conn, guest = self._client(_hello_bytes(server_name="sum.golang.org"))
        guest.shutdown(socket.SHUT_WR)
        upstream, far = socket.socketpair()
        self.addCleanup(upstream.close)
        self.addCleanup(far.close)
        with unittest.mock.patch.object(inspect_tls, "_serve_tls_inspect") as term:
            with unittest.mock.patch.object(
                    socket, "create_connection", return_value=upstream):
                serve_tls(listener.inspection, conn, _where("tls"))
        term.assert_not_called()
        self.assertIn("splice", out.getvalue())
        self.assertIn("host=sum.golang.org", out.getvalue())

    def test_a_spliced_host_under_a_star_filter_is_never_filtered(self):
        """The loader lets a `*` filter stand beside a splice because a
        spliced host is never terminated, so its bodies never reach a
        filter."""
        mod, listener, out = self._listener("* sum.golang.org * splice",
                                            "* * * allow")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        marker = os.path.join(d, "ran")
        run = os.path.join(d, "filter")
        with open(run, "w") as f:
            f.write(f"#!/bin/sh\ntouch {marker}\nexec cat\n")
        os.chmod(run, 0o755)
        filters = os.path.join(d, "filters.json")
        with open(filters, "w") as f:
            json.dump({"filters": [{"host": "*", "run": run}]}, f)
        policy = listener.inspection.policy
        listener.inspection.policy = policy._replace(
            request_filters=load_request_filters(filters, policy))
        conn, guest = self._client(_hello_bytes(server_name="sum.golang.org"))
        guest.shutdown(socket.SHUT_WR)
        upstream, far = socket.socketpair()
        self.addCleanup(upstream.close)
        self.addCleanup(far.close)
        with unittest.mock.patch.object(inspect_tls, "_serve_tls_inspect") as term:
            with unittest.mock.patch.object(
                    socket, "create_connection", return_value=upstream):
                serve_tls(listener.inspection, conn, _where("tls"))
        term.assert_not_called()
        self.assertIn("splice", out.getvalue())
        self.assertFalse(os.path.exists(marker), "the filter ran")

    def test_the_peeked_hello_reaches_the_origin_ONCE_and_unmodified(self):
        """The seam the peek opens, and the one that fails silently.

        On a terminating listener the hello is PEEKED -- it has to be, because
        the splice decision needs the name that is inside it -- so the bytes
        are still on the socket when the relay starts. Replaying `raw` as well
        delivers the hello twice, the origin fails the handshake on the
        duplicate, and the host somebody exempted precisely because it was
        breaking breaks in a new way that looks the same.
        """
        _, listener, _ = self._listener("* example.com * splice")
        raw = _hello_bytes(_grease_extension())
        conn, guest = self._client(raw)
        guest.shutdown(socket.SHUT_WR)
        upstream, far = socket.socketpair()
        self.addCleanup(upstream.close)
        self.addCleanup(far.close)
        with unittest.mock.patch.object(
                socket, "create_connection", return_value=upstream):
            serve_tls(listener.inspection, conn, _where("tls"))
        far.settimeout(2.0)
        upstream.close()
        received = b""
        while True:
            try:
                chunk = far.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            received += chunk
        self.assertEqual(received, raw)

    def test_a_spelling_is_matched_normalised_and_reaches_the_origin_raw(self):
        """Pinned, and documented in POLICY.md: the policy and the dial use
        the normalised name, and the origin reads the guest's own bytes. A
        front that serves `Allowed.Example.` as another name serves what
        `Host` could already ask it for."""
        _, listener, out = self._listener("* allowed.example * splice")
        raw = _hello_bytes(server_name="Allowed.Example.")
        conn, guest = self._client(raw)
        guest.shutdown(socket.SHUT_WR)
        upstream, far = socket.socketpair()
        self.addCleanup(upstream.close)
        self.addCleanup(far.close)
        with unittest.mock.patch.object(
                socket, "create_connection", return_value=upstream) as dial:
            serve_tls(listener.inspection, conn, _where("tls"))
        host, port = dial.call_args.args[0]
        self.assertEqual((name_at(host), port),
                         ("allowed.example", TLS.guest_port))
        self.assertIn("host=allowed.example", out.getvalue())
        far.settimeout(2.0)
        upstream.close()
        self.assertIn(b"Allowed.Example.", far.recv(65536))

    def test_a_name_with_two_trailing_dots_is_refused_not_matched(self):
        """One root dot stripped at the hello and another at every match
        would admit `allowed.example..`, then dial and log it as
        `allowed.example.`."""
        _, listener, out = self._listener("* allowed.example * splice",
                                          tls="splice")
        conn, guest = self._client(_hello_bytes(
            server_name="allowed.example.."))
        guest.shutdown(socket.SHUT_WR)
        with unittest.mock.patch.object(socket, "create_connection") as dial:
            serve_tls(listener.inspection, conn, _where("tls"))
        dial.assert_not_called()
        self.assertIn("empty label", out.getvalue())

    def test_a_host_no_splice_rule_covers_is_still_terminated(self):
        _, listener, _ = self._listener("* a.example * splice",
                                        "* b.example * allow")
        term, dial = self._hello(listener, "b.example")
        term.assert_called_once()
        self.assertEqual(term.call_args.args[3], "b.example")
        self.assertEqual(term.call_args.args[4],
                         Rule("*", "b.example", "*", "allow"))

    def test_a_block_inside_a_splice_refuses_that_name_and_splices_the_rest(
            self):
        """`* tracking.apple.com * block` beside `* *.apple.com * splice`:
        the block is decided at the hello too, and handed to the
        terminating path, which bumps it with the block's status -- a
        refusal the guest can read, where a splice of it would have
        reached the origin. Every other name under the splice is
        spliced."""
        _, listener, _ = self._listener("* *.apple.com * splice",
                                        "* tracking.apple.com * block")
        term, dial = self._hello(listener, "tracking.apple.com")
        dial.assert_not_called()
        term.assert_called_once()
        self.assertEqual(term.call_args.args[4],
                         Rule("*", "tracking.apple.com", "*", "block", 403))
        term, dial = self._hello(listener, "gs.apple.com")
        term.assert_not_called()
        dial.assert_called_once()

    def test_the_document_carries_the_splice_rules_through(self):
        """Both halves against each other, not against a literal: a listener
        reading a key the helper does not write splices nothing while the
        config says it does. Under either tls the rule is the file's."""
        for tls in ("inspect", "splice"):
            with self.subTest(tls=tls):
                d = tempfile.mkdtemp()
                self.addCleanup(shutil.rmtree, d)
                path = os.path.join(d, "inspect.json")
                with open(path, "w") as f:
                    json.dump(policy_document("* sum.golang.org * splice",
                                              tls=tls), f)
                self.assertEqual(load_policy(path).splice_hosts,
                                 ("sum.golang.org",))


class TestTheOffer(unittest.TestCase):

    def test_both_legs_are_offered_http11_alone(self):
        """The requests are read as HTTP/1.1 (TestBothLegsAreHttp11 has the
        handshakes), so this is the one offer that can be made."""
        self.assertEqual(UPSTREAM_ALPN, ("http/1.1",))


class TestLogInjection(unittest.TestCase):
    """A name the guest wrote must not be able to write a line of this log.

    The log is the operator's evidence, and it is line-oriented: a bare LF
    inside a name ends the record journald stores and makes what follows a
    second, fabricated entry that reads exactly like one this program emitted.
    A guest that can forge `splice plane=tls ... host=github.com` can forge the
    record of a decision that never happened.

    The cleartext plane already refuses the whole control class in
    `_reject_controls`, for the smuggling reason. These are the other two
    readers of a guest-written name.
    """

    def _listener(self, hosts):
        mod = _mod()
        out = io.StringIO()
        listener = Listener(
            [], out, policy=_spliced(hosts))
        return mod, listener, out

    _forged = "evil.example\nsplice plane=tls local=127.0.0.1:1 " \
              "peer=127.0.0.1:2 host=allowed.example"

    def test_an_sni_with_a_newline_is_not_a_readable_name(self):
        with self.assertRaises(HelloUnreadable):
            read_client_hello(
                _FakeSocket([_hello_bytes(server_name=self._forged)]))

    def test_a_forged_sni_writes_exactly_one_line_and_not_the_forged_one(self):
        """The end-to-end property, over the plane rather than the parser: one
        connection, one record, and the record is a refusal."""
        _, listener, out = self._listener(["allowed.example"])
        guest, ours = socket.socketpair()
        self.addCleanup(guest.close)
        self.addCleanup(ours.close)
        guest.sendall(_hello_bytes(server_name=self._forged))
        ours.settimeout(2.0)
        serve_tls(listener.inspection, ours, _where("tls"))
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 1, lines)
        self.assertIn('suspect=yes reason="malformed ClientHello', lines[0])
        self.assertNotIn("splice", lines[0])

    def test_the_refusal_does_not_quote_the_name_it_refuses(self):
        """Naming the character is the diagnosis; echoing the name would put
        the injected bytes into the record the refusal exists to protect."""
        _, listener, out = self._listener(["allowed.example"])
        guest, ours = socket.socketpair()
        self.addCleanup(guest.close)
        self.addCleanup(ours.close)
        guest.sendall(_hello_bytes(server_name=self._forged))
        ours.settimeout(2.0)
        serve_tls(listener.inspection, ours, _where("tls"))
        self.assertNotIn("evil.example", out.getvalue())
        self.assertIn(json.dumps(repr("\n"))[1:-1], out.getvalue())

    def test_a_forged_sni_never_reaches_the_status_document(self):
        """`unlisted_names` is rendered by diagnose, so a name that got as far
        as being counted is a name that got as far as the operator."""
        _, listener, _ = self._listener(["allowed.example"])
        guest, ours = socket.socketpair()
        self.addCleanup(guest.close)
        self.addCleanup(ours.close)
        guest.sendall(_hello_bytes(server_name=self._forged))
        ours.settimeout(2.0)
        serve_tls(listener.inspection, ours, _where("tls"))
        snapshot = json.dumps(
            listener.inspection.counters.snapshot(open_now=0, refused=0))
        self.assertNotIn("evil.example", snapshot)

    _field_forged = "a reason='allowed' .example.com"

    def test_an_sni_a_wildcard_admits_cannot_forge_a_field(self):
        """Printable is not enough. `*` matches a space and a quote, so
        `*.example.com` admitted this name, and it went into the `splice`
        line whole: a second `reason=` the reader takes for ours."""
        _, listener, out = self._listener(["*.example.com"])
        guest, ours = socket.socketpair()
        self.addCleanup(guest.close)
        self.addCleanup(ours.close)
        guest.sendall(_hello_bytes(server_name=self._field_forged))
        ours.settimeout(2.0)
        serve_tls(listener.inspection, ours, _where("tls"))
        self.assertIn("malformed ClientHello", out.getvalue())
        self.assertNotIn("allowed", out.getvalue())

    def test_every_character_no_name_has_is_refused(self):
        for ch in (" ", "'", '"', "#", "/", "*", "@", "=", ","):
            with self.subTest(ch=ch):
                with self.assertRaises(HelloUnreadable):
                    read_client_hello(
                        _FakeSocket([_hello_bytes(
                            server_name=f"a{ch}b.example")]))

    def test_an_ordinary_name_in_any_case_still_parses(self):
        hello = read_client_hello(
            _FakeSocket([_hello_bytes(server_name="Svc_1.Example-A.com.")]))
        self.assertEqual(hello.server_name, "Svc_1.Example-A.com.")

    def test_every_control_character_is_refused_not_only_the_newline(self):
        """LF is the one that forges a record; CR, NUL and DEL are refused with
        it because a field with any of them has no reading both ends share."""
        for ch in ("\n", "\r", "\x00", "\x7f", "\t", "\x1b"):
            with self.subTest(ch=ch):
                with self.assertRaises(HelloUnreadable):
                    read_client_hello(
                        _FakeSocket([_hello_bytes(
                            server_name=f"a{ch}b.example")]))

    def test_a_name_with_whitespace_at_either_end_is_refused(self):
        """Checked as sent: normalising strips it, and a spliced origin
        gets the name with it."""
        for name in (" a.example", "a.example ", "a.example. "):
            with self.subTest(name=name):
                with self.assertRaises(HelloUnreadable):
                    read_client_hello(
                        _FakeSocket([_hello_bytes(server_name=name)]))

    def test_a_name_with_an_empty_label_is_refused(self):
        for name in ("a.example..", "a..example", ".a.example", "."):
            with self.subTest(name=name):
                with self.assertRaisesRegex(HelloUnreadable, "empty label"):
                    read_client_hello(
                        _FakeSocket([_hello_bytes(server_name=name)]))

    def test_an_address_spelt_otherwise_is_refused(self):
        """A spliced name is dialled as the resolver reads it, so a rule
        naming the address must be the one spelling that reaches it."""
        for name in ("2130706433", "127.1", "0x7f.0.0.1."):
            with self.subTest(name=name):
                with self.assertRaisesRegex(HelloUnreadable,
                                            "spelt otherwise"):
                    read_client_hello(
                        _FakeSocket([_hello_bytes(server_name=name)]))
        hello = read_client_hello(
            _FakeSocket([_hello_bytes(server_name="127.0.0.1")]))
        self.assertEqual(hello.server_name, "127.0.0.1")

    def test_an_ordinary_name_still_reads(self):
        """The guard must not cost the names that are not attacks."""
        hello = read_client_hello(
            _FakeSocket([_hello_bytes(server_name="Fine-Name.EXAMPLE.com")]))
        self.assertEqual(hello.server_name, "Fine-Name.EXAMPLE.com")


_OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"


class _CleartextRig(unittest.TestCase):
    """Drives one guest connection through the cleartext plane over real
    sockets. A mock cannot stand in for a socket here: the whole unit is about
    where one message ends and the next begins in a byte stream.
    """

    def _pair(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.settimeout(2.0)
        b.settimeout(2.0)
        return a, b

    def _run(self, hosts, request_bytes, responses=(), policy=None):
        """Serve `request_bytes` under a policy splicing `hosts`, which on
        port 80 allows them and nothing else.

        `policy` overrides the whole document, for the cases whose subject
        is a rule of another shape.

        Returns (log, what the guest was sent, [(dialled address, bytes the
        upstream received)]). Each dialled upstream is a socketpair whose far
        end is pre-loaded with the matching entry of `responses`, so the
        response is already waiting when the relay comes to read it. An
        entry that is a list is answered one response per request head
        instead, as an origin does: pre-loaded, the second response would
        be unasked bytes, and the pool redials a connection holding them.
        """
        out = io.StringIO()
        listener = Listener(
            [], out,
            policy=policy or _spliced(hosts))
        ours, guest = self._pair()
        guest.sendall(request_bytes)
        guest.shutdown(socket.SHUT_WR)
        dialled = []

        def dial(addr, timeout=None):
            near, far = self._pair()
            index = len(dialled)
            answers = responses[index] if index < len(responses) else b""
            if isinstance(answers, bytes):
                far.sendall(answers)
                answers = []
            # Drained CONCURRENTLY, not after the fact. The relay sends a
            # request body upstream before it reads the response, so an
            # upstream nobody is reading fills its socket buffer and the send
            # blocks -- which is a property of this rig's socketpair, not of
            # the listener, but it caps every body the rig can carry at one
            # buffer and looks exactly like a relay defect.
            buf = bytearray()
            pump = threading.Thread(target=_pump, args=(far, buf, answers),
                                    daemon=True)
            pump.start()
            dialled.append(((name_at(addr[0]), addr[1]), buf, pump))
            return near

        # The relay moves an upstream onto RELAY_IDLE_TIMEOUT, which is a
        # tunnel bound and two minutes long. A test whose upstream is silent
        # would wait all of it, so the rig shortens both numbers -- one place,
        # not a sleep-shaped constant in every case.
        with unittest.mock.patch.object(
                socket, "create_connection", side_effect=dial), \
                unittest.mock.patch.object(
                    egress_relay, "RELAY_IDLE_TIMEOUT", 2.0), \
                unittest.mock.patch.object(
                    egress_relay, "CONNECTION_TIMEOUT", 2.0):
            serve_cleartext(listener.inspection, ours, _where("cleartext"))
        ours.close()
        for _, _, pump in dialled:
            pump.join(timeout=3.0)
        return (out.getvalue(), _read_all(guest),
                [(addr, bytes(buf)) for addr, buf, _ in dialled])


def _pump(sock, buf, answers=()):
    """Everything `sock` receives, into `buf`; each of `answers` sent once
    one more request head has arrived. The requests that use `answers`
    carry no body."""
    answers = list(answers)
    sent = 0
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                return
            buf += chunk
            while answers and buf.count(b"\r\n\r\n") > sent:
                sock.sendall(answers.pop(0))
                sent += 1
    except (TimeoutError, OSError):
        return


def _read_all(sock):
    out = b""
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                return out
            out += chunk
    except (TimeoutError, OSError):
        return out


class TestNamedIsAskedWhereThereIsNoRequest(unittest.TestCase):
    """`named` is not `decide` with the arguments left off.

    `decide` answers "what happens to this request"; `named` is asked about
    a terminated connection that never carried a request at all, and
    answers the operator's question instead -- did rules written for this
    very name never get to run? A name only a pattern matches has no rule
    of its own to have missed, and its remedy deletes nothing.
    """

    def test_a_name_a_rule_has_as_its_host_is_named(self):
        self.assertTrue(make_policy("GET a.example /v1/* allow").named(
            "a.example"))

    def test_a_name_only_a_pattern_matches_is_not(self):
        policy = make_policy("GET *.example /v1/* allow", "* * * allow")
        self.assertFalse(policy.named("a.example"))

    def test_no_rules_at_all_names_nothing(self):
        self.assertFalse(make_policy(default="allow").named("a.example"))

    def test_it_does_not_care_what_the_rule_decides(self):
        """A name whose only rule blocks one path is named just as much as
        one allowed everything. The figure is about rules EXISTING, not
        about what they say."""
        policy = make_policy("POST a.example /v1/only block")
        self.assertTrue(policy.named("a.example"))
        self.assertTrue(policy.decide("GET", "a.example", "/other").blocked)


class TestARefusalSaysNothingOfTheInspector(_CleartextRig):
    """Every answer the cleartext plane writes itself is an origin's answer.

    The body of a 400 was the parser's own sentence. A guest sending one
    malformed request read "this listener is transparent" or "a version we
    relay" and learnt that its traffic is inspected, before it had looked
    at a certificate. The sentence is for the operator and goes to the
    journal; the guest gets the status, its phrase and a `Date`.
    """

    def test_a_connect_gets_a_bare_400(self):
        log, got, ups = self._run(
            ["a.example"],
            b"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n")
        self.assertEqual(ups, [])
        assert_bare_refusal(self, got, 400, "Bad Request")
        self.assertIn("transparent", log)

    def test_a_request_with_no_host_gets_a_bare_400(self):
        log, got, _ = self._run(["a.example"], b"GET / HTTP/1.1\r\n\r\n")
        assert_bare_refusal(self, got, 400, "Bad Request")
        self.assertIn("Host headers", log)

    def test_an_unlisted_host_gets_a_bare_403(self):
        _, got, _ = self._run(
            ["a.example"], b"GET / HTTP/1.1\r\nHost: b.example\r\n\r\n")
        assert_bare_refusal(self, got, 403, "Forbidden")


class TestPolicyEnforcement(_CleartextRig):
    """Rules applied to a real request, over real sockets.

    The cleartext plane because it is the same request loop the terminated
    plane runs -- `_serve_one_request` is shared -- and it can be driven
    without a handshake. `dialled` empty is the claim that matters for a
    refusal: nothing of the request reached an origin.
    """

    def _policy(self, *rules, **kwargs):
        return make_policy(*rules, tls="inspect", **kwargs)

    def _get(self, target="/", host="a.example", method="GET"):
        return (f"{method} {target} HTTP/1.1\r\nHost: {host}\r\n"
                f"\r\n").encode()

    def test_an_allowed_method_and_path_is_forwarded_naming_its_rule(self):
        log, _, dialled = self._run(
            [], self._get("/v2/thing"), (_OK,),
            policy=self._policy("GET a.example /v2/* allow"))
        self.assertIn("forward", log)
        self.assertIn('rule="GET a.example /v2/*"', log)
        self.assertEqual(len(dialled), 1)

    def test_a_method_no_rule_allows_is_blocked_by_default(self):
        log, sent, dialled = self._run(
            [], self._get("/v2/thing", method="DELETE"),
            policy=self._policy("GET a.example /v2/* allow"))
        self.assertIn(DROP_BLOCKED, log)
        self.assertIn('rule="default"', log)
        self.assertIn(b"403", sent)
        self.assertEqual(dialled, [],
                         "a refused request must never reach an origin")

    def test_a_lowercase_method_is_refused_before_the_policy(self):
        """The rules match methods uppercased; the framing knows HEAD by
        its spelling. A `head` a rule allows as HEAD would be framed as a
        request whose response has a body, and wait on one that never
        comes."""
        for method in ("head", "get", "Get"):
            with self.subTest(method=method):
                _, sent, dialled = self._run(
                    [], self._get("/v2/thing", method=method), (_OK,),
                    policy=self._policy("GET a.example /v2/* allow",
                                        "HEAD a.example /v2/* allow"))
                self.assertIn(b"400", sent)
                self.assertEqual(dialled, [])

    def test_a_path_no_rule_allows_is_a_403(self):
        log, sent, dialled = self._run(
            [], self._get("/admin"),
            policy=self._policy("GET a.example /v2/* allow"))
        self.assertIn(DROP_BLOCKED, log)
        self.assertIn(b"403", sent)
        self.assertEqual(dialled, [])

    def test_the_journal_names_the_rule_and_the_guest_is_told_neither(self):
        """DISTINCT FOR THE OPERATOR, in the journal -- which rule blocked
        is the one fact a working policy is debugged by. The GUEST is told
        nothing of it: a block by a rule and one by `default` carry an
        identical bare 403 that names no host, no rule and no policy."""
        policy = self._policy("* a.example /admin block",
                              "* a.example * allow")
        ruled, sent_ruled, _ = self._run(
            [], self._get("/admin"), policy=policy)
        unlisted, sent_unlisted, _ = self._run(
            [], self._get("/", host="c.example"), policy=policy)
        self.assertIn('rule="* a.example /admin"', ruled)
        self.assertNotIn('rule="default"', ruled)
        self.assertIn('rule="default"', unlisted)
        body_ruled = sent_ruled.split(b"\r\n\r\n", 1)[1]
        body_unlisted = sent_unlisted.split(b"\r\n\r\n", 1)[1]
        self.assertEqual(body_ruled, body_unlisted)
        for body in (sent_ruled, sent_unlisted):
            for leak in (b"egress", b"rule", b"policy", b"moatery"):
                self.assertNotIn(leak, body)

    def test_a_block_s_status_is_the_answer_and_nothing_goes_up(self):
        """The telemetry case. `block 202` tells the client its data
        arrived, so it neither retries nor queues it, and the fake origin
        sees no connection at all -- not a head, not a byte of the body."""
        body = b'{"logs": ["secret"]}'
        request = (b"POST /api/v2/logs HTTP/1.1\r\n"
                   b"Host: http-intake.logs.us5.datadoghq.com\r\n"
                   b"Content-Length: %d\r\n\r\n" % len(body)) + body
        log, sent, dialled = self._run(
            [], request, (_OK,), policy=self._policy(
                "POST *.datadoghq.com /api/v2/logs block 202",
                default="allow"))
        self.assertEqual(dialled, [], "a blocked request reached an origin")
        self.assertTrue(sent.startswith(b"HTTP/1.1 202 Accepted\r\n"), sent)
        self.assertTrue(sent.endswith(b"\r\n\r\nAccepted\n"), sent)
        self.assertIn('rule="POST *.datadoghq.com /api/v2/logs"', log)
        self.assertIn(DROP_BLOCKED, log)

    def test_a_204_block_is_answered_with_no_body(self):
        """A 204 has no body and no Content-Length, so a client reading
        one reads the next response where it begins."""
        log, sent, dialled = self._run(
            [], self._get("/beacon"), (_OK,),
            policy=self._policy("GET a.example /beacon block 204",
                                default="allow"))
        self.assertEqual(dialled, [])
        head, _, rest = sent.partition(b"\r\n\r\n")
        self.assertTrue(head.startswith(b"HTTP/1.1 204 No Content"), head)
        self.assertNotIn(b"Content-Length", head)
        self.assertEqual(rest, b"")

    def test_a_name_s_rules_outrank_a_broader_pattern_on_a_live_request(
            self):
        """Host first, driven rather than asserted about a matcher.

        `*.example` allows everything for an unrelated reason. Beside it,
        a.example's own rules decide every request to a.example that they
        match, so `* a.example * block` closes what the pattern would open
        -- with a 403 rather than a 200 -- while the pattern still decides
        b.example."""
        policy = self._policy("* *.example * allow",
                              "GET a.example /v2/* allow",
                              "* a.example * block")
        log, sent, dialled = self._run(
            [], self._get("/admin"), (_OK,), policy=policy)
        self.assertIn('rule="* a.example *"', log)
        self.assertIn(b"403", sent)
        self.assertEqual(dialled, [])
        log, _, dialled = self._run(
            [], self._get("/v2/x"), (_OK,), policy=policy)
        self.assertIn('rule="GET a.example /v2/*"', log)
        self.assertEqual(len(dialled), 1)
        log, _, dialled = self._run(
            [], self._get("/admin", host="b.example"), (_OK,),
            policy=policy)
        self.assertIn('rule="* *.example *"', log)
        self.assertEqual(len(dialled), 1)

    def test_a_name_no_rule_matches_is_decided_by_default(self):
        log, _, dialled = self._run(
            [], self._get("/anything", host="b.example"), (_OK,),
            policy=self._policy("GET a.example /v2/* allow",
                                default="allow"))
        self.assertIn("forward", log)
        self.assertIn('rule="default"', log)
        self.assertEqual(len(dialled), 1)

    def test_rules_match_the_path_alone_and_not_the_query(self):
        """Both readings are defensible and silence picks the worse one:
        matching the full target denies `/v1/messages?stream=true` for a reason
        the operator cannot see anywhere in their config."""
        log, _, dialled = self._run(
            [], self._get("/v1/messages?stream=true", method="POST"), (_OK,),
            policy=self._policy("POST a.example /v1/messages allow"))
        self.assertIn("forward", log)
        self.assertEqual(len(dialled), 1)

    def test_the_path_matched_is_the_NORMALISED_one(self):
        """Normalisation runs ahead of the matcher precisely for this:
        `/v2/../admin` matches `/v2/*` as written and resolves at the origin to
        `/admin`."""
        log, sent, dialled = self._run(
            [], self._get("/v2/../admin"),
            policy=self._policy("GET a.example /v2/* allow"))
        self.assertIn(DROP_BLOCKED, log)
        self.assertIn(b"403", sent)
        self.assertEqual(dialled, [])

    def test_an_encoded_slash_both_readings_allow_is_forwarded(self):
        for path in ("*", "/v2/*"):
            with self.subTest(path=path):
                log, _, dialled = self._run(
                    [], self._get("/v2/a%2Fb"), (_OK,),
                    policy=self._policy(f"GET a.example {path} allow"))
                self.assertIn("forward", log)
                self.assertEqual(len(dialled), 1)

    def test_an_encoded_slash_one_reading_allows_is_a_403(self):
        """The origin picks the reading, so a rule naming one spelling has
        not decided the other. The refusal names its host and both rules,
        which a refusal of the head could not."""
        for target, path in (("/x%2Fy", "/x%2Fy"),
                             ("/x%2Fy", "/x/y"),
                             ("/@types%2Fnode", "/@types/*")):
            with self.subTest(target=target, path=path):
                log, sent, dialled = self._run(
                    [], self._get(target),
                    policy=self._policy(f"GET a.example {path} allow"))
                self.assertIn(DROP_READINGS_SPLIT, log)
                self.assertIn("host=a.example", log)
                self.assertIn("rule_split=", log)
                self.assertIn(b"403", sent)
                self.assertEqual(dialled, [])

    def test_an_escape_of_a_blocked_path_s_character_never_reaches_it(self):
        """An origin that decodes `%3A` before it routes serves this as
        the blocked path, which the allow above it decides as sent."""
        policy = self._policy("* a.example /v1/* allow",
                              "POST a.example /v1/models/m:generate block")
        log, sent, dialled = self._run(
            [], self._get("/v1/models/m%3agenerate", method="POST"),
            policy=policy)
        self.assertIn(DROP_READINGS_SPLIT, log)
        self.assertIn('rule_split="POST a.example /v1/models/m:generate"',
                      log)
        self.assertIn(b"403", sent)
        self.assertEqual(dialled, [])

    def test_a_head_where_a_get_rule_blocks_never_reaches_the_origin(self):
        """Many origins run HEAD as GET, side effects included, so a GET
        block holds for HEAD; HEAD where GET is allowed is served."""
        policy = self._policy("GET a.example /admin/* block",
                              default="allow")
        log, sent, dialled = self._run(
            [], self._get("/admin/x", method="HEAD"), policy=policy)
        self.assertIn(DROP_READINGS_SPLIT, log)
        self.assertIn('rule_split="GET a.example /admin/*"', log)
        self.assertIn(b"403", sent)
        self.assertEqual(dialled, [])
        log, _, dialled = self._run(
            [], self._get("/x", method="HEAD"), (_OK,), policy=policy)
        self.assertIn("forward", log)
        self.assertEqual(len(dialled), 1)

    def test_a_method_override_never_reaches_the_origin(self):
        """A POST naming DELETE in an override header is run as DELETE by
        an origin that honours it; without one it is served."""
        policy = self._policy("* a.example /repo/* allow",
                              "DELETE a.example /repo/* block")
        override = (b"POST /repo/x HTTP/1.1\r\nHost: a.example\r\n"
                    b"X-HTTP-Method-Override: DELETE\r\n\r\n")
        log, sent, dialled = self._run([], override, policy=policy)
        self.assertIn(DROP_READINGS_SPLIT, log)
        self.assertIn(b"403", sent)
        self.assertEqual(dialled, [])
        log, _, dialled = self._run(
            [], self._get("/repo/x", method="POST"), (_OK,), policy=policy)
        self.assertIn("forward", log)
        self.assertEqual(len(dialled), 1)

    def test_two_rules_deciding_the_readings_alike_forward(self):
        log, _, dialled = self._run(
            [], self._get("/x%2Fy"), (_OK,),
            policy=self._policy("GET a.example /x%2Fy allow",
                                "GET a.example /x/y allow"))
        self.assertIn("forward", log)
        self.assertIn('rule="GET a.example /x%2Fy"', log)
        self.assertIn('rule_split="GET a.example /x/y"', log)
        self.assertEqual(len(dialled), 1)

    def test_a_rule_of_every_method_and_path_allows_anything_on_its_host(
            self):
        """The whole-host rule, which still enforces Host binding and
        nothing else."""
        log, _, dialled = self._run(
            [], self._get("/anything", method="DELETE"), (_OK,),
            policy=self._policy("* a.example * allow"))
        self.assertIn("forward", log)
        self.assertEqual(len(dialled), 1)

    def test_each_rule_decides_its_own_requests_on_one_host(self):
        policy = self._policy("POST a.example /v1/messages allow",
                              "GET a.example /v1/models/* allow")
        for method, target in (("POST", "/v1/messages"),
                               ("GET", "/v1/models/x"),
                               ("GET", "/v1/models")):
            log, _, dialled = self._run(
                [], self._get(target, method=method), (_OK,), policy=policy)
            self.assertIn("forward", log, (method, target))
        log, _, dialled = self._run(
            [], self._get("/v1/models", method="POST"), policy=policy)
        self.assertIn(DROP_BLOCKED, log)
        self.assertEqual(dialled, [])

    def test_each_decision_s_reason_is_one_the_counters_know(self):
        out = io.StringIO()
        listener = Listener([], out, policy=self._policy())
        for reason in (DROP_BLOCKED, DROP_READINGS_SPLIT):
            listener.inspection.counters.record_drop(reason, "a.example")
        snap = listener.inspection.counters.snapshot(open_now=0, refused=0)
        for reason in (DROP_BLOCKED, DROP_READINGS_SPLIT):
            self.assertEqual(snap["drop_reasons"][reason], 1, reason)
        self.assertNotIn(DROP_UNCLASSIFIED, snap.get("drop_reasons", {}))


class TestCleartextAuthorisation(unittest.TestCase):
    """The name that authorises, and the answer a refusal gets.

    Unlike 443 a status is speakable here -- there is no session for the guest
    to be inside -- so a refused request gets a real 403 rather than a
    connection that closed for reasons it cannot see. The body is generic: the
    host and the reason go to the operator's journal, not to the guest.
    """

    _run = _CleartextRig._run
    _pair = _CleartextRig._pair

    def test_an_allowed_host_is_relayed_to_an_upstream_dialled_by_name(self):
        log, got, ups = self._run(["a.example"],
                                  b"GET /p HTTP/1.1\r\nHost: a.example\r\n\r\n",
                                  [_OK])
        self.assertEqual([addr for addr, _ in ups], [("a.example", 80)])
        self.assertIn(b"GET /p HTTP/1.1", ups[0][1])
        self.assertIn(b"HTTP/1.1 200 OK", got)
        self.assertIn("forward", log)

    def test_what_the_guest_wrote_cannot_forge_a_field(self):
        """A refusal repeats what it could not read: in a single-quoted
        field a quote in it would close the field, and the rest would read
        as fields of the line's own."""
        import shlex
        log, _, _ = self._run(
            ["good.example"],
            b"GET / HTTP/1.1\r\nHost: good.example:1' host=evil.example "
            b"x='\r\n\r\n")
        fields = shlex.split(log.splitlines()[0])
        self.assertFalse([f for f in fields if f.startswith("host=")],
                         fields)
        self.assertIn("host=evil.example", fields[-1])

    def test_an_unlisted_host_gets_a_generic_403_and_no_upstream(self):
        log, got, ups = self._run(
            ["a.example"], b"GET / HTTP/1.1\r\nHost: denied.example\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertIn(b"HTTP/1.1 403 Forbidden", got)
        # The refused host is named for the operator, in the journal -- never in
        # the guest-facing body, which would tell the guest it is filtered.
        self.assertNotIn(b"denied.example", got)
        self.assertNotIn(b"moatery", got)
        self.assertIn('host=denied.example method=GET rule="default" '
                      'reason="blocked by rule"', log)

    def test_the_matcher_is_the_one_the_tls_plane_uses(self):
        """One matcher, not two. The apex trap has to be preserved here for
        the same reason it is preserved there: `*.example.com` does not
        match `example.com`, and a plane that widened it would grant every
        existing config a destination its operator did not write down."""
        _, got, ups = self._run(
            ["*.example.com"], b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertIn(b"403", got)
        _, _, ups = self._run(
            ["*.example.com"],
            b"GET / HTTP/1.1\r\nHost: A.Example.Com.:80\r\n\r\n", [_OK])
        self.assertEqual([addr for addr, _ in ups], [("a.example.com", 80)])

    def test_an_absolute_form_target_does_not_reach_upstream_unnormalised(self):
        """Legal HTTP/1.1, and one line of guest input. It moves the
        authorising name out of the Host header -- which RFC 9110 then says to
        ignore -- so a plane that read Host and forwarded the target verbatim
        would authorise one host and fetch from another."""
        _, _, ups = self._run(
            ["a.example"],
            b"GET http://a.example/p?q=1 HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            [_OK])
        self.assertEqual([addr for addr, _ in ups], [("a.example", 80)])
        sent = ups[0][1]
        self.assertIn(b"GET /p?q=1 HTTP/1.1\r\n", sent)
        self.assertNotIn(b"http://", sent)
        self.assertIn(b"Host: a.example\r\n", sent)
        self.assertNotIn(b"evil.example", sent)

    def test_the_absolute_form_authority_is_what_is_authorised(self):
        """The other direction of the same trap: a Host header naming an
        allowed host does not authorise an absolute-form target that names
        another one."""
        log, got, ups = self._run(
            ["a.example"],
            b"GET http://denied.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertIn("host=denied.example", log)
        self.assertIn(b"403", got)

    def test_an_authority_naming_another_port_is_refused(self):
        """This plane is reached by a redirect keyed on `tcp dport 80` and it
        dials port 80. Ignoring the port would mean authorising and dialling
        one thing while telling the origin another, which is how a vhost
        decision gets made on a port nobody connected to."""
        log, _, ups = self._run(
            ["a.example"],
            b"GET / HTTP/1.1\r\nHost: a.example:8080\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertIn("only ever reaches port 80", log)

    def test_a_host_a_wildcard_admits_cannot_forge_a_field(self):
        """`*` matches a space and a quote, so `*.example.com` admitted this
        Host, which was dialled, sent upstream and written into the journal
        line whole -- where it is a second `reason=`."""
        log, got, ups = self._run(
            ["*.example.com"],
            b"GET / HTTP/1.1\r\nHost: a reason='allowed' .example.com"
            b"\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertNotIn("allowed", log)
        self.assertIn(b"400", got)

    def test_an_authority_with_a_character_no_name_has_is_refused(self):
        for authority in ("a b.example", "a'b.example", "a#b.example",
                          "a*b.example", "a/b.example", "[::1%25eth0]",
                          "[not-an-address]"):
            with self.subTest(authority=authority):
                with self.assertRaises(RequestUnreadable):
                    host_from_authority(authority)

    def test_an_authority_with_an_empty_label_is_refused(self):
        for authority in ("a.example..", "a..example:80", ".a.example"):
            with self.subTest(authority=authority):
                with self.assertRaisesRegex(RequestUnreadable, "empty label"):
                    host_from_authority(authority)

    def test_an_address_spelt_otherwise_is_refused(self):
        for authority in ("127.1", "2130706433:80", "0x7f.0.0.1",
                          "0177.0.0.1", "0"):
            with self.subTest(authority=authority):
                with self.assertRaisesRegex(RequestUnreadable,
                                            "spelt otherwise"):
                    host_from_authority(authority)
        self.assertEqual(host_from_authority("127.0.0.1:80").host,
                         "127.0.0.1")

    def test_a_block_of_an_address_holds_for_its_every_spelling(self):
        """The resolver dials 2852039166 as 169.254.169.254, which the
        rule names, so the name the rule cannot match is refused, 400,
        and never dialled."""
        policy = make_policy("* 169.254.169.254 * block", default="allow",
                             tls="inspect")
        for host, status in (("169.254.169.254", b"403"),
                             ("2852039166", b"400"),
                             ("169.254.43518", b"400"),
                             ("0xa9fea9fe", b"400")):
            with self.subTest(host=host):
                _, got, ups = self._run(
                    [], b"GET /latest/meta-data/ HTTP/1.1\r\nHost: "
                    + host.encode() + b"\r\n\r\n", [_OK], policy=policy)
                self.assertEqual(ups, [])
                self.assertTrue(got.startswith(b"HTTP/1.1 " + status), got)

    def test_an_ipv6_literal_authority_is_refused(self):
        for authority in ("[2001:db8::1]", "[2001:DB8::1]:80", "[::1",
                          "[::ffff:10.0.0.1]"):
            with self.subTest(authority=authority):
                with self.assertRaisesRegex(RequestUnreadable,
                                            "IPv6 literal"):
                    host_from_authority(authority)

    def test_a_block_of_an_address_holds_for_its_ipv6_mapping(self):
        """[::ffff:10.0.0.1] is 10.0.0.1, which the block names and the
        wildcard allow would otherwise decide: 400, never dialled."""
        policy = make_policy("* 10.0.0.1 * block", "* * * allow",
                             tls="inspect")
        for host in (b"[::ffff:10.0.0.1]", b"[::ffff:a00:1]:80"):
            with self.subTest(host=host):
                _, got, ups = self._run(
                    [], b"GET / HTTP/1.1\r\nHost: " + host + b"\r\n\r\n",
                    [_OK], policy=policy)
                self.assertEqual(ups, [])
                self.assertTrue(got.startswith(b"HTTP/1.1 400"), got)

    def test_the_port_is_dropped_from_the_host_we_emit(self):
        _, _, ups = self._run(
            ["a.example"], b"GET / HTTP/1.1\r\nHost: a.example:80\r\n\r\n",
            [_OK])
        self.assertIn(b"Host: a.example\r\n", ups[0][1])

    def test_the_guests_own_version_goes_upstream(self):
        """Speaking 1.1 upstream for a 1.0 guest invites a chunked response,
        and the response head is relayed verbatim -- so a client that has never
        heard of chunked would be handed a chunked body."""
        _, _, ups = self._run(
            ["a.example"],
            b"GET / HTTP/1.0\r\nHost: a.example\r\n\r\n",
            [b"HTTP/1.0 200 OK\r\n\r\nhi"])
        head = ups[0][1].split(b"\r\n\r\n", 1)[0]
        self.assertIn(b"GET / HTTP/1.0\r\n", head)
        self.assertIn(b"Connection: close", head)

    def test_a_request_with_no_authorising_name_is_not_a_policy_decision(self):
        """A name that could not be read and a name that was refused fail the
        request identically. An operator with one bucket for the two cannot
        tell a guest reaching for a host it may not have from a guest speaking
        something that is not HTTP at the HTTP port."""
        log, got, ups = self._run(["a.example"], b"GET / HTTP/1.1\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertIn("unreadable request", log)
        self.assertNotIn("blocked by rule", log)
        self.assertIn(b"400 Bad Request", got)

    def test_connect_is_refused(self):
        """This listener is transparent: a guest that reaches it believes it
        is talking to an origin and has no proxy to tunnel through, so a
        CONNECT is a guest trying to make one out of it."""
        log, got, ups = self._run(
            ["a.example"], b"CONNECT a.example:443 HTTP/1.1\r\n"
                           b"Host: a.example:443\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertIn("CONNECT", log)
        self.assertIn(b"400", got)


class TestHttp2IsNoted(_CleartextRig):
    """Neither is refused for being HTTP/2: the preface is a request this
    relay cannot read, and an h2c offer is declined as HTTP defines. The
    note is what tells the operator the client wanted HTTP/2."""

    def _notes(self, log):
        return [line for line in log.splitlines()
                if line.startswith("note ")]

    def test_the_preface_is_answered_400_and_noted(self):
        log, got, ups = self._run(
            ["a.example"], b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        self.assertEqual(ups, [])
        assert_bare_refusal(self, got, 400, "Bad Request")
        note, = self._notes(log)
        self.assertIn('reason="h2 preface: ', note)
        self.assertIn("unreadable request", log)

    def test_an_h2c_offer_goes_up_without_it_and_is_noted(self):
        log, got, ups = self._run(
            ["a.example"],
            b"GET / HTTP/1.1\r\nHost: a.example\r\n"
            b"Upgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\n"
            b"HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n", [_OK])
        self.assertIn(b"200 OK", got)
        self.assertNotIn(b"Upgrade:", ups[0][1])
        note, = self._notes(log)
        self.assertIn("host=a.example", note)
        self.assertIn('reason="h2c withheld: ', note)

    def test_an_upgrade_carried_is_not_noted(self):
        log, _, ups = self._run(
            ["a.example"],
            b"GET / HTTP/1.1\r\nHost: a.example\r\n"
            b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n", [_OK])
        self.assertIn(b"Upgrade: websocket", ups[0][1])
        self.assertEqual(self._notes(log), [])

    def test_an_h2c_offer_to_a_refused_host_is_not_noted(self):
        """Nothing went up, so nothing was withheld from it."""
        log, _, ups = self._run(
            ["a.example"],
            b"GET / HTTP/1.1\r\nHost: b.example\r\n"
            b"Upgrade: h2c\r\nConnection: Upgrade\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertEqual(self._notes(log), [])


class TestCleartextFraming(unittest.TestCase):
    """Every case here is a request-smuggling class, and every one of them is
    REFUSED rather than resolved. Where two readings of a message are possible
    this plane declines the message: a relay that picks one guesses, the origin
    behind it guesses too, and a request smuggles through the gap.
    """

    _run = _CleartextRig._run
    _pair = _CleartextRig._pair

    def test_content_length_and_transfer_encoding_together_are_refused(self):
        log, got, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n"
            b"Transfer-Encoding: chunked\r\n\r\nhello")
        self.assertEqual(ups, [])
        self.assertIn("both Content-Length and Transfer-Encoding", log)
        self.assertIn(b"400", got)

    def test_two_content_length_headers_are_refused_even_when_they_agree(self):
        """Refused whether or not they agree: accepting the agreeing case
        makes the disagreeing one the path nothing exercises."""
        log, got, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n"
            b"Content-Length: 5\r\n\r\nhello")
        self.assertEqual(ups, [])
        self.assertIn("Content-Length headers", log)
        self.assertIn(b"400", got)

    def test_a_transfer_encoding_that_is_not_a_single_chunked_is_refused(self):
        log, _, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: a.example\r\n"
            b"Transfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertIn("is not a single 'chunked'", log)

    def test_an_obs_fold_continuation_line_is_refused(self):
        """A folded line lets a header hide inside another header's value,
        which is a disagreement between parsers about how many headers there
        are."""
        log, _, ups = self._run(
            ["a.example"],
            b"GET / HTTP/1.1\r\nHost: a.example\r\nX-Thing: one\r\n"
            b"\tContent-Length: 5\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertIn("obs-fold", log)

    def test_a_bare_lf_in_a_header_value_never_reaches_upstream(self):
        """The head is framed on CRLF, so a lone LF inside a value survives the
        split and travels upstream inside the field it was written in. An
        origin that accepts bare-LF line endings -- many do -- reads it as the
        start of a line, which makes it a whole second request line smuggled
        past the authorisation of the one in front of it, wearing our own Host
        header."""
        log, got, ups = self._run(
            ["a.example"],
            b"GET / HTTP/1.1\r\nHost: a.example\r\n"
            b"X-T: v\nGET /admin HTTP/1.1\nHost: a.example\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertIn("control character", log)
        self.assertIn(b"400", got)

    def test_a_bare_lf_in_the_request_target_never_reaches_upstream(self):
        log, _, ups = self._run(
            ["a.example"],
            b"GET /a\nX-Evil: 1 HTTP/1.1\r\nHost: a.example\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertIn("control character", log)

    def test_a_nul_in_a_header_value_is_refused(self):
        log, _, ups = self._run(
            ["a.example"],
            b"GET / HTTP/1.1\r\nHost: a.example\r\nX-T: a\x00b\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertIn("control character", log)

    def test_a_tab_inside_a_header_value_is_still_legal(self):
        """The control-character refusal must not take valid OWS with it: a
        HTAB inside a value is legal and a relay that refused it would reject
        ordinary traffic."""
        _, _, ups = self._run(
            ["a.example"],
            b"GET / HTTP/1.1\r\nHost: a.example\r\nX-T: a\tb\r\n\r\n",
            [_OK])
        self.assertEqual(len(ups), 1)

    def test_a_content_length_past_what_every_origin_reads_is_refused(self):
        """Re-emitted as read, 2^64 + 5 is 5 to an origin that parses into
        64 bits, and the body's tail is the next request on the pooled
        connection -- one the policy never saw."""
        log, got, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: a.example\r\n"
            b"Content-Length: 18446744073709551621\r\n\r\nhello")
        self.assertEqual(ups, [])
        self.assertIn("Content-Length over", log)
        self.assertIn(b"400", got)

    def test_a_chunk_size_past_what_every_origin_reads_never_leaves(self):
        _, _, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: a.example\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"10000000000000005\r\nhello\r\n0\r\n\r\n"
            b"DELETE /admin HTTP/1.1\r\nHost: a.example\r\n\r\n",
            [_OK])
        sent = b"".join(body for _addr, body in ups)
        self.assertNotIn(b"10000000000000005", sent)
        self.assertNotIn(b"/admin", sent)

    def test_one_declared_chunk_does_not_set_this_processs_footprint(self):
        """The chunk size is a hex number the PEER writes. Reading a whole
        chunk before forwarding any of it lets one line of guest input decide
        how much memory this process holds -- beside the workloads, on their
        host. The bytes are relayed in bounded pieces instead."""
        # Bigger than one RELAY_CHUNK, so the relay loop must iterate, and
        # small enough to fit the rig's socketpair -- the rig writes the whole
        # request before serving it, which is itself why a real large-body case
        # belongs to splice_rig and not here.
        body = b"A" * (RELAY_CHUNK + 1000)
        # The assertion is about MEMORY, so it is made where memory is spent:
        # the largest single read. Asserting on the bytes that arrive cannot
        # tell a streamed chunk from a buffered one -- the same bytes arrive
        # either way, which is exactly why this property survives a test that
        # only reads the socket.
        reads = []
        original = _Stream.read_exactly

        def recording(self, n):
            reads.append(n)
            return original(self, n)

        with unittest.mock.patch.object(
                _Stream, "read_exactly", recording):
            _, _, ups = self._run(
                ["a.example"],
                b"POST / HTTP/1.1\r\nHost: a.example\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
                b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n",
                [_OK])
        sent = ups[0][1]
        self.assertIn(b"%x\r\n" % len(body), sent)
        self.assertIn(body, sent)
        self.assertLessEqual(max(reads), RELAY_CHUNK,
                             "a chunk was read whole before any of it moved")

    def test_more_trailers_than_the_ceiling_is_refused(self):
        trailers = b"".join(b"X-T%d: v\r\n" % i
                            for i in range(MAX_TRAILER_LINES + 2))
        log, _, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: a.example\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n" + trailers
            + b"\r\n", [_OK])
        self.assertIn("trailer lines", log)

    def test_the_framing_emitted_upstream_is_the_one_we_computed(self):
        """Not the guest's headers forwarded verbatim: two parsers cannot
        disagree about a length one of them wrote. The chunk extension is
        dropped for the same reason -- it is a field the guest writes after the
        head has been authorised."""
        _, _, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: a.example\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0\r\n\r\n",
            [_OK])
        sent = ups[0][1]
        self.assertIn(b"Transfer-Encoding: chunked\r\n", sent)
        self.assertIn(b"5\r\nhello\r\n0\r\n\r\n", sent)
        self.assertNotIn(b"ext=1", sent)

    def test_the_guests_framing_headers_are_not_forwarded_alongside_ours(self):
        """The one that a "drop Host and forward the rest" relay passes every
        other test with. Emitting our computed framing is only half the rule --
        the guest's own framing headers have to be GONE, or the origin sees two
        of them and is back to choosing which one says where the body ends."""
        _, _, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n"
            b"Connection: keep-alive\r\nProxy-Connection: keep-alive\r\n"
            b"X-Thing: kept\r\n\r\nhello",
            [_OK])
        head = ups[0][1].split(b"\r\n\r\n", 1)[0].lower()
        self.assertEqual(head.count(b"content-length:"), 1)
        self.assertEqual(head.count(b"transfer-encoding:"), 0)
        self.assertEqual(head.count(b"connection:"), 1)
        self.assertEqual(head.count(b"proxy-connection:"), 0)
        self.assertIn(b"x-thing: kept", head)

    def test_a_chunked_request_carries_exactly_one_framing_header_upstream(self):
        _, _, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: a.example\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            [_OK])
        head = ups[0][1].split(b"\r\n\r\n", 1)[0].lower()
        self.assertEqual(head.count(b"transfer-encoding:"), 1)
        self.assertEqual(head.count(b"content-length:"), 0)

    def test_a_head_response_body_is_not_waited_for(self):
        """A HEAD response carries a Content-Length describing a body it does
        not send. A relay that read the header before the status would block on
        bytes that are never coming -- which presents as a hung guest, not as a
        failure."""
        _, got, ups = self._run(
            ["a.example"],
            b"HEAD / HTTP/1.1\r\nHost: a.example\r\n\r\n"
            b"GET /second HTTP/1.1\r\nHost: a.example\r\n\r\n",
            [[b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n", _OK]])
        self.assertIn(b"GET /second", ups[0][1])
        self.assertIn(b"Content-Length: 100", got)


class _Taker:
    """A budget's take: True until `allow` bytes are spent, counting what
    each call asked for."""

    def __init__(self, allow=1 << 40):
        self.allow, self.taken, self.calls = allow, 0, []

    def __call__(self, n):
        self.calls.append(n)
        if self.taken + n > self.allow:
            return False
        self.taken += n
        return True


class TestReadBody(unittest.TestCase):
    """read_body holds a body for a filter. It shares copy_chunked's parser,
    so the framing tests above are the check on that refactor."""

    def _stream(self, data):
        return _Stream(_FakeSocket([data]))

    def test_a_length_body_comes_back_whole_and_leaves_the_next_request(self):
        body = b"x" * (RELAY_CHUNK + 10)
        src = self._stream(body + b"GET / HTTP/1.1\r\n\r\n")
        take = _Taker()
        self.assertEqual(
            read_body(src, Framing("length", len(body)), len(body), take),
            body)
        self.assertEqual(take.calls, [RELAY_CHUNK, 10])
        self.assertEqual(src.take_buffered(), b"GET / HTTP/1.1\r\n\r\n")

    def test_no_body_is_empty(self):
        self.assertEqual(
            read_body(self._stream(b""), Framing("none"), 10, _Taker()), b"")

    def test_a_chunked_body_is_decoded_without_extensions_or_trailers(self):
        src = self._stream(
            b"5;name=value\r\nhello\r\n"
            b"7\r\n, world\r\n"
            b"0\r\nX-Trailer: t\r\n\r\nNEXT")
        take = _Taker()
        self.assertEqual(
            read_body(src, Framing("chunked"), 100, take), b"hello, world")
        self.assertEqual(take.taken, 12)
        self.assertEqual(src.take_buffered(), b"NEXT")

    def test_a_chunked_body_over_the_limit_stops_at_limit_plus_one(self):
        reads = []
        original = _Stream.read_exactly

        def recording(stream, n):
            reads.append(n)
            return original(stream, n)

        src = self._stream(b"64\r\n" + b"A" * 100 + b"\r\n0\r\n\r\n")
        take = _Taker()
        with unittest.mock.patch.object(_Stream, "read_exactly", recording):
            with self.assertRaises(BodyTooLarge):
                read_body(src, Framing("chunked"), 10, take)
        self.assertEqual(sum(reads), 11)
        self.assertEqual(take.taken, 0)

    def test_a_chunked_body_at_the_limit_is_kept(self):
        src = self._stream(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n")
        self.assertEqual(
            read_body(src, Framing("chunked"), 5, _Taker()), b"abcde")

    def test_a_budget_that_refuses_raises_budget_spent(self):
        for framing, data in (
                (Framing("length", 8), b"12345678"),
                (Framing("chunked"), b"8\r\n12345678\r\n0\r\n\r\n")):
            with self.subTest(framing.kind):
                with self.assertRaises(BudgetSpent):
                    read_body(self._stream(data), framing, 100, _Taker(4))

    def test_neither_refusal_is_an_unreadable_request(self):
        """The handlers that answer RequestUnreadable must not swallow
        these as one."""
        self.assertFalse(issubclass(BodyTooLarge, RequestUnreadable))
        self.assertFalse(issubclass(BudgetSpent, RequestUnreadable))

    def test_a_bad_chunk_is_refused_as_relaying_refuses_it(self):
        for data in (b"zz\r\n", b"3\r\nabcXX0\r\n\r\n"):
            with self.subTest(data):
                with self.assertRaises(RequestUnreadable):
                    read_body(self._stream(data), Framing("chunked"), 100,
                              _Taker())

    def test_copy_chunked_re_emits_each_chunk_as_it_came(self):
        class Sink:
            out = b""

            def sendall(self, data):
                self.out += data

        sink = Sink()
        copy_chunked(self._stream(b"3;x\r\nabc\r\n2\r\nde\r\n0\r\n"
                                  b"T: v\r\n\r\n"), sink)
        self.assertEqual(sink.out, b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n")


class TestCleartextPerRequest(unittest.TestCase):
    """One connection, many requests, each authorised on its own.

    A decision taken once at the front of a connection authorises everything
    behind the first name, and the framing that says where one request ends is
    written by the guest -- so these two properties are the unit.
    """

    _run = _CleartextRig._run
    _pair = _CleartextRig._pair

    def test_a_pipelined_second_host_gets_its_own_decision(self):
        log, got, ups = self._run(
            ["a.example"],
            b"GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n"
            b"GET /two HTTP/1.1\r\nHost: denied.example\r\n\r\n",
            [_OK])
        self.assertEqual([addr for addr, _ in ups], [("a.example", 80)])
        self.assertNotIn(b"/two", ups[0][1])
        self.assertIn("forward", log)
        self.assertIn('host=denied.example method=GET rule="default" '
                      'reason="blocked by rule"', log)
        self.assertIn(b"200 OK", got)
        self.assertIn(b"403 Forbidden", got)

    def test_a_refused_head_gets_no_body_on_a_kept_connection(self):
        """A HEAD answer carries no body, whatever its Content-Length says.
        A refusal that sent one would be read by the guest as the start of
        its next response."""
        _, got, _ = self._run(
            ["a.example"],
            b"HEAD /one HTTP/1.1\r\nHost: denied.example\r\n\r\n"
            b"GET /two HTTP/1.1\r\nHost: a.example\r\n\r\n",
            [_OK])
        refusal, rest = got.split(b"\r\n\r\n", 1)
        self.assertIn(b"403 Forbidden", refusal)
        self.assertIn(b"Content-Length: 10", refusal)
        self.assertTrue(rest.startswith(b"HTTP/1.1 200"), rest[:40])

    def test_an_http_10_request_never_reuses_its_upstream(self):
        """rebuild_request tells the origin `Connection: close` for an
        HTTP/1.0 request -- deliberately, because speaking 1.1 upstream on a
        1.0 guest's behalf invites a chunked response the guest has never
        heard of. A socket we asked the origin to close must not then be
        handed to the next request.

        RFC 9112 §9.6 requires the origin to echo `close`, and when it does
        _relay_response ends the whole client connection. An origin that
        omits it -- 1.0 origins do -- must not leave the entry cached and
        dead, so that the guest's next request for the same name is
        redialled, not `relay failed`. Two dials for two requests is the
        whole assertion.
        """
        _, got, ups = self._run(
            ["a.example"],
            b"GET /one HTTP/1.0\r\nHost: a.example\r\n"
            b"Connection: keep-alive\r\n\r\n"
            b"GET /two HTTP/1.0\r\nHost: a.example\r\n"
            b"Connection: keep-alive\r\n\r\n",
            [_OK, _OK])
        self.assertEqual([addr for addr, _ in ups],
                         [("a.example", 80), ("a.example", 80)])
        self.assertIn(b"/one", ups[0][1])
        self.assertNotIn(b"/two", ups[0][1])
        self.assertIn(b"/two", ups[1][1])
        # And the guest got both answers -- the point of the redial.
        self.assertEqual(got.count(b"200 OK"), 2)

    def test_a_transient_upstream_is_in_no_map_for_the_sweep_to_find(self):
        """Why the exchange has to close it itself.

        _serve_cleartext's `finally` closes what is in `upstreams`, and a
        transient upstream is deliberately not in it -- so nothing else on any
        path out would close it, and a leaked host socket owned by the workload
        uid would live as long as the client connection. The closure sits in
        _serve_one_request's own finally; this pins the premise it rests on.
        """
        listener = Listener([], io.StringIO(),
                                policy=_spliced(["a.example"]))
        near, far = self._pair()
        upstreams = {}
        with unittest.mock.patch.object(socket, "create_connection",
                                        return_value=near):
            up = listener.inspection.upstream.connection_for("a.example", upstreams,
                                        reusable=False)
        self.assertIs(up.sock, near)
        self.assertEqual({}, upstreams)
        del far

    def test_a_brokered_host_is_not_dialled_at_the_origin_at_all(self):
        """The origin connection a brokered session never uses.

        _serve_tls_inspect dials the origin before reading the request, for
        two reasons that both belong to the origin: hold the upstream leg open
        before the mint, and fail early if it is unreachable. On a brokered
        host the request goes to the broker, so the connection was opened,
        verified and never written to -- and the second reason did harm,
        making the ORIGIN's reachability and certificate a prerequisite for a
        request that never goes there, reported against the origin's name.

        Asserted on the source because reaching the branch needs a full TLS
        handshake against a minted leaf. What the behavioural half can reach is
        the consequence, and that is the test below.
        """
        source = TLS_LIB.read_text()
        fn = source[source.index("def _serve_tls_inspect("):
                    source.index("def _bump_answer(")]
        self.assertIn("credential_for(host)", fn)
        # Decided BEFORE the dial, or the dial has already happened.
        self.assertLess(fn.index("credential_for(host)"),
                        fn.index("insp.upstream.dial_tls("))

    def test_a_terminated_session_with_no_upstream_seeds_an_empty_pool(self):
        """The consequence, behaviourally: `upstream` is None on a brokered
        host, and seeding the pool with None would hand the first request a
        non-socket -- while seeding it with the origin is the defect this
        replaced."""
        listener = Listener([], io.StringIO(),
                                policy=_allowed(["a.example"]))
        where = Where("t", cid="c0", plane="tls")
        seen = {}

        def one_request(_self, _client, _conn, _where, upstreams, _first,
                        **_kw):
            # The pool is this function's argument, so it is captured without
            # reaching into a frame. Returning False ends the loop after one.
            seen["upstreams"] = upstreams
            return False

        with unittest.mock.patch.object(inspect_tls, "_is_http",
                                        lambda *a, **k: True), \
             unittest.mock.patch("moatery.inspect_http.serve_one_request",
                                 one_request):
            serve_terminated(listener.inspection, object(), where, "a.example", None)
        self.assertEqual(seen["upstreams"], {},
                         "a None upstream was seeded into the pool")

        # And the ordinary path still seeds the origin it was handed, or the
        # fix has turned reuse off for every non-brokered terminated session.
        origin, far = self._pair()
        with unittest.mock.patch.object(inspect_tls, "_is_http",
                                        lambda *a, **k: True), \
             unittest.mock.patch("moatery.inspect_http.serve_one_request",
                                 one_request):
            serve_terminated(listener.inspection, object(), where, "a.example",
                                       _Stream(origin))
        self.assertEqual(list(seen["upstreams"]), ["a.example"])
        del far

    def test_a_brokered_request_does_not_get_the_origin_from_the_pool(self):
        """The defect broker_rig.py found on real guests, at its own seam.

        A terminated session seeds `upstreams` with the ORIGIN connection it
        opened before the first request was read, keyed by the host. Keyed by
        the host alone, a brokered request for that same host found that entry
        and was handed the origin -- `dial` never ran, no credential was ever
        attached, and the request reached the provider carrying whatever the
        guest held. Nothing said so: the record had already been told which
        credential was attached, and every layer downstream is identical.

        Asserted on `Upstream.connection_for` directly rather than through a session,
        because the seeding and the lookup are the two halves that have to
        disagree, and a session test that dialled its own origin would pass
        with the two collapsed back together.
        """
        listener = Listener([], io.StringIO(),
                                policy=_allowed(["a.example"]))
        origin, far = self._pair()
        upstreams = {"a.example": _Stream(origin)}
        dialled = []

        def dial(host):
            near, _keep = self._pair()
            dialled.append((host, near))
            return _Stream(near)

        up = listener.inspection.upstream.connection_for(
            "a.example", upstreams,
            key=BROKER_UPSTREAM_KEY + "a.example", dial=dial)
        self.assertEqual([h for h, _ in dialled], ["a.example"],
                         "the broker was never dialled")
        self.assertIsNot(up.sock, origin,
                         "the brokered request was handed the ORIGIN socket")
        # And the origin entry is still there for anything that wants it: the
        # fix separates the two slots, it does not evict one with the other.
        self.assertIn("a.example", upstreams)
        self.assertIn(BROKER_UPSTREAM_KEY + "a.example", upstreams)
        del far

    def test_two_brokered_requests_share_one_broker_connection(self):
        """The other direction: separating the slots must not turn reuse off
        for the broker leg, or every request on a session redials it."""
        listener = Listener([], io.StringIO(),
                                policy=_allowed(["a.example"]))
        upstreams = {}
        dialled = []

        def dial(host):
            near, _keep = self._pair()
            dialled.append(host)
            return _Stream(near)

        key = BROKER_UPSTREAM_KEY + "a.example"
        first = listener.inspection.upstream.connection_for(
            "a.example", upstreams, key=key, dial=dial)
        second = listener.inspection.upstream.connection_for(
            "a.example", upstreams, key=key, dial=dial)
        self.assertEqual(dialled, ["a.example"])
        self.assertIs(first.sock, second.sock)

    def test_a_pooled_connection_the_far_end_closed_is_redialled(self):
        """An origin's keep-alive timeout, or the broker's idle bound, closes
        a pooled connection while the guest's own stays open. Written into,
        it answered with EOF and the guest's connection closed unanswered;
        nothing has been sent on it, so it is dialled again instead."""
        listener = Listener([], io.StringIO())
        near, far = self._pair()
        far.close()
        upstreams = {"a.example": _Stream(near)}
        dialled = []

        def dial(host):
            fresh, keep = self._pair()
            self.addCleanup(keep.close)
            dialled.append(host)
            return _Stream(fresh)

        up = listener.inspection.upstream.connection_for(
            "a.example", upstreams, dial=dial)
        self.assertEqual(dialled, ["a.example"])
        self.assertIsNot(up.sock, near)
        self.assertEqual(near.fileno(), -1, "the dead one was not closed")

    def test_a_pooled_connection_that_is_quiet_is_reused(self):
        listener = Listener([], io.StringIO())
        near, far = self._pair()
        self.addCleanup(far.close)
        upstreams = {"a.example": _Stream(near)}

        def dial(host):
            raise AssertionError("a live connection was redialled")

        up = listener.inspection.upstream.connection_for(
            "a.example", upstreams, dial=dial)
        self.assertIs(up.sock, near)

    def test_a_quiet_connection_on_a_high_descriptor_is_reused(self):
        """moat-inspect raises its fd limit past FD_SETSIZE, so under load
        a pooled connection sits on a descriptor over 1023. select() refuses
        those, and the check read every such connection as gone: the pool
        redialled everything, the origin leg opened before the guest's
        handshake included, and nothing counted it."""
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard < 1600:
            self.skipTest(f"the hard fd limit is {hard}")
        resource.setrlimit(resource.RLIMIT_NOFILE, (1600, hard))
        self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE,
                        (soft, hard))
        listener = Listener([], io.StringIO())
        near, far = self._pair()
        self.addCleanup(far.close)
        high = os.dup2(near.fileno(), 1500)
        near.close()
        near = socket.socket(fileno=high)
        self.addCleanup(near.close)
        upstreams = {"a.example": _Stream(near)}

        def dial(host):
            raise AssertionError("a live connection was redialled")

        up = listener.inspection.upstream.connection_for(
            "a.example", upstreams, dial=dial)
        self.assertIs(up.sock, near)

    def test_a_pooled_connection_that_spoke_unasked_is_redialled(self):
        """Bytes on an idle connection answer no request; the next response
        would be read out of them."""
        listener = Listener([], io.StringIO())
        near, far = self._pair()
        self.addCleanup(far.close)
        far.sendall(b"HTTP/1.1 200 OK\r\n")
        time.sleep(0.05)
        upstreams = {"a.example": _Stream(near)}
        dialled = []

        def dial(host):
            fresh, keep = self._pair()
            self.addCleanup(keep.close)
            dialled.append(host)
            return _Stream(fresh)

        listener.inspection.upstream.connection_for(
            "a.example", upstreams, dial=dial)
        self.assertEqual(dialled, ["a.example"])

    def test_a_pooled_connection_holding_read_bytes_is_redialled(self):
        """The same unasked bytes, already read off the socket into the
        stream's buffer: the socket is quiet, and the next response would
        still be read out of them."""
        listener = Listener([], io.StringIO())
        near, far = self._pair()
        self.addCleanup(far.close)
        upstreams = {"a.example": _Stream(near, prefill=b"HTTP/1.1 200")}
        dialled = []

        def dial(host):
            fresh, keep = self._pair()
            self.addCleanup(keep.close)
            dialled.append(host)
            return _Stream(fresh)

        listener.inspection.upstream.connection_for(
            "a.example", upstreams, dial=dial)
        self.assertEqual(dialled, ["a.example"])

    def test_a_second_response_to_one_request_answers_no_later_one(self):
        """An origin that answers one request twice, both in one read: the
        second response is not handed to the guest's next request, which
        goes to a fresh connection and gets that one's answer."""
        other = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nstale"
        _, got, ups = self._run(
            ["a.example"],
            b"GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n"
            b"GET /two HTTP/1.1\r\nHost: a.example\r\n\r\n",
            [_OK + other, _OK])
        self.assertEqual(len(ups), 2)
        self.assertIn(b"/two", ups[1][1])
        self.assertNotIn(b"stale", got)

    def test_the_brokered_slot_is_not_nameable_by_a_guest(self):
        """The separation is only a separation while no host can spell it. A
        NUL cannot appear in a hostname, which is why the prefix carries one."""
        self.assertIn("\x00", BROKER_UPSTREAM_KEY)

    def test_an_http_11_request_still_reuses_one_upstream(self):
        """The other direction of the same change: 1.1 requests carry
        `Connection: keep-alive` upstream and must still share one socket, or
        the fix above has turned reuse off for everything."""
        _, _, ups = self._run(
            ["a.example"],
            b"GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n"
            b"GET /two HTTP/1.1\r\nHost: a.example\r\n\r\n",
            [_OK, _OK])
        self.assertEqual([addr for addr, _ in ups], [("a.example", 80)])
        self.assertIn(b"/one", ups[0][1])
        self.assertIn(b"/two", ups[0][1])

    def test_two_allowed_hosts_get_two_upstreams(self):
        """Upstreams are keyed by the authorised NAME, never by the client
        connection: no request is ever sent down one an earlier request
        chose."""
        _, _, ups = self._run(
            ["*.example"],
            b"GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n"
            b"GET /two HTTP/1.1\r\nHost: b.example\r\n\r\n",
            [_OK, _OK])
        self.assertEqual([addr for addr, _ in ups],
                         [("a.example", 80), ("b.example", 80)])
        self.assertIn(b"/one", ups[0][1])
        self.assertNotIn(b"/two", ups[0][1])
        self.assertIn(b"/two", ups[1][1])

    def test_a_second_host_is_never_sent_down_the_first_ones_upstream(self):
        """The bypass this keying exists to prevent: a connection reused
        across names sends a request the policy authorised for ONE host to a
        host it authorised for another."""
        _, _, ups = self._run(
            ["*.example"],
            b"GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n"
            b"GET /two HTTP/1.1\r\nHost: b.example\r\n\r\n",
            [_OK, _OK])
        for (addr, sent) in ups:
            for line in sent.split(b"\r\n"):
                if line.lower().startswith(b"host:"):
                    self.assertEqual(
                        line.split(b" ", 1)[1].decode(), addr[0],
                        "a request reached an upstream dialled for another name")

    def test_the_same_host_twice_reuses_one_upstream(self):
        _, _, ups = self._run(
            ["a.example"],
            b"GET /one HTTP/1.1\r\nHost: a.example\r\n\r\n"
            b"GET /two HTTP/1.1\r\nHost: a.example\r\n\r\n",
            [[_OK, _OK]])
        self.assertEqual(len(ups), 1)
        self.assertIn(b"/one", ups[0][1])
        self.assertIn(b"/two", ups[0][1])

    def test_distinct_hosts_past_the_cap_evict_the_least_recently_used(self):
        """The upstream map is bounded, and a wildcard policy is why.

        `hosts = ["*.example"]` makes every distinct subdomain a name the
        guest may open a socket for, and the map outlives the request that
        opened it -- so without a ceiling a guest pipelines a1, a2, ... down
        one connection and opens sockets until the process is out of file
        descriptors, every one of them a host socket owned by the workload
        uid. Past the cap the oldest is closed; a name that comes back is
        redialled, which is a round trip rather than a refusal.
        """
        request = b"".join(
            b"GET /%s HTTP/1.1\r\nHost: %s.example\r\n\r\n" % (h, h)
            for h in (b"a", b"b", b"c", b"a"))
        with unittest.mock.patch.object(egress_upstream, "UPSTREAMS_MAX", 2):
            _, got, ups = self._run(["*.example"], request, [_OK] * 4)
        # Four dials for four requests: a was evicted when c arrived, so the
        # second a.example is a fresh socket rather than the first one reused.
        self.assertEqual([addr for addr, _ in ups],
                         [("a.example", 80), ("b.example", 80),
                          ("c.example", 80), ("a.example", 80)])
        self.assertIn(b"/a ", ups[0][1])
        self.assertNotIn(b"/a ", ups[1][1])
        self.assertIn(b"/a ", ups[3][1])
        self.assertEqual(got.count(b"200 OK"), 4,
                         "eviction must cost a redial, never a request")

    def test_a_host_still_within_the_cap_is_reused_not_redialled(self):
        """The eviction is least-recently-USED, not least-recently-opened: a
        name the guest keeps returning to stays young and stays open."""
        request = b"".join(
            b"GET /%s HTTP/1.1\r\nHost: %s.example\r\n\r\n" % (h, h)
            for h in (b"a", b"b", b"a", b"c", b"a"))
        with unittest.mock.patch.object(egress_upstream, "UPSTREAMS_MAX", 2):
            _, got, ups = self._run(
                ["*.example"], request, [[_OK, _OK, _OK], _OK, _OK])
        # a is touched before every eviction, so it is never the oldest: three
        # dials for three names, and b is the one that goes.
        self.assertEqual([addr for addr, _ in ups],
                         [("a.example", 80), ("b.example", 80),
                          ("c.example", 80)])
        self.assertEqual(got.count(b"200 OK"), 5)

    def test_the_cap_is_generous_enough_for_an_honest_connection(self):
        """A bound low enough to evict a real client's working set would trade
        a fd leak for a redial on every request."""
        self.assertGreaterEqual(UPSTREAMS_MAX, 4)

    def test_a_403_does_not_leave_the_next_request_read_out_of_the_body(self):
        """The bypass through the error path, which is the path every test
        exercises least. A refusal answered without draining leaves the reader
        positioned inside the refused request's body -- so the guest writes its
        next request THERE, and it is read as a request rather than as data."""
        smuggled = b"GET /smuggled HTTP/1.1\r\nHost: a.example\r\n\r\n"
        request = (b"POST / HTTP/1.1\r\nHost: denied.example\r\n"
                   b"Content-Length: %d\r\n\r\n" % len(smuggled)) + smuggled
        request += b"GET /real HTTP/1.1\r\nHost: a.example\r\n\r\n"
        log, got, ups = self._run(["a.example"], request, [_OK])
        self.assertEqual(len(ups), 1)
        self.assertIn(b"GET /real", ups[0][1])
        self.assertNotIn(b"/smuggled", ups[0][1])
        self.assertIn(b"403 Forbidden", got)
        self.assertIn(b"200 OK", got)

    def test_a_body_over_the_drain_ceiling_closes_the_connection_instead(self):
        """Draining is a service to the connection, not an obligation: a guest
        that answers a refusal with more than the ceiling gets the connection
        closed rather than the courtesy of having it all read."""
        _, got, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: denied.example\r\nContent-Length: %d\r\n"
            b"\r\n" % (DRAIN_MAX + 1))
        self.assertEqual(ups, [])
        self.assertIn(b"403 Forbidden", got)
        self.assertIn(b"Connection: close", got)


class TestCleartextTimeouts(unittest.TestCase):
    """Which of the two numbers bounds which wait, on the plane that has three.

    The TLS plane has two waits and moves once. The cleartext plane authorises
    per REQUEST, so it has three: the wait for a head (a decision), the transfer
    once a request is authorised (a relay), and the wait for the NEXT head on a
    kept-alive connection (an idle). Giving the third the decision number is
    the mistake this class exists to hold shut: it cuts keep-alive at five
    seconds AND counts each cut as `unreadable request`, which is the bucket
    that is supposed to mean a guest speaking something that is not HTTP.
    """

    CONNECTION = 0.20
    IDLE = 0.75

    def _pair(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.settimeout(3.0)
        b.settimeout(3.0)
        return a, b

    def _serve(self, hosts, feed, responses=(), watch=None, reset=b""):
        """Serve a guest that does NOT close its end, or, with `reset`
        (how the last answer ends), resets it once that arrives, unread.

        `feed` is written to the guest side before serving and nothing more is
        ever written, so every case here ends on a timeout, or on the reset,
        rather than on EOF.
        Returns (log, counters snapshot, elapsed seconds).
        """
        out = io.StringIO()
        listener = Listener(
            [], out, policy=_spliced(hosts))
        ours, guest = self._pair()
        guest.sendall(feed)
        if reset:
            def hang_up():
                # The whole answer, still unread, so the close is a reset.
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    if (select.select([guest], [], [], 0.05)[0]
                            and guest.recv(65536, socket.MSG_PEEK)
                            .endswith(reset)):
                        break
                guest.close()
            threading.Thread(target=hang_up, daemon=True).start()
        pumps = []

        def dial(addr, timeout=None):
            near, far = self._pair()
            if len(pumps) < len(responses):
                far.sendall(responses[len(pumps)])
            buf = bytearray()
            pump = threading.Thread(target=_pump, args=(far, buf), daemon=True)
            pump.start()
            pumps.append(pump)
            return near

        def watched_copy_body(src, dst, framing):
            if watch is not None:
                watch.append(ours.gettimeout())
            return copy_body(src, dst, framing)

        started = time.monotonic()
        with unittest.mock.patch.object(
                socket, "create_connection", side_effect=dial), \
                unittest.mock.patch.object(
                    inspect_http, "copy_body", watched_copy_body), \
                unittest.mock.patch.object(
                    egress_relay, "CONNECTION_TIMEOUT", self.CONNECTION), \
                unittest.mock.patch.object(
                    egress_relay, "RELAY_IDLE_TIMEOUT", self.IDLE):
            serve_cleartext(listener.inspection, ours, _where("cleartext"))
        elapsed = time.monotonic() - started
        for pump in pumps:
            pump.join(timeout=3.0)
        return (out.getvalue(),
                listener.inspection.counters.snapshot(open_now=0, refused=0), elapsed)

    def _drops(self, snapshot):
        return {k: v for k, v in snapshot["drop_reasons"].items() if v}

    def test_a_guest_that_says_nothing_is_cut_at_the_decision_timeout(self):
        """The first wait is the decision's: a connection that has been
        accepted and says nothing is holding one of MAX_CONNECTIONS slots for
        nothing."""
        log, snap, elapsed = self._serve(["a.example"], b"")
        self.assertLess(elapsed, self.IDLE)
        self.assertEqual(self._drops(snap), {"timed out": 1})
        self.assertIn("timed out", log)

    def test_a_stalled_head_is_a_timeout_not_an_unreadable_request(self):
        """Bytes arrived and stopped. That is a peer that gave up mid-message,
        not a peer speaking a protocol we could not read -- and the two have to
        stay apart, because one of them is the tunnelling signal."""
        log, snap, elapsed = self._serve(
            ["a.example"], b"GET / HTTP/1.1\r\nHost: a.exa")
        self.assertLess(elapsed, self.IDLE)
        self.assertEqual(self._drops(snap), {"timed out": 1})
        self.assertNotIn("unreadable request", log)

    def test_an_idle_kept_alive_connection_is_not_counted_as_a_drop(self):
        """The regression this class is named for. One authorised request, an
        answer, and then a guest that simply holds the connection: the close is
        this end letting go of something nobody was using, not a request that
        could not be read."""
        log, snap, elapsed = self._serve(
            ["a.example"], b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
            responses=[_OK])
        self.assertEqual(self._drops(snap), {})
        self.assertEqual(snap["dispositions"]["allowed"], 1)
        self.assertIn("plane=cleartext", log)
        self.assertIn("close id=", log)

    def test_a_reset_between_requests_is_a_close_not_a_drop(self):
        """Some HTTP clients reset every connection once they have the
        answer; the reset is no `unreadable request` drop on a request
        that never came."""
        log, snap, elapsed = self._serve(
            ["a.example"], b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
            responses=[_OK], reset=_OK)
        self.assertEqual(self._drops(snap), {})
        self.assertEqual(snap["dispositions"]["allowed"], 1)
        self.assertIn("close id=", log)
        self.assertIn("Connection reset by peer", log)
        self.assertLess(elapsed, self.IDLE)

    def test_the_idle_wait_is_the_tunnel_number_not_the_decision_one(self):
        """Measured, because the count above would also be satisfied by a
        connection cut at five seconds and merely counted differently."""
        _, _, elapsed = self._serve(
            ["a.example"], b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
            responses=[_OK])
        self.assertGreater(elapsed, self.CONNECTION * 2)

    def test_an_authorised_request_relays_under_the_idle_timeout(self):
        """The socket leaves the decision timeout when the decision is made.
        Held here rather than inferred from a slow transfer: the failure is a
        large download cut at five seconds by whichever end paused first, and
        a test that reproduced that would be a test that waits for it."""
        watch = []
        self._serve(["a.example"],
                    b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
                    responses=[_OK], watch=watch)
        # Twice: the request body going up and the response body coming
        # back are both transfers, and both are bounded by idleness.
        self.assertEqual(len(watch), 2)
        self.assertEqual(set(watch), {self.IDLE})

    def test_the_decision_timeout_is_restored_for_the_next_head(self):
        """A relayed request must not leave the tunnel number behind for the
        head that follows it: a guest that starts a second head and abandons it
        would then hold its slot for the idle bound."""
        log, snap, elapsed = self._serve(
            ["a.example"],
            b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"
            b"GET /two HTTP/1.1\r\nHost: a.exa",
            responses=[_OK])
        self.assertEqual(self._drops(snap), {"timed out": 1})
        self.assertLess(elapsed, self.IDLE)


class TestCleartextExpectContinue(unittest.TestCase):
    """`Expect: 100-continue` is answered AFTER policy, never before.

    The natural implementation answers it while reading the head, which grants
    a continue on a request that is about to be refused -- the guest then sends
    a body nobody will read, on a connection about to close.
    """

    _run = _CleartextRig._run
    _pair = _CleartextRig._pair

    def test_a_refused_request_is_never_told_to_continue(self):
        log, got, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: denied.example\r\nContent-Length: 5\r\n"
            b"Expect: 100-continue\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertNotIn(b"100 Continue", got)
        self.assertIn(b"403 Forbidden", got)

    def test_a_refused_expect_closes_rather_than_pretending_to_drain(self):
        """The one refusal that cannot be drained: the guest is waiting for a
        continue policy has just decided not to give, so there is no body to
        read to the end of and the connection cannot be trusted to start the
        next request cleanly."""
        _, got, _ = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: denied.example\r\nContent-Length: 5\r\n"
            b"Expect: 100-continue\r\n\r\n")
        self.assertIn(b"Connection: close", got)

    def test_an_authorised_request_is_told_to_continue(self):
        """And the Expect is not forwarded: waiting for the origin's own
        interim answer would mean reading the response before the body had been
        sent, and the two waits deadlock."""
        _, got, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n"
            b"Expect: 100-continue\r\n\r\nhello",
            [_OK])
        self.assertIn(b"100 Continue", got)
        self.assertIn(b"hello", ups[0][1])
        self.assertNotIn(b"Expect", ups[0][1])

    def test_an_expectation_we_cannot_honour_is_refused(self):
        log, got, ups = self._run(
            ["a.example"],
            b"POST / HTTP/1.1\r\nHost: a.example\r\nExpect: other\r\n\r\n")
        self.assertEqual(ups, [])
        self.assertIn("cannot honour", log)


class TestResponseHeadLeniency(unittest.TestCase):
    """The relay must not be stricter than the web it relays.

    The head coming BACK was written by an origin this workload's own policy
    authorised, and it is relayed to the guest verbatim; the only reason to
    parse it is to find where the body ends. Parsing it with the guest-hardening
    request parser made real, ordinary responses fail as `relay failed` -- a
    dead connection on a request the policy allowed, which reads to an operator
    as the inspector being broken.
    """

    _run = _CleartextRig._run
    _pair = _CleartextRig._pair

    def _relay(self, response):
        return self._run(
            ["a.example"],
            b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
            [response])

    def test_a_non_ascii_byte_in_a_header_is_relayed(self):
        """A filename with an accent in it, which is the everyday case: raw
        UTF-8 in Content-Disposition is emitted by real servers and is not a
        second encoding of anything."""
        head = ("HTTP/1.1 200 OK\r\n"
                "Content-Disposition: attachment; filename=\"caf\u00e9.pdf\"\r\n"
                "Content-Length: 2\r\n\r\n").encode("utf-8") + b"hi"
        log, got, _ = self._relay(head)
        self.assertNotIn("relay failed", log)
        self.assertIn(b"200 OK", got)
        self.assertIn("caf\u00e9.pdf".encode("utf-8"), got)
        self.assertTrue(got.endswith(b"hi"))

    def test_an_obs_fold_continuation_is_relayed_not_refused(self):
        """Deprecated, still emitted. It folds into the value it continues
        rather than aborting the exchange."""
        head = (b"HTTP/1.1 200 OK\r\n"
                b"X-Note: first\r\n\tsecond\r\n"
                b"Content-Length: 2\r\n\r\nhi")
        log, got, _ = self._relay(head)
        self.assertNotIn("relay failed", log)
        self.assertIn(b"200 OK", got)
        self.assertTrue(got.endswith(b"hi"))

    def test_a_header_name_outside_tchar_is_dropped_not_fatal(self):
        """No framing header has a name like that, and the line is relayed
        verbatim either way -- so it cannot change where the body ends."""
        head = (b"HTTP/1.1 200 OK\r\n"
                b"X Bad Name: whatever\r\n"
                b"Content-Length: 2\r\n\r\nhi")
        log, got, _ = self._relay(head)
        self.assertNotIn("relay failed", log)
        self.assertIn(b"X Bad Name: whatever", got)
        self.assertTrue(got.endswith(b"hi"))

    def test_the_framing_headers_are_still_read_strictly(self):
        """Leniency is about fields that do not frame the message. An origin
        that frames a response two ways at once is still refused: guessing
        which one it meant is how a relay loses track of where the body ends.
        """
        head = (b"HTTP/1.1 200 OK\r\n"
                b"Content-Length: 2\r\n"
                b"Transfer-Encoding: chunked\r\n\r\nhi")
        log, _, _ = self._relay(head)
        self.assertIn("relay failed", log)

    def test_a_bare_newline_in_the_head_is_still_refused(self):
        """The one defect leniency must not cover: a bare LF changes where a
        MESSAGE ends, not where a field does, and the head is relayed to the
        guest verbatim."""
        head = (b"HTTP/1.1 200 OK\r\n"
                b"X-Note: a\nX-Smuggled: b\r\n"
                b"Content-Length: 2\r\n\r\nhi")
        log, _, _ = self._relay(head)
        self.assertIn("relay failed", log)


class TestInterimResponses(unittest.TestCase):
    """1xx heads are relayed, and they are counted.

    The loop that reads them is driven by the far end. Every other loop in this
    file that a guest or a peer can drive carries a ceiling, and an allowed
    origin is not a trusted one -- it can hold a guest's connection, and one of
    MAX_CONNECTIONS slots, with interim heads and no final answer.
    """

    _run = _CleartextRig._run
    _pair = _CleartextRig._pair

    def test_an_interim_response_is_passed_through_before_the_final_one(self):
        _, got, _ = self._run(
            ["a.example"], b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
            [b"HTTP/1.1 103 Early Hints\r\n\r\n" + _OK])
        self.assertIn(b"103 Early Hints", got)
        self.assertIn(b"200 OK", got)

    def test_an_endless_run_of_interim_heads_ends_the_exchange(self):
        flood = b"HTTP/1.1 100 Continue\r\n\r\n" * (INTERIM_MAX + 5)
        log, got, _ = self._run(
            ["a.example"], b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
            [flood])
        self.assertIn("relay failed", log)
        self.assertIn("interim", log)
        self.assertNotIn(b"200 OK", got)

    def test_a_run_within_the_ceiling_still_reaches_the_final_response(self):
        """The bound must not be what breaks an origin sending early hints."""
        head = b"HTTP/1.1 103 Early Hints\r\n\r\n" * INTERIM_MAX
        _, got, _ = self._run(
            ["a.example"], b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
            [head + _OK])
        self.assertIn(b"200 OK", got)


class TestCleartextUpstreamFailure(unittest.TestCase):
    """An unreachable upstream is its own reason, as it is on the TLS plane.

    Three outcomes, three reasons: a request that could not be read, a name on
    no list, and a host that could not be reached fail the guest identically,
    and an operator with one bucket for them cannot tell a policy decision from
    a broken resolver.
    """

    _pair = _CleartextRig._pair

    def test_an_unreachable_upstream_is_not_reported_as_a_policy_decision(self):
        out = io.StringIO()
        listener = Listener(
            [], out, policy=_spliced(["a.example"]))
        ours, guest = self._pair()
        guest.sendall(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n")
        guest.shutdown(socket.SHUT_WR)
        # Unresolved for the reason's lookup too, as on the TLS plane.
        unresolved = OSError("Name or service not known")
        with unittest.mock.patch.object(
                socket, "create_connection", side_effect=unresolved), \
                unittest.mock.patch.object(
                    socket, "getaddrinfo", side_effect=unresolved):
            serve_cleartext(listener.inspection, ours, _where("cleartext"))
        ours.close()
        log, got = out.getvalue(), _read_all(guest)
        self.assertIn("upstream unreachable", log)
        self.assertNotIn("blocked by rule", log)
        self.assertIn(b"502 Bad Gateway", got)


def _ech_extension(payload=b"\x00" * 8):
    """An encrypted_client_hello extension.

    Its contents are never read -- by the parser, which skips it by length, or
    by the tripwire, which keys on the type alone. A real client sends this
    same codepoint with deliberately fake contents (GREASE ECH) on ordinary
    connections, which is exactly why the capability count is not the alarm.
    """
    return (0xfe0d).to_bytes(2, "big") + len(payload).to_bytes(2, "big") + payload


class TestAnEchHello(unittest.TestCase):
    """The property the whole tripwire rests on: an ECH hello parses like
    any other and yields the cover name, so the extension is what is
    observable and the inner name never is. Its extension comes first
    here, with an outer payload's bulk, so the walk reaches the ones after
    it only by skipping it by its length."""

    def _hello(self):
        return read_client_hello(_FakeSocket([_hello_bytes(
            _ech_extension(b"\x5a" * 240) + _grease_extension()
            + _grease_extension(0x1a1a), server_name="cover.example")]))

    def test_it_parses_to_the_cover_name(self):
        self.assertEqual(self._hello().server_name, "cover.example")

    def test_it_carries_the_ech_extension(self):
        self.assertIn(TLS_EXT_ECH, self._hello().extensions)

    def test_the_parser_does_not_decrypt_or_special_case_it(self):
        """The ECH extension must be skipped by its length like every other.
        A parser that reached inside it would be a TLS implementation, which
        the peek must not become."""
        hello = self._hello()
        self.assertEqual(hello.extensions[hello.extensions.index(
            TLS_EXT_ECH) + 1:], (0x0a0a, 0x1a1a))


class TestEchTripwire(unittest.TestCase):
    """Two numbers, and the reason they are two.

    Capability is dominated by GREASE and moves the moment an ECH-capable
    client is installed in the guest. The alarm is the pair -- extension
    present AND a name nothing could allow. Counting only the first is how
    a tripwire ends up permanently lit and therefore ignored.
    """

    def _listener(self, hosts, policy=None):
        mod = _mod()
        out = io.StringIO()
        return mod, Listener(
            [], out, policy=policy or _spliced(hosts)), out

    def _serve(self, listener, payload):
        """The figures move before any dial, so a spliced hello dials
        nothing real: the suite run in a hut, whose responder answers
        every name, would reach the hut's own inspector."""
        guest, ours = socket.socketpair()
        self.addCleanup(guest.close)
        self.addCleanup(ours.close)
        guest.sendall(payload)
        ours.settimeout(2.0)
        with unittest.mock.patch.object(
                socket, "create_connection",
                side_effect=OSError("Name or service not known")):
            serve_tls(listener.inspection, ours, _where("tls"))

    def test_a_listed_ech_hello_moves_capability_and_not_the_alarm(self):
        """THE case the split exists for: an ordinary modern client reaching
        an allowed host. If this lit the alarm, the alarm would be lit on every
        healthy workload from the day a browser was installed."""
        mod, listener, _ = self._listener(["allowed.example"])
        self._serve(listener, _hello_bytes(
            _ech_extension(), server_name="allowed.example"))
        self.assertEqual(listener.status()["ech"], {"seen": 1, "alarm": 0})

    def test_an_unlisted_ech_hello_moves_both(self):
        mod, listener, _ = self._listener(["allowed.example"])
        self._serve(listener, _hello_bytes(
            _ech_extension(), server_name="denied.example"))
        self.assertEqual(listener.status()["ech"], {"seen": 1, "alarm": 1})

    def test_the_alarm_is_for_a_name_nothing_could_allow(self):
        """An allowed name is never the alarm, however it is allowed: an
        open `default`, a `*` rule or a pattern. Only a name no request
        could be allowed to (may_allow) lights it."""
        for open_, alarm in ((make_policy(default="allow"), 0),
                             (make_policy("* * * allow"), 0),
                             (make_policy("* *.example * allow"), 1),
                             (make_policy("GET *.example /x allow",
                                          "* denied.test * block",
                                          default="allow"), 1)):
            with self.subTest(policy=open_.summary), \
                    unittest.mock.patch.object(inspect_tls,
                                               "_serve_tls_inspect"):
                mod, listener, _ = self._listener((), policy=open_)
                listener.inspection.minter = unittest.mock.Mock()
                self._serve(listener, _hello_bytes(
                    _ech_extension(), server_name="denied.test"))
                self._serve(listener, _hello_bytes(
                    _ech_extension(), server_name="a.example"))
                self.assertEqual(listener.status()["ech"],
                                 {"seen": 2, "alarm": alarm})

    def test_an_ech_hello_with_no_sni_counts_toward_the_alarm(self):
        """The stronger form of the signal, not a weaker one: the extension
        was there and the name matched nothing at all."""
        _, listener, _ = self._listener(["allowed.example"])
        self._serve(listener, _hello_bytes(_ech_extension(), server_name=None))
        self.assertEqual(listener.status()["ech"], {"seen": 1, "alarm": 1})

    def test_a_hello_without_the_extension_moves_neither(self):
        """Including one that is refused. The tripwire is about ECH, not about
        denial, and a figure that moved on every block would measure the
        rules rather than the guest's TLS stack."""
        _, listener, _ = self._listener(["allowed.example"])
        self._serve(listener, _hello_bytes(server_name="denied.example"))
        self.assertEqual(listener.status()["ech"], {"seen": 0, "alarm": 0})

    def test_ordinary_grease_extensions_do_not_count_as_ech(self):
        """RFC 8701 GREASE on other codepoints is not ECH. Counting it would
        make capability meaningless."""
        _, listener, _ = self._listener(["allowed.example"])
        self._serve(listener, _hello_bytes(
            _grease_extension() + _grease_extension(0x1a1a),
            server_name="allowed.example"))
        self.assertEqual(listener.status()["ech"]["seen"], 0)

    def test_an_unreadable_hello_moves_no_ech_figure(self):
        """The extension list comes from the parse. Bytes that did not parse
        have no extensions to have been seen, and guessing would put junk in
        the capability count and make the alarm's denominator a fiction."""
        _, listener, _ = self._listener(["allowed.example"])
        self._serve(listener, b"GET / HTTP/1.1\r\n\r\n")
        self.assertEqual(listener.status()["ech"], {"seen": 0, "alarm": 0})

    def test_each_ech_hello_is_a_note_line(self):
        """Known about, not an alarm: the line names the host and says what
        a terminated and a spliced connection make of it."""
        _, listener, out = self._listener(["allowed.example"])
        self._serve(listener, _hello_bytes(
            _ech_extension(), server_name="allowed.example"))
        notes = [line for line in out.getvalue().splitlines()
                 if line.startswith("note ")]
        self.assertEqual(len(notes), 1, out.getvalue())
        self.assertIn("host=allowed.example", notes[0])
        self.assertIn('reason="ECH: ', notes[0])
        self.assertEqual(listener.status()["notes"][NOTE_ECH], 1)

    def test_a_nameless_ech_hello_is_noted_without_a_host(self):
        _, listener, out = self._listener(["allowed.example"])
        self._serve(listener, _hello_bytes(_ech_extension(), server_name=None))
        note, = [line for line in out.getvalue().splitlines()
                 if line.startswith("note ")]
        self.assertNotIn("host=", note)


class TestTheOfferIsReported(unittest.TestCase):
    """What a hello offered, on the connection's own line and in the
    status file. Nothing is decided by it."""

    def _splice(self, payload):
        out = io.StringIO()
        listener = Listener([], out, policy=_spliced(["a.example"]))
        guest, ours = socket.socketpair()
        self.addCleanup(guest.close)
        self.addCleanup(ours.close)
        guest.sendall(payload)
        guest.shutdown(socket.SHUT_WR)
        ours.settimeout(2.0)
        upstream, far = socket.socketpair()
        self.addCleanup(upstream.close)
        self.addCleanup(far.close)
        with unittest.mock.patch.object(
                socket, "create_connection", return_value=upstream):
            serve_tls(listener.inspection, ours, _where("tls"))
        return listener, out.getvalue()

    def test_the_splice_line_carries_the_offer(self):
        _, log = self._splice(_hello_bytes(
            _alpn_extension(b"h2", b"http/1.1"), server_name="a.example"))
        line, = [line for line in log.splitlines()
                 if line.startswith("splice ")]
        self.assertIn(' alpn="h2,http/1.1"', line)
        self.assertTrue(line.endswith(' rule="* a.example *"'), line)

    def test_no_offer_adds_no_field(self):
        _, log = self._splice(_hello_bytes(server_name="a.example"))
        self.assertNotIn("alpn=", log)

    def test_an_offer_is_quoted_as_the_guests_bytes(self):
        _, log = self._splice(_hello_bytes(
            _alpn_extension(b'h2" x=1'), server_name="a.example"))
        self.assertIn('alpn="h2\\" x=1"', log)

    def test_each_protocol_is_counted_once_per_hello(self):
        listener, _ = self._splice(_hello_bytes(
            _alpn_extension(b"h2", b"http/1.1", b"h2"),
            server_name="a.example"))
        self.assertEqual(listener.status()["alpn_offered"],
                         {"h2": 1, "http/1.1": 1})


class TestEchIsNeverSpliced(unittest.TestCase):
    """The name a splice is decided on is the hello's outer one. Under ECH
    the front serves the name encrypted inside it, which a splice never
    opens, so a spliced ECH hello reaches whatever that name is."""

    def _serve(self, policy, payload):
        out = io.StringIO()
        listener = Listener([], out, policy=policy,
                            minter=unittest.mock.Mock())
        guest, ours = socket.socketpair()
        self.addCleanup(guest.close)
        self.addCleanup(ours.close)
        guest.sendall(payload)
        guest.shutdown(socket.SHUT_WR)
        ours.settimeout(2.0)
        upstream, far = socket.socketpair()
        self.addCleanup(upstream.close)
        self.addCleanup(far.close)
        with unittest.mock.patch.object(
                inspect_tls, "_serve_tls_inspect") as term, \
                unittest.mock.patch.object(
                    socket, "create_connection",
                    return_value=upstream) as dial:
            serve_tls(listener.inspection, ours, _where("tls"))
        return listener, out.getvalue(), term, dial

    def _refused(self, listener, log, term, dial, host):
        dial.assert_not_called()
        term.assert_not_called()
        self.assertEqual(
            listener.status()["drop_reasons"][DROP_ECH_SPLICED], 1)
        self.assertIn(f"host={host}", log)
        self.assertIn(DROP_ECH_SPLICED, log)

    def test_a_per_host_splice_refuses_it_before_the_dial(self):
        policy = make_policy("* cdn.example * splice")
        self._refused(*self._serve(policy, _hello_bytes(
            _ech_extension(), server_name="cdn.example")), "cdn.example")

    def test_the_whole_workload_splice_refuses_it(self):
        policy = _spliced(["cdn.example"])
        self._refused(*self._serve(policy, _hello_bytes(
            _ech_extension(), server_name="cdn.example")), "cdn.example")

    def test_a_hello_without_it_is_still_spliced(self):
        policy = make_policy("* cdn.example * splice")
        listener, _, term, dial = self._serve(policy, _hello_bytes(
            _grease_extension(), server_name="cdn.example"))
        dial.assert_called_once()
        term.assert_not_called()
        self.assertEqual(
            listener.status()["drop_reasons"][DROP_ECH_SPLICED], 0)

    def test_a_terminated_host_takes_it(self):
        """Terminated, this process completes the handshake itself, and the
        request inside names its host in the clear."""
        policy = _allowed(["a.example"])
        listener, _, term, dial = self._serve(policy, _hello_bytes(
            _ech_extension(), server_name="a.example"))
        term.assert_called_once()
        self.assertEqual(
            listener.status()["drop_reasons"][DROP_ECH_SPLICED], 0)


# The reason argument of a refusal: Inspection.drop's second.
_DROP_CALL = r"\.drop\(\s*[^,()]+,\s*([^,)]+)"


class TestCounters(unittest.TestCase):
    """The rung's figures, emitted rather than rendered."""

    def _listener(self, *rules, hosts=("allowed.example",), internal=(),
                  tls="splice", **kwargs):
        mod = _mod()
        out = io.StringIO()
        return mod, Listener([], out, policy=make_policy(
            *(f"* {h} * splice" for h in hosts), *rules, tls=tls,
            internal_expected=internal, **kwargs)), out

    def test_every_drop_reason_is_present_before_anything_happens(self):
        """A reason absent from the file and a reason reading zero are the
        same fact and must look the same, or an operator reads a missing key
        as 'not measured' and goes looking for a bug that is not there."""
        _, listener, _ = self._listener()
        reasons = listener.status()["drop_reasons"]
        self.assertIn(DROP_BLOCKED, reasons)
        self.assertIn("not TLS", reasons)
        self.assertIn("internal destination", reasons)
        self.assertTrue(all(v == 0 for v in reasons.values()))

    def test_the_dispositions_add_up_to_the_drops(self):
        """A total that did not include the ceiling's rejections would not
        account for every connection the guest saw closed."""
        _, listener, _ = self._listener()
        c = listener.inspection.counters
        c.record_drop(DROP_BLOCKED, "a.example")
        c.record_drop("not TLS")
        c.record_drop("connection ceiling reached")
        snap = listener.status()
        self.assertEqual(snap["dispositions"]["blocked"], 3)
        self.assertEqual(sum(snap["drop_reasons"].values()), 3)

    def test_a_drop_reason_the_counters_do_not_know_still_counts_as_a_drop(self):
        """The disposition is the figure that must never undercount; a reason
        added to the log and not to this map degrades to unattributed rather
        than to invisible."""
        _, listener, _ = self._listener()
        listener.inspection.counters.record_drop("something new")
        self.assertEqual(listener.status()["dispositions"]["blocked"], 1)

    def test_an_unknown_reason_still_reconciles_the_two_maps(self):
        """`blocked` and the sum of `drop_reasons` must agree unconditionally.
        An unattributed drop that vanished from the reason map would leave an
        operator reconciling the two against a number that lost rows, with
        nothing in the file to say a row had been lost."""
        _, listener, _ = self._listener()
        listener.inspection.counters.record_drop(DROP_BLOCKED, "a.example")
        listener.inspection.counters.record_drop("something new")
        snap = listener.status()
        self.assertEqual(snap["drop_reasons"]["(unclassified)"], 1)
        self.assertEqual(sum(snap["drop_reasons"].values()),
                         snap["dispositions"]["blocked"])

    def test_the_unclassified_bucket_is_absent_rather_than_zero(self):
        """It reads zero on every correct build, and a line that always reads
        zero is a line an operator learns to skip -- which is the line that
        matters on the one build where it does not. Same argument as (other)."""
        _, listener, _ = self._listener()
        listener.inspection.counters.record_drop(DROP_BLOCKED, "a.example")
        self.assertNotIn("(unclassified)",
                         listener.status()["drop_reasons"])

    def test_no_call_site_passes_a_drop_reason_as_a_literal(self):
        """The guard on the bucket above. `record_drop` cannot reject a reason
        it does not know -- it must count the drop either way -- so the only
        thing keeping a new reason in step with the pre-seed is that every call
        site names a constant, and every constant is in DROP_REASONS."""
        import re
        source = "\n".join(
            f.read_text() for f in (LISTENER_LIB, TLS_LIB, HTTP_LIB))
        calls = re.findall(_DROP_CALL, source)
        self.assertGreater(len(calls), 5)
        for arg in calls:
            arg = arg.strip()
            if arg == "reason" or "(" in arg or arg == "decision.reason":
                continue          # chosen above the call site, by name
            self.assertFalse(arg.startswith(('"', "'")),
                             f"record_drop called with the literal {arg}")
            # Resolved against egress_record, where the reasons are defined,
            # not against the listener -- a name the listener spelled itself
            # would resolve there and be in no closed set.
            self.assertIn(getattr(egress_record, arg), DROP_REASONS)

    def test_the_pre_seed_is_exactly_the_named_reasons(self):
        _, listener, _ = self._listener()
        self.assertEqual(set(listener.status()["drop_reasons"]),
                         set(DROP_REASONS))

    def test_the_note_pre_seed_is_exactly_the_named_kinds(self):
        _, listener, _ = self._listener()
        self.assertEqual(listener.status()["notes"],
                         dict.fromkeys(NOTE_KINDS, 0))

    def test_the_note_kinds_and_the_call_sites_are_the_same_set(self):
        """As for the reasons: a kind no call site notes reads zero forever,
        and a call site naming a kind the tuple lacks is never pre-seeded."""
        import re
        source = "\n".join(
            re.sub(r"from \.egress_record import \([^)]*\)", "", f.read_text())
            for f in (TLS_LIB, HTTP_LIB))
        named = set(re.findall(r"\.note\(\s*[^,()]+,\s*(\w+)", source))
        self.assertTrue(all(n.startswith("NOTE_") for n in named), named)
        self.assertEqual({getattr(egress_record, n) for n in named},
                         set(NOTE_KINDS))

    def test_the_reasons_and_the_call_sites_are_the_same_set(self):
        """Drift is possible in both directions and neither is visible at
        runtime. A call site naming a reason the tuple lacks lands in
        (unclassified); a tuple entry no call site uses reads zero forever and
        is indistinguishable from a refusal that never happened to fire."""
        import re
        # The import that brings every reason in is removed before scanning,
        # or every entry in it would count as its own use and the guard would
        # assert nothing. (It was the tuple's own definition before the
        # reasons moved to egress_record; same hazard, one file over.)
        # Four files: each plane names the refusals it decides, the upstream
        # leg names its own where it decides them (egress_upstream), and the
        # listener names the two taken before a plane is entered.
        source = "\n".join(
            re.sub(r"from \.egress_record import \([^)]*\)", "", f.read_text())
            for f in (LISTENER_LIB, TLS_LIB, HTTP_LIB,
                      ROOT / "moatery" / "egress_upstream.py"))
        self.assertNotIn("from .egress_record import (", source)
        named = {arg.strip() for arg in re.findall(_DROP_CALL, source)
                 if arg.strip().startswith("DROP_")}
        named |= set(re.findall(r"return (DROP_\w+)", source))
        # A reason chosen well before the call site that spends it -- the
        # terminated plane decides a refusal, then delivers it through a
        # completed handshake -- reaches record_drop through a variable, so the
        # tuple it was built into is where its name actually appears.
        named |= set(re.findall(r"\(\s*(DROP_\w+),", source))
        # And a reason chosen by an `if` above the call site, which is how the
        # broker leg picks its own refusal apart from the generic one. Same
        # shape as the `return` pattern above -- the name appears where the
        # DECISION is taken, not where the counter is bumped.
        named |= set(re.findall(r"reason = (DROP_\w+)", source))
        # And the reasons a rule's decision gives, which the request loop
        # spends as `decision.reason`: named where Policy.decide builds its
        # Decision.
        decide = (ROOT / "moatery" / "inspect_policy.py").read_text()
        named |= {n for call in re.findall(r"Decision\(([^)]*)\)", decide)
                  for n in re.findall(r"DROP_\w+", call)}
        self.assertEqual({getattr(egress_record, n) for n in named},
                         set(DROP_REASONS))

    def test_the_lists_loaded_at_start_are_reported(self):
        """`drift` cannot see them, so this is the only place the question
        'what is this process actually enforcing' has an answer."""
        _, listener, _ = self._listener(hosts=["a.example", "b.example"],
                                        internal=["nas.internal"])
        lists = listener.status()["lists"]
        self.assertEqual(
            lists["rules"],
            [{"method": "*", "host": h, "path": "*", "action": "splice"}
             for h in ("a.example", "b.example")])
        self.assertEqual(lists["default"],
                         {"action": "block", "status": 403})
        self.assertEqual(lists["internal_expected"], ["nas.internal"])
        self.assertEqual(lists["tls"], "splice")

    def test_every_rule_and_what_it_decides_is_reported(self):
        """Which names have rules is half the question; what the rules
        decide -- a block's status, a credential's name -- is the half an
        operator reads this file for. Reporting less answers 'what is this
        process enforcing' with a subset, in the one file whose purpose is
        that the answer is not a guess."""
        _, listener, _ = self._listener(
            "GET api.example /v1/* allow credential=k",
            "POST api.example /v1/logs block 202",
            hosts=(), tls="inspect", default="allow")
        lists = listener.status()["lists"]
        self.assertEqual(
            sorted(lists["rules"], key=lambda r: r["method"]),
            [{"method": "GET", "host": "api.example", "path": "/v1/*",
              "action": "allow", "credential": "k"},
             {"method": "POST", "host": "api.example", "path": "/v1/logs",
              "action": "block", "status": 202}])
        self.assertEqual(lists["default"], {"action": "allow"})
        self.assertEqual(lists["credentials"], {"api.example": "k"})

    def test_the_lists_key_names_every_list_the_policy_holds(self):
        """The drift guard for the two above: a list added to Policy and not
        to `lists` is reported by nothing, and every existing assertion here
        still passes.

        Derived from which fields HOLD a tuple -- a list, or a rule -- rather
        than from Policy._fields whole, so that a future scalar on Policy --
        a timeout, a limit -- is not dragged into a key that says `lists` on
        the tin. `tls` is named separately for that reason: it is the mode
        the rules are read under, which an operator needs beside them, and
        it is the one key here with no tuple behind it.
        """
        mod, listener, _ = self._listener()
        policy = listener.inspection.policy
        lists = {f for f in Policy._fields
                 if isinstance(getattr(policy, f), tuple)}
        self.assertIn("rules", lists)      # the derivation found something
        self.assertEqual(set(listener.status()["lists"]), lists | {"tls"})

    def test_concurrency_reports_live_and_refused_together(self):
        """One number cannot separate a guest storming the listener from a
        ceiling set too low for a real workload."""
        _, listener, _ = self._listener()
        conc = listener.status()["concurrency"]
        self.assertIn("open", conc)
        self.assertIn("refused", conc)

    def test_the_per_host_map_is_bounded(self):
        """The keys are guest-chosen. Unbounded here is a cardinality
        explosion on the HOST, through the exporter."""
        _, listener, _ = self._listener()
        for i in range(200):
            listener.inspection.counters.record_drop("internal destination", f"h{i}.example")
        snap = listener.status()
        self.assertLessEqual(len(snap["internal_refusals"]), 21)
        self.assertEqual(snap["internal_refusals_total"], 200)

    def test_a_splice_is_counted_as_a_splice(self):
        _, listener, _ = self._listener()
        listener.inspection.counters.record_splice()
        self.assertEqual(listener.status()["dispositions"]["spliced"], 1)

    def test_every_per_host_reason_has_its_own_map(self):
        """Each of these is a refusal an operator acts on by NAME --
        an entry to add, a root to install, a workload to splice -- so the
        figure has to say which host, not only how many."""
        mod, listener, _ = self._listener()
        for reason in PER_HOST_REASONS:
            listener.inspection.counters.record_drop(reason, "named.example")
        per_host = listener.status()["per_host"]
        self.assertEqual(sorted(per_host), sorted(PER_HOST_REASONS))
        for reason in PER_HOST_REASONS:
            self.assertEqual(per_host[reason], {"named.example": 1}, reason)

    def test_the_reasons_an_operator_acts_on_by_name_are_the_ones_split(self):
        """A block deliberately gets NO per-host map: the guest picks those
        names, there is no bound on how many it invents, and what decided
        each is in the record, with the method and path a name alone
        lacks."""
        mod, listener, _ = self._listener()
        for reason in (DROP_BLOCKED, DROP_READINGS_SPLIT, DROP_MISDIRECTED):
            self.assertNotIn(reason, PER_HOST_REASONS)
        listener.inspection.counters.record_drop(DROP_BLOCKED, "a.example")
        self.assertNotIn(DROP_BLOCKED, listener.status()["per_host"])

    def test_the_allowlisted_half_of_the_binding_rejection_is_named(self):
        """The key space is this workload's own file, so unlike the
        unlisted half there is no unbounded set of guest-chosen names --
        and WHICH pair of names a client is coalescing is the whole question."""
        mod, listener, _ = self._listener()
        self.assertIn(DROP_MISDIRECTED_LISTED, PER_HOST_REASONS)
        listener.inspection.counters.record_drop(DROP_MISDIRECTED_LISTED,
                                      "other.example")
        self.assertEqual(
            listener.status()["per_host"][DROP_MISDIRECTED_LISTED],
            {"other.example": 1})

    def test_the_two_binding_rejections_are_two_figures(self):
        """A non-zero binding count is either an attack or a broken
        assumption about coalescing, and one bucket cannot say which. Both
        are counted, both under their own reason, and neither lands on a
        rule's figure."""
        mod, listener, _ = self._listener()
        listener.inspection.counters.record_drop(DROP_MISDIRECTED, "evil.example")
        listener.inspection.counters.record_drop(DROP_MISDIRECTED_LISTED,
                                      "other.example")
        reasons = listener.status()["drop_reasons"]
        self.assertEqual(reasons[DROP_MISDIRECTED], 1)
        self.assertEqual(reasons[DROP_MISDIRECTED_LISTED], 1)
        self.assertEqual(reasons[DROP_BLOCKED], 0)

    def test_both_binding_reasons_are_found_by_one_grep(self):
        """The `not HTTP` convention one tier earlier: an operator who greps
        the reason out of the log must not lose the half they did not think
        to look for."""
        mod, _, _ = self._listener()
        self.assertTrue(
            DROP_MISDIRECTED_LISTED.startswith(DROP_MISDIRECTED),
            "the split reason must carry the original as its prefix")

    def test_the_splice_candidates_are_countable_per_host(self):
        """The two reasons whose remedy is a splice rule for the host."""
        mod, listener, _ = self._listener()
        listener.inspection.counters.record_drop(DROP_CLIENT_CERT, "mtls.example")
        listener.inspection.counters.record_drop(DROP_NOT_HTTP, "pg.example")
        listener.inspection.counters.record_drop(DROP_NOT_HTTP, "pg.example")
        per_host = listener.status()["per_host"]
        self.assertEqual(per_host[DROP_CLIENT_CERT], {"mtls.example": 1})
        self.assertEqual(per_host[DROP_NOT_HTTP], {"pg.example": 2})

    def test_the_totals_survive_the_bound_the_names_do_not(self):
        """A top-N can lose WHICH names; it must never lose HOW MANY."""
        mod, listener, _ = self._listener()
        for i in range(200):
            listener.inspection.counters.record_drop(DROP_UNVERIFIED, f"h{i}.example")
        snap = listener.status()
        self.assertLessEqual(len(snap["per_host"][DROP_UNVERIFIED]), 21)
        self.assertEqual(snap["per_host_totals"][DROP_UNVERIFIED], 200)

    def test_a_drop_with_no_host_moves_only_the_reason(self):
        """Not every refusal knows a name -- a ceiling rejection has none --
        and inventing a key for it would be a host that never existed."""
        mod, listener, _ = self._listener()
        listener.inspection.counters.record_drop(DROP_NOT_HTTP)
        snap = listener.status()
        self.assertEqual(snap["per_host"][DROP_NOT_HTTP], {})
        self.assertEqual(snap["drop_reasons"][DROP_NOT_HTTP], 1)


_SPLICE_A = policy_document("* a.example * splice", tls="splice")
_SPLICE_B = policy_document("* b.example * splice", tls="splice")


class TestPolicyReload(unittest.TestCase):
    """A reload between accepts: the file read again and enforced from
    each connection's next decision, or the one enforced kept."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.path = os.path.join(self.dir, "policy.json")
        self.status = os.path.join(self.dir, "status.json")
        self.out = io.StringIO()

    def _write(self, doc):
        text = doc if isinstance(doc, str) else json.dumps(doc)
        Path(self.path).write_text(text)
        return text

    def _listener(self, doc):
        self._write(doc)
        return Listener([], self.out, policy=load_policy(self.path),
                        status_path=self.status, policy_path=self.path)

    def _status(self):
        return json.loads(Path(self.status).read_text())

    def test_a_reload_is_enforced_and_its_digest_written(self):
        listener = self._listener(_SPLICE_A)
        text = self._write(_SPLICE_B)
        listener.reload_policy()
        self.assertTrue(listener.inspection.policy.listed("b.example"))
        self.assertFalse(listener.inspection.policy.listed("a.example"))
        status = self._status()
        self.assertEqual(status[INSPECT_DIGEST_KEY],
                         inspect_policy_digest(text))
        self.assertEqual([r["host"] for r in status["lists"]["rules"]],
                         ["b.example"])
        self.assertIn(f"policy reloaded from {self.path}: tls=splice "
                      "default=block:403 rules=1 splice=1",
                      self.out.getvalue())

    def test_what_does_not_load_leaves_the_policy_enforced(self):
        """A document that does not load, a change of `tls`, and a
        listener given no path: each is logged, and the status file still
        names the digest enforced."""
        listener = self._listener(_SPLICE_A)
        before = listener.inspection.policy
        for doc, words in (("{", "Expecting"),
                           (policy_document(tls="inspect"),
                            "its tls is 'inspect' and the one enforced "
                            "'splice', which only a restart changes")):
            with self.subTest(words):
                self._write(doc)
                listener.reload_policy()
                self.assertIs(listener.inspection.policy, before)
                self.assertIn(words, self.out.getvalue())
                self.assertEqual(self._status()[INSPECT_DIGEST_KEY],
                                 before.digest)
        listener._policy_path = None
        listener.reload_policy()
        self.assertIs(listener.inspection.policy, before)
        self.assertIn("given no policy path", self.out.getvalue())
        self.assertEqual(self.out.getvalue().count(
            "WARNING: policy not reloaded, still enforcing "
            f"{before.digest[:12]}"), 3)

    def _across_a_reload(self, before, after, requests):
        """`requests` on one cleartext connection, the policy reloaded
        from `before` to `after` while the first is dialled; the record's
        (path, decision, reason) for each."""
        listener = self._listener(before)
        record = os.path.join(self.dir, "requests.log")
        listener.inspection.record = egress_record.RequestLog(record)
        self.addCleanup(listener.inspection.record.close)
        ours, guest = socket.socketpair()
        self.addCleanup(ours.close)
        self.addCleanup(guest.close)
        ours.settimeout(2.0)
        guest.settimeout(2.0)
        guest.sendall(b"".join(
            f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
            for path, host in requests))
        guest.shutdown(socket.SHUT_WR)
        answer = threading.Thread(target=_read_all, args=(guest,),
                                  daemon=True)
        answer.start()
        reloaded = []

        def dial(addr, timeout=None):
            if not reloaded:
                reloaded.append(name_at(addr[0]))
                self._write(after)
                listener.reload_policy()
            near, far = socket.socketpair()
            self.addCleanup(near.close)
            self.addCleanup(far.close)
            far.sendall(_OK)
            return near

        with unittest.mock.patch.object(
                socket, "create_connection", side_effect=dial), \
                unittest.mock.patch.object(
                    egress_relay, "RELAY_IDLE_TIMEOUT", 2.0):
            serve_cleartext(listener.inspection, ours, _where("cleartext"))
        with open(record) as fh:
            return [(ln["path"], ln["decision"], ln["reason"])
                    for ln in map(json.loads, fh)]

    def test_the_next_request_on_a_connection_has_the_new_policy(self):
        """A request relaying when the reload lands, which the new document
        allows too, is let finish; the next one on the same connection is
        refused by the new document, and one it admits is let through."""
        lines = self._across_a_reload(
            policy_document("* a.example * splice", "* c.example * splice",
                            tls="splice"),
            policy_document("* a.example * splice", "* b.example * splice",
                            tls="splice"),
            [("/1", "a.example"), ("/2", "c.example"), ("/3", "b.example")])
        self.assertEqual([(path, decision) for path, decision, _ in lines],
                         [("/1", "allowed"), ("/2", "blocked"),
                          ("/3", "allowed")])

    def test_a_request_relaying_when_a_reload_refuses_it_is_cut(self):
        """Decided before the reload, it is asked again as it is held, and
        the connection ends with it, so nothing after is read."""
        lines = self._across_a_reload(
            _SPLICE_A, _SPLICE_B,
            [("/1", "a.example"), ("/2", "a.example"), ("/3", "b.example")])
        self.assertEqual(lines, [("/1", "blocked", DROP_CLOSED_AT_RELOAD)])

    def test_a_request_is_decided_by_one_document(self):
        """A reload landing between a request's questions does not answer
        the rest from the new document: here the new one allows only POST,
        and the GET the old allowed is still forwarded."""
        listener = self._listener(policy_document("* a.example * allow"))
        self._write(policy_document("POST a.example * allow"))
        narrowed = load_policy(self.path)
        insp = listener.inspection

        class Swapping(Policy):
            def decide(self, method, host, path, overrides=()):
                insp.policy = narrowed
                return super().decide(method, host, path, overrides)

        insp.policy = Swapping(*insp.policy)
        log, _sent, dialled = _serve_with(
            self, insp, b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n")
        self.assertEqual(len(dialled), 1, log)


def _serve_with(test, insp, request_bytes):
    """One guest connection through the cleartext plane, each upstream
    answering 200. Returns (log, what the guest was sent, addresses
    dialled)."""
    ours, guest = socket.socketpair()
    test.addCleanup(ours.close)
    test.addCleanup(guest.close)
    ours.settimeout(2.0)
    guest.settimeout(2.0)
    guest.sendall(request_bytes)
    guest.shutdown(socket.SHUT_WR)
    dialled = []

    def dial(addr, timeout=None):
        near, far = socket.socketpair()
        test.addCleanup(near.close)
        test.addCleanup(far.close)
        far.sendall(_OK)
        dialled.append((name_at(addr[0]), addr[1]))
        return near

    with unittest.mock.patch.object(
            socket, "create_connection", side_effect=dial), \
            unittest.mock.patch.object(
                egress_relay, "RELAY_IDLE_TIMEOUT", 2.0):
        serve_cleartext(insp, ours, _where("cleartext"))
    ours.close()
    return insp.out.getvalue(), _read_all(guest), dialled


def _read_head(sock):
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(65536)
        if not chunk:
            break
        head += chunk
    return head


def _read_for(sock, want):
    """What `sock` gives until `want` is in it, it ends, or it times out."""
    got = b""
    while want not in got:
        try:
            chunk = sock.recv(65536)
        except OSError:
            break
        if not chunk:
            break
        got += chunk
    return got


class TestAReloadClosesWhatNoDecisionReads(unittest.TestCase):
    """A splice, a request between its head and the end of its answer, and
    a connection past a 101 are decided once, and nothing after is read: a
    reload asks each again, and closes one its document would not relay as
    it was decided. Driven through reload_policy, with the relay live on
    its own thread, as it is in the listener."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.path = os.path.join(self.dir, "policy.json")
        self.out = io.StringIO()

    def _listener(self, doc):
        Path(self.path).write_text(json.dumps(doc))
        listener = Listener([], self.out, policy=load_policy(self.path),
                            policy_path=self.path)
        record = os.path.join(self.dir, "requests.log")
        listener.inspection.record = egress_record.RequestLog(record)
        self.addCleanup(listener.inspection.record.close)
        self.record = record
        return listener

    def _pair(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.settimeout(2.0)
        b.settimeout(2.0)
        return a, b

    def _live(self, listener, served, guest, far, reloaded):
        """Reload to `reloaded` while the thread `served` relays, and
        return whether it ended, and the record's lines."""
        guest.sendall(b"ping")
        self.assertEqual(far.recv(4), b"ping", "the relay is not live")
        Path(self.path).write_text(json.dumps(reloaded))
        listener.reload_policy()
        served.join(timeout=2.0)
        ended = not served.is_alive()
        if not ended:
            guest.sendall(b"pong")
            self.assertEqual(far.recv(4), b"pong")
            guest.close()
            served.join(timeout=3.0)
        listener.inspection.record.close()
        lines = [json.loads(line) for line in
                 Path(self.record).read_text().splitlines()]
        return ended, lines

    def _splice(self, reloaded):
        doc = policy_document("* *.apple.com * splice", tls="splice")
        listener = self._listener(doc)
        ours, guest = self._pair()
        near, far = self._pair()
        hello = _hello_bytes(server_name="tracking.apple.com")
        guest.sendall(hello)
        with unittest.mock.patch.object(
                socket, "create_connection", return_value=near), \
                unittest.mock.patch.object(
                    egress_relay, "RELAY_IDLE_TIMEOUT", 5.0):
            served = threading.Thread(target=serve_tls, args=(
                listener.inspection, ours, _where("tls")), daemon=True)
            served.start()
            got = b""
            while len(got) < len(hello):
                got += far.recv(65536)
            self.assertEqual(got, hello, "the splice never relayed")
            ended, lines = self._live(listener, served, guest, far, reloaded)
        return listener, ended, lines, guest, far

    def test_a_splice_its_name_is_blocked_by_now_is_closed(self):
        listener, ended, lines, guest, far = self._splice(policy_document(
            "* *.apple.com * splice", "* tracking.apple.com * block",
            tls="splice"))
        self.assertTrue(ended, "the splice outlived the reload")
        self.assertEqual(guest.recv(1), b"")
        self.assertEqual(far.recv(1), b"")
        self.assertIn('reason="closed at a reload: tracking.apple.com is no '
                      'longer spliced: rule * tracking.apple.com * blocks '
                      'it now"', self.out.getvalue())
        self.assertEqual(
            [(line["decision"], line["reason"], line["rule"])
             for line in lines],
            [("blocked", DROP_CLOSED_AT_RELOAD, "* *.apple.com *")])
        self.assertEqual(
            listener.status()["drop_reasons"][DROP_CLOSED_AT_RELOAD], 1)

    def test_a_splice_its_name_is_still_spliced_by_carries_on(self):
        _, ended, lines, _, _ = self._splice(policy_document(
            "* *.apple.com * splice", "* ads.apple.com * block",
            tls="splice"))
        self.assertFalse(ended, "a reload that splices it closed it")
        self.assertEqual([line["decision"] for line in lines], ["spliced"])
        self.assertNotIn("closed at a reload", self.out.getvalue())

    def _upgrade(self, reloaded):
        listener = self._listener(policy_document("* a.example * allow"))
        ours, guest = self._pair()
        near, far = self._pair()
        with unittest.mock.patch.object(
                socket, "create_connection", return_value=near), \
                unittest.mock.patch.object(
                    egress_relay, "RELAY_IDLE_TIMEOUT", 5.0):
            served = threading.Thread(target=serve_cleartext, args=(
                listener.inspection, ours, _where("cleartext")), daemon=True)
            served.start()
            guest.sendall(b"GET /ws HTTP/1.1\r\nHost: a.example\r\n"
                          b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            self.assertIn(b"Upgrade: websocket", _read_head(far))
            far.sendall(b"HTTP/1.1 101 Switching Protocols\r\n"
                        b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            self.assertTrue(_read_head(guest).startswith(
                b"HTTP/1.1 101 "))
            ended, lines = self._live(listener, served, guest, far, reloaded)
        return listener, ended, lines, guest

    def test_an_upgrade_its_request_is_blocked_by_now_is_closed(self):
        listener, ended, lines, guest = self._upgrade(policy_document(
            "* a.example * allow", "GET a.example /ws block"))
        self.assertTrue(ended, "the upgraded connection outlived the reload")
        self.assertEqual(guest.recv(1), b"")
        self.assertIn('reason="closed at a reload: its request is refused '
                      'now, blocked by rule: rule GET a.example /ws"',
                      self.out.getvalue())
        # The line keeps the 101 it was answered.
        self.assertEqual(
            [(line["decision"], line["reason"], line["status"],
              line["rule"]) for line in lines],
            [("blocked", DROP_CLOSED_AT_RELOAD, 101, "* a.example *")])

    def test_an_upgrade_decided_otherwise_but_allowed_is_closed_too(self):
        """Sent to the broker now, its tunnel to the origin is not where
        the document sends it."""
        _, ended, _, _ = self._upgrade(policy_document(
            "* a.example * allow",
            "GET a.example /other allow credential=k"))
        self.assertTrue(ended)
        self.assertIn("a.example is brokered otherwise now",
                      self.out.getvalue())

    def test_an_upgrade_the_new_document_allows_alike_carries_on(self):
        _, ended, lines, _ = self._upgrade(policy_document(
            "* a.example * allow", "GET a.example /other block"))
        self.assertFalse(ended, "a reload that allows it closed it")
        self.assertEqual([(line["decision"], line["status"])
                          for line in lines], [("allowed", 101)])

    def _stream(self, request, seen, reloaded, answer=b"", rest=b""):
        """`request` served on its own thread until the origin has read
        `seen` of it and the guest the `answer` begun, to its `four`; then
        a reload to
        `reloaded`, and `rest` sent on, by the origin if it answered, else
        by the guest. Whether the relay ended, what the far side read of
        `rest`, what the guest read after, and the record's lines."""
        listener = self._listener(policy_document("* a.example * allow"))
        ours, guest = self._pair()
        near, far = self._pair()
        with unittest.mock.patch.object(
                socket, "create_connection", return_value=near), \
                unittest.mock.patch.object(
                    egress_relay, "RELAY_IDLE_TIMEOUT", 5.0):
            served = threading.Thread(target=serve_cleartext, args=(
                listener.inspection, ours, _where("cleartext")), daemon=True)
            served.start()
            guest.sendall(request)
            self.assertIn(seen, _read_for(far, seen),
                          "the request never reached the origin")
            if answer:
                far.sendall(answer)
                self.assertIn(b"four\r\n", _read_for(guest, b"four\r\n"),
                              "the answer begun never reached the guest")
            Path(self.path).write_text(json.dumps(reloaded))
            listener.reload_policy()
            sender, reader = (far, guest) if answer else (guest, far)
            try:
                sender.sendall(rest)
            except OSError:
                pass
            got = _read_for(reader, rest)
            after = b"" if answer else _read_for(guest, b"\r\n\r\n")
            served.join(timeout=2.0)
            ended = not served.is_alive()
            guest.close()
            served.join(timeout=3.0)
        listener.inspection.record.close()
        lines = [json.loads(line) for line in
                 Path(self.record).read_text().splitlines()]
        return ended, got, after, lines

    def test_an_answer_still_coming_when_its_path_is_blocked_is_cut(self):
        """A download decided before the block would otherwise run to its
        end; the guest reads none of what the origin sends after."""
        ended, got, _, lines = self._stream(
            b"GET /dl HTTP/1.1\r\nHost: a.example\r\n\r\n", b"GET /dl ",
            policy_document("* a.example * allow", "GET a.example /dl block"),
            answer=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                   b"4\r\nfour\r\n",
            rest=b"4\r\nmore\r\n0\r\n\r\n")
        self.assertTrue(ended, "the download outlived the block")
        self.assertEqual(got, b"")
        self.assertIn('reason="closed at a reload: its request is refused '
                      'now, blocked by rule: rule GET a.example /dl"',
                      self.out.getvalue())
        # The line keeps the 200 it was answered.
        self.assertEqual(
            [(line["decision"], line["reason"], line["status"])
             for line in lines],
            [("blocked", DROP_CLOSED_AT_RELOAD, 200)])

    def test_a_body_still_going_up_when_its_path_is_blocked_is_cut(self):
        """An upload decided before the block would otherwise send all it
        has; the origin reads none of what the guest sends after."""
        ended, got, after, lines = self._stream(
            b"POST /up HTTP/1.1\r\nHost: a.example\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n4\r\nfour\r\n", b"four",
            policy_document("* a.example * allow", "POST a.example /up block"),
            rest=b"4\r\nmore\r\n0\r\n\r\n")
        self.assertTrue(ended, "the upload outlived the block")
        self.assertNotIn(b"more", got)
        self.assertEqual(after, b"", "the guest was answered on a closed "
                         "connection")
        self.assertEqual(
            [(line["decision"], line["reason"], line["status"])
             for line in lines],
            [("blocked", DROP_CLOSED_AT_RELOAD, None)])

    def test_an_answer_the_new_document_allows_alike_comes_whole(self):
        ended, got, _, lines = self._stream(
            b"GET /dl HTTP/1.1\r\nHost: a.example\r\n\r\n", b"GET /dl ",
            policy_document("* a.example * allow",
                            "GET a.example /other block"),
            answer=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                   b"4\r\nfour\r\n",
            rest=b"4\r\nmore\r\n0\r\n\r\n")
        self.assertFalse(ended, "a reload that allows it closed it")
        self.assertIn(b"more", got)
        self.assertEqual([(line["decision"], line["status"])
                          for line in lines], [("allowed", 200)])
        self.assertNotIn("closed at a reload", self.out.getvalue())

    def test_a_relay_held_after_a_reload_is_asked_of_the_new_policy(self):
        """A reload between a relay's decision and its hold does not see
        it, so the hold asks the policy enforced then, and closes it
        before a byte moves."""
        insp = Inspection(make_policy("* a.example * allow"))
        asked = []

        def otherwise(policy):
            asked.append(policy)
            return "decided otherwise"

        ours, theirs = self._pair()
        gone = socket.socket()
        gone.close()
        with insp.unread(otherwise, make_policy(), ours, gone) as held:
            self.assertEqual(theirs.recv(1), b"")
            insp.close_unread(insp.policy)
            raise OSError("what the relay meets on a socket closed so")
        self.assertEqual((held.why, asked), ("decided otherwise",
                                             [insp.policy]))
        insp.close_unread(insp.policy)
        self.assertEqual(len(asked), 1, "a closed relay was asked again")

    def test_a_relay_its_own_policy_decided_is_not_asked_at_its_hold(self):
        """With no reload since its decision there is nothing to ask, and a
        request is not decided twice."""
        insp = Inspection(make_policy("* a.example * allow"))
        asked = []
        ours, _ = self._pair()
        with insp.unread(asked.append, insp.policy, ours) as held:
            pass
        self.assertEqual((held.why, asked), (None, []))

    def test_what_a_reload_asks_of_a_request(self):
        """Each way _forward would not relay its request as it did: refused,
        its readings split too, or filtered where it was not; and an
        upgrade's, to a name a splice decides or brokered now. On port 80 a
        splice rule allows."""
        def asked(target, rules, pinned=None, brokered=None, filtered=(),
                  was_filtered=False, upgrade=True):
            offer = ("Upgrade: websocket\r\nConnection: Upgrade\r\n"
                     if upgrade else "")
            req = parse_request(f"GET {target} HTTP/1.1\r\nHost: a.example"
                                f"\r\n{offer}\r\n".encode())
            policy = make_policy(*rules, tls="inspect")._replace(
                request_filters=RequestFilters(tuple(
                    RequestFilter(h, "/bin/true") for h in filtered), "d"))
            return inspect_http._relayed_otherwise(
                req, brokered, False, pinned, was_filtered)(policy)

        allowed = ("* a.example * allow",)
        self.assertIsNone(asked("/ws", allowed))
        self.assertEqual(
            asked("/a%2Fb", ("* a.example /a%2Fb allow",
                             "* a.example /a/* block")),
            "its request is refused now, readings decided differently: "
            "rule * a.example /a%2Fb and rule * a.example /a/*")
        self.assertEqual(asked("/ws", ()), "its request is refused now, "
                         "blocked by rule: default")
        self.assertEqual(asked("/ws", ("* a.example * splice",),
                               pinned="a.example"),
                         "rule * a.example * splices a.example now")
        self.assertIsNone(asked("/ws", ("* a.example * splice",)))
        self.assertEqual(asked("/ws", allowed, brokered="k"),
                         "a.example is brokered otherwise now")
        # Its next request is decided by the document.
        self.assertIsNone(asked("/r", ("* a.example * splice",),
                                pinned="a.example", upgrade=False))
        self.assertIsNone(asked("/r", allowed, brokered="k", upgrade=False))
        self.assertEqual(asked("/ws", allowed, filtered=("*.example",)),
                         "a.example's request bodies are filtered now, and "
                         "a filtered host takes no upgrade")
        self.assertEqual(asked("/up", allowed, filtered=("*.example",),
                               upgrade=False),
                         "a.example's request bodies are filtered now")
        # Its body went whole through a filter before it was sent.
        self.assertIsNone(asked("/up", allowed, filtered=("*.example",),
                                was_filtered=True, upgrade=False))
        self.assertIsNone(asked("/up", allowed, was_filtered=True,
                                upgrade=False))

    def test_what_a_reload_asks_of_a_splice(self):
        def asked(*rules):
            return inspect_tls._unspliced("a.apple.com")(
                make_policy(*rules, tls="inspect"))

        self.assertIsNone(asked("* *.apple.com * splice"))
        self.assertIsNone(asked("* a.apple.com * splice"))
        self.assertEqual(asked("GET a.apple.com /x allow"),
                         "a.apple.com is no longer spliced: its requests "
                         "are decided one by one now")
        self.assertEqual(asked(), "a.apple.com is no longer spliced: "
                         "default blocks it now")
        self.assertEqual(asked("* *.apple.com * allow"),
                         "a.apple.com is no longer spliced: rule "
                         "* *.apple.com * allows it now")

    def test_a_relay_s_own_error_is_raised_where_none_closed_it(self):
        insp = Inspection(make_policy("* a.example * allow"))
        ours, _ = self._pair()
        with self.assertRaises(OSError):
            with insp.unread(lambda policy: None, insp.policy, ours):
                raise OSError("a reset")


class TestStatusFile(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(self.dir))
        self.path = os.path.join(self.dir, "inspect-status.json")

    def _listener(self, path):
        mod = _mod()
        return mod, Listener(
            [], io.StringIO(), policy=make_policy(tls="splice"),
            status_path=path)

    def test_it_writes_the_counters(self):
        _, listener = self._listener(self.path)
        listener.inspection.counters.record_splice()
        listener.write_status()
        doc = json.loads(Path(self.path).read_text())
        self.assertEqual(doc["dispositions"]["spliced"], 1)
        self.assertIn("written_at", doc)

    def test_no_path_means_count_but_never_write(self):
        """A figure that only accumulates when someone is watching is a figure
        nobody can trust."""
        _, listener = self._listener(None)
        listener.inspection.counters.record_splice()
        listener.write_status()
        self.assertEqual(listener.status()["dispositions"]["spliced"], 1)

    def test_an_unwritable_path_never_takes_the_listener_down(self):
        """This runs on the accept loop -- the thread whose death stops the
        guest reaching anything at all. A missing diagnostic is the lesser
        failure by a wide margin."""
        _, listener = self._listener(os.path.join(self.dir, "no", "such",
                                                  "status.json"))
        listener.write_status()   # must not raise

    def test_the_failure_is_logged_rather_than_swallowed_silently(self):
        out = io.StringIO()
        listener = Listener(
            [], out, policy=make_policy(tls="splice"),
            status_path=os.path.join(self.dir, "no", "such", "status.json"))
        listener.write_status()
        self.assertIn("could not write", out.getvalue())

    def test_an_unserialisable_counter_never_takes_the_listener_down(self):
        """The wrapper promises it never raises, and the except clause has to
        be as wide as the promise. json.dump raises TypeError, not OSError, for
        a value it cannot encode -- so a counter added in a later rung that is
        not a plain int or str would, under a narrower clause, kill the accept
        loop and with it the guest's whole egress. It must cost the status file
        instead."""
        out = io.StringIO()
        listener = Listener(
            [], out, policy=make_policy(tls="splice"),
            status_path=self.path)
        listener.status = lambda: {"a_later_rungs_counter": object()}
        listener.write_status()   # must not raise
        self.assertIn("could not write", out.getvalue())


class TestTargetNormalisation(unittest.TestCase):
    """The table, and the encoded-separator cases it exists for.

    Nothing here asserts a disposition. What it fixes is the string: the one
    this listener acts on and the one the origin acts on have to be the same
    string BEFORE a matcher is written against either.
    """

    def norm(self, target):
        return normalise_path(target)

    def test_dot_segments_resolve(self):
        for target, expected in (
                ("/repos/myorg/../../secret", "/secret"),
                ("/a/./b", "/a/b"),
                ("/a/b/../c", "/a/c"),
                ("/a/b/..", "/a/"),
                ("/a/b/.", "/a/b/"),
                ("/../../etc/passwd", "/etc/passwd"),
                ("/..", "/"),
                ("/", "/"),
        ):
            self.assertEqual(self.norm(target), expected, target)

    def test_duplicate_slashes_collapse(self):
        self.assertEqual(self.norm("/a//b///c"), "/a/b/c")
        self.assertEqual(self.norm("//"), "/")

    def test_a_trailing_slash_is_kept_because_it_names_another_resource(self):
        self.assertEqual(self.norm("/a/"), "/a/")
        self.assertEqual(self.norm("/a"), "/a")

    def test_unreserved_encodings_decode(self):
        self.assertEqual(self.norm("/%61%62c"), "/abc")
        self.assertEqual(self.norm("/a%2Db%5Fc%7Ed"), "/a-b_c~d")

    def test_reserved_encodings_stay_encoded_in_uppercase(self):
        """`%3F` is not a `?` -- decoding it would move the query boundary --
        and one spelling per path is what keeps a matcher honest."""
        self.assertEqual(self.norm("/a%3fb"), "/a%3Fb")
        self.assertEqual(self.norm("/a%20b"), "/a%20b")
        self.assertEqual(self.norm("/%c3%a9"), "/%C3%A9")

    def test_an_encoded_dot_decodes_and_then_resolves(self):
        """The other end of the traversal case: the dots become dots before
        the resolution runs, so `%2e%2e` cannot slip past it."""
        self.assertEqual(self.norm("/a/%2e%2e/b"), "/b")
        self.assertEqual(self.norm("/a/%2E/b"), "/a/b")

    def test_an_encoded_slash_stays_encoded_in_uppercase(self):
        """npm asks for every scoped package this way. Refused, an install
        goes on without an optional dependency it cannot fetch and fails
        only when the missing binary is run."""
        self.assertEqual(self.norm("/@types%2fnode"), "/@types%2Fnode")
        self.assertEqual(self.norm("/a%2Fb/c"), "/a%2Fb/c")
        self.assertEqual(self.norm("/a%2F"), "/a%2F")

    def test_a_dot_segment_beside_an_encoded_slash_resolves_on_real_ones(self):
        """What is sent is resolved, so the readings are of what the origin
        gets."""
        self.assertEqual(self.norm("/a%2Fb/../c"), "/c")

    def test_an_encoded_slash_an_origin_would_resolve_further_is_refused(self):
        """The case the whole unit turns on. At an origin that splits on
        `%2f` these are dot or empty segments, and resolved there they reach
        a path neither reading names: the first is `/secret`."""
        for target in ("/repos/myorg%2f..%2f..%2fsecret", "/a/%2e%2e%2fb",
                       "/v2/..%2Fadmin", "/a%2F.%2Fb", "/a%2F%2Fb", "/%2F",
                       "/a%2F.."):
            with self.assertRaises(RequestUnreadable, msg=target) as caught:
                self.norm(target)
            self.assertIn("encoded slash", str(caught.exception))

    def test_a_dot_segment_with_params_behind_an_encoded_slash_is_refused(
            self):
        for target in ("/v1/files%2F..;%2Fadmin", "/a%2F.%3Bx/b"):
            with self.assertRaises(RequestUnreadable, msg=target):
                self.norm(target)

    def test_a_path_with_an_encoded_slash_reads_both_ways(self):
        self.assertEqual(path_readings("/@types%2Fnode"),
                         ("/@types%2Fnode", "/@types/node"))
        self.assertEqual(path_readings("/a/b"), ("/a/b",))

    def test_a_stray_percent_is_refused(self):
        for target in ("/a%", "/a%zz", "/a%2"):
            with self.assertRaises(RequestUnreadable, msg=target):
                self.norm(target)

    def test_the_query_is_carried_through_untouched(self):
        """`paths` will match the path alone. Matching the full target would
        deny `/v1/messages?stream=true` under `paths = ["/v1/messages"]` for a
        reason an operator cannot see in their config."""
        self.assertEqual(self.norm("/a/../b?x=%2f&y=%2E"), "/b?x=%2f&y=%2E")
        self.assertEqual(self.norm("/a?"), "/a?")

    def test_params_are_left_inside_their_segment(self):
        """Stripping `;params` is a legacy reading, and this listener does not
        get to decide the origin shares it."""
        self.assertEqual(self.norm("/a;v=1/b"), "/a;v=1/b")

    def test_a_dot_segment_with_params_is_refused(self):
        """`..;` is `..` to a servlet container and a name to the matcher:
        `/v1/files/..;/admin` matched `/v1/files/*` and reached `/admin`."""
        for target in ("/v1/files/..;/admin", "/v1/files/..;x=1/admin",
                       "/a/.;/b", "/a/%2e%2e;/b"):
            with self.assertRaises(RequestUnreadable, msg=target):
                self.norm(target)

    def test_a_dot_segment_with_encoded_params_is_refused(self):
        """`%3B` stays encoded here, so `..%3B` was a name to the matcher --
        and `..` to an origin that decodes before it strips params:
        `/v1/files/..%3B/admin` matched `/v1/files/*` and reached
        `/admin`."""
        for target in ("/v1/files/..%3B/admin", "/v1/files/..%3bx=1/admin",
                       "/a/.%3B/b", "/a/%2e%2e%3b/b"):
            with self.assertRaises(RequestUnreadable, msg=target):
                self.norm(target)

    def test_encoded_params_on_an_ordinary_segment_are_carried(self):
        self.assertEqual(self.norm("/a/b%3Bv=1/c"), "/a/b%3Bv=1/c")

    def test_a_backslash_is_refused_literal_or_encoded(self):
        """Some origins read it as a separator, and then `..\\..\\admin` is a
        traversal the resolution never saw."""
        for target in ("/v1/files/..\\..\\admin", "/v1/files/%5c..%5cadmin",
                       "/a%5Cb"):
            with self.assertRaises(RequestUnreadable, msg=target):
                self.norm(target)

    def test_params_on_an_ordinary_segment_are_still_carried(self):
        self.assertEqual(self.norm("/a/..x;v=1/b"), "/a/..x;v=1/b")
        self.assertEqual(self.norm("/a/b;jsessionid=1"), "/a/b;jsessionid=1")

    def test_a_fragment_is_refused(self):
        with self.assertRaises(RequestUnreadable):
            self.norm("/a#b")

    def test_an_absolute_form_target_is_normalised_too(self):
        """Otherwise the one form that moves the name out of the Host header is
        also the one that skips the path work."""
        target, authority = normalise_target(
            "GET", "http://h.example/a/../b")
        self.assertEqual((target, authority), ("/b", "h.example"))

    def test_an_absolute_form_authority_ends_before_a_query(self):
        """A query can carry a slash of its own, and splitting the authority on
        that one puts half the query into the name being authorised."""
        target, authority = normalise_target(
            "GET", "http://h.example?next=/a/b")
        self.assertEqual(authority, "h.example")
        self.assertEqual(target, "/?next=/a/b")


class TestTheNormalisedFormIsWhatGoesUpstream(_CleartextRig):
    """The half a table cannot hold. A normalisation the origin never sees is
    a second reading of the path, which is the defect it was written to close.
    """

    def test_the_origin_gets_the_resolved_path(self):
        log, _, dialled = self._run(
            ["h.example"],
            b"GET /repos/myorg/../../secret HTTP/1.1\r\nHost: h.example\r\n"
            b"Connection: close\r\n\r\n",
            responses=[_OK])
        self.assertEqual(len(dialled), 1)
        sent = dialled[0][1]
        self.assertTrue(sent.startswith(b"GET /secret HTTP/1.1\r\n"),
                        sent[:60])
        self.assertNotIn(b"..", sent.split(b"\r\n")[0])
        self.assertIn("forward", log)

    def test_a_slash_an_origin_would_resolve_never_reaches_it(self):
        log, answer, dialled = self._run(
            ["h.example"],
            b"GET /a%2f..%2fb HTTP/1.1\r\nHost: h.example\r\n\r\n")
        self.assertEqual(dialled, [])
        self.assertTrue(answer.startswith(b"HTTP/1.1 400 "), answer[:40])
        self.assertIn("unreadable request", log)

    def test_an_encoded_slash_goes_up_encoded(self):
        """Decoded, it would be the separator reading chosen for an origin
        that reads it as a byte."""
        log, _, dialled = self._run(
            ["registry.example"],
            b"GET /@types%2fnode HTTP/1.1\r\nHost: registry.example\r\n"
            b"Connection: close\r\n\r\n",
            responses=[_OK])
        self.assertEqual(len(dialled), 1)
        sent = dialled[0][1]
        self.assertTrue(
            sent.startswith(b"GET /@types%2Fnode HTTP/1.1\r\n"), sent[:60])
        self.assertIn("forward", log)


if __name__ == "__main__":
    unittest.main()


class TestCallerIdentity(unittest.TestCase):
    """Only this workload may talk to its own inspector.

    Defence in depth behind `workload_filter`, which already drops a non-root
    packet aimed at a live inspector address that is not the sender's own. This
    layer exists because that guard is one rule in a table the listener does
    not own and cannot verify -- and because of what got past it before it was
    fixed: a dial from any local uid both REACHED this listener and was written
    into the workload's egress records, so the records described traffic the
    workload never sent.

    The identification is `moatery/peer_identity.py` (shared with the broker),
    which reads /proc/net rather than using SO_PEERCRED -- that is AF_UNIX-only
    and yields nothing on a listener bound to an address.
    """

    def setUp(self):
        _inline_threads(self)


    # The listener admits a caller whose uid equals its OWN, so every case here
    # is relative to that uid -- and it must not be the uid running the tests.
    # A root runner makes the listener's own uid 0, which turns "root is
    # refused" into "the workload's own uid is admitted": green while measuring
    # the opposite. Pinned to a synthetic workload uid instead.
    OWN_UID = 10007

    def _handled(self, mod, caller_uid, own_uid=OWN_UID, told=None,
                 orphaned=False, closed=False, ranges=None):
        """Drive one connection with the caller lookup answering `caller_uid`,
        in a listener running as `own_uid` and told to serve `told`, over a
        connection the caller has `closed` or not."""
        local = ("198.18.0.1", CLEARTEXT.inspect_port)
        out = io.StringIO()
        listener = Listener([_listener_with(local)], out, caller_uid=told,
                            caller_ranges=ranges)
        conn = _mock_conn()
        with unittest.mock.patch("os.getuid", return_value=own_uid), \
                unittest.mock.patch.object(inspect_listener, "peer_caller",
                                           return_value=(caller_uid, orphaned)), \
                unittest.mock.patch.object(inspect_listener, "peer_closed",
                                           return_value=closed):
            listener._handle(conn, ("192.0.2.1", 1024), _listener_with(local))
        return listener, conn, out.getvalue()

    def test_a_foreign_uid_is_refused_and_counted(self):
        mod = _mod()
        listener, conn, log = self._handled(mod, self.OWN_UID + 1)
        self.assertIn(DROP_FOREIGN_CALLER, log)
        self.assertIn("rejected", log)
        self.assertIn("suspect=yes", log)
        conn.close.assert_called()
        snap = listener.status()
        self.assertEqual(snap["drop_reasons"][DROP_FOREIGN_CALLER], 1)
        self.assertEqual(snap["suspects"], 1)
        self.assertEqual(snap["dispositions"]["blocked"], 1)

    def test_the_workloads_own_uid_is_admitted(self):
        """The listener runs as _wl-<name>, so its own uid IS the workload's."""
        mod = _mod()
        listener, _conn, log = self._handled(mod, self.OWN_UID)
        self.assertNotIn(DROP_FOREIGN_CALLER, log)
        self.assertEqual(
            listener.status()["drop_reasons"][DROP_FOREIGN_CALLER], 0)

    def test_a_told_uid_is_served_in_place_of_the_listeners_own(self):
        """The sidecar placement: the workload is another uid by design, so
        the listener is told which. Told, the listener's own uid is a
        foreign caller like any other -- the flag replaces the default, it
        does not widen it."""
        mod = _mod()
        told = self.OWN_UID + 5
        listener, _conn, log = self._handled(mod, told, told=told)
        self.assertNotIn(DROP_FOREIGN_CALLER, log)
        self.assertEqual(
            listener.status()["drop_reasons"][DROP_FOREIGN_CALLER], 0)
        listener, conn, log = self._handled(mod, self.OWN_UID, told=told)
        self.assertIn(DROP_FOREIGN_CALLER, log)
        self.assertIn(f"caller_uid={self.OWN_UID}", log)
        conn.close.assert_called()

    def test_every_uid_of_the_namespace_is_served_and_no_other(self):
        """The netns placement: container root, the user and a subuid are
        all the workload; the edges of each range are exact, and the
        listener's own uid is served only if a range holds it."""
        mod = _mod()
        ranges = ((524288, 1000), (self.OWN_UID, 1), (600000, 10))
        for uid in (524288, 525287, self.OWN_UID, 600000, 600009):
            with self.subTest(served=uid):
                _listener, _conn, log = self._handled(mod, uid, ranges=ranges)
                self.assertNotIn(DROP_FOREIGN_CALLER, log)
        for uid in (0, 524287, 525288, self.OWN_UID + 1, 600010):
            with self.subTest(refused=uid):
                _listener, conn, log = self._handled(mod, uid, ranges=ranges)
                self.assertIn(DROP_FOREIGN_CALLER, log)
                self.assertIn(f"caller_uid={uid}", log)
                conn.close.assert_called()
        _listener, _conn, log = self._handled(mod, self.OWN_UID,
                                              ranges=((524288, 1000),))
        self.assertIn(DROP_FOREIGN_CALLER, log)

    def test_root_is_refused_even_though_nftables_exempts_it(self):
        """The nft guard exempts `meta skuid != 0` so a host-wide drop does not
        catch `diagnose`/`doctor`. Neither dials this listener -- nothing in the
        tree does -- so that exemption is about packets, not about callers. Root
        probing a workload's inspector by hand and landing in its egress records
        was the second half of the defect this closes."""
        mod = _mod()
        listener, conn, log = self._handled(mod, 0)
        self.assertIn(DROP_FOREIGN_CALLER, log)
        conn.close.assert_called()

    def test_a_caller_no_read_finds_is_refused(self):
        """A row lost to the table changing is in a later read, so a caller
        every read misses is one that kept its row out of the table, or a
        lookup that names no one: either way it is not served as the
        workload."""
        mod = _mod()
        listener, conn, log = self._handled(mod, None)
        self.assertIn(DROP_CALLER_UNRESOLVED, log)
        self.assertIn("suspect=yes", log)
        conn.close.assert_called()
        conn.recv.assert_not_called()
        snap = listener.status()
        self.assertEqual(snap["drop_reasons"][DROP_CALLER_UNRESOLVED], 1)
        self.assertEqual(snap["caller_unresolved"], 1)

    def _read_until(self, answers):
        """Drive one connection with the lookup answering `answers` in
        turn; the lookup's mock is returned to count its reads."""
        local = ("198.18.0.1", CLEARTEXT.inspect_port)
        out = io.StringIO()
        listener = Listener([_listener_with(local)], out)
        with unittest.mock.patch("os.getuid", return_value=self.OWN_UID), \
                unittest.mock.patch.object(
                    inspect_listener, "peer_caller",
                    side_effect=answers) as lookup, \
                unittest.mock.patch.object(inspect_listener, "peer_closed",
                                           return_value=False):
            listener._handle(_mock_conn(), ("192.0.2.1", 1024),
                             _listener_with(local))
        return listener, out.getvalue(), lookup

    def test_a_caller_missed_once_is_named_by_a_later_read(self):
        """A row lost to the table changing under one read is in the next,
        so a foreign caller is refused, and the workload served by name,
        rather than either being admitted unnamed."""
        missed = (None, False)
        listener, log, lookup = self._read_until(
            [missed, (self.OWN_UID + 1, False)])
        self.assertIn(DROP_FOREIGN_CALLER, log)
        self.assertEqual(lookup.call_count, 2)
        listener, log, _ = self._read_until([missed, missed,
                                             (self.OWN_UID, False)])
        self.assertNotIn("rejected", log)
        self.assertEqual(listener.status()["caller_unresolved"], 0)

    def test_a_caller_is_refused_unnamed_only_after_every_read(self):
        missed = (None, False)
        listener, log, lookup = self._read_until(
            [missed] * (inspect_listener.CALLER_READS - 1)
            + [(self.OWN_UID, False)])
        self.assertNotIn("rejected", log)
        listener, log, lookup = self._read_until(
            [missed] * inspect_listener.CALLER_READS)
        self.assertEqual(lookup.call_count, inspect_listener.CALLER_READS)
        self.assertIn(DROP_CALLER_UNRESOLVED, log)

    def test_an_orphaned_caller_is_refused_without_reading_again(self):
        listener, log, lookup = self._read_until([(None, True)])
        self.assertIn(DROP_CALLER_CLOSED, log)
        self.assertEqual(lookup.call_count, 1)

    def test_a_caller_that_closed_before_the_lookup_is_refused(self):
        """Its row is still in the table, owned by no socket, and its bytes
        are still readable. Admitting that as unresolved let any local uid
        have a request forwarded -- brokered, where the policy says so -- by
        closing before the listener looked."""
        mod = _mod()
        listener, conn, log = self._handled(mod, None, orphaned=True)
        self.assertIn(DROP_CALLER_CLOSED, log)
        self.assertIn("rejected", log)
        conn.close.assert_called()
        conn.recv.assert_not_called()
        snap = listener.status()
        self.assertEqual(snap["drop_reasons"][DROP_CALLER_CLOSED], 1)
        self.assertEqual(snap["caller_unresolved"], 0)

    def test_a_caller_that_reset_before_the_lookup_is_refused(self):
        """A reset takes the row with it, so the lookup names no one, as it
        does for a live caller lost to churn; its request is still queued.
        Admitting that as unresolved let any local uid have a request
        forwarded, brokered included, by writing it and resetting."""
        mod = _mod()
        listener, conn, log = self._handled(mod, None, closed=True)
        self.assertIn(DROP_CALLER_CLOSED, log)
        conn.close.assert_called()
        conn.recv.assert_not_called()
        snap = listener.status()
        self.assertEqual(snap["drop_reasons"][DROP_CALLER_CLOSED], 1)
        self.assertEqual(snap["caller_unresolved"], 0)

    def test_a_named_caller_is_not_asked_whether_it_closed(self):
        """The state is read only when the lookup names no one: a caller
        it named is refused or served on its uid alone."""
        mod = _mod()
        listener, _conn, log = self._handled(mod, self.OWN_UID, closed=True)
        self.assertNotIn(DROP_CALLER_CLOSED, log)
        self.assertEqual(
            listener.status()["drop_reasons"][DROP_CALLER_CLOSED], 0)

    def test_the_lookup_reads_the_tables_the_listener_was_given(self):
        """Listeners bound in a container's namespace have their callers in
        its table; a lookup that read this namespace's would name none."""
        local = ("198.18.0.1", CLEARTEXT.inspect_port)
        tables = object()
        listener = Listener([_listener_with(local)], io.StringIO(),
                            peer_tables=tables)
        with unittest.mock.patch.object(
                inspect_listener, "peer_caller",
                return_value=(self.OWN_UID, False)) as lookup, \
                unittest.mock.patch("os.getuid", return_value=self.OWN_UID):
            listener._handle(_mock_conn(), ("192.0.2.1", 1024),
                             _listener_with(local))
        self.assertIs(lookup.call_args.args[2], tables)

    def test_callers_are_refused_once_the_tables_holder_has_exited(self):
        """Read through a process that has gone, there is no table left to
        name a caller in, and admitting each one unnamed would serve any
        uid that can reach the listener. A real connection and a real
        lookup: the holder is killed and reaped before the caller dials."""
        holder = subprocess.Popen(["sleep", "60"])
        self.addCleanup(holder.wait)
        self.addCleanup(holder.kill)
        tables = peer_identity.netns_tables(holder.pid)
        srv = socket.socket()
        self.addCleanup(srv.close)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        client = socket.create_connection(srv.getsockname())
        self.addCleanup(client.close)
        conn, peer = srv.accept()
        self.addCleanup(conn.close)
        local = ("127.0.0.1", CLEARTEXT.inspect_port)
        self.assertIs(peer_identity.listed_in(srv, tables), True)
        holder.kill()
        holder.wait()
        out = io.StringIO()
        listener = Listener([_listener_with(local)], out,
                            peer_tables=tables)
        listener._handle(conn, peer, _listener_with(local))
        snap = listener.status()
        self.assertEqual(snap["drop_reasons"][DROP_NO_SOCKET_TABLE], 1)
        self.assertEqual(snap["caller_unresolved"], 0)
        self.assertIn(DROP_NO_SOCKET_TABLE, out.getvalue())
        self.assertNotIn("suspect=yes", out.getvalue())
        self.assertEqual(client.recv(1), b"")

    def test_a_raising_lookup_refuses_the_caller(self):
        """A lookup that throws names no one, and one that always threw
        would serve every uid that can reach the listener; the connection
        is refused and the listener carries on."""
        local = ("198.18.0.1", CLEARTEXT.inspect_port)
        out = io.StringIO()
        listener = Listener([_listener_with(local)], out)
        conn = _mock_conn()
        with unittest.mock.patch.object(inspect_listener, "peer_caller",
                                        side_effect=RuntimeError("boom")):
            listener._handle(conn, ("192.0.2.1", 1024),
                             _listener_with(local))
        self.assertIn(DROP_CALLER_UNRESOLVED, out.getvalue())
        conn.close.assert_called()
        conn.recv.assert_not_called()
        snap = listener.status()
        self.assertEqual(snap["caller_unresolved"], 1)
        self.assertEqual(snap["drop_reasons"][DROP_CALLER_UNRESOLVED], 1)

    def test_the_accept_loop_does_not_wait_on_the_lookup(self):
        """The lookup reads the kernel's whole socket table. On the accept
        loop, any local uid connecting in a loop would slow every accept
        behind it; in the connection's thread it holds only that thread."""
        local = ("198.18.0.1", CLEARTEXT.inspect_port)
        listener = Listener([_listener_with(local)], io.StringIO())
        started, release = threading.Event(), threading.Event()

        def slow_lookup(*_args):
            started.set()
            release.wait(5.0)
            return self.OWN_UID + 1, False

        with unittest.mock.patch.object(inspect_listener.threading, "Thread",
                                        _REAL_THREAD), \
                unittest.mock.patch("os.getuid", return_value=self.OWN_UID), \
                unittest.mock.patch.object(inspect_listener, "peer_caller",
                                           side_effect=slow_lookup):
            listener._handle(_mock_conn(), ("192.0.2.1", 1024),
                             _listener_with(local))
            self.assertTrue(started.wait(5.0))
            self.assertEqual(listener._identifying.held, 1)
            release.set()
            for _ in range(100):
                if listener._identifying.held == 0:
                    break
                time.sleep(0.01)
        self.assertEqual(listener._identifying.held, 0)
        self.assertEqual(listener._ceiling.held, 0,
                         "a foreign caller took a serving slot")

    def test_the_identifying_slot_comes_back_either_way(self):
        for caller in (self.OWN_UID, self.OWN_UID + 1, None):
            with self.subTest(caller=caller):
                listener, _conn, _log = self._handled(_mod(), caller)
                self.assertEqual(listener._identifying.held, 0)

    def test_past_the_identifying_bound_the_loop_stops_accepting(self):
        """Refused there, any local uid could get the workload's connections
        refused by keeping the lookups busy. Left in the kernel's queue, a
        connection is accepted once a slot comes back."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        client = socket.create_connection(srv.getsockname())
        self.addCleanup(client.close)
        listener = Listener([srv], io.StringIO())
        listener._identifying = Ceiling(1)
        self.assertTrue(listener._identifying.admit())
        handled = threading.Event()

        def handle(conn, *_args):
            conn.close()
            handled.set()

        loop = _REAL_THREAD(target=listener.accept_loop, daemon=True)
        with unittest.mock.patch.object(listener, "_handle",
                                        side_effect=handle):
            loop.start()
            self.assertFalse(handled.wait(0.5),
                             "accepted with every identifying slot held")
            listener._identifying.release()
            self.assertTrue(handled.wait(5.0),
                            "not accepted once a slot came back")
            listener.stop()
            loop.join(5)
        self.assertFalse(loop.is_alive())
        self.assertEqual(listener.rejected, 0)

    def test_the_check_runs_before_the_ceiling(self):
        """A foreign caller must not be able to spend a slot the workload
        needs. With limit=0 every connection is over capacity, so whichever
        check runs first is the reason that gets recorded."""
        local = ("198.18.0.1", CLEARTEXT.inspect_port)
        out = io.StringIO()
        listener = Listener([_listener_with(local)], out, limit=0)
        with unittest.mock.patch("os.getuid", return_value=self.OWN_UID), \
                unittest.mock.patch.object(inspect_listener, "peer_caller",
                                           return_value=(self.OWN_UID + 1,
                                                         False)):
            listener._handle(_mock_conn(), ("192.0.2.1", 1024),
                             _listener_with(local))
        snap = listener.status()
        self.assertEqual(snap["drop_reasons"][DROP_FOREIGN_CALLER], 1)
        self.assertEqual(snap["drop_reasons"][DROP_CEILING], 0)
