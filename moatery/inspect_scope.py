"""
inspect_scope: what every connection decision is made against.

A workload's policy, counters, record, upstream pool and minter, bundled so
the planes are functions with one dependency. The accept loop, the ceiling
and the status file belong to the process (moatery/inspect_listener.py).
"""

import contextlib
import json
import socket
import sys
import threading

from .egress_record import SUSPECT_REASONS, Record, RequestLog
from .egress_upstream import Upstream
from .inspect_counters import Counters
from .inspect_document import parse_default
from .inspect_policy import Policy
from .request_filter import FILTER_INFLIGHT_MAX, FILTER_PROCESSES_MAX, Budget


class Inspection:
    """One workload's policy, counters, record, upstream pool and minter."""

    def __init__(self, policy=None, *, out=None, minter=None,
                 record_path=None, broker_endpoint=None):
        self.out = out if out is not None else sys.stdout
        # A test convenience, never a product default: the entrypoint will
        # not construct a Listener without a loaded policy, and no document
        # loads without stating its `default`. The tests that only exercise
        # the shape get a `default` block and no rules, under `splice`, NOT
        # TLS_DEFAULT: the product default terminates, which needs a CA, a
        # minter and a state directory none of the shape tests have, so a
        # Listener built with no policy is explicitly not exercising it.
        self.policy = policy if policy is not None else Policy(
            tls="splice", default=parse_default({"action": "block"},
                                                "splice"))
        # The counters exist whether or not a status file is ever written: a
        # figure that only accumulates when someone is watching is a figure
        # nobody can trust.
        self.counters = Counters(self.policy)
        # None means "build no record", the same convention the status path
        # uses and for the same reason: the shape tests construct a Listener
        # with no workload name and no directory to write into, and a
        # diagnostic that made those impossible would be a diagnostic that
        # decides which tests can exist.
        self.record = RequestLog(
            record_path, out=self.out,
            on_failure=self.counters.record_write_failure)
        # None under `tls = "splice"`, and the entrypoint refuses to start
        # without one under `tls = "inspect"`. Not defaulted here: a Listener
        # that terminated with no minter would have no leaf to present and
        # would fail every guest handshake while reporting itself healthy.
        self.minter = minter
        self.upstream = Upstream(
            broker_endpoint, pinned=lambda host: self.policy.pinned(host))
        # Shared by every request this process holds a body for.
        self.filter_budget = Budget(FILTER_INFLIGHT_MAX)
        self.filter_slots = threading.BoundedSemaphore(FILTER_PROCESSES_MAX)
        # (document digest, run) pairs already warned about.
        self._unrunnable = set()
        self._unrunnable_lock = threading.Lock()
        # What relays past its one decision, which nothing after reads: a
        # splice, a request from its head to the end of its answer, and a
        # connection past a 101. A reload asks each again.
        self._unread = set()
        self._unread_lock = threading.Lock()

    @contextlib.contextmanager
    def unread(self, otherwise, decided, *socks):
        """Hold a relay of `socks` that no later decision reads, while it
        runs, for a reload to close (close_unread). `otherwise(policy)` is
        why that policy would not relay it as `decided` did, or None.

        Asked of the policy enforced as it starts too, where a reload
        since its decision replaced `decided`: that reload did not see it.
        What the relay meets once it is closed so is not raised; `why`
        says it was closed.
        """
        held = Unread(otherwise, socks)
        with self._unread_lock:
            self._unread.add(held)
            if self.policy is not decided:
                held.close_unless(self.policy)
        try:
            yield held
        except Exception:
            if held.why is None:
                raise
        finally:
            with self._unread_lock:
                self._unread.discard(held)

    def close_unread(self, policy):
        """Close each held relay `policy` would not relay as it was
        decided."""
        with self._unread_lock:
            for held in self._unread:
                held.close_unless(policy)

    def log(self, line):
        # One write of the line WITH its newline. print() writes the two
        # separately, and a connection thread logging between them joins
        # two decisions into one journal line.
        self.out.write(line + "\n")
        self.out.flush()

    def drop(self, where, reason, detail=None, *, host=None, mode=None,
             rec=None, answered=None, verb="drop", rule=None,
             rule_split=None, **fields):
        """One refusal: counted, recorded, and logged.

        The record line is `rec`, the request's own, or else a line for the
        whole connection in `mode`; with neither, none is written, which is
        right only for a caller that is not this workload. `answered` is the
        status the guest was given, if any. `rule` and `rule_split` name
        the rules that decided a connection; a request's are on `rec`
        already. The journal line's reason begins with the reason as
        counted, so a grep for one finds the other.
        """
        self.counters.record_drop(reason, host)
        if rec is None and mode is not None:
            rec = Record(self.record, where, mode, host=host)
            rec.set(status=answered)
            emit = True
        else:
            emit = False
        if rec is not None:
            rec.set(decision="blocked", reason=reason)
            if answered is not None:
                rec.set(status=answered)
            if rule is not None:
                rec.set(rule=rule, rule_split=rule_split)
            rule, rule_split = rec.fields["rule"], rec.fields["rule_split"]
            if emit:
                rec.emit()
        text = reason if detail is None else f"{reason}: {detail}"
        if reason in SUSPECT_REASONS:
            fields["suspect"] = "yes"
        named = "".join(f" {k}={v}" for k, v in
                        ((("host", host),) + tuple(fields.items())
                         + rule_fields(rule, rule_split))
                        if v is not None)
        self.log(f"{verb} {where}{named} reason={quoted(text)}")

    def warn_unrunnable(self, digest, run, why):
        """Say once per loaded document that a filter's `run` cannot be
        exec'd: every request it covers is answered 502 until then."""
        with self._unrunnable_lock:
            if (digest, run) in self._unrunnable:
                return
            self._unrunnable.add((digest, run))
        self.log(f"WARNING: request filter {run} cannot be run ({why}): "
                 f"every request it covers is answered 502 until it can "
                 f"be, or the document is changed and reloaded")

    def note(self, where, kind, detail, *, host=None):
        """One thing the operator asked to hear about, deciding nothing:
        counted by its kind and logged. The reason begins with the kind, as
        a drop's begins with its reason."""
        self.counters.record_note(kind)
        named = "" if host is None else f" host={host}"
        self.log(f"note {where}{named} reason={quoted(f'{kind}: {detail}')}")


class Unread:
    """A relay held by Inspection.unread: `why` it was closed, None while
    a policy relays it as it was decided."""

    def __init__(self, otherwise, socks):
        self._otherwise, self._socks = otherwise, socks
        self.why = None

    def close_unless(self, policy):
        """Close the relay's sockets if `policy` would not relay it as it
        was decided. Under the lock the relay is held by, so a socket is
        never shut after the relay's own thread let go of it."""
        if self.why is not None:
            return
        self.why = self._otherwise(policy)
        if self.why is None:
            return
        for sock in self._socks:
            try:
                # The socket's own, not an SSLSocket's, which would drop
                # its TLS state from under the relay's thread. Each end
                # then reads as closed, and the relay returns.
                socket.socket.shutdown(sock, socket.SHUT_RDWR)
            except OSError:
                pass


def rule_fields(rule, rule_split=None):
    """The journal's `rule=` and `rule_split=` fields, as (key, value)
    pairs, from the names of the rules that decided a line."""
    if rule is None:
        return ()
    if rule_split is None:
        return (("rule", quoted(rule)),)
    return (("rule", quoted(rule)), ("rule_split", quoted(rule_split)))


def quoted(text):
    """`text` as one journal field: double-quoted, with the quote, the
    backslash and every control character escaped.

    Guest bytes reach these lines, through a name or an error that repeats
    what it could not read. Escaped, nothing in them can end the field and
    be read as a field of its own.
    """
    return json.dumps(str(text), ensure_ascii=False)
