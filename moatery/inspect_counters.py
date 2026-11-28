"""inspect_counters: what the egress inspector reports about itself.

The writer of the `--status` file, which is exactly `Counters.snapshot()`.
`egress_status` holds the bounded per-host map and the atomic replace.
"""

import threading

from .inspect_document import TLS_DEFAULT
from .egress_record import (
    DROP_INTERNAL, DROP_REASONS, DROP_UNCLASSIFIED, NOTE_ECH, NOTE_KINDS,
    PER_HOST_REASONS, SUSPECT_REASONS,
)
from .egress_status import STATUS_TOP_N, BoundedCounts
from .tls_hello import TLS_EXT_ECH

class Counters:
    """What the listener reports, and the only place any of it is defined.

    `notes` counts the journal's note lines by kind. `ech.seen` is the ECH
    note's count: the encrypted_client_hello extension wherever it appears,
    which GREASE dominates, so it measures capability. `ech.alarm` counts
    the extension on a hello whose name no rule names, which is real ECH
    reaching for somewhere no one listed. `alpn_offered` counts the
    protocols hellos offered, each once per hello.

    `dispositions` is not one unit: a TLS decision is per connection
    (`spliced`, `terminated`) and a cleartext or terminated one per request
    (`allowed`); `blocked` is whichever was refused. `drop_reasons` sums
    to `blocked` exactly, and `suspects` is its SUSPECT_REASONS part.
    `bumped` is how a refusal was delivered, not a decision, so it stands
    outside `dispositions`.

    The per-host maps are bounded, since their keys can come from the guest;
    `per_host_totals` stays exact.
    """

    def __init__(self, policy=None, top_n=STATUS_TOP_N):
        self._lock = threading.Lock()
        self.dispositions = {"spliced": 0, "terminated": 0, "allowed": 0,
                             "blocked": 0}
        self.bumped = 0
        # Records the per-request sink could not take. The warning is logged
        # once; this is what shows the record is incomplete.
        self.record_failures = 0
        # Connections admitted whose caller the lookup could not name.
        self.caller_unresolved = 0
        # Pre-seeded, so an absent reason and a zero one look the same.
        self.drop_reasons = {reason: 0 for reason in DROP_REASONS}
        self._unclassified = 0
        self.notes = {kind: 0 for kind in NOTE_KINDS}
        self.ech_alarm = 0
        self.alpn_offered = BoundedCounts(top_n)
        self.per_host = {reason: BoundedCounts(top_n)
                         for reason in PER_HOST_REASONS}
        # Brokered requests, by host and by credential name, never the
        # material: this process has never seen it.
        self.credentialed = 0
        self.credentialed_hosts = BoundedCounts(top_n)
        self.per_credential = BoundedCounts(top_n)
        # Brokered requests the origin answered 401 or 403: every layer of
        # ours succeeded and the provider still said no.
        self.credential_unauthorized = 0
        # Requests a filter forwarded, by what it did to the body. Its
        # refusals and failures are drop reasons.
        self.filtered = {"passed": 0, "rewrote": 0}
        # The per-host DROP_INTERNAL figure, under the key the status
        # document names it by.
        self.internal_refusals = self.per_host[DROP_INTERNAL]
        # Every rule as loaded, which is what this process enforces whatever
        # the file now says.
        self.lists = _lists(policy)

    def set_lists(self, policy) -> None:
        """The rules of a policy reloaded, which is enforced from now."""
        lists = _lists(policy)
        with self._lock:
            self.lists = lists

    def record_hello(self, hello, allowable: bool) -> None:
        """What one readable ClientHello offered. `allowable`, whether a
        request to its name could be allowed, is asked by the caller, not
        here again."""
        with self._lock:
            for name in dict.fromkeys(hello.alpn):
                self.alpn_offered.add(name)
            if TLS_EXT_ECH in hello.extensions and not allowable:
                self.ech_alarm += 1

    def record_note(self, kind: str) -> None:
        """One note line. A kind not in NOTE_KINDS gets a key of its own,
        which is a bug in the listener made visible."""
        with self._lock:
            self.notes[kind] = self.notes.get(kind, 0) + 1

    def record_splice(self) -> None:
        with self._lock:
            self.dispositions["spliced"] += 1

    def record_termination(self) -> None:
        """One connection whose guest handshake we completed and then
        served."""
        with self._lock:
            self.dispositions["terminated"] += 1

    def record_write_failure(self) -> None:
        """One record the sink refused: RequestLog's failure callback."""
        with self._lock:
            self.record_failures += 1

    def record_caller_unresolved(self) -> None:
        """One connection admitted without naming its caller."""
        with self._lock:
            self.caller_unresolved += 1

    def record_bump(self) -> None:
        """One handshake completed to deliver a refusal; the refusal itself
        is counted by record_drop."""
        with self._lock:
            self.bumped += 1

    def record_forward(self) -> None:
        with self._lock:
            self.dispositions["allowed"] += 1

    def record_drop(self, reason: str, host: str = None) -> None:
        """One refused connection or request, by reason, spelled as the
        journal spells it."""
        with self._lock:
            self.dispositions["blocked"] += 1
            if reason in self.drop_reasons:
                self.drop_reasons[reason] += 1
            else:
                # Counted, so drop_reasons still sums to blocked.
                self._unclassified += 1
            if host and reason in self.per_host:
                self.per_host[reason].add(host)

    def record_filtered(self, kind: str) -> None:
        """One request forwarded with the body a filter let through."""
        with self._lock:
            self.filtered[kind] += 1

    def record_credentialed(self, host: str, credential: str) -> None:
        """One request sent to the broker, counted once its dial succeeds."""
        with self._lock:
            self.credentialed += 1
            self.credentialed_hosts.add(host)
            self.per_credential.add(credential)

    def record_credential_unauthorized(self) -> None:
        """One brokered request the origin answered 401 or 403."""
        with self._lock:
            self.credential_unauthorized += 1

    def snapshot(self, *, open_now: int, refused: int) -> dict:
        with self._lock:
            reasons = dict(self.drop_reasons)
            if self._unclassified:
                reasons[DROP_UNCLASSIFIED] = self._unclassified
            return {
                "dispositions": dict(self.dispositions),
                "drop_reasons": reasons,
                "suspects": sum(reasons[r] for r in SUSPECT_REASONS),
                "ech": {"seen": self.notes[NOTE_ECH],
                        "alarm": self.ech_alarm},
                "notes": dict(self.notes),
                "alpn_offered": self.alpn_offered.snapshot(),
                "bumped": self.bumped,
                "record_failures": self.record_failures,
                "caller_unresolved": self.caller_unresolved,
                "internal_refusals": self.internal_refusals.snapshot(),
                "internal_refusals_total": self.internal_refusals.total,
                "per_host": {reason: counts.snapshot()
                             for reason, counts in self.per_host.items()},
                "per_host_totals": {reason: counts.total
                                    for reason, counts in
                                    self.per_host.items()},
                "credentialed": self.credentialed,
                "credentialed_hosts": self.credentialed_hosts.snapshot(),
                "per_credential": self.per_credential.snapshot(),
                "credential_unauthorized": self.credential_unauthorized,
                "filtered": dict(self.filtered),
                "concurrency": {"open": open_now, "refused": refused},
                "lists": dict(self.lists),
            }


def _lists(policy):
    if policy is None:
        return {"tls": TLS_DEFAULT, "default": None, "rules": [],
                "credentials": {}, "internal_expected": [],
                "internal_addresses": {}, "request_filters": []}
    return {
        "tls": policy.tls,
        "default": _rule(policy.default, ("action", "status")),
        "rules": [_rule(r, ("method", "host", "path", "action", "status",
                            "credential"))
                  for r in policy.rules],
        "credentials": dict(policy.credentials),
        "internal_expected": list(policy.internal_expected),
        "internal_addresses": {host: list(addresses) for host, addresses
                               in policy.internal_addresses},
        "request_filters": [
            {"host": f.host, "run": f.run, "spliced": list(f.spliced)}
            for f in policy.request_filters.filters
        ],
    }


def _rule(rule, keys):
    """A rule as the document spells it, with each block's status and
    each keyed allow's credential."""
    out = {k: getattr(rule, k) for k in keys}
    return {k: v for k, v in out.items()
            if v is not None or k not in ("status", "credential")}
