"""The inspector's policy document, as the listener holds it.

`load_policy` reads the JSON document into a `Policy` that is never edited
after: a reload replaces it whole. The hostname rule, the rule grammar and
the matcher are inspect_document's, shared with whatever writes the
document; this module imports no writer.

`Policy.decide` is the one answer to what happens to a request. The
listener asks it, and so does every reader that replays the record, so a
replay cannot disagree with the inspector.
"""

import json
from typing import NamedTuple

from .inspect_document import (
    DROP_BLOCKED,
    DROP_READINGS_SPLIT,
    TLS_DEFAULT,
    TLS_MODES,
    NO_REQUEST_FILTERS,
    RequestFilters,
    Rule,
    decode_path,
    host_matches,
    host_rank,
    inspect_policy_digest,
    loosen_path,
    matching_rules,
    method_readings,
    normalize_hostname,
    parse_default,
    parse_rules,
    path_readings,
)


def readings(path):
    """(reading, loose) for each reading of a path `decide` asks about:
    each of an encoded slash's two (path_readings), as sent and decoded
    (decode_path), the path as sent first; then each one's loose reading
    (loosen_path)."""
    exact = tuple(dict.fromkeys(
        r for split in path_readings(path)
        for r in (split, decode_path(split))))
    return tuple((r, False) for r in exact) + tuple(
        dict.fromkeys((loosen_path(r), True) for r in exact))


class Decision(NamedTuple):
    """What happens to one request, and which rules said so.

    `action` is the deciding rule's, or "block" where a request's
    readings disagree. `rule` decided the method as sent and the path as
    written, and `rule_split`, where another rule did, another pair of
    their readings (`method_readings`, `readings`). `reason` is a
    block's drop reason. `credential` is the host's, for an allowed
    request to a brokered host, which goes to the broker; `keyed` is
    whether the broker attaches it, which only a rule naming it says.
    """

    action: str
    status: int | None
    rule: Rule
    rule_split: Rule | None
    reason: str | None
    credential: str | None
    keyed: bool = False

    @property
    def blocked(self) -> bool:
        return self.action == "block"


class Policy(NamedTuple):
    """One workload's rules, as read at start or at a reload. Tuples, since
    nothing may edit them after load: a reload replaces the whole.

    `credentials` pairs a name with the credential a rule for it names,
    derived from the rules: its every allowed request goes to the broker.
    `internal_expected` names the hosts that may be dialled in private
    space, and `internal_addresses` pairs each with the addresses it was
    pinned to at load (egress_upstream.pin_internal), the only ones there
    it is dialled at.
    """

    tls: str
    default: Rule
    rules: tuple = ()
    credentials: tuple = ()
    internal_expected: tuple = ()
    internal_addresses: tuple = ()
    # The digest of the text parsed, echoed into the status file so a reader
    # can tell a listener enforcing the file on disk from one holding an older
    # one.
    digest: str = ""
    # The request-filter document loaded beside it, so a reload swaps the
    # pair or neither. Its summary is logged on a line of its own.
    request_filters: RequestFilters = NO_REQUEST_FILTERS

    @property
    def summary(self) -> str:
        splices = sum(1 for r in self.rules if r.action == "splice")
        return (f"tls={self.tls} default={_said(self.default)} "
                f"rules={len(self.rules)} splice={splices} "
                f"credentials={len(self.credentials)} "
                f"internal_expected={len(self.internal_expected)}")

    def pinned(self, host) -> tuple:
        return dict(self.internal_addresses).get(host, ())

    @property
    def splice_hosts(self) -> tuple:
        """The hosts of the splice rules, whose names are never read."""
        return tuple(r.host for r in self.rules if r.action == "splice")

    def credential_for(self, host: str):
        """The credential this name's requests are brokered with, or None."""
        for name, credential in self.credentials:
            if name == host:
                return credential
        return None

    def decide(self, method: str, host: str, path: str,
               overrides=()) -> Decision:
        """What happens to one request: an uppercase method, a normalised
        name, a normalised path without its query, and the methods its
        overrides name (method_overrides).

        Each reading of the method (method_readings) is crossed with each
        reading of the path, and each pair is decided by its most specific
        rule, or `default`. Pairs decided differently, by action, status
        or credential, are blocked, since the origin chooses between them.
        An allowed request to a brokered name goes to the broker, keyed
        only where the deciding rule names the credential.
        """
        decided = []
        for reading, loose in readings(path):
            decided += self.deciding_methods(
                method, host, reading, loose, overrides).values()
        rule = decided[0]
        # Every pair against the first: one that decides alike by another
        # rule says nothing of the pairs after it.
        split = next((r for r in decided[1:] if r.said != rule.said), None)
        if split is not None:
            return Decision("block", 403, rule, split, DROP_READINGS_SPLIT,
                            None)
        split = next((r for r in decided[1:] if r != rule), None)
        if rule.action == "block":
            return Decision("block", rule.status, rule, split, DROP_BLOCKED,
                            None)
        credential = self.credential_for(host)
        return Decision(rule.action, None, rule, split, None, credential,
                        rule.credential is not None)

    def deciding_methods(self, method, host, path, loose=False,
                         overrides=()) -> dict:
        """The rule deciding each method reading of one path reading, as
        sent first.

        The GET a HEAD reads as is left out where a HEAD rule decides the
        HEAD and ranks level with or above the rule deciding the GET by
        host, then path (head_decides), the order every rule ranks in.
        """
        by = {m: self._deciding(m, host, path, loose)
              for m in method_readings(method, overrides)}
        if ("GET" in by and "GET" not in (method,) + tuple(overrides)
                and head_decides(by["HEAD"], by["GET"], loose)):
            del by["GET"]
        return by

    def _deciding(self, method, host, path, loose=False):
        found = matching_rules(self.rules, method, host, path, loose)
        return found[0] if found else self.default

    def matching(self, method, host, path, loose=False) -> list:
        """Every rule matching one reading, most specific first, then
        `default`: the order `decide` is answered in."""
        return matching_rules(self.rules, method, host, path, loose) + [
            self.default]

    def listed(self, host: str) -> bool:
        """Whether a rule whose host is not `*` matches this name: the
        question at the front of a connection, before any request."""
        return any(r.host != "*" and host_matches(r.host, host)
                   for r in self.rules)

    def named(self, host: str) -> bool:
        """Whether some rule has this name as its exact host."""
        return any(r.host == host for r in self.rules)

    def sole(self, host: str):
        """The rule that decides every request to this name, or None when
        its requests are decided one by one.

        `default` where no rule matches the name. Otherwise the matching
        rule with the most specific host, when it is the only rule with
        that host and its method and path are `*`: every request to the
        name is decided at that host or one more specific, and there is
        none more specific.
        """
        matching = [r for r in self.rules if host_matches(r.host, host)]
        if not matching:
            return self.default
        top = max(matching, key=lambda r: host_rank(r.host)).host
        at_top = [r for r in matching if r.host == top]
        if len(at_top) == 1 and at_top[0].whole_host:
            return at_top[0]
        return None

    def may_allow(self, host: str) -> bool:
        """Whether some request to this name could be allowed.

        The name's matching hosts, most specific first: one with an allow
        (or a splice, which port 80 forwards) could allow, and one with a
        rule of every method and path decides every request that reaches
        it. Past them all, `default` does. True for a name nothing allows
        costs a dial; False for one something allows would refuse it, so
        it is never said.
        """
        levels = {}
        for r in self.rules:
            if host_matches(r.host, host):
                levels.setdefault(r.host, []).append(r)
        for level in sorted(levels, key=host_rank, reverse=True):
            rules = levels[level]
            if any(r.action != "block" for r in rules):
                return True
            if any(r.whole_host for r in rules):
                return False
        return self.default.action != "block"


def head_decides(head, get, loose=False) -> bool:
    """Whether the rule deciding a HEAD decides it alone, outranking the
    rule deciding the GET it reads as: it names HEAD, and ranks level
    with or above it by host, then path (`Rule.ranked`)."""
    return (not head.default and head.method == "HEAD"
            and head.ranked(loose)[:2] >= get.ranked(loose)[:2])


def _said(rule):
    """`default` in the summary: its action, and a block's status."""
    return rule.action if rule.status is None else (
        f"{rule.action}:{rule.status}")


DOCUMENT_KEYS = ("tls", "default", "rules", "internal_expected")


def load_policy(path):
    """Read the policy document, or raise.

    There is no default document: an empty one is refused for its missing
    `default`, so a fallback could not be told from an operator who allowed
    nothing.
    """
    with open(path) as f:
        text = f.read()
    return policy_from_text(text, path)


def policy_from_text(text, where):
    """A Policy from a document's text, or ValueError naming `where`:
    load_policy's whole reading but opening the file."""
    # From the text parsed, not a second read: a rewrite between the two would
    # advertise the new digest while enforcing the old document.
    digest = inspect_policy_digest(text)
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError(
            f"{where}: expected a JSON object, got {type(doc).__name__}")
    try:
        return policy_from_document(doc)._replace(digest=digest)
    except ValueError as exc:
        raise ValueError(f"{where}: {exc}") from None


def policy_from_document(doc):
    """A Policy from a parsed document, or ValueError: load_policy's whole
    reading but the file and its digest."""
    # A misspelt key would otherwise read as absent.
    unknown = sorted(set(doc) - set(DOCUMENT_KEYS))
    if unknown:
        raise ValueError(
            f"the document has {', '.join(map(repr, unknown))}, which it "
            f"does not take; its keys are {', '.join(DOCUMENT_KEYS)}")
    # One of two words or refused: every branch asks for "inspect" or
    # "splice", and an unknown mode would skip the CA check and splice
    # everything.
    tls = doc.get("tls")
    if tls is None:
        tls = TLS_DEFAULT
    if tls not in TLS_MODES:
        raise ValueError(
            f"'tls' is {tls!r}; it is one of "
            + ", ".join(repr(m) for m in TLS_MODES))
    # Stated, so the document says plainly whether the hut is open.
    if "default" not in doc:
        raise ValueError(
            "'default' is missing: it says what happens to a request no "
            'rule matches, {"action": "allow"} or {"action": "block"}')
    default = parse_default(doc["default"], tls)
    rules = parse_rules(doc.get("rules", []), tls)
    credentials = tuple(sorted({(r.host, r.credential) for r in rules
                                if r.credential is not None}))
    internal_expected = _names(doc, "internal_expected")
    for name in internal_expected:
        # Pinned by resolving it at load, which a pattern cannot be.
        if "*" in name:
            raise ValueError(
                f"'internal_expected' holds {name!r}, a pattern; it holds "
                f"names, each pinned to the addresses it resolves to")
    return Policy(tls=tls, default=default, rules=rules,
                  credentials=credentials,
                  internal_expected=tuple(
                      normalize_hostname(h) for h in internal_expected))


def _names(doc, key):
    """One of the document's name lists: absent is empty, and every entry is
    a non-empty string, checked here rather than on the first connection.
    """
    value = doc.get(key)
    if value is None:
        return []
    # `{}` or `""` is a key of the wrong type, not an empty list.
    if not isinstance(value, list):
        raise ValueError(f"{key!r} is not a list")
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(
                f"{key!r} holds {item!r}, which is not a host name "
                f"or pattern")
    return value
