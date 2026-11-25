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
    DROP_CREDENTIAL_UNNAMED,
    DROP_READINGS_SPLIT,
    TLS_DEFAULT,
    TLS_MODES,
    NO_REQUEST_FILTERS,
    RequestFilters,
    Rule,
    host_matches,
    host_rank,
    inspect_policy_digest,
    loosen_path,
    matching_rules,
    normalize_hostname,
    parse_default,
    parse_rules,
    path_readings,
    rule_host,
)


def readings(path):
    """(reading, loose) for each reading of a path `decide` asks about:
    an encoded slash's two (path_readings), then each one's loose
    reading (loosen_path)."""
    exact = path_readings(path)
    return tuple((r, False) for r in exact) + tuple(
        dict.fromkeys((loosen_path(r), True) for r in exact))


class Decision(NamedTuple):
    """What happens to one request, and which rules said so.

    `action` is the deciding rule's, or "block" where a path's readings
    disagree or a brokered name is reached by a pattern. `rule` decided
    the path as written and `rule_split`, where another rule did, another
    of its readings (`readings`). `reason` is a block's drop reason.
    `credential` is the one an allowed request is brokered with.
    """

    action: str
    status: int | None
    rule: Rule
    rule_split: Rule | None
    reason: str | None
    credential: str | None

    @property
    def blocked(self) -> bool:
        return self.action == "block"


class Policy(NamedTuple):
    """One workload's rules, as read at start or at a reload. Tuples, since
    nothing may edit them after load: a reload replaces the whole.

    `credentials` pairs a name with the credential its requests are
    brokered with. `internal_expected` admits nothing. It names the hosts
    the host's own private-address rule excepts, so a failed dial into
    private space can be reported as a missing exception rather than a
    host that is down.
    """

    tls: str
    default: Rule
    rules: tuple = ()
    credentials: tuple = ()
    internal_expected: tuple = ()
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

    def decide(self, method: str, host: str, path: str) -> Decision:
        """What happens to one request: an uppercase method, a normalised
        name, and a normalised path without its query.

        Each reading of the path is decided by its most specific rule, or
        `default`. Readings decided differently are blocked, since the
        origin chooses between them. A brokered name's request goes only
        where a rule whose host is that name allows it, so a pattern or
        `default` never carries its key.
        """
        decided = [self._deciding(method, host, reading, loose)
                   for reading, loose in readings(path)]
        rule = decided[0]
        # Every reading against the first: one that decides alike by
        # another rule says nothing of the readings after it.
        split = next((r for r in decided[1:]
                      if (r.action, r.status) != (rule.action, rule.status)),
                     None)
        if split is not None:
            return Decision("block", 403, rule, split, DROP_READINGS_SPLIT,
                            None)
        split = next((r for r in decided[1:] if r != rule), None)
        if rule.action == "block":
            return Decision("block", rule.status, rule, split, DROP_BLOCKED,
                            None)
        credential = self.credential_for(host)
        if credential is not None and any(r.host != host for r in decided):
            return Decision("block", 403, rule, split,
                            DROP_CREDENTIAL_UNNAMED, None)
        return Decision(rule.action, None, rule, split, None, credential)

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


def _said(rule):
    """`default` in the summary: its action, and a block's status."""
    return rule.action if rule.status is None else (
        f"{rule.action}:{rule.status}")


DOCUMENT_KEYS = ("tls", "default", "rules", "credentials",
                 "internal_expected")
# The keys of the document rules replaced. Named, so a document still
# written in them is told what it is now rather than that they are unknown.
RETIRED_KEYS = ("hosts", "policy", "splice")


def load_policy(path):
    """Read the policy document, or raise.

    There is no default document: an empty one is refused for its missing
    `default`, so a fallback could not be told from an operator who allowed
    nothing.
    """
    with open(path) as f:
        text = f.read()
    # From the text parsed, not a second read: a rewrite between the two would
    # advertise the new digest while enforcing the old document.
    digest = inspect_policy_digest(text)
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError(
            f"{path}: expected a JSON object, got {type(doc).__name__}")
    try:
        return policy_from_document(doc)._replace(digest=digest)
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from None


def policy_from_document(doc):
    """A Policy from a parsed document, or ValueError: load_policy's whole
    reading but the file and its digest."""
    retired = [k for k in RETIRED_KEYS if k in doc]
    if retired:
        raise ValueError(
            f"the document has {', '.join(map(repr, retired))}: a policy "
            f"is now a 'default' and a list of 'rules', each saying what "
            f"happens to one method, host and path. docs/POLICY.md says "
            f"how to write them")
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
    credentials = _credentials(doc.get("credentials"), tls, rules)
    internal_expected = _names(doc, "internal_expected")
    return Policy(tls=tls, default=default, rules=rules,
                  credentials=credentials,
                  internal_expected=tuple(
                      normalize_hostname(h) for h in internal_expected))


def _credentials(value, tls, rules):
    """The `credentials` table: a name to the credential its requests are
    brokered with. A name, never a pattern, so a key never goes to a host
    no one named."""
    if value is None:
        return ()
    if not isinstance(value, dict):
        raise ValueError("'credentials' is not a table")
    if value and tls == "splice":
        raise ValueError(
            "'credentials' with tls 'splice': a spliced connection is "
            "never decrypted, so no credential could be brokered")
    out = {}
    for key, credential in value.items():
        try:
            name = rule_host(key)
        except ValueError as exc:
            raise ValueError(f"'credentials': {exc}") from None
        if name == "*" or name.startswith("*."):
            raise ValueError(
                f"'credentials': {key!r} is a pattern; a credential is "
                f"brokered to a name, so its key never goes to a host no "
                f"one named")
        if not isinstance(credential, str) or not credential.strip():
            raise ValueError(
                f"'credentials': {key!r} is {credential!r}, which is not "
                f"a credential's id")
        if name in out:
            raise ValueError(f"'credentials' names {name!r} twice")
        for rule in rules:
            if rule.action == "splice" and host_matches(rule.host, name):
                raise ValueError(
                    f"'credentials' names {name!r}, which splice "
                    f"{rule.name} covers: a spliced connection is never "
                    f"decrypted, so the credential could never be "
                    f"brokered")
        out[name] = credential.strip()
    return tuple(sorted(out.items()))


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
