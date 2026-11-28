"""The inspector's policy document: the vocabulary its writer and reader share.

The hostname rule every name is matched by, the two TLS modes, the one
form a request path is matched in, the rules and how the one that decides
a request is found, and the digest that tells the document on disk from
the one a running listener holds. Nothing about a workload: no config grammar,
no uid, no path. The listener imports this and never a writer, and
tests/test_closure.py holds that line.
"""

import fnmatch
import functools
import hashlib
import ipaddress
import re
import socket
import urllib.parse
from typing import NamedTuple


# --- Hostname vocabulary: one normalisation, one refusal, one comparison ---

def normalize_hostname(host: str) -> str:
    """A hostname in the one form every match is made against: lowercased,
    one trailing root dot removed. Otherwise the spelling is the bypass.
    """
    host = host.strip().lower()
    return host[:-1] if host.endswith(".") and host != "." else host


def hostname_control_character(host: str) -> str | None:
    """The first control character in a name, or None if it carries none.

    A name read off the wire goes into journal lines, where a bare LF would
    start a second record the guest wrote. Refused at the parse rather than
    escaped at each log site. The character is returned so each caller can
    raise its own exception type.
    """
    for ch in host:
        if ch < " " or ch == "\x7f":
            return ch
    return None


# What a guest-supplied name may be spelled with once normalised: every DNS
# name a client resolves, `_` included, and every IPv4 literal.
HOSTNAME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_.")


def hostname_bad_character(host: str) -> str | None:
    """The first character in a normalised name that no name is spelled
    with, or None.

    fnmatch's `*` matches anything, so `*.example.com` would admit
    `a reason='x' .example.com`, a name that then forges a field of the
    journal line it is written into.
    """
    for ch in host:
        if ch not in HOSTNAME_CHARS:
            return ch
    return None


def hostname_empty_label(host: str) -> bool:
    """Whether a normalised name has an empty label.

    normalize_hostname strips one root dot and every match normalises
    again, so `a.example..` would be admitted as `a.example` and dialled
    and logged as `a.example.`.
    """
    return "" in host.split(".")


def hostname_odd_address(host: str) -> str | None:
    """The IPv4 address a normalised name is, where it is spelt other
    than as four decimal numbers, or None.

    The resolver reads `127.1`, `2130706433`, `0x7f.1` and `0177.0.0.1`
    as 127.0.0.1, so a rule naming an address would match one spelling
    of it while the dial reached it by any.
    """
    try:
        packed = socket.inet_aton(host)
    except OSError:
        return None
    address = socket.inet_ntoa(packed)
    try:
        if str(ipaddress.IPv4Address(host)) == host:
            return None
    except ValueError:
        pass
    return address


def hostname_match(host: str, patterns) -> bool:
    """Whether a hostname is authorised by a list of fnmatch patterns.

    fnmatchcase on normalised names, since fnmatch's case handling varies by
    platform. `*.example.com` does not match `example.com`.
    """
    host = normalize_hostname(host)
    if not host:
        return False
    return any(fnmatch.fnmatchcase(host, normalize_hostname(p))
               for p in patterns)


def patterns_overlap(a: str, b: str) -> bool:
    """Whether two fnmatch host patterns can name a host in common.

    Exact when either has no wildcard; with two wildcards it can miss a
    shared name, so a caller that must never let one through checks the
    name too.
    """
    a = normalize_hostname(a)
    b = normalize_hostname(b)
    if not a or not b:
        return False
    return a == b or fnmatch.fnmatchcase(a, b) or fnmatch.fnmatchcase(b, a)


def pattern_covers(outer: str, inner: str) -> bool:
    """Whether every host `inner` names, `outer` names too.

    Exact when `inner` has no wildcard; otherwise `inner`'s wildcards are
    read as the characters they are, which `outer`'s `*` matches.
    """
    outer = normalize_hostname(outer)
    inner = normalize_hostname(inner)
    if not outer or not inner:
        return False
    return outer == inner or fnmatch.fnmatchcase(inner, outer)


# --- The two TLS modes ---
#
# `splice` checks the SNI and relays the connection undecrypted. `inspect`,
# the default, terminates and authorises every request inside, which is
# the only mode in which a rule holds per request. It needs the
# guest to trust the workload's CA; `splice` is for a guest that cannot,
# and is the widest bypass in the document.
TLS_MODES = ("splice", "inspect")
TLS_DEFAULT = "inspect"


# --- A request path's readings ---

def path_readings(path):
    """The paths an origin may serve for a normalised request path.

    Origins split on whether `%2F` separates two segments or sits inside
    one, so a path holding one has both readings, and the origin, not the
    relay, picks.
    """
    split = path.replace("%2F", "/")
    return (path,) if split == path else (path, split)


def loosen_path(path):
    """A path's loose reading: lowercased, each segment's `;params` cut
    (at `;` or `%3B`), and a trailing slash dropped.

    Origins split on all three: `/a/`, `/a;v=1` and `/A` are `/a` to
    some and other paths to the rest. A request's loose reading is
    matched against its rules' loose paths, so none of the three steps
    around a rule.
    """
    segments = (segment.replace("%3B", ";").partition(";")[0]
                for segment in path.split("/"))
    return ("/" + "/".join(s for s in segments if s)).lower()


# --- A request method's readings ---

# Where a request names another method for the origin to run. A closed
# list: an override spelt any other way is not read. A CGI-style origin
# reads `_` in a header's name as `-`, and PHP reads a query key with a
# space or `.` for `_`, an unmatched `[` too, and leading spaces dropped.
OVERRIDE_HEADERS = ("x-http-method-override", "x-http-method",
                    "x-method-override")
OVERRIDE_QUERY_KEY = "_method"
_PHP_KEY = str.maketrans(" .[", "___")

# More is no client's request, and each is asked of every rule.
OVERRIDES_MAX = 4


def method_overrides(headers, query):
    """The methods a request's overrides name, uppercased and once each:
    each element of each override header in `headers`, (name, value)
    with names lowercased, then each `_method` in `query`, split on `&`
    and `;` and percent-decoded. An empty one names nothing; one that is
    not a token, or more than OVERRIDES_MAX, is a ValueError.
    """
    found = []
    for name, value in headers:
        if name.replace("_", "-") in OVERRIDE_HEADERS:
            found += (v.strip() for v in value.split(","))
    for pair in query.replace(";", "&").split("&") if query else ():
        key, _, value = pair.partition("=")
        key = urllib.parse.unquote_plus(key).lstrip(" ")
        if key.translate(_PHP_KEY) == OVERRIDE_QUERY_KEY:
            found.append(urllib.parse.unquote_plus(value))
    for value in found:
        if any(c not in HTTP_TOKEN_CHARS for c in value):
            raise ValueError(f"method override {value!r} is not a token")
    found = tuple(dict.fromkeys(v.upper() for v in found if v))
    if len(found) > OVERRIDES_MAX:
        raise ValueError(f"{len(found)} method overrides, more than "
                         f"{OVERRIDES_MAX}")
    return found


def method_readings(method, overrides=()):
    """The methods an origin may run for a request: as sent, then each
    override, then GET where one is HEAD, which many origins run as GET.
    `Policy.decide` drops that GET where a HEAD rule decides."""
    found = (method,) + tuple(overrides)
    if "HEAD" in found:
        found += ("GET",)
    return tuple(dict.fromkeys(found))


@functools.lru_cache(maxsize=4096)
def loose_rule_path(path):
    """A rule's path as its loose reading matches it: a prefix's stem
    and an exact path loosened as loosen_path does a request's."""
    if path == "*":
        return path
    if path.endswith("/*"):
        stem = loosen_path(path[:-2])
        return "*" if stem == "/" else stem + "/*"
    return loosen_path(path)


# RFC 3986's unreserved characters, whose escapes are equivalent to them.
_UNRESERVED = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

_HEX = frozenset("0123456789abcdefABCDEF")

# What origins decode from an escape before they route, and a rule's path
# is written with: printable ASCII but the unreserved, decoded already;
# `/`, whose reading is its own; `%`, which would decode twice; `?` and
# `#`, which would end the path; and the backslash, refused.
_DECODED = frozenset(map(chr, range(0x21, 0x7f))) - _UNRESERVED - set(
    "/%?#\\")

_ESCAPE = re.compile(r"%([0-9A-F]{2})")


def decode_path(path):
    """A normalised path's decoded reading: each escape of a character in
    _DECODED decoded, and the rest kept.

    `/a%3Ab` is `/a:b` to an origin that decodes before it routes and
    `/a%3Ab` to one that does not, so both are asked about.
    """
    return _ESCAPE.sub(_decoded, path)


def _decoded(match):
    ch = chr(int(match[1], 16))
    return ch if ch in _DECODED else match[0]


def _decode_unreserved(path):
    """A path with unreserved percent-encodings decoded and the rest kept.

    `%2e` is decoded, so dot-segment resolution sees the dots an origin
    will. Every other escape stays, in uppercase hex, so one path has one
    spelling: an encoded slash among them, which path_readings reads both
    ways.
    """
    out = []
    i = 0
    while i < len(path):
        ch = path[i]
        if ch != "%":
            out.append(ch)
            i += 1
            continue
        digits = path[i + 1:i + 3]
        if len(digits) != 2 or digits[0] not in _HEX or digits[1] not in _HEX:
            raise ValueError(
                f"{path[i:i + 3]!r} in the request target is not a percent "
                "escape, and a target with a stray % in it is read one way "
                "here and another by anything that repairs it")
        decoded = chr(int(digits, 16))
        if decoded in _UNRESERVED:
            out.append(decoded)
        else:
            out.append("%" + digits.upper())
        i += 3
    return "".join(out)


def _resolve_dot_segments(path):
    """A path with `.` and `..` resolved and empty segments collapsed.

    A `..` at the root is discarded, as RFC 3986 says. A trailing slash is
    kept, since `/a` and `/a/` are different resources.
    """
    segments = path.split("/")
    trailing = segments[-1] in ("", ".", "..")
    out = []
    for segment in segments:
        if segment in ("", "."):
            continue                    # collapses `//` in the same pass
        if segment == "..":
            if out:
                out.pop()
            continue
        out.append(segment)
    return "/" + "/".join(out) + ("/" if trailing and out else "")


def normalise_path(path):
    """The canonical form of an origin-form path, or ValueError.

    The query is carried through untouched and is not part of what `paths`
    matches. `;params` stay inside their segment, except on a dot segment,
    which _refuse_second_readings refuses.
    """
    if "#" in path:
        raise ValueError(
            "a fragment in the request target: it is not part of what is sent "
            "to an origin, and a parser that keeps it addresses a different "
            "resource from one that drops it")
    path, sep, query = path.partition("?")
    path = _decode_unreserved(path)
    _refuse_second_readings(path)
    path = _resolve_dot_segments(path)
    _refuse_a_moving_slash(path)
    return path + sep + query


def _refuse_a_moving_slash(path):
    """Refuse a path whose separator reading an origin resolves further.

    An encoded slash that makes a dot segment, an empty one or a `..;`
    reaches, at an origin that splits on it, a path neither reading names:
    `/v2/..%2Fadmin` is `/admin` there.
    """
    split = path_readings(path)[-1]
    if split == path:
        return
    if _resolve_dot_segments(split) != split:
        raise ValueError(
            "an encoded slash in the request target makes a dot or empty "
            "segment of it, so an origin that splits on the slash serves a "
            "path this cannot authorise")
    _refuse_second_readings(split)


def _refuse_second_readings(path):
    """Refuse a decoded path some origins read as another path.

    A backslash is a separator to some origins, and a dot segment with
    `;params` is a dot segment to those that strip params first:
    `/allowed/..;/admin` matches `/allowed/*` and reaches `/admin` there.
    """
    if "\\" in path or "%5C" in path:
        raise ValueError(
            "a backslash in the request target: some origins read it as a "
            "separator and some as a byte, so it is not a path this can "
            "authorise")
    for segment in path.split("/"):
        # `%3B` too, for an origin that decodes before it strips params.
        name, semi, _params = segment.replace("%3B", ";").partition(";")
        if semi and name in (".", ".."):
            raise ValueError(
                f"the segment {segment!r} is a dot segment to an origin that "
                "strips ;params and a name to one that does not, so it is "
                "not a path this can authorise")


# --- Rules: what happens to one kind of request ---
#
# A rule names a method, a host and a path, each a value or a pattern, and
# says what happens to the requests they match. The patterns are shapes
# that nest -- a host's are suffixes of it, a path's are ancestors -- so
# the rules matching one request always rank in a line, and the most
# specific decides. The order of the document never matters.

RULE_ACTIONS = ("allow", "block", "splice")

# What a block is answered with when it names no status.
BLOCK_STATUS = 403

# The name the document's `default` is shown by, where a rule shows its
# method, host and path.
DEFAULT_NAME = "default"

RULE_KEYS = ("method", "host", "path", "action", "status", "credential")

# What the inspector tells the broker in place of a credential's id, for a
# request to a brokered host that no rule naming the credential decided.
KEYLESS = "none"

# The drop reasons a decision gives, here because the decision is made
# here; egress_record lists them with every other.
DROP_BLOCKED = "blocked by rule"
# Two readings of a request decided differently: its method's, or its
# path's, decoded, an encoded slash's or a loose one. The origin chooses
# between them, so neither decides.
DROP_READINGS_SPLIT = "readings decided differently"
DEFAULT_KEYS = ("action", "status")

# RFC 9110 §5.6.2 tchar: what a method is spelled with.
HTTP_TOKEN_CHARS = frozenset(
    "!#$%&'*+-.^_`|~0123456789"
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")


def host_matches(pattern: str, host: str) -> bool:
    """Whether a rule's host matches a normalised name.

    A name matches only itself; `*.d` every name under `d`, at any depth,
    and never `d`; `*` every name.
    """
    if pattern == "*":
        return True
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    return host == pattern


def path_matches(pattern: str, path: str) -> bool:
    """Whether a rule's path matches one normalised reading of a path.

    `P/*` matches `P` and everything under it, never `Px`.
    """
    if pattern == "*":
        return True
    if pattern.endswith("/*"):
        prefix = pattern[:-2]
        return path == prefix or path.startswith(prefix + "/")
    return path == pattern


def host_within(outer: str, inner: str) -> bool:
    """Whether every name the host pattern `inner` matches, `outer`
    matches too."""
    if outer == inner or outer == "*":
        return True
    if not outer.startswith("*.") or inner == "*":
        return False
    return inner.endswith(outer[1:])


def host_rank(host: str) -> tuple:
    """A rule's host's place in the order: a name above every pattern, a
    longer `*.` pattern above a shorter, and `*` last."""
    if host == "*":
        return (0, 0)
    return (1 if host.startswith("*.") else 2, len(host))


def path_rank(path: str) -> tuple:
    """A rule's path's place in the order: exact above every prefix, a
    longer prefix above a shorter, and `*` last."""
    if path == "*":
        return (0, 0)
    return (1 if path.endswith("/*") else 2, len(path))


class Rule(NamedTuple):
    """One rule, normalised: what it matches and what happens to it.

    `status` is a block's answer, BLOCK_STATUS where the rule named none,
    and None for an allow or a splice. `credential` is the id an allow
    keys its requests with, or None. The document's `default` is a Rule
    too, matching every request and outranked by every rule.
    """

    method: str
    host: str
    path: str
    action: str
    status: int | None = None
    default: bool = False
    credential: str | None = None

    @property
    def name(self) -> str:
        """What the record and moathut show the rule by."""
        if self.default:
            return DEFAULT_NAME
        return f"{self.method} {self.host} {self.path}"

    @property
    def rank(self) -> tuple:
        """Host, then path, then method; higher is more specific. Two
        rules matching one request never rank level."""
        return self.ranked()

    def ranked(self, loose=False) -> tuple:
        """`rank`, or with `loose` the rank of the rule's loose path,
        which its loose reading is matched by. Rules level there are
        refused at load unless they decide alike."""
        if self.default:
            return ((-1, 0), (-1, 0), -1)
        path = loose_rule_path(self.path) if loose else self.path
        return (host_rank(self.host), path_rank(path),
                0 if self.method == "*" else 1)

    def matches(self, method: str, host: str, path: str,
                loose=False) -> bool:
        """Whether this rule matches one request: an uppercase method, a
        normalised name, and one normalised reading of its path, with no
        query. With `loose`, the reading is a loose one, matched against
        the rule's loose path."""
        pattern = loose_rule_path(self.path) if loose else self.path
        return (self.default
                or ((self.method == "*" or self.method == method)
                    and host_matches(self.host, host)
                    and path_matches(pattern, path)))

    @property
    def said(self) -> tuple:
        """What the rule decides: its action, a block's status and an
        allow's credential. Readings of one path decided by rules that
        say differently are a split."""
        return (self.action, self.status, self.credential)

    @property
    def whole_host(self) -> bool:
        """Whether this rule decides every request to the names it
        matches: method and path are both `*`."""
        return self.method == "*" and self.path == "*"


def matching_rules(rules, method, host, path, loose=False) -> list:
    """The rules matching one reading of one request, most specific
    first; with `loose`, one loose reading. A linear scan: a document
    holds a few hundred rules."""
    found = [rule for rule in rules
             if rule.matches(method, host, path, loose)]
    found.sort(key=lambda rule: rule.ranked(loose), reverse=True)
    return found


# --- Reading a rule: every refusal a writer and the loader share ---

def rule_method(value) -> str:
    """A rule's method, uppercased, or ValueError."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"method {value!r} is not a method or *")
    if value == "*":
        return value
    if "*" in value or any(c not in HTTP_TOKEN_CHARS for c in value):
        raise ValueError(
            f"method {value!r} is neither * nor a method's name")
    return value.upper()


def rule_host(value) -> str:
    """A rule's host, normalised, or ValueError: a name, `*.` and a
    name, or `*`."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"host {value!r} is not a host name or pattern")
    host = normalize_hostname(value)
    if host == "*":
        # `*.` loses its dot as a root dot would, and is then every host.
        if value.strip() != "*":
            raise ValueError(f"host {value!r}: a *. is followed by a name")
        return host
    name = host[2:] if host.startswith("*.") else host
    if "*" in name:
        raise ValueError(
            f"host {value!r}: a * is the whole host or a leading *. and "
            f"nowhere else")
    ch = hostname_bad_character(name)
    if ch is not None:
        raise ValueError(
            f"host {value!r} holds {ch!r}, which no host name is spelled "
            f"with")
    if hostname_empty_label(name):
        raise ValueError(f"host {value!r} has an empty label")
    address = None if name != host else hostname_odd_address(host)
    if address is not None:
        raise ValueError(
            f"host {value!r} is the address {address} spelt otherwise, "
            f"which a request naming it is refused for; it is written "
            f"{address!r}")
    return host


def rule_path(value) -> str:
    """A rule's path, or ValueError: exact, a prefix ending `/*`, or `*`.

    Never repaired. A request is matched in its normalised form, so a
    rule spelt any other way would match nothing; the refusal gives the
    form to write.
    """
    if not isinstance(value, str) or not value:
        raise ValueError(f"path {value!r} is not a path or *")
    if value == "*":
        return value
    if not value.startswith("/"):
        raise ValueError(f"path {value!r} is neither * nor begins with /")
    if not value.isascii():
        encoded = "".join(ch if ch.isascii() else urllib.parse.quote(ch)
                          for ch in value)
        raise ValueError(
            f"path {value!r} is not ASCII, and a request sends its path "
            f"percent-encoded; it is written {encoded!r}")
    for ch in value:
        if ch.isspace() or ch < " " or ch == "\x7f":
            raise ValueError(
                f"path {value!r} holds {ch!r}, which no request path does")
    if "?" in value:
        raise ValueError(
            f"path {value!r} holds a query, which a rule never matches")
    if "#" in value:
        raise ValueError(
            f"path {value!r} holds a fragment, which no request sends")
    prefix = value.endswith("/*")
    stem = value[:-2] if prefix else value
    if "*" in stem:
        raise ValueError(
            f"path {value!r}: a * is the whole path or a final /* and "
            f"nowhere else, so a path such as /repos/*/pulls is a prefix "
            f"rule, /repos/*, with blocks under it")
    if value == "/*":
        raise ValueError("path '/*' is every path, which is written *")
    if prefix and stem.endswith("/"):
        raise ValueError(
            f"path {value!r}: a prefix does not end in /; it is written "
            f"{_prefix(stem)!r}")
    try:
        normal = decode_path(normalise_path(stem))
    except ValueError as exc:
        raise ValueError(f"path {value!r}: {exc}") from None
    if "*" in normal:
        raise ValueError(
            f"path {value!r}: %2A is a * to an origin that decodes it, and "
            f"a * is the whole path or a final /* and nowhere else")
    if normal != stem:
        raise ValueError(
            f"path {value!r} is not in the form a request is matched in; "
            f"it is written {_prefix(normal) if prefix else normal!r}")
    if prefix and stem.endswith("%2F"):
        raise ValueError(
            f"path {value!r}: with its %2F read as /, every path under "
            f"{stem!r} has an empty segment, which is refused before any "
            f"rule is asked; it is written {stem!r}")
    return value


def _prefix(stem):
    """The prefix rule for a stem, spelt as rule_path takes it."""
    stem = stem.rstrip("/")
    return stem + "/*" if stem else "*"


def _status(value, where) -> int:
    # A bool is an int to Python and not to JSON's reader.
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{where}: status {value!r} is not a status code")
    if not (200 <= value <= 299 or 400 <= value <= 599):
        raise ValueError(
            f"{where}: status {value} is not a 2xx, 4xx or 5xx: a 1xx is "
            f"not a final answer, and a 3xx with no Location sends the "
            f"client nowhere")
    return value


def _refuse_unknown_keys(table, known, where):
    unknown = sorted(set(table) - set(known))
    if unknown:
        raise ValueError(
            f"{where} has {', '.join(map(repr, unknown))}, which it does "
            f"not take; its keys are {', '.join(known)}")


def _named(table, i):
    """How a rule is named in a refusal before it is read: by its three
    fields as written, or by its place."""
    fields = [table.get(k) for k in ("method", "host", "path")]
    if all(isinstance(f, str) for f in fields):
        return "rule " + " ".join(fields)
    return f"rule {i}"


def parse_rule(table, i=0) -> Rule:
    """One rule from its table, or ValueError naming it."""
    if not isinstance(table, dict):
        raise ValueError(f"rule {i} is not a table: {table!r}")
    where = _named(table, i)
    _refuse_unknown_keys(table, RULE_KEYS, where)
    for key in ("method", "host", "path", "action"):
        if key not in table:
            raise ValueError(f"{where} has no {key!r}; a rule states all "
                             f"four of method, host, path and action")
    try:
        method = rule_method(table["method"])
        host = rule_host(table["host"])
        path = rule_path(table["path"])
    except ValueError as exc:
        raise ValueError(f"{where}: {exc}") from None
    action = table["action"]
    if action not in RULE_ACTIONS:
        raise ValueError(
            f"{where}: action {action!r} is not one of "
            + ", ".join(RULE_ACTIONS))
    status = None
    if action == "block":
        status = _status(table.get("status", BLOCK_STATUS), where)
    elif "status" in table:
        raise ValueError(
            f"{where}: a status is a block's answer, and an {action} is "
            f"answered by the origin")
    credential = None
    if "credential" in table:
        credential = _credential(table["credential"], action, host, where)
    return Rule(method, host, path, action, status, credential=credential)


def _credential(value, action, host, where):
    """An allow's credential id, or ValueError: a key goes only to a
    name someone wrote."""
    if action != "allow":
        raise ValueError(
            f"{where}: a credential keys what an allow sends, and a "
            f"{action} sends nothing keyed")
    if host == "*" or host.startswith("*."):
        raise ValueError(
            f"{where}: a credential is sent to a name, and {host} is a "
            f"pattern, so its key would go to a host no one named")
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"{where}: credential {value!r} is not a credential's id")
    if any(c not in HTTP_TOKEN_CHARS for c in value.strip()):
        raise ValueError(
            f"{where}: credential {value!r} is sent to the broker as a "
            f"header's value, so it is letters, digits and "
            f"!#$%&'*+-.^_`|~ only")
    if value.strip() == KEYLESS:
        raise ValueError(
            f"{where}: credential {KEYLESS!r} is the word the broker is "
            f"told a request is keyless by, so no credential has it")
    return value.strip()


def parse_default(table, tls) -> Rule:
    """The document's `default`, or ValueError.

    An allow or a block: a splice would splice names no rule wrote. Under
    tls `splice` it is a block with no status, since a block there closes
    the connection unanswered.
    """
    if not isinstance(table, dict):
        raise ValueError(f"'default' is not a table: {table!r}")
    if "credential" in table:
        raise ValueError(
            "'default' has 'credential': a credential is sent to a name a "
            "rule writes, and 'default' names none")
    _refuse_unknown_keys(table, DEFAULT_KEYS, "'default'")
    action = table.get("action")
    if action == "splice":
        raise ValueError(
            "'default' is a splice, which would splice names no rule "
            "names; a splice is a rule for the names it covers")
    if action not in ("allow", "block"):
        raise ValueError(
            f"'default' action {action!r} is not 'allow' or 'block'")
    if tls == "splice" and (action != "block" or "status" in table):
        raise ValueError(
            "under tls 'splice', 'default' is {\"action\": \"block\"}: "
            "nothing is decrypted, so nothing is allowed but by a splice "
            "rule, and a block closes the connection unanswered")
    status = None
    if action == "block":
        status = _status(table.get("status", BLOCK_STATUS), "'default'")
    elif "status" in table:
        raise ValueError(
            "'default': a status is a block's answer, and an allow is "
            "answered by the origin")
    return Rule("*", "*", "*", action, status, default=True)


def parse_rules(items, tls) -> tuple:
    """The document's rules, or ValueError naming the one refused.

    Each read alone, then together: no two with one method, host and
    path, and none that a splice would leave unread.
    """
    if not isinstance(items, list):
        raise ValueError("'rules' is not a list")
    rules = []
    for i, table in enumerate(items):
        rule = parse_rule(table, i)
        if tls == "splice":
            _refuse_under_splice(rule, table)
        rules.append(rule)
    seen = set()
    for rule in rules:
        if rule[:3] in seen:
            raise ValueError(
                f"rule {rule.name} is written twice; one method, host "
                f"and path is one rule")
        seen.add(rule[:3])
    _refuse_loose_twins(rules)
    _refuse_unread(rules, tls)
    _refuse_two_credentials(rules)
    return tuple(rules)


def _refuse_two_credentials(rules):
    """Refuse two rules giving one host different credentials: the broker
    holds one per host."""
    given = {}
    for rule in rules:
        if rule.credential is None:
            continue
        other = given.setdefault(rule.host, rule)
        if other.credential != rule.credential:
            raise ValueError(
                f"rules {other.name} and {rule.name} give {rule.host} two "
                f"credentials, {other.credential} and {rule.credential}; "
                f"its broker sends one")


def _refuse_loose_twins(rules):
    """Refuse two rules whose paths differ only as loosen_path forgives,
    whose methods overlap, and that decide differently: a request to
    either has a loose reading the other may decide, so neither rule
    says what happens to it."""
    by_loose = {}
    for rule in rules:
        key = (rule.host, loose_rule_path(rule.path))
        for twin in by_loose.setdefault(key, []):
            # One path for every method and one for GET is a rule and a
            # more specific one, which ranks above it.
            overlap = twin.method == rule.method or (
                "*" in (twin.method, rule.method) and twin.path != rule.path)
            if overlap and twin.said != rule.said:
                raise ValueError(
                    f"rules {twin.name} and {rule.name} differ only by "
                    f"case, ;params or a trailing /, which some origins "
                    f"ignore, and decide differently, so neither says "
                    f"what happens to a request to either; write one "
                    f"action for both")
        by_loose[key].append(rule)


def _refuse_under_splice(rule, table):
    """Under tls `splice` nothing is decrypted: a rule is a splice or a
    block of whole names, and the record shows what it says."""
    if rule.action == "allow":
        raise ValueError(
            f"rule {rule.name}: under tls 'splice' nothing is decrypted, "
            f"so a name let through is spliced; write 'splice'")
    if not rule.whole_host:
        raise ValueError(
            f"rule {rule.name}: under tls 'splice' only a name is seen, "
            f"so a rule's method and path are *")
    if "status" in table:
        raise ValueError(
            f"rule {rule.name}: under tls 'splice' a block closes the "
            f"connection unanswered, so it has no status")


def _refuse_unread(rules, tls):
    """Refuse a rule that a splice leaves unread.

    A splice is decided at the ClientHello, so its method and path are `*`
    and only a block of whole names may sit at or inside its host, since
    that too is decided there.
    """
    splices = [rule for rule in rules if rule.action == "splice"]
    for splice in splices:
        if not splice.whole_host:
            raise ValueError(
                f"rule {splice.name}: a spliced connection is never "
                f"decrypted, so a splice's method and path are *")
        if splice.host == "*" and tls != "splice":
            raise ValueError(
                f"rule {splice.name}: a splice of every host is tls "
                f"'splice'")
    for splice in splices:
        for rule in rules:
            if rule is splice or not host_within(splice.host, rule.host):
                continue
            if rule.action == "block" and rule.whole_host:
                continue
            raise ValueError(
                f"rule {rule.name} is at or inside splice {splice.name}, "
                f"whose connections are never decrypted, so it could "
                f"never run; only a block of every method and path may "
                f"sit inside a splice")


# --- The keys the listener reads that are not lists, and the digest ---

# The key the listener reports its loaded document's digest under.
INSPECT_DIGEST_KEY = "policy_digest"


def inspect_policy_digest(text: str) -> str:
    """The digest of one policy document, over its text: the listener
    digests what it loaded and a reader what is on disk, and this is the one
    definition both use.
    """
    return hashlib.sha256(text.encode()).hexdigest()


# --- The request-filter document, as a policy carries it ---

class RequestFilter(NamedTuple):
    host: str
    run: str
    # The hosts of the policy's splice rules that name some of `host`'s
    # hosts: those are never decrypted, so their requests never reach `run`.
    spliced: tuple = ()


class RequestFilters(NamedTuple):
    """The loaded document. Tuples, replaced whole at a reload."""

    filters: tuple
    digest: str

    def filter_for(self, host: str) -> str | None:
        """The program this host's request bodies are run through, or None.

        The load refuses overlapping entries with different programs, so
        the first match is every match's.
        """
        for entry in self.filters:
            if hostname_match(host, (entry.host,)):
                return entry.run
        return None

    @property
    def summary(self) -> str:
        spliced = sorted({p for f in self.filters for p in f.spliced})
        if not spliced:
            return f"filters={len(self.filters)}"
        return f"filters={len(self.filters)} spliced={','.join(spliced)}"


NO_REQUEST_FILTERS = RequestFilters((), "")
