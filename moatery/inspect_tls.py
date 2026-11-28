"""
inspect_tls: the TLS plane -- peek, match, then splice or terminate.

A connection on 443 has its ClientHello peeked and its server name matched
against the workload's rules. A name a splice rule decides is relayed byte
for byte, hello included, and nothing inside it is seen; under
`tls = "splice"` every name is. Otherwise (the default, `tls = "inspect"`)
this process completes the guest's handshake with a leaf from the
workload's CA, opens its own verified session to the origin where some
request could be allowed, and decides each request inside with the
cleartext plane's loop.

Every refusal on a terminated connection is delivered through a completed
handshake, as a status with its phrase alone. A failed handshake
would look to the guest like the host being down; the reason goes to the
journal.
"""

import socket
import ssl

from .inspect_document import normalize_hostname
from .egress_ca import LeafRefused
from .egress_mint import MintFailed, MintThrottled
from .egress_plane import TLS
from .egress_record import (
    DROP_BLOCKED, DROP_CLOSED_AT_RELOAD, DROP_ECH_SPLICED, DROP_MINT_FAILED,
    DROP_NOT_HTTP,
    DROP_HELLO_INCOMPLETE, DROP_HELLO_MALFORMED, DROP_NOT_HTTP_POLICY,
    DROP_NOT_TLS, DROP_NO_SNI, DROP_RELAY_FAILED, DROP_THROTTLED, NOTE_ECH,
    NOTE_H2_ONLY, Record,
)
from .egress_relay import relay
from . import egress_relay
from .egress_upstream import UPSTREAM_ALPN, dial_failure_reason, tls_failure
from .http_framing import (
    RequestUnreadable, _Stream, drain, is_http_request_start, send_response,
    status_phrase,
)
from .http_request import parse_request
from .http_target import SCHEME_HTTPS
from . import inspect_http
from .inspect_scope import quoted
from .tls_hello import (
    TLS_EXT_ECH, HelloIncomplete, HelloNotTls, HelloUnreadable,
    read_client_hello,
)


def serve_tls(insp, conn, where):
    """Peek, match, and then splice or terminate."""
    # Read once, as a request's is; `tls` is never reloaded.
    policy = insp.policy
    inspect = policy.tls == "inspect"
    if inspect and insp.minter is None:
        # The entrypoint refuses to start like this; a Listener built by
        # hand would otherwise fail every handshake with no line saying why.
        insp.drop(where, DROP_MINT_FAILED, "this listener has no minter",
                  mode="terminate")
        return
    try:
        hello = read_client_hello(conn)
    except HelloUnreadable as exc:
        if isinstance(exc, HelloNotTls):
            reason = DROP_NOT_TLS
        elif isinstance(exc, HelloIncomplete):
            reason = DROP_HELLO_INCOMPLETE
        else:
            reason = DROP_HELLO_MALFORMED
        insp.drop(where, reason, exc, mode="terminate")
        return
    if TLS_EXT_ECH in hello.extensions:
        insp.note(where, NOTE_ECH,
                  "the ClientHello carries encrypted_client_hello, real or a "
                  "client's GREASE, which look alike. A terminated "
                  "connection hides nothing either way; a spliced one is "
                  "refused",
                  host=normalize_hostname(hello.server_name)
                  if hello.server_name else None)
    if not hello.server_name:
        # Before the drop: a hello that withholds SNI and carries ECH is the
        # tripwire's strongest signal.
        insp.counters.record_hello(hello, False)
        insp.drop(where, DROP_NO_SNI,
                  "the ClientHello carries no server_name extension",
                  mode="terminate")
        return
    host = normalize_hostname(hello.server_name)
    insp.counters.record_hello(hello, policy.may_allow(host))
    # Under `tls = "splice"` every rule is of a whole name, so one always
    # decides; under inspect a splice rule is the one way to be spliced.
    sole = policy.sole(host)
    if inspect and (sole is None or sole.action != "splice"):
        _serve_tls_inspect(insp, conn, where, host, sole, hello, policy)
        return
    if sole.action == "block":
        # No CA to answer with: closed, as nothing was decrypted.
        insp.drop(where, DROP_BLOCKED, host=host, mode="splice",
                  rule=sole.name)
        return
    # The name checked is the hello's outer one. Under ECH the front serves
    # the inner one, which a splice never opens; GREASE and real ECH are
    # built to look alike, so both are refused.
    if TLS_EXT_ECH in hello.extensions:
        insp.drop(where, DROP_ECH_SPLICED,
                  f"the ClientHello carries encrypted_client_hello, and a "
                  f"spliced connection is never opened, so the front may "
                  f"serve the name encrypted inside it rather than {host}. "
                  f"A client's GREASE looks the same as real ECH, and "
                  f"Chromium-based clients send it by default: turn it off "
                  f"in the client (--disable-features=EncryptedClientHello), "
                  f"or have {host} terminated instead of spliced",
                  host=host, mode="splice", rule=sole.name)
        return
    # The name the policy authorised is dialled, never the address the
    # guest aimed at, which is this listener.
    try:
        upstream = socket.create_connection(
            (host, TLS.guest_port), timeout=egress_relay.CONNECTION_TIMEOUT)
    except OSError as exc:
        insp.drop(where, dial_failure_reason(
            host, policy.internal_expected), exc,
                  host=host, mode="splice", rule=sole.name)
        return
    try:
        # The hello is still on the socket, so the relay sends it first and
        # the origin completes its handshake with the guest's own bytes.
        insp.counters.record_splice()
        insp.log(f"splice {where} host={host}"
                 f"{' per-host' if inspect else ''}{_offer(hello)}"
                 f" rule={quoted(sole.name)}")
        rec = Record(insp.record, where, "splice", host=host)
        rec.dialled(upstream)
        rec.set(decision="spliced", rule=sole.name)
        try:
            with insp.unread(_unspliced(host), policy, conn,
                             upstream) as held:
                relay(conn, upstream)
            if held.why is not None:
                insp.drop(where, DROP_CLOSED_AT_RELOAD, held.why, host=host,
                          rec=rec)
        finally:
            rec.emit()
    finally:
        upstream.close()


def _unspliced(host):
    """Why a policy would not splice `host`, or None: a reload's question
    of a connection spliced already."""
    def otherwise(policy):
        sole = policy.sole(host)
        if sole is not None and sole.action == "splice":
            return None
        if sole is None:
            return (f"{host} is no longer spliced: its requests are "
                    f"decided one by one now")
        by = "default" if sole.default else f"rule {sole.name}"
        return f"{host} is no longer spliced: {by} {sole.action}s it now"
    return otherwise


def _offer(hello):
    """The hello's ALPN offer as a journal field, or nothing."""
    if not hello.alpn:
        return ""
    return f" alpn={quoted(','.join(hello.alpn))}"


def _serve_tls_inspect(insp, conn, where, host, sole, hello, policy):
    """Terminate one connection: decide, dial, mint, handshake, serve.

    `sole` is the rule deciding every request to the name, or None. A
    block is bumped with its status. Otherwise the origin is dialled
    before the guest's handshake, where some request could be allowed, so
    a host that cannot be reached costs a leaf only to carry the refusal.
    """
    if "h2" in hello.alpn and "http/1.1" not in hello.alpn:
        insp.note(where, NOTE_H2_ONLY,
                  f"the client offered {','.join(hello.alpn)} and not "
                  f"http/1.1, and {host} is served HTTP/1.1 alone, so the "
                  f"handshake selects no protocol and the client will "
                  f"likely fail. A gRPC client, most likely: write a splice "
                  f"rule for {host}, where its h2 runs end to end and the "
                  f"host is checked by name alone, or use the client's REST "
                  f"transport",
                  host=host)
    upstream = None
    refusal = None     # (drop reason, status, phrase, journal text, rule)
    # The rule that decided every request to the name, which a refusal
    # before any request keeps.
    decided = None if sole is None else sole.name
    # A brokered host's requests go to the broker, per request, so the
    # origin is not dialled here: that would make its reachability and
    # certificate a condition of requests that never reach it. Nor is one
    # no request to could be allowed.
    allowable = policy.may_allow(host)
    if sole is not None and sole.action == "block":
        refusal = (DROP_BLOCKED, sole.status, status_phrase(sole.status),
                   f"every request to {host} is blocked by "
                   + ("default" if sole.default else f"rule {sole.name}"),
                   sole.name)
    elif not allowable or policy.credential_for(host) is not None:
        pass
    else:
        try:
            upstream = insp.upstream.dial_tls(host)
        except ssl.SSLError as exc:
            reason, text = tls_failure(host, exc)
            refusal = (reason, 502, "Bad Gateway", text, decided)
        except OSError as exc:
            reason = dial_failure_reason(
                host, policy.internal_expected)
            refusal = (reason, 502, "Bad Gateway",
                       f"{host} could not be reached: {exc}", decided)
    leaf = None
    try:
        # `denied` picks the cache: only names no request to could be
        # allowed go in the denial set, which is the one a flood can fill.
        leaf = insp.minter.leaf(host, denied=not allowable)
    except MintThrottled:
        # With no leaf nothing legible can be sent, so this one closes.
        insp.drop(where, DROP_THROTTLED, "the leaf bucket is empty",
                  host=host, mode="terminate", rule=decided)
        return
    except (LeafRefused, MintFailed) as exc:
        insp.drop(where, DROP_MINT_FAILED, exc, host=host, mode="terminate",
                  rule=decided)
        return
    finally:
        if leaf is None and upstream is not None:
            upstream.sock.close()
    if leaf is None:
        return
    try:
        tls_conn = wrap_guest(conn, leaf)
    except (ssl.SSLError, OSError) as exc:
        # A leaf evicted before it was loaded fails here too, and it is a
        # cache-sizing fault, not a guest that distrusts the CA. The caches
        # are sized so it cannot happen (DENIAL_CACHE_MAX).
        if not leaf.path.exists():
            insp.drop(where, DROP_MINT_FAILED,
                      f"the leaf minted for this connection was evicted "
                      f"before it could be presented: {exc}. This is a "
                      f"cache-sizing fault, not a trust one -- the leaf "
                      f"cache must hold more entries than there are "
                      f"connection slots", host=host, mode="terminate",
                      rule=decided)
            if upstream is not None:
                upstream.sock.close()
            return
        # A guest that was never given the CA and one whose trust store is
        # built into its image (a JVM, rustls) look the same from here, and
        # need different remedies, so the line names both.
        insp.drop(where, DROP_RELAY_FAILED,
                 f"the client did not complete the handshake: {exc}. It "
                 f"did not trust the "
                 f"leaf this workload minted, which has two shapes and "
                 f"they need different remedies. (1) A client that COULD "
                 f"be given the CA and was not: a workload provisioned "
                 f"before it had one, or one whose CA bundle or CA "
                 f"environment variables are absent or wrong -- "
                 f"re-provision it. (2) A client that CANNOT be given it "
                 f"at all because its trust store is embedded in the image "
                 f"and it reads none of the CA environment variables -- a "
                 f"JVM, or anything on rustls. For (2) there is no CA "
                 f"route to fix: write a splice rule for {host} so the "
                 f"connection is spliced rather than terminated, or change "
                 f"the image", host=host, mode="terminate", rule=decided)
        if upstream is not None:
            upstream.sock.close()
        return
    # wrap_socket detached `conn`, so this is the only close of the guest's
    # connection.
    try:
        if refusal is not None:
            reason, status, phrase, text, rule = refusal
            insp.counters.record_bump()
            insp.drop(where, reason, text, host=host, mode="terminate",
                      answered=status, verb="bump", status=status,
                      rule=rule)
            _bump_answer(tls_conn, status, phrase)
            return
        insp.counters.record_termination()
        insp.log(f"terminate {where} host={host}{_offer(hello)}")
        serve_terminated(insp, tls_conn, where, host, upstream)
    finally:
        try:
            tls_conn.close()
        except OSError:
            pass


def _bump_answer(tls_conn, status, phrase):
    """Deliver a refusal inside a handshake we just completed.

    The guest's request is read and discarded first, its body to
    DRAIN_MAX: a client still sending when the connection closes reports a
    broken pipe, and a close with its body unread resets the connection,
    which can overtake the status.
    """
    stream = _Stream(tls_conn)
    req = None
    try:
        head = stream.read_head()
        req = parse_request(head, SCHEME_HTTPS) if head else None
        # One waiting on `Expect: 100-continue` sends no body.
        if req is not None and not req.expects_continue:
            drain(stream, req.framing)
    except (RequestUnreadable, OSError):
        pass
    send_response(tls_conn, status, phrase, close=True,
                  head_only=req is not None and req.method == "HEAD")


def wrap_guest(conn, leaf):
    """Complete the guest's handshake as the origin it dialled."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(leaf.path))
    ctx.set_alpn_protocols(list(UPSTREAM_ALPN))
    return ctx.wrap_socket(conn, server_side=True)


def serve_terminated(insp, tls_conn, where, host, upstream):
    """Authorise every request inside one terminated session.

    The cleartext plane's loop, with the name pinned to the one the leaf
    was minted for: a request naming another host gets a 421.
    """
    client = _Stream(tls_conn)
    # No upstream for a brokered host; its requests dial the broker.
    upstreams = {host: upstream} if upstream is not None else {}
    try:
        if not _is_http(insp, client, tls_conn, where, host):
            return
        first = True
        seq = 1
        while inspect_http.serve_one_request(
                insp, client, tls_conn, where.request(seq),
                upstreams, first, scheme=SCHEME_HTTPS, pinned_host=host):
            first = False
            seq += 1
    finally:
        for up in upstreams.values():
            up.sock.close()


def _is_http(insp, client, conn, where, host):
    """Whether this terminated connection is speaking HTTP. Closed if not.

    Closed rather than answered, since an HTTP response means nothing to
    another protocol. A name some rule has as its exact host is counted
    apart, because its remedy also deletes that rule: a splice is refused
    beside it.
    """
    conn.settimeout(egress_relay.CONNECTION_TIMEOUT)
    start = client.peek_start(
        until=lambda buf: is_http_request_start(buf) is not None)
    if is_http_request_start(start) is not False:
        # Undecided, b"" included, goes to the request loop, which already
        # handles a close, a timeout and a 400.
        return True
    if insp.policy.named(host):
        insp.drop(
            where, DROP_NOT_HTTP_POLICY,
            f"this session was terminated and {start[:8]!r} does not begin "
            f"a request line, so the rules for {host} never ran and never "
            f"will. If it needs to keep end-to-end TLS, replace them with "
            f"one splice rule for {host}: a splice is refused beside "
            f"another rule for its name",
            host=host, mode="terminate")
        return False
    insp.drop(where, DROP_NOT_HTTP,
              f"this session was terminated and {start[:8]!r} does not "
              f"begin a request line. Write a splice rule for {host} if it "
              f"needs to keep end-to-end TLS", host=host, mode="terminate")
    return False
