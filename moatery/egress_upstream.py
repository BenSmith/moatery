"""egress_upstream: the leg from the inspector to the name the policy named.

The plain dial the cleartext plane makes, the verified TLS session the
terminated plane opens, and the hop to this workload's broker, with the pool
that reuses a connection across one guest connection's requests. The name
is dialled, never the address the guest aimed at, which is this listener.
"""

import ipaddress
import select
import socket
import ssl

from .egress_plane import CLEARTEXT, TLS
from .egress_record import (
    DROP_CLIENT_CERT, DROP_INTERNAL, DROP_UNREACHABLE, DROP_UNVERIFIED,
)
from . import egress_relay
from .http_framing import RELAY_CHUNK, _Stream


# How many upstream connections one guest connection may hold. The pool is
# keyed by guest-chosen names under a wildcard, so it needs a bound; past it
# the least recently used is closed, which costs a redial. Across
# MAX_CONNECTIONS this is over a thousand descriptors, which is why
# moat-inspect raises its soft RLIMIT_NOFILE.
UPSTREAMS_MAX = 8

# The prefix giving a host's broker connection a pool slot apart from its
# origin connection. A NUL occurs in no host name, so no guest can name it.
BROKER_UPSTREAM_KEY = "broker\x00"

# What is offered upstream and to the guest, from configuration, never
# mirrored from the guest's own offer.
#
# An offer binds nobody: a server offering http/1.1 alone completes the
# handshake with a client offering h2 alone, and neither side selects
# anything. What holds a terminated connection to HTTP/1.1 is the non-HTTP
# refusal in inspect_tls._is_http and the request parser, not this tuple.
UPSTREAM_ALPN = ("http/1.1",)

# Where a name is dialled only at an address the policy's
# `internal_expected` pinned it to: loopback, private, shared, link-local
# and documentation space, the broadcast address, and the IPv6 prefixes
# that carry an IPv4 address into them.
INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.2.0/24", "192.168.0.0/16",
    "255.255.255.255/32",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "::ffff:0:0/96",
    "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16"))


class InternalDestination(OSError):
    """Every address the name resolved to is internal, and none is one the
    policy pinned it to: nothing was dialled."""


def internal(address) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip in net for net in INTERNAL_NETWORKS
               if net.version == ip.version)


def _addresses(host, port=None):
    return [ipaddress.ip_address(sockaddr[0].split("%")[0])
            for *_, sockaddr in socket.getaddrinfo(
                host, port, type=socket.SOCK_STREAM)]


def pin_internal(policy, log):
    """`policy` with each `internal_expected` name pinned to the internal
    addresses it resolves to now, which are then the only internal ones it
    is dialled at until the next load. A name that resolves to none is
    pinned to nothing, and `log` says so."""
    pins = []
    for host in policy.internal_expected:
        try:
            found = _addresses(host)
        except OSError as exc:
            found, why = [], f"it did not resolve ({exc})"
        else:
            why = "it resolved to no internal address"
        held = tuple(sorted({str(a) for a in found if internal(a)}))
        if held:
            log(f"internal_expected {host} pinned to {', '.join(held)}")
        else:
            log(f"WARNING: internal_expected {host} is pinned to no "
                f"address, so it is dialled at none in private space: "
                f"{why}; reload once it resolves")
        pins.append((host, held))
    return policy._replace(internal_addresses=tuple(pins))


class Upstream:
    """How this inspector reaches an authorised name, on either plane."""

    def __init__(self, broker_endpoint=None, pinned=lambda host: ()):
        # The addresses in private space `host` may be dialled at, from
        # the policy enforced at the time of the dial.
        self._pinned = pinned
        # Full verification against the host's trust store, and no key to
        # turn it off.
        self._ctx = ssl.create_default_context()
        self._ctx.set_alpn_protocols(list(UPSTREAM_ALPN))
        # This workload's broker: (address, port), a socket path, or None.
        self._broker_endpoint = (
            None if broker_endpoint is None
            else broker_endpoint if isinstance(broker_endpoint, str)
            else tuple(broker_endpoint))

    def connect(self, host, port):
        """A socket connected to `host`, at the first of its addresses that
        answers and is outside INTERNAL_NETWORKS or pinned there. The
        address checked is the address connected, so no answer changed
        between the two can pass the check."""
        pinned = self._pinned(host)
        failure = None
        refused = []
        for address in _addresses(host, port):
            if internal(address) and str(address) not in pinned:
                refused.append(str(address))
                continue
            try:
                return socket.create_connection(
                    (str(address), port),
                    timeout=egress_relay.CONNECTION_TIMEOUT)
            except OSError as exc:
                failure = exc
        if failure is not None:
            raise failure
        if not refused:
            raise OSError(f"{host} resolved to no address")
        raise InternalDestination(
            f"{host} resolves to {', '.join(refused)}, in private space, "
            f"and internal_expected does not pin it there")

    def dial_cleartext(self, host):
        """A plain connection to an authorised name, as a _Stream."""
        sock = self.connect(host, CLEARTEXT.guest_port)
        sock.settimeout(egress_relay.RELAY_IDLE_TIMEOUT)
        return _Stream(sock)


    def dial_tls(self, host):
        """A verified TLS session to an allowlisted name, as a _Stream."""
        sock = self.connect(host, TLS.guest_port)
        try:
            ssock = self._ctx.wrap_socket(sock, server_hostname=host)
        except BaseException:
            sock.close()
            raise
        try:
            early = early_bytes(ssock)
        except BaseException:
            ssock.close()
            raise
        ssock.settimeout(egress_relay.RELAY_IDLE_TIMEOUT)
        return _Stream(ssock, prefill=early)


    def dial_broker(self, host):
        """A plain connection to this workload's broker.

        Cleartext, on loopback or a socket path the guest cannot reach; the
        leg that matters is the broker's own, verified TLS to the provider.
        `host` is unused here but kept, since every dial is called alike and
        it rides the head as `Host`. With no endpoint this raises OSError,
        which the caller reports as a dead broker.
        """
        if self._broker_endpoint is None:
            raise OSError("this inspector was started without a broker "
                          "endpoint, and the policy names a credential for "
                          f"{host}")
        if isinstance(self._broker_endpoint, str):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(egress_relay.CONNECTION_TIMEOUT)
            try:
                sock.connect(self._broker_endpoint)
            except BaseException:
                sock.close()
                raise
        else:
            sock = socket.create_connection(
                self._broker_endpoint,
                timeout=egress_relay.CONNECTION_TIMEOUT)
        sock.settimeout(egress_relay.RELAY_IDLE_TIMEOUT)
        return _Stream(sock)


    def connection_for(self, host, upstreams, reusable=True, dial=None,
                       key=None):
        """The connection to an authorised name, opened once and reused.

        `dial` opens one, and differs by plane. `upstreams` is the guest
        connection's pool, bounded at UPSTREAMS_MAX and evicted
        least-recently-used. `reusable=False` keeps the connection out of
        the pool; the caller closes it. `key` is the pool slot, which for a
        broker leg is not the host: a pool keyed by name alone would hand a
        brokered request the origin connection and never dial the broker.
        """
        slot = key or host
        up = upstreams.pop(slot, None)
        if up is not None and gone_while_idle(up):
            # The far end let go between requests; nothing has been sent,
            # so a fresh dial is the whole remedy.
            try:
                up.sock.close()
            except OSError:
                pass
            up = None
        if up is None:
            up = (dial or self.dial_cleartext)(host)
        if not reusable:
            return up
        upstreams[slot] = up
        while len(upstreams) > UPSTREAMS_MAX:
            # The oldest, never the one just inserted.
            oldest = next(iter(upstreams))
            try:
                upstreams.pop(oldest).sock.close()
            except OSError:
                pass
        return up


def gone_while_idle(stream):
    """Whether a pooled connection closed, or spoke unasked, while idle.

    An idle connection has nothing to say, so a readable socket means the
    far end closed it or sent bytes nobody asked for. A TLS record with no
    data, a late session ticket, reads as nothing and leaves it usable.
    Bytes the stream read past the last response spoke unasked too, though
    the socket no longer shows them.
    """
    if stream.holds_unread():
        return True
    sock = stream.sock
    # poll, not select: select refuses a descriptor past FD_SETSIZE, which
    # this process's raised limit reaches.
    poller = select.poll()
    try:
        poller.register(sock, select.POLLIN)
        readable = poller.poll(0)
    except (OSError, ValueError):
        return True
    if not readable and not (getattr(sock, "pending", None)
                             and sock.pending()):
        return False
    previous = sock.gettimeout()
    sock.settimeout(0)
    try:
        sock.recv(RELAY_CHUNK)
    except (ssl.SSLWantReadError, BlockingIOError):
        return False
    except OSError:
        return True
    finally:
        try:
            sock.settimeout(previous)
        except OSError:
            pass
    return True


def early_bytes(ssock):
    """One non-blocking read straight after the upstream handshake.

    A TLS 1.3 server that requires a client certificate completes the
    handshake and then sends `certificate_required`; read here, it fails
    the dial before a request byte is sent. Anything else is kept, to be
    read in order.
    """
    previous = ssock.gettimeout()
    ssock.settimeout(0)
    try:
        return ssock.recv(RELAY_CHUNK)
    except (ssl.SSLWantReadError, BlockingIOError):
        return b""
    finally:
        ssock.settimeout(previous)


def tls_failure(host, exc):
    """(drop reason, the operator's sentence) for a failed TLS leg.

    The sentence is for the journal; the guest gets a bare 502. A TLS 1.2
    server requiring a client certificate sends a handshake_failure it
    shares with other causes, so that arm names the possibility without
    asserting it.
    """
    code = getattr(exc, "reason", "") or ""
    if "CERTIFICATE_REQUIRED" in code:
        return (DROP_CLIENT_CERT,
                f"{host} requires a client certificate, which this "
                f"inspector cannot present on the guest's behalf. Write "
                f"a splice rule for {host}, and drop the other rules for "
                f"it, so the guest's own handshake reaches {host}.")
    if isinstance(exc, ssl.SSLCertVerificationError):
        detail = getattr(exc, "verify_message", None) or str(exc)
        return (DROP_UNVERIFIED,
                f"{host}'s certificate could not be verified: {detail}. If "
                f"{host} is behind a private root CA, that root must be "
                f"added to THIS HOST's trust anchors -- the guest's copy "
                f"is not consulted, because the guest is not the party "
                f"verifying {host}.")
    if code == "SSLV3_ALERT_HANDSHAKE_FAILURE":
        return (DROP_UNVERIFIED,
                f"{host} refused the handshake ({exc}). Under TLS 1.2 that "
                f"is also the alert a server sends when it requires a "
                f"client certificate, and the two are not distinguishable "
                f"here; if {host} uses client certificates it must be "
                f"spliced.")
    return (DROP_UNVERIFIED, f"the TLS session to {host} failed: {exc}")


def dial_failure_reason(exc) -> str:
    """Why a dial to an allowed name failed: refused for its address, or a
    host that is down."""
    if isinstance(exc, InternalDestination):
        return DROP_INTERNAL
    return DROP_UNREACHABLE
