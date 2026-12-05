#!/usr/bin/env python3
"""host_rig.py — does moatery work with nothing but a normal user?

"Host" in docs/DESIGN.md, as it stands: one rootless podman container
under pasta, the programs as hand-written user units, the nft rules
loaded into the container's netns, a placeholder in the container's
environment, and one real request that reaches the provider carrying the
sealed key. Run on the proving host as an ordinary user, from a checkout:

    python3 tests/manual/host_rig.py [--keep] [--without-rules]
                                       [--without-neighbour-discovery]
                                       [--without-dns-redirect]
                                       [--broker-over-tcp]
                                       [--rules-after-start]
                                       [--image-hosts]

Nothing here needs root except two host facts the rig cannot fake and
undoes at teardown: a line in /etc/hosts pointing the provider's name at
the stub, and `net.ipv4.ip_unprivileged_port_start` lowered so the stub can
bind :443. Both programs dial their upstream at 443 with no override --
deliberately, so a policy-matched host cannot be steered to another port
on the way out -- so the provider has to answer there.

THE ROWS

  premise   the container's bounding set holds no CAP_NET_ADMIN; the rules
            are in its netns. Without the first, the second is a suggestion.
  first     the workload's own first act, the provider request, got 200
            with the real key: the rules were in before its first packet,
            not only by the time the rig's probes ran.
  dns       the workload's queries, to its resolver over UDP and TCP and to
            any other nameserver, are answered by moat-resolve with the
            loopback map, for names nothing resolves; an AAAA gets no
            records; the responder's status names the unlisted names and
            not the provider's. The container has no --add-host, so every
            request row below also resolved its name here.
  hosts     the container has no hosts file of podman's: none of
            host.containers.internal, host.docker.internal, its hostname
            and its name is in /etc/hosts, and getent's answer for each
            but the hostname is the loopback map, counted unlisted.
  silent    a filtered UDP send returns rc=0 while the egress chain's drop
            counter moves. The drop is a netdev egress hook, not an output
            filter: an output `policy drop` fails the send with EPERM, a
            tell no real network gives. The counter proves the packet was
            dropped, not delivered.
  quic      a UDP send to 443, HTTP/3's port, moves the egress chain's
            `quic` counter, which the silent row's port-9 send left at
            zero, and the drop counter with it.
  h2        from inside, curl offering h2 is served over HTTP/1.1 and
            answered 200; one opening with HTTP/2's preface on the
            cleartext plane is answered 400 and leaves an `h2 preface`
            note; an HTTPS query gets no records, a responder line and a
            count under `https`.
  request   from inside, with the placeholder, the provider answers 200 and
            reports that the REAL key arrived; the container's environment
            holds only the placeholder; the inspector's record names the
            request as allowed under the credential, and its counters
            show it named the caller (SO_ORIGINAL_DST on a host socket whose
            DNAT happened a namespace away must fall back cleanly).
  slash     a scoped package's path, /@types%2fnode, reaches the provider
            as /@types%2Fnode, its slash still encoded, and is answered
            200; one whose %2F read as a slash makes a dot segment is
            answered 400 by the inspector and never reaches the stub.
  neighbour with the container's neighbour table flushed, the request is
            served again: its dial to the loopback map has to resolve the
            gateway afresh, and the egress chain sees that ARP. The flush
            stands in for the entry ageing out, which otherwise fails a
            dial only when an idle gap happens to outlast it.
  broker    the broker holds no TCP socket, only a path under the user's
            runtime directory, which the container has no path to. From
            the host, another uid's connect to it is refused by the kernel
            (EACCES), where the user's own connects. The other uid is one
            of the user's subuids, through `podman unshare setpriv`.
  unlisted  from inside, a host the policy does not name is refused by the
            inspector and the record says why.
  no key    from the host, the placeholder alone gets 401 from the origin;
            the real key gets 200. The second half is the control that the
            stub distinguishes at all.
  filter    the inspector restarted with examples/systemd's
            moat-inspect.service lines in a drop-in and a request-filter
            document naming the example's sandboxed wrapper, FILTER= a
            dispatch script in the rig's directory: its status names the
            document. A POST to /rewrite reaches the provider over the
            TLS plane as the filter's body, with the real key; one to
            /refuse gets 403, never arrives, and the journal names the
            filter's reason. Then the document names the example's logged
            wrapper and its excerpt, LOG= a directory beside them: a POST
            arrives unchanged and one line of it is logged under the
            record's id; with the directory emptied and read-only, it gets
            502 and never arrives. The premise: a second drop-in putting
            RestrictNamespaces=yes back makes bwrap exit 1, and the
            request gets 502 and never arrives.

`--without-rules` skips loading the netns rules and changes nothing else.
The `premise`, `first`, `dns`, `silent`, `quic`, `h2`, `request`, `slash`,
`neighbour`, `unlisted`, `counters` and `filter` rows must go red -- the
inspector is never even activated, and with no egress chain the counters
are absent -- and a run where they stay green is measuring nothing.
`--without-dns-redirect` leaves the port-53 lines out of the redirect:
the queries go to pasta's forwarder, which the egress chain drops, and
`first`, `dns`, `h2`, `request`, `slash`, `neighbour`, `unlisted` and
`counters` must go red.
`--broker-over-tcp` puts the broker on 127.129.0.1:8081 instead of the
socket path, and the broker's no-TCP and other-uid rows must go red.
`--without-neighbour-discovery` loads the egress chain without its ARP
and neighbour-discovery lines; `neighbour` and `unlisted` must go red.
`--rules-after-start` loads the rules two seconds after `podman start`
instead of before it: `first` must go red, and the rows after it, which
probe once the rules are in, may stay green.

WHAT THIS RIG TELLS THE DESIGN

Three of DESIGN.md's host-placement facts were not facts on this host and the
recipe here is what worked:

  - podman starts pasta with `--no-map-gw`. The gateway does NOT map to the
    host's loopback; the mapping has to be asked for, and asking for a
    dedicated address (`--network pasta:--map-host-loopback=169.254.1.3`)
    reads better than borrowing the gateway.
  - the container's resolver is pasta's forwarder at 169.254.1.1 (its
    `--dns-forward`), not the gateway, followed by the host's own
    nameservers. The redirect catches port 53 whatever the address.
  - the inspector recognises exactly the ports 8080 and 8443 as its planes
    (moatery/egress_plane.py). "Each container gets its own inspector port" is
    not something the program supports; one container per host loopback.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import riglib  # noqa
from riglib import (  # noqa
    CA_BUNDLE_IN_CONTAINER, CREDENTIAL, IMAGE, INSPECT_CLEARTEXT,
    INSPECT_TLS, LIBEXEC, LOOPBACK_MAP, NAME, PLACEHOLDER, PROGRAM_ENV,
    PROVIDER, RESOLVE_PORT, RIG, STUB_CERT, UNLISTED, row, run, say,
)
from moatery.egress_ca import ca_cert_path  # noqa
from moatery.egress_record import (  # noqa
    DROP_BLOCKED, DROP_FILTER_FAILED, DROP_FILTER_REFUSED,
    DROP_FOREIGN_CALLER, DROP_UNREADABLE_REQUEST, NOTE_H2_PREFACE,
)
from moatery.inspect_document import inspect_policy_digest  # noqa
from moatery.request_filter import REQUEST_FILTERS_DIGEST_KEY  # noqa

BROKER_ADDR = "127.129.0.1"
BROKER_PORT = 8081
CONTAINER = "moatery-rig"
UNIT = "moatery-rig"
BROKER_SOCKET = Path(os.environ.get("XDG_RUNTIME_DIR",
                                    f"/run/user/{os.getuid()}"),
                     UNIT, "broker.sock")
HOSTS_MARK = "moatery-host-rig"

UNITS = riglib.HOME / ".config" / "systemd" / "user"
STATE = RIG / "state"
POLICY = RIG / "inspect.json"
STATUS = RIG / "inspect-status.json"
RESOLVE_STATUS = RIG / "resolve-status.json"
RECORD = RIG / "egress.jsonl"
BUNDLE = RIG / "bundle.pem"
CRED = RIG / f"{CREDENTIAL}.cred"
STUB_LOG = RIG / "stub.log"
AUDIT_LOG = "/var/log/audit/audit.log"
# The request filter's: the example wrapper with FILTER= naming the
# dispatch script beside it, and the document naming the wrapper, in the
# rig's directory, which the container has no path to.
FILTER_DIR = RIG / "host-filter"
WRAPPER = FILTER_DIR / "sandboxed"
DISPATCH = FILTER_DIR / "dispatch"
FILTERS = RIG / "host-request-filters.json"
# The logged example beside them, as it ships but for LOG=, which names a
# directory there too.
LOGGED = FILTER_DIR / "logged"
FILTER_LOG = FILTER_DIR / "log"
EXAMPLES = riglib.CHECKOUT / "examples"
EXAMPLE_WRAPPER = EXAMPLES / "request-filter" / "sandboxed"
EXAMPLE_LOGGED = EXAMPLES / "request-filter" / "logged"
EXAMPLE_EXCERPT = EXAMPLES / "request-filter" / "excerpt"
EXAMPLE_UNIT = EXAMPLES / "systemd" / "moat-inspect.service"
INSPECT_DROP_INS = UNITS / f"{UNIT}-inspect.service.d"
REWRITTEN = "moatery-rig-rewritten"


# --- the host side: units ----------------------------------------------------

def seal_credential(secret):
    """`systemd-creds --user encrypt`: sealed to this user on this host,
    which is what LoadCredentialEncrypted= in a user unit can open."""
    run(["systemd-creds", "--user", "encrypt", f"--name={CREDENTIAL}",
         "-", str(CRED)], input=secret + "\n")
    CRED.chmod(0o600)


def broker_endpoint(over_tcp):
    return (f"{BROKER_ADDR}:{BROKER_PORT}" if over_tcp
            else f"unix:%t/{UNIT}/broker.sock")


def inspect_command(endpoint):
    return (f"{sys.executable} {LIBEXEC / 'moat-inspect'}"
            f" --name {NAME} --policy {POLICY} --state-dir {STATE}"
            f" --status {STATUS} --record {RECORD}"
            f" --broker {endpoint}")


def write_units(over_tcp):
    """Hand-written, which is the point: no generator between the operator
    and the two ExecStart= lines. PYTHONPATH when the programs are the
    checkout's; installed, the package is in site-packages.
    SSL_CERT_FILE hands both units the stub's certificate and REPLACES
    their trust store, which is fine only because neither dials anything
    but the stub here -- it is a rig fact, not a recipe."""
    UNITS.mkdir(parents=True, exist_ok=True)
    py = sys.executable
    path = "".join(f"Environment={k}={v}\n" for k, v in PROGRAM_ENV.items())
    env = path + f"Environment=SSL_CERT_FILE={STUB_CERT}\n"
    endpoint = broker_endpoint(over_tcp)
    (UNITS / f"{UNIT}-broker.service").write_text(
        "# written by tests/manual/host_rig.py — removed at teardown\n"
        "[Service]\n"
        f"ExecStart={py} {LIBEXEC / 'moat-broker'}"
        f" --name {NAME} --listen {endpoint}"
        f" --caller-uid {os.getuid()}"
        f" --host {PROVIDER}={CREDENTIAL}"
        f" --placeholder {CREDENTIAL}={PLACEHOLDER}"
        f" --auth-header {CREDENTIAL}=Authorization"
        f" \"--auth-format={CREDENTIAL}=Bearer {{secret}}\"\n"
        f"LoadCredentialEncrypted={CREDENTIAL}:{CRED}\n"
        f"RuntimeDirectory={UNIT}\n"
        "RuntimeDirectoryMode=0700\n"
        + env)
    (UNITS / f"{UNIT}-inspect.socket").write_text(
        "# written by tests/manual/host_rig.py — removed at teardown\n"
        "[Socket]\n"
        f"ListenStream=127.0.0.1:{INSPECT_TLS}\n"
        f"ListenStream=127.0.0.1:{INSPECT_CLEARTEXT}\n")
    (UNITS / f"{UNIT}-inspect.service").write_text(
        "# written by tests/manual/host_rig.py — removed at teardown\n"
        "[Service]\n"
        f"ExecStart={inspect_command(endpoint)}\n"
        + env)
    (UNITS / f"{UNIT}-resolve.socket").write_text(
        "# written by tests/manual/host_rig.py — removed at teardown\n"
        "[Socket]\n"
        f"ListenDatagram=127.0.0.1:{RESOLVE_PORT}\n"
        f"ListenStream=127.0.0.1:{RESOLVE_PORT}\n")
    (UNITS / f"{UNIT}-resolve.service").write_text(
        "# written by tests/manual/host_rig.py — removed at teardown\n"
        "[Service]\n"
        f"ExecStart={py} {LIBEXEC / 'moat-resolve'}"
        f" --name {NAME} --address {LOOPBACK_MAP} --policy {POLICY}"
        f" --status {RESOLVE_STATUS}\n"
        + path)
    run(["systemctl", "--user", "daemon-reload"])


def broker_pid():
    return run(["systemctl", "--user", "show", "-p", "MainPID", "--value",
                f"{UNIT}-broker.service"]).stdout.strip()


def start_units(over_tcp):
    run(["systemctl", "--user", "start", f"{UNIT}-broker.service"])
    pid = broker_pid()
    where = (f"{BROKER_ADDR}:{BROKER_PORT}" if over_tcp
             else str(BROKER_SOCKET))
    for _ in range(50):
        held = run(["ss", "-lntpH" if over_tcp else "-lxpH"]).stdout
        if any(where in ln and f"pid={pid}," in ln
               for ln in held.splitlines()):
            break
        if run(["systemctl", "--user", "is-active", f"{UNIT}-broker.service"],
               check=False).stdout.strip() != "active":
            sys.exit("broker did not stay up:\n" + journal("broker"))
        time.sleep(0.2)
    else:
        sys.exit(f"broker (pid {pid}) never listened on {where}")
    say(f"  broker listening on {where} (pid {pid})")
    run(["systemctl", "--user", "start", f"{UNIT}-inspect.socket"])
    held = run(["ss", "-lntH", f"sport = :{INSPECT_TLS}"]).stdout
    if not held.strip():
        sys.exit(f"the socket unit is up but nothing holds :{INSPECT_TLS}")
    say(f"  inspector socket bound on 127.0.0.1:{INSPECT_TLS},"
        f" :{INSPECT_CLEARTEXT}")
    run(["systemctl", "--user", "start", f"{UNIT}-resolve.socket"])
    held = run(["ss", "-lnuH", f"sport = :{RESOLVE_PORT}"]).stdout
    if not held.strip():
        sys.exit(f"the responder's socket unit is up but nothing holds "
                 f"udp :{RESOLVE_PORT}")
    say(f"  responder socket bound on 127.0.0.1:{RESOLVE_PORT}, UDP and TCP")


def journal(kind):
    return run(["journalctl", "--user", "-u", f"{UNIT}-{kind}.service",
                "-o", "cat", "--no-pager", "-b"], check=False).stdout


UNIT_FILES = ("inspect.socket", "inspect.service", "resolve.socket",
              "resolve.service", "broker.service")


def stop_units():
    for unit in UNIT_FILES:
        run(["systemctl", "--user", "stop", f"{UNIT}-{unit}"], check=False)
    for unit in UNIT_FILES:
        (UNITS / f"{UNIT}-{unit}").unlink(missing_ok=True)
    shutil.rmtree(INSPECT_DROP_INS, ignore_errors=True)
    shutil.rmtree(FILTER_DIR, ignore_errors=True)
    FILTERS.unlink(missing_ok=True)
    run(["systemctl", "--user", "daemon-reload"], check=False)
    run(["systemctl", "--user", "reset-failed"], check=False)


# --- the container -----------------------------------------------------------

def create_container(image_hosts):
    run(["podman", "rm", "-f", CONTAINER], check=False)
    run(["podman", "create", "--name", CONTAINER,
         "--network", f"pasta:--map-host-loopback={LOOPBACK_MAP}",
         *riglib.hosts_args(image_hosts),
         "-v", f"{BUNDLE}:{CA_BUNDLE_IN_CONTAINER}:ro,Z",
         "-e", f"SSL_CERT_FILE={CA_BUNDLE_IN_CONTAINER}",
         "-e", f"NODE_EXTRA_CA_CERTS={CA_BUNDLE_IN_CONTAINER}",
         "-e", f"REQUESTS_CA_BUNDLE={CA_BUNDLE_IN_CONTAINER}",
         "-e", f"GIT_SSL_CAINFO={CA_BUNDLE_IN_CONTAINER}",
         "-e", f"PIP_CERT={CA_BUNDLE_IN_CONTAINER}",
         "-e", f"EXAMPLE_API_KEY={PLACEHOLDER}",
         IMAGE, *riglib.FIRST_REQUEST], timeout=300)
    run(["podman", "init", CONTAINER])
    pid = int(run(["podman", "inspect", "-f", "{{.State.Pid}}",
                   CONTAINER]).stdout.strip())
    resolv = run(["podman", "inspect", "-f", "{{.ResolvConfPath}}",
                  CONTAINER]).stdout.strip()
    dns = next((ln.split()[1] for ln in Path(resolv).read_text().splitlines()
                if ln.startswith("nameserver")), "169.254.1.1")
    say(f"  container created and initialised (pid {pid}, resolver {dns})")
    return pid, dns


def in_netns(pid, argv, **kw):
    return run(["podman", "unshare", "nsenter", "-t", str(pid), "-n",
                *argv], **kw)


def default_route_device():
    """The host's default-route interface, whose name pasta mirrors into the
    netns as the device egress leaves by."""
    return run(["ip", "route", "show", "default"]).stdout.split()[4]


def load_rules(pid, neighbour, redirect_dns):
    """What replaces `meta skuid`: the rules see only this netns's traffic.
    nat output runs before the egress hook, so the accept lines name the
    translated ports, not 80, 443 and 53.

    The drop is a netdev egress hook, not an output filter. An output
    `policy drop` fails a UDP send with EPERM, which no real network does;
    the egress hook drops the packet after send() has returned and counts
    it. It hangs on the pasta device, so loopback never crosses it and no
    `oif lo accept` is needed.

    `neighbour` false leaves out the ARP and neighbour-discovery lines,
    for the `neighbour` row to go red; `redirect_dns` false the port-53
    lines, for the `dns` rows to."""
    dev = default_route_device()
    in_netns(pid, ["nft", "-f", "-"],
             input=ruleset(dev, neighbour=neighbour,
                           redirect_dns=redirect_dns))
    say(f"  rules loaded into the container's netns (egress on {dev})")


def ruleset(dev, *, neighbour=True, redirect_dns=True):
    """The rules load_rules loads: docs/DESIGN.md's "Host" ruleset
    with every keyword at its default (tests/test_rig_rules.py)."""
    ports = f"{{ {INSPECT_TLS}, {INSPECT_CLEARTEXT}, {RESOLVE_PORT} }}"
    nd = riglib.NEIGHBOUR_DISCOVERY if neighbour else ""
    dns = (f"    udp dport 53  dnat ip to {LOOPBACK_MAP}:{RESOLVE_PORT}\n"
           f"    tcp dport 53  dnat ip to {LOOPBACK_MAP}:{RESOLVE_PORT}\n"
           if redirect_dns else "")
    return f"""
table inet moatery {{
  chain out {{
    type nat hook output priority -100
    tcp dport 443 dnat ip to {LOOPBACK_MAP}:{INSPECT_TLS}
    tcp dport 80  dnat ip to {LOOPBACK_MAP}:{INSPECT_CLEARTEXT}
{dns}  }}
}}
table netdev moatery {{
  chain egress {{
    type filter hook egress device "{dev}" priority 0; policy drop
{nd}    ip daddr {LOOPBACK_MAP} tcp dport {ports} accept
    ip daddr {LOOPBACK_MAP} udp dport {RESOLVE_PORT} accept
    udp dport 443 counter comment "quic"
    counter comment "dropped"
  }}
}}
"""


def exec_in(argv, timeout=30):
    return run(["podman", "exec", CONTAINER, *argv], check=False,
               timeout=timeout)


def curl_in(url, *extra, timeout=15):
    """curl from inside: (exit status, http status or '', body)."""
    r = exec_in(["curl", "-s", "-S", "--max-time", str(timeout),
                 "--cacert", CA_BUNDLE_IN_CONTAINER,
                 "-o", "/tmp/body", "-w", "%{http_code}", *extra, url],
                timeout=timeout + 10)
    body = exec_in(["cat", "/tmp/body"]).stdout if r.returncode == 0 else ""
    return r.returncode, r.stdout.strip(), body, r.stderr.strip()


# --- the rows ----------------------------------------------------------------

def records():
    if not RECORD.exists():
        return []
    return riglib.parse_records(RECORD.read_text())


# Prints "connected" or the exception's class, so a missing interpreter
# or a typo is not read as a refusal.
CONNECT = """
import socket, sys
where = sys.argv[1]
if where.startswith("/"):
    s = socket.socket(socket.AF_UNIX)
else:
    host, port = where.rsplit(":", 1)
    s, where = socket.socket(), (host, int(port))
try:
    s.connect(where)
except OSError as exc:
    print(type(exc).__name__)
else:
    print("connected")
"""


# One UDP datagram, reporting send() outcome only: "sent" or the OSError
# class. A netdev egress drop returns "sent"; an output-hook drop, EPERM.
UDP_SEND = """
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b"x", (sys.argv[1], int(sys.argv[2])))
except OSError as exc:
    print(type(exc).__name__)
else:
    print("sent")
"""

# TEST-NET-1: never routed, and named by no accept line, so a packet to it
# falls to the egress chain's drop. Not port 53, which the redirect takes.
FILTERED_UDP = ("192.0.2.1", 9)
# HTTP/3's port: dropped like port 9, and counted as `quic` first.
QUIC_UDP = ("192.0.2.1", 443)


def chain_counter(pid, comment):
    """The egress chain's counter with this comment, in packets, or -1 if
    the chain is absent (as under --without-rules)."""
    out = in_netns(pid, ["nft", "list", "chain", "netdev", "moatery",
                         "egress"], check=False).stdout
    for line in out.splitlines():
        if "packets" in line and f'comment "{comment}"' in line:
            fields = line.split()
            return int(fields[fields.index("packets") + 1])
    return -1


def h2_rows(pid, dns):
    """HTTP/2 is refused without refusing its client: one that offers h2
    is served HTTP/1.1, and what cannot be served is reported."""
    say("h2")
    rc, got, _, err = curl_in(
        f"https://{PROVIDER}/v1/probe", "--http2", "-H",
        f"Authorization: Bearer {PLACEHOLDER}",
        "-w", "%{http_code} %{http_version}")
    row("h2: a client offering h2 is served, over HTTP/1.1",
        rc == 0 and got == "200 1.1", f"curl rc={rc} got={got!r} {err}")
    # curl cannot read the HTTP/1.1 answer as the SETTINGS frame it
    # expects, so the 400 is the record's to report.
    before = journal("inspect").count(f"reason=\"{NOTE_H2_PREFACE}:")
    seen = len(records())
    rc, _, _, err = curl_in(f"http://{PROVIDER}/", "--http2-prior-knowledge")
    after = journal("inspect").count(f"reason=\"{NOTE_H2_PREFACE}:")
    refused = [r for r in records()[seen:] if r.get("plane") == "cleartext"]
    row("h2: HTTP/2's preface is answered 400, and noted",
        [(r.get("reason"), r.get("status")) for r in refused]
        == [(DROP_UNREADABLE_REQUEST, 400)] and after == before + 1,
        f"curl rc={rc} {err}; records {refused}; "
        f"{NOTE_H2_PREFACE} notes {before} -> {after}")
    # A fresh name nothing resolves: the provider's is in the host's hosts
    # file, which pasta's forwarder answers with nodata too, and last
    # run's line for it is still in the journal.
    name = f"h2-{os.urandom(4).hex()}.exfil.test"
    asked = time.time()
    got = in_netns(pid, ["python3", "-c", riglib.DNS_LOOKUP, dns,
                         name, "HTTPS", "udp"], check=False)
    row("h2: an HTTPS query gets no records",
        got.stdout.strip() == "nodata",
        got.stdout.strip() or got.stderr.strip())
    line = f'  "{name}" HTTPS -> nodata'
    row("h2: the responder logged it",
        line in journal("resolve").splitlines(), repr(line))
    status = riglib.await_status(RESOLVE_STATUS.read_text, asked)
    https = None if status is None else status.get("https")
    row("h2: the responder counted it under https",
        https is not None and https >= 1, f"https={https}")


def probe(pid, dns, secret, over_tcp):
    say(f"premise (programs: {LIBEXEC})")
    caps = int(next(ln.split()[1] for ln in
                    Path(f"/proc/{pid}/status").read_text().splitlines()
                    if ln.startswith("CapBnd:")), 16)
    net_admin = bool(caps & (1 << 12))
    row("premise: no CAP_NET_ADMIN in the container's bounding set",
        not net_admin, f"CapBnd={caps:016x}")
    listed = in_netns(pid, ["nft", "list", "tables"], check=False).stdout
    row("premise: the rules are in the container's netns",
        "table inet moatery" in listed,
        listed.strip() or "no tables")
    riglib.first_request_row(exec_in, secret)
    riglib.system_store_rows(exec_in)

    riglib.dns_rows(
        lambda argv: in_netns(pid, ["python3", "-c", riglib.DNS_LOOKUP,
                                    *argv], check=False).stdout.strip(),
        dns, LOOPBACK_MAP, RESOLVE_STATUS.read_text)
    riglib.hosts_rows(exec_in, CONTAINER, LOOPBACK_MAP,
                      RESOLVE_STATUS.read_text)

    say("silent drop")
    sent = in_netns(pid, ["python3", "-c", UDP_SEND, FILTERED_UDP[0],
                          str(FILTERED_UDP[1])], check=False).stdout.strip()
    moved = chain_counter(pid, "dropped")
    row("silent drop: a filtered UDP send returns rc=0, not EPERM",
        sent == "sent" and moved >= 1,
        f"send={sent!r}, dropped counter={moved}")

    say("quic")
    before = chain_counter(pid, "quic")
    sent = in_netns(pid, ["python3", "-c", UDP_SEND, QUIC_UDP[0],
                          str(QUIC_UDP[1])], check=False).stdout.strip()
    counted = chain_counter(pid, "quic")
    dropped = chain_counter(pid, "dropped")
    row("quic: a UDP send to 443 is counted as quic, and dropped",
        sent == "sent" and before == 0 and counted == 1
        and dropped > moved,
        f"send={sent!r}, quic counter {before} -> {counted}, "
        f"dropped counter {moved} -> {dropped}")

    h2_rows(pid, dns)

    say("request")
    before = journal("broker").count(" ok ")
    rc, code, body, err = curl_in(
        f"https://{PROVIDER}/v1/probe", "-H",
        f"Authorization: Bearer {PLACEHOLDER}", "-D", "/tmp/head")
    arrived = ""
    try:
        arrived = json.loads(body).get("authorization", "")
    except ValueError:
        pass
    row("request: the provider answers 200 through inspector and broker",
        rc == 0 and code == "200", f"curl rc={rc} http={code} {err}")
    row("request: the REAL key arrived at the provider",
        arrived == f"Bearer {secret}",
        "the stub reports the real key" if arrived == f"Bearer {secret}"
        else f"the stub saw {arrived!r}")
    head = exec_in(["cat", "/tmp/head"]).stdout
    server = next((ln.strip() for ln in head.splitlines()
                   if ln.lower().startswith("server:")), "no Server")
    row("request: the response names the provider's server, not a broker",
        server == f"Server: {riglib.STUB_SERVER}"
        and "moatery" not in head.lower(), server)
    env = exec_in(["env"]).stdout
    row("request: the container's environment holds the placeholder only",
        PLACEHOLDER in env and secret not in env,
        "placeholder present, key absent" if secret not in env
        else "THE KEY IS IN THE CONTAINER")
    after = journal("broker").count(" ok ")
    row("request: the broker's journal logged the request",
        after == before + 1, f"ok lines {before} -> {after}")
    forwarded = [r for r in records() if r.get("host") == PROVIDER]
    hit = next((r for r in forwarded if r.get("decision") == "allowed"
                and r.get("credential") == CREDENTIAL
                and r.get("status") == 200), None)
    row("request: the record says allowed under the credential",
        hit is not None,
        f"{hit}" if hit else f"records for {PROVIDER}: {forwarded}")

    say("slash")
    nonce = os.urandom(8).hex()
    rc, code, body, err = curl_in(
        f"https://{PROVIDER}/{nonce}/@types%2fnode", "-H",
        f"Authorization: Bearer {PLACEHOLDER}")
    try:
        arrived = json.loads(body).get("path", "")
    except ValueError:
        arrived = ""
    row("slash: /@types%2fnode reaches the provider as /@types%2Fnode, "
        "answered 200",
        rc == 0 and code == "200" and arrived == f"/{nonce}/@types%2Fnode",
        f"curl rc={rc} http={code} {err}; the stub saw {arrived!r}")
    dotted = os.urandom(8).hex()
    rc, code, _, err = curl_in(
        f"https://{PROVIDER}/{dotted}/..%2Fadmin", "-H",
        f"Authorization: Bearer {PLACEHOLDER}")
    row("slash: /..%2Fadmin is answered 400 and never reaches the stub, "
        "which logged the scoped one",
        rc == 0 and code == "400" and not stub_has(dotted)
        and stub_has(nonce),
        f"curl rc={rc} http={code} {err}; the stub "
        f"{'saw' if stub_has(dotted) else 'never saw'} it")

    say("neighbour")
    dev = default_route_device()
    in_netns(pid, ["ip", "neigh", "flush", "dev", dev])
    rc, code, _, err = curl_in(
        f"https://{PROVIDER}/v1/probe", "-H",
        f"Authorization: Bearer {PLACEHOLDER}")
    learned = in_netns(pid, ["ip", "neigh", "show", "dev", dev],
                       check=False).stdout.strip()
    row("neighbour: with the neighbour table flushed, the provider answers",
        rc == 0 and code == "200",
        f"curl rc={rc} http={code} {err}; neighbours: "
        f"{learned or 'none'}")

    say("broker")
    pid = broker_pid()
    tcp = [ln for ln in run(["ss", "-lntpH"]).stdout.splitlines()
           if f"pid={pid}," in ln]
    row("broker: it holds no TCP socket", not tcp,
        "; ".join(ln.split()[3] for ln in tcp) or "none")
    where = (f"{BROKER_ADDR}:{BROKER_PORT}" if over_tcp
             else str(BROKER_SOCKET))
    own = run(["python3", "-c", CONNECT, where], check=False)
    row("broker: the user connects to it (the control)",
        own.stdout.strip() == "connected",
        own.stdout.strip() or own.stderr.strip())
    other = run(["podman", "unshare", "setpriv", "--reuid", "1",
                 "--regid", "1", "--clear-groups",
                 "python3", "-c", CONNECT, where], check=False)
    row("broker: another uid on the host is refused by the kernel",
        other.stdout.strip() == "PermissionError",
        other.stdout.strip() or other.stderr.strip())
    seen = exec_in(["test", "-e", str(BROKER_SOCKET)]).returncode
    row("broker: the container has no path to its socket", seen != 0,
        f"test -e rc={seen}")

    say("unlisted")
    # Under `tls = "inspect"` the refusal is a real 403 from the inspector,
    # under a leaf its own CA minted for the refused name -- not a closed
    # connection. The body says only "Forbidden"; the reason is the record's
    # and the journal's. The record's `upstream` being null is what says the
    # origin was never dialled: the status code alone would also fit an
    # origin that answered 403 itself.
    rc, code, body, err = curl_in(f"https://{UNLISTED}/", timeout=10)
    row(f"unlisted: {UNLISTED} gets the inspector's 403 from inside",
        rc == 0 and code == "403",
        f"curl rc={rc} http={code!r} body={body.strip()!r} {err}")
    dropped = [r for r in records() if r.get("host") == UNLISTED]
    hit = next((r for r in dropped if r.get("decision") == "blocked"
                and r.get("reason") == DROP_BLOCKED
                and r.get("rule") == "default"
                and r.get("upstream") is None), None)
    row("unlisted: the record says blocked by default, no upstream",
        hit is not None, f"{hit}" if hit else f"records: {dropped}")

    riglib.origin_rows(secret)

    say("counters (waiting for the inspector's next status write)")
    status = riglib.await_status(STATUS.read_text, after=time.time())
    if status is None:
        row("counters: the inspector wrote its status", False,
            f"{STATUS} not updated within 40 s")
    else:
        unresolved = status.get("caller_unresolved")
        row("counters: every connection's caller was named",
            unresolved == 0, f"caller_unresolved={unresolved}")
        foreign = status.get("drop_reasons", {}).get(DROP_FOREIGN_CALLER)
        row("counters: nothing was dropped as a foreign caller",
            foreign == 0, f"{DROP_FOREIGN_CALLER!r}: {foreign}")
        prefaces = status.get("notes", {}).get(NOTE_H2_PREFACE)
        row("counters: the h2 preface was counted as a note",
            prefaces == 1, f"notes={status.get('notes')}")


# --- the request filter ------------------------------------------------------

DISPATCH_SCRIPT = f"""\
#!/usr/bin/python3 -I
# written by tests/manual/host_rig.py: the request filter, by MOAT_PATH.
import os, sys

REWRITTEN = {REWRITTEN!r}
""" + """
kind, nonce = (os.environ.get("MOAT_PATH", "").split("/")[1:3]
               + ["", ""])[:2]
body = sys.stdin.buffer.read()
if kind == "rewrite":
    sys.stdout.write(f"{REWRITTEN} {nonce}")
elif kind == "refuse":
    sys.stderr.write("rig-refusal\\n")
    sys.exit(77)
else:
    sys.stdout.buffer.write(body)
"""

# The example unit's keys the rig's unit holds its own values for.
OWN_KEYS = ("ExecStart=", "ExecReload=", "StateDirectory=",
            "LogsDirectory=")


def example_lines():
    """The example inspector unit's [Service] lines, but for its command
    and directories."""
    lines, section, continued = [], None, False
    for line in EXAMPLE_UNIT.read_text().splitlines():
        if continued:
            continued = line.endswith("\\")
            continue
        if line.startswith("["):
            section = line
        elif section == "[Service]" and line and not line.startswith("#"):
            if line.startswith(OWN_KEYS):
                continued = line.endswith("\\")
            else:
                lines.append(line)
    return "".join(f"{line}\n" for line in lines)


def filter_material():
    wrapper, swapped = re.subn(r"(?m)^FILTER=.*$", f"FILTER={DISPATCH}",
                               EXAMPLE_WRAPPER.read_text())
    if swapped != 1:
        sys.exit(f"{EXAMPLE_WRAPPER}: no one FILTER= line to point at the "
                 "rig's filter")
    logged, swapped = re.subn(r"(?m)^LOG=.*$", f"LOG={FILTER_LOG}",
                              EXAMPLE_LOGGED.read_text())
    if swapped != 1 or "\nFILTER=${0%/*}/excerpt\n" not in logged:
        sys.exit(f"{EXAMPLE_LOGGED}: no one LOG= line, or its FILTER= "
                 "does not name the excerpt beside it")
    FILTER_LOG.mkdir(parents=True, exist_ok=True)
    for path, text in ((WRAPPER, wrapper), (DISPATCH, DISPATCH_SCRIPT),
                       (LOGGED, logged),
                       (FILTER_DIR / "excerpt", EXAMPLE_EXCERPT.read_text())):
        path.write_text(text)
        path.chmod(0o755)
    FILTERS.write_text(json.dumps({"filters": [
        {"host": PROVIDER, "run": str(WRAPPER)}]}) + "\n")


def inspect_drop_in(name, text):
    INSPECT_DROP_INS.mkdir(parents=True, exist_ok=True)
    (INSPECT_DROP_INS / f"{name}.conf").write_text(
        "# written by tests/manual/host_rig.py — removed at teardown\n"
        "[Service]\n" + text)
    run(["systemctl", "--user", "daemon-reload"])


def show(key):
    return run(["systemctl", "--user", "show", "-p", key, "--value",
                f"{UNIT}-inspect.service"], check=False).stdout.strip()


def await_(probe, seconds):
    """probe()'s first truthy value within `seconds`, or its last."""
    deadline = time.monotonic() + seconds
    while True:
        got = probe()
        if got or time.monotonic() > deadline:
            return got
        time.sleep(0.2)


def filters_digest():
    try:
        return json.loads(STATUS.read_text()).get(REQUEST_FILTERS_DIGEST_KEY)
    except (OSError, ValueError):
        return None


def restart_inspector():
    """Restarted under its drop-ins: (its ActiveState and
    RestrictNamespaces=, and whether its status names the document)."""
    STATUS.unlink(missing_ok=True)
    run(["systemctl", "--user", "restart", f"{UNIT}-inspect.service"],
        check=False)
    want = inspect_policy_digest(FILTERS.read_text())
    named = await_(lambda: filters_digest() == want, 40)
    return show("ActiveState"), show("RestrictNamespaces"), named


def audit_size():
    got = riglib.sudo(["stat", "-c", "%s", AUDIT_LOG], check=False)
    return int(got.stdout) if got.returncode == 0 else None


audit_mark = None


def new_avcs():
    """The audit log's AVC lines since the last call, or None if it
    cannot be read."""
    global audit_mark
    if audit_mark is None:
        return None
    if (audit_size() or 0) < audit_mark:
        audit_mark = 0
    got = riglib.sudo(["tail", "-c", f"+{audit_mark + 1}", AUDIT_LOG],
                      check=False, text=False)
    if got.returncode:
        return None
    audit_mark += len(got.stdout)
    return [ln for ln in got.stdout.decode(errors="replace").splitlines()
            if "avc:" in ln]


def filter_row(label, ok, detail):
    """A row that also holds no AVC was logged since the last one."""
    avcs = new_avcs()
    row(label, ok and avcs == [],
        f"{detail}; AVCs: "
        + ("unreadable" if avcs is None else str(avcs[:3]) if avcs
           else "none"))


def post(path, body):
    """A POST from inside to the provider, with the placeholder: (http
    status, the stub's JSON or {}, curl's stderr)."""
    _, code, text, err = curl_in(
        f"https://{PROVIDER}{path}", "-H",
        f"Authorization: Bearer {PLACEHOLDER}", "-H",
        "Content-Type: text/plain", "--data-binary", body)
    try:
        answer = json.loads(text) if code == "200" else {}
    except ValueError:
        answer = {}
    return code, answer, err


def stub_has(nonce):
    return nonce in STUB_LOG.read_text()


def record_for(path):
    return next((r for r in records() if r.get("path") == path), {})


def inspect_journal(since):
    return run(["journalctl", "--user", "-u", f"{UNIT}-inspect.service",
                "--since", f"@{since}", "-o", "cat", "--no-pager"],
               check=False).stdout.splitlines()


def filter_rows(secret, over_tcp):
    """The inspector under the example unit's lines, running the example's
    sandboxed wrapper on the provider's bodies over the TLS plane; then
    the premise, that those lines must leave namespaces unrestricted."""
    say("filter")
    global audit_mark
    audit_mark = audit_size()
    filter_material()
    command = (f"{inspect_command(broker_endpoint(over_tcp))}"
               f" --request-filters {FILTERS}")
    inspect_drop_in("filter", f"ExecStart=\nExecStart={command}\n"
                    + example_lines())
    state, restricted, named = restart_inspector()
    loaded = show("SystemCallFilter")
    filter_row(
        "filter: the inspector runs under the example unit's lines, "
        "namespaces unrestricted, and its status names the document",
        state == "active" and restricted == "no" and named
        and "mount" in loaded and show("NoNewPrivileges") == "yes",
        f"{state}; RestrictNamespaces={restricted}; status names the "
        f"document: {named}; mount in SystemCallFilter: "
        f"{'mount' in loaded}")

    since = int(time.time())
    nonces = {k: os.urandom(8).hex() for k in ("rewrite", "refuse", "bwrap")}
    code, got, err = post(f"/rewrite/{nonces['rewrite']}",
                          f"original {nonces['rewrite']}")
    marker = f"{REWRITTEN} {nonces['rewrite']}"
    keyed = got.get("authorization") == f"Bearer {secret}"
    rec = record_for(f"/rewrite/{nonces['rewrite']}")
    filter_row(
        "filter: /rewrite: the provider received the filter's body, and "
        "the broker attached the key",
        code == "200" and got.get("body_head") == marker
        and got.get("body_length") == len(marker) and keyed
        and stub_has(nonces["rewrite"]) and rec.get("filter") == "rewrote",
        f"http={code!r} {err}; head {got.get('body_head')!r}, length "
        f"{got.get('body_length')}; key "
        f"{'attached' if keyed else repr(got.get('authorization'))}; "
        f"record filter {rec.get('filter')!r}")

    code, _, err = post(f"/refuse/{nonces['refuse']}", "x")
    time.sleep(1)
    arrived = stub_has(nonces["refuse"])
    rec = record_for(f"/refuse/{nonces['refuse']}")
    reasons = [ln for ln in inspect_journal(since)
               if DROP_FILTER_REFUSED in ln
               and "filter_reason=rig-refusal" in ln]
    filter_row(
        "filter: /refuse: 403, the provider never saw it, and the record "
        "and the journal name the filter's reason",
        code == "403" and not arrived and rec.get("filter") == "refused"
        and reasons != [],
        f"http={code!r} {err}; the stub "
        f"{'logged' if arrived else 'never saw'} it; record filter "
        f"{rec.get('filter')!r}; journal {reasons[:1]}")

    logged_rows()

    # The premise: the example's lines leave namespaces unrestricted
    # because bwrap needs them. Put the restriction back and the filter
    # cannot start, and the request is refused, not sent unfiltered.
    inspect_drop_in("restrict", "RestrictNamespaces=yes\n")
    state, restricted, named = restart_inspector()
    since = int(time.time())
    code, _, err = post(f"/rewrite/{nonces['bwrap']}", "x")
    time.sleep(1)
    arrived = stub_has(nonces["bwrap"])
    rec = record_for(f"/rewrite/{nonces['bwrap']}")
    failed = [ln for ln in inspect_journal(since)
              if DROP_FILTER_FAILED in ln and " exit=1 " in ln]
    filter_row(
        "filter: premise: with RestrictNamespaces=yes put back, the wrapped "
        "filter fails, and the request gets 502 and never arrives",
        state == "active" and restricted == "yes" and named
        and code == "502" and not arrived
        and rec.get("reason") == DROP_FILTER_FAILED and failed != [],
        f"{state}; RestrictNamespaces={restricted}; http={code!r} {err}; "
        f"the stub {'logged' if arrived else 'never saw'} it; record "
        f"reason {rec.get('reason')!r}; journal {failed[:1]}")


def logged_rows():
    """examples/request-filter/logged in the inspector's place: the body
    sent unchanged and a line of it logged under the request's id, and a
    log it cannot write failing the request."""
    FILTERS.write_text(json.dumps({"filters": [
        {"host": PROVIDER, "run": str(LOGGED)}]}) + "\n")
    state, _, named = restart_inspector()
    nonce = os.urandom(8).hex()
    path = f"/logged/{nonce}"
    body = f"moatery-rig-logged {nonce}\n" + "z" * 600
    code, got, err = post(path, body)
    sent = hashlib.sha256(body.encode()).hexdigest()
    rec = await_(lambda: record_for(path), 5)
    log = FILTER_LOG / "excerpts"
    lines = ([json.loads(ln) for ln in log.read_text().splitlines()]
             if log.exists() else [])
    mine = [ln for ln in lines if nonce in ln.get("head", "")]
    line = mine[0] if len(mine) == 1 else {}
    held = sorted(os.listdir(FILTER_LOG))
    filter_row(
        "filter: logged: the body arrives unchanged, and the log holds "
        "one line of it, its head bounded, under the record's id and "
        "ordinal",
        state == "active" and named and code == "200"
        and got.get("body_sha256") == sent and len(mine) == 1
        and line.get("head") == body[:256]
        and line.get("length") == len(body) and line.get("path") == path
        and [line.get("id"), line.get("req")]
        == [str(rec.get("id")), str(rec.get("req"))]
        and held == ["excerpts", "lock"],
        f"{state}; status names the document: {named}; http={code!r} "
        f"{err}; sha256 {got.get('body_sha256')} (sent {sent}); "
        f"{len(mine)} line(s), id/req {[line.get('id'), line.get('req')]} "
        f"(record {[rec.get('id'), rec.get('req')]}); the log holds "
        f"{held}")

    # Emptied first: a read-only directory still lets the filter append
    # to the log and open the lock the row above left in it.
    nonce = os.urandom(8).hex()
    for name in held:
        (FILTER_LOG / name).unlink()
    FILTER_LOG.chmod(0o555)
    try:
        code, _, err = post(f"/logged/{nonce}", "x")
        time.sleep(1)
        arrived = stub_has(nonce)
    finally:
        FILTER_LOG.chmod(0o755)
    filter_row(
        "filter: logged: with the log read-only, 502, and the provider "
        "never saw it",
        code == "502" and not arrived,
        f"http={code!r} {err}; the stub "
        f"{'logged' if arrived else 'never saw'} it")


# --- teardown ----------------------------------------------------------------

def teardown(keep):
    say("teardown")
    if not keep:
        run(["podman", "rm", "-f", CONTAINER], check=False)
    stop_units()
    riglib.stop_children()
    riglib.restore_privileged_ports()
    riglib.remove_hosts_entry()


# --- main --------------------------------------------------------------------


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--keep", action="store_true",
                    help="leave the container for inspection")
    ap.add_argument("--without-rules", action="store_true",
                    help="skip the netns rules; premise, first, dns, "
                         "silent, quic, h2, request, slash, neighbour, "
                         "unlisted, counters and filter must go red")
    ap.add_argument("--without-neighbour-discovery", action="store_true",
                    help="leave ARP and neighbour discovery out of the "
                         "egress chain; neighbour and unlisted must go red")
    ap.add_argument("--without-dns-redirect", action="store_true",
                    help="leave port 53 out of the redirect; first, dns, "
                         "h2, request, slash, neighbour, unlisted and "
                         "counters must go red")
    ap.add_argument("--broker-over-tcp", action="store_true",
                    help="the broker on 127.129.0.1:8081; its no-TCP and "
                         "other-uid rows must go red")
    ap.add_argument("--rules-after-start", action="store_true",
                    help="load the rules two seconds after podman start; "
                         "first must go red")
    ap.add_argument("--image-hosts", action="store_true",
                    help="create the container with --hosts-file image; "
                         "both hosts rows must go red")
    args = ap.parse_args()

    riglib.preflight(
        ("podman", "pasta", "nft", "openssl", "curl", "ss", "systemctl",
         "systemd-creds", "nsenter", "setpriv"),
        (INSPECT_TLS, INSPECT_CLEARTEXT, RESOLVE_PORT, BROKER_PORT,
         riglib.PROVIDER_PORT))
    state = run(["systemctl", "--user", "is-system-running"],
                check=False).stdout.strip()
    if state not in ("running", "degraded"):
        sys.exit(f"user manager is {state or 'absent'}; log in with a "
                 "session (ssh is one)")
    RIG.mkdir(parents=True, exist_ok=True)
    for stale in (STATUS, RECORD, Path(f"{STATUS}.tmp"), RESOLVE_STATUS):
        stale.unlink(missing_ok=True)
    secret = "sk-real-" + os.urandom(12).hex()

    say("material")
    riglib.mint_ca(STATE)
    riglib.write_bundle(ca_cert_path(STATE).read_text(), BUNDLE)
    riglib.make_stub_cert()
    riglib.write_policy(POLICY)
    seal_credential(secret)
    try:
        say("host side")
        riglib.lower_privileged_ports()
        riglib.write_hosts_entry(HOSTS_MARK)
        riglib.start_stub(secret)
        write_units(args.broker_over_tcp)
        start_units(args.broker_over_tcp)
        say("container")
        pid, dns = create_container(args.image_hosts)
        if args.without_rules:
            say("  rules NOT loaded, as asked")
        elif not args.rules_after_start:
            load_rules(pid, not args.without_neighbour_discovery,
                       not args.without_dns_redirect)
        run(["podman", "start", CONTAINER])
        if args.rules_after_start and not args.without_rules:
            time.sleep(2)
            say("  rules loaded after the start, as asked")
            load_rules(pid, not args.without_neighbour_discovery,
                       not args.without_dns_redirect)
        probe(pid, dns, secret, args.broker_over_tcp)
        filter_rows(secret, args.broker_over_tcp)
    finally:
        teardown(args.keep)

    expected = [note for flag, note in (
        (args.without_rules, "--without-rules: premise, first, dns, "
                             "silent, quic, h2, request, neighbour, "
                             "unlisted and counters are expected red"),
        (args.without_dns_redirect,
         "--without-dns-redirect: first, dns, request, neighbour, unlisted "
         "and counters are expected red"),
        (args.rules_after_start, "--rules-after-start: first is expected "
                                 "red"),
        (args.without_neighbour_discovery,
         "--without-neighbour-discovery: neighbour and unlisted are "
         "expected red"),
        (args.broker_over_tcp, "--broker-over-tcp: the broker's no-TCP and "
                               "other-uid rows are expected red"),
        (args.image_hosts, "--image-hosts: both hosts rows are expected "
                           "red"),
    ) if flag]
    rc = riglib.report("; ".join(expected) or None)
    if rc:
        say(f"journal: journalctl --user -u {UNIT}-inspect.service"
            f" -u {UNIT}-broker.service -u {UNIT}-resolve.service -b")
    return rc


if __name__ == "__main__":
    sys.exit(main())
