# Manual rigs

Checks that need a real host and cannot run under `just test`. Each is
invoked by hand, as an ordinary user, from a checkout on the proving host.
Nothing here is a unit gate; these are the gate the unit suites cannot be.
What each run found, dated, is in [FINDINGS.md](FINDINGS.md); a run worth
keeping is written up there.

The host and netns rigs run the checkout's programs, or with
`MOATERY_LIBEXEC=/usr/libexec/moatery` the installed RPM's, with no
`PYTHONPATH`; the premise line names which.

## Writing a row here

Every real defect the pair has had was correct code nothing connected to,
or a packet that never arrived, and the unit suite was green at every one.
A rig is what sees the seam, and a rig has blind spots of its own. The
rules below were each paid for by a defect that shipped past a green row.

**Probe the window, not the settled state.** A control that arms too
late — a filter, a policy load, a cgroup move — is indistinguishable from
a correct one by the time anything probes it. If a row sleeps before it
measures, ask what it would miss. Here the rules go into the netns
between `podman init` and `podman start`, and the row's request is the
container's first packet.

**Assert an observation, not the presence of a string.** Read what the
manager loaded, what the far side received, what the record wrote — not
the file that was meant to produce it. Where the property is "this must
not arrive", the observation is the receiver's log not growing, and the
control is a request that does arrive and does grow it.

**Pin the premise as its own row.** "The rules are in the netns" matters
only because the container cannot touch them; without a row for the
missing `CAP_NET_ADMIN`, the rules are a suggestion.

**A row can assert the defect and pass on it.** A row that pins a message
is green over a bug once the message becomes the wrong one. When the
product changes what it says, the row is re-derived from what it should
now say, never edited until it passes again.

**Check the fixture cannot satisfy the property by accident.** The rig's
own `/etc/hosts` line for the provider reached the containers, since
podman seeds a container's hosts file from the host's, and sent the
workload to its own loopback; and pasta's forwarder answered the same
name from the same line, with the address the responder gives in two
placements, so a DNS row passed with no responder at all. Where a row asserts
something is blocked, a control row proves an unblocked caller reaches
the same fixture, or a responder that never started satisfies every
assertion.

**Refused is not blocked.** Connection refused means the packet arrived
and nothing was listening, which is a broken fixture reporting itself as
a working filter. A drop presents as `EPERM` or a timeout.

**A run must be able to go red.** Every rig takes a flag that leaves out
the control it is about, and the rows that depend on it must fail under
that flag. A rig that has only ever passed has not been shown to measure.

`riglib.py` is the fixture the rigs share: the provider and unlisted
names, which nothing on the internet resolves, the stub, the CA and
bundle, the policy, the two sudo facts and their teardown, and the rows
every placement has (the workload's DNS, the origin's 401 and 200). A
rig owns its placement and its rows.

## host_rig.py — moatery with nothing but a normal user

`docs/DESIGN.md`, "Host": one rootless podman container under pasta,
the programs as hand-written user units, the nft rules loaded into the
container's netns through `podman unshare nsenter`, a placeholder in the
container's environment, and one real request that reaches the provider
carrying the sealed key.

```bash
python3 tests/manual/host_rig.py                  # every row green
python3 tests/manual/host_rig.py --without-rules  # must go red
python3 tests/manual/host_rig.py --without-dns-redirect  # dns red
python3 tests/manual/host_rig.py --broker-over-tcp  # the broker rows red
python3 tests/manual/host_rig.py --rules-after-start  # first red
```

Runs as the user. Two host facts need `sudo`, and both are undone at
teardown: a line in `/etc/hosts` pointing `provider.test` at the stub,
and `net.ipv4.ip_unprivileged_port_start` lowered so the stub can bind
`:443` — both programs dial their upstream at 443 with no override, on
purpose, so the provider has to answer there. The stub
(`stub_provider.py`) returns 200 only to the real key and reports in the
body which `Authorization` arrived, so "200" means the substitution
happened and the placeholder alone measurably gets 401.

The per-workload CA is minted once into `~/.local/state/moatery-rig/` and
kept, like an SSH host key; everything else is rebuilt per run. `--keep`
leaves the container for inspection.

**Rows.** Premise (no `CAP_NET_ADMIN`; the table is in the netns). DNS:
the workload's queries for names nothing resolves, to its resolver over
UDP and TCP and to a nameserver that does not exist, are answered with
the loopback map; an AAAA gets no records; the provider's name is
answered the same; the responder's status names the unlisted names and
not the provider's. The container has no `--add-host`, so the request
and unlisted rows resolve through the responder too. A filtered UDP
send returns without error while the drop counter moves, and one to
443 moves the `quic` counter too. HTTP/2: curl offering h2 gets 200
over HTTP/1.1; HTTP/2's preface on the cleartext plane is recorded as
refused with 400 and noted once; an HTTPS query gets no records, a
responder line and a count under `https`. The request (200;
the real key arrived; the container's environment holds
the placeholder only; the broker's journal grew by one; the record says
`forward` under the credential). The broker's address is unreachable
from inside both ways it can be spelled, and its journal did not grow.
An unlisted host gets the inspector's own 403 and a record saying
`not allowlisted` with no upstream. The origin gives the placeholder 401
and the real key 200. The counters name every caller and dropped none as
foreign.

The request filter, last: the inspector is restarted with a drop-in
holding `examples/systemd/moat-inspect.service`'s `[Service]` lines (not
its command or directories) and `--request-filters`, naming the
example's `sandboxed` wrapper with `FILTER=` a dispatch script in the
rig's directory (`/rewrite/` writes a marker and the nonce, `/refuse/`
exits 77 `rig-refusal`). Rows: the unit is active with
`RestrictNamespaces=no` and `@mount` loaded, and the status names the
document; a POST to `/rewrite` reaches the provider over the TLS plane as
the filter's body, with the real key, and the record says `rewrote`;
`/refuse` gets 403, the stub never logs its nonce, the record says
`refused` and the journal `filter_reason=rig-refusal`. Then the
document names the example's `logged` wrapper and its `excerpt`, as
they ship but for `LOG=`, a directory beside them: a POST arrives
unchanged and the log holds one line of it under the record's id and
ordinal, and with the directory emptied and read-only the request is
502 and never arrives. The premise: a
second drop-in putting `RestrictNamespaces=yes` back makes bwrap exit 1,
and the request gets 502, never arrives, and is recorded and journalled
`filter failed`. Each filter row also holds that the audit log gained
no AVC in its window.

**2026-11-03, on the proving host (Fedora 44, enforcing), 38/38.** The
example unit's lines run the wrapped filter on the TLS plane with no
AVC. With `RestrictNamespaces=yes` the filter fails closed: bwrap exits
1 and the journal says `exit=1`, so the restriction has to stay out of
the unit while the filter runs under bwrap.

**2026-11-07, on the proving host (Fedora 44, enforcing), 42/42.** The
slash rows: `/@types%2fnode` reached the stub as `/@types%2Fnode` and
was answered 200, and `/..%2Fadmin` was answered 400 by the inspector
and never reached the stub; no AVC. Under `--without-rules`, 9/40, both
slash rows red with the rest: the requests are refused, never reaching
an inspector.

## netns_rig.py — the listeners in the container's netns

`docs/DESIGN.md`, "Netns": host_rig's container under plain pasta, with
no loopback map, and host_rig's broker unit. The inspector and the responder
are transient user units started between `podman init` and `podman
start`, through `moat-netns-listen`, which binds their sockets in the
container's network namespace and execs each program with its own.

```bash
python3 tests/manual/netns_rig.py                        # every row green
python3 tests/manual/netns_rig.py --without-rules        # must go red
python3 tests/manual/netns_rig.py --without-netns-pid    # inspector red
python3 tests/manual/netns_rig.py --without-dns-redirect # dns red
python3 tests/manual/netns_rig.py --without-notify       # ready red
python3 tests/manual/netns_rig.py --rules-after-start    # first red
```

**Rows.** host_rig's premise, DNS, silent-drop, quic, request, broker,
unlisted, origin and counter rows, and four of its own. The inspector is
up on the listeners it was handed, and their inodes are rows in the
container's socket table and in none of the host's. Nothing listens on
the host's `127.0.0.1` at either plane, for the user or another uid;
the request row, which reaches the same planes from inside, is the
control. The request's 200 is also the observation that the inspector's
upstream dial left from the host's namespace: the stub is on the host's
`127.0.0.1`, which the container cannot reach. A request from another
uid inside the container (65534, a subuid outside) is served too: the
inspector serves every uid of the container's user namespace, which is
what sudo inside needs.

The listener units are `Type=notify`: when `systemd-run` returned, each
unit's ports were already listening in the container's namespace.
`--without-notify` starts them as `Type=simple`, and on the proving host
neither had bound anything by then.

`--without-netns-pid` starts the inspector without the flag. It must
refuse to start, since its lookups would read the host's table, which
the listeners are not in, so inspector, request, unlisted and counters
go red.

## sidecar_rig.py — moatery as a sidecar, with no host install

`docs/DESIGN.md`, "Sidecar": a podman pod under pasta, the sidecar image
(`container/`: the programs, one container, two uids) beside a workload
container running as a third uid with no capabilities, the nft rules in
the pod's netns keyed on `meta skuid`, the broker on a socket path under
the sidecar's own `/run`, the key as a podman secret, and one real request
that reaches the provider carrying it.

```bash
python3 tests/manual/sidecar_rig.py                  # builds the image first
python3 tests/manual/sidecar_rig.py --without-rules  # must go red
python3 tests/manual/sidecar_rig.py --without-private-drop  # private red
python3 tests/manual/sidecar_rig.py --without-dns-redirect  # dns red
python3 tests/manual/sidecar_rig.py --no-build       # reuse the last image
```

The image is built from the checkout on each run; the state volume and
the secret are removed at teardown, so the CA is the sidecar's and is
minted afresh each run. `--keep` leaves the pod, the volume and the
secret.

**Rows.** Premise (the workload holds neither `CAP_NET_ADMIN` nor
`CAP_SETUID`; the table is in the pod's netns; `podman top` shows the
broker and the inspector as the two image users and the responder as the
inspector's, and the supervising pid 1 holds no capability). host_rig's
DNS rows, answered by the sidecar's responder with the pod's loopback;
the unlisted row resolves through it too, while the provider's name is
in the pod's hosts file, which the sidecar's dials need. host_rig's
silent-drop and quic rows. The request (200; the real key arrived; the
workload's environment holds the placeholder only; the broker's log grew
by one; the record says `forward` under the credential with `upstream`
naming the socket path). The broker's path is ENOENT from the workload
-- `stat` says "No such file or directory", which curl alone cannot
distinguish from a refusal -- and nothing but the two planes and the
responder's port listens on TCP in the pod, so there is no address to
spell; its log did not grow. An unlisted host gets the 403 and the
record. The private rows: the egress chain carries `DESIGN.md`'s
private-space drop and an accept line for the provider, which is on the
host's mapped loopback and so link-local; with that line deleted the
workload's request gets no 200, the stub's log does not grow and the
drop's counter moves, and with it put back the same request arrives. The
programs' own DNS query to the resolver is answered. The origin's two
rows. The counters name every caller and dropped none as foreign, with
the workload being another uid. Last, the lifecycle: the broker killed
from outside ends the container non-zero and the restart policy brings
it back (the restart count rose; every exit is in the log), the
restarted programs serve the workload's request under the CA its bundle
already holds, and a stop reaches every program well inside podman's
timeout and exits 0.

## vm_rig.py — moatery under a VM

`docs/DESIGN.md`, "VM": one rootless podman container under pasta whose
only payload is qemu and the passt backend qemu starts itself, the
guest's egress re-originated by passt as sockets in the container's
netns, moatery as host_rig's hand-written user units on the host, the
nft rules loaded into the container's netns, and a workload inside the
guest that reaches the provider carrying the sealed key.

```bash
python3 tests/manual/vm_rig.py                  # builds the qemu image first
python3 tests/manual/vm_rig.py --without-rules  # must go red
python3 tests/manual/vm_rig.py --without-dns-redirect  # dns red
python3 tests/manual/vm_rig.py --without-neighbour-discovery  # dns red
python3 tests/manual/vm_rig.py --rules-after-boot  # boot red
python3 tests/manual/vm_rig.py --no-build       # reuse the last image
python3 tests/manual/vm_rig.py --keep           # leave the container
```

Runs as the user, on a KVM host with `/dev/kvm` readable and writable.
The operator puts a Fedora Cloud Base Generic qcow2 at
`~/.local/state/moatery-rig/vm/guest.qcow2` once (44-1.7 was used);
the rig builds its own qemu image from `vm.Containerfile`. The guest
probe (`vm_guest.py`) goes in through the NoCloud seed with the CA
bundle and the agent's environment, and reports on a virtio-serial port
the host reads as a file.

**Rows.** Premise (no `CAP_NET_ADMIN` in the container; the table is in
its netns; qemu holds `/dev/kvm`; the guest is a namespace inside the
container's; the guest's own nft tables hold none of ours; the neighbour
table is flushed before the guest's first packet). The guest's UDP sends
return while the container chain's `dropped` counter moves -- the guest's
egress IS the container's. host_rig's DNS rows, asked from inside the
guest. The silent-drop and quic rows. The request (200; the real key
arrived; the response names the provider's server; the guest's
environment holds the placeholder only; the broker's journal grew by one;
the record says `forward` under the credential). The broker's rows, plus
a guest connect to a map port nothing accepts (timeout, drop counter).
The unlisted row. The origin's two rows. The counters.

## vm_placement_rig.py — a VM in the netns and sidecar placements

vm_rig.py's qemu container and guest, moved into the two placements whose
listeners are in the workload's namespace: netns_rig's host side (the
broker a user unit, the listeners bound in the qemu container's namespace
by moat-netns-listen), or sidecar_rig's pod with the qemu container as
its workload, uid 1000 with every capability dropped.

```bash
python3 tests/manual/vm_placement_rig.py --placement netns
python3 tests/manual/vm_placement_rig.py --placement sidecar  # builds
python3 tests/manual/vm_placement_rig.py --placement netns --rules-after-boot
python3 tests/manual/vm_placement_rig.py --placement netns \
    --loopback-answer                                       # must go red
python3 tests/manual/vm_placement_rig.py --placement netns --no-build
```

It needs what vm_rig needs. The guest reads the address the responder
answers with from the seed (`/etc/moatery-rig/answer`) and dials whatever
it is given, so a wrong answer is a failed request and not a skipped one.
The sidecar's qemu runs as a subordinate uid, so the serial and probe
files are made first, writable by anyone, and its `/proc` is read through
`podman unshare`.

**Rows.** Premise (no `CAP_NET_ADMIN` in qemu's bounding set; the table is
in the namespace; qemu holds `/dev/kvm`; the guest is a namespace of its
own). DNS from the guest, answered with riglib.ANSWER. The guest's UDP
sends dropped and the one to 443 counted as quic. The request (200; the
real key arrived; the record says `forward` under the credential; the
guest holds the placeholder only). The unlisted row. A guest connect to
another port at the answered address times out. The counters.

## hut_rig.py — a moathut hut, through its command line

`docs/MOATHUT.md`: `moathut credential add`, `create`, `enter`, `cp`,
`log`, `allow`, `network-policy`, `request-filters`, `stop` and `rm`,
the hut's units run by the user's manager and quadlet, the namespace its
netns unit holds, the netns placement's rules and listeners in it, the
hut's broker and its request filter.
The tool is the checkout's `bin/moathut`, or with
`MOATERY_LIBEXEC=/usr/libexec/moatery` the installed one.

```bash
python3 tests/manual/hut_rig.py                     # every row green
python3 tests/manual/hut_rig.py --without-rules     # must go red
python3 tests/manual/hut_rig.py --without-held-netns  # must go red
python3 tests/manual/hut_rig.py --podman-seccomp    # must go red
python3 tests/manual/hut_rig.py --broker-not-ready  # must go red
python3 tests/manual/hut_rig.py --listeners-required  # must go red
python3 tests/manual/hut_rig.py --without-reload    # must go red
python3 tests/manual/hut_rig.py --without-reopen    # must go red
python3 tests/manual/hut_rig.py --without-autostart  # must go red
python3 tests/manual/hut_rig.py --uninspected-ruled  # must go red
python3 tests/manual/hut_rig.py --cp-unguarded      # must go red
python3 tests/manual/hut_rig.py --rm-unguarded      # must go red
python3 tests/manual/hut_rig.py --unfiltered        # must go red
python3 tests/manual/hut_rig.py --undrained         # must go red
python3 tests/manual/hut_rig.py --restarts 10       # more restarts of each
```

The fixture is riglib's, and eight drop-ins beside the units `create`
writes, removed before `rm`: the inspector and the broker trust the
stub's certificate, and under `--without-reload` the inspector's unit
has no `ExecReload=`, and under `--unfiltered` its interpreter finds no
request filter for any host, and under `--undrained` its refusals read no
body; the broker's interpreter sleeps 3 s before it runs,
so its start has a window, and under `--broker-not-ready` its unit is
Type=simple; the namespace's unit finds an nft that fails ahead of the
system's, for two rows, or one that loads nothing, under
`--without-rules`; the pod's unit keeps the pod at its stop, for one
row; under `--without-held-netns` the pod makes its own namespace, and
loads the rules into it at its start, and under `--uninspected-ruled`
the pod of a hut made `--network-policy none` loads them into its
namespace; under `--cp-unguarded` moathut runs a naive `cp` that
copies on the host side; under `--rm-unguarded`, `rm` and the enter
that races it run without `rm`'s lock, second stop and letting go;
and the workload's `Exec=` is a
script whose
first act at every start is a request to the provider, with a nonce in
its path, recorded in the hut's home, and under `--listeners-required`
its unit `Requires=` both listeners, as it did before the policy loop;
and under `--without-reopen`, for the record's row alone, the
rotation's `ExecStart=` is an `mv` of the record and signals nothing.
That request is the window: the row for each start is the stub's log and
the record naming its nonce.
The provider is brokered: the rig seals a key with `credential add`, the
hut holds a placeholder, and the stub answers 200 only to the sealed
key, which only the broker has, and 401 to anything else. Its
`/slow/N/` path, with the key, is a download of N 64 KiB chunks 0.1 s
apart, long enough for an `allow` to land in it.

**Rows.** `credential add` seals the key, and neither file holds it. The
files `create` lays out, and nothing started; the hut is made with
`--autostart`, and `ls` says so. The chain as the manager
loaded it: the workload wants the listeners and requires neither, the
broker is Type=notify and bound to nothing, the pod is bound to the
namespace's unit, which is Type=notify and bound to nothing of the
hut's, and the pod pulls in the record's rotation timer, which is
`PartOf=` it. A failing rules
load starts nothing: `enter` refuses, the workload's first act never
happened, and `stop` leaves nothing active. The first request, brokered,
at the first start, at every workload restart and pod restart, and
after `stop` and `enter`. Root in the hut holds no `CAP_NET_ADMIN` and
the user no capability; the rules are in the pod's namespace, which is
the one the netns unit holds; the pod has no cgroup. Root in a shell
`podman exec --privileged` opens is refused `ip link add` and `ip link
set lo down`, and the host's nft with those credentials is refused
`nft flush ruleset`, the rules staying; that shell does not warn; the
hut's pasta has the arguments podman gives a stock pod's. Each pod
restart keeps the held namespace. `enter`'s user, home, working directory and `--root`.
The hut's home is not the user's, and the directories between it and a
mount in it are the user's. A `:ro` mount. The host's hosts file is not
the hut's. riglib's DNS rows, the silent drop, quic, and TCP 22 dropped.
The brokered host and the unlisted one, as the user and as root by sudo.
The hut's placeholder, by exec and by `enter`, and never the key; the
broker's socket on the host and not in the hut, and no TCP socket. A
stopped broker: a request is refused 502, never reaches the provider,
and the record says `credential broker unreachable`; `enter` starts it
again. The premise that systemd will not start a broker stopped while
it starts, and `enter` starting it anyway. `credential add` with a new
key, which the stub now wants: the next request carries it, and the
broker restarted while the inspector and the workload did not. The
inspector's counters. The policy loop: `log --refused` counts the
unlisted host's 403s and names it among the responder's unlisted names;
`allow` lists it and reloads the listeners, restarting nothing, and the
inspector's status file names the new document; the host is then
dialled and not refused, and `log --refused` stops listing it; a
download through the inspector, begun before an `allow` and still
running when it returns, finishes whole, every byte in order; a
`network-policy` edit the loader refuses exits 1 and restarts nothing,
and at a terminal (a pty) asks, opens the editor again, and applies the
second document, reloading the listeners; one dropping the credential
stops the broker and removes its unit, and the provider is reached
unbrokered (the stub's 401), and one naming it again brings the broker
back and the provider is served; the inspector killed is started again,
and nothing else is; stopped, the workload runs on in its container, and
`enter` starts it again; `log` follows a request just made, and SIGINT,
which is Ctrl-C, ends it with status 0 and no traceback. The record's
rotation: its timer active with the pod and its run exited 0; the
record padded past 32 MiB, the manager's run of the rotation moves it
aside, and the next request's line is in a new record and not in the
moved one. A file outside
the home is gone after a restart. Autostart: the manager loaded the
workload as wanted by `default.target`, and with the hut stopped, its
start of `default.target`, which is what a login or a lingering boot
does, starts the hut with the rules, and the first request is
inspected; a hut made without `--autostart` it does not start. After
`podman pod restart` the pod is in the held namespace, with the rules,
and `enter` serves it; with a table deleted from the host, `ls` marks
the hut unprotected and `enter` refuses it, and `stop` then `enter`
serves it again; a container run by hand from the hut's image, prompt
and mark warns; a pod the hut left does not start while the namespace's
unit is stopped. A hut made `--network-policy none` has no policy,
bundle or listener, and `ls` marks it; entered, its namespace holds no
moatery table and its prompt says uninspected; a TCP connect from it to
a port on the host's address arrives, the listener reading what it
sent, and the same connect from the rig's hut times out, the listener
reading nothing more; `allow`, `log` and `network-policy` refuse it.
`cp`, copying in: a plain host `cp` into the hut's home follows a link
the hut left there and overwrites the host file it points to, while
`moathut cp` to the same link leaves that file alone, and the copy lands
in the hut labeled at the hut's level. Copying out: a directory arrives
whole, a link in it as a copy of the file it points to. A fake `tar` in
the hut sends a link and then a file written through it; that archive,
unpacked with tarfile's data filter alone, overwrites a host file next
to the destination, and `moathut cp` leaves that file alone and skips
the link. A link the hut leaves in the shared project steers a host
write into it elsewhere; `moathut cp` out into the project, and in from
it, is refused, and nothing lands or reaches the hut.
`credential rm` is refused while the hut names the credential. `rm` leaves no unit,
pod or container, nor the broker's socket, and keeps the home and the
record; `create`, with a policy naming no credential, finds the home
again and writes no broker; `rm --home` removes it; then `credential rm`
removes the credential. An `enter` made while `rm --home` stops the hut,
its workload deactivating, waits and finds no hut, and after it no unit
of the hut runs, no file of it is left, and its namespace is neither
held nor served by a pasta. A holder killed leaves the namespace held,
and `rm --home` lets it go.

The request filter: the rig writes the example's `sandboxed` wrapper
with its `FILTER=` naming a dispatch script beside it, in the rig's
directory, which no hut can write, and a document naming the wrapper
for the provider. The script answers by `MOAT_PATH`: `/rewrite/` with a
marker and the nonce, `/refuse/` with exit 77 and `rig-refusal`,
`/crash/` with SEGV, `/probe/` with its sandbox's findings as JSON, and
anything else with the body. The stub echoes each body's length,
SHA-256 and first 256 bytes. Rows: with no filters, a POST's body
reaches the provider whole and the stub logs it, which is the control
for the rows that it does not; `request-filters` with an `$EDITOR` makes
the hut filtered and restarts the inspector, whose status names the
document; `/rewrite`'s body arrives as the filter wrote it, with the key
the broker attached; `/refuse` is 403 and `/crash` 502, and the stub
never sees either; `/probe`, run by the real inspector unit through the
wrapper, finds nothing of the home but the path down to the filter, no
`/run/user`, no bus, a connect to the stub failing and `unshare -U`
refused, each of which the rig shows working from the host; the record
says `rewrote` and `refused`, and the journal names `refused by filter`
with `filter_reason=rig-refusal`, and `filter failed` with `exit=139`,
bwrap's 128 and the signal. Then `request-filters` swaps in the
example's `logged` wrapper and its `excerpt`, as they ship but for
`LOG=`, a directory beside them: a POST arrives unchanged, the log holds
one line of it with its head cut at 256 bytes and the id and ordinal of
the request's record, and the directory holds the log and its lock
alone; with the directory read-only the request is 502 and the stub
never sees it. Then the logged wrapper goes under `*`, and
`network-policy` splices `localhost`, the one name besides the
provider's that the host resolves to the stub: both load, and the
status gives the filter `spliced` `["localhost"]`; the provider's POST
reaches the filter and the stub; a POST whose SNI is `localhost`, sent
where the provider's goes, reaches the stub with no key (401), its
record's mode is `splice`, and the filter's log never holds it. Each
row also holds that the audit log gained no AVC in its window.

**2026-11-03, on the proving host (Fedora 44, enforcing), 163/164.**
bwrap runs under the inspector's own unit: `@system-service` holds
`unshare`, `clone3` and `pidfd_open`, and the listeners' `@mount` holds
`mount` and `pivot_root`. Every filter row is green apart from the
request-filters row's AVC check, for the listeners' `nnp_transition`
denial (below); the rows now accept that one denial and fail on any
other. Three rows were re-derived from what the host showed. bwrap
makes the directories down to the filter it binds, so `/home` exists
holding only that path.
bwrap brings up the sandbox's own `lo`, so the stub's port is refused,
not unreachable. Through the wrapper a SEGV shows as `exit=139`, not
`signal=SEGV`.

**2026-11-04, on the proving host (Fedora 44, enforcing), 169/169.**
With the request-filter loader refusing only a filter a `splice`
pattern covers: the three star rows green. The spliced POST's record
reads mode `splice` and decision `forward`, the stub answered it 401,
and the filter's log never held it; no AVC in their windows.

**The listeners' `nnp_transition` denial, accepted (2026-11-03).** Every
listener start logs `avc: denied { nnp_transition }` for `comm="python3"`
from `unconfined_t` to `container_runtime_t`. The listener units run
under `NoNewPrivileges=yes` (the listener hardening), and the listener
execs podman to find the pod. Executing podman normally moves it to
`container_runtime_t`; with no new privileges set, SELinux allows that
only where the policy grants `nnp_transition`, and Fedora's container
policy does not grant it from `unconfined_t`. For an automatic
transition the kernel then keeps the old domain, so podman runs as
`unconfined_t` and works; nothing fails. On the proving host it has
been logged at every hut listener start since 2026-10-24, unseen
because no hut_rig row checked the audit log until the filter rows.
It is not addressed: both domains are unconfined, so the transition is
no boundary and nothing is gained by it, and allowing it would mean
moatery shipping and installing an SELinux policy module, root on every
host, for a rule that would also cover every other `unconfined_t`
process under no new privileges. Removing `NoNewPrivileges=yes` would
give up the hardening for a log line. The filter rows match this
denial exactly (permission, comm and both contexts) and count it in
their detail; any other AVC still fails the row.

**The vsock probe's `module_request` denial, accepted (2026-11-07).**
The seccomp probe opens two vsock sockets. Where one reaches the kernel
and the vsock module is not loaded, the kernel asks to load it
(`kmod="net-pf-40"`), and SELinux refuses `module_request` from
`container_t` to `kernel_t`; the socket call fails and nothing else
does. Under podman's default the vsock with an upper bit set reaches
the kernel, and with no filter both do, so the stock container's rows
log one and two. The 3ac10c4 run on the proving host logged exactly
those three, unchecked because no seccomp row read the audit log. The
two stock rows accept this denial, exactly as the filter rows match
`nnp_transition`; the hut's own rows accept only `nnp_transition`, so
a vsock that gets past the hut's profile, where the module is not
loaded, fails them on the denial as well as on its errno. A host that
has the module loaded logs nothing, and the rows hold no AVC either
way.

**2026-11-07, on the proving host (Fedora 44, enforcing), 169/169.**
The stock rows accepted one and two `module_request` denials, the hut's
user's and privileged root's held none. Under `--podman-seccomp`,
167/169: those two rows red, each on its errnos and on one
`module_request` for `net-pf-40`.

## copilot_rig.py — Copilot CLI in a hut, against GitHub

`docs/MOATHUT-COPILOT.md`: the recipe's `enroll`, `policy` and
`install`, in a hut the guide's steps 1 to 3 made. Unlike the other
rigs it has no stub: the provider is GitHub's real API, through the
host's own Copilot login, and one row is a real inference request,
which Copilot counts as usage.

**Provisional: no run yet.** The rows have not been seen green or red;
the first run's results go in [FINDINGS.md](FINDINGS.md).

```bash
python3 tests/manual/copilot_rig.py copilot-hut            # every row green
python3 tests/manual/copilot_rig.py copilot-hut --restart  # a fresh start
python3 tests/manual/copilot_rig.py copilot-hut --plant    # must go red
python3 tests/manual/copilot_rig.py copilot-hut --probe-permitted  # red
```

The rig pipes itself into the hut, where it sends the requests and
reports what it saw; the rows are judged on the host, beside the hut's
record. The premise row is the hut's `COPILOT_GITHUB_TOKEN`: `gho_`
shaped, and not the host's token, compared by SHA-256. The brokered
account check, the model list and `get_me` through `/mcp/readonly` are
the controls for the refusal rows: the same backend answers the
placeholder, and refuses `POST /mcp`, `POST /agents/sessions` and
`GET /copilot_internal/v2/token` with a 403 and a new `drop` in the
record, with no credential. The last row scans the regular files of the
hut's home, without following links, for the host token's length and
fingerprint; only the fingerprint goes into the hut.

`--plant` writes a decoy `gho_` token in the hut's home and has the
scan look for it, so the last row must go red. `--probe-permitted`
sends the refusal probes to a route the policy permits, so their rows
must go red.
