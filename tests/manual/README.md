# Manual rigs

Checks that need a real host and cannot run under `just test`. Each is
invoked by hand, as an ordinary user, from a checkout on the proving host.
Nothing here is a unit gate; these are the gate the unit suites cannot be.
A run's result, and what each break flag showed, goes in the commit
message of the change it proved.

The host and netns rigs run the checkout's programs, or with
`MOATERY_LIBEXEC=/usr/libexec/moatery` the installed RPM's, with no
`PYTHONPATH`; the premise line names which.

**In a bootc VM.** `bootc-rig.Containerfile` layers wheel sudo without
a password, and `ip` and sudo where the base lacks them, over
`examples/bootc`'s image; the rigs use them for the container's rules.
It is for a test VM only.

```
sudo podman build -t localhost/moatery-bootc:rig \
    --build-arg IMAGE=localhost/moatery-bootc \
    -f tests/manual/bootc-rig.Containerfile tests/manual
```

Its disk is `examples/bootc/README.md`'s command with
`localhost/moatery-bootc:rig` as the last word. With the checkout
copied into the VM, set `MOATERY_LIBEXEC=/usr/libexec/moatery` and run
the host and netns rigs as above.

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
python3 tests/manual/host_rig.py --without-dns-redirect  # dns, filters red
python3 tests/manual/host_rig.py --without-neighbour-discovery  # neighbour red
python3 tests/manual/host_rig.py --broker-over-tcp  # the broker rows red
python3 tests/manual/host_rig.py --rules-after-start  # first red
python3 tests/manual/host_rig.py --image-hosts     # hosts red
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
and unlisted rows resolve through the responder too. Hosts: the
container is created with `--no-hosts`, so none of the names podman
writes into a hosts file it manages (`host.containers.internal`,
`host.docker.internal`, the hostname, the container's name) is in its
`/etc/hosts`, and getent's answer for each but the hostname, which
glibc's myhostname answers, is the loopback map, counted in
`unlisted_names`; `--image-hosts` creates it with `--hosts-file image`
instead, and both rows go red. A filtered UDP
send returns without error while the drop counter moves, and one to
443 moves the `quic` counter too. HTTP/2: curl offering h2 gets 200
over HTTP/1.1; HTTP/2's preface on the cleartext plane is recorded as
refused with 400 and noted once; an HTTPS query gets no records, a
responder line and a count under `https`. The request (200;
the real key arrived; the container's environment holds
the placeholder only; the broker's journal grew by one; the record says
`allowed` under the credential). A client with no CA variable, as one
under sudo, gets 200 through the system store the bundle is mounted
over, and the same request verified against another of the image's
bundles fails curl's 60. Encoded slashes: `/@types%2fnode` reaches the
provider as `/@types%2Fnode`, answered 200, and `/..%2Fadmin` is
answered 400 and never reaches the stub. With the neighbour table
flushed, the provider still answers. The broker's address is unreachable
from inside both ways it can be spelled, and its journal did not grow.
An unlisted host gets the inspector's own 403 and a record saying
`blocked` by `default` with no upstream. The origin gives the placeholder 401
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
python3 tests/manual/netns_rig.py --image-hosts          # hosts red
```

**Rows.** host_rig's premise, DNS, hosts, silent-drop, quic, request,
broker, unlisted, origin, counter and system-store rows, and four of its
own. The inspector is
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
python3 tests/manual/sidecar_rig.py --without-neighbour-discovery  # neighbour red
python3 tests/manual/sidecar_rig.py --shared-label   # label red
python3 tests/manual/sidecar_rig.py --image-hosts    # hosts red
python3 tests/manual/sidecar_rig.py --no-build       # reuse the last image
```

The image is built from the checkout on each run; the state volume and
the secret are removed at teardown, so the CA is the sidecar's and is
minted afresh each run. `--keep` leaves the pod, the volume and the
secret.

**Rows.** Labels: the sidecar runs at an SELinux level of its own,
not the workload's, with its policy, secret and CA key labelled at it,
and a container at the workload's level, as the inspector's uid, is
refused the CA key that one at the sidecar's reads. Premise (the
workload holds neither `CAP_NET_ADMIN` nor
`CAP_SETUID`; the table is in the pod's netns; `podman top` shows the
broker and the inspector as the two image users and the responder as the
inspector's, and the supervising pid 1 holds no capability). host_rig's
DNS rows, answered by the sidecar's responder with the pod's loopback;
the pod is created with `--no-hosts`, so the request and unlisted rows
resolve through it too, and host_rig's hosts rows hold for the
workload. The provider's name is in a hosts file mounted into the
sidecar alone, which its dials need. host_rig's silent-drop and quic
rows. The request (200; the real key arrived; the
workload's environment holds the placeholder only; the broker's log grew
by one; the record says `allowed` under the credential with `upstream`
naming the socket path), and host_rig's system-store rows, as the
workload's uid. With the neighbour table flushed, the sidecar still
serves the workload. The broker's path is ENOENT from the workload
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
python3 tests/manual/vm_rig.py --image-hosts    # hosts red
python3 tests/manual/vm_rig.py --no-build       # reuse the last image
python3 tests/manual/vm_rig.py --keep           # leave the container
python3 tests/manual/vm_rig.py --image PATH --guest-timeout 600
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
guest. host_rig's hosts rows, for the qemu container, the only reader of
the hosts file podman manages: the guest reads its own. The silent-drop and quic rows. The request (200; the real key
arrived; the response names the provider's server; the guest's
environment holds the placeholder only; the broker's journal grew by one;
the record says `allowed` under the credential). The broker's rows, plus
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
python3 tests/manual/vm_placement_rig.py --placement netns --image-hosts
python3 tests/manual/vm_placement_rig.py --placement netns --no-build
python3 tests/manual/vm_placement_rig.py --placement netns --keep
```

It needs what vm_rig needs, and takes its `--guest-timeout`. The guest
reads the address the responder answers with from the seed
(`/etc/moatery-rig/answer`) and dials whatever it is given, so a wrong
answer is a failed request and not a skipped one.
The sidecar's qemu runs as a subordinate uid, so the serial and probe
files are made first, writable by anyone, and its `/proc` is read through
`podman unshare`.

**Rows.** Premise (no `CAP_NET_ADMIN` in qemu's bounding set; the table is
in the namespace; qemu holds `/dev/kvm`; the guest is a namespace of its
own). DNS from the guest, answered with riglib.ANSWER. vm_rig's hosts
rows; `--image-hosts` turns them red in either placement. The guest's UDP
sends dropped and the one to 443 counted as quic. The request (200; the
real key arrived; the record says `allowed` under the credential; the
guest holds the placeholder only). The unlisted row. A guest connect to
another port at the answered address times out. The counters.

## hut_rig.py — a moathut hut, through its command line

`docs/MOATHUT.md`: `moathut credential add`, `create`, `enter`, `cp`,
`log`, `explain`, `allow`, `block`, `rules`, `network-policy`,
`request-filters`, `doctor`, `stop` and `rm`,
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
python3 tests/manual/hut_rig.py --draft-unchecked   # must go red
python3 tests/manual/hut_rig.py --unfiltered        # must go red
python3 tests/manual/hut_rig.py --undrained         # must go red
python3 tests/manual/hut_rig.py --keyed-everywhere  # must go red
python3 tests/manual/hut_rig.py --without-decoded-reading  # must go red
python3 tests/manual/hut_rig.py --odd-addresses-read  # must go red
python3 tests/manual/hut_rig.py --ipv6-hosts-read   # must go red
python3 tests/manual/hut_rig.py --internal-dialled  # must go red
python3 tests/manual/hut_rig.py --reload-keeps-relays  # must go red
python3 tests/manual/hut_rig.py --literals-drafted  # must go red
python3 tests/manual/hut_rig.py --unhardened        # must go red
python3 tests/manual/hut_rig.py --image-hosts       # must go red
python3 tests/manual/hut_rig.py --fields-collapsed  # must go red
python3 tests/manual/hut_rig.py --unoffered-101-relayed  # must go red
python3 tests/manual/hut_rig.py --cp-unreserved     # must go red
python3 tests/manual/hut_rig.py --keep              # leave the hut
python3 tests/manual/hut_rig.py --restarts 10       # more restarts of each
```

The fixture is riglib's, with drop-ins beside the units `create`
writes, removed before `rm`:

- the inspector and the broker trust the stub's certificate;
- the broker's interpreter sleeps 3 s before it runs, so its start has
  a window;
- the namespace's unit finds an nft that fails ahead of the system's,
  for two rows;
- the pod's unit keeps the pod at its stop, for one row;
- the workload's `Exec=` is a script whose first act at every start is
  a request to the provider, with a nonce in its path, recorded in the
  hut's home. That request is the window: the row for each start is the
  stub's log and the record naming its nonce.

The break flags change the fixture so:

- `--without-rules`: the namespace's nft loads nothing;
- `--without-held-netns`: the pod makes its own namespace, and loads the
  rules into it at its start;
- `--podman-seccomp`: the workload runs under podman's default profile;
- `--broker-not-ready`: the broker's unit is `Type=simple`;
- `--listeners-required`: the workload's unit `Requires=` both
  listeners, as it did before the policy loop;
- `--without-reload`: the inspector's unit has no `ExecReload=`;
- `--without-reopen`: for the record's row alone, the rotation's
  `ExecStart=` is an `mv` of the record and signals nothing;
- `--without-autostart`: the hut is made without `--autostart`;
- `--uninspected-ruled`: the pod of a hut made `--network-policy none`
  loads the rules into its namespace;
- `--cp-unguarded`: moathut runs a naive `cp` that copies on the host
  side;
- `--rm-unguarded`: `rm` and the `enter` that races it run without
  `rm`'s lock, second stop and letting go;
- `--draft-unchecked`: the `rules` an `allow` races puts its draft in
  place with no check that the hut is as the draft was made from;
- `--unhardened`: the listeners' and the broker's units are written
  with none of their hardening;
- `--image-hosts`: the inspected pod is given the image's hosts file,
  into which podman writes its own names, and its responder no static
  map;
- `--unfiltered`: the inspector's interpreter finds no request filter
  for any host;
- `--undrained`: the inspector's refusals read no body;
- `--keyed-everywhere`: the broker keys a request the inspector names
  keyless;
- `--without-decoded-reading`: the inspector decodes no escape in a
  path;
- `--odd-addresses-read`: the inspector reads an address spelt
  otherwise, in a Host or an SNI, as a name;
- `--ipv6-hosts-read`: the inspector reads an IPv6 literal in a Host
  as a name, and dials it;
- `--internal-dialled`: the inspector counts no address internal, and
  dials an unpinned one;
- `--reload-keeps-relays`: the inspector's reload asks nothing of a
  splice, a tunnel or a request already relaying;
- `--literals-drafted`: the `rules` of a PUT holding a `*` drafts it as
  a line of its own;
- `--fields-collapsed`: the broker sends a field sent more than once
  with its last value alone;
- `--unoffered-101-relayed`: the inspector reads every answer as one to
  a request that offered an upgrade, so a 101 to a plain GET is relayed
  and tunnelled;
- `--cp-unreserved`: `cp` takes what a hut sends whatever room the
  destination has left.

The provider is brokered: the rig seals a key with `credential add`, the
hut holds a placeholder, and the stub answers 200 only to the sealed
key, which only the broker has, and 401 to anything else. Its
`/slow/N/` path, with the key, is a download of N 64 KiB chunks 0.1 s
apart, long enough for an `allow` to land in it. Its `/upgrade/` path,
offered an Upgrade, is answered 101, and it logs and echoes each line
sent after it.

**Rows**, in the order the rig runs them:

- **credential, create.** `credential add` seals the key, and neither
  file holds it; `credential ls` lists it, named by no hut. `--dry-run`
  writes nothing and prints each file; `create` lays out every file
  MOATHUT.md lists, and nothing starts; the hut is made with
  `--autostart`, and `ls` says so.
- **chain.** As the manager loaded it: the workload wants the listeners
  and requires neither, and each listener is `BindsTo=` the pod's unit;
  the broker is `Type=notify` and bound to nothing, and the inspector
  pulls it in and is `After=` it; the pod is bound to the namespace's
  unit, which is `Type=notify` and bound to nothing of the hut's, and
  pulls in the record's rotation timer, which is `PartOf=` it.
- **hardening.** The listeners and the broker run with no new
  privileges, under their system-call filters; the broker writes no
  core.
- **fail.** A failing rules load starts nothing: `enter` refuses, the
  workload's first act never happened, and `stop` leaves nothing
  active.
- **first start, restarts.** The first request, brokered, at the first
  start, at every workload restart and pod restart, and after `stop`
  and `enter`.
- **held.** Root in the hut holds no `CAP_NET_ADMIN` and the user no
  capability; the rules are in the pod's namespace, which is the one
  the netns unit holds; the pod has no cgroup. Root in a shell `podman
  exec --privileged` opens is refused `ip link add` and `ip link set lo
  down`, and the host's nft with those credentials is refused `nft
  flush ruleset`, the rules staying; root with every capability in the
  hut's user namespace is refused the same; the hut's pasta has the
  arguments podman gives a stock pod's. Each pod restart keeps the held
  namespace.
- **seccomp.** The hut's user, and root in a privileged exec, are
  refused by the profile a namespace, a mount, ptrace, the keyring, a
  vsock however its family is written, the uncommon socket families and
  protocols, netlink's generic and sock_diag, and a line discipline's
  ioctl, while a thread, an inet and a netlink route socket and an
  ordinary ioctl reach the kernel; under podman's default, and with no
  filter, the same calls reach it.
- **label.** The workload runs at the hut's level, and its home, bundle,
  prompt and mark are labelled at it; its `/dev/shm`, the pod's, is
  writable; a container at podman's own level is refused the hut's
  home.
- **enter, home, mount, hosts.** `enter` runs as the user in the hut's
  home, or in the same directory inside when run from a mount, and
  with `--root` as uid 0 in `/root`; bash's prompt starts with the
  hut's name; the hut's clock reads in the host's zone. A file in the
  user's own home is not in the hut, a file the hut writes is in its
  home on the host, and the directories between the home and a mount in
  it are the user's. A `:ro` mount is at its DST, read-only. The host's
  hosts file is not the hut's, and neither are podman's own names:
  `host.containers.internal`, `host.docker.internal` and the hut's
  name are not in its hosts file. getaddrinfo of the hut's own name, as
  a program in the hut asks it, is answered by the image's myhostname
  with addresses the hut can bind, the responder not asked; asked of
  the responder directly, as an image without myhostname would, it is
  127.0.0.1 from the static map (`queries.static` grows). `host.containers.internal` gets the
  inspector's address and is counted in `unlisted_names`.
- **network.** riglib's DNS rows, the silent drop, quic, and TCP 22
  dropped. The brokered host and the unlisted one, as the user and as
  root by sudo, and a refused request with a body read before the 403.
  The hut's placeholder, by exec and by `enter`, and never the key; the
  broker's socket on the host and not in the hut, and no TCP socket.
- **broker.** Stopped, a request is refused 502, never reaches the
  provider, and the record says `credential broker unreachable`;
  `enter` starts it again. The premise that systemd will not start a
  broker stopped while it starts, and `enter` starting it anyway.
  `credential add` with a new key, which the stub now wants: the next
  request carries it, and the broker restarted while the inspector and
  the workload did not. The inspector's counters.
- **keyed.** `allow` with no `--credential` writes a keyless rule on the
  brokered provider and says so. The control: a path the keyed rules
  decide reaches the stub with the sealed key. A keyless path on the
  same host reaches it through the broker with no `Authorization`, the
  placeholder the guest sent stripped, and so does one the guest sends
  its own `Moat-Credential` on; `network-policy` puts the rig's policy
  back.
- **explain.** It says the provider refuses a PUT and permits a GET,
  and that the unlisted host is not admitted, and the inspector does
  the same; with the policy changed on disk and not reloaded, it says
  the inspector holds another, and once restored, nothing of it.
  `--json` decides the PUT and the GET as the inspector does, and with
  the policy changed on disk its `inspector_differs` names the policy.
- **loop.** `log --refused` counts the unlisted host's 403s and names it
  among the responder's unlisted names; `allow` lists it and reloads
  the listeners, restarting nothing, and the inspector's status file
  names the new document; the host is then dialled and not refused,
  and `log --refused` stops listing it. A download through the
  inspector, begun before an `allow` and still running when it returns,
  finishes whole, every byte in order. A `network-policy` edit the
  loader refuses exits 1 and restarts nothing, and at a terminal (a
  pty) asks, opens the editor again, and applies the second document,
  reloading the listeners; one dropping the credential stops the
  broker and removes its unit, and the provider is reached unbrokered
  (the stub's 401), and one naming it again brings the broker back. The
  inspector killed is started again, and nothing else is; stopped, the
  workload runs on, and `enter` starts it again. `log` follows a
  request just made, and SIGINT ends it with status 0 and no traceback.
- **rules.** At a terminal, a refused PUT is a block line in the draft;
  made an allow, it is replayed over the record, written on yes with
  the listeners reloaded, and the PUT then reaches the stub. An `allow`
  made while `rules` asks returns, and the yes then writes nothing and
  says the policy changed: the `allow`'s rule stands, and the PUT the
  draft named is still refused.
- **literal.** A PUT whose path holds a `*`, under a block of its own:
  `log --refused` marks it `literal`; `rules` drafts it as a comment
  marked `literal`, so the editor that makes its block line an allow
  changes nothing and `rules` says the policy is unchanged, and a PUT
  beside it is still refused.
- **escape.** Under a GET block of `/escaped/a:b/*`, the `:` sent as
  `%3A` or `%3a` is refused as readings decided differently and never
  reaches the stub, while an escape beside it is served; `block` refuses
  a rule path holding the escape and gives it decoded.
- **address.** Under a policy allowing every host but a prefix of
  127.0.0.2, with the rig listening on 127.0.0.2:80: a request naming it
  outside the block is refused 502 as an internal destination, with no
  upstream, and the listener never reads it; `allow --internal` lists
  127.0.0.2 in `internal_expected` and says the inspector pinned it
  there, and the same request is dialled there, the control; one under the block is refused by its rule; the address
  spelt `127.2`, `2130706434`, `0x7f.0.0.2` or `0177.0.0.2` is refused
  400 as a Host and at the ClientHello as an SNI, recorded with no
  upstream, and the listener reads none of them. As the IPv6 literal `[::ffff:127.0.0.2]` in a
  Host, which no rule can name, it is refused 400 the same.
  `block` refuses the host `127.2`.
- **reload.** Under a policy splicing `localhost` and allowing the
  provider unbrokered, as a tunnel needs: a splice and a tunnel past a
  101, each held across a reload that still allows it, carry on; held
  across one that does not, each is closed, its next request or line
  never reaching the stub, and recorded `closed at a reload`, which `log
  --refused` leaves out. Under the rig's policy again, a download
  through the inspector begun before a block of its path is cut short,
  its record `closed at a reload`; the loop's download, across an
  allow, is its control. The inspector is the same throughout.
- **doctor.** A healthy hut exits 0, its policy and CA rows ok, and
  serves a request. With the policy changed on disk and not reloaded
  it exits 1, the policy row naming the reload, while the inspector
  still refuses the PUT; reloaded as it says, the PUT is served. With
  the inspector's unit stopped and the hut up it exits 1 naming the
  unit, and the workload's HTTPS fails; started again, it exits 0 and
  a request is served.
- **record.** The rotation's timer is active with the pod and its run
  exited 0; the record padded past 32 MiB is moved aside by the
  manager's run of the rotation, and the next request's line is in a
  new record and not in the moved one.
- **persist.** A file outside the home is gone after a restart.
- **autostart.** The manager loaded the workload as wanted by
  `default.target`, and with the hut stopped, its start of
  `default.target`, which is what a login or a lingering boot does,
  starts the hut with the rules, and the first request is inspected; a
  hut made without `--autostart` it does not start.
- **outside systemd, warn.** After `podman pod restart` the pod is in
  the held namespace, with the rules, and `enter` serves it; with a
  table deleted from the host, `ls` marks the hut unprotected and
  `enter` refuses it, and `stop` then `enter` serves it again; a
  container run by hand from the hut's image, prompt and mark warns; a
  pod the hut left does not start while the namespace's unit is
  stopped. No shell `enter` opens warns, nor one `podman exec
  --privileged` opens.
- **uninspected.** A hut made `--network-policy none` has no policy,
  bundle or listener, and `ls` marks it; entered, its namespace holds
  no moatery table and its prompt says uninspected; a TCP connect from
  it to a port on the host's address arrives, the listener reading what
  it sent, and the same connect from the rig's hut times out, the
  listener reading nothing more; `allow`, `log` and `network-policy`
  refuse it.
- **like.** `create --like` gives the new hut the first's policy, as
  edited, its image, mounts and seccomp profile, and neither its
  autostart, its home nor its level; entered, it reads the `:ro` mount
  at its DST and sees what the first writes in their shared mount;
  under `debug`, ptrace reaches the kernel and a namespace is still
  refused; `rm --home` leaves nothing of it.
- **cp.** Copying in: a plain host `cp` into the hut's home follows a
  link the hut left there and overwrites the host file it points to,
  while `moathut cp` to the same link leaves that file alone, and the
  copy lands in the hut labelled at the hut's level. Copying out: a
  directory arrives whole, a link in it as a copy of the file it points
  to. A fake `tar` in the hut sends a link and then a file written
  through it; that archive, unpacked with tarfile's data filter alone,
  overwrites a host file next to the destination, and `moathut cp`
  leaves that file alone and skips the link. A link the hut leaves in
  the shared project steers a host write into it elsewhere; `moathut
  cp` out into the project, and in from it, is refused, and nothing
  lands or reaches the hut.
- **rm.** `credential rm` is refused while the hut names the
  credential. `rm` leaves no unit, pod or container, nor the broker's
  socket, and keeps the home and the record; `create`, with a policy
  naming no credential, finds the home again and writes no broker; `rm
  --home` removes it; then `credential rm` removes the credential. An
  `enter` made while `rm --home` stops the hut waits and finds no hut,
  and after it no unit of the hut runs, no file of it is left, and its
  namespace is neither held nor served by a pasta. A holder killed
  leaves the namespace held, and `rm --home` lets it go.

**The request filter.** The rig writes the example's `sandboxed`
wrapper with its `FILTER=` naming a dispatch script beside it, in the
rig's directory, which no hut can write, and a document naming the
wrapper for the provider. The script answers by `MOAT_PATH`:
`/rewrite/` with a marker and the nonce, `/refuse/` with exit 77 and
`rig-refusal`, `/crash/` with SEGV, `/probe/` with its sandbox's
findings as JSON, and anything else with the body. The stub echoes each
body's length, SHA-256 and first 256 bytes. Rows:

- with no filters, a POST's body reaches the provider whole and the
  stub logs it, which is the control for the rows that it does not;
- `request-filters` with an `$EDITOR` makes the hut filtered and
  restarts the inspector, whose status names the document;
- `/rewrite`'s body arrives as the filter wrote it, with the key the
  broker attached; `/refuse` is 403 and `/crash` 502, and the stub
  never sees either;
- `/probe`, run by the real inspector unit through the wrapper, finds
  nothing of the home but the path down to the filter, no `/run/user`,
  no bus, a connect to the stub failing and `unshare -U` refused, each
  of which the rig shows working from the host;
- the record says `rewrote` and `refused`, and the journal names
  `refused by filter` with `filter_reason=rig-refusal`, and `filter
  failed` with `exit=139`, bwrap's 128 and the signal;
- `request-filters` swaps in the example's `logged` wrapper and its
  `excerpt`, as they ship but for `LOG=`, a directory beside them: a
  POST arrives unchanged, the log holds one line of it with its head
  cut at 256 bytes and the id and ordinal of the request's record, and
  the directory holds the log and its lock alone; with the directory
  read-only the request is 502 and the stub never sees it;
- the logged wrapper goes under `*`, and `network-policy` splices
  `localhost`, the one name besides the provider's that the host
  resolves to the stub: both load, and the status gives the filter
  `spliced` `["localhost"]`; the provider's POST reaches the filter and
  the stub; a POST whose SNI is `localhost`, sent where the provider's
  goes, reaches the stub with no key (401), its record's mode is
  `splice`, and the filter's log never holds it.

**The AVC checks.** The filter and seccomp rows each hold that
the audit log gained no AVC in their window, with two exceptions,
matched exactly (permission, comm and both contexts) and counted in the
row's detail:

- `nnp_transition` from `unconfined_t` to `container_runtime_t`, logged
  at every listener start: the listener units run under
  `NoNewPrivileges=yes` and exec podman to find the pod, and the
  transition is refused while podman runs on, unconfined;
- `module_request` for `net-pf-40`, the vsock module, from `container_t`
  to `kernel_t`, which only the stock-container seccomp rows accept:
  under podman's default, and with no filter, a vsock reaches the
  kernel, which asks to load the module. The hut's own rows accept only
  the first, so a vsock past the hut's profile fails them on the denial
  as well as on its errno.

Neither is fixed. Both domains in the first are unconfined, so the
transition is no boundary; allowing it would need moatery to ship an
SELinux policy module, and dropping `NoNewPrivileges=` would give up the
hardening for a log line. The second fails only the probe's socket, and
a host with the vsock module loaded logs nothing.

The AVC checks read `/var/log/audit/audit.log` alone, so a denial logged
before the log rotates, inside a run, is not seen.

## copilot_rig.py — Copilot CLI in a hut, against GitHub

`docs/MOATHUT-COPILOT.md`: the recipe's `enroll`, `policy` and
`install`, in a hut the guide's steps 1 to 3 made. Unlike the other
rigs it has no stub: the provider is GitHub's real API, through the
host's own Copilot login, and one row is a real inference request,
which Copilot counts as usage.

```bash
python3 tests/manual/copilot_rig.py copilot-hut            # every row green
python3 tests/manual/copilot_rig.py copilot-hut --restart  # a fresh start
python3 tests/manual/copilot_rig.py copilot-hut --plant    # must go red
python3 tests/manual/copilot_rig.py copilot-hut --probe-permitted  # red
python3 tests/manual/copilot_rig.py copilot-hut --moathut PATH  # another moathut
```

The rig pipes itself into the hut, where it sends the requests and
reports what it saw; the rows are judged on the host, beside the hut's
record. The premise row is the hut's `COPILOT_GITHUB_TOKEN`: `gho_`
shaped, and not the host's token, compared by SHA-256. The brokered
account check, the model list and `get_me` through `/mcp/readonly` are
the controls for the refusal rows: the same backend answers the
placeholder, and refuses `POST /mcp`, `POST /agents/sessions` and
`GET /copilot_internal/v2/token` with a 403 and a new `blocked` in the
record, with no credential. The last row scans the regular files of the
hut's home, without following links, for the host token's length and
fingerprint; only the fingerprint goes into the hut.

`--plant` writes a decoy `gho_` token in the hut's home and has the
scan look for it, so the last row must go red. `--probe-permitted`
sends the refusal probes to a route the policy permits, so their rows
must go red.

## ssh_rig.py — an ssh client into a hut through moathut ssh

`docs/MOATHUT.md`, **ssh** and **ssh-config**. A client with a new key
connects through the entry `ssh-config` prints. The rig puts a
`moathut` wrapper first on the client's PATH. The hut's image is the
toolbox image plus openssh-server, built for the run. The refusals are
a hut made `--no-ssh` and a hut on `fedora:45`, which has no sshd. The
policy allows `example.com` only; the forward rows try it and
`example.net` over the host's network.

```bash
python3 tests/manual/ssh_rig.py                       # every row green
python3 tests/manual/ssh_rig.py --any-key-unset       # session red
python3 tests/manual/ssh_rig.py --tcp-forwarding      # outward's -R red
python3 tests/manual/ssh_rig.py --no-ssh-unchecked    # refused red
python3 tests/manual/ssh_rig.py --sh-passwd           # login, terminal red
```

Every moathut the rig runs is the wrapper, and each break flag patches
moathut through a sitecustomize the wrapper puts on `PYTHONPATH`.

- The terminal row starts the user's login shell as `SHELL -i`, as an
  IDE starts its terminal, and reads `$0` and the prompt.
- Each outward row has a control: the same client, with no forward,
  connects.
- The forward rows' control is the allowed host answering through the
  same `-L`. The blocked host's 403 comes from the inspector, and its
  record says so.
