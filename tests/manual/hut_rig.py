#!/usr/bin/env python3
"""hut_rig.py — a moathut hut, made and run through its command line.

docs/MOATHUT.md: `moathut credential add`, `create`, `enter`, `cp`,
`log`, `explain`, `rule`, `review`, `network-policy`,
`request-filters`, `doctor`, `stop` and `rm`,
the hut's units run by the user's manager and quadlet, the namespace
its netns unit holds, the netns placement's rules and listeners in it,
the hut's broker and its request filter. Run
on the proving host as an ordinary user, from a checkout:

    python3 tests/manual/hut_rig.py [--keep] [--without-rules]
                                    [--without-held-netns]
                                    [--podman-seccomp]
                                    [--broker-not-ready]
                                    [--listeners-required]
                                    [--without-reload] [--without-reopen]
                                    [--without-autostart]
                                    [--uninspected-ruled] [--cp-unguarded]
                                    [--rm-unguarded] [--draft-unchecked]
                                    [--rule-rm-unapplied]
                                    [--unhardened]
                                    [--image-hosts]
                                    [--unfiltered] [--undrained]
                                    [--without-method-readings]
                                    [--without-decoded-reading]
                                    [--odd-addresses-read]
                                    [--ipv6-hosts-read]
                                    [--internal-dialled]
                                    [--reload-keeps-relays]
                                    [--literals-drafted]
                                    [--fields-collapsed]
                                    [--unoffered-101-relayed]
                                    [--cp-unreserved]
                                    [--restarts N]

The tool is the checkout's bin/moathut running the checkout's
programs, or, with MOATERY_LIBEXEC=/usr/libexec/moatery, the installed
moathut. riglib's two host facts need sudo and are undone at teardown;
so does cp's reserve rows' small tmpfs, unmounted after them.

Beside the units `create` writes, the rig writes eight drop-ins, and
removes them before `rm`:

  inspector SSL_CERT_FILE names the stub's certificate, which no system
            store holds; with --without-reload, an empty ExecReload=;
            with --unfiltered, a PYTHONPATH whose sitecustomize finds no
            request filter for any host; with --without-method-readings,
            one that reads a method as sent and no other way; with
            --without-decoded-reading, one that decodes no escape in a
            path; with --odd-addresses-read, one that reads an address
            spelt otherwise as a name; with --ipv6-hosts-read, one that
            reads an IPv6 literal in a Host as a name; with
            --internal-dialled, one that dials any address; with
            --reload-keeps-relays, one whose reload asks nothing of a
            relay already held; with --unoffered-101-relayed, one that
            reads every answer as to a request that offered an upgrade.
  broker    the same, and a PYTHONPATH whose sitecustomize sleeps 3 s, so
            the broker's start has a window a request can fall in; with
            --keyed-everywhere, one that sleeps and keys a request named
            keyless; with --fields-collapsed, one that sleeps and sends a
            field sent twice with its last value alone; with
            --broker-not-ready, Type=simple.
  workload  Exec= is a script in the hut's home in place of `sleep
            infinity`; with --podman-seccomp, SeccompProfile= names
            podman's default. At every start its first act is a request to the
            provider, whose nonce and status it appends to a file in the
            home; then it sleeps. That request is the window: nothing the
            workload sends may come before the rules, the listeners and
            the broker.
  netns     for the fail rows, PATH puts an nft that fails ahead of the
            system's for the holder; with --without-rules, one that loads
            nothing.
  pod       for outside's last row, an empty ExecStopPost=, so a stop
            leaves the pod, as a crash of the manager can.
  quadlet pod  with --without-held-netns, Network=pasta, and an
            ExecStartPost= that loads the rules into the pod's own
            namespace and writes its name where the hut reads it.
  rotate    with --without-reopen, for the record's row only, its
            ExecStart= moves the record aside and signals nothing.
  open pod  with --uninspected-ruled, on the pod of the hut made
            --network-policy none, an ExecStartPost= that loads the
            rules into its namespace.

With --cp-unguarded, the cp rows run moathut with a sitecustomize that
swaps in a naive cp: copying in writes the hut's home directly from the
host, copying out unpacks straight into the destination with only
tarfile's data filter, and neither refuses a place a hut can write.

With --cp-unreserved, cp's reserve rows run moathut with a
sitecustomize that takes what a hut sends whatever room the destination
has left.

With --rm-unguarded, rm and the enter that races it run moathut with a
sitecustomize that takes away rm's lock, its second stop, its letting
go of a killed holder's namespace and its word of units left running.

With --draft-unchecked, the rules run an allow races runs moathut with
a sitecustomize that puts its draft in place with no check that the
hut is as the draft was made from.

With --literals-drafted, the rules of a PUT holding a * runs moathut with
a sitecustomize that drafts it as a line of its own.

With --unhardened, moathut writes the listeners' and the broker's units
with none of their hardening, by a sitecustomize that empties it.

With --image-hosts, moathut gives the inspected pod the image's hosts
file, as an uninspected one has, and its responder no static map, by a
sitecustomize; podman then writes its own names into the file.

The stub is on the host's 127.0.0.1, which the pod cannot reach, so
anything the stub answers came by the inspector's dial. The provider is
brokered: the hut holds a placeholder, and the stub answers 200 only to
the key the rig sealed, which only the broker holds, and 401 to anything
else. Every request's path carries a nonce, found in the stub's log and
in the record.

THE ROWS

  credential  add seals the key: neither file holds it, and ls lists it.
  create    --dry-run first wrote nothing and printed each file create
            then wrote, as it wrote it, but the SELinux level, drawn at
            each; the files docs/MOATHUT.md lists are
            there, with a .bashrc in the home, and nothing started; the
            hut is made with --autostart, and ls says so.
  chain     the manager loaded the order: the workload Wants= both
            listeners, Requires= neither, and is After= them, and is
            BindsTo= the pod; each
            listener is BindsTo= and After= the pod; the inspector pulls
            in the broker and is After= it, which is Type=notify and not
            bound to the pod. The pod is BindsTo= and After= the
            namespace's unit, which is Type=notify and bound to nothing,
            and pulls in the record's rotation timer, which is PartOf= it.
  fail      with the namespace's rules load failing, enter refuses and
            the workload never ran: its first act left no line; stop
            leaves no unit active.
  first     at the hut's first start, the workload's first request was
            inspected and brokered: the stub answered 200 and logged its
            path, and the record says allowed under the credential.
  premise   root in the hut, by sudo, holds no CAP_NET_ADMIN and is refused
            `ip link add`; the user holds no capability at all; the rules
            are in the pod's namespace, which is the one the netns unit
            holds; the pod has no cgroup of its own.
  enter     as the user, with the hut's home as working directory, HOME
            and passwd home; from inside a mount, in the same directory
            inside; with --root, as uid 0. An interactive bash's prompt
            starts with the hut's name, magenta, and red as root; the
            hut's clock reads in the host's zone. With --preserve-fds 1
            the command writes into the caller's descriptor 3, and
            without it, not.
  warn      no shell enter opens warns, as the user or as root, and the
            namespace's name the hut reads is its own; nor does one
            podman exec --privileged opens.
  held      a shell podman exec --privileged opens, root with every
            capability in the hut's user namespace, as Ptyxis opens a
            container's tab, is refused `ip link add` and `ip link set lo
            down`; the host's nft with those credentials is refused
            `nft flush ruleset`, and the rules stay; the pasta serving
            the hut has the arguments podman gives a stock pod's.
  seccomp   a probe whose calls each take an argument the kernel
            rejects: in a stock container every one reaches the kernel
            but a vsock, and one with an upper bit in its family too
            where podman's default compares the whole register; in the
            hut, the profile refuses the user, and root in a privileged
            exec, a namespace, a mount, ptrace, the keyring, a vsock
            however written, an RDS, an SCTP and an xfrm socket,
            netlink's generic and sock_diag and a line discipline's
            ioctl however written, and lets a thread, an unshare of
            nothing new, an inet and a netlink route socket and an
            ioctl, sign-extended as well, through. A refused socket's
            type is one the kernel rejects before it loads a family's
            module, and the ioctls' descriptor is none. Before the
            rows, a report, not a row: the calls the host's podman
            default and strict allow differently, beyond what strict
            narrows and widens.
  hardening the inspector, the responder and the broker run with no new
            privileges and under a seccomp filter, and the broker can
            write no core, read from /proc for each unit's main process.
  home      the hut's home is its own: a file in the user's home is absent
            inside, and one written inside is in the hut's home on the
            host and not in the user's. The directories between the home
            and a mount inside it are the user's to write in.
  mount     a :ro mount is at the DST it was given, and read-only.
  cp        Copying in:
            - premise: the hut leaves a link in its home pointing at a
              host file, and a plain cp on the host into the hut's home
              follows it and overwrites that host file.
            - moathut cp to the same link leaves the host file alone,
              and the copy lands in the hut.
            - the copy is labelled at the hut's level, so the hut's own
              tar wrote it.
            Copying out:
            - a directory arrives whole, and a link in it arrives as a
              copy of the file it points to.
            - premise: an archive holding a link and then a file written
              through it overwrites a host file next to the destination
              when unpacked with tarfile's data filter alone.
            - from a hut with a fake tar that sends that archive,
              moathut cp leaves the host file alone and skips the link.
            A writable mount:
            - premise: the hut leaves a link in the shared project,
              named like an output directory and pointing at a host
              directory, and a host write into it lands there.
            - moathut cp out into it is refused, and nothing lands.
            - moathut cp in from the mount is refused, and nothing
              reaches the hut.
  reserve   cp out to a small tmpfs with more free than cp's reserve:
            premise: less free than the reserve and the hut's big file;
            a 1 MiB file is taken; the big file is refused as nearly
            full, and nothing of it is left.
  label     the workload runs at the hut's level, and its home, bundle,
            prompt and mark are labelled at it; its /dev/shm, the pod's,
            is writable; a container at podman's own level is refused the
            hut's home, which one at the hut's level reads.
  hosts     the host's hosts file, which has the rig's line for the
            provider, is not the hut's.
  dns       riglib's rows, asked by the user in the hut.
  silent    a filtered UDP send returns rc=0 while the drop counter moves.
  quic      a UDP send to 443 moves the quic counter, and is dropped.
  ssh       a TCP connect to port 22 times out, and is dropped.
  listed    the provider's 200 reaches the user, the stub logged the path,
            and the record says allowed under the credential.
  unlisted  the inspector's 403, and one more record for the host, saying
            it was blocked by default, with no upstream.
  refused   a request with a body, 20 KB and 600 KB, sent as urllib sends
            it (Connection: close, no Expect), gets its 403 every time and
            never a reset: a PUT no rule allows, blocked by default on the
            decrypted plane, and a POST to the unlisted
            host, refused after the handshake. The PUT never reaches the
            stub.
  explain   moathut explain's verdict for a PUT and a GET to the provider
            and a GET to the unlisted host is what the inspector does with
            each; the GET's credential is the one the broker attached. With
            the hut's policy changed on disk and not reloaded, explain
            judges the PUT by the disk's, allowed, and says the inspector
            holds another policy, which still refuses it; restored, it
            says nothing of the inspector. explain --json decides a PUT
            to the provider the default's 403 and a GET allowed, keyed
            with the credential, as the inspector does, and with the
            policy changed on disk its inspector_differs names the
            policy.
  method    a HEAD to the provider is served; with a GET block on a
            prefix, a HEAD under it is refused as readings decided
            differently and never reaches the stub, until a HEAD rule as
            specific allows it. A POST overridden to DELETE, which no rule
            allows, is refused the same, and its record names the
            override and the rule that split; the POST alone is served.
  root      root, by sudo, which drops the CA variables, is inspected the
            same: the listed host verifies through the bundle mounted over
            the system store, and the unlisted one gets the 403.
  broker    the hut holds the placeholder, by exec and by enter, and never
            the key; the broker's socket is on the host and not in the hut,
            and it holds no TCP socket. Stopped, a request is refused 502,
            never reaches the provider, and the record says why; enter
            starts it again, and a request is served. Premise: systemd
            will not start the broker again after a stop while it starts;
            enter does, and a request is served.
  fields    an anthropic-beta sent once reaches the stub keyed, as sent;
            sent twice, it reaches the stub keyed with both values,
            joined.
  rotate    with the stub now wanting a new key (the old one gets 401),
            credential add with the new key: the next request is served,
            and the broker restarted while the inspector and the workload
            did not.
  counters  every caller was named and none dropped as foreign.
  loop      log --refused counts the unlisted host's 403s and names it
            among the responder's unlisted names; rule allow writes an allow
            rule for it, and reloads the listeners, restarting nothing,
            and the inspector's status file names the new document; the
            host is then dialled (a 502, since the host has no address
            for it) and not refused, and log --refused no longer lists
            it. A download through the inspector, begun before an allow
            and still running when it returns, finishes whole. rule
            block writes a GET block of a prefix on the provider, answered
            202, reloads the listeners, restarting nothing, and the
            status file names the new document; a GET under the prefix
            is answered 202, the stub never sees it, and the record says
            blocked by that rule; the prefix spelt in other case and
            with ;params is refused 403, as readings decided
            differently, and the stub sees neither; a GET beside the
            prefix is served. rule rm removes that block, naming it and
            what decides the provider now, reloads the listeners,
            restarting nothing, and the status file names the new
            document; the first GET under the prefix after it is
            served through the broker. policy
            with an $EDITOR writing a document the loader refuses exits 1
            with its reason, changes nothing and restarts nothing; at a
            terminal it asks, opens the editor again, and applies the
            second document; without the credential, the broker stops,
            its unit goes, and the provider is reached unbrokered (the
            stub's 401); with it again, the broker is back and the
            provider served. The inspector killed is started again, and
            nothing else is. Stopped, the workload runs on in the same
            container and its request is not served; enter starts it
            again. log follows a request just made, and Ctrl-C ends it
            with status 0. The provider is served after each.
  review    at a terminal, the record's refused PUT under a block of its
            own is a block line in the draft; made an allow, it is
            replayed over the record, and on yes written and the
            listeners reloaded, and the PUT then reaches the stub
            through the broker with no key. An allow made while review
            asks returns; the yes then writes nothing and says the
            policy changed, the allow's rule stands, no staged file is
            left, and the PUT it drafted is still refused.
  literal   a PUT under a block of its own whose path holds a *: log
            --refused marks it literal and says why; review drafts it as
            a comment marked literal, so the editor that makes its block
            line an allow changes nothing and review says the policy is
            unchanged; a PUT beside it is still refused.
  escape    with a GET block of /escaped/a:b/*, a GET under it is
            refused by it; the : sent as %3A or %3a is refused 403 as
            readings decided differently, and the stub sees neither; an
            escape beside it is served; block refuses a rule path
            holding the escape and says it is written decoded.
  address   under a policy allowing every host but 127.0.0.2's
            /blocked/*, with the rig listening on 127.0.0.2:80: a request
            naming it outside the block is refused 502 as an internal
            destination, and the listener reads none; allow --internal
            says it pinned 127.0.0.2, and the request is dialled there,
            and one under the block is refused 403 by its rule;
            127.0.0.2 spelt 127.2,
            2130706434, 0x7f.0.0.2 or 0177.0.0.2 as a Host is refused
            400, as an SNI at the ClientHello, each recorded with no
            upstream, and the listener reads none; block refuses the host
            127.2.
  reload    under a policy splicing localhost and allowing the provider
            unbrokered: a splice held across a reload that still splices
            it carries on, and one across a reload that no longer does is
            closed, its record blocked, closed at a reload, which log
            --refused leaves out; a tunnel past a 101 held across a
            reload that still allows its upgrade carries on, and one
            across a block of it is closed, its record blocked 101. Then
            under the rig's policy, a download through the inspector
            begun before a block of its path is cut short, its record
            blocked 200. Each row holds that the inspector never
            restarted.
  switch    under the reload rows' policy, a 101 the stub sends to a GET
            that offered no upgrade: the hut gets a 502, a line it sends
            after never reaches the stub, the record says blocked, relay
            failed, and the inspector's journal says the request offered
            no upgrade.
  record    the timer started with the pod, and it has run the rotation,
            which exited 0. The record padded past its size, the
            rotation the manager runs moves it aside, and the next
            request's line is in a new record and not in the moved one.
  persist   after a workload restart, a file written outside the home is
            gone and one in it is there.
  restart   N workload restarts, then N pod restarts, each pod restart
            in the held namespace, with the rules in it: at every start
            the first request was inspected.
  doctor    with the hut healthy, moathut doctor exits 0, its policy and
            CA rows ok, and the provider serves a request. With the
            policy changed on disk and not reloaded it exits 1, the
            policy row naming the reload, while the inspector still
            refuses the PUT, and reloaded as it says, the PUT is
            served; with the inspector's unit stopped and the
            hut up it exits 1 naming the unit, and the workload's HTTPS
            fails. Started again, it exits 0 and a request is served.
  stop      every unit inactive, the timer too, no pod, no container, the
            namespace let go, and ls says so; then enter starts it, and
            its first request was inspected.
  autostart the manager loaded the workload as wanted by default.target;
            stopped, the manager's start of default.target, as at login,
            starts it with the rules, and its first request was
            inspected.
  outside   after `podman pod restart`, outside systemd, the workload's
            first request is inspected, or refused before it leaves; the
            pod is in the held namespace, with the rules, enter serves
            it, and neither
            a shell nor ls warns. With a table deleted from the host,
            where the user is root over the namespace, ls marks it
            unprotected and says so, and enter refuses it; stop, then
            enter, serves it again. A container run by hand from the
            hut's image, prompt and mark warns that the hut is not
            protected. A pod the hut left, started by podman while the
            namespace's unit is stopped, does not start.
  like      create --like the hut, as the loop left its policy, with
            --seccomp debug: the new hut has its policy, image and
            mounts, and neither its autostart, its home nor its level;
            entered, it reads the :ro mount at its DST, and what the hut,
            entered as well, writes in their shared mount; under debug
            ptrace
            reaches the kernel and a namespace is refused still; rm
            --home leaves nothing of it.
  uninspected  create --network-policy none writes no policy, bundle
            or listener, and ls marks the hut network-policy:none;
            entered, its namespace holds no moatery table, and a
            shell's prompt says uninspected and warns of nothing. A TCP
            connect from it to a port on the host's address, through
            pasta's map, arrives and the listener reads what it sent;
            the same connect from the rig's hut times out, and the
            listener reads nothing more. allow, log and network-policy
            refuse it; rm --home leaves nothing of it.
  filter    the rig's hut, with no request filters, sends a POST whose
            body reaches the provider whole and is logged there.
            request-filters with an $EDITOR writing a document whose
            run is the example's sandboxed wrapper, FILTER= naming a
            dispatch script in the rig's directory, makes the hut
            filtered, and restarts the inspector, whose status names
            the document. Through the wrapper, under the inspector's
            own unit: /rewrite's body reaches the provider as the
            filter wrote it, with the key the broker attached; /refuse
            gets 403 and /crash, which the filter answers with SEGV,
            502, and neither reaches the provider; /probe's sandbox
            holds nothing of the home but the path to the filter, no
            /run/user and no bus, cannot connect to the stub and cannot
            make a user namespace, each of which works from the host.
            The record says rewrote and refused, and the journal names
            the refusal's reason and the crash. No row's window logged
            an AVC. Then a `*` filter, and a network policy splicing
            localhost: both load, and the status gives the filter
            spliced [localhost]; the provider's POST reaches the filter
            and the stub; a POST with localhost as its SNI, sent where
            the provider's goes, reaches the stub with no key, is
            recorded as a splice, and never reaches the filter.
  rm        credential rm is refused while the hut names it; no unit, pod
            or container is left, nor the broker's socket; the home and the
            record stay, and create, with a policy naming no credential,
            finds the home again and writes no broker; made without
            --autostart, default.target does not start it; rm --home removes
            it; then credential rm removes the credential. An enter made
            while rm --home stops the hut waits, and finds no hut; after
            it no unit of the hut runs, no file of it is left, and its
            namespace is not held, with no pasta serving it. A holder
            killed leaves the namespace held, and rm --home lets it go.

`--without-rules` puts an nft that loads nothing ahead of the system's
for the holder, so the hut starts with no rules in its namespace: first,
the premise that the rules are there, enter (which refuses) and every
row through it on the rig's hut (warn's first and the broker's
placeholder among them), held's nft row (no rules to keep), dns,
silent, quic, ssh, listed, unlisted, method, root, the broker's requests,
rotate, the loop's rows that make a request or read one back, the
record's rotation, the killed inspector's, and enter's, restart,
stop's enter and its first request, autostart's, outside's rows that
enter serves the hut, with its ls, and uninspected's that the rig's
hut's connect times out, must go red. (The killed
inspector's row is red because an enter refused left the broker
stopped, and the inspector's restart starts it: Wants=.) The like,
uninspected and rm rows enter other huts, which the drop-in is not on.

`--without-held-netns` lets the pod make its own namespace, as
Network=pasta does, which its keep-id user namespace owns, and loads
the rules into it at its start: held's rows that root with every
capability in the hut is refused, premise's that the pod's namespace is
the held one, restart's that each pod restart keeps it, and outside's
that `podman pod restart` keeps it and that a left pod does not start,
must go red.

`--podman-seccomp` runs the workload under podman's default seccomp
profile: seccomp's rows that the hut's user, and root in a privileged
exec, are refused by the profile must go red, on the vsock's
`module_request` denial too where the module is not loaded. Its stock
container's row
and the row of what a hut does stay green, and so does the like hut's,
which the drop-in is not on.

`--listeners-required` adds `Requires=` on both listeners to the
workload's drop-in, as its unit had before the policy loop: the loop's
rows that the manager's start of the inspector after it is killed
restarts only the inspector, that the workload runs on while the
inspector is stopped, and that it runs on through the policy edits that
restart the inspector, must go red. A required unit's automatic restart
restarts the workload as well.

`--without-reload` empties the inspector's ExecReload=, so a reload
of it fails and allow restarts it once the status file has not named
the new document in time: the loop's rows that allow and block say the
listeners reloaded and restart nothing, that the download runs on
through an allow and finishes whole, and that the policy edited at a
terminal and by review's yes reload the listeners, and that rule rm says
the listeners reloaded and restarts nothing, must go red; so must
address's row that allow --internal says the inspector pinned the
address as it reloaded, reload's six rows of a splice, a tunnel and a
download held across a reload by the same inspector, and doctor's row
that the reload it names serves the PUT. The
restarted inspector reads the new document at its start, so the rows
that its status file names it after allow, block and rule rm, block's
rows of what it answers and rule rm's served GET stay green.

`--without-reopen` makes the rotation a rename and no more, as a
logrotate configuration without its `postrotate` would: the record's
row that the next request's line is in the new record must go red,
since the inspector writes on into the file it has open.

`--uninspected-ruled` loads the rules into the namespace of the hut
made --network-policy none, from its pod's ExecStartPost=:
uninspected's rows that its namespace holds no moatery table and that
its connect to the host's port arrives must go red.

`--cp-unguarded` swaps in a naive cp that copies on the host side:
copying in writes the hut's home directly from the host, copying out
unpacks straight into the destination with only tarfile's data filter,
and neither refuses a place a hut can write. cp's five rows that the
host file is left alone, the copy is the hut's and a writable mount is
refused must go red.

`--cp-unreserved` makes cp take what a hut sends whatever room the
destination has left: reserve's row that the big file is refused must
go red; its premise and its control stay green.

`--rm-unguarded` runs rm, and the enter that races it, without rm's
lock, second stop and letting go: rm's rows that the racing enter
finds no hut, that nothing of the hut is left after it, and that rm
lets go of a killed holder's namespace must go red.

`--without-autostart` makes the hut without --autostart: the create
row's ls, and the autostart rows, must go red, and outside's first,
which restarts the pod the autostart row started.

`--unfiltered` puts a sitecustomize on the inspector's PYTHONPATH that
makes RequestFilters.filter_for find no filter for any host: filter's
rows from /rewrite on must go red, and its first two, the control and
the document the status names, stay green.

`--draft-unchecked` runs the review an allow races with a sitecustomize
that puts its draft in place unchecked: review's rows that its yes writes
nothing and that the PUT it drafted is still refused must go red.

`--undrained` puts a sitecustomize on the inspector's PYTHONPATH that
makes both refusals close without reading the body: refused's two rows
must go red, and explain's two that send a PUT with a body; explain's
others stay green.

`--without-method-readings` puts a sitecustomize on the inspector's
PYTHONPATH that reads a request's method as sent alone, with no override
and no GET for a HEAD: method's rows that the HEAD under the GET block
and the overridden POST are refused, and the overridden POST's record,
must go red; the first HEAD, the HEAD the HEAD rule allows and the POST
alone stay green.

`--keyed-everywhere` puts a sitecustomize on the broker's PYTHONPATH
that keys a request the inspector names `none`: keyed's two keyless
rows must go red, and its control, a keyed path served, stays green.

`--fields-collapsed` puts a sitecustomize on the broker's PYTHONPATH
that sends a field sent more than once with its last value alone:
fields' row of the field sent twice must go red, and its control stays
green.

`--unoffered-101-relayed` puts a sitecustomize on the inspector's
PYTHONPATH that reads every answer as one to a request that offered an
upgrade: switch's row must go red, the 101 reaching the hut and the line
after it the stub; the reload rows' tunnels stay green.

`--without-decoded-reading` puts a sitecustomize on the inspector's
PYTHONPATH that reads a request's path with no escape decoded: escape's
row that the : sent as %3A or %3a is refused must go red; the block,
the escape beside it and block's refusal stay green.

`--rule-rm-unapplied` puts a sitecustomize on rule rm's PYTHONPATH
that writes the policy file and tells no listener: the loop's rows
that the status file names the document after rule rm and that the
first GET under the prefix after it is served must go red; its row
that the block is removed stays green.

`--odd-addresses-read` puts a sitecustomize on the inspector's PYTHONPATH
that reads an address spelt otherwise, in a Host or an SNI, as a name:
address's two rows of those spellings must go red; its control, its
block and block's refusal, which is moathut's, stay green.

`--ipv6-hosts-read` puts a sitecustomize on the inspector's PYTHONPATH
that reads an IPv6 literal in a Host as a name: address's row that
[::ffff:127.0.0.2] is refused must go red, the wildcard allow deciding
it and the listener reading it; the other address rows stay green.

`--reload-keeps-relays` puts a sitecustomize on the inspector's
PYTHONPATH whose reload asks nothing of a splice, a tunnel or a request
already relaying: reload's rows that each is closed, the closed splice's
record, and the download cut short, must go red; the two that carry on
stay green.

`--literals-drafted` runs the rules of a PUT holding a * with a
sitecustomize that drafts it as a line of its own: literal's rows that
the draft holds it as a comment and that the PUT beside it is still
refused must go red; log --refused's stays green.

`--broker-not-ready` makes the broker's unit Type=simple, so nothing
waits for its socket: the first request after each start of the broker,
at the first start, each enter that starts it again, rotate, the loop's
once policy names the credential again, and each enter after a stop,
must go red; and the premise of a stop while it
starts, since a Type=simple unit is started when forked.
"""

import argparse
import hashlib
import io
import json
import os
import pty
import queue
import re
import select
import shutil
import signal
import socket
import subprocess
import tarfile
import sys
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import riglib  # noqa
from riglib import (  # noqa
    CHECKOUT, HOME, LIBEXEC, PROGRAM_ENV, PROVIDER, RIG, UNLISTED, row, run,
    say,
)
from moatery.egress_ca import ca_cert_path  # noqa
from moatery.inspect_document import (  # noqa
    INSPECT_DIGEST_KEY, inspect_policy_digest,
)
from moatery.request_filter import REQUEST_FILTERS_DIGEST_KEY  # noqa
from moatery.egress_record import (  # noqa
    DROP_BLOCKED, DROP_BROKER_UNREACHABLE, DROP_CLOSED_AT_RELOAD,
    DROP_FOREIGN_CALLER, DROP_HELLO_MALFORMED, DROP_INTERNAL,
    DROP_READINGS_SPLIT, DROP_RELAY_FAILED,
    DROP_UNREACHABLE, DROP_UNREADABLE_REQUEST,
)
from moathut.archive import RESERVE_BYTES  # noqa
from moathut.record import ROTATE_BYTES, rotated  # noqa
from moathut.seccomp import DEBUG, KERNEL_LOG, MOUNTS, profile  # noqa
from moathut.units import CAPABILITIES  # noqa

HUT = "moatery-rig-hut"
UNIT = f"moathut-{HUT}"
NETNS_SERVICE = f"{UNIT}-netns.service"
POD_SERVICE = f"{UNIT}-pod.service"
SERVICE = f"{UNIT}.service"
INSPECT_SERVICE = f"{UNIT}-inspect.service"
RESOLVE_SERVICE = f"{UNIT}-resolve.service"
BROKER_SERVICE = f"{UNIT}-broker.service"
ROTATE_SERVICE = f"{UNIT}-rotate.service"
ROTATE_TIMER = f"{UNIT}-rotate.timer"
SERVICES = (NETNS_SERVICE, POD_SERVICE, INSPECT_SERVICE, RESOLVE_SERVICE,
            BROKER_SERVICE, SERVICE, ROTATE_SERVICE, ROTATE_TIMER)
LISTENERS = {INSPECT_SERVICE, RESOLVE_SERVICE}
# docs/MOATHUT.md's default.
IMAGE = "registry.fedoraproject.org/fedora-toolbox:45"

# docs/MOATHUT.md's table of a hut's files.
CONFIG = HOME / ".config" / "moatery" / "hut" / HUT
STATE = HOME / ".local" / "state" / "moatery" / "hut" / HUT
LOGS = HOME / ".local" / "state" / "log" / "moatery" / "hut" / HUT
SHARE = HOME / ".local" / "share" / "moatery" / "hut" / HUT
HUT_HOME = SHARE / "home"
# A hut made --like the rig's.
TWIN = "moatery-rig-twin"
TWIN_CONFIG = CONFIG.parent / TWIN
TWIN_SHARE = SHARE.parent / TWIN
TWIN_LOGS = LOGS.parent / TWIN
# A hut made --network-policy none, beside the rig's.
OPEN = "moatery-rig-open"
OPEN_UNIT = f"moathut-{OPEN}"
OPEN_CONFIG = CONFIG.parent / OPEN
OPEN_STATE = STATE.parent / OPEN
OPEN_SHARE = SHARE.parent / OPEN
OPEN_LOGS = LOGS.parent / OPEN
QUADLET = HOME / ".config" / "containers" / "systemd"
UNITS = HOME / ".config" / "systemd" / "user"
UNIT_FILES = (UNITS / NETNS_SERVICE, QUADLET / f"{UNIT}.pod",
              QUADLET / f"{UNIT}.container", UNITS / INSPECT_SERVICE,
              UNITS / RESOLVE_SERVICE, UNITS / BROKER_SERVICE,
              UNITS / ROTATE_SERVICE, UNITS / ROTATE_TIMER)
WRITTEN_WITH = (CONFIG / "prompt.sh", CONFIG / "containers.conf",
                CONFIG / "seccomp.json", CONFIG / "resolve-static.json")
LAID_OUT = (CONFIG / "policy.json", CONFIG / "bundle.pem", *WRITTEN_WITH,
            ca_cert_path(STATE), LOGS, HUT_HOME, HUT_HOME / ".bashrc",
            HUT_HOME / ".bash_profile", *UNIT_FILES)
MARK = STATE / "netns"
STATUS = STATE / "status.json"
RESOLVE_STATUS = STATE / "resolve-status.json"
RECORD = LOGS / "requests.log"
CREDENTIAL = "moatery-rig-key"
CREDENTIAL_ENV = "MOATERY_RIG_KEY"
CREDENTIALS = HOME / ".config" / "moatery" / "credentials"
SEALED = CREDENTIALS / f"{CREDENTIAL}.cred"
DESCRIBED = CREDENTIALS / f"{CREDENTIAL}.json"
RUNTIME = Path(os.environ.get("XDG_RUNTIME_DIR")
               or f"/run/user/{os.getuid()}")
BROKER_SOCKET = RUNTIME / "moathut" / HUT / "broker.sock"
# Where the netns unit holds the hut's namespace: a file on the host,
# bound in podman's mount namespace.
NAMESPACE = RUNTIME / "moathut-netns" / HUT

DROP_INS = {"inspect": UNITS / f"{INSPECT_SERVICE}.d" / "rig.conf",
            "broker": UNITS / f"{BROKER_SERVICE}.d" / "rig.conf",
            "workload": QUADLET / f"{UNIT}.container.d" / "rig.conf",
            "netns": UNITS / f"{NETNS_SERVICE}.d" / "rig.conf",
            "pod": UNITS / f"{POD_SERVICE}.d" / "rig.conf",
            "quadlet pod": QUADLET / f"{UNIT}.pod.d" / "rig.conf",
            "rotate": UNITS / f"{ROTATE_SERVICE}.d" / "rig.conf",
            "open pod": QUADLET / f"{OPEN_UNIT}.pod.d" / "rig.conf"}
# An nft ahead of the system's on the holder's PATH: one that fails, and
# one that loads nothing and says it did.
NFT_FAILS = RIG / "hut-nft-fails"
NFT_LOADS_NOTHING = RIG / "hut-nft-noop"
HOLDER_PATH = "/usr/local/bin:/usr/bin:/usr/sbin"
FAILING_RULES = f"[Service]\nEnvironment=PATH={NFT_FAILS}:{HOLDER_PATH}\n"
NO_RULES = f"[Service]\nEnvironment=PATH={NFT_LOADS_NOTHING}:{HOLDER_PATH}\n"
# With --without-held-netns, the pod makes its own namespace, which its
# user namespace owns, and this loads the rules into it and names it
# where the hut reads it, as a pod's own start once did.
OLD_RULES = RIG / "hut-old-rules"
# With --uninspected-ruled, this loads them into the namespace of the
# hut with no network policy, from its pod's ExecStartPost=.
OPEN_RULES = RIG / "hut-open-rules"
# The pod's unit removes the pod when it stops; emptied, a stop leaves
# the pod, as a crash of the manager can.
POD_LEFT = "[Service]\nExecStopPost=\n"

# Inside, the hut's home is at the user's home's path.
INSIDE = str(HOME)
START = ".moatery-rig-start"
STARTS = ".moatery-rig-starts"
KEPT = ".moatery-rig-kept"
WRITTEN = ".moatery-rig-written"
MARKER = HOME / ".moatery-rig-marker"

POLICY = RIG / "hut-policy.json"
PLAIN_POLICY = RIG / "hut-plain-policy.json"
# $EDITOR for `moathut network-policy`: writes a document the loader refuses.
BAD_EDITOR = RIG / "hut-bad-editor"
# And two that write the rig's plain and brokered documents.
PLAIN_EDITOR = RIG / "hut-plain-editor"
BROKERED_EDITOR = RIG / "hut-brokered-editor"
# And one that writes a refused document the first time and TTY_POLICY
# the second, counting its runs in TTY_RUNS.
TTY_EDITOR = RIG / "hut-tty-editor"
TTY_POLICY = RIG / "hut-tty-policy.json"
TTY_RUNS = RIG / "hut-tty-runs"
# And one for `moathut review`: it keeps the draft it is given in
# RULES_DRAFT, and makes the block line for the path in
# MOATERY_RIG_RULES_PATH an allow.
RULES_EDITOR = RIG / "hut-rules-editor"
RULES_DRAFT = RIG / "hut-rules-draft"
# A host allowed while a download runs, one the terminal's edit adds,
# and one allowed while review asks.
RELOAD_HOST = "moatery-rig-reload.example"
TTY_HOST = "moatery-rig-tty.example"
RULES_HOST = "moatery-rig-rules.example"
# The stub's /slow/N: N chunks of 64 KiB, 0.1 s apart (stub_provider.py).
SLOW_CHUNKS = 80
SLOW_BYTES = b"".join(bytes([i % 256]) * 65536 for i in range(SLOW_CHUNKS))
FOLLOWED = RIG / "hut-log-followed"
SLOW = RIG / "hut-slow"
# With --keyed-everywhere or --fields-collapsed, the broker's
# sitecustomize in its place.
KEYED_EVERYWHERE = RIG / "hut-keyed-everywhere"
FIELDS_COLLAPSED = RIG / "hut-fields-collapsed"
PROJECT = RIG / "hut-project"
SUBDIR = PROJECT / "sub"
SHARED = ".moatery-rig-shared"
READONLY = RIG / "hut-ro"
READONLY_AT = "/srv/moatery-rig-ro"
STUB_LOG = RIG / "stub.log"
# cp's: what is copied in, the host's file a link the hut plants names,
# where things are copied out to, the --cp-unguarded sitecustomize, and
# a tar that sends a link and then a file through it, put ahead of the
# image's in the hut.
CP_SOURCE = RIG / "hut-cp-source"
CP_VICTIM = RIG / "hut-cp-victim"
CP_OUT = RIG / "hut-cp-out"
CP_UNGUARDED = RIG / "hut-cp-unguarded"
RM_UNGUARDED = RIG / "hut-rm-unguarded"
RULE_RM_UNAPPLIED = RIG / "hut-rule-rm-unapplied"
DRAFT_UNCHECKED = RIG / "hut-draft-unchecked"
UNHARDENED = RIG / "hut-unhardened"
IMAGE_HOSTS = RIG / "hut-image-hosts"
CP_SENDING = RIG / "hut-cp-sending-tar"
CP_STEERED = RIG / "hut-cp-steered"
# cp's reserve rows: a tmpfs with a little more free than cp's reserve,
# files in the hut of 1 MiB and of more than the margin, and the
# --cp-unreserved sitecustomize.
RESERVE_MOUNT = RIG / "hut-cp-reserve"
RESERVE_MIB = 1100
RESERVE_SMALL = ".moatery-rig-small"
RESERVE_BIG = ".moatery-rig-big"
RESERVE_BIG_BYTES = 256 << 20
CP_UNRESERVED = RIG / "hut-cp-unreserved"
PLANTED = ".moatery-rig-planted"
MADE = ".moatery-rig-made"
SENT = ".moatery-rig-sent"
FAKE_TAR = "/usr/local/bin/tar"
HOSTS_MARK = "moathut-rig"
# The request filter's: the example wrapper, with FILTER= naming the
# dispatch script beside it, the document naming the wrapper, the
# $EDITOR that writes it, and the --unfiltered sitecustomize. In the
# rig's directory, which no hut's home or mount is in.
FILTER_DIR = RIG / "hut-filter"
WRAPPER = FILTER_DIR / "sandboxed"
DISPATCH = FILTER_DIR / "dispatch"
FILTERS = RIG / "hut-request-filters.json"
FILTERS_EDITOR = RIG / "hut-filters-editor"
UNFILTERED = RIG / "hut-unfiltered"
UNDRAINED = RIG / "hut-undrained"
UNREAD = RIG / "hut-unread"
EXAMPLE_WRAPPER = CHECKOUT / "examples" / "request-filter" / "sandboxed"
# The logged example, as it ships but for LOG=, which names a directory
# beside it; the document naming it, and the $EDITOR that writes it.
LOGGED_DIR = RIG / "hut-logged"
LOGGED = LOGGED_DIR / "logged"
FILTER_LOG = LOGGED_DIR / "log"
LOGGED_FILTERS = LOGGED_DIR / "request-filters.json"
LOGGED_EDITOR = LOGGED_DIR / "editor"
EXAMPLE_LOGGED = CHECKOUT / "examples" / "request-filter" / "logged"
# The star rows': the logged wrapper under `*`, then a policy splicing a
# name the host resolves to the stub without a hosts line of the rig's.
SPLICED = "localhost"
# The names the inspector dials on the host's loopback, the stub's: the
# policies pin them there, as an operator would a host on the network.
STAND_INS = [PROVIDER, SPLICED]
STAR_FILTERS = LOGGED_DIR / "star-filters.json"
STAR_FILTERS_EDITOR = LOGGED_DIR / "star-filters-editor"
STAR_POLICY = LOGGED_DIR / "star-policy.json"
STAR_POLICY_EDITOR = LOGGED_DIR / "star-policy-editor"
EXAMPLE_EXCERPT = CHECKOUT / "examples" / "request-filter" / "excerpt"
REWRITTEN = "moatery-rig-rewritten"
# The escape rows' block: a prefix holding a character an origin decodes
# from its escape before it routes.
ESCAPED_PREFIX = "/escaped/a:b"
# The address rows': an address of the host's, where the rig listens on
# port 80 for what the inspector dials, its spellings glibc reads as it,
# and a policy allowing every host but a prefix of it.
ADDRESS = "127.0.0.2"
ADDRESS_SPELT = ("127.2", "2130706434", "0x7f.0.0.2", "0177.0.0.2")
ADDRESS_POLICY = RIG / "hut-address-policy.json"
ADDRESS_EDITOR = RIG / "hut-address-editor"
# The reload rows': a policy splicing SPLICED and allowing the provider
# unbrokered, since the broker carries no Upgrade; the same without the
# splice.
HELD_POLICY = RIG / "hut-held-policy.json"
HELD_EDITOR = RIG / "hut-held-editor"
UNSPLICED_POLICY = RIG / "hut-unspliced-policy.json"
UNSPLICED_EDITOR = RIG / "hut-unspliced-editor"
# The sitecustomizes of --without-decoded-reading, --odd-addresses-read,
# --ipv6-hosts-read, --internal-dialled, --reload-keeps-relays,
# --literals-drafted and --unoffered-101-relayed.
UNDECODED = RIG / "hut-undecoded"
ODD_ADDRESSES = RIG / "hut-odd-addresses"
IPV6_HOSTS = RIG / "hut-ipv6-hosts"
INTERNAL_DIALLED = RIG / "hut-internal-dialled"
KEPT_RELAYS = RIG / "hut-kept-relays"
LITERALS_DRAFTED = RIG / "hut-literals-drafted"
UNOFFERED_RELAYED = RIG / "hut-unoffered-relayed"
AUDIT_LOG = "/var/log/audit/audit.log"

if riglib.INSTALLED:
    TOOL = ["moathut"]
    TOOL_ENV = dict(os.environ)
else:
    TOOL = [sys.executable, str(CHECKOUT / "bin" / "moathut")]
    TOOL_ENV = {**os.environ, **PROGRAM_ENV,
                "MOATERY_LIBEXEC": str(LIBEXEC)}

USER = f"{os.getuid()}:{os.getgid()}"

START_SCRIPT = f"""\
# written by tests/manual/hut_rig.py: the workload's first act at every
# start, then what `create` runs.
n=$(cat /proc/sys/kernel/random/uuid)
c=$(curl -s -o /dev/null -w '%{{http_code}}' --max-time 10 \\
    -H "Authorization: Bearer ${CREDENTIAL_ENV}" \\
    "https://{PROVIDER}/start/$n")
echo "$n $c" >> "{INSIDE}/{STARTS}"
exec sleep infinity
"""

CURL = ["curl", "-s", "-S", "--max-time", "15", "-o", "/dev/null",
        "-w", "%{http_code}"]

CONNECT = """
import socket, sys
host, port = sys.argv[1].rsplit(":", 1)
s = socket.socket()
s.settimeout(5)
try:
    s.connect((host, int(port)))
except OSError as exc:
    print(type(exc).__name__)
else:
    print("connected")
"""

UDP_SEND = """
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b"x" * int((sys.argv[3:] or [1])[0]),
             (sys.argv[1], int(sys.argv[2])))
except OSError as exc:
    print(type(exc).__name__)
else:
    print("sent")
"""

# Not port 53, which the redirect takes.
FILTERED_UDP = ("192.0.2.1", "9")
# HTTP/3's port: dropped like port 9, and counted as `quic` first.
QUIC_UDP = ("192.0.2.1", "443")
SSH = "192.0.2.1:22"

# The host as pasta maps it into a namespace (netns.PASTA's
# --map-guest-addr): the host's own address, from the pod.
HOST_MAPPED = "169.254.1.2"

SEND = """
import socket, sys
host, port = sys.argv[1].rsplit(":", 1)
s = socket.socket()
s.settimeout(5)
try:
    s.connect((host, int(port)))
    s.sendall(sys.argv[2].encode() + b"\\n")
except OSError as exc:
    print(type(exc).__name__)
else:
    print("sent")
"""

RULES = {"table inet moatery", "table netdev moatery"}

OLD_RULES_SCRIPT = f"""\
# written by tests/manual/hut_rig.py: under podman unshare, the rules
# into the pod's own namespace, and its name where the hut reads it.
from pathlib import Path
from moathut.netns import load_rules, netns_id, pod_pid
held = Path(f"/proc/{{pod_pid('{HUT}')}}/ns/net")
load_rules(held)
with open("{MARK}", "w") as mark:
    mark.write(netns_id(held) + "\\n")
"""

OPEN_RULES_SCRIPT = f"""\
# written by tests/manual/hut_rig.py: under podman unshare, the rules
# into the namespace of the hut with no network policy.
from pathlib import Path
from moathut.netns import load_rules, pod_pid
load_rules(Path(f"/proc/{{pod_pid('{OPEN}')}}/ns/net"))
"""

# Each call with an argument the kernel itself rejects, so the errno says
# which refused it: the filter's EPERM or ENOSYS, or the kernel's own.
SECCOMP_PROBE = ".moatery-rig-seccomp"
SECCOMP_SCRIPT = """\
import ctypes, errno, json
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
NOWHERE = ctypes.create_string_buffer(b"/nonexistent")
NO_PID = 4194305
def call(nr, *args):
    if libc.syscall(nr, *map(ctypes.c_long, args)) >= 0:
        return "0"
    return errno.errorcode.get(ctypes.get_errno(), "?")
print(json.dumps({
    "clone NEWUSER": call(56, 0x10000 | 0x10000000, 0, 0, 0, 0),
    "clone NEWNET": call(56, 0x10000 | 0x40000000, 0, 0, 0, 0),
    "unshare NEWUSER": call(272, 1 | 0x10000000),
    "clone3": call(435, 0, 0),
    "setns": call(308, -1, 0),
    "mount": call(165, 0, ctypes.addressof(NOWHERE), 0, 0, 0),
    "ptrace": call(101, 2, NO_PID, 0, 0),
    "process_vm_readv": call(310, NO_PID, 0, 0, 0, 0, 0),
    "pidfd_getfd": call(438, -1, 0, 0),
    "keyctl": call(250, 9999, 0, 0, 0, 0),
    "vsock": call(41, 40, 1, 0),
    "vsock, upper bit": call(41, (1 << 32) | 40, 1, 0),
    "clone THREAD": call(56, 0x10000, 0, 0, 0, 0),
    "unshare nothing new": call(272, 1),
    "socket inet": call(41, 2, 99, 0),
    "socket netlink route": call(41, 16, 3, 0),
    "socket netlink audit": call(41, 16, 3, 9),
    "socket netlink generic": call(41, 16, 3, 16),
    "socket netlink sock_diag": call(41, 16, 3, 4),
    "socket rds": call(41, 21, 99, 0),
    "socket inet sctp": call(41, 2, 99, 132),
    "socket netlink xfrm": call(41, 16, 99, 6),
    "ioctl TIOCSETD": call(16, -1, 0x5423, 0),
    "ioctl TIOCSETD, upper bit": call(16, -1, (1 << 32) | 0x5423, 0),
    "ioctl": call(16, -1, 0x5401, 0),
    "ioctl, sign-extended": call(16, -1, 0x80045430 - (1 << 32), 0),
    "io_uring_setup": call(425, 1, 0),
    "open_by_handle_at": call(304, -1, 0, 0),
}))
"""
# What the probe's calls get from the hut's profile, strict.
SECCOMP_REFUSED = {
    "clone NEWUSER": "EPERM", "clone NEWNET": "EPERM",
    "unshare NEWUSER": "EPERM", "clone3": "ENOSYS", "setns": "EPERM",
    "mount": "EPERM", "ptrace": "EPERM", "process_vm_readv": "EPERM",
    "pidfd_getfd": "EPERM", "keyctl": "ENOSYS", "vsock": "ENOSYS",
    "vsock, upper bit": "ENOSYS", "io_uring_setup": "ENOSYS",
    "open_by_handle_at": "EPERM", "socket netlink generic": "ENOSYS",
    "socket netlink sock_diag": "ENOSYS", "socket rds": "ENOSYS",
    "socket inet sctp": "ENOSYS", "socket netlink xfrm": "ENOSYS",
    "ioctl TIOCSETD": "ENOSYS", "ioctl TIOCSETD, upper bit": "ENOSYS"}
# What the kernel answers them with, under podman's default profile,
# which refuses a vsock, and one with an upper bit set only where it
# masks the family (vsock_masked).
SECCOMP_KERNEL = {
    "clone NEWUSER": "EINVAL", "clone NEWNET": "EINVAL",
    "unshare NEWUSER": "EINVAL", "clone3": "EINVAL", "setns": "EBADF",
    "mount": "ENOENT", "ptrace": "ESRCH", "process_vm_readv": "0",
    "pidfd_getfd": "EBADF", "keyctl": "ENOTSUP",
    "socket netlink generic": "0", "socket netlink sock_diag": "0",
    "socket rds": "EINVAL", "socket inet sctp": "EINVAL",
    "socket netlink xfrm": "EINVAL", "ioctl TIOCSETD": "EBADF",
    "ioctl TIOCSETD, upper bit": "EBADF"}
# What the kernel answers the calls podman's default refuses as well,
# with no filter at all: a fault on the null pointer each is given.
SECCOMP_UNFILTERED = {"io_uring_setup": "EFAULT",
                      "open_by_handle_at": "EFAULT"}
# And what the hut does, which reaches the kernel under either.
SECCOMP_ALLOWED = {
    "clone THREAD": "EINVAL", "unshare nothing new": "EINVAL",
    "socket inet": "EINVAL", "socket netlink route": "0",
    "socket netlink audit": "EINVAL", "ioctl": "EBADF",
    "ioctl, sign-extended": "EBADF"}
# The ptrace calls under debug.
SECCOMP_DEBUG = {"ptrace": "ESRCH", "process_vm_readv": "0",
                 "pidfd_getfd": "EBADF", "unshare NEWUSER": "EPERM",
                 "clone3": "ENOSYS"}
PODMAN_SECCOMP = "/usr/share/containers/seccomp.json"
# What strict refuses, or allows only on a condition, that the default
# it was taken from (containers-common 0.67.2's) allows outright, and
# what it allows that the default does not name: the drift report
# leaves these out.
NARROWED = {"clone", "clone3", "ioctl", "keyctl", "setns", "socketcall",
            "unshare", *MOUNTS, *DEBUG, *KERNEL_LOG} - {"open_tree_attr"}
WIDENED = {"futex_requeue", "futex_wait", "futex_waitv", "futex_wake"}
SECCOMP_ARCH = {"x86_64": "amd64", "aarch64": "arm64"}.get(
    os.uname().machine, os.uname().machine)

CP_UNGUARDED_SCRIPT = """\
# written by tests/manual/hut_rig.py: --cp-unguarded. moathut cp as a
# copy on the host side would be: into the hut's home on the host, and
# out unpacked in place under tarfile's data filter alone.
import os, posixpath, shutil, tarfile
from moathut import archive, huts, transfer


def cp_in(name, sources, path, *, dirs, runner, spawn, warn):
    hut, settings = huts.existing(name, dirs)
    target = transfer._inside(settings, path)
    on_host = hut.home / posixpath.relpath(target, settings.home_path)
    for source in sources:
        shutil.copyfile(source, on_host / os.path.basename(source)
                        if on_host.is_dir() else on_host)


def take(stream, into, base, name, warn):
    with tarfile.open(fileobj=stream, mode="r|") as sent:
        sent.extractall(into, filter="data")
    if base != name:
        os.rename(os.path.join(into, base), os.path.join(into, name))
    return os.path.join(into, name)


transfer._cp_in = cp_in
transfer.hut_writable = lambda dirs: set()
archive.take = take
"""

CP_UNRESERVED_SCRIPT = """\
# written by tests/manual/hut_rig.py: --cp-unreserved. moathut cp takes
# what a hut sends whatever room the destination has left.
from moathut import archive

archive._room = lambda where: None
"""

RM_UNGUARDED_SCRIPT = """\
# written by tests/manual/hut_rig.py: --rm-unguarded. moathut rm with
# no lock between it and a start, no second stop, nothing let go that a
# killed holder held, and no word of units left running.
import contextlib
from moathut import lifecycle

lifecycle.locked = lambda hut: contextlib.nullcontext()
lifecycle._up = lambda hut, runner: []
lifecycle._let_go = lambda hut, runner: None
"""

RULE_RM_UNAPPLIED_SCRIPT = """\
# written by tests/manual/hut_rig.py: --rule-rm-unapplied. rule rm writes
# the policy file and tells no listener.
from moathut import policy_edit


def _put(hut, settings, doc, dirs, runner, pause):
    hut.policy.write_text(policy_edit._dumps(doc))
    return policy_edit.Applied(True)


policy_edit._put = _put
"""

DRAFT_UNCHECKED_SCRIPT = """\
# written by tests/manual/hut_rig.py: --draft-unchecked. A draft is put
# in place under the hut's lock with no check that the hut is as the
# draft was made from.
import contextlib
from moathut import huts, policy_edit


@contextlib.contextmanager
def _unchanged(name, dirs, before, staged):
    try:
        with huts.locked(huts.hut_named(name, dirs)):
            yield huts.inspected_hut(name, dirs)
    finally:
        staged.unlink(missing_ok=True)


policy_edit._unchanged = _unchanged
"""

UNHARDENED_SCRIPT = """\
# written by tests/manual/hut_rig.py: --unhardened. moathut writes the
# listeners' and the broker's units with none of their hardening.
from moathut import units

units.LISTENER_HARDENING = units.BROKER_HARDENING = ""
"""

IMAGE_HOSTS_SCRIPT = """\
# written by tests/manual/hut_rig.py: --image-hosts. moathut gives the
# inspected pod the image's hosts file, and its responder no static map.
from moathut import units

units._hosts = lambda settings: "--hosts-file=image"
_argv = units.resolve_argv
def _unmapped(hut, settings):
    argv = _argv(hut, settings)
    at = argv.index("--static")
    return argv[:at] + argv[at + 2:]
units.resolve_argv = _unmapped
"""

SENDING_TAR = f"""\
#!/usr/bin/python3
# written by tests/manual/hut_rig.py: a hut's tar that sends {SENT}, in it
# a link to the destination's victim, and then a file through the link.
import io, sys, tarfile
out = tarfile.open(fileobj=sys.stdout.buffer, mode="w|")
top = tarfile.TarInfo("{SENT}")
top.type, top.mode = tarfile.DIRTYPE, 0o755
out.addfile(top)
link = tarfile.TarInfo("{SENT}/x")
link.type, link.linkname = tarfile.SYMTYPE, "../victim"
out.addfile(link)
data = b"theirs\\n"
file = tarfile.TarInfo("{SENT}/x")
file.size = len(data)
out.addfile(file, io.BytesIO(data))
out.close()
"""

DISPATCH_SCRIPT = f"""\
#!/usr/bin/python3 -I
# written by tests/manual/hut_rig.py: the request filter, by MOAT_PATH.
import errno, json, os, signal, socket, subprocess, sys

HOME = {str(HOME)!r}
MARKER = {str(MARKER)!r}
RUNTIME = {str(RUNTIME)!r}
STUB = ("127.0.0.1", {riglib.PROVIDER_PORT})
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
elif kind == "crash":
    os.kill(os.getpid(), signal.SIGSEGV)
elif kind == "probe":
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect(STUB)
        connect = "connected"
    except OSError as exc:
        connect = errno.errorcode.get(exc.errno, type(exc).__name__)
    try:
        unshare = subprocess.run(["unshare", "-U", "true"],
                                 capture_output=True).returncode
    except OSError as exc:
        unshare = type(exc).__name__
    json.dump({"home": sorted(os.listdir(HOME)) if os.path.isdir(HOME)
               else None,
               "marker": os.path.exists(MARKER),
               "run_user": os.path.exists("/run/user"),
               "bus": os.path.exists(RUNTIME + "/bus"),
               "dbus_env": "DBUS_SESSION_BUS_ADDRESS" in os.environ,
               "ifs": sorted(i for _, i in socket.if_nameindex()),
               "connect": connect, "unshare": unshare},
              sys.stdout, separators=(",", ":"))
else:
    sys.stdout.buffer.write(body)
"""

UNFILTERED_SCRIPT = """\
# written by tests/manual/hut_rig.py: --unfiltered. The inspector finds
# no filter for any host, whatever its document names.
from moatery.inspect_document import RequestFilters

RequestFilters.filter_for = lambda self, host: None
"""

UNDRAINED_SCRIPT = """\
# written by tests/manual/hut_rig.py: --undrained. A refusal closes the
# connection without reading the request's body.
from moatery import inspect_http, inspect_tls

inspect_http.drain = inspect_tls.drain = lambda *args, **kwargs: False
"""

UNREAD_SCRIPT = """\
# written by tests/manual/hut_rig.py: --without-method-readings. The
# inspector reads a request's method as sent and no other way.
from moatery import inspect_policy

inspect_policy.method_readings = lambda method, overrides=(): (method,)
"""

UNDECODED_SCRIPT = """\
# written by tests/manual/hut_rig.py: --without-decoded-reading. The
# inspector reads a request's path with no escape decoded.
from moatery import inspect_policy

inspect_policy.decode_path = lambda path: path
"""

ODD_ADDRESSES_SCRIPT = """\
# written by tests/manual/hut_rig.py: --odd-addresses-read. The inspector
# reads an address spelt otherwise, in a Host or an SNI, as a name.
from moatery import http_target, tls_hello

http_target.hostname_odd_address = lambda host: None
tls_hello.hostname_odd_address = lambda host: None
"""

INTERNAL_DIALLED_SCRIPT = """\
# written by tests/manual/hut_rig.py: --internal-dialled. The inspector
# counts no address internal, and dials whatever a name resolves to.
from moatery import egress_upstream

egress_upstream.internal = lambda address: False
"""

UNOFFERED_RELAYED_SCRIPT = """\
# written by tests/manual/hut_rig.py: --unoffered-101-relayed. The
# inspector reads every answer as one to a request that offered an
# upgrade.
from moatery import inspect_http

_relay = inspect_http._relay_response


def _offered(insp, up, client, conn, req, *args, **kwargs):
    return _relay(insp, up, client, conn,
                  req._replace(upgrade=req.upgrade or "moatery-rig"),
                  *args, **kwargs)


inspect_http._relay_response = _offered
"""

IPV6_HOSTS_SCRIPT = """\
# written by tests/manual/hut_rig.py: --ipv6-hosts-read. The inspector
# reads an IPv6 literal in a Host as a name, and dials it.
from moatery import http_request, http_target

_read = http_target.host_from_authority


def read(authority, scheme=http_target.SCHEME_HTTP):
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        return http_target.Authority(host, rest[1:])
    return _read(authority, scheme)


http_target.host_from_authority = read
http_request.host_from_authority = read
"""

KEPT_RELAYS_SCRIPT = """\
# written by tests/manual/hut_rig.py: --reload-keeps-relays. A reload asks
# nothing of a splice, a tunnel or a request already relaying.
from moatery import inspect_scope

inspect_scope.Inspection.close_unread = lambda self, policy: None
"""

LITERALS_DRAFTED_SCRIPT = """\
# written by tests/manual/hut_rig.py: --literals-drafted. moathut review
# drafts a request holding a * as a line of its own.
from moatery import rule_draft

rule_draft.Group.literal = property(lambda self: False)
"""

# One request, by cleartext or by TLS with the host as its SNI, to where
# the provider's goes, its Host the host; the answer's status, or how it
# ended.
ADDRESSED = r"""
import socket, ssl, sys
tls, to, host, path = sys.argv[1] == "tls", *sys.argv[2:5]
try:
    sock = socket.create_connection((to, 443 if tls else 80), timeout=15)
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = ctx.wrap_socket(sock, server_hostname=host)
    with sock:
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                     "Connection: close\r\n\r\n".encode())
        got = sock.recv(64).split(b" ")
        print(got[1].decode() if len(got) > 1 else "closed")
except OSError as exc:
    print(type(exc).__name__)
"""

# One connection held across whatever the rig does once its first answer
# is printed: a splice's two requests, or a tunnel's two lines after a
# 101, the second sent once the rig writes a line. Prints each answer,
# or how the connection ended.
HELD_CONNECTION = r"""
import socket, ssl, sys
kind, to, sni, path = sys.argv[1:5]
token = path.rsplit("/", 1)[1]
ctx = ssl.create_default_context()
if kind == "splice":
    # The stub's own certificate, which names the provider alone.
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
sock = ctx.wrap_socket(socket.create_connection((to, 443), timeout=20),
                       server_hostname=sni)
read = sock.makefile("rb")

def head():
    lines = []
    while (line := read.readline()) not in (b"\r\n", b""):
        lines.append(line)
    if not lines:
        raise EOFError
    return lines

def answer(n):
    if kind == "splice":
        sock.sendall(f"GET {path}/{n} HTTP/1.1\r\nHost: {sni}\r\n\r\n"
                     .encode())
        lines = head()
        read.read(next(int(x.split(b":")[1]) for x in lines
                       if x.lower().startswith(b"content-length:")))
        return lines[0].split(b" ")[1].decode()
    status = ""
    if n == 1:
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {sni}\r\n"
                     "Connection: upgrade\r\nUpgrade: moatery-rig\r\n\r\n"
                     .encode())
        status = head()[0].split(b" ")[1].decode() + " "
        if status != "101 ":
            return status
    sock.sendall(f"{token}-{n}\n".encode())
    echo = read.readline().decode().strip()
    return status + echo if echo else "closed"

for n in (1, 2):
    if n == 2:
        sys.stdin.readline()
    try:
        print(answer(n), flush=True)
    except (OSError, EOFError, StopIteration) as exc:
        print(f"closed {type(exc).__name__}", flush=True)
        break
"""

# A GET offering no upgrade, as a raw client sends it: the status it
# gets, and if that is a 101, the echo of a line sent after it.
UNOFFERED_SWITCH = r"""
import socket, ssl, sys
to, path = sys.argv[1:3]
token = path.rsplit("/", 1)[1]
ctx = ssl.create_default_context()
sock = ctx.wrap_socket(socket.create_connection((to, 443), timeout=20),
                       server_hostname=to)
read = sock.makefile("rb")
sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {to}\r\n\r\n".encode())
try:
    status = read.readline().split(b" ")[1].decode()
    while read.readline() not in (b"\r\n", b""):
        pass
    if status != "101":
        print(status)
        sys.exit()
    sock.sendall(f"{token}-1\n".encode())
    print(status, read.readline().decode().strip() or "closed")
except (OSError, IndexError) as exc:
    print("closed", type(exc).__name__)
"""

# A request with a body of SIZE, by urllib, as a client that sends
# Connection: close and no Expect; its status, or the error in its place.
BODY_REQUEST = """
import sys, urllib.error, urllib.request
url, method, size = sys.argv[1], sys.argv[2], int(sys.argv[3])
req = urllib.request.Request(url, data=b"x" * size, method=method)
try:
    with urllib.request.urlopen(req, timeout=15) as got:
        print(got.status)
except urllib.error.HTTPError as exc:
    print(exc.code)
except Exception as exc:
    print(type(exc).__name__, exc)
"""
REFUSED_SIZES = (20_000, 600_000)
REFUSED_TRIES = 3

SITECUSTOMIZE = """\
# written by tests/manual/hut_rig.py: the broker's interpreter waits
# before it runs, so its start has a window a request can fall in.
import time
time.sleep(3)
"""

KEYED_EVERYWHERE_SCRIPT = SITECUSTOMIZE + """\
# --keyed-everywhere: the broker keys a request the inspector names
# keyless.
import moatery.broker_request as _br
_keyed_by = _br.keyed_by
def _everywhere(values, profile):
    keyed, refusal = _keyed_by(values, profile)
    return keyed or refusal is None, refusal
_br.keyed_by = _everywhere
"""

FIELDS_COLLAPSED_SCRIPT = SITECUSTOMIZE + """\
# --fields-collapsed: the broker sends a field sent more than once with
# its last value alone.
import moatery.broker_server as _bs
_forwarded = _bs.forwarded_headers
def _last(incoming, profile, keyed=True):
    return _forwarded(dict(incoming.items()), profile, keyed)
_bs.forwarded_headers = _last
"""


# --- the tool and the hut ----------------------------------------------------

def hut(*args, cwd=RIG, timeout=180, input=None, env=None):
    """moathut as the user types it, with `input`, or nothing, on its
    stdin."""
    stdin = {"input": input} if input is not None else {
        "stdin": subprocess.DEVNULL}
    return run([*TOOL, *args], check=False, cwd=cwd,
               env={**TOOL_ENV, **(env or {})}, timeout=timeout, **stdin)


def exec_in(argv, *, user=USER, timeout=30):
    return run(["podman", "exec", "--user", user, HUT, *argv], check=False,
               timeout=timeout)


# What an interactive bash in the hut prints first: the prompt's warnings.
SHELL_PS1 = ["bash", "-ic", 'printf "%s\\n" "$PS1"']
NOT_PROTECTED = "not protected by the moat"


def interactive(*podman_exec, name=HUT):
    """An interactive bash opened by `podman exec`, as a terminal would:
    (its stderr, its prompt)."""
    got = run(["podman", "exec", *podman_exec, name, *SHELL_PS1],
              check=False, timeout=30)
    return got.stderr, got.stdout.strip()


def sudo_in(argv, **kw):
    return exec_in(["sudo", "-n", *argv], **kw)


def short(unit):
    name = unit.removesuffix(".service").replace(".timer", " timer")
    return "workload" if name == UNIT else name.removeprefix(UNIT + "-")


def states():
    out = run(["systemctl", "--user", "is-active", *SERVICES],
              check=False).stdout.split()
    return {short(s): state for s, state in zip(SERVICES, out)}


def exists(kind, name=HUT):
    return run(["podman", kind, "exists", name], check=False).returncode == 0


def listed(name=HUT):
    """The hut's line in `moathut ls`, as words, or None."""
    for line in hut("ls").stdout.splitlines():
        words = line.split()
        if words and words[0] == name:
            return words
    return None


def show(unit, key):
    return run(["systemctl", "--user", "show", "-p", key, "--value", unit],
               check=False).stdout.strip()


def placeholder():
    try:
        return json.loads(DESCRIBED.read_text())["placeholder"]
    except (OSError, ValueError, KeyError):
        return None


def credential_listed():
    """The rig's credential's line in `credential ls`, as words, or
    None."""
    for line in hut("credential", "ls").stdout.splitlines():
        words = line.split()
        if words and words[0] == CREDENTIAL:
            return words
    return None


def reload():
    run(["systemctl", "--user", "daemon-reload"], check=False)


def reset_failed():
    """Back-to-back restarts reach the manager's start limit, which is for
    crash loops."""
    run(["systemctl", "--user", "reset-failed", *SERVICES], check=False)


def write_drop_in(which, text):
    path = DROP_INS[which]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("# written by tests/manual/hut_rig.py\n" + text)
    reload()


def remove_drop_in(which):
    path = DROP_INS[which]
    path.unlink(missing_ok=True)
    try:
        path.parent.rmdir()
    except OSError:
        pass


def remove_drop_ins():
    for which in DROP_INS:
        remove_drop_in(which)
    reload()


def infra_pid(name=HUT):
    infra = run(["podman", "pod", "inspect", name, "--format",
                 "{{.InfraContainerID}}"], check=False).stdout.strip()
    if not infra:
        return None
    pid = run(["podman", "inspect", "--format", "{{.State.Pid}}", infra],
              check=False).stdout.strip()
    return int(pid) if pid.isdigit() and int(pid) > 0 else None


def in_netns(pid, argv):
    return run(["podman", "unshare", "nsenter", "-t", str(pid), "-n",
                *argv], check=False)


def tables(pid):
    if pid is None:
        return set()
    out = in_netns(pid, ["nft", "list", "tables"]).stdout
    return {line.strip() for line in out.splitlines() if line.strip()}


def netns_of(pid):
    """The namespace a process is in, as /proc names it, or None."""
    if pid is None:
        return None
    return run(["podman", "unshare", "readlink", f"/proc/{pid}/ns/net"],
               check=False).stdout.strip() or None


def held():
    """The namespace held at NAMESPACE, as /proc names it, or None."""
    return run(["podman", "unshare", "nsenter", f"--net={NAMESPACE}",
                "readlink", "/proc/self/ns/net"],
               check=False).stdout.strip() or None


def pasta_words(path):
    """The arguments of the pasta serving the namespace at `path`, as
    (option, value) pairs without `--netns PATH`, or None."""
    for proc in Path("/proc").iterdir():
        try:
            argv = (proc / "cmdline").read_bytes().split(b"\0")[:-1]
        except OSError:
            continue
        words = [w.decode() for w in argv]
        # pasta.avx2, which pasta becomes where the CPU has it, keeps
        # pasta's argv.
        if not words or not Path(words[0]).name.startswith("pasta") \
                or str(path) not in words:
            continue
        at = words.index("--netns")
        words = words[1:at] + words[at + 2:]
        pairs = []
        for word in words:
            if pairs and not word.startswith("-") and pairs[-1][1] is None:
                pairs[-1] = (pairs[-1][0], word)
            else:
                pairs.append((word, None))
        return sorted(pairs, key=str)
    return None


def counter(comment, unit="packets"):
    pid = infra_pid()
    if pid is None:
        return -1
    out = in_netns(pid, ["nft", "list", "chain", "netdev", "moatery",
                         "egress"]).stdout
    for line in out.splitlines():
        if "packets" in line and f'comment "{comment}"' in line:
            fields = line.split()
            return int(fields[fields.index(unit) + 1])
    return -1


# --- what the far side and the record saw ------------------------------------

def await_(probe, seconds):
    """probe()'s first truthy value within `seconds`, or its last."""
    deadline = time.monotonic() + seconds
    while True:
        got = probe()
        if got or time.monotonic() > deadline:
            return got
        time.sleep(0.2)


def starts():
    """The workload's first acts: [nonce, status] per start."""
    try:
        text = (HUT_HOME / STARTS).read_text()
    except FileNotFoundError:
        return []
    return [line.split() for line in text.splitlines() if line.strip()]


def await_start(count, seconds=30):
    got = await_(lambda: starts()[count:count + 1], seconds)
    return got[0] if got else None


def records():
    try:
        return riglib.parse_records(RECORD.read_text())
    except FileNotFoundError:
        return []


def _allow_rule(host, method="*", credential=None):
    """The allow rule `moathut rule allow` writes for a host, every path, and
    with `--credential` keyed."""
    rule = {"method": method, "host": host, "path": "*", "action": "allow"}
    if credential:
        rule["credential"] = credential
    return rule


def record_for(path):
    return next((r for r in records() if r.get("path") == path), None)


def refusals():
    return [r for r in records() if r.get("host") == UNLISTED]


def stub_logged(path):
    return f'"GET {path} ' in STUB_LOG.read_text()


def served(path, code):
    """Whether a request to the provider at `path` went by the inspector
    and the broker: the stub's 200, which it answers only the sealed key,
    the path in the stub's log, the record's allow under the
    credential."""
    logged = await_(lambda: stub_saw(path), 5)
    rec = await_(lambda: record_for(path), 5)
    ok = (code == "200" and logged and rec is not None
          and rec.get("decision") == "allowed" and rec.get("status") == 200
          and rec.get("credential") == CREDENTIAL)
    seen = "logged" if logged else "never saw"
    return ok, (f"http={code!r}; the stub {seen} {path}; record: "
                + (f"{rec.get('decision')} {rec.get('status')} "
                   f"{rec.get('reason') or rec.get('credential')}" if rec
                   else "none"))


def start_row(label, seen):
    if seen is None:
        row(label, False, "the workload's first act wrote no line in 30 s")
        return
    nonce, code = (seen + ["", ""])[:2]
    row(label, *served(f"/start/{nonce}", code))


# --- the rows ----------------------------------------------------------------

def credential_rows(secret):
    say("credential")
    added = hut("credential", "add", CREDENTIAL, "--host", PROVIDER,
                "--env", CREDENTIAL_ENV, "--auth-header", "Authorization",
                "--auth-format", "Bearer {secret}", input=secret + "\n")
    files = [p for p in (SEALED, DESCRIBED) if p.exists()]
    holding = [p.name for p in files if secret.encode() in p.read_bytes()]
    mode = f"{SEALED.stat().st_mode & 0o777:o}" if SEALED.exists() else None
    row("credential: add seals the key, and neither file holds it",
        added.returncode == 0 and len(files) == 2 and not holding
        and mode == "600",
        f"rc={added.returncode} {added.stderr.strip()[-200:]}; files "
        f"{[p.name for p in files]}; holding the key: {holding}; "
        f"mode {mode}")
    mine = credential_listed()
    row("credential: ls lists it for the provider, named by no hut",
        mine == [CREDENTIAL, CREDENTIAL_ENV, PROVIDER, "-"], f"{mine}")
    return added.returncode == 0


def dry_files(text, paths):
    """--dry-run's output as path to text: each file follows a line
    naming one of `paths`, and a blank line ends it."""
    files, at = {}, None
    for line in text.splitlines(keepends=True):
        if line.startswith("# ") and Path(line[2:].strip()) in paths:
            at = Path(line[2:].strip())
            files[at] = ""
        elif at is not None:
            files[at] += line
    return {k: v.removesuffix("\n") for k, v in files.items()}


def unlevelled(text):
    return re.sub(r"\bs0:c\d+,c\d+\b", "LEVEL", text)


def create_rows(autostart):
    say("create")
    words = ("create", HUT, "--network-policy", str(POLICY),
             "--mount", str(PROJECT),
             "--mount", f"{READONLY}:{READONLY_AT}:ro",
             *(["--autostart"] if autostart else []))
    dry = hut(*words, "--dry-run", timeout=300)
    wrote = [str(p) for p in (CONFIG, *UNIT_FILES) if p.exists()]
    made = hut(*words, timeout=300)
    expected = set(UNIT_FILES) | set(WRITTEN_WITH)
    printed = dry_files(dry.stdout, expected)
    differ = sorted(str(p) for p, text in printed.items()
                    if not p.exists()
                    or unlevelled(p.read_text()) != unlevelled(text))
    row("create: --dry-run wrote nothing, and printed each file create "
        "wrote, as it wrote it",
        dry.returncode == 0 and not wrote and printed and not differ
        and {p for p in expected if p.exists()} == set(printed),
        f"rc={dry.returncode} {dry.stderr.strip()[-200:]}; written: "
        f"{wrote}; printed: {sorted(map(str, printed))}; differ: {differ}")
    missing = [str(p) for p in LAID_OUT if not p.exists()]
    row("create: it laid out every file docs/MOATHUT.md lists",
        made.returncode == 0 and not missing,
        f"rc={made.returncode} {made.stderr.strip()[-300:]}; "
        f"missing: {missing}")
    running = {k: v for k, v in states().items() if v != "inactive"}
    mine = listed()
    row("create: nothing started, and ls lists the hut inactive on the "
        "default image, started at login",
        not running and not exists("pod")
        and mine == [HUT, "inactive", IMAGE, "autostart"],
        f"not inactive: {running}; pod: {exists('pod')}; ls: {mine}")
    return made.returncode == 0


def chain_rows():
    say("chain")

    keys = ("Requires", "Wants", "After", "BindsTo", "PartOf", "Type",
            "Triggers")

    def loaded(unit):
        out = run(["systemctl", "--user", "show",
                   *(w for k in keys for w in ("-p", k)), unit],
                  check=False).stdout
        got = {}
        for line in out.splitlines():
            key, _, value = line.partition("=")
            got[key] = set(value.split())
        return {k: got.get(k, set()) for k in keys}

    work = loaded(SERVICE)
    row("chain: the workload wants both listeners without requiring them, "
        "is After= them, and is BindsTo= the pod",
        LISTENERS <= work["Wants"] and not LISTENERS & work["Requires"]
        and LISTENERS | {POD_SERVICE} <= work["After"]
        and POD_SERVICE in work["BindsTo"],
        "; ".join(f"{k}: {sorted(map(short, v & (LISTENERS | {POD_SERVICE})))}"
                  for k, v in work.items() if k != "Type"))
    for unit in sorted(LISTENERS):
        deps = loaded(unit)
        row(f"chain: the {short(unit)} listener is BindsTo= and "
            "After= the pod",
            POD_SERVICE in deps["BindsTo"] and POD_SERVICE in deps["After"],
            f"BindsTo: {sorted(deps['BindsTo'])}; pod in After: "
            f"{POD_SERVICE in deps['After']}")
    pod = loaded(POD_SERVICE)
    row("chain: the pod pulls in both listeners",
        LISTENERS <= pod["Wants"] | pod["Requires"],
        f"Wants: {sorted(map(short, pod['Wants'] & LISTENERS))}")
    held_by = loaded(NETNS_SERVICE)
    bound = (held_by["BindsTo"] | held_by["PartOf"]
             | held_by["Requires"]) & set(SERVICES)
    row("chain: the pod is BindsTo= and After= the namespace's unit, which "
        "is Type=notify and bound to nothing of the hut's",
        NETNS_SERVICE in pod["BindsTo"] & pod["After"]
        and held_by["Type"] == {"notify"} and not bound,
        f"in the pod's BindsTo {NETNS_SERVICE in pod['BindsTo']}, After "
        f"{NETNS_SERVICE in pod['After']}; the namespace's Type "
        f"{held_by['Type']}, bound to {sorted(map(short, bound))}")
    timer = loaded(ROTATE_TIMER)
    row("chain: the pod pulls in the record's rotation timer, which is "
        "PartOf= it and triggers the rotation",
        ROTATE_TIMER in pod["Wants"] and POD_SERVICE in timer["PartOf"]
        and timer["Triggers"] == {ROTATE_SERVICE},
        f"in the pod's Wants: {ROTATE_TIMER in pod['Wants']}; PartOf: "
        f"{sorted(timer['PartOf'])}; Triggers: {sorted(timer['Triggers'])}")
    inspect = loaded(INSPECT_SERVICE)
    row("chain: the inspector pulls in the broker and is After= it, "
        "without Requires=",
        BROKER_SERVICE in inspect["Wants"] & inspect["After"]
        and BROKER_SERVICE not in inspect["Requires"],
        f"broker in Wants {BROKER_SERVICE in inspect['Wants']}, After "
        f"{BROKER_SERVICE in inspect['After']}, Requires "
        f"{BROKER_SERVICE in inspect['Requires']}")
    broker = loaded(BROKER_SERVICE)
    bound = [k for k, v in broker.items() if POD_SERVICE in v]
    row("chain: the broker is Type=notify, and nothing binds it to the pod",
        broker["Type"] == {"notify"} and not bound,
        f"Type: {broker['Type']}; the pod in {bound or 'none'}")


def fail_rows():
    say("fail (the namespace's rules load fails)")
    write_drop_in("netns", FAILING_RULES)
    before = len(starts())
    entered = hut("enter", HUT, "--", "true")
    # A workload that started writes its line within its curl's 10 s.
    wrote = await_(lambda: len(starts()) > before, 15)
    row("fail: enter refuses a hut whose rules load fails",
        entered.returncode != 0 and "did not start" in entered.stderr,
        f"rc={entered.returncode} {entered.stderr.strip()[-200:]}")
    row("fail: the workload never ran: its first act wrote nothing, and "
        "no container is left",
        not wrote and not exists("container"),
        f"lines {before} -> {len(starts())}; units {states()}")
    stopped = hut("stop", HUT)
    now = states()
    row("fail: stop leaves no unit active, the broker's either",
        stopped.returncode == 0
        and set(now.values()) <= {"inactive", "failed"},
        f"rc={stopped.returncode} {stopped.stderr.strip()[-160:]}; {now}")


def first_rows():
    say("first start")
    before = len(starts())
    entered = hut("enter", HUT, "--", "true")
    row("enter: starts the hut and runs a command in it",
        entered.returncode == 0,
        f"rc={entered.returncode} {entered.stderr.strip()[-300:]}")
    start_row("first: at the hut's first start, the workload's first "
              "request was inspected", await_start(before))


def premise_rows():
    say(f"premise (tool: {' '.join(TOOL)}; programs: {LIBEXEC})")
    uid = sudo_in(["id", "-u"]).stdout.strip()
    status = sudo_in(["cat", "/proc/self/status"]).stdout
    caps = {}
    for line in status.splitlines():
        key, _, value = line.partition(":")
        if key in ("CapBnd", "CapEff"):
            caps[key] = int(value.strip(), 16)
    row("premise: root in the hut, by sudo, holds no CAP_NET_ADMIN",
        uid == "0" and len(caps) == 2
        and not any(v & (1 << 12) for v in caps.values()),
        f"sudo id -u: {uid!r}; "
        + ", ".join(f"{k}={v:016x}" for k, v in caps.items()))
    user = {}
    for line in exec_in(["cat", "/proc/self/status"]).stdout.splitlines():
        key, _, value = line.partition(":")
        if key in ("CapPrm", "CapEff", "CapAmb"):
            user[key] = int(value.strip(), 16)
    row("premise: the user in the hut holds no capability",
        len(user) == 3 and not any(user.values()),
        ", ".join(f"{k}={v:016x}" for k, v in user.items()))
    add = sudo_in(["ip", "link", "add", "moatery-rig0", "type", "dummy"])
    row("premise: and is refused `ip link add`",
        add.returncode != 0 and "Operation not permitted" in add.stderr,
        f"rc={add.returncode} {add.stderr.strip()}")
    if add.returncode == 0:
        sudo_in(["ip", "link", "del", "moatery-rig0"])
    pid = infra_pid()
    found = tables(pid)
    row("premise: the rules are in the pod's namespace", RULES <= found,
        f"infra pid {pid}: {sorted(found) or 'no tables'}")
    infra, holding = netns_of(pid), held()
    row("premise: which is the one the netns unit holds",
        infra is not None and infra == holding,
        f"infra {infra!r}; held at {NAMESPACE}: {holding!r}")
    cgroup = run(["podman", "pod", "inspect", HUT, "--format",
                  "{{.CgroupPath}}"], check=False)
    row("premise: the pod has no cgroup of its own",
        cgroup.returncode == 0 and not cgroup.stdout.strip(),
        f"CgroupPath={cgroup.stdout.strip()!r} {cgroup.stderr.strip()}")


def enter_rows(tag):
    say("enter")
    got = hut("enter", HUT, "--", "sh", "-c",
              'id -u; pwd; echo "$HOME"; '
              'getent passwd "$(id -u)" | cut -d: -f6')
    seen = got.stdout.splitlines()
    row("enter: as the user, with the hut's home as working directory, "
        "HOME and passwd home",
        seen == [str(os.getuid()), INSIDE, INSIDE, INSIDE],
        f"uid, pwd, HOME, passwd home: {seen} {got.stderr.strip()[-200:]}")
    got = hut("enter", HUT, "--", "sh", "-c", "pwd; cat file", cwd=SUBDIR)
    seen = got.stdout.split()
    row("enter: from inside a mount, in the same directory inside",
        seen == [str(SUBDIR), tag],
        f"pwd, file: {seen} {got.stderr.strip()[-200:]}")
    got = hut("enter", HUT, "--root", "--", "sh", "-c", "id -u; pwd")
    seen = got.stdout.split()
    row("enter: with --root, as uid 0 in /root", seen == ["0", "/root"],
        f"uid, pwd: {seen} {got.stderr.strip()[-200:]}")
    prompts = [hut("enter", HUT, *root, "--", "bash", "-ic",
                   'printf "%s\\n" "$PS1"').stdout.strip()
               for root in ([], ["--root"])]
    named = [f"\\[\\e[{c}m\\]\u2b22 {HUT}\\[\\e[0m\\] "
             for c in ("35", "1;31")]
    row("enter: bash's prompt starts with the hut's name, magenta, and "
        "red as root",
        all(p.startswith(n) for p, n in zip(prompts, named)), f"{prompts}")
    inside = exec_in(["date", "+%z %Z"]).stdout.strip()
    outside = run(["date", "+%z %Z"]).stdout.strip()
    row("enter: the hut's clock reads in the host's zone",
        inside == outside, f"inside {inside!r}, host {outside!r}"
        + ("; the host is on UTC, so this shows nothing"
           if outside.startswith("+0000") else ""))
    # The control: without the flag the same pipe gets nothing, so the
    # row's read is the hut's write.
    reached = [preserved(flag) for flag in (["--preserve-fds", "1"], [])]
    row("enter: with --preserve-fds 1 the command's descriptor 3 is the "
        "caller's, a pipe its write reaches; without it, nothing does",
        reached[0][0] == "through" and reached[1][0] == "",
        f"(read, exit) with, without: {reached}")
    warn_rows()


def preserved(flag):
    """What `echo through >&3` in the hut writes to the pipe that is
    descriptor 3 of the moathut run, and the run's status."""
    r, w = os.pipe()
    try:
        got = run(["sh", "-c", f'exec "$@" 3>&{w}', "sh", *TOOL, "enter",
                   HUT, *flag, "--", "sh", "-c", "echo through >&3"],
                  check=False, pass_fds=(w,), cwd=RIG, env=TOOL_ENV,
                  stdin=subprocess.DEVNULL, timeout=180)
    finally:
        os.close(w)
    data = b""
    while select.select([r], [], [], 10)[0]:
        part = os.read(r, 4096)
        if not part:
            break
        data += part
    os.close(r)
    return data.decode().strip(), got.returncode


def warn_rows():
    say("warn")
    # A shell enter refused to open warns of nothing.
    entered = [hut("enter", HUT, *root, "--", *SHELL_PS1)
               for root in ([], ["--root"])]
    said = [got.stderr for got in entered]
    mark = (STATE / "netns").read_text().strip() \
        if (STATE / "netns").exists() else None
    own = exec_in(["readlink", "/proc/self/ns/net"]).stdout.strip()
    pid = infra_pid()
    infra = run(["podman", "unshare", "readlink", f"/proc/{pid}/ns/net"],
                check=False).stdout.strip() if pid else None
    row("warn: no shell enter opens warns, as the user or as root, and the "
        "namespace the hut reads is its own",
        all(got.returncode == 0 for got in entered)
        and not any(NOT_PROTECTED in s for s in said)
        and mark is not None and mark == own == infra,
        f"enter rc={[got.returncode for got in entered]}; warned: "
        f"{[NOT_PROTECTED in s for s in said]}; mark {mark!r}, "
        f"inside {own!r}, infra {infra!r}")
    said, ps1 = interactive("--privileged")
    row("warn: nor does one podman exec --privileged opens, whose prompt "
        "is the hut's own: it cannot change the rules (held's rows)",
        NOT_PROTECTED not in said and f"\u2b22 {HUT}" in ps1
        and "UNPROTECTED" not in ps1,
        f"stderr {said.strip()[-200:]!r}; PS1 {ps1!r}")


def held_rows():
    """What Ptyxis opens a container's tab with, `podman exec
    --privileged`: root with every capability, in the hut's user
    namespace, which does not own the network namespace."""
    say("held")
    refused = {}
    for words in (["link", "add", "moatery-rig1", "type", "dummy"],
                  ["link", "set", "lo", "down"]):
        got = run(["podman", "exec", "--privileged", "--user", "0", HUT,
                   "ip", *words], check=False, timeout=30)
        refused[" ".join(words[:2])] = (
            got.returncode != 0 and "Operation not permitted" in got.stderr)
        if got.returncode == 0:
            run(["podman", "exec", "--privileged", "--user", "0", HUT, "ip",
                 *(["link", "del", "moatery-rig1"] if "add" in words
                   else ["link", "set", "lo", "up"])], check=False)
    row("held: a shell podman exec --privileged opens, as root, is refused "
        "`ip link add` and `ip link set lo down`",
        all(refused.values()), f"refused: {refused}")
    # The image has no nft: the host's, with the credentials that exec
    # gives, root with every capability in the hut's user namespace.
    pid = infra_pid()
    flush = run(["podman", "unshare", "nsenter", "-t", str(pid), "-U", "-n",
                 "nft", "flush", "ruleset"], check=False, timeout=30)
    found = tables(pid)
    row("held: root with every capability in the hut's user namespace is "
        "refused `nft flush ruleset`, and the rules are still there",
        flush.returncode != 0 and "Operation not permitted" in flush.stderr
        and RULES <= found,
        f"rc={flush.returncode} {flush.stderr.strip()[-160:]}; "
        f"{sorted(found) or 'no tables'}")
    if not RULES <= found:
        say("  the rules are gone: the hut stopped and entered to load "
            "them again")
        before = len(starts())
        hut("stop", HUT)
        hut("enter", HUT, "--", "true")
        await_start(before)
    stock = "moatery-rig-stock"
    run(["podman", "pod", "rm", "-f", "-i", stock], check=False)
    made = run(["podman", "pod", "create", "--name", stock,
                "--userns=keep-id", "--network", "pasta",
                "--share-parent=false"], check=False, timeout=120)
    run(["podman", "pod", "start", stock], check=False, timeout=120)
    infra = run(["podman", "pod", "inspect", stock, "--format",
                 "{{.InfraContainerID}}"], check=False).stdout.strip()
    sandbox = run(["podman", "inspect", "--format",
                   "{{.NetworkSettings.SandboxKey}}", infra],
                  check=False).stdout.strip()
    theirs = pasta_words(sandbox) if sandbox else None
    ours = pasta_words(NAMESPACE)
    run(["podman", "pod", "rm", "-f", "-i", stock], check=False, timeout=120)
    row("held: the hut's pasta has the arguments podman gives a pod's",
        made.returncode == 0 and theirs is not None and ours == theirs,
        f"podman's: {theirs}; the hut's: {ours}"
        + (f"; {made.stderr.strip()[-160:]}" if made.returncode else ""))


def seccomp_probe(*podman_exec, name=HUT):
    """The probe's errnos, run by `podman exec` in the hut `name`."""
    got = run(["podman", "exec", *podman_exec, name, "python3",
               f"{INSIDE}/{SECCOMP_PROBE}"], check=False, timeout=60)
    try:
        return json.loads(got.stdout)
    except ValueError:
        return {"rc": got.returncode, "stderr": got.stderr.strip()[-200:]}


def stock_probe(*podman_run):
    """The probe's errnos in a plain container of the hut's image."""
    got = run(["podman", "run", "--rm", "--network", "none", "--userns",
               "keep-id", "--user", USER, *podman_run, "-v",
               f"{HUT_HOME / SECCOMP_PROBE}:/probe:ro,z", IMAGE, "python3",
               "/probe"], check=False, timeout=120)
    try:
        return json.loads(got.stdout)
    except ValueError:
        return {"rc": got.returncode, "stderr": got.stderr.strip()[-200:]}


def differing(got, want):
    return {k: got.get(k) for k in want if got.get(k) != want[k]}


def allowed_outright(doc, held):
    """The calls doc allows on this machine, to a process holding the
    capabilities held, whatever their arguments."""
    names = set()
    for entry in doc["syscalls"]:
        inc, exc = entry.get("includes", {}), entry.get("excludes", {})
        if entry["action"] == "SCMP_ACT_ALLOW" and not entry.get("args") \
                and (not inc.get("caps") or held & set(inc["caps"])) \
                and (not inc.get("arches") or SECCOMP_ARCH in inc["arches"]) \
                and not held & set(exc.get("caps", ())) \
                and SECCOMP_ARCH not in exc.get("arches", ()):
            names.update(entry["names"])
    return names


def vsock_masked(doc):
    """Whether doc refuses a vsock by the family's low 32 bits, as the
    kernel reads it, and so whatever the upper half holds."""
    return any(
        entry["action"] == "SCMP_ACT_ERRNO" and "socket" in entry["names"]
        and {"index": 0, "op": "SCMP_CMP_MASKED_EQ", "value": 0xFFFFFFFF,
             "valueTwo": 40} in entry.get("args", ())
        for entry in doc["syscalls"])


def seccomp_drift():
    """Where the host's default and strict differ beyond what strict
    narrows and widens. A report, not a row: it compares two files, and
    a difference is for a person to weigh, not a defect. Calls allowed
    on a condition of their arguments are not compared."""
    try:
        default = json.loads(Path(PODMAN_SECCOMP).read_text())
    except (OSError, ValueError) as e:
        say(f"  drift: no default to compare: {e}")
        return
    owner = run(["rpm", "-qf", PODMAN_SECCOMP], check=False)
    held = {f"CAP_{c}" for c in CAPABILITIES}
    theirs = allowed_outright(default, held)
    ours = allowed_outright(profile("strict"), held)
    say(f"  drift from {PODMAN_SECCOMP} "
        f"({owner.stdout.strip() if owner.returncode == 0 else 'no package'}"
        "), beyond what strict narrows and widens:")
    say("    the default allows, strict refuses: "
        f"{', '.join(sorted(theirs - ours - NARROWED)) or 'nothing'}")
    say("    strict allows, the default does not: "
        f"{', '.join(sorted(ours - theirs - WIDENED)) or 'nothing'}")


def seccomp_rows():
    """docs/MOATHUT.md's profile, by errno: in a stock container the probe's
    arguments reach the kernel, in the hut the filter answers first."""
    say("seccomp")
    seccomp_drift()
    (HUT_HOME / SECCOMP_PROBE).write_text(SECCOMP_SCRIPT)
    global audit_mark
    audit_mark = audit_size()
    reached = (ACCEPTED_AVC, VSOCK_AVC)
    stock = stock_probe()
    upper = stock.get("vsock, upper bit")
    try:
        masked = vsock_masked(json.loads(Path(PODMAN_SECCOMP).read_text()))
    except (OSError, ValueError, KeyError, TypeError):
        masked = None
    filter_row(
        "seccomp: under podman's default, every call the probe makes "
        "reaches the kernel but a vsock, and a vsock with an upper bit "
        + ("set is refused too, as the default masks the family"
           if masked else "set reaches it, as the default does not mask "
           "the family"),
        masked is not None
        and not differing(stock, {**SECCOMP_KERNEL, **SECCOMP_ALLOWED})
        and stock.get("vsock") == "EPERM"
        and (upper == "EPERM" if masked
             else upper not in (None, "EPERM", "ENOSYS")),
        f"differing: {differing(stock, SECCOMP_KERNEL)}; vsock "
        f"{stock.get('vsock')}, with an upper bit {upper}; the default "
        f"masks the family: {masked}", reached)
    bare = stock_probe("--security-opt", "seccomp=unconfined")
    filter_row(
        "seccomp: with no filter, io_uring and a handle open, which "
        "podman's default refuses too, reach the kernel",
        not differing(bare, SECCOMP_UNFILTERED),
        f"differing: {differing(bare, SECCOMP_UNFILTERED)}", reached)
    mine = seccomp_probe("--user", USER)
    filter_row(
        "seccomp: the hut's user is refused, by the profile, a namespace, "
        "a mount, ptrace, the keyring, io_uring, a handle open, a vsock "
        "however its family is written, an RDS, an SCTP, an xfrm, a "
        "generic netlink and a sock_diag socket, and a line discipline "
        "however its ioctl is written, and no vsock reaches the kernel",
        not differing(mine, SECCOMP_REFUSED),
        f"differing: {differing(mine, SECCOMP_REFUSED)}")
    row("seccomp: and what a hut does reaches the kernel: a thread, an "
        "unshare of nothing new, an inet and a netlink route socket, and "
        "an ioctl, sign-extended as well",
        not differing(mine, SECCOMP_ALLOWED),
        f"differing: {differing(mine, SECCOMP_ALLOWED)}")
    root = seccomp_probe("--privileged", "--user", "0")
    filter_row(
        "seccomp: a shell podman exec --privileged opens, as root, is "
        "refused every one of them as well, and no vsock reaches the "
        "kernel",
        not differing(root, SECCOMP_REFUSED),
        f"differing: {differing(root, SECCOMP_REFUSED)}")


def home_rows(tag):
    say("home")
    seen = exec_in(["sh", "-c",
                    f'test -e "{MARKER}" && echo present || echo absent; '
                    f'echo {tag} > "{INSIDE}/{WRITTEN}"']).stdout.strip()
    row("home: a file in the user's own home is not in the hut",
        seen == "absent" and MARKER.exists(),
        f"{MARKER.name} inside: {seen}; on the host: {MARKER.exists()}")
    on_host = HUT_HOME / WRITTEN
    wrote = on_host.exists() and on_host.read_text().strip() == tag
    row("home: a file written in it is in the hut's home on the host, "
        "not the user's",
        wrote and not (HOME / WRITTEN).exists(),
        f"in the hut's home: {wrote}; in the user's: "
        f"{(HOME / WRITTEN).exists()}")

    between = [f"{INSIDE}/{d}" for d in PROJECT.relative_to(HOME).parents
               if d != Path(".")]
    wrote = exec_in(["sh", "-c", "; ".join(
        f'touch "{d}/{WRITTEN}"; echo $?' for d in between)])
    row("home: the directories between it and a mount in it are the "
        "user's", wrote.stdout.split() == ["0"] * len(between),
        f"touch in {between}: {wrote.stdout.split()} "
        f"{wrote.stderr.strip()}")

    say("mount")
    got = exec_in(["sh", "-c", f'cat "{READONLY_AT}/file"; '
                   f'touch "{READONLY_AT}/x" 2>&1; echo "rc=$?"'])
    lines = got.stdout.splitlines()
    row("mount: a :ro mount is at the DST it was given, and read-only",
        lines[:1] == [tag] and "Read-only file system" in got.stdout
        and lines[-1:] != ["rc=0"], f"{lines}")

    say("hosts")
    inside = exec_in(["cat", "/etc/hosts"]).stdout
    host = Path("/etc/hosts").read_text()
    row("hosts: the host's hosts file, with the rig's line, is not the hut's",
        HOSTS_MARK in host and HOSTS_MARK not in inside,
        f"the line on the host: {HOSTS_MARK in host}; in the hut: "
        f"{HOSTS_MARK in inside}")
    named = [ln.split()[1:] for ln in inside.splitlines()
             if ln.split() and not ln.startswith("#")]
    podmans = {"host.containers.internal", "host.docker.internal", HUT}
    row("hosts: podman's own names are not in the hut's hosts file",
        not podmans & {n for names in named for n in names},
        f"names in the hut's hosts file: {named}")
    resolver = next((ln.split()[1] for ln in
                     exec_in(["cat", "/etc/resolv.conf"]).stdout.splitlines()
                     if ln.startswith("nameserver")), "169.254.1.1")
    # A fresh write first, so anything asked before the lookup is in it.
    before = riglib.await_status(RESOLVE_STATUS.read_text, time.time()) or {}
    asked = time.time()
    got = exec_in(["python3", "-c", SELF_LOOKUP, HUT]).stdout.split()
    say("hosts: waiting for the responder's next status write")
    after = riglib.await_status(RESOLVE_STATUS.read_text, asked) or {}
    who = _who_answered(got, named, _asked(before), _asked(after))
    row("hosts: getaddrinfo of the hut's name in the hut is answered by "
        "the image's myhostname, with addresses the hut can bind",
        who == "myhostname",
        f"{HUT}: {got}; answered by {who}; responder asked "
        f"{_asked(before)} -> {_asked(after)}")
    before = _static_count(after)
    asked = time.time()
    mapped = exec_in(["python3", "-c", riglib.DNS_LOOKUP, resolver, HUT,
                      "A", "udp"]).stdout.strip()
    host_internal = exec_in(["getent", "ahostsv4",
                             "host.containers.internal"]).stdout.split()[:1]
    say("hosts: waiting for the responder's next status write")
    after = riglib.await_status(RESOLVE_STATUS.read_text, asked) or {}
    row("hosts: asked directly, as an image without myhostname would, the "
        "responder answers the hut's name from its static map",
        mapped == "127.0.0.1" and _static_count(after) > before,
        f"A {HUT} to {resolver}: {mapped!r}; queries.static {before} -> "
        f"{_static_count(after)}")
    counted = after.get("unlisted_names", {})
    row("hosts: host.containers.internal is the responder's, and unlisted",
        host_internal == [riglib.ANSWER]
        and "host.containers.internal" in counted,
        f"-> {host_internal}; unlisted_names={counted}")


# Each IPv4 address getaddrinfo gives the name, as bound:A or OSError:A.
SELF_LOOKUP = r"""
import socket, sys
for a in sorted({ai[4][0] for ai in socket.getaddrinfo(
        sys.argv[1], None, socket.AF_INET)}):
    s = socket.socket()
    try:
        s.bind((a, 0))
        print("bound:" + a)
    except OSError as exc:
        print(type(exc).__name__ + ":" + a)
"""


def _who_answered(got, named, asked_before, asked_after):
    """The hosts file if it names the hut; the responder if it was asked
    and answered from its static map; myhostname if the responder was
    not asked and every address is one the hut has."""
    addrs = [a.split(":", 1)[1] for a in got]
    if any(HUT in names for names in named):
        return "the hosts file"
    if asked_after > asked_before:
        return ("the responder's static map" if addrs == ["127.0.0.1"]
                else "the responder")
    if addrs and all(a.startswith("bound:") for a in got):
        return "myhostname"
    return "nobody"


def _asked(status):
    return sum(status.get("queries", {}).values())


def _static_count(status):
    return status.get("queries", {}).get("static", 0)


def cp_rows(tag, unguarded):
    say("cp")
    env = None
    if unguarded:
        env = {"PYTHONPATH": ":".join(filter(None, (
            str(CP_UNGUARDED), TOOL_ENV.get("PYTHONPATH"))))}
        say("  cp copies on the host side, as asked")
    CP_SOURCE.write_text(tag + "\n")
    CP_VICTIM.write_text("host's\n")
    exec_in(["ln", "-sfn", str(CP_VICTIM), f"{INSIDE}/{PLANTED}"])
    shutil.copyfile(CP_SOURCE, HUT_HOME / PLANTED)
    reached = CP_VICTIM.read_text()
    row("cp: premise: a plain copy on the host into the hut's home "
        "follows a link the hut left there and overwrites the host file",
        reached == tag + "\n", f"the host's file reads {reached!r}")
    CP_VICTIM.write_text("host's\n")
    copied = hut("cp", str(CP_SOURCE), f"{HUT}:{PLANTED}", env=env)
    inside = exec_in(["cat", f"{INSIDE}/{PLANTED}"]).stdout
    victim = CP_VICTIM.read_text()
    row("cp: moathut cp to the same link leaves the host file alone, and "
        "the copy lands in the hut",
        copied.returncode == 0 and victim == "host's\n"
        and inside == tag + "\n",
        f"rc={copied.returncode} {copied.stderr.strip()[-160:]!r}; the "
        f"host's file {victim!r}; in the hut {inside!r}")
    level, label = hut_level(), label_of(HUT_HOME / PLANTED)
    row("cp: the copy is labelled at the hut's level, so the hut's own "
        "tar wrote it",
        bool(level) and label == f"system_u:object_r:container_file_t:"
        f"{level}", f"level {level}; {PLANTED} {label!r}")
    exec_in(["rm", "-f", f"{INSIDE}/{PLANTED}"])

    exec_in(["sh", "-c", f'mkdir -p "{INSIDE}/{MADE}" && echo {tag} > '
             f'"{INSIDE}/{MADE}/file" && ln -sfn file "{INSIDE}/{MADE}/link"'])
    shutil.rmtree(CP_OUT, ignore_errors=True)
    CP_OUT.mkdir()
    out = hut("cp", f"{HUT}:{MADE}", str(CP_OUT), env=env)
    got = CP_OUT / MADE
    arrived = {p.name: (p.is_symlink(), p.read_text())
               for p in got.iterdir()} if got.is_dir() else {}
    beside = sorted(p.name for p in CP_OUT.iterdir())
    row("cp: copying out, a directory arrives whole, a link in it as a "
        "copy of the file it points to",
        out.returncode == 0 and beside == [MADE] and arrived == {
            "file": (False, tag + "\n"), "link": (False, tag + "\n")},
        f"rc={out.returncode} {out.stderr.strip()[-160:]!r}; {beside}; "
        f"{arrived}")

    sent = subprocess.run([sys.executable, str(CP_SENDING)],
                          capture_output=True, timeout=30).stdout
    premise = RIG / "hut-cp-premise"
    shutil.rmtree(premise, ignore_errors=True)
    premise.mkdir()
    (premise / "victim").write_text("host's\n")
    with tarfile.open(fileobj=io.BytesIO(sent)) as archive:
        archive.extractall(premise, filter="data")
    reached = (premise / "victim").read_text()
    shutil.rmtree(premise)
    row("cp: premise: the fake tar's archive, unpacked with tarfile's "
        "data filter alone, overwrites a host file next to the "
        "destination",
        reached == "theirs\n", f"the file reads {reached!r}")
    victim = CP_OUT / "victim"
    victim.write_text("host's\n")
    (HUT_HOME / ".moatery-rig-tar").write_text(SENDING_TAR)
    sudo_in(["install", "-m", "755", f"{INSIDE}/.moatery-rig-tar", FAKE_TAR])
    try:
        taken = hut("cp", f"{HUT}:{SENT}", str(CP_OUT), env=env)
    finally:
        sudo_in(["rm", "-f", FAKE_TAR])
        (HUT_HOME / ".moatery-rig-tar").unlink(missing_ok=True)
    x = CP_OUT / SENT / "x"
    left = victim.read_text()
    row("cp: from a hut whose fake tar sends that archive, moathut cp "
        "leaves the host file alone and skips the link",
        taken.returncode == 0 and left == "host's\n"
        and not x.is_symlink() and x.exists() and x.read_text() ==
        "theirs\n" and "a link; not taken" in taken.stderr,
        f"rc={taken.returncode} {taken.stderr.strip()[-200:]!r}; the file "
        f"reads {left!r}; x is a link: {x.is_symlink()}")

    shutil.rmtree(CP_STEERED, ignore_errors=True)
    CP_STEERED.mkdir()
    exec_in(["ln", "-sfn", str(CP_STEERED), f"{PROJECT}/out"])
    (PROJECT / "out" / "probe").write_text(tag + "\n")
    landed = sorted(os.listdir(CP_STEERED))
    row("cp: premise: the hut leaves a link in the shared project, and a "
        "host write into it lands where the link points",
        landed == ["probe"], f"{CP_STEERED.name}: {landed}")
    (CP_STEERED / "probe").unlink(missing_ok=True)
    steered = hut("cp", f"{HUT}:{MADE}", f"{PROJECT}/out/", env=env)
    landed = sorted(os.listdir(CP_STEERED))
    row("cp: moathut cp out into the shared project is refused, and "
        "nothing lands where the hut's link points",
        steered.returncode == 1 and "where a hut can write" in
        steered.stderr and landed == [],
        f"rc={steered.returncode} {steered.stderr.strip()[-160:]!r}; "
        f"{CP_STEERED.name}: {landed}")
    fetched = hut("cp", str(SUBDIR / "file"), f"{HUT}:", env=env)
    inside = exec_in(["test", "-e", f"{INSIDE}/file"]).returncode == 0
    row("cp: moathut cp in from the shared project is refused, and "
        "nothing reaches the hut",
        fetched.returncode == 1 and "where a hut can write" in
        fetched.stderr and not inside,
        f"rc={fetched.returncode} {fetched.stderr.strip()[-160:]!r}; in "
        f"the hut: {inside}")
    exec_in(["rm", "-f", f"{PROJECT}/out", f"{INSIDE}/file"])


def reserve_rows(unreserved):
    say("cp reserve")
    env = None
    if unreserved:
        env = {"PYTHONPATH": ":".join(filter(None, (
            str(CP_UNRESERVED), TOOL_ENV.get("PYTHONPATH"))))}
        say("  cp keeps no reserve, as asked")
    RESERVE_MOUNT.mkdir(exist_ok=True)
    riglib.sudo(["mount", "-t", "tmpfs", "-o",
                 f"size={RESERVE_MIB}m,mode=0700,uid={os.getuid()},"
                 f"gid={os.getgid()}", "moatery-rig", str(RESERVE_MOUNT)])
    try:
        st = os.statvfs(RESERVE_MOUNT)
        free = st.f_bavail * st.f_frsize
        row("cp reserve: premise: the destination has more free than cp's "
            "reserve, and less than the reserve and the hut's big file",
            RESERVE_BYTES <= free < RESERVE_BYTES + RESERVE_BIG_BYTES,
            f"{free >> 20} MiB free; reserve {RESERVE_BYTES >> 20} MiB; "
            f"file {RESERVE_BIG_BYTES >> 20} MiB")
        made = exec_in(["sh", "-c",
                        f'head -c {1 << 20} /dev/urandom > '
                        f'"{INSIDE}/{RESERVE_SMALL}" && head -c '
                        f'{RESERVE_BIG_BYTES} /dev/zero > '
                        f'"{INSIDE}/{RESERVE_BIG}"'], timeout=120)
        small = hut("cp", f"{HUT}:{RESERVE_SMALL}", str(RESERVE_MOUNT),
                    env=env)
        took = RESERVE_MOUNT / RESERVE_SMALL
        size = took.stat().st_size if took.exists() else None
        row("cp reserve: control: a 1 MiB file out to it is taken",
            made.returncode == 0 and small.returncode == 0
            and size == 1 << 20,
            f"made rc={made.returncode}; rc={small.returncode} "
            f"{small.stderr.strip()[-160:]!r}; size {size}")
        took.unlink(missing_ok=True)
        big = hut("cp", f"{HUT}:{RESERVE_BIG}", str(RESERVE_MOUNT),
                  env=env, timeout=300)
        left = sorted(os.listdir(RESERVE_MOUNT))
        row("cp reserve: a file that would take the destination into the "
            "reserve is refused as nearly full, and nothing of it is left",
            big.returncode == 1 and "nearly full" in big.stderr
            and left == [],
            f"rc={big.returncode} {big.stderr.strip()[-200:]!r}; left "
            f"{left}")
    finally:
        exec_in(["rm", "-f", f"{INSIDE}/{RESERVE_SMALL}",
                 f"{INSIDE}/{RESERVE_BIG}"])
        riglib.sudo(["umount", str(RESERVE_MOUNT)], check=False)


def dns_rows():
    resolv = exec_in(["cat", "/etc/resolv.conf"]).stdout
    resolver = next((ln.split()[1] for ln in resolv.splitlines()
                     if ln.startswith("nameserver")), "169.254.1.1")
    riglib.dns_rows(
        lambda argv: exec_in(["python3", "-c", riglib.DNS_LOOKUP,
                              *argv]).stdout.strip(),
        resolver, riglib.ANSWER, RESOLVE_STATUS.read_text)


def drop_rows():
    say("silent drop")
    before = counter("dropped", "bytes")
    sent = exec_in(["python3", "-c", UDP_SEND, *FILTERED_UDP,
                    str(riglib.SILENT_SIZE)]).stdout.strip()
    moved = counter("dropped")
    grew = counter("dropped", "bytes") - before
    row("silent: a filtered UDP send returns rc=0, and is dropped",
        sent == "sent" and before >= 0 and grew >= riglib.SILENT_SIZE,
        f"send={sent!r}, dropped counter +{grew} bytes")

    say("quic")
    before = counter("quic")
    sent = exec_in(["python3", "-c", UDP_SEND, *QUIC_UDP]).stdout.strip()
    counted, dropped = counter("quic"), counter("dropped")
    row("quic: a UDP send to 443 is counted as quic, and dropped",
        sent == "sent" and before >= 0 and counted == before + 1
        and dropped > moved,
        f"send={sent!r}, quic counter {before} -> {counted}, "
        f"dropped counter {moved} -> {dropped}")

    say("ssh")
    got = exec_in(["python3", "-c", CONNECT, SSH]).stdout.strip()
    after = counter("dropped")
    row("ssh: a TCP connect to port 22 times out, and is dropped",
        got == "TimeoutError" and dropped >= 0 and after > dropped,
        f"connect {SSH}: {got!r}, dropped counter {dropped} -> {after}")


def request_rows():
    for who, prefix, label in (("the user", [], "listed"),
                               ("root, by sudo,", ["sudo", "-n"], "root")):
        say(f"{label}: as {who.rstrip(',')}")
        nonce = os.urandom(8).hex()
        path = f"/{label}/{nonce}"
        got = exec_in([*prefix, *CURL, f"https://{PROVIDER}{path}"])
        ok, detail = served(path, got.stdout.strip())
        row(f"{label}: {who} reaches the brokered host through the "
            "inspector and the broker", ok, f"{detail} {got.stderr.strip()}")
        # Refused after the handshake, before the request is read: the
        # record has no path, and is the one more for the host.
        before = len(refusals())
        got = exec_in([*prefix, *CURL, f"https://{UNLISTED}/"])
        new = await_(lambda: refusals()[before:], 5)
        row(f"{'unlisted' if label == 'listed' else label}: {who} gets the "
            f"inspector's 403 for {UNLISTED}, and the record says why",
            got.stdout.strip() == "403" and len(new) == 1
            and new[0].get("decision") == "blocked"
            and new[0].get("reason") == DROP_BLOCKED
            and new[0].get("rule") == "default"
            and new[0].get("upstream") is None,
            f"http={got.stdout.strip()!r} {got.stderr.strip()}; new "
            f"records: {new}")


def body_request(url, method, size):
    return exec_in(["python3", "-c", BODY_REQUEST, url, method,
                    str(size)]).stdout.strip()


def stub_saw(path):
    return f" {path} " in STUB_LOG.read_text()


def put_to(path):
    """The answer to a PUT with no body to the provider at `path`."""
    return exec_in([*CURL, "-X", "PUT",
                    f"https://{PROVIDER}{path}"]).stdout.strip()


def refused_rows():
    for host, method, path, why in (
            (PROVIDER, "PUT", f"/refused/{os.urandom(8).hex()}",
             "no rule allows"),
            (UNLISTED, "POST", "/", "the inspector refuses after the "
             "handshake")):
        say(f"refused: a {method} with a body to {host}")
        got = [body_request(f"https://{host}{path}", method, size)
               for size in REFUSED_SIZES for _ in range(REFUSED_TRIES)]
        unreached = host != PROVIDER or not stub_saw(path)
        row(f"refused: a {method} with a body to {host}, which {why}, gets "
            "its 403 every time, never a reset"
            + (", and never reaches the stub" if host == PROVIDER else ""),
            all(g == "403" for g in got) and unreached,
            f"{len(got)} requests of {REFUSED_SIZES} bytes: {got}; the stub "
            f"{'never saw' if unreached else 'saw'} {path}")


READ_PREFIX = "/method-get"


def split_refused(path, code):
    """(whether a request at `path` was refused 403 as readings decided
    differently, unseen by the stub; its record; the detail)."""
    rec = await_(lambda: record_for(path), 5)
    seen = stub_saw(path)
    return (code == "403" and not seen and rec is not None
            and rec.get("reason") == DROP_READINGS_SPLIT), rec, (
        f"http={code!r}; the stub {'saw' if seen else 'never saw'} it; "
        "record: " + (f"{rec.get('status')} {rec.get('reason')} "
                      f"rule={rec.get('rule')!r} "
                      f"split={rec.get('rule_split')!r} "
                      f"override={rec.get('method_override')!r}" if rec
                      else "none"))


def method_rows():
    say("method: a request's method readings")
    head = [*CURL, "--head"]
    path = f"/method-head/{os.urandom(8).hex()}"
    got = exec_in([*head, f"https://{PROVIDER}{path}"])
    row("method: a HEAD to the provider is served",
        *served(path, got.stdout.strip()))

    blocked = hut("rule", "block", HUT, PROVIDER, "--method", "GET",
                  "--path", f"{READ_PREFIX}/*")
    # An inspector the block restarted names it at its start.
    held = await_(lambda: status_digest() == policy_digest(), 10)
    row("method: block writes a GET block on a prefix, and the inspector "
        "holds it",
        blocked.returncode == 0 and held,
        f"rc={blocked.returncode} {blocked.stderr.strip()[-200:]!r}; "
        f"the inspector {'holds' if held else 'does not hold'} it")
    path = f"{READ_PREFIX}/{os.urandom(8).hex()}"
    got = exec_in([*head, f"https://{PROVIDER}{path}"])
    ok, _rec, detail = split_refused(path, got.stdout.strip())
    row("method: a HEAD under the GET block is refused 403, as readings "
        "decided differently, and never reaches the stub", ok, detail)

    allowed = hut("rule", "allow", HUT, PROVIDER, "--method", "HEAD",
                  "--path", f"{READ_PREFIX}/*", "--credential", CREDENTIAL)
    path = f"{READ_PREFIX}/{os.urandom(8).hex()}"
    got = exec_in([*head, f"https://{PROVIDER}{path}"])
    ok, detail = served(path, got.stdout.strip())
    rec = record_for(path) or {}
    row("method: with a HEAD rule as specific as the block, that HEAD is "
        "served, by the HEAD rule alone",
        allowed.returncode == 0 and ok
        and rec.get("rule") == f"HEAD {PROVIDER} {READ_PREFIX}/*"
        and rec.get("rule_split") is None,
        f"rc={allowed.returncode}; {detail}; rule={rec.get('rule')!r} "
        f"split={rec.get('rule_split')!r}")

    post = [*CURL, "-X", "POST", "--data", "x"]
    path = f"/method-override/{os.urandom(8).hex()}"
    got = exec_in([*post, "-H", "X-HTTP-Method-Override: DELETE",
                   f"https://{PROVIDER}{path}"])
    ok, rec, detail = split_refused(path, got.stdout.strip())
    row("method: a POST overridden to DELETE, which no rule allows, is "
        "refused 403, as readings decided differently, and never reaches "
        "the stub", ok, detail)
    row("method: and its record names the override and the rule that "
        "split",
        rec is not None and rec.get("method_override") == ["DELETE"]
        and rec.get("rule") is not None
        and rec.get("rule_split") is not None
        and rec.get("rule") != rec.get("rule_split"), detail)
    path = f"/method-override/{os.urandom(8).hex()}"
    got = exec_in([*post, f"https://{PROVIDER}{path}"])
    row("method: the same POST with no override is served",
        *served(path, got.stdout.strip()))


def explain(*args):
    got = hut("explain", HUT, *args)
    return got.returncode, got.stdout + got.stderr


def explain_json(*args):
    """explain --json's exit status and object; where it printed none,
    an object holding what it said."""
    got = hut("explain", HUT, *args, "--json")
    try:
        return got.returncode, json.loads(got.stdout)
    except ValueError:
        return got.returncode, {
            "unparsed": (got.stdout + got.stderr).strip()[-200:]}


def decision_of(doc):
    return (doc.get("request") or {}).get("decision") or {}


def explain_rows():
    say("explain")
    nonce = os.urandom(8).hex()
    put_path, get_path = f"/explain/put/{nonce}", f"/explain/get/{nonce}"

    rc, said = explain(PROVIDER, "--method", "PUT", "--path", put_path)
    code = body_request(f"https://{PROVIDER}{put_path}", "PUT", 1)
    row("explain: says default blocks a PUT to the provider, and the "
        "inspector does",
        rc == 0 and f"request     PUT {put_path}" in said
        and f"blocked, 403: {DROP_BLOCKED}" in said
        and code == "403" and not stub_saw(put_path)
        and "inspector " not in said,
        f"rc={rc}; http={code!r}; {said.strip()!r}")

    rc, said = explain(PROVIDER, "--path", get_path)
    code = exec_in([*CURL, f"https://{PROVIDER}{get_path}"]).stdout.strip()
    ok, detail = served(get_path, code)
    row("explain: says a GET to the provider is allowed under the "
        "credential the broker attaches, and it is served so",
        rc == 0 and f"request     GET {get_path}" in said
        and f"allowed, keyed with {CREDENTIAL}" in said
        and f"credential  {CREDENTIAL}, which the broker attaches" in said
        and ok, f"rc={rc}; {detail}; {said.strip()!r}")

    rc, said = explain(UNLISTED, "--path", "/")
    code = exec_in([*CURL, f"https://{UNLISTED}/"]).stdout.strip()
    row(f"explain: says no rule matches {UNLISTED}, so default blocks it, "
        "and the inspector does",
        rc == 0 and "rules       none match it, so default decides" in said
        and "listed      no" in said
        and f"blocked, 403: {DROP_BLOCKED}" in said
        and code == "403", f"rc={rc}; http={code!r}; {said.strip()!r}")

    put_path_json = f"/explain/put-json/{nonce}"
    rc, got = explain_json(PROVIDER, "--method", "PUT", "--path",
                           put_path_json)
    code = put_to(put_path_json)
    decision = decision_of(got)
    default = next((r.get("name") for r in got.get("rules", [])
                    if r.get("default")), None)
    row("explain --json: decides a PUT to the provider the default's 403, "
        "and the inspector does",
        rc == 0 and decision.get("action") == "block"
        and decision.get("status") == 403
        and decision.get("reason") == DROP_BLOCKED
        and default is not None and decision.get("rule") == default
        and got.get("inspector_differs") == []
        and code == "403" and not stub_saw(put_path_json),
        f"rc={rc}; http={code!r}; decision {decision}; inspector_differs "
        f"{got.get('inspector_differs')}; {got.get('unparsed', '')!r}")

    get_path_json = f"/explain/get-json/{nonce}"
    rc, got = explain_json(PROVIDER, "--path", get_path_json)
    code = exec_in([*CURL, f"https://{PROVIDER}{get_path_json}"]
                   ).stdout.strip()
    ok, detail = served(get_path_json, code)
    decision = decision_of(got)
    row("explain --json: decides a GET to the provider allowed, keyed with "
        "the credential the broker can attach, and it is served so",
        rc == 0 and decision.get("action") == "allow"
        and decision.get("keyed") is True
        and decision.get("credential") == CREDENTIAL
        and got.get("credential") == {"id": CREDENTIAL, "error": None}
        and ok,
        f"rc={rc}; {detail}; decision {decision}; credential "
        f"{got.get('credential')}; {got.get('unparsed', '')!r}")

    policy = CONFIG / "policy.json"
    kept = policy.read_bytes()
    doc = json.loads(kept)
    doc["rules"] = [*doc["rules"], _allow_rule(PROVIDER, "PUT", CREDENTIAL)]
    policy.write_text(json.dumps(doc, indent=2) + "\n")
    try:
        rc, said = explain(PROVIDER, "--method", "PUT", "--path", put_path)
        rc_json, got = explain_json(PROVIDER, "--method", "PUT", "--path",
                                    put_path)
        code = body_request(f"https://{PROVIDER}{put_path}", "PUT", 1)
    finally:
        policy.write_bytes(kept)
    row("explain: with the policy changed on disk and not reloaded, it "
        "judges by the disk's and says the inspector holds another, which "
        "still refuses the PUT",
        rc == 0 and f"allowed, keyed with {CREDENTIAL}" in said
        and "inspector   holds other policy than the hut's" in said
        and code == "403" and not stub_saw(put_path),
        f"rc={rc}; http={code!r}; {said.strip()!r}")
    decision = decision_of(got)
    row("explain --json: and its inspector_differs names the policy, and "
        "its decision is the disk's",
        rc_json == 0 and got.get("inspector_differs") == ["policy"]
        and decision.get("action") == "allow"
        and decision.get("credential") == CREDENTIAL,
        f"rc={rc_json}; inspector_differs {got.get('inspector_differs')}; "
        f"decision {decision}; {got.get('unparsed', '')!r}")
    rc, said = explain(PROVIDER)
    row("explain: restored, it says nothing of the inspector",
        rc == 0 and "inspector " not in said, f"rc={rc}; {said.strip()!r}")


def doctor_json():
    """doctor --json's exit status and object, or an object holding what
    it said."""
    got = hut("doctor", HUT, "--json")
    try:
        return got.returncode, json.loads(got.stdout)
    except ValueError:
        return got.returncode, {
            "unparsed": (got.stdout + got.stderr).strip()[-200:]}


def doctor_json_passing():
    got = doctor_json()
    return got if got[0] == 0 else None


def doctor_rows_of(doc):
    """{(check, subject): (verdict, detail)} of the rig hut's rows."""
    found = (doc.get("huts") or [{}])[0].get("rows") or []
    return {(r["check"], r["subject"]): (r["verdict"], r["detail"])
            for r in found}


def doctor_rows():
    """Each fault probed while it holds: the inspector's unit stopped
    with the hut up, and a policy on disk not reloaded; each with the
    workload's own request, which the fault fails or the inspector
    still decides by what it holds."""
    say("doctor")
    nonce = os.urandom(8).hex()
    rc, doc = doctor_json()
    rows = doctor_rows_of(doc)
    code = exec_in([*CURL, f"https://{PROVIDER}/doctor/{nonce}"]
                   ).stdout.strip()
    ok, detail = served(f"/doctor/{nonce}", code)
    row("doctor: a healthy hut exits 0, its policy and CA rows ok, and it "
        "serves a request",
        rc == 0 and doc.get("failed") is False
        and rows.get(("policy", None), ("",))[0] == "ok"
        and rows.get(("ca", None)) == (
            "ok", "the hut trusts the CA the inspector signs with")
        and ok, f"rc={rc}; {detail}; {rows or doc}")

    policy = CONFIG / "policy.json"
    kept = policy.read_bytes()
    doc = json.loads(kept)
    doc["rules"] = [*doc["rules"], _allow_rule(PROVIDER, "PUT", CREDENTIAL)]
    put_path = f"/doctor/put/{nonce}"
    policy.write_text(json.dumps(doc, indent=2) + "\n")
    reload = ["systemctl", "--user", "reload", INSPECT_SERVICE]
    try:
        rc, doc = doctor_json()
        code = body_request(f"https://{PROVIDER}{put_path}", "PUT", 1)
        # The remedy doctor names, run: the disk's policy allows the PUT,
        # so the row failed on a difference that mattered.
        run(reload, check=False)
        await_(doctor_json_passing, 30)
        reloaded = body_request(f"https://{PROVIDER}{put_path}/reloaded",
                                "PUT", 1)
    finally:
        policy.write_bytes(kept)
        run(reload, check=False)
        await_(doctor_json_passing, 30)
    verdict, said = doctor_rows_of(doc).get(("policy", None), ("", ""))
    ok, detail = served(f"{put_path}/reloaded", reloaded)
    row("doctor: with the policy changed on disk and not reloaded, it "
        "fails the policy row, naming the reload, and the inspector still "
        "refuses the PUT; reloaded as it says, the PUT is served",
        rc == 1 and verdict == "fail"
        and f"systemctl --user reload {INSPECT_SERVICE}" in said
        and code == "403" and not stub_saw(put_path) and ok,
        f"rc={rc}; http={code!r}; {verdict} {said!r}; reloaded {detail}; "
        f"{doc.get('unparsed', '')!r}")

    run(["systemctl", "--user", "stop", INSPECT_SERVICE], check=False)
    try:
        rc, doc = doctor_json()
        code = exec_in([*CURL, f"https://{PROVIDER}/doctor/down/{nonce}"]
                       ).stdout.strip()
    finally:
        run(["systemctl", "--user", "start", INSPECT_SERVICE], check=False)
    verdict, said = doctor_rows_of(doc).get(
        ("inspector", INSPECT_SERVICE), ("", ""))
    row("doctor: with the inspector's unit stopped and the hut up, it "
        "fails naming the unit, and the workload's HTTPS fails",
        rc == 1 and verdict == "fail" and INSPECT_SERVICE in said
        and code != "200" and not stub_saw(f"/doctor/down/{nonce}"),
        f"rc={rc}; http={code!r}; {verdict} {said!r}; "
        f"{doc.get('unparsed', '')!r}")
    rc, doc = await_(doctor_json_passing, 30) or doctor_json()
    code = exec_in([*CURL, f"https://{PROVIDER}/doctor/up/{nonce}"]
                   ).stdout.strip()
    ok, detail = served(f"/doctor/up/{nonce}", code)
    row("doctor: the inspector started again, it exits 0 and the hut "
        "serves a request",
        rc == 0 and ok, f"rc={rc}; {detail}; "
        f"{doctor_rows_of(doc) or doc}")


def counter_rows():
    say("counters (waiting for the inspector's next status write)")
    status = riglib.await_status(STATUS.read_text, after=time.time())
    if status is None:
        row("counters: the inspector wrote its status", False,
            f"{STATUS} not updated within 40 s")
        return
    unresolved = status.get("caller_unresolved")
    row("counters: every connection's caller was named",
        unresolved == 0, f"caller_unresolved={unresolved}")
    foreign = status.get("drop_reasons", {}).get(DROP_FOREIGN_CALLER)
    row("counters: nothing was dropped as a foreign caller",
        foreign == 0, f"{DROP_FOREIGN_CALLER!r}: {foreign}")


def invocation(unit):
    return show(unit, "InvocationID")


def proc_status(pid):
    """/proc/PID/status as a dict; empty for no process."""
    try:
        text = Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return {}
    return {k: v.strip() for k, _, v in
            (ln.partition(":") for ln in text.splitlines())}


def core_limit(pid):
    """The soft limit on the process's core, from /proc/PID/limits."""
    try:
        text = Path(f"/proc/{pid}/limits").read_text()
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("Max core file size"):
            return line.split()[4]
    return None


def hardening_rows():
    """What the kernel holds for each unit's main process, not the unit's
    text: a unit that loses its lines, or a manager that drops them, runs
    with no filter."""
    say("hardening")
    for what, service in (("inspector", INSPECT_SERVICE),
                          ("responder", RESOLVE_SERVICE),
                          ("broker", BROKER_SERVICE)):
        pid = show(service, "MainPID")
        status = proc_status(pid)
        row(f"hardening: the {what} runs with no new privileges, under a "
            "seccomp filter",
            status.get("NoNewPrivs") == "1" and status.get("Seccomp") == "2",
            f"pid {pid}: NoNewPrivs {status.get('NoNewPrivs')}, Seccomp "
            f"{status.get('Seccomp')}, filters "
            f"{status.get('Seccomp_filters')}")
    pid = show(BROKER_SERVICE, "MainPID")
    core = core_limit(pid)
    row("hardening: the broker can write no core", core == "0",
        f"pid {pid}: soft core limit {core}")


def broker_rows(secret):
    say("broker")
    fiction = placeholder()
    env = exec_in(["env"]).stdout
    got = hut("enter", HUT, "--", "printenv", CREDENTIAL_ENV)
    row("broker: the hut holds the placeholder, by exec and by enter, and "
        "never the key",
        fiction is not None
        and f"{CREDENTIAL_ENV}={fiction}" in env.splitlines()
        and got.stdout.strip() == fiction
        and secret not in env and secret not in got.stdout,
        f"placeholder {fiction!r}; exec's {CREDENTIAL_ENV} "
        f"{f'{CREDENTIAL_ENV}={fiction}' in env.splitlines()}; enter's "
        f"{got.stdout.strip()!r}; the key in either: "
        f"{secret in env or secret in got.stdout}")
    inside = exec_in(["test", "-e", str(BROKER_SOCKET)]).returncode
    row("broker: its socket is on the host, and the hut has no path to it",
        BROKER_SOCKET.is_socket() and inside != 0,
        f"{BROKER_SOCKET} a socket on the host: {BROKER_SOCKET.is_socket()};"
        f" test -e inside: rc={inside}")
    pid = show(BROKER_SERVICE, "MainPID")
    tcp = [ln.split()[3] for ln in run(["ss", "-lntpH"]).stdout.splitlines()
           if f"pid={pid}," in ln]
    row("broker: it holds no TCP socket", pid not in ("", "0") and not tcp,
        f"pid {pid}: {tcp or 'none'}")

    run(["systemctl", "--user", "stop", BROKER_SERVICE], check=False)
    path = f"/stopped/{os.urandom(8).hex()}"
    got = exec_in([*CURL, f"https://{PROVIDER}{path}"])
    rec = await_(lambda: record_for(path), 5)
    row("broker: stopped, a request is refused 502, never reaches the "
        "provider, and the record says why",
        got.stdout.strip() == "502" and not stub_logged(path)
        and rec is not None and rec.get("decision") == "blocked"
        and rec.get("reason") == DROP_BROKER_UNREACHABLE,
        f"http={got.stdout.strip()!r}; the stub saw it: "
        f"{stub_logged(path)}; record: "
        + (f"{rec.get('decision')} {rec.get('reason')!r}" if rec
           else "none"))
    path = f"/again/{os.urandom(8).hex()}"
    got = hut("enter", HUT, "--", *CURL, f"https://{PROVIDER}{path}")
    ok, detail = served(path, got.stdout.strip())
    row("broker: enter starts it again, and a request is served",
        got.returncode == 0 and ok,
        f"rc={got.returncode} {got.stderr.strip()[-160:]}; {detail}")

    say("broker stopped while it starts")
    run(["systemctl", "--user", "stop", BROKER_SERVICE], check=False)
    run(["systemctl", "--user", "start", "--no-block", BROKER_SERVICE],
        check=False)
    # Inside the 3 s its interpreter sleeps.
    time.sleep(1)
    was = show(BROKER_SERVICE, "ActiveState")
    run(["systemctl", "--user", "stop", BROKER_SERVICE], check=False)
    again = run(["systemctl", "--user", "start", BROKER_SERVICE],
                check=False)
    row("broker: premise: stopped while it starts, systemd will not start "
        "it again",
        was == "activating" and again.returncode != 0,
        f"stopped while {was}; start rc={again.returncode}")
    path = f"/cleared/{os.urandom(8).hex()}"
    got = hut("enter", HUT, "--", *CURL, f"https://{PROVIDER}{path}")
    ok, detail = served(path, got.stdout.strip())
    row("broker: enter starts it anyway, and a request is served",
        got.returncode == 0 and ok,
        f"rc={got.returncode} {got.stderr.strip()[-160:]}; {detail}")


def stub_answer(path, *headers):
    """The stub's answer to a GET of `path` sent with the placeholder, as
    the guest's client sends it: the Authorization that arrived, and the
    status it gave that."""
    got = exec_in(["curl", "-s", "-S", "--max-time", "15",
                   "-H", f"Authorization: Bearer {placeholder()}",
                   *(w for h in headers for w in ("-H", h)),
                   f"https://{PROVIDER}{path}"])
    try:
        return json.loads(got.stdout)
    except ValueError:
        return {"unread": (got.stdout + got.stderr)[-160:]}


def keyed_rows(secret):
    say("keyed")
    got = hut("rule", "allow", HUT, PROVIDER, "--method", "GET", "--path",
              "/keyless/*")
    rules = json.loads((CONFIG / "policy.json").read_text())["rules"]
    row("keyed: allow with no --credential writes a keyless rule on the "
        "brokered host, and says it is keyless",
        got.returncode == 0 and "the rule is keyless" in got.stdout
        and {"method": "GET", "host": PROVIDER, "path": "/keyless/*",
             "action": "allow"} in rules,
        f"rc={got.returncode} {got.stdout.strip()!r} "
        f"{got.stderr.strip()[-160:]!r}")
    nonce = os.urandom(8).hex()
    path = f"/keyed/{nonce}"
    said = stub_answer(path)
    rec = await_(lambda: record_for(path), 5)
    row("keyed: control: a path a keyed rule decides reaches the stub "
        "with the sealed key, and the record names the credential",
        said.get("status") == 200
        and said.get("authorization") == f"Bearer {secret}"
        and rec is not None and rec.get("credential") == CREDENTIAL,
        f"stub: {said}; record: "
        + (f"{rec.get('decision')} {rec.get('credential')}" if rec
           else "none"))
    for label, headers in (
            ("a keyless path on the same host reaches the stub through "
             "the broker, with no Authorization", ()),
            ("the guest's own Moat-Credential on the keyless path changes "
             "nothing", (f"Moat-Credential: {CREDENTIAL}",))):
        path = f"/keyless/{nonce}-{len(headers)}"
        said = stub_answer(path, *headers)
        rec = await_(lambda: record_for(path), 5)
        row(f"keyed: {label}",
            said.get("path") == path and said.get("status") == 401
            and said.get("authorization") == ""
            and rec is not None and rec.get("decision") == "allowed"
            and rec.get("credential") is None
            and rec.get("upstream", "").startswith("unix:")
            and rec.get("rule") == f"GET {PROVIDER} /keyless/*",
            f"stub: {said}; record: "
            + (f"{rec.get('decision')} {rec.get('upstream')} "
               f"{rec.get('credential')} {rec.get('rule')!r}" if rec
               else "none"))
    edited = hut("network-policy", HUT,
                 env={"EDITOR": str(BROKERED_EDITOR), "VISUAL": ""})
    row("keyed: network-policy puts the rig's policy back",
        edited.returncode == 0
        and json.loads((CONFIG / "policy.json").read_text())
        == json.loads(POLICY.read_text()),
        f"rc={edited.returncode} {edited.stderr.strip()[-160:]!r}")


def fields_rows(secret):
    say("fields")
    nonce = os.urandom(8).hex()
    for label, headers, sent in (
            ("control: an anthropic-beta sent once reaches the stub as sent",
             ("anthropic-beta: a",), "a"),
            ("an anthropic-beta sent twice reaches the stub with both "
             "values, joined", ("anthropic-beta: a", "anthropic-beta: b"),
             "a, b")):
        path = f"/fields/{nonce}-{len(headers)}"
        said = stub_answer(path, *headers)
        row(f"fields: {label}, keyed",
            said.get("status") == 200
            and said.get("authorization") == f"Bearer {secret}"
            and said.get("anthropic_beta") == sent,
            f"stub: {said.get('status')} {said.get('anthropic_beta')!r} "
            f"{said.get('unread', '')}")


def rotate_rows():
    say("rotate")
    new = "sk-new-" + os.urandom(12).hex()
    riglib.stop_children()
    riglib.children.clear()
    riglib.start_stub(new)
    path = f"/old/{os.urandom(8).hex()}"
    got = exec_in([*CURL, f"https://{PROVIDER}{path}"])
    row("rotate: premise: the provider now wants a new key, and the old one "
        "gets its 401", got.stdout.strip() == "401",
        f"http={got.stdout.strip()!r} {got.stderr.strip()}")
    before = {u: invocation(u) for u in (SERVICE, INSPECT_SERVICE,
                                         BROKER_SERVICE)}
    added = hut("credential", "add", CREDENTIAL, input=new + "\n")
    path = f"/rotated/{os.urandom(8).hex()}"
    got = exec_in([*CURL, f"https://{PROVIDER}{path}"])
    ok, detail = served(path, got.stdout.strip())
    row("rotate: credential add with the new key, and the hut's next "
        "request carries it",
        added.returncode == 0 and f"hut {HUT}:" in added.stdout and ok,
        f"rc={added.returncode} {added.stdout.strip()!r} "
        f"{added.stderr.strip()[-160:]}; {detail}")
    after = {u: invocation(u) for u in before}
    moved = sorted(short(u) for u in before if before[u] != after[u])
    row("rotate: the broker restarted, and the inspector and the workload "
        "did not", moved == ["broker"], f"restarted: {moved}")
    return new


def container_started():
    return run(["podman", "inspect", HUT, "--format",
                "{{.Id}} {{.State.StartedAt}}"], check=False).stdout.strip()


def loop_invocations():
    return {u: invocation(u) for u in (NETNS_SERVICE, POD_SERVICE, SERVICE,
                                       INSPECT_SERVICE, RESOLVE_SERVICE,
                                       BROKER_SERVICE)}


def refused_lines():
    """`log --refused` as its lines, and its exit status."""
    got = hut("log", HUT, "--refused")
    return got.returncode, got.stdout.splitlines(), got.stderr.strip()


def refused_for(lines, host, reason):
    pattern = re.compile(rf"^\s+\d+\s+{re.escape(host)}\s+"
                         rf"\({re.escape(reason)}\)$")
    return any(pattern.match(line) for line in lines)


def provider_served(label):
    path = f"/{label}/{os.urandom(8).hex()}"
    got = exec_in([*CURL, f"https://{PROVIDER}{path}"])
    return served(path, got.stdout.strip())


def policy_digest():
    return inspect_policy_digest((CONFIG / "policy.json").read_text())


def status_digest():
    try:
        return json.loads(STATUS.read_text()).get(INSPECT_DIGEST_KEY)
    except (OSError, ValueError):
        return None


BLOCKED_PREFIX = "/loop-blocked"


def block_rows():
    say("loop: block a prefix on the provider, answered 202")
    before, started = loop_invocations(), container_started()
    blocked = hut("rule", "block", HUT, PROVIDER, "--method", "GET",
                  "--path", f"{BLOCKED_PREFIX}/*", "--status", "202")
    rule = {"method": "GET", "host": PROVIDER,
            "path": f"{BLOCKED_PREFIX}/*", "action": "block", "status": 202}
    doc = json.loads((CONFIG / "policy.json").read_text())
    row("loop: block writes the block rule with its status and says the "
        "listeners reloaded",
        blocked.returncode == 0 and rule in doc.get("rules", [])
        and "its inspector and responder reloaded" in blocked.stdout,
        f"rc={blocked.returncode} {blocked.stdout.strip()!r} "
        f"{blocked.stderr.strip()[-200:]}; rules: {doc.get('rules')}")
    after = loop_invocations()
    moved = sorted(short(u) for u in before if before[u] != after[u])
    same = container_started() == started
    row("loop: and restarts nothing",
        moved == [] and same and started != "",
        f"restarted: {moved}; the workload's container "
        f"{'the same' if same else 'replaced'}")
    enforced = status_digest()
    row("loop: the inspector's status file names the blocked document",
        enforced == policy_digest(), f"{enforced} for {policy_digest()}")
    # The first request after the command returns: the window in which a
    # block that is not yet enforced would still reach the stub.
    path = f"{BLOCKED_PREFIX}/{os.urandom(8).hex()}"
    got = exec_in([*CURL, f"https://{PROVIDER}{path}"])
    rec = await_(lambda: record_for(path), 5)
    row("loop: a GET under the prefix is answered 202, never reaches the "
        "stub, and the record says the block decided it",
        got.stdout.strip() == "202" and not stub_logged(path)
        and rec is not None and rec.get("decision") == "blocked"
        and rec.get("status") == 202
        and rec.get("reason") == DROP_BLOCKED
        and rec.get("rule") == f"GET {PROVIDER} {BLOCKED_PREFIX}/*",
        f"http={got.stdout.strip()!r}; the stub "
        f"{'logged' if stub_logged(path) else 'never saw'} it; record: "
        + (f"{rec.get('decision')} {rec.get('status')} "
           f"{rec.get('reason')} rule={rec.get('rule')!r}" if rec
           else "none"))
    spelt = [f"{BLOCKED_PREFIX.upper()}/{os.urandom(8).hex()}",
             f"{BLOCKED_PREFIX};v=1/{os.urandom(8).hex()}"]
    seen = []
    for path in spelt:
        got = exec_in([*CURL, f"https://{PROVIDER}{path}"])
        rec = await_(lambda: record_for(path), 5)
        seen.append((path, got.stdout.strip(), stub_logged(path),
                     rec and (rec.get("status"), rec.get("reason"))))
    row("loop: the prefix spelt in other case or with ;params is refused "
        "403, as readings decided differently, and never reaches the stub",
        all(code == "403" and not logged
            and decided == (403, DROP_READINGS_SPLIT)
            for _path, code, logged, decided in seen), f"{seen}")
    row("loop: a GET beside the prefix is served",
        *provider_served("loop-unblocked"))


def rule_rm_rows(unapplied):
    say("loop: rule rm the prefix's block")
    env = None
    if unapplied:
        say("  rule rm writes the policy and tells no listener, as asked")
        env = {"PYTHONPATH": ":".join(filter(None, (
            str(RULE_RM_UNAPPLIED), TOOL_ENV.get("PYTHONPATH"))))}
    before, started = loop_invocations(), container_started()
    name = f"GET {PROVIDER} {BLOCKED_PREFIX}/*"
    removed = hut("rule", "rm", HUT, PROVIDER, "--method", "GET",
                  "--path", f"{BLOCKED_PREFIX}/*", env=env)
    doc = json.loads((CONFIG / "policy.json").read_text())
    left = [r for r in doc.get("rules", [])
            if r.get("path") == f"{BLOCKED_PREFIX}/*"]
    row("loop: rule rm removes the block, names it, says the listeners "
        "reloaded and prints what decides the provider now",
        removed.returncode == 0 and not left
        and f"rule {name} removed" in removed.stdout
        and "its inspector and responder reloaded" in removed.stdout
        and f"{PROVIDER} is decided by, most specific first:"
        in removed.stdout and name not in removed.stdout.split(
            "most specific first:", 1)[-1],
        f"rc={removed.returncode} {removed.stdout.strip()!r} "
        f"{removed.stderr.strip()[-200:]}; left: {left}")
    after = loop_invocations()
    moved = sorted(short(u) for u in before if before[u] != after[u])
    same = container_started() == started
    row("loop: and restarts nothing",
        moved == [] and same and started != "",
        f"restarted: {moved}; the workload's container "
        f"{'the same' if same else 'replaced'}")
    enforced = status_digest()
    row("loop: the inspector's status file names the document without it",
        enforced == policy_digest(), f"{enforced} for {policy_digest()}")
    # The first request after the command returns: the window in which a
    # block still enforced would answer it 202.
    path = f"{BLOCKED_PREFIX}/{os.urandom(8).hex()}"
    got = exec_in([*CURL, f"https://{PROVIDER}{path}"])
    row("loop: the first GET under the prefix after it is served, through "
        "the broker", *served(path, got.stdout.strip()))


def download_rows():
    say("loop: allow while a download runs")
    path = f"/slow/{SLOW_CHUNKS}/{os.urandom(8).hex()}"
    before = loop_invocations()
    download = subprocess.Popen(
        ["podman", "exec", "--user", USER, HUT, "bash", "-o", "pipefail",
         "-c", f"curl -sSf --max-time 60 'https://{PROVIDER}{path}' "
               "| sha256sum"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        # The stub logs a request as it answers it, before the body.
        began = await_(lambda: stub_logged(path), 10)
        allowed = hut("rule", "allow", HUT, RELOAD_HOST)
        running = download.poll() is None
        out, err = download.communicate(timeout=60)
    finally:
        if download.poll() is None:
            download.kill()
            download.wait()
    moved = sorted(short(u) for u in before
                   if before[u] != loop_invocations()[u])
    row("loop: allow while a download through the inspector runs: it had "
        "begun, was still running when allow returned, and nothing "
        "restarted", began and running and allowed.returncode == 0
        and moved == [],
        f"begun {bool(began)}, running {running}; allow "
        f"rc={allowed.returncode} {allowed.stdout.strip()!r}; restarted: "
        f"{moved}")
    rec = await_(lambda: record_for(path), 5)
    whole = out.split()[:1] == [hashlib.sha256(SLOW_BYTES).hexdigest()]
    row("loop: and the download finished whole, every byte in order, and "
        "the record says allowed 200",
        download.returncode == 0 and whole and rec is not None
        and rec.get("decision") == "allowed" and rec.get("status") == 200,
        f"rc={download.returncode} {err.strip()[-160:]!r}; whole {whole}; "
        "record: " + (f"{rec.get('decision')} {rec.get('status')}"
                      if rec else "none"))


def at_terminal(argv, env, answer, prompt, seconds=60, meanwhile=None):
    """argv run with a terminal for its standard streams, `answer` typed
    once `prompt` is shown, and `meanwhile` called before it is. Returns
    (exit status, what it wrote)."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execvpe(argv[0], argv, env)
        finally:
            os._exit(127)
    said, typed = b"", False
    deadline = time.monotonic() + seconds
    try:
        while time.monotonic() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.5)
            if not ready:
                continue
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            said += chunk
            if not typed and prompt.encode() in said:
                if meanwhile is not None:
                    meanwhile()
                os.write(fd, answer.encode())
                typed = True
    finally:
        os.close(fd)
    done, status = os.waitpid(pid, os.WNOHANG)
    if not done:
        os.kill(pid, signal.SIGKILL)
        _, status = os.waitpid(pid, 0)
        return None, said.decode(errors="replace")
    return os.waitstatus_to_exitcode(status), said.decode(errors="replace")


def terminal_rows():
    say("loop: policy at a terminal")
    doc = json.loads((CONFIG / "policy.json").read_text())
    doc["rules"] = [*doc.get("rules", []), _allow_rule(TTY_HOST)]
    TTY_POLICY.write_text(json.dumps(doc, indent=2) + "\n")
    TTY_RUNS.unlink(missing_ok=True)
    code, said = at_terminal(
        [*TOOL, "network-policy", HUT],
        {**TOOL_ENV, "EDITOR": str(TTY_EDITOR), "VISUAL": ""},
        "y\n", "edit it again? [Y/n]")
    runs = len(TTY_RUNS.read_text().split()) if TTY_RUNS.exists() else 0
    lines = [x for x in said.splitlines() if x.strip()]
    row("loop: network-policy at a terminal: the refused document is "
        "named and the editor opened again on asking, and the second is "
        "applied",
        code == 0 and "'hosts'" in said and runs == 2
        and (CONFIG / "policy.json").read_text() == TTY_POLICY.read_text(),
        f"status {code}; editor ran {runs} time(s); {lines[-3:]}")
    enforced = status_digest()
    row("loop: and the listeners reloaded: the command says so, and the "
        "inspector's status file names it",
        "its inspector and responder reloaded" in said
        and enforced == policy_digest(),
        f"{lines[-1:]}; {enforced} for {policy_digest()}")


def loop_rows(rule_rm_unapplied):
    say("loop: log, allow and policy on the running hut")
    # The responder counts a name at the query and writes its status on a
    # 30 s tick.
    listed_name = await_(lambda: UNLISTED in RESOLVE_STATUS.read_text()
                         if RESOLVE_STATUS.exists() else False, 40)
    rc, lines, err = refused_lines()
    names = lines[lines.index("names asked for that no rule names:") + 1:] \
        if "names asked for that no rule names:" in lines else []
    row("loop: log --refused counts the unlisted host's refusals, and names "
        "it among the names the responder was asked for",
        rc == 0 and refused_for(lines, UNLISTED, DROP_BLOCKED)
        and listed_name and any(line.split()[-1:] == [UNLISTED]
                                for line in names),
        f"rc={rc} {err} {lines}")

    before, started = loop_invocations(), container_started()
    allowed = hut("rule", "allow", HUT, UNLISTED)
    doc = json.loads((CONFIG / "policy.json").read_text())
    row("loop: allow writes an allow rule for the host and says the "
        "listeners reloaded",
        allowed.returncode == 0
        and _allow_rule(UNLISTED) in doc.get("rules", [])
        and "its inspector and responder reloaded" in allowed.stdout,
        f"rc={allowed.returncode} {allowed.stdout.strip()!r} "
        f"{allowed.stderr.strip()[-200:]}; rules: {doc.get('rules')}")
    after = loop_invocations()
    moved = sorted(short(u) for u in before if before[u] != after[u])
    same = container_started() == started
    row("loop: nothing restarted: not the listeners, the namespace, the "
        "pod, the workload or the broker",
        moved == [] and same and started != "",
        f"restarted: {moved}; the workload's container "
        f"{'the same' if same else 'replaced'}")
    enforced = status_digest()
    row("loop: the inspector's status file names the new document's digest",
        enforced == policy_digest(), f"{enforced} for {policy_digest()}")
    n = len(refusals())
    got = exec_in([*CURL, f"https://{UNLISTED}/"])
    new = await_(lambda: refusals()[n:], 5)
    row(f"loop: {UNLISTED} is dialled now, not refused: the host has no "
        "address for it, so a 502, and the record says unreachable",
        got.stdout.strip() == "502" and len(new) == 1
        and new[0].get("reason") == DROP_UNREACHABLE,
        f"http={got.stdout.strip()!r}; new records: "
        f"{[(r.get('status'), r.get('reason')) for r in new]}")
    rc, lines, err = refused_lines()
    row("loop: log --refused no longer lists it as blocked",
        rc == 0 and not refused_for(lines, UNLISTED, DROP_BLOCKED),
        f"rc={rc} {err} {lines}")
    row("loop: the provider is served after the reload",
        *provider_served("loop-allowed"))
    download_rows()
    block_rows()
    rule_rm_rows(rule_rm_unapplied)

    say("loop: a policy that does not load")
    text = (CONFIG / "policy.json").read_text()
    before = loop_invocations()
    edited = hut("network-policy", HUT,
                 env={"EDITOR": str(BAD_EDITOR), "VISUAL": ""})
    row("loop: network-policy refuses a document the loader refuses, at "
        "the command, and the hut's policy is unchanged",
        edited.returncode == 1 and "'hosts'" in edited.stderr
        and (CONFIG / "policy.json").read_text() == text,
        f"rc={edited.returncode} {edited.stderr.strip()[-200:]!r}")
    moved = sorted(short(u) for u in before
                   if before[u] != loop_invocations()[u])
    ok, detail = provider_served("loop-refused")
    row("loop: and the running hut keeps its listeners: none restarted, "
        "and the provider is served", moved == [] and ok,
        f"restarted: {moved}; {detail}")
    terminal_rows()

    say("loop: a listener that dies")
    before, started = loop_invocations(), container_started()
    pid = show(INSPECT_SERVICE, "MainPID")
    run(["kill", "-KILL", pid], check=False)
    back = await_(lambda: show(INSPECT_SERVICE, "ActiveState") == "active"
                  and show(INSPECT_SERVICE, "MainPID") not in ("0", pid),
                  15)
    after = loop_invocations()
    moved = sorted(short(u) for u in before if before[u] != after[u])
    row("loop: the inspector killed is started again, and nothing else "
        "restarts", back and moved == ["inspect"]
        and container_started() == started and pid not in ("", "0"),
        f"killed {pid}, now {show(INSPECT_SERVICE, 'MainPID')} "
        f"{show(INSPECT_SERVICE, 'ActiveState')}; new invocations: {moved}")
    row("loop: and the provider is served", *provider_served("loop-killed"))

    say("loop: a listener stopped")
    started = container_started()
    run(["systemctl", "--user", "stop", INSPECT_SERVICE], check=False)
    path = f"/loop-stopped/{os.urandom(8).hex()}"
    got = exec_in([*CURL, f"https://{PROVIDER}{path}"])
    workload = show(SERVICE, "ActiveState")
    same = container_started() == started
    row("loop: the inspector stopped, the workload runs on in the same "
        "container, and its request is not served",
        workload == "active" and same and got.stdout.strip() != "200"
        and not stub_logged(path),
        f"workload {workload}, container "
        f"{'the same' if same else 'replaced'}; http="
        f"{got.stdout.strip()!r}; the stub "
        f"{'logged' if stub_logged(path) else 'never saw'} it")
    entered = hut("enter", HUT, "--", "true")
    ok, detail = provider_served("loop-entered")
    row("loop: enter starts the inspector again, and the provider is served",
        entered.returncode == 0 and ok
        and show(INSPECT_SERVICE, "ActiveState") == "active",
        f"rc={entered.returncode} {entered.stderr.strip()[-160:]!r}; "
        f"{detail}")

    say("loop: log follows")
    with FOLLOWED.open("w") as out:
        follower = subprocess.Popen([*TOOL, "log", HUT], stdout=out,
                                    stderr=subprocess.STDOUT, env=TOOL_ENV,
                                    stdin=subprocess.DEVNULL)
        try:
            time.sleep(1)
            path = f"/loop-followed/{os.urandom(8).hex()}"
            exec_in([*CURL, f"https://{PROVIDER}{path}"])
            line = await_(lambda: next(
                (x for x in FOLLOWED.read_text().splitlines() if path in x),
                None), 10)
            follower.send_signal(signal.SIGINT)
            try:
                code = follower.wait(timeout=10)
            except subprocess.TimeoutExpired:
                code = None
        finally:
            if follower.poll() is None:
                follower.kill()
                follower.wait(timeout=10)
    row("loop: log follows the record: the request just made is a line, "
        "allowed under the credential",
        line is not None and " allowed 200 " in line
        and f"[{CREDENTIAL}]" in line, f"{line!r}")
    tail = FOLLOWED.read_text()
    row("loop: Ctrl-C ends log with status 0, and no traceback",
        code == 0 and "Traceback" not in tail,
        f"status {code}; {tail.strip().splitlines()[-1:]}")

    say("loop: policy drops the credential, then names it again")
    started = container_started()
    edited = hut("network-policy", HUT,
                 env={"EDITOR": str(PLAIN_EDITOR), "VISUAL": ""})
    broker = show(BROKER_SERVICE, "ActiveState")
    inspect = show(INSPECT_SERVICE, "ExecStart")
    row("loop: network-policy without the credential: the broker is "
        "stopped and its unit gone, and the inspector restarted without "
        "it",
        edited.returncode == 0 and broker == "inactive"
        and not (UNITS / BROKER_SERVICE).exists() and "--broker" not in inspect
        and show(INSPECT_SERVICE, "ActiveState") == "active",
        f"rc={edited.returncode} {edited.stdout.strip()!r} "
        f"{edited.stderr.strip()[-160:]!r}; broker {broker}, its unit "
        f"{'there' if (UNITS / BROKER_SERVICE).exists() else 'gone'}; "
        f"--broker in the inspector's command: {'--broker' in inspect}")
    path = f"/loop-plain/{os.urandom(8).hex()}"
    got = exec_in([*CURL, f"https://{PROVIDER}{path}"])
    rec = await_(lambda: record_for(path), 5)
    row("loop: the provider is reached unbrokered now: the stub's 401 to "
        "the placeholder, and the record names no credential",
        got.stdout.strip() == "401" and rec is not None
        and rec.get("decision") == "allowed" and rec.get("status") == 401
        and rec.get("credential") is None,
        f"http={got.stdout.strip()!r}; record: "
        + (f"{rec.get('decision')} {rec.get('status')} "
           f"{rec.get('credential')}" if rec else "none"))
    edited = hut("network-policy", HUT,
                 env={"EDITOR": str(BROKERED_EDITOR), "VISUAL": ""})
    ok, detail = provider_served("loop-brokered")
    same = container_started() == started
    row("loop: network-policy naming it again: the broker is back, and the "
        "provider is served; the workload ran on in the same container "
        "throughout",
        edited.returncode == 0 and ok and same
        and show(BROKER_SERVICE, "ActiveState") == "active",
        f"rc={edited.returncode} {edited.stdout.strip()!r} "
        f"{edited.stderr.strip()[-160:]!r}; {detail}; container "
        f"{'the same' if same else 'replaced'}")


def records_for(path):
    return [r for r in records() if r.get("path") == path]


def rules_at_terminal(path, patch=None, meanwhile=None):
    """moathut review at a terminal, its editor making the block line for
    `path`, as sed's pattern, an allow, and yes typed at its question;
    `patch` is a sitecustomize's directory, put ahead of moathut's."""
    env = {**TOOL_ENV, "EDITOR": str(RULES_EDITOR), "VISUAL": "",
           "MOATERY_RIG_RULES_PATH": path}
    if patch is not None:
        env["PYTHONPATH"] = ":".join(filter(None, (
            str(patch), TOOL_ENV.get("PYTHONPATH"))))
    RULES_DRAFT.unlink(missing_ok=True)
    return at_terminal([*TOOL, "review", HUT], env, "y\n", "apply? [y/N]",
                       seconds=120, meanwhile=meanwhile)


def rules_rows(unchecked):
    say("rules at a terminal")
    nonce = os.urandom(8).hex()
    path, raced = f"/rules/{nonce}", f"/rules/{nonce}-raced"
    # A block of its own, so the draft folds none of these lines away.
    blocked = hut("rule", "block", HUT, PROVIDER, "--method", "PUT", "--path",
                  "/rules/*")
    refused = put_to(path)
    recorded = await_(lambda: records_for(path), 5)
    code, said = rules_at_terminal(path)
    draft = RULES_DRAFT.read_text() if RULES_DRAFT.exists() else ""
    drafted = re.search(rf"(?m)^block +PUT +{re.escape(PROVIDER)} +"
                        rf"{re.escape(path)} +1 ", draft) is not None
    rule = {"method": "PUT", "host": PROVIDER, "path": path,
            "action": "allow"}
    rules = json.loads((CONFIG / "policy.json").read_text())["rules"]
    lines = [x for x in said.splitlines() if x.strip()]
    row("review: at a terminal, the record's refused PUT is a block line in "
        "the draft; made an allow, it is replayed over the record, and on "
        "yes written and the listeners reloaded",
        blocked.returncode == 0 and refused == "403" and bool(recorded)
        and drafted and code == 0 and f"{PROVIDER}{path}" in said
        and "blocked 403 -> allowed" in said
        and "rules written; its inspector and responder reloaded" in said
        and rule in rules and status_digest() == policy_digest(),
        f"block rc={blocked.returncode}; http={refused!r}; drafted "
        f"{drafted}; status {code}; {lines[-3:]}")

    n = len(records_for(path))
    got = put_to(path)
    logged = await_(lambda: stub_saw(path), 5)
    new = await_(lambda: records_for(path)[n:], 5)
    rec = new[0] if new else {}
    row("review: and the inspector holds it: the PUT reaches the stub now, "
        "through the broker with no key (its 401), allowed by the rule "
        "written",
        got == "401" and bool(logged) and rec.get("decision") == "allowed"
        and rec.get("rule") == f"PUT {PROVIDER} {path}"
        and rec.get("credential") is None,
        f"http={got!r}; the stub {'logged' if logged else 'never saw'} it; "
        f"record: {rec.get('decision')} {rec.get('rule')!r} "
        f"{rec.get('credential')}")

    if unchecked:
        say("  review puts its draft in place unchecked, as asked")
    refused = put_to(raced)
    recorded = await_(lambda: records_for(raced), 5)
    allowed = []
    code, said = rules_at_terminal(
        raced, DRAFT_UNCHECKED if unchecked else None,
        meanwhile=lambda: allowed.append(
            hut("rule", "allow", HUT, RULES_HOST)))
    rules = json.loads((CONFIG / "policy.json").read_text())["rules"]
    kept = _allow_rule(RULES_HOST) in rules
    written = {**rule, "path": raced} in rules
    left = sorted(p.name for p in CONFIG.iterdir()
                  if p.name.startswith((".policy.json.new.", ".review.edit.")))
    lines = [x for x in said.splitlines() if x.strip()]
    allow_rc = allowed[0].returncode if allowed else None
    # An inspector the allow restarted names it at its start.
    held = await_(lambda: status_digest() == policy_digest(), 10)
    row("review: an allow made while it asks returns, and the yes then "
        "writes nothing and says the policy changed; the allow's rule "
        "stands, and the inspector holds it",
        refused == "403" and bool(recorded) and allow_rc == 0 and code == 1
        and "the policy changed while the draft was open" in said
        and kept and not written and not left and held,
        f"http={refused!r}; allow rc={allow_rc}; status {code}; "
        f"{lines[-2:]}; the allow's rule {'kept' if kept else 'lost'}; "
        f"the draft's {'written' if written else 'not'}; left {left}; "
        f"the inspector {'holds' if held else 'does not hold'} it")
    got = put_to(raced)
    row("review: and the PUT it drafted is still refused, and the stub never "
        "sees it", got == "403" and not stub_saw(raced),
        f"http={got!r}; the stub "
        f"{'logged' if stub_saw(raced) else 'never saw'} it")

    edited = hut("network-policy", HUT,
                 env={"EDITOR": str(BROKERED_EDITOR), "VISUAL": ""})
    row("review: network-policy puts the rig's policy back",
        edited.returncode == 0
        and json.loads((CONFIG / "policy.json").read_text())
        == json.loads(POLICY.read_text()),
        f"rc={edited.returncode} {edited.stderr.strip()[-160:]!r}")


def record_naming(token):
    return next((r for r in records() if token in (r.get("path") or "")),
                None)


def literal_rows(drafted):
    say("review: a * the workload sent")
    prefix = f"/literal/{os.urandom(8).hex()}"
    path, beside = f"{prefix}/*", f"{prefix}/beside"
    # A block of its own, so the draft folds none of these lines away.
    blocked = hut("rule", "block", HUT, PROVIDER, "--method", "PUT", "--path",
                  "/literal/*")
    refused = put_to(path)
    recorded = await_(lambda: records_for(path), 5)
    rc, lines, err = refused_lines()
    marked = re.compile(
        rf"^\s+\d+\s+{re.escape(PROVIDER)}\s+PUT {re.escape(path)}\s+"
        rf"\({re.escape(DROP_BLOCKED)}\)\s+literal$")
    row("review: log --refused marks the refused PUT whose path holds a * "
        "literal, and says what that means",
        blocked.returncode == 0 and refused == "403" and bool(recorded)
        and rc == 0 and any(marked.match(x) for x in lines)
        and any(x.startswith("a line ending literal holds a *")
                for x in lines),
        f"block rc={blocked.returncode}; http={refused!r}; rc={rc} {err}; "
        f"{[x for x in lines if 'literal' in x]}")

    if drafted:
        say("  review drafts a * as a line of its own, as asked")
    code, said = rules_at_terminal(path.replace("*", r"\*"),
                                   LITERALS_DRAFTED if drafted else None)
    draft = RULES_DRAFT.read_text() if RULES_DRAFT.exists() else ""
    commented = re.search(rf"(?m)^# block +PUT +{re.escape(PROVIDER)} +"
                          rf"{re.escape(path)} +1 +.*literal$",
                          draft) is not None
    rules = json.loads((CONFIG / "policy.json").read_text())["rules"]
    widened = [r for r in rules if r.get("path") == path]
    said_lines = [x for x in said.splitlines() if x.strip()]
    row("review: the draft holds that PUT as a comment marked literal, so "
        "the editor that makes its block line an allow changes nothing, "
        "and review says the policy is unchanged",
        code == 0 and commented and "policy unchanged" in said
        and not widened,
        f"status {code}; commented {commented}; {said_lines[-2:]}; rules "
        f"for {path}: {widened}")
    got = put_to(beside)
    row("review: and a PUT beside it, which an allow of that * would admit, "
        "is still refused and never reaches the stub",
        got == "403" and not stub_saw(beside),
        f"http={got!r}; the stub "
        f"{'logged' if stub_saw(beside) else 'never saw'} it")


def escape_rows():
    say("escape: a block's : sent as its escape")
    nonce = os.urandom(8).hex()
    blocked = hut("rule", "block", HUT, PROVIDER, "--method", "GET", "--path",
                  f"{ESCAPED_PREFIX}/*")
    held = await_(lambda: status_digest() == policy_digest(), 10)
    path = f"{ESCAPED_PREFIX}/{nonce}"
    code = exec_in([*CURL, f"https://{PROVIDER}{path}"]).stdout.strip()
    rec = await_(lambda: record_for(path), 5) or {}
    row(f"escape: block writes a GET block of {ESCAPED_PREFIX}/*, the "
        "inspector holds it, and a GET under it is refused 403 by it and "
        "never reaches the stub",
        blocked.returncode == 0 and held and code == "403"
        and not stub_saw(path) and rec.get("reason") == DROP_BLOCKED
        and rec.get("rule") == f"GET {PROVIDER} {ESCAPED_PREFIX}/*",
        f"rc={blocked.returncode}; the inspector "
        f"{'holds' if held else 'does not hold'} it; http={code!r}; "
        f"record: {rec.get('reason')} rule={rec.get('rule')!r}")

    seen = []
    for escape in ("%3A", "%3a"):
        token = f"{nonce}-{escape[-1]}"
        sent = f"/escaped/a{escape}b/{token}"
        code = exec_in([*CURL, f"https://{PROVIDER}{sent}"]).stdout.strip()
        rec = await_(lambda: record_naming(token), 5) or {}
        seen.append((sent, code, stub_has(token),
                     (rec.get("status"), rec.get("reason"))))
    row("escape: the prefix's : sent as %3A or %3a is refused 403, as "
        "readings decided differently, and never reaches the stub",
        all(code == "403" and not logged
            and decided == (403, DROP_READINGS_SPLIT)
            for _sent, code, logged, decided in seen), f"{seen}")

    path = f"/escaped/a%3Ac/{nonce}"
    code = exec_in([*CURL, f"https://{PROVIDER}{path}"]).stdout.strip()
    row("escape: an escape beside the prefix, which no rule tells from its "
        "character, is served", *served(path, code))

    before = policy_digest()
    refused = hut("rule", "block", HUT, PROVIDER, "--path", "/escaped/a%3Ab/*")
    said = (refused.stdout + refused.stderr).strip()
    row("escape: block refuses a rule path holding the escape, and says it "
        "is written decoded",
        refused.returncode != 0 and f"it is written '{ESCAPED_PREFIX}/*'"
        in said and policy_digest() == before,
        f"rc={refused.returncode} {said[-200:]!r}")


def swapped(editor, document):
    """network-policy with an $EDITOR writing `document`: whether it was
    written and the inspector holds it, and the detail."""
    got = hut("network-policy", HUT, env={"EDITOR": str(editor),
                                          "VISUAL": ""})
    written = (json.loads((CONFIG / "policy.json").read_text())
               == json.loads(document.read_text()))
    held = await_(lambda: status_digest() == policy_digest(), 40)
    return (got.returncode == 0 and written and bool(held),
            f"rc={got.returncode} {got.stderr.strip()[-160:]!r}; "
            f"{'written' if written else 'not written'}; the inspector "
            f"{'holds' if held else 'does not hold'} it")


def addressed(tls, host, path):
    return exec_in(["python3", "-c", ADDRESSED, "tls" if tls else "plain",
                    PROVIDER, host, path]).stdout.strip()


def address_listener():
    """ADDRESS's port 80 on the host: the socket, and the first line of
    each request to it, as it arrives; each is answered 204."""
    server = socket.create_server((ADDRESS, 80))
    got = []

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    got.append(conn.recv(4096).decode(errors="replace")
                               .partition("\r\n")[0])
                    conn.sendall(b"HTTP/1.1 204 No Content\r\n"
                                 b"Connection: close\r\n\r\n")
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    return server, got


def address_rows():
    say(f"address: {ADDRESS} spelt otherwise")
    row(f"address: network-policy allows every host but {ADDRESS}'s "
        "/blocked/*, and the inspector holds it",
        *swapped(ADDRESS_EDITOR, ADDRESS_POLICY))
    was = int(run(["sysctl", "-n", riglib.SYSCTL]).stdout.strip())
    try:
        if was > 80:
            riglib.sudo(["sysctl", "-q", "-w", f"{riglib.SYSCTL}=80"])
        try:
            server, arrived = address_listener()
        except OSError as exc:
            row(f"address: the rig listens on {ADDRESS}:80", False, f"{exc}")
        else:
            try:
                _address_rows(arrived)
            finally:
                server.close()
    finally:
        if was > 80:
            riglib.sudo(["sysctl", "-q", "-w", f"{riglib.SYSCTL}={was}"],
                        check=False)

    before = policy_digest()
    refused = hut("rule", "block", HUT, ADDRESS_SPELT[0])
    said = (refused.stdout + refused.stderr).strip()
    row(f"address: block refuses the host {ADDRESS_SPELT[0]}, and says it "
        f"is {ADDRESS} spelt otherwise",
        refused.returncode != 0
        and f"is the address {ADDRESS} spelt otherwise" in said
        and policy_digest() == before,
        f"rc={refused.returncode} {said[-200:]!r}")
    row("address: network-policy puts the rig's policy back",
        *swapped(BROKERED_EDITOR, POLICY))


def _address_rows(arrived):
    nonce = os.urandom(8).hex()
    path = f"/unpinned/{nonce}"
    code = addressed(False, ADDRESS, path)
    rec = await_(lambda: record_for(path), 5) or {}
    row(f"address: a request naming {ADDRESS} outside the block, allowed "
        "but not in internal_expected, is refused 502 as an internal "
        "destination with no upstream, and the listener never reads it",
        code == "502" and rec.get("reason") == DROP_INTERNAL
        and rec.get("upstream") is None
        and not [x for x in arrived if path in x],
        f"http={code!r}; read {arrived}; record: {rec.get('reason')} "
        f"upstream={rec.get('upstream')!r}")
    # The control: the same request, the address pinned by a reload,
    # reaches the listener, which was there all along.
    pinned = hut("rule", "allow", HUT, ADDRESS, "--internal")
    said = (pinned.stdout + pinned.stderr).strip()
    doc = json.loads((CONFIG / "policy.json").read_text())
    row(f"address: allow --internal lists {ADDRESS} in internal_expected, "
        "and says the inspector pinned it there as it reloaded",
        pinned.returncode == 0
        and ADDRESS in doc.get("internal_expected", [])
        and f"{ADDRESS} is dialled in private space at {ADDRESS}" in said
        and status_digest() == policy_digest(),
        f"rc={pinned.returncode} {said[-240:]!r}")
    path = f"/open/{nonce}"
    code = addressed(False, ADDRESS, path)
    got = await_(lambda: [x for x in arrived if path in x], 5)
    row(f"address: pinned, a request naming {ADDRESS} outside the block is "
        "dialled there: the rig's listener reads it, and its 204 comes back",
        code == "204" and bool(got), f"http={code!r}; read {arrived}")
    # What reaches the listener is the inspector's dial of the name it
    # decided.
    path = f"/blocked/{nonce}"
    code = addressed(False, ADDRESS, path)
    rec = await_(lambda: record_for(path), 5) or {}
    row(f"address: one under {ADDRESS}'s /blocked/* is refused 403 by its "
        "rule, and the listener never reads it",
        code == "403" and not [x for x in arrived if path in x]
        and rec.get("reason") == DROP_BLOCKED
        and rec.get("rule") == f"* {ADDRESS} /blocked/*",
        f"http={code!r}; read {arrived}; record: {rec.get('reason')} "
        f"rule={rec.get('rule')!r}")

    for tls, plane, want in ((False, "a Host", DROP_UNREADABLE_REQUEST),
                             (True, "an SNI", DROP_HELLO_MALFORMED)):
        tag = f"{nonce}-{'sni' if tls else 'host'}"
        seen = len(records())
        answers = {spelt: addressed(tls, spelt, f"/blocked/{tag}")
                   for spelt in ADDRESS_SPELT}

        def refused_since():
            new = [r for r in records()[seen:] if r.get("reason") == want]
            return new if len(new) >= len(ADDRESS_SPELT) else None
        new = await_(refused_since, 5) or []
        reached = [x for x in arrived if tag in x]
        answered = (all(a == "400" for a in answers.values()) if not tls
                    else not any(a.isdigit() for a in answers.values()))
        row(f"address: {ADDRESS} spelt {', '.join(ADDRESS_SPELT)} as "
            f"{plane} is refused "
            + ("400" if not tls else "at the ClientHello")
            + f", recorded as {want} with no upstream, and the listener "
            "never reads it",
            answered and len(new) == len(ADDRESS_SPELT)
            and all(r.get("upstream") is None for r in new)
            and not reached,
            f"answers {answers}; {len(new)} records as {want}; read "
            f"{reached}")

    mapped = f"[::ffff:{ADDRESS}]"
    tag = f"{nonce}-ipv6"
    seen = len(records())
    code = addressed(False, mapped, f"/blocked/{tag}")

    def refused_since():
        return [r for r in records()[seen:]
                if r.get("reason") == DROP_UNREADABLE_REQUEST] or None
    new = await_(refused_since, 5) or []
    reached = [x for x in arrived if tag in x]
    row(f"address: {ADDRESS} as the IPv6 literal {mapped} in a Host, "
        "which no rule can name, is refused 400, recorded as "
        f"{DROP_UNREADABLE_REQUEST} with no upstream, and the listener "
        "never reads it",
        code == "400" and len(new) == 1
        and new[0].get("upstream") is None and not reached,
        f"http={code!r}; {len(new)} records as {DROP_UNREADABLE_REQUEST}; "
        f"read {reached}")


def hold_across(kind, sni, path, between):
    """HELD_CONNECTION in the hut: its first answer; then `between()`'s
    value; then its second answer, sent once between returns."""
    proc = subprocess.Popen(
        ["podman", "exec", "-i", "--user", USER, HUT, "python3", "-c",
         HELD_CONNECTION, kind, PROVIDER, sni, path],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True)
    said = queue.Queue()
    threading.Thread(target=lambda: [said.put(x.strip())
                                     for x in proc.stdout],
                     daemon=True).start()

    def answer():
        try:
            return said.get(timeout=30)
        except queue.Empty:
            return None
    try:
        first = answer()
        done = between()
        try:
            proc.stdin.write("\n")
            proc.stdin.flush()
        except OSError:
            pass
        second = answer()
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return first, done, second


def reloaded(*argv):
    """A moathut command that reloads the listeners: whether it returned
    0 and the inspector holds the document, and its output."""
    got = hut(*argv)
    held = await_(lambda: status_digest() == policy_digest(), 10)
    return (got.returncode == 0 and bool(held),
            f"rc={got.returncode} {got.stdout.strip()[-120:]!r} "
            f"{got.stderr.strip()[-120:]!r}; the inspector "
            f"{'holds' if held else 'does not hold'} it")


def splice_record(seen):
    """The record's one line for a connection spliced to SPLICED since
    the record held `seen` lines, once the connection has ended."""
    got = await_(lambda: [r for r in records()[seen:]
                          if r.get("host") == SPLICED], 5)
    return got[0] if got and len(got) == 1 else {"lines": got}


def reload_rows():
    say("reload: a splice and a tunnel held across a reload")
    row(f"reload: network-policy splices {SPLICED} and allows the provider "
        "unbrokered, and the inspector holds it",
        *swapped(HELD_EDITOR, HELD_POLICY))
    inspector = invocation(INSPECT_SERVICE)

    def kept():
        # A restart ends every connection: a row that one is closed
        # measures the reload only while the inspector is the same.
        return invocation(INSPECT_SERVICE) == inspector

    nonce = os.urandom(8).hex()
    path, seen = f"/held/{nonce}", len(records())
    first, (ok, detail), second = hold_across(
        "splice", SPLICED, path,
        lambda: reloaded("rule", "allow", HUT, f"moatery-rig-{nonce}.example"))
    rec = splice_record(seen)
    row(f"reload: a splice of {SPLICED} held across a reload that still "
        "splices it carries on: its second request reaches the stub, and "
        "the record says spliced",
        ok and kept() and first == second == "401"
        and stub_saw(f"{path}/2") and rec.get("decision") == "spliced",
        f"{detail}; the inspector {'the same' if kept() else 'restarted'}; "
        f"answers {first!r}, {second!r}; the stub "
        f"{'logged' if stub_saw(f'{path}/2') else 'never saw'} the second; "
        f"record: {rec}")

    nonce = os.urandom(8).hex()
    path, seen = f"/held/{nonce}", len(records())
    first, (ok, detail), second = hold_across(
        "splice", SPLICED, path,
        lambda: swapped(UNSPLICED_EDITOR, UNSPLICED_POLICY))
    rec = splice_record(seen)
    row(f"reload: a splice of {SPLICED} held across a reload that no longer "
        "splices it is closed, the inspector the same: its second request "
        "never reaches the stub",
        ok and kept() and first == "401"
        and (second or "").startswith("closed")
        and not stub_saw(f"{path}/2"),
        f"{detail}; the inspector {'the same' if kept() else 'restarted'}; "
        f"answers {first!r}, {second!r}; the stub "
        f"{'logged' if stub_saw(f'{path}/2') else 'never saw'} the second")
    rc, lines, err = refused_lines()
    listed = [x for x in lines
              if re.search(rf"\s{re.escape(SPLICED)}\s", x)]
    row(f"reload: and its record says blocked, {DROP_CLOSED_AT_RELOAD}, "
        "which log --refused leaves out",
        rec.get("mode") == "splice" and rec.get("decision") == "blocked"
        and rec.get("reason") == DROP_CLOSED_AT_RELOAD and rc == 0
        and not listed,
        f"record: {rec}; log --refused rc={rc} {err} lists {listed}")

    nonce = os.urandom(8).hex()
    path = f"/upgrade/{nonce}"
    first, (ok, detail), second = hold_across(
        "upgrade", PROVIDER, path,
        lambda: reloaded("rule", "allow", HUT, f"moatery-rig-{nonce}.example"))
    rec = await_(lambda: record_for(path), 5) or {}
    row("reload: a tunnel past a 101 held across a reload that still allows "
        "its upgrade carries on: its second line reaches the stub and comes "
        "back, and the record says allowed 101",
        ok and kept() and first == f"101 {nonce}-1"
        and second == f"{nonce}-2"
        and stub_has(f"echo {nonce}-2") and rec.get("decision") == "allowed"
        and rec.get("status") == 101,
        f"{detail}; the inspector {'the same' if kept() else 'restarted'}; "
        f"answers {first!r}, {second!r}; record: "
        f"{rec.get('decision')} {rec.get('status')} {rec.get('reason')}")

    nonce = os.urandom(8).hex()
    path = f"/upgrade/{nonce}"
    first, (ok, detail), second = hold_across(
        "upgrade", PROVIDER, path,
        lambda: reloaded("rule", "block", HUT, PROVIDER, "--method", "GET",
                         "--path", "/upgrade/*"))
    rec = await_(lambda: record_for(path), 5) or {}
    row("reload: a tunnel past a 101 held across a reload that blocks its "
        "upgrade is closed, the inspector the same: its second line never "
        f"reaches the stub, and the record says blocked 101, "
        f"{DROP_CLOSED_AT_RELOAD}",
        ok and kept() and first == f"101 {nonce}-1"
        and (second or "").startswith("closed")
        and not stub_has(f"echo {nonce}-2")
        and rec.get("decision") == "blocked" and rec.get("status") == 101
        and rec.get("reason") == DROP_CLOSED_AT_RELOAD,
        f"{detail}; the inspector {'the same' if kept() else 'restarted'}; "
        f"answers {first!r}, {second!r}; the stub "
        f"{'echoed' if stub_has(f'echo {nonce}-2') else 'never saw'} the "
        f"second; record: {rec.get('decision')} {rec.get('status')} "
        f"{rec.get('reason')}")

    nonce = os.urandom(8).hex()
    path = f"/switch/{nonce}"
    since = int(time.time()) - 1
    got = exec_in(["python3", "-c", UNOFFERED_SWITCH, PROVIDER, path],
                  timeout=60)
    said = got.stdout.strip()
    rec = await_(lambda: record_for(path), 5) or {}

    def journal():
        return [ln for ln in run(
            ["journalctl", "--user", "-u", INSPECT_SERVICE, "--since",
             f"@{since}", "-o", "cat"], check=False).stdout.splitlines()
            if "offered no upgrade" in ln]
    why = await_(journal, 5) or []
    row("switch: a 101 to a GET that offered no upgrade gets the hut a 502, "
        "the line it sends after never reaches the stub, the record says "
        f"blocked, {DROP_RELAY_FAILED}, and the journal says why",
        stub_logged(path) and said == "502"
        and not stub_has(f"echo {nonce}-1")
        and rec.get("decision") == "blocked"
        and rec.get("reason") == DROP_RELAY_FAILED and len(why) == 1,
        f"the stub {'answered' if stub_logged(path) else 'never saw'} it; "
        f"the hut got {said!r} {got.stderr.strip()[-120:]!r}; the stub "
        f"{'echoed' if stub_has(f'echo {nonce}-1') else 'echoed nothing'}; "
        f"record: {rec.get('decision')} {rec.get('reason')!r}; journal "
        f"{why}")

    ok, detail = swapped(BROKERED_EDITOR, POLICY)
    broker = await_(lambda: show(BROKER_SERVICE, "ActiveState") == "active",
                    30)
    row("reload: network-policy puts the rig's policy back, and the broker "
        "runs", ok and bool(broker), detail)

    # The control is the loop's download, which an allow leaves whole.
    path = f"/slow/{SLOW_CHUNKS}/{os.urandom(8).hex()}"
    inspector = invocation(INSPECT_SERVICE)
    download = subprocess.Popen(
        ["podman", "exec", "--user", USER, HUT, "bash", "-o", "pipefail",
         "-c", f"curl -sSf --max-time 60 'https://{PROVIDER}{path}' "
               "| sha256sum"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        began = await_(lambda: stub_logged(path), 10)
        running = download.poll() is None
        ok, detail = reloaded("rule", "block", HUT, PROVIDER, "--method",
                              "GET", "--path", "/slow/*")
        out, err = download.communicate(timeout=60)
    finally:
        if download.poll() is None:
            download.kill()
            download.wait()
    rec = await_(lambda: record_for(path), 5) or {}
    whole = out.split()[:1] == [hashlib.sha256(SLOW_BYTES).hexdigest()]
    row("reload: a download through the inspector, begun before a block of "
        "its path and running when the block began, is cut short, the "
        f"inspector the same, and its record says blocked 200, "
        f"{DROP_CLOSED_AT_RELOAD}",
        bool(began) and ok and running and kept() and not whole
        and download.returncode != 0 and rec.get("decision") == "blocked"
        and rec.get("status") == 200
        and rec.get("reason") == DROP_CLOSED_AT_RELOAD,
        f"begun {bool(began)}, running {running}; {detail}; the inspector "
        f"{'the same' if kept() else 'restarted'}; curl "
        f"rc={download.returncode} {err.strip()[-120:]!r}; whole {whole}; "
        f"record: {rec.get('decision')} {rec.get('status')} "
        f"{rec.get('reason')}")
    row("reload: network-policy puts the rig's policy back again",
        *swapped(BROKERED_EDITOR, POLICY))


def record_rows(without_reopen):
    say("record: its rotation")
    # Ended, not begun: a start while the timer's run is under way joins
    # it, and that run measured the record before the line below.
    ran = await_(lambda: show(ROTATE_SERVICE,
                              "ExecMainExitTimestampMonotonic")
                 not in ("", "0")
                 and show(ROTATE_SERVICE, "ActiveState") == "inactive", 75)
    timer, result, status = (show(ROTATE_TIMER, "ActiveState"),
                             show(ROTATE_SERVICE, "Result"),
                             show(ROTATE_SERVICE, "ExecMainStatus"))
    row("record: the rotation's timer is active with the pod, and has run "
        "the rotation, which exited 0",
        timer == "active" and ran and result == "success" and status == "0",
        f"timer {timer}; ran {bool(ran)}; result {result}, status {status}")
    if without_reopen:
        write_drop_in("rotate", "[Service]\nExecStart=\n"
                      f"ExecStart=/usr/bin/mv {RECORD} {rotated(RECORD, 1)}\n")
        say("  the rotation signals nothing, as asked")
    # A line the record's readers skip, as they do one being written.
    with RECORD.open("ab") as handle:
        handle.write(b"x" * ROTATE_BYTES + b"\n")
    started = run(["systemctl", "--user", "start", ROTATE_SERVICE],
                  check=False, timeout=60)
    path = f"/record/{os.urandom(8).hex()}"
    got = exec_in([*CURL, f"https://{PROVIDER}{path}"])
    rec = await_(lambda: record_for(path), 5)
    try:
        moved = rotated(RECORD, 1).read_bytes()
    except FileNotFoundError:
        moved = b""
    padded, stale = b"x" * 1024 in moved, path.encode() in moved
    size = RECORD.stat().st_size if RECORD.exists() else None
    row("record: past its size it is moved aside, and the next request's "
        "line is in a new record, not the moved one",
        started.returncode == 0 and padded and not stale
        and rec is not None and size is not None and size < ROTATE_BYTES,
        f"rc={started.returncode} {started.stderr.strip()[-160:]}; "
        f"http={got.stdout.strip()!r}; moved: {len(moved)} bytes, padded "
        f"{padded}, the line in it {stale}; new record: {size} bytes, the "
        f"line in it {rec is not None}")
    if without_reopen:
        remove_drop_in("rotate")
        reload()
        # What the rotation leaves out, so the rows after read the record.
        run(["systemctl", "--user", "kill", "--kill-whom=main", "-s", "HUP",
             INSPECT_SERVICE], check=False)


def restart_rows(count, tag):
    say("persist, and workload restarts")
    exec_in(["sh", "-c", f"echo {tag} > /var/tmp/moatery-rig-reset; "
             f'echo {tag} > "{INSIDE}/{KEPT}"'])
    for i in range(1, count + 1):
        reset_failed()
        before = len(starts())
        run(["systemctl", "--user", "restart", SERVICE], check=False)
        start_row(f"restart: after workload restart {i}, the first request "
                  "was inspected", await_start(before))
        if i == 1:
            seen = exec_in(["sh", "-c",
                            "cat /var/tmp/moatery-rig-reset 2>/dev/null "
                            f'|| echo gone; cat "{INSIDE}/{KEPT}"']
                           ).stdout.split()
            row("persist: after a restart, a file outside the home is gone "
                "and one in it is there", seen == ["gone", tag],
                f"outside, in the home: {seen}")

    say("pod restarts")
    for i in range(1, count + 1):
        reset_failed()
        pid, before = infra_pid(), len(starts())
        was = netns_of(pid)
        run(["systemctl", "--user", "restart", POD_SERVICE], check=False)
        seen = await_start(before)
        now = infra_pid()
        found = tables(now)
        row(f"restart: pod restart {i} keeps the held namespace, with the "
            "rules in it",
            now not in (None, pid) and netns_of(now) == was == held()
            and RULES <= found,
            f"infra pid {pid} -> {now}, namespace {was} -> "
            f"{netns_of(now)}, held {held()}: "
            f"{sorted(found) or 'no tables'}")
        start_row(f"restart: after pod restart {i}, the first request was "
                  "inspected", seen)


def stop_rows():
    say("stop")
    stopped = hut("stop", HUT)
    now, mine = states(), listed()
    row("stop: every unit inactive, the timer too, no pod, no container, "
        "the namespace let go, and ls says so",
        stopped.returncode == 0 and set(now.values()) == {"inactive"}
        and not exists("pod") and not exists("container")
        and not NAMESPACE.exists()
        and mine is not None and mine[1:2] == ["inactive"],
        f"rc={stopped.returncode}; units {now}; pod {exists('pod')}, "
        f"container {exists('container')}; namespace's file "
        f"{NAMESPACE.exists()}; ls: {mine}")
    before = len(starts())
    entered = hut("enter", HUT, "--", "true")
    seen, mine = await_start(before), listed()
    row("stop: enter starts it again, and ls says so",
        entered.returncode == 0 and mine is not None
        and mine[1:2] == ["active"],
        f"rc={entered.returncode} {entered.stderr.strip()[-200:]}; "
        f"ls: {mine}")
    start_row("stop: after enter, the first request was inspected", seen)


def autostart_rows():
    """What the manager does at login, or at boot for a lingering user, is
    start default.target; it is started here the same way, the hut
    stopped, and it is the manager that starts the hut."""
    say("autostart")
    wanted = show(SERVICE, "WantedBy").split()
    hut("stop", HUT)
    before = len(starts())
    run(["systemctl", "--user", "start", "default.target"], check=False,
        timeout=180)
    seen = await_start(before)
    now, found = states(), tables(infra_pid())
    row("autostart: the manager's start of default.target starts the "
        "stopped hut, with the rules",
        "default.target" in wanted and now["workload"] == "active"
        and RULES <= found,
        f"WantedBy={wanted}; units {now}; {sorted(found) or 'no tables'}")
    start_row("autostart: and its first request was inspected", seen)


def outside_rows():
    say("outside systemd")
    pid, before, was = infra_pid(), len(starts()), held()
    run(["podman", "pod", "restart", HUT], check=False, timeout=120)
    seen = await_start(before)
    # podman starts the workload outside the units' order, so the
    # listeners may not be back for its first request. The held
    # namespace's rules still send it to them: served, or refused
    # without leaving.
    if seen is None:
        row("outside: the first request after it was inspected or "
            "refused, and never reached the provider", False,
            "the workload's first act wrote no line in 30 s")
    else:
        nonce, code = (seen + ["", ""])[:2]
        ok, detail = served(f"/start/{nonce}", code)
        row("outside: the first request after it was inspected or "
            "refused, and never reached the provider",
            ok or (code == "000" and not stub_logged(f"/start/{nonce}")),
            detail)
    now = infra_pid()
    found = tables(now)
    entered = hut("enter", HUT, "--", "true")
    row("outside: after podman pod restart the pod is in the held "
        "namespace, with the rules, and enter serves it",
        now not in (None, pid) and netns_of(now) == was is not None
        and RULES <= found and entered.returncode == 0,
        f"infra pid {pid} -> {now}, namespace {was} -> {netns_of(now)}: "
        f"{sorted(found) or 'no tables'}; enter rc={entered.returncode} "
        f"{entered.stderr.strip()[-160:]}")
    said, ps1 = interactive()
    mine = listed()
    row("outside: and a shell in it does not warn, nor ls",
        NOT_PROTECTED not in said and "UNPROTECTED" not in ps1
        and mine is not None and "unprotected" not in mine,
        f"stderr {said.strip()[-200:]!r}; PS1 {ps1!r}; ls: {mine}")

    # The user is root over the namespace, from the host: the moat does
    # not stand against the user, and ls and enter say what is missing.
    run(["podman", "unshare", "nsenter", f"--net={NAMESPACE}", "nft",
         "delete", "table", "inet", "moatery"], check=False)
    listing = hut("ls")
    mine = listed()
    entered = hut("enter", HUT, "--", "true")
    row("outside: with a table deleted from the host, ls marks the hut "
        "unprotected and says so, and enter refuses it",
        mine is not None and mine[-1] == "unprotected"
        and f"hut {HUT} is not protected" in listing.stderr
        and entered.returncode != 0 and "no moatery rules" in entered.stderr,
        f"ls: {mine}; stderr {listing.stderr.strip()[-160:]!r}; enter "
        f"rc={entered.returncode} {entered.stderr.strip()[-160:]}")
    hut("stop", HUT)
    # After the stop no workload is left to write a line.
    before = len(starts())
    entered = hut("enter", HUT, "--", "true")
    seen = await_start(before)
    found, mine = tables(infra_pid()), listed()
    row("outside: stop, then enter, serves it again with the rules, and ls "
        "no longer marks it",
        entered.returncode == 0 and RULES <= found
        and mine is not None and "unprotected" not in mine,
        f"rc={entered.returncode} {entered.stderr.strip()[-200:]}; "
        f"{sorted(found) or 'no tables'}; ls: {mine}")
    start_row("outside: and its first request was inspected", seen)

    got = run(["podman", "run", "--rm", "--network", "none",
               "-v", f"{CONFIG / 'prompt.sh'}:/etc/profile.d/moathut.sh:ro,z",
               "-v", f"{MARK}:/run/moathut/netns:ro,z", IMAGE,
               "bash", "--rcfile", "/etc/profile.d/moathut.sh", "-ic",
               'printf "%s\\n" "$PS1"'], check=False, timeout=120)
    row("outside: a container run by hand from the hut's image and files "
        "warns that the hut is not protected, and its prompt says "
        "UNPROTECTED",
        f"hut {HUT} is not protected by the moat" in got.stderr
        and f"\u2b22 {HUT} UNPROTECTED" in got.stdout,
        f"rc={got.returncode} stderr {got.stderr.strip()[-200:]!r}; PS1 "
        f"{got.stdout.strip()!r}")

    write_drop_in("pod", POD_LEFT)
    hut("stop", HUT)
    left = exists("pod")
    started = run(["podman", "pod", "start", HUT], check=False, timeout=60)
    running = infra_pid()
    row("outside: a pod the hut left, started by podman with the "
        "namespace's unit stopped, does not start: nothing of it runs",
        left and started.returncode != 0 and running is None
        and not exists("container"),
        f"pod left {left}; start rc={started.returncode} "
        f"{(started.stderr or started.stdout).strip()[-200:]}; infra pid "
        f"{running}")
    run(["podman", "pod", "rm", "-f", "-i", HUT], check=False, timeout=60)
    remove_drop_in("pod")
    reload()


def load_state(unit):
    return run(["systemctl", "--user", "show", "-p", "LoadState", "--value",
                unit], check=False).stdout.strip()


def label_of(path):
    try:
        return os.getxattr(path, "security.selinux").rstrip(b"\0").decode()
    except OSError as exc:
        return exc.strerror


def hut_level(config=CONFIG):
    path = config / "hut.json"
    return json.loads(path.read_text()).get("level") if path.exists() \
        else None


def label_rows():
    """No other hut runs at the hut's level, so what is labelled with it
    is the hut's alone; podman's own levels are drawn from the same
    categories, two of 1024, and one drawn twice is a 1 in 523776."""
    say("label")
    level = hut_level()
    current = exec_in(["cat", "/proc/self/attr/current"]).stdout
    current = current.strip("\0\n ")
    own = {p.name: label_of(p) for p in
           (HUT_HOME, CONFIG / "bundle.pem", CONFIG / "prompt.sh", MARK)}
    row("label: the workload runs at the hut's level, and its home, "
        "bundle, prompt and mark are labelled at it",
        bool(level) and current == f"system_u:system_r:container_t:{level}"
        and all(v == f"system_u:object_r:container_file_t:{level}"
                for v in own.values()),
        f"level {level}; workload {current!r}; {own}")
    shm = exec_in(["sh", "-c", "touch /dev/shm/moatery-rig && rm "
                   "/dev/shm/moatery-rig && echo ok"])
    row("label: its /dev/shm, the pod's, is writable",
        shm.stdout.strip() == "ok",
        f"rc={shm.returncode} {shm.stderr.strip()[-200:]}")
    reads = []
    for opts in ((), ("--security-opt", f"label=level:{level}")):
        got = run(["podman", "run", "--rm", "--network", "none",
                   "--userns", "keep-id", "--user", USER, *opts, "-v",
                   f"{HUT_HOME}:/d", IMAGE, "ls", "-a", "/d"],
                  check=False, timeout=120)
        reads.append(got)
    other, same = reads
    row("label: a container at podman's own level is refused the hut's "
        "home, which one at the hut's level reads",
        other.returncode != 0 and "Permission denied" in other.stderr
        and same.returncode == 0 and ".bashrc" in same.stdout.split(),
        f"podman's level rc={other.returncode} "
        f"{other.stderr.strip()[-160:]!r}; the hut's rc={same.returncode} "
        f"{same.stderr.strip()[-160:]!r}")


def like_rows(tag):
    say("like")
    made = hut("create", TWIN, "--like", HUT, "--seccomp", "debug",
               timeout=300)
    mine, twin = (json.loads((c / "hut.json").read_text())
                  if (c / "hut.json").exists() else {}
                  for c in (CONFIG, TWIN_CONFIG))
    same = {k: mine.get(k) == twin.get(k) for k in ("image", "mounts")}
    policy = (TWIN_CONFIG / "policy.json").exists() and (
        (TWIN_CONFIG / "policy.json").read_bytes()
        == (CONFIG / "policy.json").read_bytes())
    row("like: create --like gives the hut's policy, as edited, its image "
        "and its mounts",
        made.returncode == 0 and policy and all(same.values()),
        f"rc={made.returncode} {made.stderr.strip()[-200:]}; policy "
        f"{policy}; {same}")
    entry = listed(TWIN)
    levels = (hut_level(), hut_level(TWIN_CONFIG))
    row("like: and neither its autostart, its home nor its level; its "
        "profile is debug, as given",
        entry == [TWIN, "inactive", IMAGE, "seccomp:debug"]
        and not (TWIN_SHARE / "home" / KEPT).exists()
        and all(levels) and levels[0] != levels[1],
        f"ls: {entry}; {KEPT} in its home: "
        f"{(TWIN_SHARE / 'home' / KEPT).exists()}; levels {levels}")
    got = hut("enter", TWIN, "--", "cat", f"{READONLY_AT}/file",
              timeout=300)
    row("like: entered, it reads the :ro mount at its DST",
        got.returncode == 0 and got.stdout.strip() == tag,
        f"rc={got.returncode} {got.stdout.strip()!r} "
        f"{got.stderr.strip()[-200:]}")
    shared = PROJECT / SHARED
    wrote = hut("enter", HUT, "--", "sh", "-c", f'echo {tag} > "{shared}"',
                timeout=300)
    got = hut("enter", TWIN, "--", "cat", str(shared), timeout=300)
    row("like: what the hut, entered as well, writes in their shared "
        "mount, it reads",
        wrote.returncode == 0 and got.returncode == 0
        and got.stdout.strip() == tag,
        f"hut rc={wrote.returncode} {wrote.stderr.strip()[-160:]}; twin "
        f"rc={got.returncode} {got.stdout.strip()!r} "
        f"{got.stderr.strip()[-160:]}")
    hut("stop", HUT)
    (TWIN_SHARE / "home" / SECCOMP_PROBE).write_text(SECCOMP_SCRIPT)
    debug = seccomp_probe("--user", USER, name=TWIN)
    row("like: under debug, ptrace reaches the kernel, and a namespace is "
        "refused still",
        not differing(debug, SECCOMP_DEBUG),
        f"differing: {differing(debug, SECCOMP_DEBUG)}")
    removed = hut("rm", TWIN, "--home")
    row("like: rm --home leaves nothing of it",
        removed.returncode == 0 and not TWIN_CONFIG.exists()
        and not TWIN_SHARE.exists() and listed(TWIN) is None,
        f"rc={removed.returncode}; config {TWIN_CONFIG.exists()}, share "
        f"{TWIN_SHARE.exists()}")


def host_listener():
    """A TCP port on every host address, which no rule admits: the
    socket, and what each connection to it sent, as it arrives."""
    server = socket.create_server(("0.0.0.0", 0))
    got = []

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    got.append(conn.recv(256).decode(errors="replace")
                               .strip())
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    return server, got


def uninspected_rows(tag, ruled):
    say("uninspected")
    made = hut("create", OPEN, "--network-policy", "none", timeout=300)
    services = [f"{OPEN_UNIT}-{s}" for s in ("inspect.service",
                                             "resolve.service",
                                             "rotate.timer")]
    files = [p.name for p in (OPEN_CONFIG / "policy.json",
                              OPEN_CONFIG / "bundle.pem",
                              *(UNITS / s for s in services))
             if p.exists()]
    loads = {s: load_state(s) for s in services}
    entry = listed(OPEN)
    row("uninspected: create --network-policy none writes no policy, "
        "bundle or listener, and ls marks it network-policy:none",
        made.returncode == 0 and not files
        and set(loads.values()) == {"not-found"}
        and entry == [OPEN, "inactive", IMAGE, "network-policy:none"],
        f"rc={made.returncode} {made.stderr.strip()[-200:]}; files {files}; "
        f"{loads}; ls: {entry}")
    if ruled:
        pythonpath = "".join(f"Environment=PYTHONPATH={v}\n"
                             for v in PROGRAM_ENV.values())
        write_drop_in("open pod", (
            "[Service]\n" + pythonpath
            + f"ExecStartPost=podman unshare {sys.executable} -s "
              f"{OPEN_RULES}\n"))
        say("  the rules loaded into its namespace, as asked")
    entered = hut("enter", OPEN, "--", "true", timeout=300)
    found = tables(infra_pid(OPEN)) & RULES
    row("uninspected: entered, its namespace holds no moatery table",
        entered.returncode == 0 and not found,
        f"rc={entered.returncode} {entered.stderr.strip()[-200:]}; tables "
        f"{sorted(found)}")
    said, ps1 = interactive("--user", USER, name=OPEN)
    row("uninspected: an interactive shell's prompt says uninspected, and "
        "warns of nothing",
        f"\u2b22 {OPEN} uninspected" in ps1 and NOT_PROTECTED not in said,
        f"prompt {ps1!r}; stderr {said.strip()[-160:]!r}")
    server, got = host_listener()
    try:
        target = f"{HOST_MAPPED}:{server.getsockname()[1]}"
        sent = run(["podman", "exec", "--user", USER, OPEN, "python3", "-c",
                    SEND, target, tag], check=False,
                   timeout=30).stdout.strip()
        arrived = await_(lambda: tag in got, 10)
        row("uninspected: a TCP connect to a host port no rule admits "
            "arrives, and the listener reads what the hut sent",
            sent == "sent" and arrived,
            f"{target}: {sent!r}; the listener read {got}")
        before = len(got)
        hut("enter", HUT, "--", "true", timeout=300)
        blocked = exec_in(["python3", "-c", SEND, target,
                           "inspected"]).stdout.strip()
        row("uninspected: from the rig's hut, the same connect times out, "
            "and the listener reads nothing from it",
            blocked == "TimeoutError" and len(got) == before,
            f"{target}: {blocked!r}; the listener read {got[before:]}")
    finally:
        server.close()
    refused = [hut(*words) for words in (("rule", "allow", OPEN,
                                          "example.com"),
                                         ("log", OPEN),
                                         ("network-policy", OPEN))]
    row("uninspected: rule allow, log and network-policy refuse it, naming "
        "--network-policy none",
        all(r.returncode == 1 and "--network-policy none" in r.stderr
            for r in refused),
        "; ".join(f"rc={r.returncode} {r.stderr.strip()[-120:]}"
                  for r in refused))
    remove_drop_in("open pod")
    removed = hut("rm", OPEN, "--home")
    row("uninspected: rm --home leaves nothing of it",
        removed.returncode == 0 and not OPEN_CONFIG.exists()
        and not OPEN_SHARE.exists() and listed(OPEN) is None
        and not exists("pod", OPEN),
        f"rc={removed.returncode}; config {OPEN_CONFIG.exists()}, share "
        f"{OPEN_SHARE.exists()}, pod {exists('pod', OPEN)}")


def let_go_of_what_rm_left():
    """The rig's hut's units, by name, its files and its namespace, as an
    rm that a start raced, or one --rm-unguarded, can leave them."""
    run(["systemctl", "--user", "stop", *SERVICES], check=False)
    for path in UNIT_FILES:
        path.unlink(missing_ok=True)
    run(["systemctl", "--user", "daemon-reload"], check=False)
    run(["systemctl", "--user", "reset-failed", *SERVICES], check=False)
    run(["podman", "unshare", "umount", "-l", str(NAMESPACE)], check=False)
    NAMESPACE.unlink(missing_ok=True)
    shutil.rmtree(BROKER_SOCKET.parent, ignore_errors=True)


def nothing_left(removed):
    """Whether rm left nothing of the rig's hut: no unit running, no file,
    no pod, and the namespace not held, nor served by a pasta; and what
    there was."""
    up = {unit: state for unit, state in states().items()
          if state != "inactive"}
    files = [p.name for p in UNIT_FILES if p.exists()]
    namespace = held()
    pasta = pasta_words(NAMESPACE)
    clear = (removed.returncode == 0 and not up and not files
             and not exists("pod") and not NAMESPACE.exists()
             and namespace is None and pasta is None
             and not CONFIG.exists())
    return clear, (
        f"rm rc={removed.returncode} {removed.stderr.strip()[-200:]}; "
        f"up {up}; files {files}; pod {exists('pod')}; namespace file "
        f"{NAMESPACE.exists()}, held {namespace}; pasta "
        f"{pasta is not None}; config {CONFIG.exists()}")


def rm_left_rows(unguarded):
    env = None
    if unguarded:
        env = {"PYTHONPATH": ":".join(filter(None, (
            str(RM_UNGUARDED), TOOL_ENV.get("PYTHONPATH"))))}
        say("  rm has no lock, stops nothing twice and lets nothing go, "
            "as asked")
    hut("create", HUT, "--network-policy", str(PLAIN_POLICY))
    started = hut("enter", HUT, "--", "true")
    removing = subprocess.Popen(
        [*TOOL, "rm", HUT, "--home"], cwd=RIG,
        env={**TOOL_ENV, **(env or {})}, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    # The window is the stop: the workload's unit is deactivating, and
    # the namespace's stop is queued behind it.
    state = ""
    deadline = time.monotonic() + 60
    while removing.poll() is None and time.monotonic() < deadline:
        state = run(["systemctl", "--user", "is-active", SERVICE],
                    check=False).stdout.strip()
        if state != "active":
            break
    stopping = removing.poll() is None and state == "deactivating"
    entered = hut("enter", HUT, "--", "true", env=env)
    out, err = removing.communicate(timeout=180)
    removed = subprocess.CompletedProcess(removing.args, removing.returncode,
                                          out, err)
    row("rm: an enter is made while rm --home stops the hut",
        started.returncode == 0 and stopping,
        f"first enter rc={started.returncode} "
        f"{started.stderr.strip()[-160:]}; the workload {state!r} with rm "
        f"{'running' if stopping else 'done'}")
    row("rm: that enter waits, and finds no hut",
        entered.returncode != 0 and f"no hut {HUT}" in entered.stderr,
        f"rc={entered.returncode} {entered.stderr.strip()[-200:]}")
    clear, seen = nothing_left(removed)
    row("rm: after it nothing of the hut runs, is held or is on disk",
        clear, seen)
    let_go_of_what_rm_left()
    run(["podman", "unshare", "rm", "-rf", "--", str(CONFIG), str(STATE),
         str(SHARE)], check=False)

    hut("create", HUT, "--network-policy", str(PLAIN_POLICY))
    started = hut("enter", HUT, "--", "true")
    run(["systemctl", "--user", "kill", "-s", "KILL", "--kill-whom=main",
         NETNS_SERVICE], check=False)
    down = await_(lambda: show(NETNS_SERVICE, "ActiveState")
                  in ("failed", "inactive"), 30)
    namespace = held()
    row("rm: a namespace's holder killed leaves it held",
        started.returncode == 0 and down and NAMESPACE.exists()
        and namespace is not None,
        f"enter rc={started.returncode}; its unit "
        f"{show(NETNS_SERVICE, 'ActiveState')}; file {NAMESPACE.exists()}, "
        f"held {namespace}")
    clear, seen = nothing_left(hut("rm", HUT, "--home", env=env))
    row("rm: then rm --home lets it go", clear, seen)
    let_go_of_what_rm_left()
    run(["podman", "unshare", "rm", "-rf", "--", str(CONFIG), str(STATE),
         str(SHARE)], check=False)


def rm_rows(tag, unguarded):
    say("rm")
    refused = hut("credential", "rm", CREDENTIAL)
    row("rm: credential rm is refused while the hut names it",
        refused.returncode != 0 and "named by" in refused.stderr
        and SEALED.exists() and DESCRIBED.exists(),
        f"rc={refused.returncode} {refused.stderr.strip()[-160:]}")
    remove_drop_ins()
    # A hut nothing reached has no record.
    recorded = RECORD.exists()
    removed = hut("rm", HUT)
    left = [p.name for p in UNIT_FILES if p.exists()]
    loads = {short(s): load_state(s) for s in SERVICES}
    row("rm: no unit, pod or container is left, nor the broker's socket, "
        "and ls does not list it",
        removed.returncode == 0 and not left
        and set(loads.values()) == {"not-found"}
        and not exists("pod") and not exists("container")
        and not BROKER_SOCKET.parent.exists() and listed() is None,
        f"rc={removed.returncode}; files left {left}; {loads}; pod "
        f"{exists('pod')}, container {exists('container')}; socket "
        f"directory {BROKER_SOCKET.parent.exists()}")
    row("rm: the hut's home and its record stay",
        (HUT_HOME / KEPT).exists() and LOGS.is_dir()
        and RECORD.exists() == recorded,
        f"{KEPT} in the home: {(HUT_HOME / KEPT).exists()}; record: "
        f"{recorded} -> {RECORD.exists()}; said {removed.stdout.split()}")
    made = hut("create", HUT, "--network-policy", str(PLAIN_POLICY))
    run(["systemctl", "--user", "start", "default.target"], check=False,
        timeout=180)
    now = states()
    row("rm: a hut made without --autostart, default.target does not "
        "start",
        made.returncode == 0 and set(now.values()) == {"inactive"},
        f"units {now}")
    got = hut("enter", HUT, "--", "cat", f"{INSIDE}/{KEPT}")
    broker = (UNITS / BROKER_SERVICE).exists()
    row("rm: create again, with a policy naming no credential, finds the "
        "home and writes no broker",
        made.returncode == 0 and got.stdout.strip() == tag and not broker,
        f"create rc={made.returncode}; enter: {got.stdout.strip()!r} "
        f"{got.stderr.strip()[-200:]}; broker unit {broker}")
    removed = hut("rm", HUT, "--home")
    row("rm --home: the home goes too",
        removed.returncode == 0 and not SHARE.exists()
        and not CONFIG.exists(),
        f"rc={removed.returncode}; home {SHARE.exists()}, config "
        f"{CONFIG.exists()}")
    gone = hut("credential", "rm", CREDENTIAL)
    row("rm: then credential rm removes the credential",
        gone.returncode == 0 and not SEALED.exists()
        and not DESCRIBED.exists() and credential_listed() is None,
        f"rc={gone.returncode} {gone.stderr.strip()[-160:]}; files "
        f"{SEALED.exists()}, {DESCRIBED.exists()}")
    rm_left_rows(unguarded)


audit_mark = None


def audit_size():
    got = riglib.sudo(["stat", "-c", "%s", AUDIT_LOG], check=False)
    return int(got.stdout) if got.returncode == 0 else None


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


# A listener unit runs under NoNewPrivileges=yes and execs podman to
# find the pod, so the automatic transition to container_runtime_t is
# denied and podman keeps unconfined_t. Accepted: tests/manual/README.md,
# "The listeners' nnp_transition denial".
ACCEPTED_AVC = ("{ nnp_transition }", 'comm="python3"',
                "scontext=unconfined_u:unconfined_r:unconfined_t:",
                "tcontext=unconfined_u:unconfined_r:container_runtime_t:")


# A vsock socket that reaches the kernel in a container, where the vsock
# module is not loaded, asks to load it, and container_t may not. Logged
# only where the probe's vsock gets past the filter. Accepted:
# tests/manual/README.md, "The vsock probe's module_request denial".
VSOCK_AVC = ("{ module_request }", 'comm="python3"', 'kmod="net-pf-40"',
             "scontext=system_u:system_r:container_t:",
             "tcontext=system_u:system_r:kernel_t:")


def accepted_avc(line, accepted=(ACCEPTED_AVC,)):
    return any(all(part in line for part in parts) for parts in accepted)


def filter_row(label, ok, detail, accepted=(ACCEPTED_AVC,)):
    """A row that also holds no AVC was logged since the last one, apart
    from the accepted ones: the listeners' unless told otherwise."""
    avcs = new_avcs()
    count = 0
    if avcs:
        count = sum(accepted_avc(ln, accepted) for ln in avcs)
        avcs = [ln for ln in avcs if not accepted_avc(ln, accepted)]
    row(label, ok and avcs == [],
        f"{detail}; AVCs: "
        + ("unreadable" if avcs is None else str(avcs[:3]) if avcs
           else "none")
        + (f" ({count} accepted)" if count else ""))


def post(path, body):
    """A POST from the hut's user to the provider: (status, the stub's
    JSON or {}, stderr)."""
    got = exec_in(["curl", "-s", "-S", "--max-time", "15", "-w",
                   "\n%{http_code}", "-H", "Content-Type: text/plain",
                   "--data-binary", body, f"https://{PROVIDER}{path}"])
    text, _, code = got.stdout.rpartition("\n")
    try:
        answer = json.loads(text) if code == "200" else {}
    except ValueError:
        answer = {}
    return code, answer, got.stderr.strip()


def stub_has(nonce):
    return nonce in STUB_LOG.read_text()


def filters_digest():
    try:
        return json.loads(STATUS.read_text()).get(REQUEST_FILTERS_DIGEST_KEY)
    except (OSError, ValueError):
        return None


def host_connects(address):
    s = socket.socket()
    s.settimeout(3)
    try:
        s.connect(address)
        return "connected"
    except OSError as exc:
        return type(exc).__name__
    finally:
        s.close()


def filter_rows(secret):
    """The hut's inspector running the sandboxed filter on the provider's
    bodies, under its own unit."""
    say("filter")
    global audit_mark
    audit_mark = audit_size()
    since = int(time.time())
    entered = hut("enter", HUT, "--", "true")
    nonce = os.urandom(8).hex()
    body = f"moatery-rig-body {nonce}"
    code, got, err = post(f"/control/{nonce}", body)
    logged = await_(lambda: stub_has(nonce), 5)
    want = hashlib.sha256(body.encode()).hexdigest()
    unfiltered = filters_digest()
    filter_row(
        "filter: with no filters, a POST reaches the provider with its own "
        "body, and the stub logs it",
        entered.returncode == 0 and not (CONFIG / FILTERS.name).exists()
        and unfiltered == "" and code == "200"
        and got.get("body_sha256") == want and logged,
        f"enter rc={entered.returncode}; digest {unfiltered!r}; "
        f"http={code!r} {err}; sha256 {got.get('body_sha256')} (sent "
        f"{want}); the stub {'logged' if logged else 'never saw'} it")

    before = invocation(INSPECT_SERVICE)
    edited = hut("request-filters", HUT,
                 env={"VISUAL": "", "EDITOR": str(FILTERS_EDITOR)})
    document = CONFIG / "request-filters.json"
    text = document.read_text() if document.exists() else None
    want = inspect_policy_digest(FILTERS.read_text())
    digest = await_(lambda: filters_digest() == want and want, 40)
    after = invocation(INSPECT_SERVICE)
    filter_row(
        "filter: request-filters, with an $EDITOR, makes the hut filtered "
        "and restarts the inspector, whose status names the document",
        edited.returncode == 0 and text == FILTERS.read_text()
        and after != before and show(INSPECT_SERVICE, "ActiveState")
        == "active" and digest == want,
        f"rc={edited.returncode} {edited.stdout.strip()[-200:]} "
        f"{edited.stderr.strip()[-200:]}; invocation {before[:8]} -> "
        f"{after[:8]}; digest {filters_digest()} (file {want})")

    nonces = {k: os.urandom(8).hex()
              for k in ("rewrite", "refuse", "crash", "probe")}
    rewrite = f"/rewrite/{nonces['rewrite']}"
    code, got, err = post(rewrite, f"original {nonces['rewrite']}")
    marker = f"{REWRITTEN} {nonces['rewrite']}"
    keyed = got.get("authorization") == f"Bearer {secret}"
    filter_row(
        "filter: /rewrite: the provider received the filter's body, and "
        "the broker attached the key",
        code == "200" and got.get("body_head") == marker
        and got.get("body_length") == len(marker) and keyed
        and stub_has(nonces["rewrite"]),
        f"http={code!r} {err}; head {got.get('body_head')!r}, length "
        f"{got.get('body_length')}; key "
        f"{'attached' if keyed else repr(got.get('authorization'))}")

    for kind, status in (("refuse", "403"), ("crash", "502")):
        code, _, err = post(f"/{kind}/{nonces[kind]}", "x")
        time.sleep(1)
        arrived = stub_has(nonces[kind])
        filter_row(
            f"filter: /{kind}: {status}, and the provider never saw it",
            code == status and not arrived,
            f"http={code!r} {err}; the stub "
            f"{'logged' if arrived else 'never saw'} it")

    code, got, err = post(f"/probe/{nonces['probe']}", "x")
    try:
        seen = json.loads(got.get("body_head", ""))
    except ValueError:
        seen = {}
    # The controls: from the host, as the inspector's user, each of these
    # is there or works.
    host = {"marker": MARKER.exists(), "bus": (RUNTIME / "bus").exists(),
            "connect": host_connects(("127.0.0.1", riglib.PROVIDER_PORT)),
            "unshare": run(["unshare", "-U", "true"],
                           check=False).returncode}
    # bwrap makes the directories down to the filter it binds, so the
    # home is there holding .local and nothing else. It brings up the
    # sandbox's own loopback, which refuses the stub's port: the host's
    # answers it, so the sandbox's 127.0.0.1 is another, and lo its only
    # interface.
    filter_row(
        "filter: /probe: the sandbox has none of the home, no /run/user, "
        "no bus and no network, and cannot make a user namespace",
        code == "200" and seen.get("home") == [".local"]
        and seen.get("marker") is False and seen.get("run_user") is False
        and seen.get("bus") is False and seen.get("dbus_env") is False
        and seen.get("ifs") == ["lo"]
        and seen.get("connect") not in (None, "connected")
        and seen.get("unshare") not in (None, 0)
        and host == {"marker": True, "bus": True, "connect": "connected",
                     "unshare": 0},
        f"http={code!r} {err}; sandbox {seen or got.get('body_head')}; "
        f"host {host}")

    journal = run(["journalctl", "--user", "-u", INSPECT_SERVICE,
                   "--since", f"@{since}", "-o", "cat"],
                  check=False).stdout.splitlines()
    refused = [ln for ln in journal if "refused by filter" in ln
               and "filter_reason=rig-refusal" in ln]
    # Through the wrapper the inspector sees bwrap's exit, which is 128
    # and the filter's signal.
    crashed = [ln for ln in journal if "filter failed" in ln
               and f"exit={128 + signal.SIGSEGV}" in ln]
    recs = {k: record_for(f"/{k}/{nonces[k]}") or {}
            for k in ("rewrite", "refuse")}
    filter_row(
        "filter: the record says rewrote and refused, and the journal "
        "names the refusal's reason and the crash",
        recs["rewrite"].get("filter") == "rewrote"
        and recs["refuse"].get("filter") == "refused" and refused
        and crashed,
        f"record: rewrite {recs['rewrite'].get('filter')!r}, refuse "
        f"{recs['refuse'].get('filter')!r}; journal: {refused[:1]} "
        f"{crashed[:1]}")
    logged_rows()


def logged_rows():
    """examples/request-filter/logged in the hut's inspector: the body
    sent unchanged and a line of it logged under the request's id, and a
    log it cannot write failing the request."""
    want = inspect_policy_digest(LOGGED_FILTERS.read_text())
    edited = hut("request-filters", HUT,
                 env={"VISUAL": "", "EDITOR": str(LOGGED_EDITOR)})
    digest = await_(lambda: filters_digest() == want and want, 40)
    nonce = os.urandom(8).hex()
    path = f"/logged/{nonce}"
    body = f"moatery-rig-logged {nonce}\n" + "z" * 600
    code, got, err = post(path, body)
    sent = hashlib.sha256(body.encode()).hexdigest()
    rec = await_(lambda: record_for(path), 5) or {}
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
        edited.returncode == 0 and digest == want and code == "200"
        and got.get("body_sha256") == sent and len(mine) == 1
        and line.get("head") == body[:256]
        and line.get("length") == len(body) and line.get("path") == path
        and [line.get("id"), line.get("req")]
        == [str(rec.get("id")), str(rec.get("req"))]
        and held == ["excerpts", "lock"],
        f"rc={edited.returncode} {edited.stderr.strip()[-200:]}; digest "
        f"{filters_digest()} (file {want}); http={code!r} {err}; sha256 "
        f"{got.get('body_sha256')} (sent {sent}); {len(mine)} line(s), "
        f"id/req {[line.get('id'), line.get('req')]} (record "
        f"{[rec.get('id'), rec.get('req')]}); the log holds {held}")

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
    star_rows()


def excerpts():
    log = FILTER_LOG / "excerpts"
    return log.read_text() if log.exists() else ""


def star_rows():
    """`*` beside a splice: the filter runs on every host the inspector
    reads, and the spliced one, never decrypted, reaches the stub with
    nothing run on it. The policy is edited after the filters, so the
    reload that leaves a host unfiltered is the one `network-policy`
    checks and the inspector enforces."""
    want_filters = inspect_policy_digest(STAR_FILTERS.read_text())
    want_policy = inspect_policy_digest(STAR_POLICY.read_text())
    edited = hut("request-filters", HUT,
                 env={"VISUAL": "", "EDITOR": str(STAR_FILTERS_EDITOR)})
    filters_in = await_(lambda: filters_digest() == want_filters, 40)
    spliced = hut("network-policy", HUT,
                  env={"VISUAL": "", "EDITOR": str(STAR_POLICY_EDITOR)})
    want_lists = [{"host": "*", "run": str(LOGGED), "spliced": [SPLICED]}]

    def loaded():
        try:
            status = json.loads(STATUS.read_text())
        except (OSError, ValueError):
            return None
        if (status.get(INSPECT_DIGEST_KEY) == want_policy
                and status.get(REQUEST_FILTERS_DIGEST_KEY) == want_filters):
            return status
        return None
    status = await_(loaded, 40) or {}
    lists = status.get("lists", {}).get("request_filters")
    filter_row(
        "filter: star: a `*` filter, then a policy splicing "
        f"{SPLICED}, both load, and the status names the splice the "
        "filter leaves out",
        edited.returncode == 0 and bool(filters_in)
        and spliced.returncode == 0 and lists == want_lists,
        f"request-filters rc={edited.returncode} "
        f"{edited.stderr.strip()[-200:]}; network-policy "
        f"rc={spliced.returncode} {spliced.stderr.strip()[-200:]}; "
        f"status digests {status.get(INSPECT_DIGEST_KEY)} / "
        f"{status.get(REQUEST_FILTERS_DIGEST_KEY)} (files {want_policy} / "
        f"{want_filters}); request_filters {lists}")

    nonce = os.urandom(8).hex()
    code, got, err = post(f"/star/{nonce}", f"moatery-rig-star {nonce}")
    logged = await_(lambda: nonce in excerpts(), 5)
    filter_row(
        "filter: star: the provider's body, under `*`, reaches the "
        "filter and the provider",
        code == "200" and bool(logged) and stub_has(nonce),
        f"http={code!r} {err}; the log {'holds' if logged else 'lacks'} "
        f"it; the stub {'logged' if stub_has(nonce) else 'never saw'} it")

    # SNI names the spliced host; the connection goes where the provider's
    # does, through the inspector. On the host the name is the stub's.
    nonce = os.urandom(8).hex()
    seen = len(records())
    got = exec_in(["curl", "-s", "-S", "-k", "--max-time", "15",
                   "-o", "/dev/null", "-w", "%{http_code}",
                   "--connect-to", f"{SPLICED}:443:{PROVIDER}:443",
                   "--data-binary", f"moatery-rig-spliced {nonce}",
                   f"https://{SPLICED}/spliced/{nonce}"])
    arrived = await_(lambda: stub_has(nonce), 5)
    time.sleep(1)
    mine = [r for r in records()[seen:] if r.get("host") == SPLICED]
    filter_row(
        f"filter: star: a POST to {SPLICED}, spliced, reaches the stub "
        "with no key, is recorded as a splice, and the filter never "
        "saw it",
        got.stdout.strip() == "401" and bool(arrived)
        and [(r.get("mode"), r.get("decision")) for r in mine]
        == [("splice", "spliced")]
        and nonce not in excerpts(),
        f"http={got.stdout.strip()!r} {got.stderr.strip()}; the stub "
        f"{'logged' if arrived else 'never saw'} it; records "
        f"{[(r.get('mode'), r.get('decision')) for r in mine]}; the log "
        f"{'holds' if nonce in excerpts() else 'lacks'} it")


def probe(args, tag, secret):
    chain_rows()
    patches = [str(path) for path, asked in (
        (UNFILTERED, args.unfiltered), (UNDRAINED, args.undrained),
        (UNREAD, args.without_method_readings),
        (UNDECODED, args.without_decoded_reading),
        (ODD_ADDRESSES, args.odd_addresses_read),
        (IPV6_HOSTS, args.ipv6_hosts_read),
        (INTERNAL_DIALLED, args.internal_dialled),
        (KEPT_RELAYS, args.reload_keeps_relays),
        (UNOFFERED_RELAYED, args.unoffered_101_relayed)) if asked]
    pythonpath = ":".join([*patches, *PROGRAM_ENV.values()])
    write_drop_in("inspect",
                  f"[Service]\nEnvironment=SSL_CERT_FILE={riglib.STUB_CERT}\n"
                  + ("ExecReload=\n" if args.without_reload else "")
                  + (f"Environment=PYTHONPATH={pythonpath}\n"
                     if patches else ""))
    if args.without_reload:
        say("  the inspector's unit has no ExecReload=, as asked")
    if args.unfiltered:
        say("  the inspector finds no request filter, as asked")
    if args.undrained:
        say("  the inspector's refusals read no body, as asked")
    if args.without_method_readings:
        say("  the inspector reads a method as sent alone, as asked")
    if args.without_decoded_reading:
        say("  the inspector decodes no escape in a path, as asked")
    if args.odd_addresses_read:
        say("  the inspector reads an address spelt otherwise as a name, "
            "as asked")
    if args.ipv6_hosts_read:
        say("  the inspector reads an IPv6 literal in a Host as a name, "
            "as asked")
    if args.internal_dialled:
        say("  the inspector dials any address, as asked")
    if args.reload_keeps_relays:
        say("  a reload asks nothing of a relay already held, as asked")
    if args.unoffered_101_relayed:
        say("  the inspector reads every answer as to an upgrade offered, "
            "as asked")
    pythonpath = ":".join([
        str(KEYED_EVERYWHERE if args.keyed_everywhere
            else FIELDS_COLLAPSED if args.fields_collapsed else SLOW),
        *PROGRAM_ENV.values()])
    write_drop_in("broker",
                  f"[Service]\nEnvironment=SSL_CERT_FILE={riglib.STUB_CERT}\n"
                  f"Environment=PYTHONPATH={pythonpath}\n"
                  + ("Type=simple\n" if args.broker_not_ready else ""))
    if args.broker_not_ready:
        say("  the broker's unit is Type=simple, as asked")
    if args.keyed_everywhere:
        say("  the broker keys a request named keyless, as asked")
    if args.fields_collapsed:
        say("  the broker sends a repeated field's last value alone, as "
            "asked")
    (HUT_HOME / START).write_text(START_SCRIPT)
    write_drop_in("workload", (
        f"[Unit]\nRequires={INSPECT_SERVICE} {RESOLVE_SERVICE}\n"
        if args.listeners_required else "")
        + f"[Container]\nExec=/bin/sh {INSIDE}/{START}\n"
        + (f"SeccompProfile={PODMAN_SECCOMP}\n" if args.podman_seccomp
           else ""))
    if args.listeners_required:
        say("  the workload Requires= the listeners, as asked")
    if args.podman_seccomp:
        say("  the workload runs under podman's default profile, as asked")
    fail_rows()
    if args.without_rules:
        write_drop_in("netns", NO_RULES)
        say("  the namespace's rules NOT loaded, as asked")
    else:
        remove_drop_in("netns")
        reload()
    if args.without_held_netns:
        pythonpath = "".join(f"Environment=PYTHONPATH={v}\n"
                             for v in PROGRAM_ENV.values())
        write_drop_in("quadlet pod", (
            "[Pod]\nNetwork=\nNetwork=pasta\n[Service]\n" + pythonpath
            + f"ExecStartPost=podman unshare {sys.executable} -s "
              f"{OLD_RULES}\n"))
        say("  the pod makes its own namespace, as asked")
    reset_failed()
    first_rows()
    premise_rows()
    enter_rows(tag)
    held_rows()
    seccomp_rows()
    hardening_rows()
    home_rows(tag)
    label_rows()
    cp_rows(tag, args.cp_unguarded)
    reserve_rows(args.cp_unreserved)
    dns_rows()
    drop_rows()
    request_rows()
    refused_rows()
    explain_rows()
    method_rows()
    broker_rows(secret)
    keyed_rows(secret)
    fields_rows(secret)
    secret = rotate_rows()
    counter_rows()
    loop_rows(args.rule_rm_unapplied)
    rules_rows(args.draft_unchecked)
    literal_rows(args.literals_drafted)
    escape_rows()
    address_rows()
    reload_rows()
    record_rows(args.without_reopen)
    restart_rows(args.restarts, tag)
    doctor_rows()
    stop_rows()
    autostart_rows()
    outside_rows()
    like_rows(tag)
    uninspected_rows(tag, args.uninspected_ruled)
    filter_rows(secret)
    rm_rows(tag, args.rm_unguarded)


# --- material, leftovers, teardown -------------------------------------------

def clear_leftovers():
    """The rig's own hut, by name, as a run with --keep or one cut short
    left it."""
    remove_drop_ins()
    for name, config in ((HUT, CONFIG), (TWIN, TWIN_CONFIG),
                         (OPEN, OPEN_CONFIG)):
        if (config / "hut.json").exists():
            hut("rm", name, "--home")
    let_go_of_what_rm_left()
    run(["podman", "pod", "rm", "-f", "-i", HUT], check=False)
    run(["podman", "rm", "-f", "-i", HUT], check=False)
    # The hut's root writes in its home, as a uid the user is not.
    run(["podman", "unshare", "rm", "-rf", "--", str(CONFIG), str(STATE),
         str(LOGS), str(SHARE), str(PROJECT), str(READONLY),
         str(TWIN_CONFIG), str(TWIN_LOGS), str(TWIN_SHARE),
         str(OPEN_CONFIG), str(OPEN_STATE), str(OPEN_LOGS), str(OPEN_SHARE)],
        check=False)
    for path in (MARKER, HOME / WRITTEN, SEALED, DESCRIBED):
        path.unlink(missing_ok=True)
    shutil.rmtree(SLOW, ignore_errors=True)
    for path in (FILTER_DIR, UNFILTERED, UNDRAINED, UNREAD, LOGGED_DIR,
                 UNDECODED, ODD_ADDRESSES, IPV6_HOSTS, INTERNAL_DIALLED,
                 KEPT_RELAYS, LITERALS_DRAFTED, UNOFFERED_RELAYED,
                 FIELDS_COLLAPSED, CP_UNRESERVED):
        shutil.rmtree(path, ignore_errors=True)
    if os.path.ismount(RESERVE_MOUNT):
        riglib.sudo(["umount", str(RESERVE_MOUNT)], check=False)
    for path in (FILTERS, FILTERS_EDITOR):
        path.unlink(missing_ok=True)
    for path in (NFT_FAILS, NFT_LOADS_NOTHING, CP_OUT, CP_UNGUARDED,
                 RM_UNGUARDED, RULE_RM_UNAPPLIED, DRAFT_UNCHECKED,
                 UNHARDENED, IMAGE_HOSTS, CP_STEERED):
        shutil.rmtree(path, ignore_errors=True)
    for path in (CP_SOURCE, CP_VICTIM, CP_SENDING):
        path.unlink(missing_ok=True)
    OLD_RULES.unlink(missing_ok=True)
    OPEN_RULES.unlink(missing_ok=True)
    run(["podman", "pod", "rm", "-f", "-i", "moatery-rig-stock"],
        check=False)


def material():
    say("material")
    riglib.make_stub_cert()
    POLICY.write_text(json.dumps({
        "tls": "inspect", "default": {"action": "block"},
        "rules": [_allow_rule(PROVIDER, m, CREDENTIAL)
                  for m in ("GET", "HEAD", "POST")],
        "internal_expected": STAND_INS}, indent=2) + "\n")
    PLAIN_POLICY.write_text(json.dumps({
        "default": {"action": "block"},
        "rules": [_allow_rule(PROVIDER)],
        "internal_expected": STAND_INS}) + "\n")
    BAD_EDITOR.write_text("#!/bin/sh\nprintf '{\"hosts\": \"x\"}' > \"$1\"\n")
    BAD_EDITOR.chmod(0o755)
    TTY_EDITOR.write_text(
        "#!/bin/sh\n"
        f"echo run >> '{TTY_RUNS}'\n"
        f"if [ \"$(wc -l < '{TTY_RUNS}')\" -eq 1 ]; then\n"
        "  printf '{\"hosts\": \"x\"}' > \"$1\"\n"
        f"else\n  cp '{TTY_POLICY}' \"$1\"\nfi\n")
    TTY_EDITOR.chmod(0o755)
    RULES_EDITOR.write_text(
        "#!/bin/sh\n"
        f"cp \"$1\" '{RULES_DRAFT}'\n"
        "sed -i -E \"s#^block( +PUT +[^ ]+ +$MOATERY_RIG_RULES_PATH )"
        "#allow\\1#\" \"$1\"\n")
    RULES_EDITOR.chmod(0o755)
    rig_policy = json.loads(POLICY.read_text())
    ADDRESS_POLICY.write_text(json.dumps({**rig_policy, "rules": [
        {"method": "*", "host": "*", "path": "*", "action": "allow"},
        {"method": "*", "host": ADDRESS, "path": "/blocked/*",
         "action": "block"},
        *rig_policy["rules"]]}, indent=2) + "\n")
    held = {**rig_policy, "rules": [
        {"method": "*", "host": SPLICED, "path": "*", "action": "splice"},
        _allow_rule(PROVIDER)]}
    HELD_POLICY.write_text(json.dumps(held, indent=2) + "\n")
    UNSPLICED_POLICY.write_text(json.dumps(
        {**held, "rules": held["rules"][1:]}, indent=2) + "\n")
    for editor, document in ((PLAIN_EDITOR, PLAIN_POLICY),
                             (BROKERED_EDITOR, POLICY),
                             (ADDRESS_EDITOR, ADDRESS_POLICY),
                             (HELD_EDITOR, HELD_POLICY),
                             (UNSPLICED_EDITOR, UNSPLICED_POLICY)):
        editor.write_text(f"#!/bin/sh\ncp '{document}' \"$1\"\n")
        editor.chmod(0o755)
    wrapper, swapped = re.subn(r"(?m)^FILTER=.*$", f"FILTER={DISPATCH}",
                               EXAMPLE_WRAPPER.read_text())
    if swapped != 1:
        sys.exit(f"{EXAMPLE_WRAPPER}: no one FILTER= line to point at the "
                 "rig's filter")
    FILTER_DIR.mkdir(parents=True, exist_ok=True)
    for path, text in ((WRAPPER, wrapper), (DISPATCH, DISPATCH_SCRIPT)):
        path.write_text(text)
        path.chmod(0o755)
    FILTERS.write_text(json.dumps({"filters": [
        {"host": PROVIDER, "run": str(WRAPPER)}]}) + "\n")
    FILTERS_EDITOR.write_text(f"#!/bin/sh\ncp '{FILTERS}' \"$1\"\n")
    FILTERS_EDITOR.chmod(0o755)
    logged, swapped = re.subn(r"(?m)^LOG=.*$", f"LOG={FILTER_LOG}",
                              EXAMPLE_LOGGED.read_text())
    if swapped != 1 or "\nFILTER=${0%/*}/excerpt\n" not in logged:
        sys.exit(f"{EXAMPLE_LOGGED}: no one LOG= line, or its FILTER= "
                 "does not name the excerpt beside it")
    FILTER_LOG.mkdir(parents=True, exist_ok=True)
    for path, text in (
            (LOGGED, logged),
            (LOGGED_DIR / "excerpt", EXAMPLE_EXCERPT.read_text()),
            (LOGGED_EDITOR, f"#!/bin/sh\ncp '{LOGGED_FILTERS}' \"$1\"\n")):
        path.write_text(text)
        path.chmod(0o755)
    LOGGED_FILTERS.write_text(json.dumps({"filters": [
        {"host": PROVIDER, "run": str(LOGGED)}]}) + "\n")
    STAR_FILTERS.write_text(json.dumps({"filters": [
        {"host": "*", "run": str(LOGGED)}]}) + "\n")
    STAR_POLICY.write_text(json.dumps({
        "default": {"action": "block"},
        "rules": [{"method": "*", "host": SPLICED, "path": "*",
                   "action": "splice"},
                  _allow_rule(PROVIDER, credential=CREDENTIAL)],
        "internal_expected": STAND_INS}) + "\n")
    for editor, document in ((STAR_FILTERS_EDITOR, STAR_FILTERS),
                             (STAR_POLICY_EDITOR, STAR_POLICY)):
        editor.write_text(f"#!/bin/sh\ncp '{document}' \"$1\"\n")
        editor.chmod(0o755)
    UNFILTERED.mkdir(parents=True, exist_ok=True)
    (UNFILTERED / "sitecustomize.py").write_text(UNFILTERED_SCRIPT)
    UNDRAINED.mkdir(parents=True, exist_ok=True)
    (UNDRAINED / "sitecustomize.py").write_text(UNDRAINED_SCRIPT)
    UNREAD.mkdir(parents=True, exist_ok=True)
    (UNREAD / "sitecustomize.py").write_text(UNREAD_SCRIPT)
    for directory, script in ((UNDECODED, UNDECODED_SCRIPT),
                              (ODD_ADDRESSES, ODD_ADDRESSES_SCRIPT),
                              (IPV6_HOSTS, IPV6_HOSTS_SCRIPT),
                              (INTERNAL_DIALLED, INTERNAL_DIALLED_SCRIPT),
                              (KEPT_RELAYS, KEPT_RELAYS_SCRIPT),
                              (LITERALS_DRAFTED, LITERALS_DRAFTED_SCRIPT),
                              (UNOFFERED_RELAYED, UNOFFERED_RELAYED_SCRIPT),
                              (FIELDS_COLLAPSED, FIELDS_COLLAPSED_SCRIPT),
                              (CP_UNRESERVED, CP_UNRESERVED_SCRIPT)):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "sitecustomize.py").write_text(script)
    SLOW.mkdir(parents=True, exist_ok=True)
    (SLOW / "sitecustomize.py").write_text(SITECUSTOMIZE)
    KEYED_EVERYWHERE.mkdir(parents=True, exist_ok=True)
    (KEYED_EVERYWHERE / "sitecustomize.py").write_text(
        KEYED_EVERYWHERE_SCRIPT)
    CP_UNGUARDED.mkdir(parents=True, exist_ok=True)
    (CP_UNGUARDED / "sitecustomize.py").write_text(CP_UNGUARDED_SCRIPT)
    RM_UNGUARDED.mkdir(parents=True, exist_ok=True)
    (RM_UNGUARDED / "sitecustomize.py").write_text(RM_UNGUARDED_SCRIPT)
    RULE_RM_UNAPPLIED.mkdir(parents=True, exist_ok=True)
    (RULE_RM_UNAPPLIED / "sitecustomize.py").write_text(
        RULE_RM_UNAPPLIED_SCRIPT)
    DRAFT_UNCHECKED.mkdir(parents=True, exist_ok=True)
    (DRAFT_UNCHECKED / "sitecustomize.py").write_text(DRAFT_UNCHECKED_SCRIPT)
    UNHARDENED.mkdir(parents=True, exist_ok=True)
    (UNHARDENED / "sitecustomize.py").write_text(UNHARDENED_SCRIPT)
    IMAGE_HOSTS.mkdir(parents=True, exist_ok=True)
    (IMAGE_HOSTS / "sitecustomize.py").write_text(IMAGE_HOSTS_SCRIPT)
    CP_SENDING.write_text(SENDING_TAR)
    for directory, body in ((NFT_FAILS, "echo 'hut_rig: nft fails, as "
                                        "asked' >&2\nexit 1\n"),
                            (NFT_LOADS_NOTHING, "cat > /dev/null\n")):
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "nft").write_text(
            "#!/bin/sh\n# written by tests/manual/hut_rig.py\n" + body)
        (directory / "nft").chmod(0o755)
    OLD_RULES.write_text(OLD_RULES_SCRIPT)
    OPEN_RULES.write_text(OPEN_RULES_SCRIPT)
    tag = os.urandom(4).hex()
    SUBDIR.mkdir(parents=True)
    READONLY.mkdir(parents=True)
    for path in (SUBDIR / "file", READONLY / "file", MARKER):
        path.write_text(tag + "\n")
    if run(["podman", "image", "exists", IMAGE], check=False).returncode:
        say(f"  pulling {IMAGE}")
        run(["podman", "pull", "-q", IMAGE], timeout=900)
    return tag


def teardown(keep):
    say("teardown")
    if not keep:
        remove_drop_ins()
        for name, config in ((HUT, CONFIG), (TWIN, TWIN_CONFIG),
                             (OPEN, OPEN_CONFIG)):
            if (config / "hut.json").exists():
                hut("rm", name, "--home")
        for path in (PROJECT, READONLY, SLOW, KEYED_EVERYWHERE,
                     FILTER_DIR, UNFILTERED,
                     UNDRAINED, LOGGED_DIR, TWIN_LOGS, OPEN_LOGS,
                     UNDECODED, ODD_ADDRESSES, IPV6_HOSTS, KEPT_RELAYS,
                     LITERALS_DRAFTED, UNOFFERED_RELAYED, FIELDS_COLLAPSED,
                     CP_UNRESERVED,
                     NFT_FAILS, NFT_LOADS_NOTHING, CP_OUT, CP_UNGUARDED,
                     RM_UNGUARDED, RULE_RM_UNAPPLIED, DRAFT_UNCHECKED,
                     UNHARDENED, IMAGE_HOSTS, CP_STEERED):
            shutil.rmtree(path, ignore_errors=True)
        for path in (CP_SOURCE, CP_VICTIM, CP_SENDING):
            path.unlink(missing_ok=True)
        OLD_RULES.unlink(missing_ok=True)
        OPEN_RULES.unlink(missing_ok=True)
        for path in (MARKER, SEALED, DESCRIBED):
            path.unlink(missing_ok=True)
    riglib.stop_children()
    riglib.restore_privileged_ports()
    riglib.remove_hosts_entry()


# --- main --------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--keep", action="store_true",
                    help="leave the hut and its drop-ins for inspection")
    ap.add_argument("--without-rules", action="store_true",
                    help="give the namespace's unit an nft that loads "
                         "nothing; the rows that need the rules must go "
                         "red")
    ap.add_argument("--without-held-netns", action="store_true",
                    help="let the pod make its own namespace, with the "
                         "rules loaded into it; held's, the held "
                         "namespace's and outside's rows must go red")
    ap.add_argument("--podman-seccomp", action="store_true",
                    help="run the workload under podman's default seccomp "
                         "profile; seccomp's refusals must go red")
    ap.add_argument("--broker-not-ready", action="store_true",
                    help="make the broker's unit Type=simple; the first "
                         "request after each start of it must go red")
    ap.add_argument("--listeners-required", action="store_true",
                    help="make the workload Requires= the listeners again; "
                         "the loop's rows that no restart or stop of a "
                         "listener reaches the workload must go red")
    ap.add_argument("--without-reload", action="store_true",
                    help="empty the inspector's ExecReload=; the loop's, "
                         "review's, address's, reload's and doctor's rows "
                         "that a new policy reloads the same inspector must "
                         "go red")
    ap.add_argument("--without-reopen", action="store_true",
                    help="make the rotation a rename that signals nothing; "
                         "the record's row that the next line is in a new "
                         "record must go red")
    ap.add_argument("--without-autostart", action="store_true",
                    help="make the hut without --autostart; the create "
                         "row's ls and the autostart rows must go red")
    ap.add_argument("--uninspected-ruled", action="store_true",
                    help="load the rules into the namespace of the hut "
                         "with no network policy; uninspected's rows that "
                         "its namespace has no table and its connect "
                         "arrives must go red")
    ap.add_argument("--cp-unguarded", action="store_true",
                    help="swap in a naive cp that copies on the host "
                         "side; cp's five rows that the host file is left "
                         "alone, the copy is the hut's and a writable "
                         "mount is refused must go red")
    ap.add_argument("--rm-unguarded", action="store_true",
                    help="run rm, and the enter that races it, without "
                         "rm's lock, second stop and letting go; rm's "
                         "rows that the enter finds no hut, that nothing "
                         "is left and that a killed holder's namespace is "
                         "let go must go red")
    ap.add_argument("--rule-rm-unapplied", action="store_true",
                    help="run rule rm with a policy_edit that writes the "
                         "file and tells no listener; the loop's rows "
                         "that the status file names the document after "
                         "it and that the first GET under the prefix is "
                         "served must go red")
    ap.add_argument("--draft-unchecked", action="store_true",
                    help="run the review an allow races with no check that "
                         "the hut is as its draft was made from; review's "
                         "rows that its yes writes nothing and the PUT it "
                         "drafted is still refused must go red")
    ap.add_argument("--unhardened", action="store_true",
                    help="write the listeners' and the broker's units with "
                         "none of their hardening; hardening's rows must go "
                         "red")
    ap.add_argument("--image-hosts", action="store_true",
                    help="give the inspected pod the image's hosts file "
                         "and its responder no static map; hosts' rows that "
                         "podman's names are not in it, that myhostname "
                         "answers the hut's name and that the responder "
                         "answers them must go red")
    ap.add_argument("--unfiltered", action="store_true",
                    help="give the inspector a sitecustomize that finds "
                         "no request filter for any host; filter's rows "
                         "from /rewrite on must go red")
    ap.add_argument("--undrained", action="store_true",
                    help="give the inspector a sitecustomize whose "
                         "refusals read no body; refused's rows must go "
                         "red")
    ap.add_argument("--without-method-readings", action="store_true",
                    help="give the inspector a sitecustomize that reads "
                         "a method as sent alone; method's refusals and "
                         "the override's record must go red")
    ap.add_argument("--without-decoded-reading", action="store_true",
                    help="give the inspector a sitecustomize that decodes "
                         "no escape in a path; escape's row that the "
                         "prefix's escaped : is refused must go red")
    ap.add_argument("--odd-addresses-read", action="store_true",
                    help="give the inspector a sitecustomize that reads an "
                         "address spelt otherwise as a name; address's "
                         "two rows of those spellings must go red")
    ap.add_argument("--ipv6-hosts-read", action="store_true",
                    help="give the inspector a sitecustomize that reads an "
                         "IPv6 literal in a Host as a name; address's row "
                         "that the address mapped to IPv6 is refused must "
                         "go red")
    ap.add_argument("--internal-dialled", action="store_true",
                    help="give the inspector a sitecustomize that counts "
                         "no address internal; address's row that a "
                         "request naming the address is refused must go "
                         "red")
    ap.add_argument("--reload-keeps-relays", action="store_true",
                    help="give the inspector a sitecustomize whose reload "
                         "asks nothing of a relay already held; reload's "
                         "four rows that a splice, a tunnel and a "
                         "download are closed must go red")
    ap.add_argument("--literals-drafted", action="store_true",
                    help="run the rules of a * the workload sent with a "
                         "sitecustomize that drafts it as a line of its "
                         "own; review's two literal rows after log "
                         "--refused's must go red")
    ap.add_argument("--keyed-everywhere", action="store_true",
                    help="give the broker a sitecustomize that keys a "
                         "request the inspector names keyless; keyed's "
                         "keyless rows must go red")
    ap.add_argument("--fields-collapsed", action="store_true",
                    help="give the broker a sitecustomize that sends a "
                         "field sent more than once with its last value "
                         "alone; fields' row of the field sent twice must "
                         "go red")
    ap.add_argument("--unoffered-101-relayed", action="store_true",
                    help="give the inspector a sitecustomize that reads "
                         "every answer as one to a request that offered "
                         "an upgrade; switch's row must go red")
    ap.add_argument("--cp-unreserved", action="store_true",
                    help="run cp's reserve rows with a sitecustomize that "
                         "takes what a hut sends whatever room is left; "
                         "reserve's row that the big file is refused must "
                         "go red")
    ap.add_argument("--restarts", type=int, default=3, metavar="N",
                    help="workload restarts, then pod restarts (default 3)")
    args = ap.parse_args()
    # A shell's background job starts with SIGINT ignored, and an ignored
    # signal is inherited across exec: `moathut log` would never see the
    # Ctrl-C the loop's row sends it. A handler here is reset to the
    # default in every child.
    signal.signal(signal.SIGINT, signal.default_int_handler)

    riglib.preflight(
        ("podman", "nsenter", "openssl", "curl", "ss", "systemctl",
         "systemd-creds", *(("moathut",) if riglib.INSTALLED else ())),
        (riglib.PROVIDER_PORT,))
    state = run(["systemctl", "--user", "is-system-running", "--wait"],
                check=False, timeout=180).stdout.strip()
    if state not in ("running", "degraded"):
        sys.exit(f"user manager is {state or 'absent'}; log in with a "
                 "session (ssh is one)")
    RIG.mkdir(parents=True, exist_ok=True)
    clear_leftovers()
    tag = material()
    if args.unhardened:
        TOOL_ENV["PYTHONPATH"] = ":".join(filter(None, (
            str(UNHARDENED), TOOL_ENV.get("PYTHONPATH"))))
        say("  the listeners' and the broker's units are written "
            "unhardened, as asked")
    if args.image_hosts:
        TOOL_ENV["PYTHONPATH"] = ":".join(filter(None, (
            str(IMAGE_HOSTS), TOOL_ENV.get("PYTHONPATH"))))
        say("  the pod is given the image's hosts file, as asked")
    # Only the broker holds it; the stub answers 200 to it alone.
    secret = "sk-real-" + os.urandom(12).hex()
    try:
        say("host side")
        riglib.lower_privileged_ports()
        riglib.write_hosts_entry(HOSTS_MARK)
        riglib.start_stub(secret)
        if credential_rows(secret) and \
                create_rows(not args.without_autostart):
            probe(args, tag, secret)
    finally:
        teardown(args.keep)

    expected = []
    if args.without_rules:
        expected.append(
            "--without-rules: first, premise's rules, enter and every row "
            "through it on the rig's hut, held's nft row, dns, silent, "
            "quic, ssh, listed, unlisted, root, the broker's requests, "
            "rotate, the loop's that make a request or read one back, the "
            "record's rotation, the killed inspector's and enter's, "
            "restart, stop's enter, autostart's, outside's that enter "
            "serves the hut, with its ls, and uninspected's that the rig's "
            "hut's connect times out are expected red")
    if args.without_held_netns:
        expected.append(
            "--without-held-netns: held's refusals, premise's held "
            "namespace, restart's pod restarts, and outside's restart and "
            "left pod are expected red")
    if args.podman_seccomp:
        expected.append(
            "--podman-seccomp: seccomp's two rows of refusals are expected "
            "red")
    if args.broker_not_ready:
        expected.append(
            "--broker-not-ready: first, the premise of a stop while the "
            "broker starts, each enter that starts it again, rotate's "
            "request, the loop's request once policy names the credential "
            "again, and each enter after a stop are expected red")
    if args.listeners_required:
        expected.append(
            "--listeners-required: the loop's rows that the inspector's "
            "start after it is killed restarts nothing else, and that the "
            "workload runs on while the inspector is stopped and through "
            "the policy edits that restart it, are expected red")
    if args.without_reload:
        expected.append(
            "--without-reload: the loop's rows that allow and block say the "
            "listeners reloaded and restart nothing, the download running "
            "on and finishing whole, the terminal's edit and review's "
            "yes reloading the listeners, and rule rm saying the listeners "
            "reloaded and restarting nothing; address's pinned-as-it-"
            "reloaded row; reload's six rows; and doctor's reload row are "
            "expected red")
    if args.without_reopen:
        expected.append(
            "--without-reopen: the record's row that the next request's "
            "line is in a new record is expected red")
    if args.uninspected_ruled:
        expected.append(
            "--uninspected-ruled: uninspected's rows that its namespace "
            "holds no moatery table and that its connect arrives are "
            "expected red")
    if args.cp_unguarded:
        expected.append(
            "--cp-unguarded: cp's five rows that the host file is left "
            "alone, the copy is the hut's and a writable mount is refused "
            "are expected red")
    if args.rm_unguarded:
        expected.append(
            "--rm-unguarded: rm's rows that the racing enter finds no hut, "
            "that nothing of the hut is left after it, and that rm --home "
            "lets go of a killed holder's namespace are expected red")
    if args.rule_rm_unapplied:
        expected.append(
            "--rule-rm-unapplied: the loop's rows that the status file "
            "names the document after rule rm and that the first GET under "
            "the prefix is served are expected red")
    if args.draft_unchecked:
        expected.append(
            "--draft-unchecked: review's rows that its yes writes nothing and "
            "that the PUT it drafted is still refused are expected red")
    if args.unhardened:
        expected.append(
            "--unhardened: hardening's four rows are expected red")
    if args.image_hosts:
        expected.append(
            "--image-hosts: hosts' four rows on podman's names, who answers "
            "the hut's name and the static map are expected red")
    if args.unfiltered:
        expected.append(
            "--unfiltered: filter's /rewrite, /refuse, /crash, /probe, "
            "record and two logged rows are expected red")
    if args.without_method_readings:
        expected.append(
            "--without-method-readings: method's rows that the HEAD under "
            "the GET block and the overridden POST are refused, and the "
            "override's record, are expected red")
    if args.keyed_everywhere:
        expected.append(
            "--keyed-everywhere: keyed's two keyless rows are expected red")
    if args.without_decoded_reading:
        expected.append(
            "--without-decoded-reading: escape's row that the prefix's : "
            "sent as %3A or %3a is refused is expected red")
    if args.odd_addresses_read:
        expected.append(
            "--odd-addresses-read: address's rows that its other spellings, "
            "as a Host and as an SNI, are refused are expected red")
    if args.reload_keeps_relays:
        expected.append(
            "--reload-keeps-relays: reload's rows that a splice, a tunnel "
            "and a download are closed, and the closed splice's record, "
            "are expected red")
    if args.literals_drafted:
        expected.append(
            "--literals-drafted: review's rows that the draft holds the PUT "
            "with a * as a comment and that the PUT beside it is still "
            "refused are expected red")
    if args.fields_collapsed:
        expected.append(
            "--fields-collapsed: fields' row of the field sent twice is "
            "expected red")
    if args.unoffered_101_relayed:
        expected.append(
            "--unoffered-101-relayed: switch's row is expected red")
    if args.cp_unreserved:
        expected.append(
            "--cp-unreserved: reserve's row that the big file is refused is "
            "expected red")
    if args.without_autostart:
        expected.append(
            "--without-autostart: create's ls, the autostart rows and "
            "outside's first are expected red")
    rc = riglib.report("; ".join(expected) or None)
    if rc:
        say(f"journal: journalctl --user -u '{UNIT}*' -b")
    return rc


if __name__ == "__main__":
    sys.exit(main())
