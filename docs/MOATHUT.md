# moathut

moathut makes long-lived, inspected containers, called huts:
`moathut create NAME --network-policy FILE`, then
`moathut enter NAME`.
Each hut is the netns placement ([DESIGN.md](DESIGN.md)) laid out
much as [examples/quadlet/](../examples/quadlet/) is: a unit that makes
the network namespace in the user's own user namespace, holds it, and
loads the rules into it when it starts; a quadlet `.pod` that joins it,
with the workload its only container; the inspector's and the
responder's listeners bound in that namespace; and the workload started
after them.

[MOATHUT-GUIDE.md](MOATHUT-GUIDE.md) is the user's guide; this is the
reference.

## What a hut is for

An agent or a toolchain run from a terminal. It reaches what its
policy's rules allow, over HTTPS and HTTP; it holds a placeholder where a
provider's key would be; and it shares with the host only the
directories `create` was told to mount. Every other port is dropped,
so git over ssh cannot leave a hut, and git over https can.

## A hut with no network policy

`create NAME --network-policy none` makes a hut whose network is not
inspected. It keeps its own home, only the mounts it was given, its
SELinux level and its seccomp profile, and has no rules, inspector,
responder, broker, CA, record or request filters. The namespace's
unit connects the namespace with pasta and loads nothing into it; the
pod and the workload join it as in any hut. What runs in the hut reaches any
address and port the host's network reaches, the local network
included, and resolves names with the host's resolver, through pasta.
A provider's key in it is the real one: there is no broker to hold it.

`ls` marks such a hut `network-policy:none`, and never `unprotected`;
its prompt reads `⬢ NAME uninspected`, and warns of no rules. `enter`
neither looks for the rules nor starts listeners. `log`, `rule`,
`review` and `network-policy` refuse it, and so do `request-filters` and
`create --request-filters`; no credential is its. A hut made
`--like` it has no network policy either, unless given
`--network-policy FILE`, and `--network-policy none` with `--like` a
hut that has one makes a hut without. A hut's network policy is
decided at `create`: to add or drop one, make another hut `--like` it.

## Commands

```
moathut create NAME (--network-policy FILE | --like HUT)
                   [--image IMAGE] [--mount SRC[:DST][:ro]]...
                   [--seccomp PROFILE] [--request-filters FILE]
                   [--no-ssh] [--autostart] [--dry-run]
moathut enter NAME [--root] [--preserve-fds N] [-- COMMAND...]
moathut cp SRC... DEST
moathut log NAME [--refused] [--json]
moathut explain NAME HOST [--method M] [--path P] [--override M]...
                [--json]
moathut rule allow NAME HOST [--method M]... [--path P]...
                   [--credential ID] [--internal]
moathut rule block NAME HOST [--method M]... [--path P]... [--status N]
moathut rule splice NAME HOST [--internal] [--replace]
moathut rule rm NAME HOST [--method M]... [--path P]... [--internal]
moathut rule ls NAME [--json]
moathut review NAME [HOST] [--since WINDOW]
moathut network-policy NAME
moathut request-filters NAME
moathut credential add ID [--host HOST]... [--drop-host HOST]...
                   [--env VARIABLE]
                   [--auth-header FIELD] [--auth-format FORMAT]
                   [--placeholder-prefix PREFIX]
moathut credential ls [--json]
moathut credential rm ID
moathut stop NAME
moathut rm NAME [--home]
moathut ssh NAME
moathut ssh-config NAME [--via HOST]
moathut ptyxis NAME [--remove]
moathut ls [--json]
moathut doctor [NAME] [--json]
moathut --version
```

`--json` prints what `explain`, `ls`, `log`, `doctor` and `credential ls`
report as JSON, under
the promise and with the keys in [INTERFACE.md](INTERFACE.md).

**create** writes the hut's files (below), mints its CA with
`moat-mint-ca`, builds its bundle, and runs `systemctl --user
daemon-reload`. Nothing starts. A file given to `--network-policy`,
`--seccomp` or `--request-filters` is copied to the hut's settings on
the host, under `~/.config/moatery/hut/NAME/` ("Files", below), where
nothing in the hut can reach it; the file given is read once, so what
is checked is what is copied, and not read again. The
image defaults to
`registry.fedoraproject.org/fedora-toolbox:45`, Fedora's own, which has
the git, Python, ssh client and manual pages `fedora:45` leaves out.

- `--autostart`: the workload's unit is wanted by `default.target`, so
  the user's manager starts the hut when it starts: at login, or at boot
  for a lingering user. It starts the same chain `enter` does, and `ls`
  marks the hut `autostart`. A hut stopped with `stop` starts again at
  the next login.
- `--dry-run`: it prints each file it would write, its path first, and
  writes none and mints nothing. It still refuses what `create` would
  refuse, and pulls the image to find its trust store.
- `--mount SRC[:DST][:ro]`, repeatable: a host directory the hut
  shares at DST, read-only with `:ro`. Without DST it is at SRC with
  its links resolved, and one under the home is at the same place
  under `$HOME`, so `~/src` is `~/src` in the hut where `/home` is a
  link, as on an ostree host. `create` warns of a mount another hut
  shares under another network policy, or none, unless both are
  read-only ("What is not closed", below).
- `--network-policy none`: a hut with no network policy ("A hut with
  no network policy", above).
- `--network-policy block-all` or `allow-all`: a policy of that
  `default` alone, which `create` writes itself: every request blocked,
  to allow what the hut needs from its refusals (`rule allow`), or
  every request allowed, to draft rules from its record (`review`) and
  then block the rest (`network-policy`). A file of either name, or of
  `none`, is given as `./block-all`.
- `--seccomp`: the workload's seccomp profile ("Seccomp", below):
  `strict`, the default, `debug`, or a file.
- `--request-filters FILE`: the inspector's request-filter document
  ("Request filters", below).
- `--no-ssh`: `ssh` refuses the hut (**ssh**, below).
- `--like HUT`: it starts from another hut's policy, as edited since,
  its image, its mounts, its seccomp profile, its request filters and
  whether it has ssh. `--network-policy`, `--image`, `--seccomp`,
  `--request-filters` and `--no-ssh` replace its, and a `--mount` joins
  its,
  replacing one at the same target. The new hut gets a home and an
  SELinux level of its own, and is not autostarted without
  `--autostart`. A mount whose source has gone since is refused, naming
  the hut it came from.

**enter** starts the workload's unit if it is inactive, which starts, in
order, the namespace's unit, which loads the rules, the pod, the broker
and the listeners, and the workload. A stopped hut whose files this
moathut would write otherwise has them written again first ("The units",
below). It then checks that the namespace holds both moatery tables,
and refuses if it does not, unless the hut has no network policy,
before `podman exec -it` as the user (or uid 0 with `--root`). A
listener that is not running is started again, and so is a hut's
broker. If one does not start, `enter` says so
and enters anyway: without the inspector the workload's connections are
refused, without the responder its names do not resolve, and without the
broker a request with its credentials is refused, not sent without. The
working directory is the host's current one if that is inside a mount,
and the hut's home otherwise. With `--preserve-fds N` the command is
given descriptors 3 to N+2 as well, which `podman exec` passes on as
moathut was given them: a pipe its caller opened reaches the command in
the hut. podman refuses the exec if one of them is not open.

**cp** copies files between the host and a hut. The hut's side is
`NAME:PATH`, where a relative PATH, or one starting `~/`, is from the
hut's home; a host path with a colon in it is written `./PATH`. If DEST
is a directory the sources go into it; otherwise it is the new name of
the one source.

`cp` starts the hut as `enter` does, then runs `tar` inside it with
`podman exec`, as the hut's user. Paths in the hut are resolved by the
hut, under its SELinux level and seccomp profile, so a link the hut
left in its home leads only where the hut could write anyway. The image
needs `tar`.

- Into a hut: a source that is a link is copied as the file it points
  to; links inside a copied directory stay links. A file already in the
  hut is replaced.
- Out of a hut: the hut's `tar` follows links and sends files. What
  arrives is untrusted: it is unpacked into a new, empty directory next
  to DEST, any link is skipped, anything outside the path asked for is
  refused, and only then is it moved into place. `cp` never replaces a
  file or directory with what a hut sends.

On the host, `cp` refuses a source or destination that is in, or is
reached through, a place a hut can write: any hut's home, a removed
hut's kept home too, and any mount a hut has that is not read-only. A
hut could leave or swap a link there and send the copy, or take what is
read, anywhere you can reach. A source holding such a place is refused
too. What the hut's `tar` prints is shown with every control character
written out, so it cannot act on the terminal. Nothing limits what a
hut sends out: it can fill the filesystem it is copied to. Ctrl-C stops
it, and removes the copy it was unpacking.

**stop** stops the namespace's unit, and the broker's; everything bound
to it stops too, and the namespace goes.

**ls** lists each hut, whether its workload is active, its image, its
seccomp profile if not `strict` (`seccomp:debug`, or `seccomp:own` for a
file), `autostart` if it has it, `network-policy:none` if it has no
network policy, and `unprotected` if its pod runs in a namespace
without the rules it should have, with a warning on stderr.

**doctor** says, for the hut NAME or for every hut in `ls` order, what
in it is not working and what to run about it, a row to each part:
`ok`, `warn` or `fail`. It exits 1 if a row fails; a warning fails
nothing. It reads, and changes nothing: no fix, no restart, no probe of
the network. A stopped hut is one row and is not unhealthy, unless its
policy or request filters do not load: a second row, `policy`, fails,
since its next start would fail, or with the filters, start the hut
without its inspector. A hut with no network policy is its state and
`not inspected`. Of a running,
inspected hut (`doctor.rows`):

- `state`: its workload's unit; `failed` fails, naming the journal,
  and so does a state `systemctl --user` cannot give, without the
  user's manager.
- `namespace`, `inspector`, `responder`, and `broker` where a rule is
  keyed: each unit active, or what the workload finds without it.
- `protected`: its namespace has the moatery rules, as `ls` checks.
- `status`: the inspector's status file reads, while it runs.
- `policy`, `request_filters`: what the inspector enforces, by the
  digests in its status file, is what is on disk; a file that does not
  load fails too.
- `ca`: the trust bundle begins with the hut's CA, and the inspector
  signs with it. `ca_expiry` warns a year (`doctor.CA_WARN_SECONDS`)
  before the CA expires, since only `rm`, keeping the home, then
  `create` gives a hut another, and fails once it has.
- `credential`: each keyed rule's credential is described and sealed.
  `unauthorized` warns of keyed requests the provider answered 401 or
  403 since the inspector started; the status file counts requests by
  credential, not refusals, so of several it names them all.
- `drops`: a warning for each refusal since the inspector started that
  points at a cause (`doctor.CAUSES`: not HTTP, a misdirected request,
  a path whose two readings the rules decide apart, the broker
  unreachable), and one `ok` row counting the rest, for `log
  --refused`.

Then the host's: `selinux` warns if SELinux is not enforcing.

**rm** stops the hut and removes its units and what podman made from
them; its home and its record stay unless `--home`. With `--home`, a
hut already removed has the home it left removed. A kept home was its
workload's to write, so `create` makes nothing in it through a link: a
mount point under a link there is refused. It removes the hut's
Ptyxis profile too.

An `enter` or a `cp` of the hut made while `rm` runs, such as an IDE
retrying its connection, waits for it, and then finds no hut. A unit of
the hut that another start brought back is stopped, and a namespace its
holder was killed holding is let go. If a unit still runs, or the
namespace is still held, `rm` says so and names what to run.

**ssh** is the ProxyCommand an ssh client uses to reach the hut, for
an IDE's remote development. It runs `sshd -i` in the hut, as `enter`
runs a command, on its own stdin and stdout. Nothing listens, in the
hut or on the host.

- sshd's settings are all on its command line (`moathut/ssh.py`,
  `SCRIPT`); no file in the hut sets them.
- It accepts any key, as the hut's user. Getting this far already took
  the host's sshd and `enter`.
- Nothing is forwarded out of the hut: no agent, X11, tunnel or `-R`.
  A `-L` forward connects from inside the hut, through its policy.
- The host key is the hut's own, made on first use.
- A session gets the hut's environment (its CA and placeholder
  variables), less variables that load code (`BASH_ENV`, `ENV`,
  `LD_*`, `NODE_OPTIONS`, `PERL5LIB`, `PYTHONSTARTUP`,
  `PROMPT_COMMAND`) and values with a newline.
- The login shell is bash if the image had it at `create` (below).
- The image needs openssh-server: without `/usr/sbin/sshd`, `create`
  warns, unless `--no-ssh`, and `ssh` fails saying so.
- It refuses a hut made `--no-ssh`, and a terminal: a person, not an
  ssh client.

**ssh-config** prints the ssh client's entry for the hut: `Host
moathut-NAME`, as you, with `moathut ssh NAME` as the ProxyCommand.
With `--via HOST`, the ProxyCommand is `ssh -T -a -x HOST moathut ssh
NAME`, for a client on another machine. It writes nothing: add it to
`~/.ssh/config` where the client runs.

**ptyxis** writes a Ptyxis profile, `moathut NAME`, whose tabs run
`moathut enter NAME` on the host (`default-container` `session`) and
whose new tabs do the same whatever the hut has printed
(`preserve-container` `never`). It sets the profile's keys with
`gsettings` at `/org/gnome/Ptyxis/Profiles/UUID/`, the UUID one derived
from the hut's name, and adds it to `profile-uuids`. Ptyxis's default is
the listed profile `default-profile-uuid` names, else the first listed,
so it refuses unless Ptyxis has a default of its own. `--remove`
removes the profile; a Ptyxis from Flatpak, whose settings are its own,
is not reached.

## The policy loop

The command line is simple. The policy is where the effort goes: every
request the workload makes is decided by one of the document's rules,
or by its `default` ([POLICY.md](POLICY.md), "Which rule decides").
A hut whose rules are not yet trusted runs with `default` `allow`; its
record then holds everything it sent, and `review` shows what tighter
rules would have done to it before they apply. Even then a host at a
private address, or the host's own loopback, is reached only by a name
the policy's `internal_expected` lists ([POLICY.md](POLICY.md),
"`internal_expected`"), which `rule allow --internal` writes; any other is
refused as an `internal destination`.

- **log** follows the hut's record, one line per request or refused
  connection, from its last twenty, and on into the next file when it is
  rotated. A line ends with `rule=`, the rule that decided it, and
  `rule_split=` where another decided another reading of its path or
  its method ([POLICY.md](POLICY.md), "A path's readings" and "A
  method's readings"), and `override=` with the methods its override
  headers and `_method` named:

  ```
  2026-09-30T01:02:03.456Z  allowed 200  GET     forge.local/ben/customs.git/info/refs  rule=* forge.local /ben/customs.git/*
  2026-09-30T01:02:04.012Z  blocked 202  POST    http-intake.logs.us5.datadoghq.com/api/v2/logs  (blocked by rule)  rule=POST *.datadoghq.com /api/v2/logs
  ```

  With `--refused` it prints instead the lines, in the record and the
  rotated ones it keeps, whose decision is `blocked`, counted by host
  and reason, with the method and path of a request a rule blocked
  (and `override=` with what it named, and `literal` after a method
  `*` or a path holding a `*`, which `rule allow` would read as any); and
  the responder's `unlisted_names`, the names the workload asked for
  that no rule names. Both leave out what the policy lets through now: a
  request a rule blocked is asked of the policy's `decide` again, and a
  connection blocked at its ClientHello of its `sole`, the rule that
  decides every request to the name. A request answered 421 because a
  splice rule loaded since its session began now decides its name is
  left out too: the workload dials again, and that dial is spliced.
  With the hut running, it first prints what the namespace's rules
  dropped before the moat since the namespace was made, read from
  their counters (`moathut/netns.py`, `drop_counts`): QUIC, and every
  other packet that was not sent to the inspector or the responder,
  which no record holds.
- **explain** says what the hut's policy and request filters do with
  HOST: every rule whose host matches it, most specific first, then
  `default`; whether a rule whose host is not `*` names it, which is
  what the responder counts as listed; how its ClientHello is decided
  (spliced, every request blocked through a handshake, every request
  allowed, or its requests decided one by one, and then whether its
  origin is dialled); the credential its keyed rules name (and why the
  broker cannot attach it, if it cannot); the filter its
  request bodies go through; and whether `internal_expected` names it,
  which is what lets it be dialled in private space:

  ```
  api.github.com
    rules       3 match it, most specific first, then default:
                  POST api.github.com /graphql  allow credential=gh
                  GET api.github.com /repos/*   allow credential=gh
                  * *.github.com *              allow
                  default                       block 403
    listed      yes
    tls         terminated, its requests decided one by one
    credential  gh, which the broker attaches to a request a rule naming it decides;
                every other request to api.github.com goes through the broker without it
    filter      none
    internal    none: never dialled at an address in private space
  ```

  With `--method` or `--path` (GET and `/` standing in for the one not
  given) it decides that request too, parsed as the inspector parses
  one: the method as given, so a lowercase one is refused, and the path
  normalised. Each reading of the path lists the rules that match it in
  the order they rank, the one that decides marked, and the last line
  is the inspector's answer:

  ```
    request     POST /user
                  * *.github.com *  allow  <- decides
                  default           block 403
                allowed, keyless: through the broker without gh
  ```

  A path holding an encoded slash is shown read both ways, and a loose
  reading where its rules differ, each with its own rules
  ([POLICY.md](POLICY.md), "A path's readings"). `--override M`,
  repeatable, sends the request with an `X-HTTP-Method-Override: M`
  header each, and each method reading is shown with its own rules
  (`request     POST /repo/x overriding as DELETE`); a HEAD is shown
  with its GET reading, or with `GET not consulted: decided by its own
  HEAD rule`, or `HEAD rule outranked by GET rule`
  ([POLICY.md](POLICY.md), "A method's readings"). A spliced host's
  request is decided over http alone, since
  its https is never read. A filtered host's request is allowed subject
  to its filter, whose answer depends on the body. It answers with the
  inspector's own loaders, parser and `Policy`, from the documents on
  disk; when the running inspector holds others, it says so, and they
  apply once it reloads.
- **rule allow** writes an `allow` rule for HOST for each `--method` and
  `--path` given, `*` for the one not given, replacing a rule with the
  same method, host and path. A path is exact or a prefix ending `/*`;
  one holding `%2F` is written with the rule for its other reading
  too, saying the same, its key included ([POLICY.md](POLICY.md),
  "Encoded slashes").
  It edits no other rule, so one broader than it still decides what it
  does not match ([POLICY.md](POLICY.md)). When
  every rule it would write is an `allow` already, it says the policy
  allows that already and changes nothing. With `--credential ID` the
  rules are keyed: the broker attaches the key to the requests they
  decide, every path included where no `--path` is given, which it
  warns of. Without it
  they are keyless, and on a brokered host it says so: their requests
  go through the broker with no key. A keyed allow asked for again
  without it keeps its key. A host is keyed with one
  credential, so another ID for a brokered host is refused. Under `tls`
  `"splice"` nothing is decrypted, so it is refused: a splice rule is
  written with `network-policy`. HOST is a name; a pattern is written
  with `review` or `network-policy`. With `--internal` HOST is listed in
  `internal_expected` too, the rule written or there already, so it is
  dialled in private space ([POLICY.md](POLICY.md),
  "`internal_expected`"): on a running hut it says the addresses the
  inspector pinned it to as it reloaded, or that it resolved to none;
  on a stopped one, that it is pinned when the hut starts.
- **rule block** writes a `block` rule as `rule allow` writes an allow,
  answered
  `--status`, 403 if not given: `--status 202` tells a client its data
  arrived, so it neither retries nor queues it. HOST is a name or a
  pattern (`*.datadoghq.com`), since a block sends nothing anywhere.
  At or inside a splice rule's host a block is of every method and
  path, so `--method` and `--path` are refused there, and under `tls`
  `"splice"` `--status` is too: the connection is closed unanswered.
- **rule splice** writes a `splice` rule for HOST, a name or a pattern, of
  every method and path: its connections are relayed undecrypted, by
  name alone ([POLICY.md](POLICY.md), "`splice`"), for a client that
  cannot be given the CA. A rule of every method and path of HOST
  itself, an allow or a block, is named and the splice refused, since
  its requests would go unread; `--replace` replaces it. Any other
  rule at or inside HOST could never run beside it, but a block of a
  whole name, so while one is there the splice is refused, naming
  each, to delete with `rule rm`.
  A host inside a splice already is refused, and so is `*`, which is
  `tls` `"splice"`. `--internal` lists HOST, a name, in
  `internal_expected` too, as `rule allow --internal` does.
- **rule rm** removes HOST's rule of each `--method` and `--path`
  given, `*` for the one not given, whatever its action, and with it its
  twin for the path's other reading, as `rule allow` writes them, when
  the two say the same, whichever spelling is given. A rule
  asked for that the policy does not hold is refused, naming HOST's.
  What the rule decided is then decided by the next rule that matches,
  or `default`, so a narrow block removed can leave a broader allow
  deciding; it prints the rules that match HOST, most specific first,
  then `default`. A credential no rule names any more goes with its last
  keyed rule, and the broker with the last one. `--internal` takes HOST,
  a name, out of `internal_expected` too, so it is never dialled in
  private space; without `--method` or `--path` its rule of every method
  and path need not be there. A name left in `internal_expected` that no
  rule names is pointed out, and left.
- **rule ls** prints the policy's rules, by host, each host's most
  specific first, then `default`, and `internal_expected`; with
  `--json`, an object of `tls`, `rules`, each as `explain --json` gives
  one with `default` last, and `internal_expected`.
- **review** opens the hut's record as a draft of rules (below), and
  writes the ones the edited draft spells.
- **network-policy** opens a copy of the document in `$VISUAL`,
  `$EDITOR` or `vi`. A copy that comes back unchanged changes nothing;
  one that does not load is refused, and opened again if there is a
  terminal to ask on.
- Each checks the edited document with the inspector's own loader
  (`moatery.inspect_policy.load_policy`), and the credentials its rules
  name as `create` does, before it replaces the file, so a mistake is an error
  at the command and not a hut whose inspector will not start.
  `review`, `network-policy` and `request-filters` write nothing if the
  policy or the filters on disk changed while the editor was open, by a
  `rule` command or another edit, which would be lost under the draft
  or not load beside it; run the command again to start from the hut as it is.
  Changes to one hut are put in place one at a time: one waits while
  another is, though none waits on an open editor or a question. A
  policy that names a credential for the first time
  gains a broker, and one that names none loses it: the hut's units are
  written again. Then, if they are running, the inspector and the
  responder are reloaded ([POLICY.md](POLICY.md)): the next request is
  decided against the new document, and one still relaying that it
  refuses, a download or an upload under way, is cut, as is a spliced
  connection, or one past a 101, that it would relay otherwise
  ([POLICY.md](POLICY.md), "Loading and reloading"). The command waits
  until the inspector's status file names the new document. The
  inspector is restarted instead when its unit changed, which a broker
  gained or lost does, when `tls` changed, or when it did not take the
  reload; a restart binds again in
  the same namespace, a connection in the gap is refused, not let
  through, and one open is cut. The command says which it did. A
  stopped hut has the policy from its next start; a running workload
  has a new credential's variable from its next start.

### moathut review

`moathut review NAME [HOST] [--since WINDOW]` reads every record file
the hut keeps, groups their lines by method, host, path and the methods
a line's override headers and `_method` named, and opens the groups in
`$VISUAL`, `$EDITOR` or `vi`, one line each, as `network-policy` opens
the document:

```
# action  method  host                                path                                 n  decided by
block     POST    forge.local                         /ben/customs.git/git-receive-pack    1
allow     POST    forge.local                         /ben/customs.git/git-upload-pack     2  * forge.local /ben/customs.git/*
allow     GET     forge.local                         /ben/customs.git/info/refs           4  * forge.local /ben/customs.git/*
splice    -       gs.apple.com                        -                                    1  * *.apple.com *
202       POST    http-intake.logs.us5.datadoghq.com  /api/v2/logs                        12  POST *.datadoghq.com /api/v2/logs
block     GET     resources.jetbrains.com             /storage/fus/config/v4/FUS/PY.json   1  default
```

- A line's action and its `decided by` are what the policy does now,
  asked of the inspector's own `decide`, not what the record says was
  done. `decided by` is blank where the rule that decides is the line's
  own; where another decides another reading of its path or its
  method, its name follows. A keyed rule shows `credential=ID` after
  its name, or alone on the rule's own line.
- A group with overrides shows them after `n`, before `decided by`
  (`override=DELETE`), and is decided with them, so `POST /repo/x`
  shows twice where some of its requests named DELETE. Its line, edited,
  writes a rule for the method as sent, as the draft's last lines say.
- The action is `allow`, `block` (a 403), the status of a block with
  another (`202`), or `splice`. `-` is `*`.
- A connection's line, with a host alone (a splice, a close, a bump),
  is `- HOST -`, decided by the rule that decides every request to the
  name. One whose requests are decided one by one shows `?`, decided by
  `each request`.
- Lines are sorted by host, then path, then method; `n` counts lines
  across every record file. For each host and the rule that decides its
  lines, the 20 with the most lines are shown and the rest fold into
  one `#` line, such as `# 312 more under * files.pythonhosted.org
  /packages/*`, which writes nothing.
- HOST, a name or a `*.` pattern, narrows the draft to the lines whose
  host it matches, and shows every one of them: nothing folds.
- `--since WINDOW`, a count of minutes, hours, days or weeks (`90m`,
  `12h`, `7d`, `2w`), reads only the lines written in that window, so
  requests the workload no longer makes neither draft lines nor show
  in the replay. A line without a readable `ts` is left out.
- A request can carry a `*` or `-` that a rule spelt with its words
  reads as any: a method `*` or `-`, a host `-`, or a path such as
  `/admin/*`, which is a prefix in a rule. Its line begins `# ` and
  ends `literal`, and writes nothing, so changing its action cannot
  write every method, every host or a prefix. A rule for it is written
  with `rule allow`, `rule block` or `network-policy`.

A line whose action, method, host or path is changed is written as the
rule it spells, replacing one with the same three or added to the
document. Widening is a host to `*.` and a suffix of it, a path to a
prefix of it ending `/*`, or any of the three to `*`. A line left
alone, deleted or folded writes nothing, and no line edits a broader
rule that decides it, which would change every line under it: that is
written with `network-policy`. A rule a line writes is keyless, so a
credential is given only by `rule allow --credential` or
`network-policy`; a
line left alone keeps its rule, credential and all, as does a keyed
allow a line spells again, and a keyed rule's own line changed to a
block takes the key off. A line whose path holds `%2F` also writes
the rule for its other reading, saying the same, its key included. A
line's rule may be another spelling of its path (`/X` for `/x/`),
which its loose reading matches.

The draft is refused, and opened again, when a line has fewer than four
words, spells a rule the loader refuses, spells a rule that matches no
line in the record (a rule for requests never seen is written with
`network-policy`), or spells one method, host and path with two actions.

Then the document it makes is replayed over every group in the record,
narrowed or not, since a widened line can decide hosts outside HOST.
Each group whose outcome would change is printed, the most frequent
first, and it asks before it applies:

```
 1  GET  resources.jetbrains.com/storage/fus/config/v4...  blocked 403 -> allowed
apply? [y/N]
```

An outcome is `allowed`, `allowed with ID` where the broker keys it,
`blocked STATUS`, `spliced` or `per request`, so a draft that takes a
key off a path shows `allowed with gh -> allowed`.

An allowed side shows no status: the origin's cannot be predicted. A
group's requests read on port 80, where a splice rule's are allowed,
are replayed apart, as `http://` and the host. The
record keeps no bodies, so what a request filter would answer is not
replayed. Its question needs a terminal, so without one `review` is
refused. With no request in the record it says so and opens nothing.

Package installs inside a hut are the hard case: a mirror list spreads
over many hosts, and the install does not outlive a stop (next
section). A hut's tools are better built into its image.

## Request filters

A request filter ([POLICY.md](POLICY.md), "Request filters") is a
program the inspector runs on each request body for the hosts its
document names, and forwards what it writes. `create --request-filters
FILE` copies the document to the hut's settings, mode 0600, and the
inspector's unit passes it with `--request-filters`; a hut made without
one has no filters, and its inspector is started without the flag.

- **request-filters** opens a copy of the hut's document in the editor,
  as `network-policy` does, or `{"filters": []}` for a hut without one.
  The copy is loaded with the inspector's own loader
  (`moatery.request_filter.load_request_filters`), beside the hut's
  policy. Then a running inspector is reloaded, and the command waits
  until its status file names the new document. For a hut that had no
  filters, the units are written again with the flag and the inspector
  is restarted instead. A stopped hut has them from its next start.
- `network-policy`, `review` and the `rule` commands that write load
  the hut's filters beside
  the new policy too, and refuse one that would strand them, such as a
  splice rule covering a filter's whole pattern: the inspector reloads
  the two together, and refuses the pair. A splice over part of one, as
  `*.example.com` under a filter for `*`, leaves those hosts
  unfiltered. A filter runs only on a request a rule allows.

Both `create` and `request-filters` refuse a `run` that is in, or is
reached through, a place a hut can write, as `cp` refuses a path
(above), and the new hut's own mounts count. A hut that could replace
the program would choose what runs on its requests, outside the moat.

The inspector runs on the host, as you, so a filter does too: with your
home, your network and your session bus, parsing bytes the workload
chose. Point `run` at the wrapper,
[examples/request-filter/sandboxed](../examples/request-filter/sandboxed),
with the filter on its `FILTER=` line. Place the wrapper and the filter
somewhere no hut can write: outside every hut's home and every mount a
hut has that is not read-only, such as `/usr/local/libexec` or a
directory of yours that no hut mounts. moathut checks `run`, the
wrapper, and cannot see the file the wrapper names; that one is yours
to place as carefully. The hut's inspector unit allows the namespaces
and mounts bwrap makes.

## What persists

Quadlet runs the workload with `--replace --rm`, and removes it at
stop: every start is a new container from the image. The hut's home is
a mount, so it persists, and with it anything installed under it (`pip
install --user`, an installer that writes to `~/.local`). The image's
filesystem does not, and neither does a `dnf install`.

## What the image needs

An image with no shell, such as a distroless one, can't be a hut. The
usual distributions' images, slim ones too, have all of the below but
sshd and sudo; build those in, since an install in a running hut is
gone at its next start (above).

- Every hut: `/bin/sh`, and `sleep`, the workload's process.
- An inspected hut: a trust store at one of `TRUST_PATHS` in
  `moathut/lifecycle.py`, or `create` refuses the image.
- `bash`, the login shell; without it, `/bin/sh`.
- `getent`, `cut` and `id`, for `enter` to find the login shell;
  without them, `/bin/sh -l`.
- `tar` and `test`, for `cp`.
- `sudo`, reading `/etc/sudoers.d`, for the user's sudo without a
  password; `enter --root` needs none.
- `/usr/sbin/sshd`, `ssh-keygen` and `/bin/echo`, for `ssh`.

| image | lacks, by package |
|---|---|
| `fedora-toolbox` | `openssh-server` |
| Debian, Ubuntu | `openssh-server sudo` |
| Arch | `openssh sudo` |
| openSUSE Tumbleweed | `openssh-server sudo` |
| Alpine | `openssh-server openssh-keygen sudo bash` |

- openSUSE's sudoers asks for root's password; the user's entry in
  `/etc/sudoers.d` asks for none.
- Alpine's `apk` needs `cdn.alpinelinux.org` allowed.
- Clear Linux's trust store is at none of `TRUST_PATHS`.

## Credentials

**credential add** reads the secret from standard input, or the
terminal without echo, and seals it to this user and host
(`systemd-creds --user encrypt`). Beside it, it records the hosts, the
variable, the header and format (the broker's defaults are `x-api-key`
and `{secret}`), and a placeholder. `--auth-header` and `--auth-format`
are the broker's own flags, so its refusals name the flag that was
given. The placeholder is always generated, never given: it is written
into the hut's units and environment, where nothing secret belongs. All
of it is checked by the broker's own `build_profiles` with the real
secret first, so a key the broker would refuse is refused here. A
credential is sealed once and serves every hut whose policy names it.

`--placeholder-prefix` generates the random placeholder with a
non-secret prefix such as `gho_`, for clients that check a token's shape
before sending it. The default prefix is `moatery-placeholder-`. A
prefix is 1 to 48 ASCII letters, digits, underscores or dashes, starting
with a letter or digit; 32 random hexadecimal digits follow it.

Adding an ID that exists replaces it: the secret, and whichever of the
variable, header and format are given; the placeholder stays. Each
`--host` is added to its hosts and each `--drop-host` taken from them; a
host it lacks is refused.
An explicit prefix keeps a matching placeholder, or generates a new one.
The units of every hut whose policy names it are written again and a
running broker is restarted, which a request in the gap finds refused.
A changed variable or placeholder reaches a running workload at its
next start. A replacement a hut could no longer hold is refused, and
nothing changes. A hut whose policy does not load is passed over, unless
its broker's unit holds the credential: that is refused until the policy
is fixed, since the unit cannot be written again before.

**credential ls** lists each credential: its ID, its variable, its
hosts, and the huts whose policy names it. A hut whose policy does not
load is warned about and counted by the credentials its broker's unit
holds. **credential rm** refuses while a hut's policy names the
credential. For a hut whose policy does not load, it refuses while the
hut's broker's unit holds the credential; otherwise it warns that the
policy is broken and goes on.

A credential's hosts are the most it is sent to. A hut's policy keys a
rule with a credential ([POLICY.md](POLICY.md), "Brokered hosts"), and
each rule's host must be one of that credential's hosts, exactly. Each
hut has its own broker, holding the credentials its policy names, for
the names it gives them. The broker picks a credential by `Host`, so a
broker for every hut lets two huts hold different keys for one
provider, and `rm` takes the hut's broker with it. The workload's environment gets each named credential's
variable, set to its placeholder.

## Files

For hut NAME, credential ID:

| what | where |
|---|---|
| what `create` decided, the level among it | `~/.config/moatery/hut/NAME/hut.json` |
| policy | `~/.config/moatery/hut/NAME/policy.json` |
| bundle | `~/.config/moatery/hut/NAME/bundle.pem` |
| prompt | `~/.config/moatery/hut/NAME/prompt.sh` |
| podman's override for the pod | `~/.config/moatery/hut/NAME/containers.conf` |
| seccomp profile | `~/.config/moatery/hut/NAME/seccomp.json` |
| request filters | `~/.config/moatery/hut/NAME/request-filters.json` |
| the responder's answer for the hut's own name | `~/.config/moatery/hut/NAME/resolve-static.json` |
| CA, certificates, status files, the namespace's name | `~/.local/state/moatery/hut/NAME/` |
| record | `~/.local/state/log/moatery/hut/NAME/requests.log`, and `.1` to `.4.gz` |
| the hut's home | `~/.local/share/moatery/hut/NAME/home/` |
| its ssh host key, made by `ssh` | the home's `.config/moathut/ssh_host_ed25519` |
| namespace | `~/.config/systemd/user/moathut-NAME-netns.service` |
| the namespace, held | `$XDG_RUNTIME_DIR/moathut-netns/NAME` |
| pod, workload | `~/.config/containers/systemd/moathut-NAME.{pod,container}` |
| inspector, responder, broker | `~/.config/systemd/user/moathut-NAME-{inspect,resolve,broker}.service` |
| the record's rotation | `~/.config/systemd/user/moathut-NAME-rotate.{service,timer}` |
| broker's socket | `$XDG_RUNTIME_DIR/moathut/NAME/broker.sock` |
| credential | `~/.config/moatery/credentials/ID.{cred,json}` |

A hut with no network policy has no policy, bundle, CA, status file,
record or request filters, and no inspector, responder, broker or
rotation units.

The container is named NAME, and so is its pod, so `podman` commands
take the hut's name; `create` refuses a name podman already uses. The
credentials are beside the huts, not among them, where they would be a
hut's directory.

## The units

moathut writes, for each hut, the units
[examples/quadlet/](../examples/quadlet/) has as files:
`moathut-NAME.pod` for `example.pod`, `moathut-NAME.container`
for `example.container`, `moathut-NAME-inspect.service` and
`-resolve.service` for the example's two listener units, and
`-broker.service` for `moat-broker.service`; and one the example does
not have, `moathut-NAME-netns.service`, the namespace's. The pod has
`UserNS=keep-id`, no cgroup of its own, and `--no-hosts`, so no hosts
file answers the workload's names: the responder answers each, and the
hut's own name, the pod's hostname, from `resolve-static.json`. The
units differ from the example's in these ways:

- The namespace is not the pod's. The namespace's unit makes it
  (`moathut unit netns NAME`, under `podman unshare`) in the user
  namespace `podman unshare` is root in, and binds it at
  `$XDG_RUNTIME_DIR/moathut-netns/NAME` in podman's mount namespace; a
  path outside the broker's runtime directory, which the manager removes
  when the broker stops. It connects the namespace with pasta, given the
  arguments podman gives a pod's, loads the rules (unless the hut has no
  network policy), writes the namespace's name (below), then forks a
  holder and names it the unit's main process (`MAINPID=`), so that
  podman exits and the holder, the manager's child then, is one whose
  end the manager sees: the unit fails, and the pod with it. Stopped,
  the holder unmounts the namespace and removes the file, at which
  pasta exits. A holder killed leaves
  them, and the next start lets them go first.
- The pod joins that namespace (`Network=ns:%t/moathut-netns/NAME`),
  and is `BindsTo=` and `After=` its unit. The pod's user namespace
  (keep-id) is a child of the one that owns the network namespace, so
  root in the hut, even with every capability `podman exec
  --privileged` gives, cannot change it, and the rules stay.
  `DNS=169.254.1.1` keeps the hut's `resolv.conf` as pasta's would be;
  the rules send port 53 to the responder whatever the address. podman
  applies `containers.conf`'s default net sysctls to a container joining
  a namespace by path, and the pod's infra container may not set them in
  one its user namespace does not own, so the pod's unit points
  `CONTAINERS_CONF_OVERRIDE` at the hut's `containers.conf`, which
  empties `default_sysctls`. The workload joins the pod's namespace,
  which podman sets none in.
- The tool starts the listeners in the namespace (`moathut unit exec
  NAME`), where the example has `moat-pod-netns`; it and `unit netns`
  are among the commands for the units' use. The egress device is read
  inside the namespace, not on the host.
- The workload `Wants=` the listeners, where the example's `Requires=`
  them, and a listener that dies is started again
  (`Restart=on-failure`); below says why.
- Each hut has a broker of its own, written only if its policy names a
  credential, and with no `[Install]`. The inspector `Wants=` and is
  ordered `After=` it, as in the example: not `Requires=`, which would
  restart the inspector, and with it the workload, at every new key.
  Its start takes as long as the decryption, over a second on the
  proving host. It is bound to nothing: a restart of the namespace's
  unit is a new namespace, which is nothing to the broker, and `stop`
  and `rm` stop it.
- systemd's user manager leaves a credentialed unit's workspace behind
  when it stops the unit while its credentials are being decrypted, and
  every start after fails on it; the system manager's leaves nothing.
  `enter` and `credential add` stop a broker that is not active, remove
  the workspace, and forget its failures before they start it.
- The bundle is mounted read-only over the image's own system bundle,
  as in the example, at the path found at `create`, and is pointed at
  by `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`,
  `GIT_SSL_CAINFO` and `PIP_CERT` as well. The mount is what root sees
  under sudo, which drops the variables. Each credential's placeholder
  is set in the workload's environment from `credential add`.
  A package that rebuilds the system bundle cannot replace it: the
  rebuild renames a new file over the mount point, which fails with
  `EBUSY`. Upgrading Fedora's `ca-certificates` in a hut therefore fails
  its `%posttrans`, and dnf reports the transaction failed, with the
  packages installed and the hut's bundle unchanged.
- Each hut has a home of its own, a directory on the host that only it
  mounts, at the path the user's home has on the host: keep-id maps the
  user to the same name and uid inside. The user's own home directory
  is never mounted. The workload's working directory is that path too:
  podman writes the passwd entry of a user keep-id brings in with the
  working directory as its home, and `HOME` from it. If the image has
  `/bin/bash` at `create`, the entry's login shell is bash, not podman's
  `/bin/sh`, so sshd and an IDE's terminal start bash. `create` writes
  the whole entry into `hut.json` (`$USER`, uid, gid, home, shell), and
  the workload's `PodmanArgs=--passwd-entry=` passes it on. podman's own
  template would name the user after `User=`, the uid. In a pod,
  podman names the user's group after its gid, so `create` also writes
  a group entry named for `$USER`, which `--group-entry=` passes on.
- Each hut has an SELinux level of its own, two categories no other hut
  has, drawn at `create` and kept in `hut.json`. Its pod and its
  workload run at it (the pod's `--security-opt label=level:`, the
  workload's `SecurityLabelLevel=`): the workload joins the pod's IPC
  namespace, and its `/dev/shm` is labelled at the pod's level. Its
  home, bundle, prompt and mark are mounted `:Z`, labelled at that
  level, which a container at any other is refused: another hut's, or
  one run by hand. A start that finds them labelled at it relabels
  nothing. A mount is `:z`, the label every container reads, so huts
  can share a project. A hut with no level in `hut.json` is given one
  by the next command that reads it, and runs at it from its next
  start.
- The workload's unit names the hut's user and drops every capability
  outside podman's default set ("Refused", below).
- The inspector's, the responder's and the broker's units run them
  with no new privileges and under systemd's `@system-service` syscall
  filter, which refuses ptrace, `process_vm_readv`, a module's load and
  a 32-bit call. The listeners' allow a mount: podman, which they run to
  find the pod, makes its storage's mount private. The broker's make no
  namespace and write no core. None takes an option that needs a
  namespace: in the user's manager it gives the unit a user namespace
  of its own, from which the listeners cannot join the pod's.
- At each start the workload's unit writes a sudoers drop-in, as root in
  the container (`ExecStartPost=`), giving the user sudo without a
  password: the image's own rule asks for one, and the user has none.
  Root in a hut is filtered as the user is.
- The record is rotated by the tool (`moathut unit rotate NAME`),
  from a timer the pod's unit `Wants=` and that is `PartOf=` it, a
  minute after that unit starts and every ten after, where the example
  has logrotate. Past 32 MiB the record is moved to `.1`, and the
  inspector's main process alone is sent `SIGHUP`, on which it opens the
  path again at its next write; the other processes in its unit are
  openssl mints, which a HUP ends. Four are kept, all but `.1`
  compressed: a line being written as the record moved lands in `.1`,
  which is compressed at the rotation after. The inspector stops writing
  a record past 512 MiB, and a hut writing that much in ten minutes
  loses its lines until the next rotation. The tool, not logrotate,
  which neither the image nor every host has.
- The programs run with python's `-s`, so the user's own site-packages
  cannot come ahead of the installed package.
- No `[Install]` unless `--autostart`: without it a hut runs from
  `enter` to `stop`.
- `Timezone=local`: the workload's clock reads in the host's zone, not
  the image's (UTC in Fedora's). A host without `/etc/localtime` is on
  UTC, and podman cannot start a container with `local` there, so its
  huts get `Timezone=UTC`; the units are written again at a stopped
  hut's next start, so a zone set later reaches it then.
- The prompt is mounted read-only at `/etc/profile.d/moathut.sh`, and
  puts `⬢ NAME` before bash's prompt, magenta, or red as root. Fedora's
  `/etc/bashrc` reads it, so root's shell has it from the image's
  `/root/.bashrc`. `create` gives a home without them a `.bash_profile`
  that reads `.bashrc`, and a `.bashrc` that reads `/etc/bashrc`, puts
  `~/.local/bin` and `~/bin` on `PATH`, and reads the prompt, which an
  image whose `bashrc` does not read `/etc/profile.d` needs; `enter`'s
  shell is a login shell, which reads only the first. Files the home has
  are kept, and so is a link in their place, which is not followed. The
  prompt is written with the units. A mount may not cover
  it.
- The prompt also warns, in an interactive shell only, when the shell is
  in another namespace than the rules were loaded into, as one in a
  container run by hand from the hut's image and files is. Its prompt
  then reads `⬢ NAME UNPROTECTED`, white on red. The namespace's unit,
  after loading the rules, writes the namespace's name (`net:[INODE]`,
  as `/proc/self/ns/net` reads) to `netns` in the hut's state
  directory, in place, since the workload mounts that file read-only at
  `/run/moathut/netns`, and leaves it there when it stops. It is made
  empty with the units, since podman will not start a container whose
  mount source is missing, and a shell reads an empty one as not
  knowing. A mount may not cover it. A shell `podman exec --privileged`
  opens is not warned: it is in the namespace with the rules, and
  cannot change them.
- Units written while the hut's pod runs, by a `rule` command,
  `network-policy` or
  `credential add`, leave the namespace's, the pod's, the override and
  the prompt as they are: after a reload, the manager stops a running
  unit that has gained a `BindsTo=` on one that is not running. `enter`
  writes every file when it starts a stopped hut, so its next `enter`
  after a `stop` brings every unit up to date; a hut started at login
  is not.

What starts what: `enter` starts `moathut-NAME.service`, which
`Wants=` and is `After=` the inspector and the responder; they are
`BindsTo=` and `After=` the pod's unit, which is `BindsTo=` and
`After=` the namespace's, active only once the namespace is connected
and has the rules. A rules load that fails fails that unit, and nothing
after it starts. The pod's unit `Wants=` the listeners, so its restart
brings them back, into the same namespace, with the same rules. A stop
of the namespace's unit stops the pod's, and what is bound to it. The
inspector `Wants=` the broker and starts after it is listening.

Nothing `Requires=` a listener: a restart of a required unit restarts
what requires it, and the inspector's restart would restart the
workload. A listener that is not running leaves the rules sending the
workload's connections to a port nothing listens on, which refuses
them; one that dies is started again (`Restart=on-failure`).

## Refused

`create` refuses:

- a mount that is, or contains, `$HOME`;
- a mount that overlaps `$XDG_RUNTIME_DIR`, a moatery directory above,
  or podman's or systemd's user configuration and storage: those hold
  the broker's socket, the CA's key, the sealed credentials, and the
  units that load a hut's rules, which a hut able to write them could
  drop;
- a name outside `[a-z0-9-]`, or one podman already uses;
- a policy naming a credential that has not been added, a rule keyed
  for a host that is not one of that credential's hosts, and two
  credentials setting one variable;
- a credential in a hut when `XDG_RUNTIME_DIR` is not set, since the
  broker's socket is in it.

`credential add` refuses a host that is not a name, a variable the hut
sets itself (the CA variables, `TERM`, `COLORTERM`, `LANG`), a format
without `{secret}`, and whatever the broker would refuse at its start: a
header that is not one, a secret with a line break, a placeholder equal
to it.

Nothing is passed to podman that the tool does not write itself: no
network but the namespace the tool holds, and no capability, device,
`--privileged` or hosts flag. The workload's unit drops every
capability outside podman's default set,
which has no `NET_ADMIN`, so a `containers.conf` cannot widen root's in
the hut. It adds none, and names the hut's user: podman gives the user
the capabilities a unit adds, and root's when the unit names no user.
The user holds none.

## Seccomp

The workload's unit names the hut's profile (`SeccompProfile=`), and
crun loads it for every process in the container and every `podman
exec`, a privileged one too: an exec changes capabilities, not the
filter.

`strict`, the default, is moathut's own profile. It was taken from
podman's default as containers-common 0.67.2 ships it, with its
capability conditions resolved for the hut's capabilities, and
refuses more:

| refused | fails with | why |
|---|---|---|
| `unshare` and `clone` with a `CLONE_NEW*` flag; `setns` | EPERM | nothing in the hut is root in a namespace of its own, where the kernel's network and mount code is open to it |
| `clone3` | ENOSYS | glibc falls back to `clone`, whose flags the filter can read; `clone3`'s are behind a pointer |
| `mount`, `umount2`, `pivot_root`, `fsopen`, `fsmount`, `fsconfig`, `fspick`, `open_tree`, `move_mount`, `mount_setattr` | EPERM | |
| `syslog` | EPERM | the kernel's log, which a host with `kernel.dmesg_restrict` unset lets any user read; `dmesg` in a hut fails as it does on Fedora |
| `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd` | EPERM | `debug` allows them |
| `keyctl`, `add_key`, `request_key`, `io_uring_*`, `socketcall` | ENOSYS | programs do without a keyring or io_uring a kernel lacks; io_uring's and socketcall's operations are out of the filter's sight |
| `socket(AF_VSOCK, ...)`, however the family is written | ENOSYS | a vsock reaches the host, or a VM's hypervisor, around the network namespace |
| `socket` with `AF_ALG` and the other uncommon families (X.25, AX.25, NET/ROM, ROSE, ATM, PPPoX, IEEE 802.15.4, NFC, CAIF, Phonet, ISDN, RDS, TIPC, LLC, KCM, RxRPC, Qualcomm IPC, SMC, MCTP), inet's and inet6's L2TP, SCTP and SMC protocols, or netlink's xfrm, crypto, RDMA, iSCSI and SCSI transport | ENOSYS | the kernel loads a family's module, or a protocol's, before it checks a capability, and these are rarely used and have a record of kernel bugs |
| `socket(AF_NETLINK, ...)` with `NETLINK_GENERIC` or `NETLINK_SOCK_DIAG` | ENOSYS | a generic netlink family lookup and a sock_diag request make the kernel load the module they name, and the name is in the message, out of the filter's sight; `wg` and `iw` need generic netlink, `ss` sock_diag |
| `ioctl` with `TIOCSETD`, however the command is written | ENOSYS | setting a tty's line discipline, a pty's among them, makes the kernel load the discipline's module with no capability where the host leaves `dev.tty.ldisc_autoload` at 1, as Fedora does; `slattach`, `ldattach`, `pppd` on a serial line and `gpsd`'s PPS set one |

It changes when moathut does, not when podman's default does: a call
a later default allows is refused in a hut until moathut allows it,
and one a later default refuses is allowed until moathut refuses it.
The hut rig (`tests/manual/hut_rig.py`) reports where the host's
default and `strict` differ beyond the refusals below and futex2's
calls, which `strict` allows and the default does not.

A call the profile does not name fails with ENOSYS, as one the kernel
lacks would. Under `strict`, gdb says "During startup program exited
with code 127", strace "ptrace(PTRACE_SEIZE, ...): Operation not
permitted", and `unshare -Ur` "unshare failed: Operation not
permitted". `debug` is `strict` with the four ptrace calls allowed, for
gdb, strace and profilers; neither makes a namespace. A named profile is
written again with the units, so a hut takes the profile of the moathut
that starts it; a file given to `--seccomp` is kept as it was copied.

`strict` breaks containers inside a hut (podman, buildah), bubblewrap
and the sandboxes built on it (Flatpak's, Claude Code's on Linux),
Chromium's sandbox, and anything that runs `unshare`. A hut that needs
them takes a profile of its own; `--seccomp
/usr/share/containers/seccomp.json` is podman's default.

Refusing ptrace narrows the kernel a hut reaches. It does not keep the
hut's processes from one another: they share a user, and
`/proc/PID/mem` is a file, not a call the filter sees.

The kernel reads a socket's family as an int. podman's default in
containers-common 0.67.2 (Fedora 44) refuses a vsock by comparing the
whole register, so a family with an upper bit set gets a vsock under
it; 0.70.0 (Fedora 45) masks the family to its low half and refuses
that one too. `strict` allows families by masked blocks
that keep the upper half, and a vsock by none. moathut/seccomp.py says
which of libseccomp's readings the rules are shaped around.

## What is not closed

A workload restart, by anything, keeps the namespace and its rules, and
so does a restart of the pod, by the manager or by podman (`podman pod
restart NAME`): the pod joins the namespace the namespace's unit holds.
A pod started while that unit is stopped does not start, since the
namespace's file is gone; and a stopped hut leaves no pod or container
to start: quadlet removes them. A shell opened with `podman exec
--privileged`, as Ptyxis opens every container's tab, runs as the hut's
user with no capability in effect, but its bounding set is every
capability (`000001ffffffffff`, where a moathut shell's is
`00000000800405fb`), so root in it, by sudo, holds every capability in
the hut's user namespace. That namespace does not own the network
namespace, so even that root cannot change the rules. It keeps the
hut's seccomp profile and SELinux label, which podman's exec does not
change, so it makes no namespace and mounts nothing, but it is still a
shell whose sudo has every capability in the hut, and Ptyxis lists
huts in its container menu and opens a new tab in the container a
tab's text last named (OSC 777 or 666), which a workload can print;
`moathut ptyxis NAME` writes a profile that opens the hut without it.

What stays open, and is warned about:

- The user, on the host, is root over the namespace (`podman unshare`),
  and can remove the rules. `enter` refuses such a hut and `ls` marks it
  `unprotected`, but shells already in it cannot tell.
- A hut's mounts are labelled for every container to read, so huts
  can share them, and so can any container the user runs. Podman draws
  an ordinary container's level from the same pairs of categories as a
  hut's, without knowing a stopped hut's: the chance of one drawn twice
  is one in 523776. Two huts sharing a mount share what is in it, so
  what one hut's workload leaves there the other's can send where its
  own policy lets it; `create` warns of one shared under another
  policy, or none, that either hut may write.
- A socket in a mount is reached by its path, around the namespace,
  and a read-only mount does not stop a connect. SELinux decides it,
  when the hut connects, by the type of the process serving it: a hut
  (`container_t`) is refused the user's own processes (`unconfined_t`:
  a shell, a `systemd --user` service, an agent such as ssh-agent),
  whenever the socket appeared, and podman's and the system bus's
  sockets. MCS does not narrow it: the check on the server has no
  category constraint, and a mount's files are `s0`. So a hut connects
  to another hut's socket in a mount they share, to any container run
  with `--security-opt label=disable` (`spc_t`, as toolbox runs one),
  and to the few services every domain may: systemd-resolved, sssd,
  gssproxy and syslog. Without SELinux enforcing it connects to every
  socket in its mounts; `create` and every start of a hut with a mount
  warn of a host not enforcing (`/sys/fs/selinux/enforce`).
- `ssh` accepts any key: anyone who can run `moathut ssh` as the user
  can already `enter`. The workload can replace the hut's host key,
  which only fools a client about a hut the workload already holds.
- A container run by hand from the hut's image is not the hut: podman
  gives it a network of its own, without the rules. An interactive shell
  in one that mounts the hut's prompt and mark warns; one that mounts
  neither cannot know it is the hut's.
- The inspector, the responder and the broker run as the user, and
  read and write what the user can. The inspector reads what the hut
  sends, and a flaw in it that runs code runs it with the user's
  account; the filter narrows what that code asks of the kernel, not
  the user's files.
- A read-write mount is the hut's to write, and some of what it holds
  is run by the user's tools on the host, as the user and outside the
  rules: `.git/config` (`core.fsmonitor` on any `git status`,
  `core.hooksPath`, `core.pager`, `core.sshCommand`, an alias),
  `.git/hooks`, a `justfile`, `Makefile` or `.envrc`, an IDE's run
  configurations, and a `CLAUDE.md` an agent on the host reads. The
  files are the user's own uid (`UserNS=keep-id`), so git's
  `safe.directory` check does not object. moathut's own `cp` and a
  filter's `run` refuse a hut-writable path; the user's tools do not.
  The guide's "Working on a repository in a hut" gives the hut a clone
  of its own and fetches its commits from it.
- The profile refuses the sockets and the line disciplines that load a
  module few programs use, but a hut still makes the host load the
  modules behind what it allows. Refusing modules host-wide
  (`modprobe.d`) is the host's choice, and its root's.

## Where it lives

`moathut` is a host layout, the thing DESIGN.md says moatery is not.
Its code is its own package, `moathut`, beside `moatery`. It may
import `moatery` (the policy loader); the programs never import it.
The moatery RPM carries it, `/usr/bin/moathut` and the package beside
`moatery` in site-packages; there is no separate package.
`tests/test_closure.py` holds both: the imports, and the RPM's spec
installing both packages and every program.
Its bash completion, `completions/moathut.bash`, is installed where
bash-completion loads it; it completes commands, options, hut names
from `~/.config/moatery/hut` and credential names, and
`tests/test_completion.py` holds it to the parser and those paths.

## Requirements

The moatery programs; podman 5.3 or later (quadlet `.pod` units with
`DNS=`), with pasta; shadow-utils' `newuidmap` and `newgidmap`, with the
user's ranges in `/etc/subuid` and `/etc/subgid`; util-linux's `unshare`,
`nsenter` and `umount`;
systemd 256 or later (`LoadCredentialEncrypted=` in a user unit); a
lingering user (`loginctl enable-linger`) for a hut to outlive the login
session. `ssh` also needs openssh-server in the hut's image; it is the only
command that depends on the image.

## Proving it

A rig, `tests/manual/hut_rig.py`, on a real host, through the command
line ([tests/manual/README.md](../tests/manual/README.md)):

- the workload's first request at every start, the hut's first, each
  restart of the workload and of the pod, and `enter` after `stop`, is
  inspected: the rules and the listeners are in place before it;
- a rules load that fails starts nothing, and `enter` refuses the hut;
- a listed host answers and an unlisted one is refused 403, as the user
  and as root by sudo; the workload's DNS is the responder's; UDP 443,
  TCP 22 and a stray datagram are dropped and counted;
- root in the hut holds no `CAP_NET_ADMIN`, and the user no capability;
  root in a shell `podman exec --privileged` opens, and root with every
  capability in the hut's user namespace, are refused changes to the
  namespace and its rules, and the shell is not warned; the pod is in
  the namespace the namespace's unit holds, whose pasta has the
  arguments podman gives a pod's;
- the hut's user, and root in a privileged exec, are refused by the
  profile a namespace, a mount, ptrace, the keyring, a vsock however
  its family is written, an RDS, an SCTP and an xfrm socket,
  netlink's generic and sock_diag and a line discipline's ioctl,
  however its command is written, while a thread, an inet and a
  netlink route socket and an ioctl, sign-extended as well, reach the
  kernel; in a stock container the same calls reach the kernel; under
  `debug`, ptrace does;
- the workload runs at the hut's level, and its home, bundle, prompt and
  mark are labelled at it; its `/dev/shm` is writable; a container at
  podman's own level is refused the hut's home, and one at the hut's
  reads it; two huts share a mount, at their two levels;
- `enter` runs in the hut's home, or the mount the host's directory is
  in; the user's own home is not the hut's; a file outside the home is
  gone after a restart;
- `podman pod restart` keeps the namespace and its rules; a pod the hut
  left does not start while the namespace's unit is stopped; with a
  table removed from the host, `ls` marks the hut unprotected and
  `enter` refuses it; a container run by hand from the hut's image and
  files warns;
- a brokered request reaches a stub provider carrying the sealed key,
  at every start of the broker as well, while the hut holds the
  placeholder and has no path to the broker's socket; a stopped broker's
  request is refused, never sent without the key, and `enter` starts it
  again, even after a stop while it started; a new key with `credential
  add` is the next request's, and neither the inspector nor the workload
  restarted;
- `rm` leaves no unit, container or namespace, nor the broker's socket,
  and keeps the home and the record, which `create` finds again; `rm
  --home` removes the home; `credential rm` is refused while a hut names
  the credential;
- `log --refused` names a host the hut was refused; `rule allow` lists
  it and
  reloads the listeners, a download running through it finishing whole,
  and the host is dialled after;
- a `network-policy` edit the loader refuses changes and restarts
  nothing;
- a killed inspector is started again, and a stopped one leaves the
  workload running until `enter` starts it;
- `log` follows a request as it is made;
- the rotation's timer runs with the pod's unit, and a record
  past its size is moved aside and the next request's line is in a new
  one;
- a hut made `--network-policy none` has no table in its namespace, and
  reaches a port on the host's address that the rig's hut, beside it,
  is dropped on.

`tests/manual/ssh_rig.py` proves `ssh` and `ssh-config`:

- a new key gets a shell as the hut's user, with its CA variables,
  through the entry `ssh-config` prints;
- the login shell, started as an IDE starts its terminal, is bash with
  the hut's prompt;
- `-R` and `-A` give nothing back out;
- a `-L` forward goes through the hut's policy, and is recorded;
- a `--no-ssh` hut and an image without sshd are refused;
- no AVC is logged.

Unit tests hold the generated units' dependencies to the chain above,
each one broken on purpose once, and the refusals.
