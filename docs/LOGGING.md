# What moatery reports

The inspector reports in three places, and each answers a different
question:

- **The journal**: a line for each connection and each decision, with
  the reason for every refusal. Use it to ask why something happened.
- **The record**: one JSON line for each request or refused connection.
  It is private to the user, and it is what `moathut log` reads.
  Use it to ask what the workload did.
- **The status file**: counters, replaced every 30 seconds, at a reload
  and at stop. Use it to ask how much, and whether anything is wrong.

The responder writes a status file of its own. The drop chain in the
workload's namespace counts the packets it drops. Where each one lives
depends on how the programs were placed: `examples/README.md` gives the
paths for the user units, and [MOATHUT.md](MOATHUT.md), "Files", gives them for
a hut.

## The journal

Each line begins with a verb, then the connection's key, then fields:

```
drop id=5c0e81a2f4d3 plane=tls local=169.254.1.3:8443 peer=10.0.2.100:40112 req=2 host=evil.example suspect=yes reason="host does not match the server name: the session is for api.example"
```

`id` is the same on every line and record line of one connection.
`req` is the request's ordinal on that connection, and appears on the
lines that concern one request. Every `reason` is quoted, since the
workload's bytes can reach it. A drop's reason begins with the reason as the
status file counts it, so one grep finds both.

A line a rule decided ends with `rule=`, the rule's name, quoted: its
method, host and path, or `default` ([POLICY.md](POLICY.md), "Which
rule decides"). Where another rule decided another of its readings, of
its path or its method ([POLICY.md](POLICY.md), "A path's readings" and
"A method's readings"), `rule_split=` follows it:

```
forward id=9a1f03c7be20 plane=tls local=169.254.1.3:8443 peer=10.0.2.100:40118 req=1 host=forge.local method=GET rule="* forge.local /ben/customs.git/*"
drop id=9a1f03c7be20 plane=tls local=169.254.1.3:8443 peer=10.0.2.100:40118 req=2 host=forge.local method=POST rule="POST forge.local /ben/customs.git/git-receive-pack" reason="blocked by rule"
```

| verb | what happened |
|---|---|
| `splice` | a TLS connection passed through, checked by its name only, by the splice rule `rule=` names; `alpn=` is what the client offered |
| `terminate` | a TLS connection completed here, its requests then decided one by one |
| `forward` | a request a rule allowed, relayed |
| `upgrade` | a request answered `101`; nothing after it is checked |
| `drop` | a connection or a request refused |
| `bump` | a refusal answered inside a completed handshake, so the client sees a status rather than a reset: a name one block decides, with that block's status, or a dial that failed |
| `rejected` | a connection refused before it was read: the connection ceiling, or a caller that is not this workload |
| `note` | something reported that refuses nothing ("Notes") |
| `close` | a kept-alive connection reached its idle bound, or its client reset it between requests |
| `policy reloaded` | SIGUSR1 loaded a new policy, and the request filters with it; a `WARNING:` line if either was refused |

The line that names the policy loaded, at start and at a reload, sums
it: `tls=inspect default=block:403 rules=12 splice=1 credentials=1
internal_expected=0`, a block's status after its colon. Each
`internal_expected` name gets a line of its own, `internal_expected NAME
pinned to ADDRESS, …`, or a `WARNING:` that it is pinned to none.

`WARNING:` lines are the inspector's own trouble, such as a status or
record file it could not write, or a request filter it could not run
(`WARNING: request filter RUN cannot be run (ENOENT): …`), logged once
per filter per loaded document.

A request to a filtered host ([POLICY.md](POLICY.md), "Request
filters") adds fields to its line. A `forward` line carries
`filter=passed` or `filter=rewrote`, and `filter_ms=N`, the filter's
time. A drop carries what the inspector saw of the filter:

- `filter_reason=TOKEN`, on a refusal, the reason the filter gave, or
  `unnamed`;
- `exit=N`, the exit status of a filter that failed;
- `signal=NAME`, the signal that ended it (`signal=SEGV`,
  `signal=KILL`);
- `errno=NAME`, why it could not be started (`errno=ENOENT`);
- `output=over`, output past the cap;
- `budget=spent` or `slots=busy`, the shared body budget or the eight
  filters taken.

A filter's stderr is never logged.

### Refusals

Every reason, as the journal, the record and `drop_reasons` spell it:

| reason | |
|---|---|
| `blocked by rule` | a `block` rule decided it, or `default`; `rule=` names which, and the guest was answered the rule's status |
| `readings decided differently` | two readings of the request, of its method (HEAD as GET, an override) or of its path (an encoded slash's or a loose one), were decided by rules that disagree, so neither decides; answered 403 ([POLICY.md](POLICY.md), "A path's readings" and "A method's readings") |
| `not TLS` | the TLS port was sent something else (suspect) |
| `malformed ClientHello` | a hello no TLS library writes, or a server name with a character or an empty label no name has, or an IPv4 address spelt other than as four decimal numbers (suspect) |
| `ClientHello incomplete` | the hello did not arrive whole: closed, cut short or too slow |
| `no server name` | the hello names no server: a connection to an address (suspect) |
| `ECH on a spliced connection` | a hello that would be spliced carries ECH, so the name it was spliced on may not be the real one |
| `host does not match the server name` | a request inside a session named a host no rule names (suspect) |
| `host does not match the server name (named by a rule)` | the same for a host a rule names: usually a client reusing one connection for two names |
| `spliced since the session was terminated` | a request on a terminated session that a splice rule, loaded since its ClientHello, now decides; answered 421, which a client retries on a new connection, which is spliced ([POLICY.md](POLICY.md), "Loading and reloading") |
| `closed at a reload` | a request still relaying that the policy a reload loaded refuses, or a spliced connection, or one past a `101`, that it would relay otherwise; both ends closed, and the record line, `spliced` or `allowed` until then, keeps its status ([POLICY.md](POLICY.md), "Loading and reloading") |
| `not HTTP`, `not HTTP (named by a rule)` | a terminated session did not carry HTTP; the host needs a `splice` rule |
| `unreadable request` | a request head this relay does not read, such as a path whose encoded slash makes a dot segment ([POLICY.md](POLICY.md), "Encoded slashes") |
| `internal destination` | every address the name resolved to is in private space and none is one `internal_expected` pinned it to, so nothing was dialled ([DESIGN.md](DESIGN.md), "Private addresses") |
| `upstream unreachable`, `timed out` | the network, either end |
| `relay failed` | the network, either end, or an origin's answer this relay does not pass on, such as a header that frames the body only for a parser that trims it, answered 502; the line's text says which |
| `upstream certificate unverified` | the origin's certificate did not verify |
| `upstream wants a client certificate` | the host needs a `splice` rule |
| `credential broker unreachable` | the request is to a brokered host, keyed or not, and the broker did not answer; nothing was sent |
| `refused by filter` | the host's request filter exited 77; `filter_reason=` has its reason, and nothing was sent |
| `filter failed` | the filter exited with neither 0 nor 77, was killed by a signal, wrote past the cap, or could not be run; answered 502, and nothing was sent |
| `filter timed out` | the filter outran its 10 seconds and was killed; answered 504 |
| `filter unavailable` | no room to run the filter: the shared body budget, the eight filters, a start refused for want of a process or memory, or a kill not the inspector's, likely the OOM killer; answered 503 |
| `request not filterable` | a request to a filtered host with an `Upgrade`, an encoded body, or a body over the cap; answered 403, 415 or 413 |
| `connection ceiling reached`, `mint rationed`, `could not mint a leaf` | the inspector's own limits |
| `caller is not this workload` | a connection from another uid (suspect) |
| `caller closed before it was identified` | the caller left before its uid was read |
| `caller not found in the socket table` | five reads of the socket tables missed the caller's row, its connection still up, or the lookup failed (suspect) |
| `no socket table to identify the caller in` | the `--netns-pid` process has exited; every connection is refused until the inspector restarts |

**Suspect** marks what no client following its own configuration
produces: the journal line carries `suspect=yes`, the status file sums
them as `suspects`, and `moathut log` ends the line with `suspect`.
None needs a change to the policy. Each is worth a look.

### Notes

A note refuses nothing. Its reason begins with its kind, and the status
file counts each kind under `notes`:

- `ECH`: a hello carrying encrypted_client_hello. Most are a client's
  GREASE, which looks the same. A terminated connection hides nothing
  either way.
- `h2 only`: a client offered HTTP/2 and not HTTP/1.1, so it will likely
  fail. A gRPC client, most often; its host needs a splice rule.
- `h2 preface`: a connection opened with HTTP/2's preface. It was
  answered 400.
- `h2c withheld`: a request offered `Upgrade: h2c`. It went up without
  the offer, as HTTP/1.1, and worked as that.

One more note is journal only, uncounted: a redirect the rules will
block, naming the rule that blocks it. It is written for a 301, 302,
303, 307 or 308 when every method the status lets the client follow
with is blocked (a 303 is GET; a 307 or 308 keeps the method; a 301 or
302 may do either), and, for a `Location` whose path cannot be read,
when no request to its host could be allowed. It names both hosts,
which the refusal of the followed redirect cannot.

## The record

One JSON object per line, mode 0600. Every line has every field, null
where it was not measured:

| field | |
|---|---|
| `id`, `req` | the connection and the request's ordinal, as in the journal |
| `ts` | when it began, UTC, to the millisecond |
| `plane` | `tls` or `cleartext` |
| `mode` | `forward` (cleartext), `terminate` or `splice` |
| `host`, `method`, `path`, `query`, `http` | the request; the query apart from the path, since it can carry a secret |
| `decision` | `allowed`, `blocked` or `spliced` |
| `reason` | a refusal's reason, as above |
| `status` | after `allowed`, the origin's; after `blocked`, what the rule or the inspector answered, null where the client was told nothing |
| `rule` | the rule that decided it, by its name, or `default`; null where no rule was asked |
| `rule_split` | the rule that decided another reading of the path or the method, where another rule did ([POLICY.md](POLICY.md), "A path's readings" and "A method's readings") |
| `method_override` | the methods the request's override headers and `_method` named, uppercased, as a list; null where none did ([POLICY.md](POLICY.md), "A method's readings") |
| `upstream` | the address actually dialled, or `unix:PATH` for the broker |
| `credential` | the credential's name for a keyed request, never the key; null for a keyless one, which `upstream` still shows went to the broker |
| `duration_ms` | |
| `filter` | for a filtered host, what its filter decided: `passed`, `rewrote` or `refused`; null where no filter decided |
| `filter_ms` | the filter's time |

`blocked` is every refusal: a rule's block, and every failure after a
rule allowed the request, which keeps that rule. `rule` is null where
no rule was asked: a hello that was not TLS or named no server, an
unreadable request, a misdirected one, the connection ceiling. A
request a rule allowed and its filter refused is `blocked`, with that
rule and `filter` set to `refused`.

No headers and no bodies, ever. A spliced connection is one line, with
its host and its rule and no method, path or status, since nothing
inside it is read. A connection blocked at its ClientHello is one line
too, with the block's status where it was answered through a handshake,
and none where `"tls": "splice"` closed it.

`moathut log` shows a line as a person reads it, its rule last:

```
2026-09-30T01:02:03.456Z  allowed 200  GET     forge.local/ben/customs.git/info/refs  rule=* forge.local /ben/customs.git/*
2026-09-30T01:02:04.101Z  blocked 202  POST    http-intake.logs.us5.datadoghq.com/api/v2/logs  (blocked by rule)  rule=POST *.datadoghq.com /api/v2/logs
2026-09-30T01:02:04.388Z  spliced   -  splice  gs.apple.com  rule=* *.apple.com *
```

Past 512 MiB the inspector writes nothing more, counts the lines it
loses as `record_failures`, and warns once. Refusals stop at three
quarters of that, so a flood of them leaves room for the requests let
through. SIGHUP reopens the file at its next write, which is how a
rotation lands: `examples/logrotate/` for the user units, and a hut
rotates its own record at 32 MiB.

## The status file

JSON, replaced whole. [INTERFACE.md](INTERFACE.md) lists the keys a
program may rely on. Those most read by hand:

- `dispositions` and `drop_reasons`: what was decided, and why each
  refusal was made. `dispositions` counts connections `spliced` and
  `terminated`, and requests `allowed`; `blocked` is every refusal,
  of a connection or a request. `drop_reasons` has every reason, zero
  or not, and sums to `dispositions.blocked`.
- `suspects`: the refusals marked suspect.
- `per_host`: for the refusals an operator fixes by naming a host, which
  hosts. Bounded, with the totals exact in `per_host_totals`.
- `notes`, `alpn_offered`, and `ech.seen` and `ech.alarm`: `ech.alarm`
  counts ECH on a hello to a name no request could be allowed to.
- `record_failures`: lines the record lost. Not zero means the record
  is incomplete.
- `policy_digest` and `lists`: the policy this process enforces, which
  is not always what the file says: `lists.tls`, `lists.default`,
  `lists.rules`, normalised, with each block's status and each keyed
  allow's credential, and `lists.credentials`, the host each keys.
  `request_filters_digest` and `lists.request_filters` are the same for
  the request filters.
- `filtered.passed` and `filtered.rewrote`: requests a filter let
  through, unchanged and changed. Its refusals and failures are in
  `drop_reasons`.

## The responder

moat-resolve writes a line per query, with the name, quoted, the type
and what it was answered:

```
  "api.example" A -> synthesised: 1 record(s)
  "api.example" HTTPS -> nodata
```

Only A and AAAA are answered; every other type gets an empty answer.
Its status file counts what it answered. `unlisted` counts the queries
for names no rule names, a rule for `*` not counting, with the first
twenty in `unlisted_names`. Under a block `default`, a rising
`unlisted` is evidence that something is trying, never that anything
left: nothing is asked onward. Some are only lookups a tool made and
did not need. Under an allow `default` it counts the names reached on
`default` alone, the ones `moathut review` would write rules for.

`https` counts the HTTPS and SVCB queries. A client asks one to learn
whether a host offers HTTP/3 or ECH, and the empty answer tells it
neither is offered. Browsers ask before connecting, so a count here is
normal: it measures the clients that would use HTTP/3 if they could.

## The broker

moat-broker writes a line per request to stderr, the journal's:
`ok` for one sent with its key, `keyless` for one the inspector named
`Moat-Credential: none`, sent with none, and `deny` with a `reason=`
for a refusal. Each names the `sandbox` (the hut and the host), the
method and the path without its query, and never a header or the key.

```
  ok sandbox=agent/api.github.com method=GET path=/repos/x status=200 bytes=812 ms=140
  keyless sandbox=agent/api.github.com method=GET path=/user status=200 bytes=97 ms=88
  deny reason=no-credential-named sandbox=agent/api.github.com
```

A `deny` with `no-credential-named`, `credential-named-twice` or
`credential-not-the-hosts` is the inspector and the broker
disagreeing, and nothing was sent upstream.

## What is not seen

- **HTTP/3.** QUIC is dropped in the kernel, before any program sees it.
  The nft chain's `quic` counter counts the UDP 443 packets it drops
  ([DESIGN.md](DESIGN.md), "The rules"). A client that falls back to TCP is
  then served and logged as usual.
- **Inside a spliced connection.** Only its name, and whether its hello
  carried ECH.
- **After an upgrade.** A WebSocket's frames are relayed unread.

## What to look for

```
journalctl --user -u moat-inspect | grep suspect=yes
journalctl --user -u moat-inspect | grep ' note '
journalctl --user -u moat-inspect | grep 'id=5c0e81a2f4d3'
jq -c 'select(.decision == "blocked")' requests.log
jq -r 'select(.decision == "blocked") | .rule // "-"' requests.log | sort | uniq -c
jq -c 'select(.rule == "default")' requests.log
jq '{suspects, notes, drop_reasons}' status.json
jq '.lists | {default, rules}' status.json
jq '{unlisted, https, unlisted_names}' resolve-status.json
```

For a hut, `moathut log NAME` follows its record,
`moathut log NAME --refused` sums what its policy still blocks, and
`moathut review NAME` opens the record as a draft of rules
([MOATHUT.md](MOATHUT.md)).
