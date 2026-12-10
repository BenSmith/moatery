# The policy document

A policy says what a workload may send out. The workload's outbound HTTP
and HTTPS are redirected to the inspector, which decides each request by
the policy's rules: each rule names a method, a host and a path, and
says what happens to the requests it matches. A request no rule matches
takes the document's `default`, which the document states. An allow
rule may also name a credential the workload is not given: the requests
it decides go to the broker, which attaches the real one, so the
workload never holds it.

A policy names hosts, not addresses, and is checked against the name the
workload asked for: the TLS server name, or the `Host` header in
cleartext. It is one JSON object in a file, written by whoever runs the
workload and handed to `moat-inspect --policy PATH`.
`moat-resolve` reads the same file, to count the names the workload
looks up that no rule names.

```json
{
  "tls": "inspect",
  "default": {"action": "block", "status": 403},
  "rules": [
    {"method": "*", "host": "pypi.org", "path": "*",
     "action": "allow"},
    {"method": "*", "host": "files.pythonhosted.org", "path": "*",
     "action": "allow"},
    {"method": "*", "host": "forge.local",
     "path": "/ben/customs.git/*", "action": "allow"},
    {"method": "POST", "host": "forge.local",
     "path": "/ben/customs.git/git-receive-pack", "action": "block"},
    {"method": "POST", "host": "api.anthropic.com",
     "path": "/v1/messages", "action": "allow",
     "credential": "anthropic"},
    {"method": "POST", "host": "*.datadoghq.com",
     "path": "/api/v2/logs", "action": "block", "status": 202},
    {"method": "*", "host": "*.apple.com", "path": "*",
     "action": "splice"}
  ],
  "internal_expected": ["forge.local"]
}
```

This one lets the workload:

- make any request to PyPI's two hosts;
- fetch the repository under `/ben/customs.git` from `forge.local`, a
  host on a private address, and nothing else there, and never push to
  it;
- make only a POST to `/v1/messages` on `api.anthropic.com`, which goes
  through the broker, which attaches the credential with the id
  `anthropic`;
- send its logs to Datadog and be told they arrived, `202 Accepted`,
  while nothing leaves;
- reach any name under `apple.com`, whose TLS is passed through
  undecrypted, so its traffic is checked by name only.

Every other request is refused, 403.

## Keys

| key | type | meaning |
|---|---|---|
| `tls` | `"inspect"` or `"splice"` | the mode for every TLS connection. Default `"inspect"`, which needs the workload to trust the inspector's CA before it first runs ([DESIGN.md](DESIGN.md), "The parts"). Anything else fails the start. |
| `default` | a table | what happens to a request no rule matches: `{"action": "allow"}` or `{"action": "block"}`, with a block's `status`. Required, so the document says plainly whether the workload is open. |
| `rules` | list of rules | what happens to each kind of request. Absent is none. |
| `internal_expected` | list of names | hosts the operator has deliberately given a private address: the only names dialled in private space, each at the addresses it resolves to when the policy is loaded. A pattern fails the start. |

## Rules

```
{"method": "METHOD", "host": "HOST", "path": "PATH",
 "action": "ACTION", "status": STATUS, "credential": "ID"}
```

A rule states all four of `method`, `host`, `path` and `action`,
`status` with a `block` alone, and `credential` with an `allow` alone
("Brokered hosts"). A rule's method, host and path are its
name, and the record, the journal and `moathut` show it by them:
`POST forge.local /ben/customs.git/git-receive-pack`. `default` is shown
as `default`.

| action | the workload is answered | sent upstream |
|---|---|---|
| `allow` | by the origin | yes |
| `block` | `status`, 403 if not given, its phrase the body | no |
| `splice` | by the origin, unread | yes, never decrypted |

A block is answered as an origin would answer, with the status phrase
as the body; a 204 or 205 has none. `block` with `"status": 202` is how
telemetry is stopped: the client is told its data arrived, so it does
not retry or queue it, and nothing leaves. A 403 is for what should
fail loudly. A `status` is a 2xx, 4xx or 5xx: a 1xx is not a final
answer, and a 3xx with no `Location` sends the client nowhere.

### Patterns

Each of the three is a value or a pattern, and the patterns are shapes
that nest, so the patterns matching one request always rank in a line:

- **host**: a name; `*.` and a name, matching every name under it at
  any depth (`*.github.com` matches `api.github.com` and
  `a.b.github.com`, not `github.com`); or `*` alone, matching any host.
  A host is lowercased and loses one trailing dot. Any other wildcard
  is refused: `?`, `[`, or a `*` inside a label or in any label but the
  first, so `exp.*.example.com` is written as the names it means. An
  IPv4 address is a name written as four decimal numbers. Any other
  spelling the resolver reads as an address (`127.1`, `2130706433`,
  `0x7f.0.0.1`, `0177.0.0.1`) is refused, in a rule and in a request,
  since a rule for one spelling would leave the address open by the
  others. No rule names an IPv6 address, and a request whose `Host`
  is one (`[2001:db8::1]`) is refused: only a wildcard would decide
  it, and `[::ffff:10.0.0.1]` is the IPv4 address a block names.
- **path**: exact, or a prefix ending `/*`, which matches the prefix's
  directory and everything under it (`/ben/customs.git/*` matches
  `/ben/customs.git` and `/ben/customs.git/info/refs`, not
  `/ben/customs.gitx`); or `*` alone, matching any path. `/*` is
  refused, since `*` says it. The query is never matched. A `*` inside
  a path is refused: `/repos/*/pulls` is written as a prefix rule,
  `/repos/*`, with blocks under it.
- **method**: a method, uppercased, or `*`.

A request's path is matched after percent-decoding of unreserved
characters, dot-segment resolution and collapsing of duplicate slashes,
and a rule's path must already be in that form: `/a/./b`, `/a//b` and
`/%7Euser` are refused, each with the form to write (`/a/b`, `/~user`).
A rule's path is written with any other printable character decoded
too ("Encoded characters"), but for `/`, `%`, `?`, `#` and a space:
`/v1/m%3Agenerate` is refused, with `/v1/m:generate`, and `%2A`, a `*`
decoded, is refused like a `*` inside a path.
A path that is not ASCII is refused too, with its percent-encoded form
(`/caf%C3%A9` for `/café`), which is what a request sends.

## Which rule decides

The most specific rule that matches decides, compared in order:

1. host: a name beats a pattern, a longer `*.` pattern beats a shorter,
   and `*` is last;
2. path: exact beats a prefix, a longer prefix beats a shorter, and `*`
   is last;
3. method: a named method beats `*`.

The host patterns matching one request are all suffixes of its name,
and the path patterns all ancestors of its path, so two different rules
that match one request never rank level. Two rules with the same
method, host and path are refused, and so are some that differ only in
spelling ("Other spellings of a path"). The order of the file never
matters.

Host comes first. Beside a rule allowing every request to
`api.github.com`, a rule blocking `/x` on `*.github.com` never reaches
`api.github.com`, whose name beats the pattern. A request that the
name's own rules do not match falls to the pattern, so `* api.github.com
/repos/* allow` beside `* *.github.com * block` blocks `/user` on
`api.github.com`. `moathut explain` shows which rule decides and what
it outranks.

A request no rule matches takes `default`. A name is on a list, for
the responder's `unlisted`, when a rule whose host is not `*` matches
it: `*` names no one, and neither does `default`. Under an allow
`default`, then, `unlisted` holds the names reached on `default` alone.
The ECH alarm is for a name no request could be allowed to.

### At the ClientHello

A TLS connection is decided by its name before any request is read,
where one rule decides every request to it: the rule with the most
specific host among those matching the name, when it is the only rule
with that host and its method and path are `*`, or `default` where no
rule matches.

- A `splice` is spliced (see below).
- A `block` is answered through a handshake of the inspector's own,
  with the block's status, so the client sees a refusal rather than a
  network error. The reason is in the record, not the response.
- Anything else is terminated, and its requests decided one by one. The
  origin is dialled before the client's handshake only where some
  request to the name could be allowed, and the name is not brokered:
  `* *.datadoghq.com /api/v2/logs block 202` and a `default` block
  terminate an intake host and answer its POST 202, and its origin is
  never dialled.

## Brokered hosts

An allow rule's `credential` names the credential the requests it
decides are sent with:

```json
{
  "default": {"action": "block"},
  "rules": [
    {"method": "*", "host": "api.github.com", "path": "*",
     "action": "allow"},
    {"method": "GET", "host": "api.github.com", "path": "/repos/*",
     "action": "allow", "credential": "gh"},
    {"method": "POST", "host": "api.github.com", "path": "/graphql",
     "action": "allow", "credential": "gh"}
  ]
}
```

A host is brokered when a rule names it with a credential, and every
allowed request to a brokered host goes to the broker named by
`moat-inspect --broker`. The broker attaches the key only to a request
whose deciding rule carries the credential: here a GET under `/repos`
and a POST to `/graphql`. Every other request to `api.github.com`,
which the first rule allows, goes through the broker keyless. The
broker strips the workload's own auth headers from both, its
placeholder among them, so a keyless request reaches the origin with no
credential at all rather than with a fake one, which many APIs answer
401 even where none is needed. A pattern or `default` that allows a
request to a brokered host sends it keyless too.

The inspector tells the broker which with one header,
`Moat-Credential`: the credential's id on a keyed request, `none` on a
keyless one ([INTERFACE.md](INTERFACE.md)). It removes any the
workload sent first. The broker refuses, 403, a request that names
none, or an id that is not its host's. The broker selects the key by
the request's `Host`, from its own `--host HOST=ID` flags, so the two
must agree. An inspector started without `--broker` refuses every
request to a brokered host with a 502.

A credential says how an allowed request is sent, not whether: a
blocked request never reaches the broker. Readings of a path decided
by rules that differ in credential are blocked ("A path's readings"),
so no spelling of a path is keyed where another is not.

The document is refused, naming the rule, for a `credential`:

- on a `block` or a `splice`, or on `default`;
- on a rule whose host is a `*.` pattern or `*`: a key goes only to a
  name someone wrote;
- that differs from another rule's for the same host, since the broker
  holds one per host;
- that is not a credential's id, or is `none`; an id is sent as
  `Moat-Credential`'s value, so it is an HTTP token, letters, digits
  and `` !#$%&'*+-.^_`|~ ``.

A brokered host must be terminated and read, so there is no credential
under `"tls": "splice"`, where every rule is a splice or a block, nor at
or inside a splice's host, where an allow is refused.

A brokered request needs a `Content-Length`. The broker reads the body
whole before it forwards it, and refuses a chunked one with `411 Length
Required`. The inspector passes that answer to the workload as if the
provider had sent it, and the record shows the request as allowed with
status 411. A client that streams its upload (`Transfer-Encoding:
chunked`) fails against a brokered host. Provider SDKs send JSON bodies
with a length and are not affected.

Key a brokered host's rules by path. A keyed rule of every path lets
the workload call any endpoint on the host with the real credential
attached, including any that echoes a request's headers back in its
response, which hands the workload the key. It is allowed, as a choice
written on the rule; a rule of every path without the credential is
the way to open the rest of the host.

## `splice`

A spliced connection is never decrypted: the inspector reads the SNI,
checks it, and replays the client's own bytes to the origin. The name is
checked once per connection, and again at a reload ("Loading and
reloading"), and nothing inside it is seen. It is for a
client that cannot be given the CA. A `splice` rule's method and path
are `*`, and its host is never `*`, which is `"tls": "splice"`.

Since only the name is seen, no other rule may have a host at or inside
a splice's host, except a `block` whose method and path are `*`, which
is decided at the ClientHello too. Beside `* *.apple.com * splice`, a
rule for `api.apple.com`, `*.cdn.apple.com` or `*.apple.com` is refused,
and `* tracking.apple.com * block` is not: that one name is refused, and
every other under `apple.com` spliced. A broader rule, for `*.com` or
`*`, never reaches a spliced host, whose requests are never read.

Nothing inside means the `Host` header too. A spliced name on a shared
front, such as a CDN that routes by `Host`, reaches every other site behind
that front: the workload names the allowed host in its handshake and another
in its request. The name is matched lowercased and without a trailing
dot, and the origin gets the workload's spelling, so a front that reads
`Allowed.Example.` as another name than `allowed.example` serves what it
chooses; the request's `Host` already lets the workload ask it anything.
Splice only names whose servers answer for themselves, and never a
pattern over a provider's shared domain, which admits every customer on
it.

A hello carrying encrypted_client_hello (ECH) is refused on a connection
that would be spliced, with the reason `ECH on a spliced connection`.
ECH encrypts a second name inside the hello, and a front that supports it
serves that one, whatever the outer name the inspector checked. A
client's GREASE ECH is built to look the same, so both are refused. A
Chromium-based client sends it by default and fails against a spliced
host until it is turned off (`--disable-features=EncryptedClientHello`)
or the host is terminated. Clients on OpenSSL (Python, Node, curl) and
Go send none unless configured to. A terminated connection takes ECH:
the inspector completes that handshake itself.

### `"tls": "splice"`

Every connection is spliced, and there is no CA to answer one with. A
rule is a `splice` or a `block`, with method and path `*` and no
`status`; `default` is `{"action": "block"}`; and a block closes the
connection after its hello, unanswered. A block inside a splice's host
is how one name under it is refused. An `allow` is refused, saying to
write `splice`, so a rule says what the record will show. A
`credential` and request filters are refused: nothing is decrypted.

```json
{
  "tls": "splice",
  "default": {"action": "block"},
  "rules": [
    {"method": "*", "host": "*.example.com", "path": "*",
     "action": "splice"},
    {"method": "*", "host": "ads.example.com", "path": "*",
     "action": "block"}
  ]
}
```

## HTTP/2

Every terminated host is offered HTTP/1.1 alone, on both legs, whatever
the client or the origin would prefer, so every request is read and the
rules above apply to each one. A client that offers h2 beside HTTP/1.1
takes HTTP/1.1 without a sign.

A client that speaks only h2, a gRPC client say, is left with no protocol
and fails. Its host needs a splice rule, where its h2 runs end to end and
the host is checked by name alone, with everything `splice` says above.
Many gRPC libraries also have a REST transport, which is read like any
other request and keeps the host's rules.

HTTP/2 without TLS is not relayed either: an
`Upgrade: h2c` offer is withheld from the origin, and a connection that
opens with the HTTP/2 preface is answered 400.

## A path's readings

A rule matches a path in its normalised form, but an origin may serve
one resource under more than one path. So `decide` asks about each
reading an origin might take, and where two are decided differently, by
action, by status or by credential, the request is blocked, 403, with
the reason `readings decided differently`. A method has readings too
("A method's readings"), and each is asked with each of the path's.
The record names the rule that decided the request as written (`rule`)
and one that decided another reading otherwise (`rule_split`). Where
every reading falls to one rule, or to rules that decide alike, that
decision stands. `moathut explain` shows each reading that matters, and
the rules matching it.

### Encoded slashes

An encoded slash (`%2F`) goes to the origin as it came, and origins
split on whether it separates two segments or sits inside one. So a
path holding one has two readings, as sent and with each `%2F` read as
`/`.

`/v2/a%2Fb` is decided by `/v2/*` both ways. `/@types%2Fnode` beside
`* registry.example /@types/* allow` alone is blocked: the reading as
sent is not under `/@types/`, and falls to `default`. A rule of every
path for the host decides both, so npm, which asks for every scoped
package this way, is best given one on its registry's host. A rule may
hold `%2F` itself, which `moathut allow`, `block` and `rules` write
with the rule for its other reading beside it, saying the same.

A path whose `%2F`, read as `/`, makes a dot or empty segment
(`/v2/..%2Fadmin`, `/a%2F%2Fb`) is refused on every terminated host
before any rule is asked, with the reason `unreadable request`, and
the record has no host for it. An origin that splits on the slash
resolves that segment again, to a path neither reading names. So a
prefix rule's stem does not end `%2F`, under which every path is
refused so: `/a%2F/*` is written `/a%2F`.

### Encoded characters

An escape of any other printable character goes to the origin as it
came too, and most origins decode it before they route: `/a%3Ab` is
`/a:b` to them, and `%40types` is `@types`. So each reading has a
decoded one, every escape decoded but those of `/`, `%`, `?`, `#` and
a space, and a rule is written decoded. Beside `* h /v1/* allow`, the
block `POST h /v1/models/m:generate block` decides
`/v1/models/m%3Agenerate` decoded, while the allow decides it as sent,
so it is blocked as readings decided differently. Where no rule tells
the escape from its character, as under `* h * allow` alone, nothing
changes.

### Other spellings of a path

A path is case-sensitive unless its origin says otherwise, and many
do: some ignore a trailing slash (Express by default, Rails), cut
`;params` from a segment (Tomcat, Spring), or ignore case (Express by
default, IIS, GitHub's owner and repository names). So each reading has
a loose one too: lowercased, each segment's `;params` cut (at `;` or
`%3B`), and a trailing slash dropped. It is matched against each rule's
path loosened the same way, ranked as above. A path with an encoded
slash and another escape has up to eight readings: as sent and split,
each decoded, and those four loosened. Every one is compared with the
first, the path as sent.

That is what keeps a block under a broader allow from being stepped
around. Beside `* forge.local /ben/customs.git/* allow`, the block
`POST forge.local /ben/customs.git/git-receive-pack block` decides
`.../git-receive-pack/`, `.../git-receive-pack;x` and
`.../Git-Receive-Pack` loosely, while the allow decides them as
written, so they are blocked as readings decided differently. A path
whose spellings no rule tells apart is decided alike in every reading:
`GET /ben/customs.git/Info/Refs/` is allowed by the prefix both ways.

A rule for one spelling decides it: beside `* api.github.com
/repos/ben/* allow`, `/repos/Ben/x` is blocked until a rule for
`/repos/Ben/x` (or `/repos/Ben/*`) allows it, which `moathut review`
writes from the record. Two rules for one host whose paths differ but
loosen alike (`/x` and `/X`, `/x` and `/x/`) are refused when they
decide differently and their methods overlap (one method, or `*` beside
any), since neither would say what happens to a request to either.

## A method's readings

An origin may run another handler than the method names. Many route
HEAD to the GET handler and run it, side effects included, and many
take the method to run from the request itself. So a request's method
readings are:

1. the method as sent;
2. each value, uppercased, of every `X-HTTP-Method-Override`,
   `X-HTTP-Method` and `X-Method-Override` header (each comma-separated
   element), and of every `_method` in the query, percent-decoded. A
   header's name is read with `_` as `-`, as a CGI-style server does,
   and the query is split on `;` as well as `&`, its keys read as PHP
   reads them: leading spaces dropped, and a space, `.` or `[` read as
   `_`, so `.method` and `[method` are `_method`;
3. GET, for any reading that is HEAD, unless a HEAD rule decides it
   (below).

A value that is not an HTTP token, or more than four methods named, is
refused, 400, with the reason `unreadable request`. Each method reading
is asked with each of the path's readings, and two decided differently
block the request, as for a path. Readings that agree change nothing:
HEAD where GET is allowed is served, and so is an override naming a
method allowed too. Beside `DELETE h /repo/* block` and
`* h /repo/* allow`, a POST to `/repo/x` carrying `X-HTTP-Method-Override: DELETE`,
or sent as `/repo/x?_method=delete`, is blocked as readings decided
differently; one naming PUT is allowed. The record lists the override
values (`method_override`).

A HEAD rule decides HEAD alone where it ranks level with or above the
rule deciding the GET reading by host, then path, in the order of
"Which rule decides". An exception for HEAD on the GET rule's host is
written as narrowly as its path; one for a name beneath a pattern
outranks the pattern's rules, as any rule for the name does:

```
GET  h    /admin/*  block
HEAD h    /admin/*  allow    HEAD h/admin/x: allowed by its own rule

GET  h    /admin/*  block
HEAD h    *         allow    HEAD h/admin/x: blocked, readings split

GET  *.h  /admin/*  block
HEAD a.h  *         allow    HEAD a.h/admin/x: allowed by its own rule
```

A rule of `*` methods, or `default`, is not a HEAD rule. An override has
no such exception: no rule names a POST carrying a DELETE override.

The list of headers is closed, and `_method` in a form body (Rails' and
Laravel's HTML forms) is not read, since the inspector does not read
bodies. A request filter ("Request filters") can refuse one for a host
whose origin honours it.

## Upgrades

A request with `Upgrade` (a WebSocket, say) is decided like any other,
by its method and path. Once the origin answers `101 Switching
Protocols`, what flows on the connection is relayed without being read,
so the rule that allowed the upgrade request decides it and nothing
after, until a reload whose document would not allow it ("Loading and
reloading"). An upgrade to `h2c` is never forwarded.

## Port 80

Cleartext requests on port 80 are decided by the same rules, by the
`Host` header, one by one. There is nothing to decrypt: a request a
`splice` rule decides is allowed, and read like any other. A brokered
host is brokered on port 80 too, and the broker reaches the origin over
TLS either way.

## `internal_expected`

The inspector dials no name at a loopback, private or link-local
address, or another in `INTERNAL_NETWORKS`
([DESIGN.md](DESIGN.md), "Private addresses"), unless
`internal_expected` names it. Each entry is a name, never a pattern,
and is pinned when the inspector loads the policy, at start and at
every reload: it is dialled in private space only at the addresses it
resolved to then, which the log and the status file's
`lists.internal_addresses` show. A name that moves later is refused
there until a reload; one that resolved to no internal address at load
is pinned to none, with a `WARNING:` line. Its public addresses, like
any name's, are dialled as they resolve.

A dial refused for its address is reported as `internal destination`,
and nothing is sent. A dial that fails otherwise, listed name or not,
is `upstream unreachable`.

## Every host

A policy can allow every host and keep the inspector: TLS terminated,
each request recorded, a provider's key held by the broker. Its
`default` is an allow:

```json
{
  "default": {"action": "allow"},
  "rules": [
    {"method": "POST", "host": "api.anthropic.com",
     "path": "/v1/messages", "action": "allow",
     "credential": "anthropic"}
  ]
}
```

A request to any host, with any method and path, is let through and
recorded. The key is attached to a POST to `/v1/messages`, the one
request the keyed rule decides, and every other request to
`api.anthropic.com`, which `default` allows, goes through the broker
keyless. Without the rule, `{"default": {"action": "allow"}}` allows
everything and brokers nothing.

An open `default` is also how rules are tried. There is no mode in
which rules are recorded but not applied: a workload whose rules are
not yet trusted runs open, the record holds everything it sent, and
`moathut review` ([MOATHUT.md](MOATHUT.md)) shows what tighter rules
would have done to it before they apply.

In a hut this sits between a policy that blocks by default and
`--network-policy none` ([MOATHUT.md](MOATHUT.md), "A hut with no
network policy"), which reaches every port but has no inspector, record
or broker.

An open `default` opens only what the rules send to the inspector, so
it is not an open network:

- **Only HTTP and HTTPS leave**, on TCP 80 and 443. Every other port,
  UDP 443 (HTTP/3) included, meets the drop ([DESIGN.md](DESIGN.md),
  "The rules"). git over ssh, a database's own protocol and anything else
  that is not HTTP still fail.
- **Names still resolve to the responder's one address**
  ([DESIGN.md](DESIGN.md), "DNS: answered, never forwarded"). A client
  that needs a host's real address, or a record other than A and AAAA,
  gets none.
- **Every TLS connection is terminated**, so every client must trust the
  inspector's CA. One that pins a certificate or carries its own trust
  store fails, and so does one that speaks only h2 ([HTTP/2](#http2)).
  Give those hosts splice rules, one by one, never a pattern over a
  shared domain ([`splice`](#splice)).
- **A TLS connection must name its host.** A hello with no server name,
  which is what a client sends when it dials an address, is refused with
  the reason `no server name`. On port 80 an IPv4 address in `Host` is
  a name `default` decides, and the inspector dials it. One spelt other
  than as four decimal numbers is refused, as is an IPv6 address
  ("Patterns").
- **Private destinations are refused.** The inspector dials an allowed
  name in private space only where `internal_expected` pinned it, so an
  open `default` does not reach the host's loopback or the local
  network, by name or by address ([DESIGN.md](DESIGN.md), "Private
  addresses"). A block rule's host is a name: one for an address blocks
  the address written, never a name that resolves to it.

Allowing every host, the inspector refuses no public destination: whatever the
workload holds can leave over HTTPS. What an open `default` keeps is the
record of where it went and the broker: the real key is attached
outside the workload, and the workload never holds it.

## Loading and reloading

The inspector reads the document at start, and again on SIGUSR1
(`ExecReload=kill -USR1 $MAINPID`, and `systemctl reload`). A reload
applies from each connection's next decision: the next request on a
connection is decided against the new document, and a request still
relaying finishes unless the new document refuses it (below). `tls` is
the one key a reload cannot change, since the minter was built for it;
that needs a restart. The running policy is the last document loaded,
and the status file carries the SHA-256 of its text (`policy_digest`),
so the two can be compared.

A connection already terminated is never spliced. A request on one that
a splice rule, loaded since its ClientHello, now decides is not read
on: it is answered `421 Misdirected Request` and the connection closed,
with the reason `spliced since the session was terminated`, and a
client that retries it on a new connection is spliced.

What relays past its decision is asked again at a reload, as the new
document would decide it: a request whose body or answer is still
relaying, by its method, host and path; a spliced connection, whose
bytes are never read, by its name's rule at the ClientHello; and one
past a `101 Switching Protocols` ("Upgrades"), by its upgrade request.
A request is closed where the new document refuses it, or would filter
a body that went up unfiltered; any other change reaches its
connection's next request. A splice or an upgrade has no next request,
so it is closed too where the new document would relay it otherwise: a
name no longer spliced, or an upgrade to another place, keyed
otherwise, or filtered. Each is closed at both ends, with the reason
`closed at a reload`, and a client that dials again is decided by the
new document. Beside a splice rule for `*.apple.com`, a reload adding
`* tracking.apple.com * block` closes the connections already spliced
to `tracking.apple.com`, and no other; one adding `GET h /dl/* block`
cuts a download from `/dl/` already under way, and an upload to it.

A document that cannot be read or parsed fails the start, and fails a
reload, which logs why and keeps the document loaded. There is no
fallback to an empty policy.

### Refused

The document is refused whole, naming the key or the rule, for:

- a key the document, `default` or a rule does not take;
- a missing `default`, or one that is a `splice`; a key of the wrong
  type (`rules` not a list, a name that is empty or not a string);
- a rule missing any of its four; a method that is neither `*` nor an
  HTTP token; a host or a path that is not one of the shapes under
  "Patterns", or a path not in the form a request is matched in;
- an action other than `allow`, `block` and `splice`; a `status` on an
  allow or a splice; a `status` that is not an integer, or not a 2xx,
  4xx or 5xx;
- two rules with the same method, host and path once normalised, or
  for one host with paths that differ only in spelling, overlapping
  methods and different decisions ("Other spellings of a path");
- a splice whose method or path is not `*`; under `"inspect"`, a splice
  of host `*`; a rule at or inside a splice's host, other than a block
  of every method and path;
- under `"tls": "splice"`: an allow, a method or path other than `*`, a
  `status`, and a `default` other than `{"action": "block"}`;
- a `credential` that "Brokered hosts" refuses.

## Request filters

A second document, `moat-inspect --request-filters PATH`, names hosts
whose request bodies pass through a program before they leave. The
program, the filter, reads the body and either writes the body to send
or refuses the request. The policy still says what the workload can
reach; this document opens nothing, and a request to a host it names is
allowed, or not, by the rules alone. A filter runs on a request a rule
allows, and a blocked request is never filtered. Without the flag
nothing is filtered.

```json
{"filters": [
  {"host": "api.example.com", "run": "/usr/local/libexec/example-filter"}
]}
```

`filters` is the only key, and an entry has exactly `host` and `run`.

- `host` is an `fnmatch` pattern (`*`, `?`, `[...]`), matched against
  the request's host, lowercased and without a trailing dot: the name
  the rules decided it on. `*` matches dots too. It follows a request
  however a rule allowed it, by its name, a pattern or `default`, and
  brokered or not, so a brokered host's broker receives the filtered
  body. A spliced host is never decrypted, so a splice rule's host
  carves its names out of `host`: `*` beside `* *.apple.com * splice`
  filters every host but those.
- `run` is the filter: an absolute path to a regular file the inspector
  can execute and that is not group- or world-writable, checked through
  any link. It is exec'd directly, with no arguments and no shell.

Two entries whose patterns can match one name must have the same `run`,
so the order of entries never matters.

### Loading

The inspector reads the document at start, after the policy, and a
document that is missing or refused fails the start. SIGUSR1 reloads
the two as a pair: both are swapped, or neither is, and the `WARNING:`
line names the document that was refused. So a policy whose splice
rule would cover a filter's whole pattern is refused at a reload, and
the old policy and filters stay; one that covers part of it is
enforced, and that part goes unfiltered. The line that names the
document loaded ends with `spliced=`, the splice rules' hosts that
leave some of a filter's hosts unfiltered, when there are any. The
status file carries the SHA-256 of the document's text as
`request_filters_digest`, and its entries under
`lists.request_filters`, each with those hosts as `spliced`.

Refused, naming what:

- a key other than those above, at either level;
- a `host` or `run` that is empty or not a string, or `filters` that is
  not a list;
- two overlapping entries with different `run`;
- any entry under `"tls": "splice"`, and an entry a splice rule's host
  covers, every host it names spliced: a spliced connection is never
  read, so the filter could never run;
- a `run` that is relative, missing, not a regular file, not
  executable, or group- or world-writable.

### The contract

What a filter is given, and what it answers:

- **stdin** is the body. A chunked body is decoded first, and its
  trailers dropped.
- **stdout** is the body to send. The inspector sends it with a
  `Content-Length` of its own and no `Transfer-Encoding`, so an empty
  output sends an empty body.
- **The environment** is exactly these eight names, and no header
  beyond the content type is ever given:

  | name | |
  |---|---|
  | `MOAT_ID` | the connection's id, as in the journal and the record |
  | `MOAT_REQ` | the request's ordinal on the connection |
  | `MOAT_HOST` | the request's host |
  | `MOAT_METHOD` | its method |
  | `MOAT_PATH` | its path, without the query |
  | `MOAT_CONTENT_TYPE` | its `Content-Type` |
  | `MOAT_LENGTH` | the body's length in bytes, as given on stdin |
  | `PATH` | `/usr/bin:/bin` |

- **The process** has `/` as its working directory, descriptors 0, 1
  and 2 and no other, a session of its own, and no signal ignored.
- **Exit 0** sends stdout. The record shows `passed`, or `rewrote` if
  the output differs from the body.
- **Exit 77** refuses the request. The first line of stderr is the
  reason if it is a token (`[a-z0-9._-]{1,64}`), and `unnamed`
  otherwise.
- **Any other exit**, or a signal, is a failure. A refusal is not 1,
  because an uncaught Python exception and the wrapper's own failure
  both exit 1.

Stderr is never logged: past the reason, it is read and thrown away.

A request with no body, or with `Content-Length: 0`, is sent unfiltered.
The filter runs once per request with a body, and is given 10 seconds.
A body is held whole while it runs, up to 64 MiB, and every body being
filtered, with the filter's output, shares 256 MiB. At most eight
filters run at once; a request waits for one to finish, within its 10
seconds.

### What a filtered host gets

Before anything is read:

- a request offering `Upgrade` is refused, 403: what follows a `101`
  would go unread;
- a body with a `Content-Encoding` other than `identity` is refused,
  415, since a filter of its bytes would pass it unchanged;
- a declared length over 64 MiB is refused, 413.

Then the body is read, `100 Continue` sent first if the client asked
for it, and the filter is run. Nothing is dialled until it has
finished: the origin or the broker hears of a request only once the
filter has said to send it.

| what happened | the client gets | the reason |
|---|---|---|
| exit 0 | the origin's answer | — |
| exit 77 | 403 | `refused by filter` |
| the 10 seconds passed; the filter and its session are killed | 504 | `filter timed out` |
| killed by SIGKILL the inspector did not send (likely the OOM killer), or exit 137 through a wrapper | 503 | `filter unavailable` |
| the start failed for want of a process or memory, or `run` was open for writing (`EAGAIN`, `ENOMEM`, `ETXTBSY`) | 503 | `filter unavailable` |
| the shared 256 MiB, or the eight filters, are taken | 503 | `filter unavailable` |
| `run` is missing, not executable, or not a program (`ENOENT`, `EACCES`, `ENOEXEC`), with a `WARNING:` line | 502 | `filter failed` |
| any other exit, or another signal (exit 128 and over through a wrapper) | 502 | `filter failed` |
| output over 64 MiB | 502 | `filter failed` |
| an upgrade, an encoded body, or a declared length over 64 MiB | 403, 415, 413 | `request not filterable` |

A refusal or a failure comes after the body has been read, so the
connection is kept for the client's next request. A chunked body that
turns out to be over 64 MiB is refused 413 with the connection closed,
since the rest of it is unread.

### What is not covered

- **A spliced connection.** Nothing in it is read, which is why a
  filter over a spliced host is refused.
- **After a `101`.** A filtered host takes no upgrade.
- **A name no pattern matches.** A filter covers its patterns' hosts
  only, so an open `default`, or a rule for host `*`, allows hosts no
  filter reads.
- **Everything but the body.** The filter sees the eight names above;
  the headers and the query go up as they came. The response is not
  filtered.

### Trusting a filter

The filter decides what leaves, and is trusted to: the inspector checks
how it exited, not what it wrote. It also parses bytes the workload
chose, outside the workload's namespaces and as the inspector's user.
Run bare, a bug in it is a way out of the workload, with the user's
home, network and session bus to hand. A filter inherits the
inspector's unit, so where that unit has `MemoryDenyWriteExecute=`, a
runtime that compiles code as it runs fails there.

### The wrapper

[examples/request-filter/](../examples/request-filter/) holds a
wrapper, `sandboxed`, that `run` names in the filter's place. It runs
the filter named on its `FILTER=` line under `bwrap` with:

- `--unshare-all`, so no network, and namespaces of its own;
- `--unshare-user` and `--disable-userns`, so it makes no user
  namespace of its own;
- `--die-with-parent`, so a filter killed at its deadline takes the
  sandbox with it;
- `--new-session`, so it can push nothing into a terminal;
- `--cap-drop ALL`;
- a filesystem of `/usr` read-only, the filter itself, `/proc`, `/dev`
  and an empty `/tmp`: no home, no runtime directory, no session bus
  and no credentials.

The inspector checks `run`, so it checks the wrapper, not the file the
wrapper names: that file must be just as far from the workload's reach.
The wrapper makes namespaces and mounts, which the inspector's unit has
to allow ([DESIGN.md](DESIGN.md), "Request filters"). Where it is
refused them, bwrap exits 1 and every filtered request fails, 502.
