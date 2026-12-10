# The interface

What moatery keeps stable for a program built on it: one that runs
`moat-broker`, `moat-inspect`, `moat-mint-ca` and
`moat-resolve`, imports the names below (to write a policy the
inspector will accept, say, or to lay out a CA where the inspector
looks for it) and reads the inspector's and the responder's status
files into its own metrics, or reads moathut's JSON.
`tests/test_interface.py`, `tests/test_inspect_explain.py` and
`tests/test_hut.py` hold the lists to the code.

## Imported names

moatery is a package, `moatery`, installed where Python finds it; the
programs are in `/usr/libexec/moatery/`. These are the names a program
may import:

```
moatery.broker_profiles   BROKER_DEFAULT_AUTH_FORMAT
                          BROKER_DEFAULT_AUTH_HEADER
moatery.egress_ca         CA_DIR_NAME DENIAL_DIR_NAME LEAF_DIR_NAME
                          ca_cert_path ca_dir ca_key_path
                          ca_openssl_argv denial_dir leaf_dir
moatery.egress_mint       pem_fingerprint
moatery.egress_plane      CLEARTEXT PLANES TLS
moatery.egress_record     DROP_BLOCKED DROP_BROKER_UNREACHABLE
                          DROP_MISDIRECTED DROP_MISDIRECTED_LISTED
                          DROP_NOT_HTTP
                          DROP_NOT_HTTP_POLICY DROP_READINGS_SPLIT
                          DROP_REASONS
                          LOG_ID_FIELD LOG_REQ_FIELD
                          RECORD_DECISIONS RECORD_MODES
moatery.egress_status     BoundedCounts OTHER_KEY STATUS_TOP_N
                          clear_status write_status
moatery.inspect_document  INSPECT_DIGEST_KEY RULE_ACTIONS Rule
                          TLS_DEFAULT TLS_MODES
                          host_matches
                          hostname_control_character hostname_match
                          inspect_policy_digest matching_rules
                          normalise_path normalize_hostname
                          parse_rule rule_host
moatery.inspect_explain   document report
moatery.inspect_policy    Policy policy_from_document
moatery.request_filter    REQUEST_FILTERS_DIGEST_KEY
                          load_request_filters
moatery.rule_draft        LITERAL Wording draft groups replay said
                          written
moatery.rule_writes       RuleRefused allow block host_name splice
moatery.sd_listen         NotSocketActivated
                          inherited_listening_sockets
```

`policy_from_document` loads a policy document as the inspector does,
and raises `ValueError` for one the inspector would refuse. Of the
`Policy` it returns, a program may use `tls`, `rules`, `default`,
`credentials`, `decide`, `may_allow` and `sole`. Of the `Decision` that
`decide` returns, it may read `action`, `status`, `rule`, `rule_split`,
`reason`, `credential` and `keyed`. Of a `Rule`, it may read `name`,
`rank`, `method`, `host`, `path`, `action`, `status`, `credential` and
`default`.

`inspect_explain.report(policy, host, method=None, path=None, *,
overrides=(), credential_error=None)` says what the policy does with
one host, and with one request to it when `method`, `path` or
`overrides` is given, as lines for a person; their wording is not
promised. `inspect_explain.document`, with the same arguments, says it
as an object whose keys are promised below. Both take `host` as
`normalize_hostname` returns it, and do not normalise it themselves.

`rule_writes.allow(doc, policy, host, methods=(), paths=(),
credential=None, internal=False, *, edit_policy)`,
`rule_writes.block(doc, policy, host, methods=(), paths=(),
status=None)` and `rule_writes.splice(doc, policy, host,
internal=False, *, edit_policy, remove_rule=None)` return a copy of the policy document
`doc` with the rules that allow, block or splice the host written, one
per method and path (a splice is of every one), or None where it says
so already; `policy` is `doc` loaded. A splice is refused while any rule
but a block of a whole name sits at or inside its host, each named, to
delete with `remove_rule`, the calling program's command that removes
one, or else `edit_policy`. They raise
`RuleRefused`, a `ValueError`, for a rule the document cannot hold.
`host_name(text, *, edit_policy)` is the host an allow names. Where a
refusal says to edit the whole policy, it names `edit_policy`, the
calling program's command for that.

`rule_draft.groups(docs)` groups the inspector's record lines, as
parsed objects, by request. `rule_draft.draft(policy, groups,
narrow=None, *, wording)` returns a draft of rules for a person to edit,
and what a line left alone repeats; `rule_draft.written(doc, text,
original, groups, *, wording)` returns `doc` with the rules an edited
draft spells, or None, and raises `ValueError` naming a line it
refuses. `rule_draft.replay(before, after, groups)` is what the new
policy changes, and `rule_draft.said` that as lines. A `Wording` names
the calling program's commands in the draft's notes and refusals. The
draft's layout and wording are not promised.

The two programs over these name their commands alike, where they do
the same thing:

| | moathut, of a hut | workloadctl, of a workload |
|---|---|---|
| what the rules decide of a host or request | `explain NAME HOST` | `explain W HOST` |
| rules drafted from the record | `review NAME [HOST]` | `review W [HOST]` |
| one rule from flags | `rule allow`, `rule block`, `rule splice NAME HOST` | `suggest W HOST [--block \| --splice]` |

moathut writes the rules into the policy document it owns. workloadctl
writes nothing: its rules live in the operator's TOML, comments and
all, so `review` and `suggest` print the tables to add with `edit`.

Some of these are unused inside moatery (`clear_status`, `leaf_dir`,
`denial_dir`); they are here for such a program and are not dead code.
Any other name in the package may be renamed or removed in any release.

## The inspector's status file

`moat-inspect --status PATH` writes the file at start and replaces it
every thirty seconds, at a reload and on the way out. A reader may rely
on these paths, dotted through the JSON objects:

```
policy_digest               the policy's digest, "" for none
request_filters_digest      the request filters' digest, "" for none
dispositions.spliced        connections spliced
dispositions.terminated     connections terminated
dispositions.allowed        requests allowed and sent upstream
dispositions.blocked        refused; drop_reasons sums to it
filtered.passed             forwarded by a request filter, unchanged
filtered.rewrote            forwarded by a request filter, changed
drop_reasons                {reason: count}, every DROP_REASONS key
suspects                    of those, the SUSPECT_REASONS
per_host                    {reason: {host: count}}, bounded
per_host_totals             {reason: count}
concurrency.open            connections held now
concurrency.refused         refused at the connection ceiling
internal_refusals_total     per_host_totals' internal destination
caller_unresolved           connections whose caller was not named
credentialed                requests the broker was told to key
credential_unauthorized     of those, answered 401 or 403
per_credential              {credential: count}, bounded
lists.default               the default as loaded, its action and a block's status
lists.rules                 the rules as loaded, a block's status, a credential
lists.credentials           {host: credential}, from the keyed rules
lists.internal_addresses    {name: [address]}, what each internal_expected name was pinned to at load
lists.request_filters       the request filters as loaded, with spliced
record_failures             records the request log could not take
bumped                      refusals answered inside terminated TLS
ech.seen                    hellos with the ECH extension
ech.alarm                   of those, to a name nothing could allow
mint.mints                  mint.* only under tls "inspect"
mint.hits
mint.blocked_mints
mint.blocked_hits
mint.throttled
mint.failed
mint.working_set
mint.denials
mint.ca.sha256              the CA's fingerprint, null if unreadable
mint.ca.not_after           the CA's notAfter, epoch seconds, null if unreadable
```

A key may be added; one of these is not renamed or removed without a
release that says so.

## The broker's request header

`moat-inspect --broker` sends the broker every allowed request to a
brokered host ([POLICY.md](POLICY.md), "Brokered hosts"), and sets one
header on each, so a broker run as a program of its own (the sidecar's,
say) is told what to key:

```
Moat-Credential: ID      the deciding rule's credential: attach its key
Moat-Credential: none    keyless: send it with no key
```

The inspector removes any copy the workload sent. `moat-broker`
refuses, 403, a request with no `Moat-Credential`, with two, or with an
id other than its host's, and never sends the header upstream.

## A request filter

`moat-inspect --request-filters PATH` runs the program a document
names over each request body to a host it names ([POLICY.md](POLICY.md),
"Request filters"). What the program is given and what its exit means
are kept as stable as the names above:

```
MOAT_ID MOAT_REQ MOAT_HOST MOAT_METHOD MOAT_PATH MOAT_CONTENT_TYPE
MOAT_LENGTH PATH
```

the whole environment, and exit 0 sends its stdout, 77 refuses the
request, and anything else is a failure. `load_request_filters` is the
inspector's own check of a document, and the digest it records is the
SHA-256 of the document's text, as `policy_digest` is the policy's.

## The responder's status file

`moat-resolve --status PATH` replaces the file every thirty seconds
and on the way out, under the same promise:

```
queries.synthesised         A/AAAA answered with --address/--address6
queries.static              A/AAAA for a --static name
queries.nodata              every other type, and an AAAA with no v6
queries.malformed           queries that were not answerable DNS
https                       HTTPS and SVCB, of queries.nodata
unlisted                    A/AAAA for a name no rule names, not static
unlisted_names              {name: count}, bounded
written_at                  when the file was written
```

`--static PATH` is a JSON object of name to a list of address strings,
read once at start, and refused whole, at start, over anything else.

## inspect_explain.document and moathut explain --json

`inspect_explain.document` returns one object, the report's answers;
`moathut explain NAME HOST --json` prints it for the hut's policy, with
`inspector_differs` added: that key is the command's alone, since the
function never sees a running inspector. A `[]` path is each element of
a list. `request` is null unless a method, a path or an override is
given, and `request.decision` null when the request is `refused`
unparsed. A rule is named as the record names it (`rule`), and
`rules[].name` is the key `tls.by`, `readings[].rules` and
`decision.rule` are looked up by.

```
host                        the name, normalised
rules[].name                each rule matching it, most specific first, then the default
rules[].method
rules[].host
rules[].path
rules[].action              allow, block or splice
rules[].status              a block's status, else null
rules[].credential          a keyed allow's credential, else null
rules[].default             true for the default
listed                      a rule whose host is not * names it
reads_https                 its requests over https are read
may_allow                   a request to it could be allowed
tls.connection              what its ClientHello leads to: terminated, spliced or closed
tls.by                      the rule deciding every request to it, null where they are decided one by one
credential                  null, or the credential its keyed rules name
credential.id
credential.error            why the broker cannot attach it, else null
filter                      null, or the request filter its bodies go through
filter.run
internal_expected           [the host] if the policy's internal_expected names it, else []
inspector_differs           of policy and request_filters, those whose digest the running inspector differs in
request
request.method
request.path
request.overrides
request.refused             why the request cannot be parsed, else null
request.readings[].method   each reading decide asks of
request.readings[].path
request.readings[].loose
request.readings[].note     get_not_consulted, head_outranked or null
request.readings[].rules    the matching rules' names, most specific first
request.readings[].decides  the first of them, else null
request.decision            for http, and for https where reads_https
request.decision.action     allow, block, or splice: forwarded over http
request.decision.status
request.decision.reason     a block's drop reason
request.decision.rule       the rule deciding the request as sent
request.decision.rule_split another deciding another reading, else null
request.decision.credential
request.decision.keyed
```

## moathut ls --json

`moathut ls --json` prints one object, a hut to an element of `huts`:

```
huts[].name
huts[].state                its unit's state, as systemctl says it
huts[].image
huts[].seccomp              its profile's name, null for its own
huts[].autostart
huts[].inspected            false for network-policy none
huts[].unprotected          its namespace has no moatery rules
huts[].ssh                  false for create --no-ssh
```

## moathut rule ls --json

`moathut rule ls NAME --json` prints one object, the hut's policy as
its loader reads it, a rule to an element of `rules`, each host's most
specific first and the default last:

```
tls                          inspect or splice
rules[].name
rules[].method
rules[].host
rules[].path
rules[].action               allow, block or splice
rules[].status               a block's status, else null
rules[].credential           a keyed allow's credential, else null
rules[].default              true for the default
internal_expected            the names dialled in private space
```

## moathut credential ls --json

`moathut credential ls --json` prints one object, a credential to an
element of `credentials`:

```
credentials[].id
credentials[].env            the variable a hut holds its placeholder in
credentials[].hosts          the hosts it is sent to
credentials[].huts           the huts whose policies name it; may be empty
```

## moathut doctor --json

`moathut doctor [NAME] --json` prints one object: a hut to an element of
`huts`, every hut without a name, and the host's own rows in `host`:

```
huts[].name
huts[].rows[].check         what the row is of: state, broker, ca, ...
huts[].rows[].verdict       ok, warn or fail
huts[].rows[].detail        what was found and the remedy; not promised
huts[].rows[].subject       the unit, credential or drop reason, or null
host[].check                selinux
host[].verdict
host[].detail
host[].subject
failed                      a row failed; the command then exits 1
```

## moathut log --json

`moathut log NAME --json` prints each record line's object as JSON, one
to a line, its keys those the inspector wrote ([LOGGING.md](LOGGING.md),
"The record"). With `--refused` it prints one object:

```
refused[].count
refused[].host              null where the line names none
refused[].reason
refused[].method            a request a rule blocked, else null
refused[].path
refused[].overrides
unlisted[].count
unlisted[].name             a name asked for that no rule names
dropped.quic                UDP to 443 the namespace dropped
dropped.other               every other packet it dropped
```

`dropped` is null with the hut not running.
