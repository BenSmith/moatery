# Using moathut

A hut is a long-lived container for an agent or a toolchain you run
from a terminal. Everything it sends out over HTTPS or HTTP passes
through an inspector that checks it against a policy you write. Other
traffic is dropped. The hut can hold a placeholder in place of an API
key, and the real key is added on the way out, so the hut never sees
it.

This guide is the how-to. [MOATHUT.md](MOATHUT.md) is the reference: what each
command does exactly, the files and units, and what is refused and why.

## Before you start

You need, on the host:

- the moatery RPM, which carries `moathut` and the programs it runs,
  and brings in the Python and OpenSSL they need; with bash-completion
  installed, it also gives tab completion of commands and hut names;
- podman 5.3 or later, with pasta, and nftables;
- systemd 256 or later.

To run moathut from a checkout instead, see "Running from a checkout"
at the end.

For a hut to keep running after you log out, turn on lingering once:
`sudo loginctl enable-linger $USER`.

## Your first hut

**1. Write a policy.** It is a list of rules, as JSON, each saying what
happens to one kind of request, and a `default` for a request no rule
matches. This one allows Python packages and GitHub, and blocks the
rest:

```json
{
  "default": {"action": "block"},
  "rules": [
    {"method": "*", "host": "pypi.org", "path": "*", "action": "allow"},
    {"method": "*", "host": "files.pythonhosted.org", "path": "*",
     "action": "allow"},
    {"method": "*", "host": "github.com", "path": "*", "action": "allow"},
    {"method": "*", "host": "*.githubusercontent.com", "path": "*",
     "action": "allow"}
  ]
}
```

Save it anywhere, say `~/policy.json`. `create` takes a copy, so later
edits to this file don't reach the hut. [POLICY.md](POLICY.md) explains
every key; the ones you need most are shown in this guide.

**2. Create the hut.** Give it a clone of your project, not the
project itself:

```
git clone ~/src/project ~/huts/project
moathut create work --network-policy ~/policy.json --mount ~/huts/project
```

Whatever runs in a hut can write anything in a directory you mount,
including files your own tools run on the host, such as a repository's
`.git/config`. So don't mount a directory you also work in on the host.
"Working on a repository in a hut", below, shows how to bring the
hut's commits back from the clone.

Hut names use lowercase letters, digits and `-`. `create` pulls the
image if it has to, mints the hut's certificate authority and writes
its units. Nothing starts yet.

**3. Enter it.**

```
moathut enter work
```

The first `enter` starts the hut, which takes a few seconds, and opens
a login shell as you. After that, `enter` opens another shell in the
running hut. If you run it from inside a mounted directory, the shell
starts in that directory; otherwise it starts in the hut's home.

To run one command instead of a shell, put it after `--`:

```
moathut enter work -- git clone https://github.com/example/repo
```

`--root` enters as root. `sudo` also works inside the hut, with no
password. Root in a hut is filtered the same way you are.

In bash, the prompt starts with `⬢ work`, so you can tell which hut a
terminal is in: magenta for you, red for root. If the ⬢ shows as an
empty box, your terminal's font lacks it; Fedora's
`google-noto-sans-symbols-2-fonts` has it, and a terminal started after
it is installed falls back to it. The hut keeps your host's time zone.

**4. When a host is refused.** Sooner or later something in the hut
gets a `403 Forbidden`, because its host isn't in the policy. See what
was refused, and allow the host if the hut should reach it:

```
moathut log work --refused
moathut rule allow work example.org
```

The change applies straight away; nothing needs restarting. "When
something is refused", below, goes through this in full.

### Other ways to create a hut

`--mount` shares a host directory with the hut. Repeat it for more
directories. `SRC:DST` puts it at a different path inside, and a
trailing `:ro` makes it read-only. Your home directory itself can't be
mounted, but a directory inside it can.

The default image is Fedora's toolbox image (`fedora-toolbox:45`),
which has git, Python, an ssh client and manual pages. Use `--image` to
choose another.

`--autostart` starts the hut whenever you log in, and, with lingering
on, when the host boots. Without it, a hut starts at its first `enter`.

`--dry-run` prints the files `create` would write, and writes nothing.
It still pulls the image, to find its certificate store.

`--like` makes a hut like one you already have: the same policy, image,
mounts and seccomp profile, and a new home. The two share the mounts.

```
moathut create work2 --like work
```

## What the hut keeps

Every start is a fresh container from the image. What survives a stop:

- **The hut's home.** It has its own home directory, separate from
  yours, so anything installed under it (`pip install --user`, tools in
  `~/.local`) is kept, and `~/.local/bin` is on the hut's `PATH`.
  SELinux keeps every other hut and container out of it; you can still
  reach it from the host, but copy with `moathut cp` (below) rather than
  into it there.
- **Your mounts.** These are your own directories. Any hut can mount
  the same directory, so two huts can work on one project. A
  read-write mount is also a way out of the hut: see "Working on a
  repository in a hut" below.

What doesn't survive: anything else written to the container, such as a
`dnf install`. If a hut needs a tool every time, build an image that
has it and pass it with `--image`. Installing packages in a hut is also
awkward for a second reason: mirrors spread across many hosts, and each
has to be allowed.

To update the image, pull it on the host, then stop the hut and enter
it again; the next start uses the new image:

```
podman pull registry.fedoraproject.org/fedora-toolbox:45
moathut stop work
moathut enter work
```

The trust settings are already done for you. A bundle of the hut's
certificate authority and your host's root certificates replaces the
image's system bundle, and `SSL_CERT_FILE`,
`NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO` and
`PIP_CERT` point at it, so curl, git, pip, Python and Node trust the
inspector without any setup.

## Copying files in and out

Don't copy into a hut's home on the host. Whatever runs in the hut can
leave a link there, and a copy from the host follows the link
wherever it points, into your own files. `moathut cp` copies through
the hut itself:

```
moathut cp notes.txt data/ work:          # into the hut's home
moathut cp work:build/report.pdf ~/Downloads/
```

The hut's side is `NAME:PATH`, from the hut's home. Out of a hut, links
come as the files they point to, and `cp` never replaces a file on
the host: copy to a new name, or move the old one aside first. Into a
hut, it does replace one. The image needs `tar`;
Fedora's toolbox images have it.

`cp` won't copy to or from a directory a hut can write, such as a
project you mounted, since the hut could redirect the copy with a link.
A mounted project is in the hut already: copy inside the hut instead,
or through a directory only you write, like `~/Downloads`.

## Connecting an IDE

An IDE's remote development (JetBrains, VS Code Remote-SSH) reaches a
hut over ssh, through `moathut ssh`. Nothing listens: each connection
starts its own sshd in the hut.

The hut's image needs openssh-server. Build on yours:

```
FROM registry.fedoraproject.org/fedora-toolbox:45
RUN dnf -y install openssh-server && dnf clean all
```

Print the entry for your ssh config:

```
moathut ssh-config work                   # an IDE on this machine
moathut ssh-config work --via me@host     # an IDE on another machine
```

Add it to `~/.ssh/config` where the IDE runs, and connect to
`moathut-work`.

- Any key works: you already logged in to the host to get there.
- Sessions get the hut's environment and its policy. A forwarded port
  (`-L`) connects from inside the hut, through the inspector. Nothing
  is forwarded back to you.
- The shell, in the IDE's terminal too, is bash with the hut's prompt,
  if the image had bash when you made the hut. If not, you get
  `/bin/sh`: add bash to the image and make the hut again.
- A hut made with `--no-ssh` refuses ssh.

VS Code's Remote-SSH installs its server in the hut, and by default
the hut downloads it, which the hut's policy refuses. Have VS Code
download the server and extensions on your machine and copy them in,
in its settings where it runs:

```json
"remote.SSH.localServerDownload": "always",
"remote.SSH.useExecServer": false,
"remote.downloadExtensionsLocally": true
```

With `useExecServer` left on, only VS Code's launcher is copied in,
and the launcher then fetches the server from inside the hut. The
server still asks `marketplace.visualstudio.com` about extensions; the
policy refuses it, and installs work regardless.

## Working on a repository in a hut

Whatever runs in a hut can write anything in a read-write mount, and
some files there are commands your own tools run on the host, as you
and outside the moat: `.git/config` (git runs `core.fsmonitor` on
every `git status`, and an editor, a signing program, a credential
helper or a merge driver on commit, push and pull), `.git/hooks`, a
`justfile` or `Makefile`, an IDE's settings, a `CLAUDE.md`. Git's own
check doesn't help: the files are yours, since the hut writes as you.
No environment variable or `~/.gitconfig` setting turns all of these
off, because the repository's own config wins.

So don't run git, or any tool that reads the project, in a directory a
hut can write. Give the hut a clone of its own, as "Your first hut"
does with `~/huts/project`, and bring its work back by fetching from
it, which is the one thing git is built to do safely with a repository
it doesn't trust. The clone is at the same path inside the hut, and
read-write, since the hut commits to it.

In your own repository (`~/src/project`), once:

```
git remote add --no-tags hut ~/huts/project
git config transfer.fsckObjects true
```

Then, after the hut commits:

```
git fetch hut
git diff --stat main...hut/main
git diff main...hut/main
```

and merge what you've read. Nothing under the hut's `.git` comes
across, only commits, and your repository's config is your own. You
push from your repository, with your credentials; the hut can't reach
it, since only its clone is mounted.

The commits are still the hut's work, and merging them is code review.
Read hardest the files a tool runs: the forge's workflows, a
`justfile`, `Makefile` or `package.json`, `.pre-commit-config.yaml`,
editor and agent settings, and the files git itself reads:
`.gitattributes` (a `filter=lfs` runs git-lfs, which fetches from the
address in `.lfsconfig`), `.gitmodules` (don't recurse into a hut's
submodules) and any new symbolic link.

## When something is refused

A host that isn't allowed gets a `403 Forbidden` from the inspector.
Other ports (ssh, and UDP other than DNS, such as QUIC) are dropped;
DNS goes to the hut's own responder. Git over ssh won't work from a
hut; use HTTPS remotes.

**See what happened.** `log` follows the hut's record, one line per
request or refused connection:

```
moathut log work
```

```
2026-09-30T14:02:11.482Z  allowed 200  GET     pypi.org/simple/requests/  rule=* pypi.org *
2026-09-30T14:02:15.907Z  blocked 403  terminate example.org  (blocked by rule)  rule=default
```

The word after the time says what the inspector did: `allowed`
relayed a request, `blocked` refused a request or a connection, and
`spliced` relayed a connection it never opened. `rule=` is the rule
that decided, or `default`. In a refusal, `terminate` means the
inspector had opened the HTTPS connection to answer it, and the reason
is in parentheses.

It starts from the last twenty lines and keeps following. Press Ctrl-C
to stop. A line ending `suspect` is a refusal no ordinary client
causes, such as something other than TLS on the HTTPS port; it needs no
change to the policy, but is worth a look. [LOGGING.md](LOGGING.md)
lists every reason. The record is rotated at 32 MiB, and the four
before it are kept beside it.

**See what is still refused.** `log --refused` sums up, by host and
reason, what the record holds that the current policy would still
block. It also lists the names the hut looked up that no rule names:

```
moathut log work --refused
```

```
refused, and refused by the policy now:
       2  example.org  (blocked by rule)
names asked for that no rule names:
       4  example.org
to allow one: moathut rule allow work HOST [--method M]... [--path P]...
```

Some names in that last list are just lookups a tool made and didn't
need. Allow the hosts you want the hut to use, not every name listed.

**Ask what the policy does.** `explain` lists the rules that match a
host, most specific first, and says which one decides, without sending
anything. Give a method or a path to have one request decided:

```
moathut explain work api.example.org --method POST --path /v2/items
```

**Allow a host.**

```
moathut rule allow work example.org
```

This writes a rule allowing any method and any path to the host. To
allow less, give the methods or paths:

```
moathut rule allow work api.example.org --method GET --path '/v2/*'
```

`--method` and `--path` can be repeated, and a rule is written for each
pair. A path is exact, or a prefix ending `/*`: `/v2/*` covers `/v2`
and everything under it, but not `/v2x`. A `*` anywhere else in a path
is refused. `rule allow` writes only the rules asked for, replacing one
with the same method, host and path, and leaves every other alone. It
takes a host name; to allow a pattern such as `*.example.org`, use
`review` or edit the policy.

**Block a host, or part of one.**

```
moathut rule block work git.example.org --method POST \
    --path /me/repo.git/git-receive-pack
moathut rule block work '*.datadoghq.com' --status 202
```

`rule block` takes the same `--method` and `--path` as `rule allow`,
and a host pattern too. A blocked request is answered 403, or
`--status`: 202 tells a client such as a telemetry sender that its data
arrived, so it stops retrying.

**See the rules, and remove one.**

```
moathut rule ls work
moathut rule rm work git.example.org --method POST \
    --path /me/repo.git/git-receive-pack
```

`rule ls` lists the hut's rules, each host's most specific first, then
`default`. `rule rm` takes the same `--method` and `--path` as the rule
was written with, whatever its action, and prints what decides the host
now: the next rule that matches, which may be a broader allow, or
`default`.

**Write rules from what the hut did.**

```
moathut review work
```

This opens the hut's record in your editor, one line per method, host
and path it sent, with what the policy does with it now and the rule
that decides:

```
# action  method  host                     path                                n  decided by
allow     GET     pypi.org                 /simple/requests/                   4  * pypi.org *
block     GET     resources.jetbrains.com  /storage/fus/config/v4/FUS/PY.json  1  default
```

Change a line's action (`allow`, `block`, a status such as `202` for a
block the client should take as success, or `splice`), or widen its
host to `*.SUFFIX`, its path to `PREFIX/*` or any of the three to `-`
for any, and save. Each changed line is written as a rule. A host with
many paths under one rule shows its 20 busiest and folds the rest into
a `# N more` line; `moathut review work HOST` shows every one, and
`--since 7d` reads only the last week of the record. Before anything
is written you see which requests in the record would be decided
differently, and are asked to apply. A hut you don't yet know
the needs of can start with `"default": {"action": "allow"}`; its
record then holds everything it sent, `review` writes a rule for what it
should keep, and `network-policy` then sets `default` to `block`.

**Edit the policy.**

```
moathut network-policy work
```

This opens the hut's policy in `$VISUAL`, `$EDITOR` or `vi`. When you
save and quit, the document is checked before it replaces the old one.
If it has a mistake, you're told what's wrong and offered the editor
again. Nothing changes until a document loads.

Each of these commands applies the change to a running hut straight
away, and prints what it did:

- `its inspector and responder reloaded` is the usual case. The new
  policy decides the next request. Nothing is interrupted: a download
  already running finishes.
- `its inspector restarted, since ...`: some changes need a restart,
  such as adding the first credential, removing the last one, or
  changing `tls`. Connections open at that moment are cut.
- `it applies from the hut's next start`: the hut wasn't running.

A hut can also pass request bodies through a program of your own
before they go out: `create --request-filters FILE`, and `moathut
request-filters NAME` to edit them. [MOATHUT.md](MOATHUT.md), "Request
filters", explains.

## API keys

A hut can use an API key without ever holding it. You seal the key on
the host once. The hut gets a placeholder in an environment variable,
and the real key replaces it on the way out, only on requests to the
hosts you name.

**1. Seal the key.**

```
moathut credential add anthropic --host api.anthropic.com \
    --env ANTHROPIC_API_KEY
```

It asks for the key without echoing it, or reads it from standard input
if you pipe it in. The key is encrypted to your user on this host with
`systemd-creds`.

`--host` is the most the key will ever be sent to; repeat it for more
hosts. By default the key goes in an `x-api-key` header. For a provider
that wants `Authorization: Bearer KEY`, add
`--auth-header Authorization --auth-format 'Bearer {secret}'`. If a
client checks a key's shape before sending it, `--placeholder-prefix`
starts the placeholder the way the real key does, such as `gho_`.

**2. Name it in the hut's policy.** Use `moathut network-policy work`
to allow the endpoints the hut calls with rules for that host, each
keyed with the credential:

```json
{
  "default": {"action": "block"},
  "rules": [
    {"method": "*", "host": "pypi.org", "path": "*", "action": "allow"},
    {"method": "*", "host": "files.pythonhosted.org", "path": "*",
     "action": "allow"},
    {"method": "POST", "host": "api.anthropic.com",
     "path": "/v1/messages", "action": "allow",
     "credential": "anthropic"}
  ]
}
```

Key a brokered host's rules by path, listing the endpoints the hut
actually calls. A keyed rule of every path would let the hut call any
endpoint with the real key attached, including one that echoes the
request's headers back, which would hand it the key. The key goes only
with a request a keyed rule decides: any other request to the host
that a rule, a pattern or `default` allows goes through the broker
with no key, and with the hut's placeholder taken off.
`moathut rule allow work api.anthropic.com --method POST --path
/v1/messages --credential anthropic` writes the keyed rule above.

The first credential a hut names gives it a broker, the process that
holds the keys, so this edit restarts the inspector. The variable
(`ANTHROPIC_API_KEY` here) is set when the workload starts, so stop the
hut and enter it again:

```
moathut stop work
moathut enter work
```

Inside, `echo $ANTHROPIC_API_KEY` shows a placeholder. A client using
it works as if it held the real key.

**Replace a key** by running `credential add` again with the same ID.
Only the new secret is required. Each `--host` given is added to the
key's hosts, and `--drop-host` takes one away. The variable, header and
format stay as they were unless you give them again. The broker of each hut
using the key restarts with the new one; neither the inspector nor the
workload does. A request made during that moment is refused, not sent
without a key.

**List and remove.** `moathut credential ls` shows each credential
with its variable, its hosts, and the huts whose policy names it.
`moathut credential rm ID` removes one, and is refused while any
hut's policy still names it.

A key is sealed once and can serve many huts. Each hut has its own
broker, so two huts can use different keys for the same provider.

[MOATHUT-CLAUDE-CODE.md](MOATHUT-CLAUDE-CODE.md) walks through Claude
Code in a hut, with a subscription's token sealed this way, and
[MOATHUT-COPILOT.md](MOATHUT-COPILOT.md) GitHub Copilot CLI, with the
host's GitHub login.

## Stopping and removing

```
moathut ls              # each hut, whether it is running, its image,
                        # and unprotected if its rules are gone
moathut stop work       # stop it; enter starts it again
moathut rm work         # remove it; keeps its home and its record
moathut rm work --home  # remove its home too
```

`ls` prints a line for each hut:

```
work  active  registry.fedoraproject.org/fedora-toolbox:45
dbg  inactive  registry.fedoraproject.org/fedora-toolbox:45  seccomp:debug
scratch  active  localhost/work  autostart  network-policy:none
```

After the image come the hut's seccomp profile if it isn't the
default, `autostart`, `network-policy:none` for a hut without the moat,
and `unprotected` if its rules are gone.

`rm` prints the paths it kept. A hut created again with the same name
finds its old home and record. `moathut rm work --home` after a plain
`rm` removes the home it kept.

## Coming from toolbx or distrobox

The commands will look familiar, and the default image is the one
toolbx uses, but the aim is the opposite. toolbx and distrobox make a
container part of your desktop: your home, the host's network, its
devices, its D-Bus and its root filesystem are all inside. A hut is
kept apart from your desktop, and what it sends out is checked.

| toolbx / distrobox | moathut |
|---|---|
| `toolbox create` / `distrobox create` | `moathut create NAME --network-policy FILE` |
| `distrobox create --clone` | `moathut create NAME --like HUT` (not its home) |
| `toolbox enter` / `distrobox enter` | `moathut enter NAME` |
| `toolbox run CMD` / `distrobox enter -- CMD` | `moathut enter NAME -- CMD` |
| `toolbox list` / `distrobox list` | `moathut ls` |
| `distrobox stop` | `moathut stop NAME` |
| `toolbox rm` / `distrobox rm` | `moathut rm NAME` |

What you will notice first:

- **Your home isn't there.** The hut has a home of its own, at the same
  path as yours, so your dotfiles, ssh keys and tokens are out of its
  reach. Mount a clone of the project you work on with `--mount`, and
  copy in any configuration the hut should have with `moathut cp FILE
  NAME:`.
- **`dnf install` doesn't last.** Every start is a fresh container, so
  build the tools into an image (below), or install them under the
  home.
- **The network isn't the host's.** The hut reaches only what its
  policy allows, over HTTPS and HTTP. Nothing on your host or your LAN
  answers it unless the policy allows it, and a server started in the
  hut can't be reached from outside it. Use HTTPS git remotes.
- **No display, audio, GPU or devices,** and none of `/run/host`,
  `distrobox-export`, `distrobox-host-exec` or `flatpak-spawn --host`.
  These would let the hut reach the host.
- **sudo works,** but root in a hut has no more network access than
  you do, and can't change the rules.
- **Enter it with moathut,** not with a terminal's container menu. See
  "When the moat doesn't cover you", below.

To build an image with your tools:

```
cat > Containerfile <<'EOF'
FROM registry.fedoraproject.org/fedora-toolbox:45
RUN dnf -y install ripgrep nodejs && dnf clean all
EOF
podman build -t localhost/work .
moathut create work --network-policy ~/policy.json \
    --image localhost/work
```

The build runs on the host, so it doesn't need the hut's policy.

## Debuggers, nested containers and sandboxes

A hut also limits which kernel calls run in it. Nothing in it can make
a namespace or mount a filesystem, so podman, buildah, bubblewrap
(Flatpak, Claude Code's sandbox) and Chromium's sandbox don't work in a
hut, and `unshare` fails with "Operation not permitted". Debuggers are
refused too: gdb says "During startup program exited with code 127",
and strace "Operation not permitted".

For a hut you debug in, allow them:

```
moathut create dbg --like work --seccomp debug
```

`debug` allows gdb, strace and profilers, and still no namespace. For
anything else, pass a seccomp profile of your own, which `create` copies
to the hut's settings on the host; `--seccomp
/usr/share/containers/seccomp.json` is podman's default, which allows
the namespaces nested containers need. A hut made `--like` another gets
its profile. `moathut ls` names a hut's profile if it isn't the default.
[MOATHUT.md](MOATHUT.md), "Seccomp", lists what is refused.

## A hut without the moat

Sometimes you want a hut's home, mounts and seccomp profile, but not
its network rules: a toolchain that needs ssh, or hosts you can't list
ahead of time. Make it with no network policy:

```
moathut create scratch --network-policy none --mount ~/huts/scratch
```

It still sees only its home and what you mount, at its own SELinux
level, under its seccomp profile. Its network is open: it reaches any
address and port the host does, your local network included, and
nothing is recorded. It has no broker, so an API key you give it is the
real one. Its prompt reads `⬢ scratch uninspected`, and `moathut ls`
marks it `network-policy:none`. `log`, `rule` and `network-policy`
don't apply to it; for a hut with the moat again, make another
`--like` it with `--network-policy FILE` (it gets a home of its own).

## When the moat doesn't cover you

The hut's network belongs to moathut, not to the hut, so nothing in
the hut can change its rules: not root, and not a shell opened with
`podman exec --privileged`, as Ptyxis opens every container's tabs. A
hut restarted with `podman pod restart` keeps its network and its rules,
and a hut moathut stopped can't be started by podman at all.

**Ptyxis.** It lists your huts in its container menu, and a tab
opened from there is a privileged shell. The shell is you, but `sudo`
in it gets every capability inside the hut, where `sudo` in a moathut
shell gets fewer. It still can't change the rules, but prefer `moathut
enter work`. A program in the hut can also make your next new tab open
this way, just by printing to the terminal.

To open the hut from Ptyxis the moathut way, give it a profile:

```
moathut ptyxis work
```

This adds a profile, `moathut work`, to Ptyxis. Its tabs run `moathut
enter work`, which starts the hut if it is stopped, and a new tab from
one of them enters the hut again, whatever the hut has printed.
`moathut ptyxis work --remove` removes it, and so does `moathut rm
work`. Open Ptyxis once before the first, so it has a default profile
of its own; a Ptyxis from Flatpak isn't reached.

**A container you run yourself** from the hut's image isn't the hut:
podman gives it a network of its own, with none of the rules. If it
mounts the hut's files, its shells print

```
moathut: hut work is not protected by the moat.
```

and its prompt reads `⬢ work UNPROTECTED`. Close it, and use `moathut
enter work`.

**Rules removed from the host.** You are root over the hut's network
from the host (`podman unshare`), so you can remove its rules. `moathut
ls` then marks the hut `unprotected`, and `enter` refuses it. Run
`moathut stop work`, then `moathut enter work`.

Only interactive shells warn: a command run with `podman exec work CMD`
gets no warning.

## When things go wrong

**Start with `moathut doctor work`.** It checks each part the hut needs
working (its units, its namespace's rules, the policy its inspector
enforces, its CA, its keys, and refusals that point at a cause) and
says what to run for each that isn't. It changes nothing; without a
name it checks every hut. [MOATHUT.md](MOATHUT.md), "Commands", says
what each row means.

**A command fails.** The command prints what went wrong, and usually
the `journalctl --user -u ...` line to run for the details.

**`hut work did not start`** means one of the hut's units failed. Run
the journalctl command it prints. A common cause is the image lacking
something the hut needs.

**`hut work's namespace has no moatery rules`** means the rules were
removed from the hut's network, from the host. Its traffic would not be
inspected, so `enter` refuses it. Run `moathut stop work`, then enter
it again ("When the moat doesn't cover you", above).

**After upgrading moatery,** a hut that was running keeps the setup it
started with until you run `moathut stop work`, then `moathut enter
work`.

**`hut work's inspector did not start`** (or responder, or broker):
`enter` still enters, but warns you. Without the inspector, connections
are refused; without the responder, names don't resolve; without the
broker, requests needing a key are refused, never sent without it.
Nothing leaks, but things fail until the unit starts. The journalctl
line in the warning shows why.

**Everything gets 403.** Check `moathut log work --refused` to see
what was refused and why, and `moathut explain work HOST --method M
--path P` to see which rule blocks a request. `blocked by rule` names
the rule in the line's `rule=`; `default` means no rule matched.

**A tool complains about certificates.** It is probably ignoring the
system bundle and the variables above. Point it at `$SSL_CERT_FILE`.
Some clients pin a certificate or require HTTP/2 only; those need a
splice rule for the host ([POLICY.md](POLICY.md), "HTTP/2"), which
checks the name only and nothing inside the connection.

**`dnf upgrade` fails in `ca-certificates`,** with `p11-kit: couldn't
complete writing file: .../tls-ca-bundle.pem: Unknown error 16`. The
hut's certificate bundle is mounted where that package rebuilds its
own, so its rebuild can't replace it. The other packages are installed,
and the hut's trust is unchanged. Leave that package out:

```
sudo dnf upgrade -y --exclude=ca-certificates
```

Or pull a newer image on the host, which lasts beyond the hut's next
stop: `podman pull` it, then `moathut stop work` and `moathut enter
work`.

**An upload to a brokered host fails with 411.** The broker needs to
know the request body's length in advance, so a client that streams
its upload in chunks is refused. Provider SDKs send a length and aren't
affected.

## Where things are

For a hut named `work`:

| what | where |
|---|---|
| its policy | `~/.config/moatery/hut/work/policy.json` |
| its record | `~/.local/state/log/moatery/hut/work/requests.log` |
| its home | `~/.local/share/moatery/hut/work/home/` |
| its seccomp profile | `~/.config/moatery/hut/work/seccomp.json` |
| its units | `systemctl --user status 'moathut-work*'` |

Edit the policy with `moathut network-policy`, not in place: the
command checks it first and applies it. [MOATHUT.md](MOATHUT.md),
"Files", lists the rest.

## Running from a checkout

To run moathut from a checkout of this repository instead of the RPM,
point it at the checkout's programs:

```
export PYTHONPATH=~/src/moatery MOATERY_LIBEXEC=~/src/moatery/libexec
alias moathut='python3 ~/src/moatery/bin/moathut'
```

A hut's units remember these paths when it is created, so they keep
working in a shell that doesn't have them set. The checkout needs
Python 3.14 or later and OpenSSL 3.5 or later on the host.
