# Contributing to moatery

What moatery is, its documents and how to build it are in
[README.md](README.md). Read it, then [docs/DESIGN.md](docs/DESIGN.md),
[docs/POLICY.md](docs/POLICY.md) and
[docs/INTERFACE.md](docs/INTERFACE.md), before changing the programs;
[docs/MOATHUT.md](docs/MOATHUT.md) before changing moathut. This file
is how the code is laid out, the rules it keeps, and how a change is
tested and released.

## Layout

- `moatery/`: the package, installed to site-packages. The programs
  import `moatery.<module>`; the modules import each other relatively.
- `libexec/`: the programs, each a `main()` over the package.
  `moat-inspect` is the inspector, `moat-broker` the broker,
  `moat-resolve` the responder (every name answered with `--address` or
  from the `--static` map, counted against the inspector's policy, never
  forwarded), `moat-mint-ca` the one CA mint, and `moat-netns-listen`
  binds the inspector's or the responder's listeners in a rootless
  container's network namespace and hands them over (the netns
  placement).
- `bin/moathut` and `moathut/`: the hut tool.
- `container/`: the sidecar image; `moat-sidecar` is its entrypoint, the
  unit file as a process.
- `rpm/`: the spec, and a Containerfile that builds and tests the RPM.

## Conventions

- **Stdlib only.** No third-party imports in anything that ships. System
  `python3` (3.14 on F43/44, 3.15 on F45), `unittest`, no venv, no package
  manager, no formatter (measured and declined; it explodes paired argv
  lists). 79 columns.
- **Entrypoints are `main()` shims.** Logic lives in importable modules;
  a script owns only what the process boundary owns (argv, signals, fd
  recovery, exit status).
- **No history in shipped source.** Comments state the present constraint
  and why it holds — no "used to be", no incident narrative, no dates or
  bug IDs, in tests either: a test's docstring says what must hold and
  why. History goes in commit messages, a manual rig's run included: its
  result and break flags go in the message of the change it proved.
- **Unit gates don't see the seam.** Every real defect has been correct
  code that nothing connected to, or a packet that never arrived.
  Anything with more than one part gets one pass asking "what starts,
  calls or reads this?", and a wiring test that can be broken on
  purpose. A rig row that probes settled state instead of the window a
  control arms in measures nothing; read "Writing a row here" in
  [tests/manual/README.md](tests/manual/README.md) before writing one.
- **The interface is a promise.** `docs/INTERFACE.md` lists the module
  names, identifiers and status keys other programs use;
  `tests/test_interface.py` holds it to the code. Renaming one is a
  breaking change.

## Releasing

Bump `VERSION` and the spec's `Version` together (a test holds them
equal), tag `vX.Y.Z`, and publish a GitHub release for the tag: Packit
builds it into the Copr project `benjamin-coder-smith/moatery`
(`.packit.yaml`). Pull requests get a Copr test build too.

## Commands

```bash
just test     # all unit tests (unittest discover)
just coverage # the unit suite's coverage of the shipped code (.coveragerc)
just lint     # ruff: syntax, names, imports, 79 columns (ruff.toml)
just rpm      # the RPM, into rpmbuild/RPMS
just rpm-image  # the RPM tested and built in a container (podman)
python3 -m unittest tests.test_closure -v   # one module
python3 tests/manual/host_rig.py            # on a real host, as an ordinary user
python3 tests/manual/netns_rig.py           # same; listeners in the netns
python3 tests/manual/sidecar_rig.py         # same; builds container/ first
python3 tests/manual/vm_rig.py              # same; a VM in the container (/dev/kvm)
python3 tests/manual/vm_placement_rig.py --placement netns  # or sidecar
python3 tests/manual/hut_rig.py             # same; a hut, through moathut
python3 tests/manual/ssh_rig.py             # same; an ssh client into a hut
```

`.github/workflows/unit.yml` (and `.forgejo/workflows/unit.yml` on a
Forgejo forge) runs `just lint` and `just coverage` on every push and
pull request; `just rpm-image` runs `just test` too. The Forgejo one then
publishes main's RPM to the forge's RPM registry (the `PKG_PUBLISH_TOKEN`
secret, a token with package write access): one `just rpm-image` build
per Fedora in `.packit.yaml`'s targets, in the group `fedora-<version>`,
since the RPM installs into that Fedora's Python. Dispatched on another
branch, it publishes that branch's RPMs to `branch-<slug>-fedora-<version>`
instead, the branch and commit in the release
(`.forgejo/scripts/branch-names.sh`), for a hypervisor branch build to
install; a push off main publishes nothing. The `prune branch RPMs`
workflow, dispatched with the branch, deletes moatery's RPMs from those
groups.

`tests/__init__.py` puts the checkout root on `sys.path`; test modules
import as `tests.<name>`, and `load_script()` imports the extension-less
entrypoints. `tests/test_closure.py` holds the package to be exactly the
programs' closures, with no TOML, no passwd lookup and no derived value.
