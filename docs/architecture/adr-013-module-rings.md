# ADR-013: Module rings and the direction of imports

- **Status:** Accepted
- **Date:** 2026-12-27
- **Decision owners:** Olympus maintainers
- **Roadmap:** `ARCH-2`
- **Supersedes / depends on:** extends ADR-002 from Athena to every module

> **Non-binding** unless stated: only the security invariants listed under
> *Security consequences* are requirements.

## Context

Athena is split into `domain`, `application`, `ports` and `adapters`. The other modules are
smaller and keep their logic, their I/O and their command file side by side. That is
readable, but nothing said which file could import which, and four imports pointed the wrong
way: the shared kernel imported the stores of other modules, the engagements imported the
scanner catalogue for the risk classes, Argus imported the integrations for its checks, and
the job engine imported a command file to look at the host.

## Decision

Each source file belongs to one ring, given by its path:

| Ring | What it holds | Where |
| --- | --- | --- |
| `core` | shared contracts, policies, errors and vetted helpers | `core/`, `ai/` |
| `capability` | one kind of work: discovery, detection, evidence, reports | the module packages |
| `orchestration` | running engines and assessments made of several steps | `athena/`, `engines/`, `integrations/`, `themis/` |
| `surface` | what a person or client uses, and the code that joins the parts | `cli.py` files, `tui/`, the Themis API and Web files, `scopes/`, catalogues |

1. An import points to the same ring or inwards. Exceptions are listed by name with a reason.
2. Below the surfaces, only the declared **adapters** open sockets, processes or databases.
   Everything else receives data or a port and can be tested without them.
3. Typer, FastAPI, Textual and similar frameworks appear only in the surfaces.
4. A module is split into `domain/application/ports/adapters` folders when it coordinates
   several steps or stores, as Athena does. A module made of a few functions is not split
   for symmetry: its adapters are named instead.

## Security consequences

The adapter list is the list of places where Olympus can reach the network, start a program
or write a database. A new one cannot appear without a change to that list in review. Every
adapter still enforces scope and authorization by itself.

## Alternatives rejected

- **Four folders in every module.** About 150 files moved, and most modules would have one
  file per folder. The rule that matters is the direction, which the check enforces.
- **An import-linter dependency.** The check needs one page of standard-library code.

## Migration and rollback

`core.risk` now holds the risk classes and `core.diagnostics` the environment checks;
`engines.host` describes the host; `restore_drill` left the kernel. No command, contract or
stored file changed. Rolling back means moving four files.

## Verification criteria

`tests/unit/test_layer_map.py` reads the real imports of every file and fails on an outward
import, an undeclared adapter, a framework below the surfaces or a package without a ring.
