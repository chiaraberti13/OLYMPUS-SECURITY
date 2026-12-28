# Engine resource budgets

The engine manifest states a runtime request. The deployment sandbox remains
the security ceiling. Olympus never raises `RLIMIT_AS`, a container limit, or a
policy bound to satisfy a manifest. A reviewed requirement above the configured
ceiling is refused before target resolution and names the setting that must be
reviewed by the operator.

When an interface omits timeout and deadline, `ThemisApplicationService` uses
the reviewed engine timeout through one shared resolver. This covers direct
CLI execution, jobs submitted by API or Web, and workers. An explicit CLI value
remains explicit. Estimated values do not change runtime defaults.

## Checks before a live run

Before any contact with the target, the same resolver refuses the run when:

1. the reviewed address space is above `THEMIS_SANDBOX_MEMORY_BYTES`;
2. the reviewed **resident** memory (`min_resident_bytes`) is more than what is free. "Free" is
   the smaller of `MemAvailable` on the host and the room left under the cgroup v2 limit of
   the container;
3. less than 16 MiB are free in the temporary directory.

A measure the system does not offer (macOS, Windows, no cgroup limit) is skipped, never
guessed. The check describes the moment before the scan: it cannot promise that other programs
will not take the memory later. A refused job ends as `failed` and says what was missing.

## Named profiles

A manifest may offer other reviewed ways to run its engine under `[[adapter.profiles]]`. A
person chooses a name; the arguments are fixed in the manifest, so no interface accepts free
flags. The default is always the full run.

| Engine | Profile | What changes |
| --- | --- | --- |
| nuclei | `quick` | Only templates rated high or critical (`-severity high,critical`) |

Choose it with `--engine-profile quick` on `themis run`, `themis preview` and
`themis jobs submit`, with `engine_profile` in the API, or in the advanced options of the Web
form. A profile finds less than the full run. `quick` has not been measured separately, so it
keeps the memory and the timeout of the full set.

## Current engines

| Engine | Profile | Timeout | Confidence | Minimum address space |
| --- | --- | ---: | --- | ---: |
| arjun | network-heavy | 300 s | measured | 2 GiB `RLIMIT_AS` |
| commix | network-heavy | 300 s | measured | 2 GiB `RLIMIT_AS` |
| dalfox | network-heavy | 300 s | measured | 2 GiB `RLIMIT_AS` |
| dirsearch | network-heavy | 600 s | measured | 2 GiB `RLIMIT_AS` |
| httpx | light | 300 s | measured | 2 GiB `RLIMIT_AS` |
| katana | network-heavy | 300 s | measured | 2 GiB `RLIMIT_AS` |
| nikto | network-heavy | 600 s | measured | 2 GiB `RLIMIT_AS` |
| nmap | network-heavy | 600 s | measured | 2 GiB `RLIMIT_AS` |
| nuclei | network-heavy | 1200 s | measured | 4 GiB `RLIMIT_AS` |
| sqlmap | network-heavy | 600 s | measured | 2 GiB `RLIMIT_AS` |
| testssl | light | 600 s | measured | 2 GiB `RLIMIT_AS` |
| wafw00f | light | 300 s | measured | 2 GiB `RLIMIT_AS` |
| wapiti | network-heavy | 600 s | measured | 2 GiB `RLIMIT_AS` |
| whatweb | light | 300 s | measured | 2 GiB `RLIMIT_AS` |
| wpscan | network-heavy | 600 s | estimated | — |
| xsstrike | network-heavy | 300 s | measured | 2 GiB `RLIMIT_AS` |

API-only engines have no local process profile. Estimated values remain
planning data and keep the legacy runtime default of 300 seconds until a
measurement is reviewed.

## Measurement sweep (TOOLS-5, 2026-12-28)

Fourteen engines were measured together against the `labs/l3` target with
`labs/l3/measure.sh`: each engine binary was run with its adapter's real argv
inside the pinned scanner image, as uid 10001 on a scope-only network, under
`RLIMIT_AS = 2 GiB`. Every one completed; wall time ranged from under a second
(wafw00f, katana, commix) to 53 s (testssl), and peak resident memory from ~24 MB
(testssl) to ~252 MB (httpx). Each manifest now carries machine-readable
`[adapter.measurement]` metadata and `min_resident_bytes`. The environment was
Linux x86_64, 4 vCPU, ~16 GiB RAM. `wpscan` stays an estimate: its live review
needs a real WordPress instance and an API token.

## Nuclei measurement

The manifest carries the machine-readable measurement metadata. The reviewed
run used nuclei `v3.11.1`, nuclei-templates commit
`95131c8dd920db77a5e86e72fe2d2a3e5ca37d2d`, Linux x86_64, 4 vCPU and 15 GiB
RAM on 2026-11-03. It exercised the full pinned set of 14,104 templates against
a loopback HTTP target as the unprivileged sandbox user.

The three memory quantities have different meanings:

- `RLIMIT_AS` limits virtual address space. At 2 GiB the Go runtime failed in
  about five seconds. At 4 GiB and 8 GiB the run completed.
- Peak resident memory was about 0.9 GiB. RSS does not replace the virtual
  address-space check because the Go runtime reserves substantially more memory
  than it keeps resident.
- The container or cgroup memory limit is an independent outer ceiling. It must
  be at least as restrictive as the deployment policy intends and high enough
  for the measured workload. Olympus does not infer it from RSS or change it.

The sandboxed wall time was 415–422 seconds, compared with about 365 seconds
without the sandbox. The 1200-second timeout leaves bounded headroom for network
latency. These measurements describe one environment and are not universal
performance guarantees.

Remeasure whenever the engine pin, data pin, operating system, architecture,
CPU allocation, RAM allocation, sandbox, template selection, or target profile
changes. Record the new environment in `[adapter.measurement]` and set
`reviewed = true` only after the evidence has been checked.
