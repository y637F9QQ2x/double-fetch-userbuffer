# User-Buffer Double-Fetch Finder

A Binary Ninja helper that flags the Windows validate-then-reopen double-fetch shape: two reads of
the same user-controlled memory where a check on the first read is defeated because the second read
still targets a buffer the attacker can mutate. This is the CVE-2025-55680 family (the `cldflt.sys`
minifilter TOCTOU), where a relative name is scanned for `\` and `:` on the first read and then passed
to `FltCreateFileEx2` on a second read of the same MDL-mapped user pages.

The detector works over facts about one function: SSA def/use chains, memory base+offset identity,
guard dominance, sink classification, and base-pointer origin. It does not read bytes from the binary.
In Binary Ninja the plugin derives these facts from the function's High Level IL. Another program can
supply them instead: the `double-fetch-userbuffer.scan` tool of
[bn-orchestrator-mcp](https://github.com/y637F9QQ2x/bn-orchestrator-mcp) passes its own record to the
pure core (`double_fetch_userbuffer.core.analyze_function`). The record's keys (`ssa_defuse`,
`mem_accesses`, `guards`, `sinks`, `base_origin`, `carriers`) are described in
`double_fetch_userbuffer/core/model.py`.

## Detection rule

For every memory address read at least twice in a function, the detector looks for a (validate-load,
use-load, intervening-guard) triple where all of these hold:

1. A guard's condition is derived from the first load's value.
2. The guard dominates the second load.
3. The second load feeds a sink: an open by name (`FltCreateFileEx2`, `ZwCreateFile`,
   `ObOpenObjectByName` and similar), a copy (`memcpy`, `RtlCopyMemory`), or an allocation size
   (`ExAllocatePool2`, `ExAllocatePoolWithTag`).

Each finding is classified by its user-buffer carrier (Type3InputBuffer, an ALPC or section view, an
MDL mapping over locked user pages, or a minifilter name-information buffer) and sorted into one of
four rank bands, highest first:

1. A user-mode base pointer on a user-mutable carrier.
2. A user-mode base pointer on an unrecognized carrier.
3. A user-mode base pointer captured into a kernel copy before both reads (a METHOD_BUFFERED
   SystemBuffer, or a private pool or stack copy as in the CVE-2025-55680 fix).
4. A base pointer that does not come from user mode.

With `double_fetch_userbuffer.userBuffersOnly` on (the default), only the first band is reported.

## Installation

Install via the Extension Manager (Plugins > Manage Extensions), or clone this repository into your
user plugins folder (Plugins > Open Plugin Folder).

## Usage

The commands live under `Plugins > User-Buffer Double-Fetch Finder`:

- `Find Double Fetches in This Function` analyzes the current function and shows a report of the
  validate-then-reopen triples it found, ranked most suspicious first.
- `Scan All Functions for Double Fetches` runs the same analysis across every function of the view as
  a cancellable background task and shows one combined report.

## Settings

Settings are under `Settings > User-Buffer Double-Fetch Finder`:

| Key | Title | Meaning |
| --- | ----- | ------- |
| `double_fetch_userbuffer.userBuffersOnly` | User buffers only | Report only double fetches whose base pointer is a user-mapped carrier. Off also lists private-copy and non-user bases, ranked lower. |
| `double_fetch_userbuffer.maxFunctions` | Maximum functions per scan | Upper bound on the functions a whole-view scan analyzes before it stops. |

## Limitations

- The plugin reports a candidate shape, not a proven race. Confirm by hand that both reads reach the
  same attacker-mutable memory at run time and that the guard decides whether the second read runs.
- The High Level IL extraction is a bounded static heuristic. It identifies a pointer value by its
  expression and uses High Level IL variable identity for def/use; it is not a full SSA value-set
  analysis. A caller with more precise dataflow facts can pass its own record to the core, with exact
  `base_origin` and `carriers` entries.
- Origin and carrier are inferred from defining calls and parameter types known to this plugin. An
  unrecognized carrier is reported as unknown. Its findings rank between user-mutable carriers and
  kernel copies, and `double_fetch_userbuffer.userBuffersOnly` hides them.
- Indirect calls whose target cannot be resolved are not classified as sinks.
- The work per scan is capped: `double_fetch_userbuffer.maxFunctions` functions per whole-view scan
  (default 20000), 200000 IL nodes and 64 levels of nesting per function walk, 4096 read pairs per
  address, 8000000 read pairs per function, and 4096 listed findings per function. A cap that is hit
  adds a note to the report, for example "at least 4096 double-fetch triples (only the first 4096 are
  listed)".

## Prior art

The double-fetch bug class is well researched. This plugin is a static detector for compiled Windows
binaries inside Binary Ninja that keys a same-address re-read to a dominating guard, a classified
sink, and a user-mapped carrier.

- Bochspwn and Bochspwn Reloaded, Google Project Zero (Mateusz Jurczyk and Gynvael Coldwind),
  Apache-2.0, https://github.com/googleprojectzero/bochspwn and
  https://github.com/googleprojectzero/bochspwn-reloaded: full-system instrumentation that finds
  kernel double fetches and races dynamically by logging memory accesses. This plugin adds a static
  check over a function's High Level IL.
- Static source and LLVM-IR double-fetch detectors on the Linux kernel: Wang et al. (USENIX Security
  2017), DEADLINE (Meng Xu et al., IEEE S&P 2018), Dr. Checker (Machiry et al., USENIX Security 2017),
  and KERAT (USENIX Security 2026). These analyze source or compiler IR. This plugin works on a
  compiled Windows binary.
- Driver Triage (MIT, https://github.com/y637F9QQ2x/driver-triage) recovers WDM and KMDF dispatch and
  IOCTL codes and flags IOCTL buffer risks. This plugin adds a check for a second read of the same
  address, keyed to a dominating guard, a classified sink, and the carrier taxonomy.
- Dataflow Labels (MIT, https://github.com/y637F9QQ2x/dataflow-labels) propagates user-defined taint
  over Medium Level IL SSA. This plugin adds a validate-then-use double-fetch check.
- VulnFanatic (Martin Petran / Martyx00, Apache-2.0, https://github.com/Martyx00/VulnFanatic) is a
  general vulnerability-research assistant that rule-tags potentially vulnerable calls. This plugin
  adds a static same-address re-read check keyed to a dominating guard and a classified sink.

No code from these projects is used; this implementation follows the public specifications, the
CVE-2025-55680 analyses, and the double-fetch literature cited above. This project is not affiliated
with or endorsed by Google, Vector 35, or the authors of the works named here.

## Development

Run the tests under each of Python 3.10 to 3.13 (the matrix in `.github/workflows/ci.yml`):

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

The core modules carry at least 90 percent line and branch coverage (enforced by `fail_under`).

Opt-in test variables (skipped by default):

| Variable | Effect |
| -------- | ------ |
| `BN_PYTHON_DIR` | Point `tests/test_api_conformance.py` at a Binary Ninja install's `python` directory to check the API surface against the real sources. |
| `DOUBLE_FETCH_USERBUFFER_PERF` | Enable the opt-in wall-clock budget assertion in `tests/test_perf.py` (off by default so shared CI runners never fail on timing; the bounded-work checks in that file always run). |

## License

Third-party material in this repository, credited with its own notice:

- `.github/workflows/release.yml` is Vector 35's sample plugin release workflow
  (`Vector35/sample_plugin`), copied unmodified; see `.github/PROVENANCE.md`.
- `tests/fake_binaryninja/` is a small stand-in for the Binary Ninja Python API
  (`Vector35/binaryninja-api`) used only by the tests; see `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
