# User-Buffer Double-Fetch Finder

A Binary Ninja helper that flags the Windows validate-then-reopen double-fetch shape: two reads of
the same user-controlled memory where a check on the first read is defeated because the second read
still targets a buffer the attacker can mutate. This is the CVE-2025-55680 family (the `cldflt.sys`
minifilter TOCTOU), where a relative name is scanned for `\` and `:` on the first read and then passed
to `FltCreateFileEx2` on a second read of the same MDL-mapped user pages.

The analysis is a composition over structured facts: SSA def/use chains, memory base+offset identity,
guard dominance, sink classification, and base-pointer origin. It does not read bytes from the binary.
The same facts can be produced by this plugin from a function's High Level IL, or supplied by an
external driver (for example an orchestrator that runs the pure core on facts gathered from a Binary
Ninja MCP), so the detector runs the same way in the user interface and in a headless workflow.

## What it does

For every memory address read at least twice in a function it looks for a (validate-load, use-load,
intervening-guard) triple:

- a guard whose condition is derived from the first load's value,
- which dominates the second load,
- and the second load feeds a sink such as an open, a length, or a copy.

Each finding is classified by its user-buffer carrier (Type3InputBuffer, an ALPC or section view, an
MDL mapping over locked user pages, or a minifilter name-information buffer) and ranked. A value that
was captured into a private kernel copy before both reads, the shape of the CVE-2025-55680 fix, ranks
lowest, so an already-fixed function does not drown the report.

Every cap is reported as "at least N" so nothing is dropped silently.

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

- The plugin reports a candidate shape, not a proven race. Confirm exploitability by hand: the two
  reads must truly reach the same attacker-mutable memory, and the guard must truly gate the second
  read.
- The High Level IL extraction is a bounded static heuristic. It identifies a pointer value by its
  expression and uses High Level IL variable identity for def/use; it is not a full SSA value-set
  analysis. For the deepest results, drive the pure core with facts gathered from dataflow-slicing
  tools and supply precise base-pointer origins and carriers.
- Origin and carrier are inferred from defining calls and parameter types known to this plugin. An
  unrecognized carrier is reported as unknown and ranked between user-mutable and private-copy
  carriers.
- Indirect calls whose target cannot be resolved are not classified as sinks.

## Prior art

The double-fetch bug class is well researched; this plugin occupies the unoccupied niche of a static
detector that runs on a compiled Windows binary inside a reverse-engineering framework and keys the
same-address re-read to a dominating guard, a classified sink, and a user-mapped carrier.

- Bochspwn and Bochspwn Reloaded, Google Project Zero (Mateusz Jurczyk and Gynvael Coldwind),
  Apache-2.0, https://github.com/googleprojectzero/bochspwn and
  https://github.com/googleprojectzero/bochspwn-reloaded: full-system instrumentation that finds
  kernel double fetches and races dynamically by logging memory accesses. This plugin is static and
  runs on code the dynamic tools never execute.
- Static source and LLVM-IR double-fetch detectors on the Linux kernel: Wang et al. (USENIX Security
  2017), DEADLINE (Meng Xu et al., IEEE S&P 2018), Dr. Checker (Machiry et al., USENIX Security 2017),
  and KERAT (USENIX Security 2026). These analyze source or compiler IR, not a compiled Windows binary.
- Driver Triage (MIT, https://github.com/y637F9QQ2x/driver-triage) recovers WDM and KMDF dispatch and
  IOCTL codes and flags IOCTL buffer risks. It flags that a user pointer is read; it does not identify
  a second read of the same address, a dominating guard, a classified sink, or the carrier taxonomy.
- Dataflow Labels (MIT, https://github.com/y637F9QQ2x/dataflow-labels) propagates user-defined taint
  over Medium Level IL SSA; it does not model a validate-then-use double fetch.
- VulnFanatic (Martin Petran / Martyx00, Apache-2.0, https://github.com/Martyx00/VulnFanatic) is a
  general vulnerability-research assistant that rule-tags potentially vulnerable calls; it does not
  model a same-address double fetch.

No code from these projects is used; this implementation follows the public specifications, the
CVE-2025-55680 analyses, and the double-fetch literature cited above. This project is not affiliated
with or endorsed by Google, Vector 35, or the authors of the works named here.

## Development

Run the tests the way CI does, under each of Python 3.10 to 3.13:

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

This plugin is released under the MIT License.

Third-party material in this repository, credited with its own notice:

- `.github/workflows/release.yml` is Vector 35's sample plugin release workflow
  (`Vector35/sample_plugin`), copied unmodified; see `.github/PROVENANCE.md`.
- `tests/fake_binaryninja/` is a small stand-in for the Binary Ninja Python API
  (`Vector35/binaryninja-api`) used only by the tests; see `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
