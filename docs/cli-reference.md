# CLI command guide

Use this guide to choose an artifact before running analysis. `FILE` means an
input binary, `FUNCTION` means a discovered function name or `0x` virtual
address, and `DIR` means an output directory. Substitute real values; sample
addresses are illustrative.

## Invocation conventions

```bash
rsleigh ./sample.exe --agent-brief
rsleigh ./sample.exe --xrefs 0x140001000
rsleigh ./sample.exe 0x140001000 --card --pcode
```

- Put the binary path first. Quote paths and names containing spaces. Use
  `./` for a filename that begins with a dash.
- Use virtual addresses from the current binary's output, not file offsets or
  addresses copied from another sample. Keep hexadecimal addresses as strings
  in JSON tooling to avoid numeric precision loss.
- Run one primary mode per invocation. For example, run `--ioc` and
  `--sigcheck` separately; combining them does not run both producers.
- Modifiers apply only to the modes that document them. `--json` is not a
  universal output switch; `--limit` controls the agent brief/index, not every
  command. Agent operations reject flags outside their contract with
  `error_code: "unsupported_option"`; legacy modes may still ignore unknown flags.
- `rsleigh --help` writes usage to stdout and exits 0. Invoking `rsleigh`
  without arguments still writes usage to stderr and exits 1.
  `rsleigh --version` prints the package version; `--version --json` adds the
  linked build identity. A first argument beginning with `-` is always an
  option, so write a file named `--help` as `./--help`.
- Plain decompilation (`FILE FUNCTION...`, `--all`) exits 2 when any printed
  body stops at a branch it could not follow, such as an unrecognised jump
  table. Text output marks the function with a `// WARNING: unresolved control
  flow at ADDR` line; `--json` sets that function's `status` to `partial` and
  lists the branch in `diagnostics`.
- `--all` and multi-function decompiles run on `--jobs N` threads (default:
  one per core) and print in target order as functions finish; the output is
  the same for any thread count. `--fn-timeout SECS` stops one function's
  analysis after that long (default 10 with `--all`, `0` for none); a stopped
  function prints a comment instead of its body, gets `status: partial` with a
  `deadline` diagnostic in `--json`, and makes the run exit 2.
- `--features smt` is a Cargo build option, never an `rsleigh` runtime option.

The tables below show the supported combinations to use. They are a task guide,
not a promise that arbitrary combinations of flags compose.

## Discover supported operations

```bash
rsleigh --capabilities --json > capabilities.json
rsleigh --capabilities            # the same catalog as text
```

Discovery is target-free: it reads no binary and builds no SSA. The
`rsleigh.capabilities/v1` catalog is generated from the same typed contracts
that validate agent invocations, so an accepted flag cannot be missing from it.
Each `operations[]` entry lists its schema, generated `usage`, typed `flags`
(`kind`: switch, count, address, function, path, or text), `effects` such as
`writes_cache`, output `limits`, and runnable `examples` with their accepted
exit statuses. Placeholders are `FILE`, `FUNCTION`, and `DIR`.

Availability and quality are reported separately. `frontends[]` lists which
operations each input frontend implements; raw images and WASM list none.
`architectures[]` reports per-stage quality (`tested` or `partial`) and
dependency-query support. For example, MIPS32 and RISC-V scalar returns are
`supported`, while their call-argument selectors and helper argument binding
are `unsupported` and fail with `selection_error.code: "unsupported_root"`.

Agent failures keep `status: "failed"`, `error`, and a `command` diagnostic,
and add a stable `error_code`. Card and slice failures found during analysis
keep their own diagnostics and metrics instead of a `command` diagnostic and
still set `error_code`; for example, a deadline that stops work before the first
instruction decodes reports `execution_limit`, and a slice `selection_error`
reports `invalid_selector`:

| `error_code` | Meaning |
|---|---|
| `multiple_modes` | More than one operation was selected |
| `unknown_option` | A target-free invocation named no known operation |
| `unsupported_option` | The flag is not part of the selected operation's contract |
| `unexpected_argument` | A positional argument is not accepted here |
| `missing_value` | A flag that requires a value has none |
| `duplicate_option` | A non-repeatable flag appears more than once |
| `invalid_value` | A flag value has the wrong type or range |
| `invalid_selector` | Slice root flags do not select exactly one supported root |
| `invalid_combination` | Individually valid flags cannot be combined |
| `invalid_target` | The function target is missing, repeated, or malformed |
| `target_not_found` | No discovered function matches the target |
| `invalid_cursor` | A pagination cursor is beyond the available evidence |
| `unsupported_input` | The input frontend does not implement agent operations |
| `input_unreadable` | The binary or a referenced file cannot be read |
| `unsupported_format` | The container or architecture is not supported |
| `verification_failed` | Stored evidence failed an integrity or identity check |
| `missing_evidence` | Referenced evidence is unavailable in the store or bundle |
| `stale_revision` | The investigation changed since the expected revision |
| `requirements_unmet` | Cited evidence does not satisfy the question's requirements |
| `write_failed` | Publishing output files failed; previous output is unchanged |
| `execution_limit` | An execution limit stopped analysis before any evidence was produced |
| `analysis_failed` | Analysis could not produce any evidence |
| `command_failed` | Unclassified failure; inspect the error message |

Codes are stable; messages may change. Exit statuses are unchanged: 0 complete,
2 partial evidence, 1 failed.

## Serve operations over MCP

```bash
rsleigh --mcp        # Model Context Protocol server: JSON-RPC 2.0 on stdin/stdout
```

The server exposes the operations an agent needs first: `capabilities`,
`agent-brief`, `card`, `xrefs`, `search`, `ssa-slice`, and `verify-bundle`. Each tool's input
schema is generated from the same catalog as the CLI:

- `file` is the binary.
- `function` is the card target, and `query` is the search text.
- The mode value uses the flag name (`xrefs`, `ssa-slice`, `verify-bundle`).
- Each other flag becomes a property named after it without its dashes, such as
  `max-nodes` or `evidence-store`. Switches are booleans, counts are integers,
  and repeatable flags are arrays.

Output is always JSON. A tool result is the CLI's JSON document, delivered both
as `structuredContent` and as JSON text. `isError` is true exactly when the CLI
would exit 1. A partial result is not an error; check its `status`. Failures
carry the same `error_code` values as the CLI, and evidence records get the
same content IDs.

The server writes only protocol messages to stdout and diagnostics to stderr.
It handles one call at a time, so a cancellation notice arrives after its call
has finished and is ignored; bound work with `deadline-ms` instead.

Supported protocol revisions are 2025-11-25, 2025-06-18, 2025-03-26, and
2024-11-05. To register the server with an MCP client:

```json
{"mcpServers": {"rsleigh": {"command": "rsleigh", "args": ["--mcp"]}}}
```

## Map and select functions

These analysis modes operate on parsed PE, ELF, and Mach-O binaries.

| Question | Invocation after `rsleigh FILE` | Output / cost |
|---|---|---|
| Where should I start? | `--agent-brief --limit 5` | Capped JSON map; ranking still examines the discovered function map |
| What functions were discovered? | No extra arguments | Text address/name list |
| Where is a string used? | `--search "password"` | Matching functions; inspect xrefs next |
| Where is an API used? | `--search --api recv` | API-based function search |
| Where is a constant used? | `--search --const 0xCAFEBABE` | Constant-based function search |
| Which functions carry a behavior tag? | `--search --tag network,crypto` | Tag search; decompiles every function |
| Who refers to this function? | `--xrefs FUNCTION` | Text callers, callees, and strings |
| How do I reuse a map across turns? | `--index DIR --limit 100` | JSON generation manifest plus artifact files; more work than a small brief |
| What is the whole call graph? | `--callgraph` | JSON; whole-binary analysis, with calls recovered from pseudocode |
| What is a compact overview? | `--summary` | Text summaries; whole-binary analysis |

`--search` and `--xrefs` print text by default. With `--json` they emit
`rsleigh.search/v1` and `rsleigh.xrefs/v1`. `--api`, `--const`, and `--tag` are
mutually exclusive, and QUERY may come before or after the selector.
`--decompile` adds each match's pseudocode. Both modes decode at most the first
4,096 bytes of each function, so a call or match past that point is missed.
When any function is longer, the status is `partial` (exit 2) and
`limits.truncated_scans` counts those functions. On `--raw` input both modes
keep their raw-image text output.

Prefer the index's direct-call edges for instruction-based navigation. The
standalone call graph and analysis tags use reconstruction heuristics. Neither
captures every indirect or dynamically resolved call.

## Inspect one function

| Question | Invocation after `rsleigh FILE` | Output |
|---|---|---|
| What evidence fits in one model turn? | `FUNCTION --card --pcode` | Text; first 40 instructions and 120 P-code operations |
| What might it do? | `FUNCTION --card --pcode --decompile` | Text; adds at most 4,096 bytes of pseudocode |
| What are the decoded instructions? | `--disasm FUNCTION` | Assembly text; does not include P-code |
| What are the instruction metadata? | `--disasm FUNCTION --json` | JSON instruction array with P-code operation **counts** |
| What are the lifted semantics? | `--pcode-json FUNCTION` | `rsleigh.pcode/v2` with raw typed operations and readable text |
| What is the post-fold data flow? | `--ssa-json FUNCTION` | JSON blocks and variables with typed expressions, origins, and legacy debug strings |
| What is the full pseudocode? | `FUNCTION` | Text; no card output cap |

Cards support `--json` (`rsleigh.card/v2`) and independent
`--instruction-cursor N` / `--operation-cursor N` pagination.
`--ssa-slice FUNCTION --var ID [--max-nodes N] [--max-depth N]` returns bounded
backward expression, exact-memory, and bounded helper dependencies with unresolved boundaries.
Replace `--var ID` with `--call-site 0xADDRESS --arg INDEX`,
`--return [--at 0xADDRESS]`, or `--condition 0xADDRESS` to select by intent.
See the [selector semantics and calling-convention limits](agent-workflow.md#bounded-backward-ssa-query).
Cards and slices support `--analysis-cache DIR`, `--max-decode-instructions N`,
`--max-ssa-work N`, and cooperative `--deadline-ms N`; see
[execution limits](agent-workflow.md#limit-execution-work).
Slices also support `--max-call-depth N`, `--max-functions N`, and
`--max-traversal-work N`; defaults are 2, 16, and 100,000 respectively.
`--verify-index DIR` checks version 2 generation identity and artifact checksums.
Briefs, cards, and slices accept `--evidence`, `--evidence-store STORE`, and
`--derived-from ID` to emit or persist content-addressed evidence records;
`--export-bundle BUNDLE --evidence-store STORE [--record ID]...`,
`[FILE] --verify-bundle BUNDLE`, and `--import-bundle BUNDLE --evidence-store STORE`
move them between sessions. See [portable evidence](agent-workflow.md#portable-evidence).
`FILE --investigate DIR --question TEXT` starts a durable investigation;
`[FILE] --investigation DIR` shows it (`--handoff` for Markdown) or applies one
`--expect-revision N` update. Export it with
`FILE --export-bundle BUNDLE --investigation DIR` and import it with
`--import-bundle BUNDLE --investigation NEW_DIR`. See
[tracking questions](agent-workflow.md#track-questions-across-sessions).
Agent commands exit 0 on completion, 2 for partial evidence, and 1 on failure.
P-code/SSA JSON dumps are not capped like cards. SSA dumps retain legacy
inspection fields alongside typed expressions. Save a full-function
dump to a file, select the relevant instructions/blocks, and preserve its
address and command. See [output formats](output-formats.md).

## Compare two builds

```bash
rsleigh old.bin --compare new.bin --json                     # every uniquely named function
rsleigh old.bin --compare new.bin --pair parse --pair 0x401000:0x402000 --json
rsleigh old.bin --diff new.bin                               # legacy colored text, same model
```

`--compare NEW` emits `rsleigh.function-comparison/v1` with `--json` and text
otherwise. Pairs come from `--pair OLD[:NEW]` (a name or `0x` address per side;
a bare target names both sides; `::` in C++ names is not a separator) or, by
default, from names that are unique and not address-derived (`FUN_`, `sub_`,
...) in both binaries. Duplicate names are reported as `ambiguous`; an explicit
request that is ambiguous or missing is reported under `unresolved_requests`.
Identical body bytes may produce `suggestions` for unmatched functions, always
with `established: false`; they never become pairs. `--limit N` bounds compared
pairs (default 100, cap 10,000).

Each pair reports six dimensions as `changed`, `unchanged`, or `unknown` with a
reason:

| Dimension | Compared evidence |
|---|---|
| `bytes` | Raw bytes of the reachable body (trailing padding excluded) |
| `instructions` | Raw P-code with function-relative locations, renumbered temporaries, and mapped references |
| `calls` | Direct callees as imports, matched pairs, or shared unique symbols; indirect calls counted |
| `strings` | Strings recovered from the body's pseudocode |
| `cfg` | Block successor structure, independent of block sizes and addresses |
| `pseudocode` | Pseudocode of the reachable body with own name and address-derived labels normalized; bounded line diff |

A reference is mapped only when justified: inside the function, an import, a
matched pair, or a symbol name unique in both binaries. Equal virtual addresses
alone never identify the same function. A difference only at unmapped
references is `unknown` (`unmapped_reference`). Incompatible architectures or
calling conventions make every dimension except `bytes` `unknown`
(`incompatible_profile`). Undecodable targets, truncated bodies
(`body_truncated`), indirect jumps, unresolved indirect calls, and failed
decompilation are propagated as `unknown`; an unchanged prefix of incomplete
evidence is never `unchanged`.

The verdict combines the dimensions as follows. Only a code dimension
(`instructions`, `calls`, `strings`, or `cfg`) can make a pair `changed`. Any
`unknown` dimension keeps the verdict `unknown`. When every dimension is
established, two differences are explained in `explanation` without counting as
a change:

- Raw-byte differences: relocation.
- Pseudocode differences: the decompiler works from the same instructions plus
  context such as callee names and library signatures, so a pseudocode-only
  difference reflects that context, not a code change.

The `pseudocode` dimension still reports `changed` and its diff.

Unmatched functions are `absent` only when the other binary's inventory is
complete (an unstripped ELF symbol table); PE exports, Mach-O, and heuristic
discovery are partial, so their unmatched names are `unknown`. The result is
`partial` (exit 2) when pairs are truncated or any verdict, inventory, or
request is unresolved. Unreadable or unparseable input fails (exit 1).
Comparison is evidence comparison, not proof of semantic equivalence.

## Triage file contents

| Question | Invocation after `rsleigh FILE` | Scope / output |
|---|---|---|
| What are the hashes? | `--hashes` | Text file hashes; brief JSON also includes hashes |
| What strings look like indicators? | `--ioc --findings-ndjson` | NDJSON findings from file bytes |
| What are the IOC categories? | `--ioc --json` | One legacy aggregate JSON object |
| What Authenticode metadata is present? | `--sigcheck --json` | PE signature metadata; does not verify cryptographic validity |
| What embedded resources exist? | `--resources --json` | PE resource metadata |
| How do I extract resources? | `--resources --dump DIR` | Writes resource files; inspect diagnostics and resulting files |
| What vulnerability patterns appear? | `--vulnscan --findings-ndjson` | Heuristic findings from parsed native binaries; whole-binary analysis |
| What XOR-obscured strings appear? | `--xor-strings --json` | Aggregate JSON of candidates |

`--vulnscan --json` does not select a JSON renderer; use
`--findings-ndjson`. Signature/resource modes can report absence for non-PE
inputs; that is not an ELF or Mach-O signature verification result. See
[triage details](cli-triage.md).

## Packed code and custom VMs

Use these only after identifying candidate addresses in a parsed native binary:

```bash
rsleigh ./packed.exe main --annotate-crypto
rsleigh ./packed.exe --vm-dispatch 0x18001fc70 --findings-ndjson
rsleigh ./packed.exe --vm-classify-handlers 0x18001eb00,0x180018960 --findings-ndjson
rsleigh ./packed.exe --summarise-handlers 0x180018960 --findings-ndjson
rsleigh ./packed.exe --vm-bytecode 0x180063858:0x400 --vm-handlers handlers.json
```

Handler tables and bytecode addresses are analysis inputs; do not invent them
from a family label. These helpers identify patterns and recovered artifacts,
not a complete devirtualization. See [features](features.md) and the
[worked case study](showcase/crackme3-pyvmprotect.md).

## Solver-assisted questions

Use the executable built with SMT support and an address verified in the
function map:

```bash
target/release/rsleigh ./sample.exe --smt-candidates 0x140001000 \
  --smt-candidates-cap 16 --smt-candidates-top 5 > candidates.ndjson
```

An unresolved function name can become an empty scope and trigger a
whole-binary scan. Confirm the name/address first. The record cap limits
collected records per function; top-N is applied after collection and ranking.
Neither is a wall-clock or memory budget for the entire analysis.

See [SMT setup](smt-backend.md) and [candidate interpretation](smt-candidates.md).

## Raw firmware and WebAssembly

These use separate frontends. Do not carry native-container mode assumptions
into them.

| Input | Supported starting workflow | Important difference |
|---|---|---|
| Raw firmware | `--raw ARCH --base ADDR`, then add a function address | Text discovery / pseudocode; the native brief, index, card, P-code JSON, and SSA JSON paths do not apply |
| Segmented raw firmware | `--raw ARCH --layout LAYOUT.json` or `--segment OFFSET:SIZE:BASE[:NAME]` | Multiple load addresses in one command; discovery, search, xrefs, summary, vulnscan, and pseudocode operate per segment |
| Raw firmware container | `--container-inspect [--json]` | Detects generic TOC, ELF, LZ4, ZIP, tar, or raw layout without decompiling; schema `rsleigh.container-inspect/v1` |
| WebAssembly | List with `rsleigh FILE`, then select a listed name or `func_N` | Text reconstruction; no SLEIGH/P-code/SSA or native cards |

```bash
rsleigh ./firmware.bin --raw arm32 --base 0x08000000
rsleigh ./firmware.bin --raw arm32 --base 0x08000000 0x08001235
rsleigh ./firmware.bin --raw arm32 --base 0x08000000 --disasm 0x08000000 --json
rsleigh ./firmware.bin --raw arm32 --base 0x08000000 --json
rsleigh ./modem.bin --container-inspect --json
rsleigh ./modem.bin --raw arm32 --layout layout.json --summary
rsleigh ./modem.bin --raw arm32 --segment 0x200:0x170c:0x40000000:BOOT
rsleigh ./modem.bin --raw arm32 --segments-file layout.json --search gsm --xrefs main
rsleigh ./modem.bin --raw arm32 --layout layout.json --summary --max-functions 256
rsleigh ./modem.bin --raw arm32 --layout layout.json --vulnscan --max-functions 256 --findings-ndjson
rsleigh ./modem.bin --layout layout.json --search-file queries.tsv --max-hits 8
rsleigh ./modem.bin --raw arm32 --layout layout.json --xrefs 0x40000040 --json
rsleigh ./modem.bin --raw arm32 --layout layout.json --ioc --findings-ndjson
rsleigh ./modem.bin --raw arm32 --layout layout.json --xor-strings --json
rsleigh ./module.wasm
rsleigh ./module.wasm func_0
```

Raw `--json` schemas:

| Invocation | Schema | Contents |
|---|---|---|
| `--raw ARCH --base ADDR --json` (no function args) | `rsleigh.raw-functions/v1` | `arch`, `function_count`, `segments` (`name`, `kind`, `load_addr`, `size`), `functions` (`address`, `name`) |
| `--raw ARCH --base ADDR ADDR --json` | `rsleigh.raw-decompile/v1` | per function `address`, `name`, `size`, `params`, `return_type`, `calls`, `strings`, `complexity`, `pseudocode`, `status`, `diagnostics` |
| `--raw ARCH --base ADDR --disasm ADDR --json [--max-instructions N]` | `rsleigh.raw-disasm/v1` | per function `function`, `address`, `instructions` (`address`, `disassembly`, `length`, `pcode_ops`); default cap `2048` instructions |
| `--raw ARCH ... --xrefs ADDR --json` | `rsleigh.raw-xrefs/v1` | `target`, `call_sites`, `movw_movt`, `literal_loads`, `adr` (ARM32 only) |
| `--search-file queries.tsv [--max-hits N]` | `rsleigh.raw-search/v1` | `queries`, `matched_queries`, `total_bytes`, `hits_total`, `max_hits_per_query`, `results` (`id`, `kind`, `pattern`, `match_count`, `matches` with `match_at`, `length`, `segment`, ARM32 `refs`) |
| `--ioc --json` | native IOC JSON shape | `arch`, `binary`, `urls`, `domains`, `ips`, `emails`, `paths` |
| `--xor-strings --json` | native XOR JSON shape | `arch`, `binary`, `decoded` (`segment`, `key`, `offset`, `text`) |

An odd ARM32 address (for example `0x40000041`) selects Thumb mode; an even
address selects ARM mode. Function discovery in raw ARM32 scans prologues and
BL/BLX targets and normalizes the parity bit accordingly.

Raw architecture names: `x86-64`, `x86-32`, `aarch64`, `arm32`, `mips32`,
`riscv64`. The example odd ARM32 address carries the Thumb mode bit; use the
mode established for your target. The base and ISA are caller-supplied facts,
not autodetected guarantees.

A layout file uses schema `raw-segments/v1` and lists `segments` with `name`,
optionally `file` (relative to the layout file), `file_offset`/`source_offset`,
`load_addr`, `size`, and `kind` (`code`, `data`, `nv`, `metadata`, `toc`).
Metadata, TOC, and NV segments are skipped by code discovery and analysis.
Segment specs with four colon-separated fields add a segment name. Invalid
layout files, escaping paths, out-of-range segments, and unknown architectures
exit non-zero.

`--container-inspect` reports container `format` (`generic_toc`, `elf`, `lz4`,
`zip`, `tar`, or `raw`), optional `vendor`, file `size` and `sha256`, header
size, parsed entries, usable file-backed segments, entry points, and warnings.
For generic TOC containers, entries are 32-byte records (12-byte ASCII tag plus
five little-endian `u32` offset/load/size/checksum/flags values) terminated by
an all-zero entry. The output schema is `rsleigh.container-inspect/v1`.

Batch search (`--search-file`) compiles all queries into Aho-Corasick
automata and scans each scannable segment once. Query lines are either
`kind<TAB>id<TAB>query` or a bare string (kind `string`, generated id). Blank
lines and lines starting with `#` are skipped. Binary query kinds
(`sha256`, `sha1`, `md5`, `cert_sha256`, `cert_sha1`, `cert_md5`, `binary`)
take an even-length hex string (at least 8 hex digits, optional `0x` prefix)
and match exact bytes. `const` takes a hex integer and matches its
little-endian 32-bit or 64-bit representation. Every other kind is matched as
ASCII case-insensitive text (minimum length 2). Identical patterns are
deduplicated per `(binary, kind, normalized)`; distinct kinds and binary vs
text queries with the same spelling are kept separate. `toc`, `metadata`, and
`nv` segments are skipped. Each query keeps only a bounded deterministic
sample of up to `--max-hits N` (default `8`) match sites while still reporting
the full `match_count`; on ARM32 the sampled matches include resolved static
data-reference sites (`movw_movt`, `ldr_lit`, `adr`) within a 64-byte window.
`--search-file` works with `--layout` alone (architecture taken from the
layout file) as well as with `--raw ARCH --base ADDR` or a native binary.

Raw `--summary` and `--vulnscan` process at most `--max-functions N` discovered
functions (default `512`) per invocation and print a note to stderr when the
discovered function list exceeds the limit, so very large firmware images
produce deterministic bounded work. Omit the option (or pass `0`) to use the
default; pass a larger value explicitly to scan more candidates. Raw
`--vulnscan` accepts `--addresses A,B,...` or `--address-file FILE` to resolve
requested addresses to enclosing discovered functions and bound the scan to
them. Raw `--vulnscan` also reports high-entropy section anomalies (segments
larger than 256 bytes with Shannon entropy above 7.5 bits/byte; `MED` above
7.9 bits/byte, otherwise `LOW`). Raw `--ioc --findings-ndjson` emits
`rsleigh.finding/v1` records with kinds `ioc.url`, `ioc.ipv4`, `ioc.domain`,
`ioc.path`, and `ioc.email`.

The raw path is a separate text/JSON analysis frontend; native-container
contracts (`--card`, `--pcode-json`, `--ssa-slice`, index/cache options) do
not apply. Use the native-container options only on PE/ELF/Mach-O inputs. For
other raw questions without a dedicated raw mode, use the
[Rust decoder API](../README.md#embed-in-rust) with explicit
architecture/context, or another verified decoder. Raw `--xrefs` is ARM32-only;
consult the [architecture matrix](architectures.md) before interpreting it.

## UEFI firmware analysis

`rsleigh` also integrates pure-Rust UEFI firmware analysis (`_FVH` volumes,
FFS2/FFS3 files, LZMA-Custom / LZMAF86 + x86 BCJ / AMD ZLIB `ce3233f5`
decompression, embedded `_FVH` probes, AMD `$PSP`/`$PL2` directories, Phoenix
LZHUF/Option-ROMs, AMI `NVAR`/`StdDefaults`, HII IFR + String packages, and
native PE32/PE32+/TE module decompilation):

```bash
rsleigh ./firmware.rom --uefi-inspect --json
rsleigh ./firmware.rom --uefi-nvram --diff-with ./newer.rom --json
rsleigh ./firmware.rom --uefi-hii --match XHCI --json
rsleigh ./firmware.rom --uefi-extract ./extracted --phase PEI --match Fch --json
rsleigh ./firmware.rom --uefi-decompile ./decompiled --phase DXE --limit 50 --no-decompile --json
rsleigh ./firmware.rom --uefi-gpio --json
rsleigh ./firmware.rom --uefi-gpio --platform alderlake-fsp --json
rsleigh ./firmware.rom --uefi-gpio --platform skylake-fsp --json
rsleigh ./firmware.rom --uefi-gpio --platform coffeelake-fsp --json
rsleigh ./firmware.rom --uefi-gpio --platform amd-sb800 --json
rsleigh ./firmware.rom --firmware-params --json
```

Schemas emitted: `rsleigh.uefi-inspect/v1`, `rsleigh.uefi-nvram/v1`,
`rsleigh.uefi-hii/v1`, `rsleigh.uefi-extract/v1`,
`rsleigh.uefi-decompile/v1`, `rsleigh.uefi-gpio/v1`, and `rsleigh.firmware-params/v1`. Supported flags across UEFI modes include `--json`,
`--diff-with`, `--match`, `--phase`, `--limit`, `--no-decompile`, `--uefi-gpio`, `--platform`, and `--firmware-params`.

`--uefi-gpio` (`--platform auto|alderlake|amd-sb800|intel-pch|<gen>-fsp`) reports either
Alder Lake DW0 tables (`alderlake`), Intel FSP 12-byte `GPIO_INIT_CONFIG`
chains (`<gen>-fsp`), AMD ACPI MMIO/APCB evidence (`amd-sb800`), or legacy Intel PCH vendor stock pin tables (`gpio_tables`, SBPEI-style `sparse_override`/`full_96`) plus literal/module evidence (`intel-pch`). For
`amd-sb800`, the output includes `modules_scanned`, `decoded_instructions`,
`mmio_accesses`, `helper_calls`, `gpio_pins`, `iomux_pins`,
`banked_gpio_pins`, `remote_gpio_pins`, `smi_registers`, `agesa_tables`, and
`apcb_blocks`: AMD APCB v2 (`0x20`/header `0x20`) and v3 (`0x80`/header `0x30`)
containers with their sub-blocks (including the real-world `DFG ` tag and
4-byte `BCBA` markers) and parsed `TOKN` token entries (`group_id`,
`token_type`, `size`, `flags`, hex `payload_preview`). In `auto` mode, images
carrying APCB blocks or `Amd`/`Fch`/`Apcb`/`Cpm` module names are routed
directly to `amd-sb800`, skipping the Intel Alder Lake and FSP scanners; scans
prefilter executable sections for `0xFED8xx` immediates so unrelated modules
are skipped (reported as a limitation count).

`--uefi-autoport [--platform auto|intel-pch|intel-fsp|alderlake|amd-sb800|<gen>-fsp] [--coreboot-gpio FILE] [--coreboot-board FILE|DIR] --json` emits `rsleigh.uefi-autoport/v1`, reconstructing generic vendor stock state into normalized per-pin records (`FieldState` tri-state with `mode`/`direction`/`level`/`invert`/`blink`/`reset`/`interrupt`/`trigger`/`pull`/`sense`), replaying deterministic register writes (legacy PCH `setup_pch_gpios()` order, Lynx Point LP `setup_pch_lp_gpios()` conf0/conf1 offsets with aggregated unmapped-bit and vendor-offset warnings, or AMD MMIO helper/access replay) as `register_trace`, extracting `firmware_params` (VBT/HDA/SMBIOS/FSP summary), and optionally parsing any coreboot `gpio.c` (`--coreboot-gpio FILE`: legacy `pch_gpio_map` bitfields, `mainboard_lp_gpio_map`/`LP_GPIO_*`, Intel `PAD_CFG_*`/raw `_PAD_CFG_STRUCT*`, AMD `soc_amd_gpio` `PAD_*`/`PAD_CFG_STRUCT`) plus coreboot board metadata (`--coreboot-board FILE|DIR`: `Kconfig`, `Kconfig.name`, `board_info.txt`, `devicetree.cb`, `hda_verb.c`, `data.vbt`) to produce `coreboot_audit` with proved vendor-vs-coreboot mismatch findings (`confidence: proved`, pin/pad/field/vendor/coreboot values, related report links). Sparse override tables are RMW deltas over unlisted/prior state; unlisted pins stay `Unknown` and are counted as `unresolved_pins` rather than false mismatches. When multiple PCH tables exist, `id` is qualified as `GPIO_<n>@<table_kind>` to keep IDs unique; legacy audit field applicability follows coreboot autoport semantics (direction only when both sides are GPIO, level/blink only for GPIO outputs, invert only for GPIO inputs), and a vendor `full_96` table alongside `sparse_override` stays unresolved against an LP coreboot map because the vendor selects it only for LP mobile LPC IDs. Exit 0 when pins or firmware structures were reconstructed, 2 for partial.

`--firmware-params --json` emits `rsleigh.firmware-params/v1` with literal
observations of VBT (`$VBT ...` + `BIOS_DATA_BLOCK`), HDA 4-word verb tables
(pin config `0x71c..0x71f`, subsystem `0x720..0x723`, reset `0x7ff`), HDA codec
IDs near kept tables (candidate words directly adjacent to a `0xffffffff`
sentinel are rejected), SMBIOS/DMI entry points and board/model strings, and
Intel FSP `FSPH` INFO_HEADER records (`component_type` FSPT/FSPM/FSPS decoded
from `component_attribute >> 12`, release/official flags from bits 0/1).
Only contiguous HDA verb tables with at least 3 pin groups and a subsystem or
reset group are kept; isolated constants and random 32-bit patterns are
discarded. Exits 0 when any structure is found, 2 (`status: partial`) when no
valid structure is detected; `limitations` lists empty categories.

## Coreboot firmware analysis

`rsleigh` parses coreboot flash images containing an FMAP (`__FMAP__`) and/or
CBFS (`CBRO` master header, `LARCHIVE` entries):

```bash
rsleigh ./coreboot.rom --coreboot-inspect --json
```

Schema emitted: `rsleigh.coreboot-inspect/v1`. It reports FMAP version, base,
size, and named areas (`offset`, `size`, flags); the CBFS master header and
file entries with type names, data offsets, lengths, attributes (compression,
hash, alignment, position), and decoded metadata. `--json` selects JSON output.
Agent-driven `--coreboot-inspect --json` runs through the same versioned schema
and exits 0 when the requested structures are present, or 2 when the image is
not a recognized coreboot container.

Implementation notes (CBFS v2, as written by `cbfstool`):

- The CBFS master header (`CBRO`, magic `0x4F524243`) and the `cbfs_file`
  entries (`LARCHIVE`) store `len`, `type`, `attributes_offset`, `offset`
  (and attribute `tag`/`len`/values) big-endian. The master header is located
  via the signed 32-bit end-relative pointer in the final 4 bytes of the image.
- The master header's `offset` field points at the first entry (the
  `cbfs master header` file itself on modern images); entries are walked by
  `align_up(entry + file.offset + file.len, header.align)`.
- Type names follow `cbfstool`: `bootblock`, `cbfs header`, `stage`,
  `simple elf`, `raw`, `cmos_layout`, `null` (`0xffffffff`), `deleted` (`0`).
