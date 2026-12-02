# StaticPE

**Offline, static-only triage for PE, ELF, Mach-O, and text scripts.**

StaticPE parses an executable or script, builds a structured evidence trail, and turns it into a repeatable `0-100` verdict: **clean**, **suspicious**, or **likely-malicious**. It never runs the sample, never opens a socket, and never needs an API key.

```text
$ staticpe triage tests/fixtures/sample_upx.elf
Verdict  : SUSPICIOUS (41/100)
...
+22  PACKER            Packer fingerprint: UPX
+8   SEC-HIGH-ENTROPY  High-entropy load segment
+6   ELF-NO-SECTIONS   No ELF section headers
+5   STR-URL           http://upx.sf.net
```

The name is historical. The tool now covers four input families:

| Format | Typical inputs | Parser |
|---|---|---|
| Windows PE | `.exe`, `.dll`, `.sys` | `pefile` |
| Linux/Unix ELF | executables, shared objects, PIE binaries | Python `struct` |
| macOS Mach-O | thin and universal (`fat`) executables and dylibs | Python `struct` |
| macOS `.app` | application bundles with `Contents/Info.plist` | `plistlib` + Mach-O parser |
| Text scripts | shell, Python, PowerShell, JavaScript, Perl, Ruby, PHP, AppleScript, batch, VBS/WSH | decode + static pattern matching |

---

## Why this exists

A recruiter or analyst should be able to point StaticPE at a file and get the same answer twice: hashes, headers, section geometry, import capabilities, strings, packer fingerprints, format-specific heuristics, a weighted score, ATT&CK techniques, and a kill-chain view. It is deliberately small, deterministic, and auditable:

- **Pure static analysis** - files are parsed as bytes. Nothing is executed.
- **No network** - no HTTP client, no telemetry, no key requirements.
- **Deterministic** - findings are sorted, output does not include wall-clock time, and timestamp checks use fixed constants.
- **Minimal dependencies** - `pefile` for PE; ELF, Mach-O, and scripts use the standard library. `pytest` is development-only.
- **Single install** - `pip install .` provides the `staticpe` command.
- **No GUI** - console, JSON, and Markdown.
- **Format-aware reports** - one schema for every format, plus `format_specific` details.

---

## Install

Python **3.11+** is required.

```bash
python3.11 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install .
```

For development and tests:

```bash
pip install -e ".[dev]"
pytest
```

Run without installing:

```bash
PYTHONPATH=src python -m staticpe triage tests/fixtures/sample.elf
```

---

## Usage

```bash
staticpe triage <path> [--json] [--report out.md]
```

| Command | What it does |
|---|---|
| `staticpe triage sample.exe` | Table-based console report. |
| `staticpe triage sample.elf --json` | Full structured result on stdout. |
| `staticpe triage sample.macho --report report.md` | Console report plus Markdown with ATT&CK and kill-chain tables. |
| `staticpe triage script.sh --json --report script.md` | JSON on stdout and Markdown on disk. |
| `staticpe triage Demo.app` | Bundle metadata plus full analysis of `Contents/MacOS/<executable>`. |
| `staticpe --version` | Tool version and schema. |

Exit codes:

| Code | Meaning |
|---|---|
| `0` | Analysis completed. The verdict may be clean, suspicious, or malicious. |
| `2` | Bad input: missing file, directory, unreadable file, or unsupported/corrupt format. |

The JSON document is intentionally complete. It contains the same hashes, headers, section table, import groups, indicators, packer matches, scored reasons, ATT&CK rows, and kill-chain rows shown elsewhere. Top-level `file.format` identifies `pe`, `elf`, `macho`, or `script`; `format_specific` carries parser-specific details. The current schema version is **2.0**.

---

## Analysis model

Every stage returns structured data plus zero or more `Finding` objects. A finding carries an id, stage, severity, integer weight, human explanation, evidence list, ATT&CK techniques, and a kill-chain stage.

Common stages:

| Stage | What it does | Output |
|---|---|---|
| Hashes | MD5, SHA1, SHA256; PE imphash when applicable | Pivot keys |
| Headers | Format/header metadata, security posture, signature presence | Normalised `headers` document |
| Sections | Section/segment table, entropy, `R/W/X` flags | Normalised `sections` document |
| Imports | Dynamic symbols grouped into capabilities | `imports` document plus findings |
| Strings | ASCII/UTF-16 extraction, URLs, IPs, domains, paths, shell commands | `strings` document plus findings |
| Packers | Format-specific packer/compiler fingerprints | `packer` document plus optional finding |
| Scoring | Additive weighted score, floor/cap, reason trail | `scoring` document |
| Mapping | ATT&CK and kill-chain views derived from findings | `attack`, `kill_chain` |

A stage failure is isolated: the orchestrator records a diagnostic and keeps the rest of the report. A completely unparsable input exits with code `2`.

---

## Format detection

Detection order:

1. `MZ` -> Windows PE
2. `\x7fELF` -> ELF
3. Thin or universal Mach-O magic -> Mach-O
4. `#!` shebang, known script extension, or high-printable text -> script
5. Otherwise -> unsupported

Scripts are decoded as UTF-8, UTF-16LE/BE with BOM, or Latin-1. They are never sourced, executed, or imported.

---

## Windows PE

PE parsing uses `pefile` and keeps the original stage structure.

| Area | Signals |
|---|---|
| Headers | Machine, timestamp, subsystem, entry point, image base, linker version, Rich header, Authenticode directory presence. |
| Sections | Shannon entropy, RWX combinations, raw/virtual size mismatch, packer-style names, entry point outside code, excessive section count. |
| Imports | Process injection, persistence (registry/service), credential access, anti-analysis, execution, and networking capabilities. |
| Strings | URLs, IPs, domains, Windows paths, registry keys, PowerShell command lines. |
| Packers | UPX, MPRESS, ASPack, Themida, VMProtect, Petite, NsPack, RLPack, Enigma, plus compiler fingerprints. |

Important PE notes:

- A signature table is reported but **not validated**. It earns only a small mitigation.
- Compile-timestamp checks use a fixed plausibility window so output does not drift with the calendar.
- imphash is empty for non-PE formats and for PE files with no usable import table.

---

## Linux/Unix ELF

ELF32 and ELF64, both endiannesses, are parsed directly from bytes.

Collected data:

- ELF type, machine, bits, endianness, OS ABI, entry point, PIE/NX.
- Program headers and load segments.
- Section table with names, flags, offsets, sizes, and Shannon entropy.
- Dynamic section: needed libraries, SONAME, RPATH, RUNPATH, build ID.
- Dynamic symbols and exported symbols.
- Interpreter.
- Security posture: PIE, NX, RELRO, stack canary, fortify, setuid/setgid mode bits.
- Packer and compiler fingerprints.
- Imported symbol capabilities.

Scored ELF heuristics:

| Finding | Weight | Why it matters |
|---|---:|---|
| `SEC-RWX` | +10, +2 per extra (cap +4) | Writable and executable memory is useful for injection and packers. |
| `SEC-HIGH-ENTROPY` | +8, +4 per extra (cap +8) | Compressed or encrypted sections/load segments. |
| `ELF-NO-SECTIONS` | +6 | Program headers but no section table; common for stripped release binaries and packers. |
| `ELF-RPATH` | +5 | Relative or writable runtime library paths can enable library hijacking. |
| `ELF-TEXTREL` | +4 | Text relocations defeat read-only code assumptions. |
| `ELF-INTERP` | +2 | Unusual or writable interpreter paths. |
| `FILE-SETUID` | +8 | Setuid/setgid mode is high risk outside a small set of system utilities. |
| `PACKER` | +22/+12/+5 | Packer fingerprint confidence. |
| Capability imports | 5-20 | Process injection, credential access, networking, execution, anti-analysis, persistence. |
| String indicators | 3-16 | URLs, IPs, domains, Unix paths, shell commands. |

`SEC-HIGH-ENTROPY` is suppressed for debug/compressed metadata such as `.gnu_debugdata` where appropriate. A stripped release binary is not automatically malicious: the score is additive and visible.

---

## macOS Mach-O

Thin and universal (`fat`) Mach-O files are supported. Universal files are parsed slice by slice and then combined.

Collected data:

- 32-bit and 64-bit Mach-O, both endiannesses.
- CPU type, file type, flags, PIE, stack-execution flag.
- Load commands and `LC_SEGMENT` / `LC_SEGMENT_64`.
- Segments and sections with addresses, sizes, flags, protections, and entropy.
- `LC_MAIN` entry point mapping.
- `LC_SYMTAB` imports and exports, with Mach-O leading underscores normalised.
- Dylibs, weak/reexported/upward dylibs, RPATH, dynamic linker.
- UUID, build version, minimum OS, SDK.
- Code-signature presence, encryption info.
- Fat architectures and per-slice metadata.

Scored Mach-O heuristics:

| Finding | Weight | Why it matters |
|---|---:|---|
| `SEC-RWX` | +10, +2 per extra (cap +4) | Writable and executable Mach-O memory. |
| `SEC-HIGH-ENTROPY` | +8, +4 per extra (cap +8) | Compressed or encrypted sections, excluding linker/debug data. |
| `MACHO-RPATH` | +5 | Relative or writable runtime library search path. |
| `MACHO-DYLIB` | +5 | Dylib loaded from a relative or writable location. |
| `MACHO-NO-PIE` | +4 | Main executable is not position-independent. |
| `MACHO-EXECSTACK` | +6 | `MH_ALLOW_STACK_EXECUTION` is set. |
| `MACHO-ENCRYPTED` | +12 | `LC_ENCRYPTION_INFO` marks a segment encrypted. |
| `MACHO-UNSIGNED` | +3 | No `LC_CODE_SIGNATURE`; may be unsigned, ad-hoc signed, or stripped. |
| `FILE-SETUID` | +8 | Setuid/setgid mode. |
| `PACKER` | +22/+12/+5 | Packer fingerprint confidence. |
| Capability imports | 5-20 | Injection, credential, networking, execution, anti-analysis, persistence. |

Code signatures are **presence checks only**. StaticPE does not validate the certificate chain, entitlements, notarization, or Team ID.

---

## macOS application bundles

A `.app` input is a directory, not a file. StaticPE reads `Contents/Info.plist`, resolves `CFBundleExecutable` under `Contents/MacOS/`, and analyzes that main executable with the full Mach-O pipeline. Bundle metadata is added under `format_specific.bundle`:

- bundle identifier and version;
- declared executable and resolved `Contents/MacOS/...` path;
- minimum macOS version;
- framework and resource names;
- sorted `Info.plist` keys.

`file.format` becomes `bundle`, while the embedded `format_specific.macho` and all `headers`, `sections`, `imports`, `strings`, and `packer` data describe the main executable. Frameworks and resources are listed but **not recursively analyzed**. A path containing `Contents/Info.plist` is required; otherwise the directory is rejected with exit code `2`.

---

## Script analysis

Script analysis is decode-and-pattern-match. It never runs, imports, or evaluates the file.

Collected data:

- Language, shebang, encoding, line count, longest line, non-ASCII ratio.
- URLs and suspicious URLs (raw IPs, `.onion`, paste sites, webhooks, tunnelling hosts).
- Base64-like blocks.
- Capability indicators: encoded command, dynamic evaluation, download, download-and-execute, command execution, persistence, credential access, anti-analysis, anti-forensics, reverse shell, permission changes, macOS actions, Windows scripting.

Common scored patterns:

| Pattern | Example | Technique |
|---|---|---|
| Encoded command | `-EncodedCommand`, `FromBase64String`, `base64 -d` | `T1027`, `T1027.010`, `T1140` |
| Download-and-execute | `curl ... \| bash`, `iwr ... \| iex` | `T1105`, `T1059` |
| Persistence | `crontab`, `systemctl enable`, `LaunchAgents`, `authorized_keys` | `T1053.003`, `T1543.001`, `T1543.002`, `T1546.004`, `T1098.004` |
| Credential access | `/etc/shadow`, SSH keys, AWS credentials, Keychain | `T1552.001`, `T1552.004`, `T1555` |
| Reverse shell | `/dev/tcp`, `nc -e`, `socat ... exec`, `bash -i >&` | `T1059.004`, `T1095` |
| Anti-forensics | log deletion, shell-history clearing, shadow-copy deletion | `T1070.003`, `T1070.004` |
| Permission change | `chmod 4755`, setuid, `setcap` | `T1222`, `T1548` |

These are supporting indicators. A legitimate installer can download and execute content; an automation script can use `crontab`. Read the evidence and the reason trail.

---

## Scoring

The score is the sum of every weighted finding, floored at `0` and capped at `100`.

| Band | Score |
|---|---|
| `clean` | 0-29 |
| `suspicious` | 30-69 |
| `likely-malicious` | 70-100 |

The result always includes the band and the list of reasons that moved the score, each with its weight. A bare number is never the verdict. `raw_score` is preserved when the cap applies, and negative mitigating weights are shown explicitly.

---

## MITRE ATT&CK and kill chain

The mapping is intentionally coarse: a static symbol, section, or string can *support* a technique, it cannot prove execution.

Examples:

| Source | Technique |
|---|---|
| PE injection imports | `T1055` Process Injection |
| PE service imports | `T1543.003` Windows Service |
| PE registry writes | `T1112` Modify Registry |
| ELF/Mach-O process injection symbols | `T1055` |
| ELF RPATH / Mach-O dylib hijack paths | `T1574` Hijack Execution Flow |
| Setuid/setgid | `T1548` Abuse Elevation Control Mechanism |
| Unix cron | `T1053.003` Cron |
| LaunchAgent / systemd | `T1543.001`, `T1543.002` |
| Shell profile modification | `T1546.004` |
| SSH `authorized_keys` | `T1098.004` |
| Credential files / private keys | `T1552.001`, `T1552.004`, `T1555` |
| Download-and-execute | `T1105`, `T1059` |
| Reverse shell | `T1059.004`, `T1095` |
| Packing / high entropy | `T1027`, `T1027.002` |
| Shell-history clearing | `T1070.003` |

Kill-chain stages are `delivery`, `execution`, `persistence`, `defense_evasion`, `credential_access`, and `command_and_control`. The Markdown report always prints all stages, including empty ones, so absence is visible.

---

## Example verdicts

### PE: UPX-packed sample

```text
$ staticpe triage tests/fixtures/upx_sample.exe
Verdict  : SUSPICIOUS (56/100)

+22  PACKER            Packer fingerprint: UPX
+12  SEC-RWX           UPX0 and UPX1 are writable and executable
+8   SEC-HIGH-ENTROPY  UPX1 entropy = 7.92
+6   SEC-EP-NON-TEXT   entry point is in UPX1
+4   SEC-NAMES         UPX0/UPX1 packer section names
+4   SEC-SIZE-MISMATCH UPX0 has raw size 0 and a large executable virtual size
```

Packing is suspicious, but this sample has no injection, credential, persistence-service, PowerShell, or C2 imports. The verdict is the sum of evidence, not a judgement about packers.

### PE: RWX section and injection imports

```text
$ staticpe triage tests/fixtures/rwx_inject.exe
Verdict  : SUSPICIOUS (65/100)
```

The fixture has a `.rwx` section, entry point inside it, and a realistic process-injection import set. The score stops below `likely-malicious` because there is no persistence service, credential access, PowerShell, or high-entropy payload.

### ELF: clean PIE binary and UPX-packed copy

```text
$ staticpe triage tests/fixtures/sample.elf
Verdict  : CLEAN (0/100)

$ staticpe triage tests/fixtures/sample_upx.elf
Verdict  : SUSPICIOUS (41/100)
```

The packed fixture has no section table, high-entropy load segments, and a UPX fingerprint. The unpacked fixture is a small dynamically linked PIE binary.

### Mach-O: thin and universal `jq`

```text
$ staticpe triage tests/fixtures/jq_macos_amd64
Verdict  : CLEAN (9/100)

$ staticpe triage tests/fixtures/jq_macos_fat
Verdict  : CLEAN (9/100)
```

The universal fixture is parsed as x86-64 and ARM64 slices. The only scored items are a benign project URL and, on the unsigned slice, `MACHO-UNSIGNED`.

### Script: benign and staging

```text
$ staticpe triage tests/fixtures/benign.sh
Verdict  : CLEAN (0/100)

$ staticpe triage tests/fixtures/stager.sh
Verdict  : LIKELY MALICIOUS (100/100)
```

The staging fixture combines a download-and-execute pipeline, cron persistence, base64 decoding, history clearing, setuid-like permission changes, and a raw-IP URL.

### PE reference verdicts

| Fixture | Band | Score | Why |
|---|---|---:|---|
| `calc.exe` | clean | 0 | Minimal benign GUI PE. |
| `notepad.exe` | clean | 8 | Real Wine notepad; only registry/setting writes and a benign application path. |
| `cmd.exe` | clean | 18 | Real Wine console host; execution APIs and registry settings, no injection or C2. |
| `signed_clean.exe` | clean | 0 | Embedded (unvalidated) signature table; +5 execution offset by -5 mitigation. |
| `upx_sample.exe` | suspicious | 56 | Packed, RWX, high entropy, non-text entry point. |
| `rwx_inject.exe` | suspicious | 65 | Injection imports plus an RWX entry-point section. |
| `likely_malicious.exe` | likely-malicious | 100 | Injection + VMProtect + credential access + service persistence + PowerShell + C2 strings. |

---

## Tests and fixtures

```bash
pytest
```

The suite currently has **65 tests** covering:

- benign PE fixtures asserted clean;
- real UPX-packed and RWX/injection PE fixtures asserted suspicious;
- a high-signal synthetic PE fixture asserted likely-malicious;
- ELF parsing, PIE/NX, dynamic imports, sections, and packed-ELF heuristics;
- thin x86-64, thin ARM64, and universal Mach-O parsing;
- macOS `.app` bundle metadata, main-executable analysis, and CLI output;
- script language detection, benign scripts, and download/persistence/staging patterns;
- JSON shape snapshots and byte-for-byte determinism;
- hash constants, header parsing, entropy bounds, section heuristics, import A/W normalisation, ATT&CK mapping, string indicators, packer confidence, score arithmetic, cap, floor, and band boundaries;
- CLI console, JSON, Markdown, and error paths;
- static safety checks that product code imports no execution or network primitives.

Fixtures:

| Fixture | Origin |
|---|---|
| `notepad.exe`, `cmd.exe` | Real benign Wine Windows binaries (vendored). |
| `upx_sample.exe` | Real UPX 5.3.1 pack of the vendored notepad fixture. |
| `calc.exe`, `signed_clean.exe`, `rwx_inject.exe`, `likely_malicious.exe` | Generated deterministically by `tools/build_fixtures.py`. |
| `sample.c`, `sample.elf`, `sample_upx.elf` | Small PIE ELF compiled from `sample.c`; packed copy made with UPX 5.3.1. |
| `jq_macos_amd64`, `jq_macos_arm64`, `jq_macos_fat` | Real `jq` 1.8.2 macOS release binaries; the universal fixture is assembled from the two thin slices. |
| `benign.sh`, `stager.sh` | Small synthetic scripts for clean and high-signal staging tests. |

Regenerate the synthetic PE fixtures with:

```bash
python tools/build_fixtures.py
```

If you regenerate fixtures, re-run `pytest`; the hash-constant test and JSON shape snapshots will report any intentional or accidental change.

---

## Project layout

```text
src/staticpe/
  cli.py                 argparse entry point and exit codes
  formats.py             PE/ELF/Mach-O/script detection and labels
  analysis/
    hashes.py            MD5/SHA1/SHA256/imphash (PE)
    headers.py           PE COFF/optional header parsing
    sections.py          PE section table, entropy, RWX, size mismatch
    imports.py           PE capability grouping and ATT&CK mapping
    common.py            shared entropy, symbol capabilities, packer helpers
    elf.py               ELF parser and heuristics
    macho.py             thin/universal Mach-O parser and heuristics
    script.py            decoded script pattern analysis
    strings.py           ASCII/UTF-16 extraction and indicators
    packers.py           PE packer/compiler confidence scores
    scoring.py           weighted verdict and reason trail
    orchestrator.py      format dispatch, bundle handling, stages, error isolation
  mapping.py             ATT&CK and kill-chain tables
  model.py               Finding/Technique/StageResult/FormatResult/schema constants
  attack.py              technique metadata and kill-chain vocabulary
  report/
    console.py           ASCII tables, format-aware
    markdown.py          Markdown with ATT&CK and kill-chain tables
tests/
  fixtures/              PE, ELF, Mach-O, and script fixtures
  snapshots/             JSON shape snapshots
tools/build_fixtures.py  deterministic PE fixture builder
```

---

## Limitations

Static-only triage is a flashlight, not a sandbox.

- **Packed payloads can be invisible.** If the real code or import table is encrypted and rebuilt at runtime, StaticPE sees the unpacker stub, not the payload. A low score does not mean safe.
- **Imports can be obfuscated.** Malware can resolve APIs dynamically, use ordinals, call undocumented functions, or rebuild its import table. Missing injection/credential APIs are not proof of benign behaviour.
- **Entropy thresholds produce false positives on compressed resources.** Icons, manifests, installers, and legitimate protectors can push a section above 7.2 bits/byte. The score treats entropy as one signal among many.
- **Strings are context-free.** A URL can be help text; `RegSetValueEx` can be a settings dialog; `CreateProcess` can be a legitimate launcher. The report shows the evidence so an analyst can decide.
- **Signatures are presence checks only.** PE Authenticode and Mach-O code-signature directories are reported but not cryptographically validated. StaticPE does not check revocation, notarization, entitlements, or signer identity.
- **Bundle analysis is shallow by design.** A `.app` is reduced to its main executable plus metadata; frameworks, helpers, embedded XPC services, and resources are not recursively scanned.
- **ELF and Mach-O coverage is static and partial.** The parsers handle common executables, PIE, shared objects/dylibs, thin/fat Mach-O, and standard load commands. Unusual formats, kernel extensions, filesets, and heavily malformed samples can be rejected or produce warnings.
- **Script analysis is pattern-based.** Encoded or generated payloads can hide the real command. The tool reports the encoding and the sink; it does not decode arbitrary payloads.
- **ATT&CK mappings are hypotheses.** A symbol or string supports a technique; it does not prove the technique ran.
- **No YARA, no memory forensics, no dynamic behaviour, no emulation, no VirusTotal lookup.** Those belong to other tools.
- **Not an antivirus replacement.** Use the verdict as a triage input, not as a conviction.

---

## Safety properties enforced by the test suite

`tests/test_safety.py` parses the product source and asserts that no module imports `subprocess`, `ctypes`, network clients, or socket libraries, and that no call uses `os.system`, `os.popen`, `Popen`, `exec*`, `posix_spawn*`, `eval`, or `exec`. The tool reads bytes; it does not import the sample, create a process, or make a request. `urllib.parse` is used only to classify hostnames in extracted strings.

## License

MIT. See `LICENSE`.
