# TRIAGEBOI

## Description

Triageboi is a reverse engineering triage tool designed to reduce initial triage time by scanning one or many files, optionally querying VirusTotal, and generating reports in text or JSON formats. Format-specific metadata blocks are extracted for **PE**, **ELF**, and **Mach-O** binaries.

All files receive a base triage record including file name, size, type/description, MD5 and SHA256 hashes, and optional VirusTotal results (when `-a` / `--virustotal` is enabled and an API key is configured). Running with `-v` / `--verbose` expands format-specific details—such as PE imports/delay imports, certificates, rich/import/export hashes, characteristics, and version info.

### Motivation

The project began in 2020 as a small script to consolidate file metadata from multiple sources into a single text report ready for notes or templates. Manual extraction scales poorly across batches of samples, so Triageboi consolidates file hashing, format parsing, and report generation into one repeatable CLI workflow.

## Getting Started

### Requirements & Installation

* **Python:** `>=3.12`
* **Core dependencies:** `asn1crypto`, `cryptography`, `macholib`, `pefile`, `pyelftools`, `pyfsig`, `requests`, `tqdm`
* **Optional dev dependencies:** `mypy`, `pytest`, `ruff`

Install from the project root using `pyproject.toml`:

```bash
pip install .

```

For development (including `pytest`, `ruff`, and `mypy`):

```bash
pip install -e ".[dev]"

```

### VirusTotal Configuration

Triageboi **never uploads files** to VirusTotal, only SHA256 hashes are queried. Provide an API key via:

* Environment variable: `VT_API_KEY`
* Module constant (fallback): `VT_API_KEY` in `triageboi.py`

Requests are throttled by `VT_RATE_LIMIT_DELAY` (default: `15` seconds between queries, standard for a free account).

### Execution and Usage

After installing, you can invoke the console entry point (`triageboi`) or run the module directly:

```bash
triageboi <path> [options]
python triageboi.py <path> [options]

```

Examples:

```bash
# Scan the current directory (defaults to a timestamped text report)
triageboi

# Scan a specific file and print to console
triageboi sample.exe -p

# Recursively scan a directory with verbose PE details and JSON output
triageboi samples/ -r -v -j

# Check hashes against VirusTotal and write both text and JSON reports
triageboi samples/ -a -t report.txt -j report.json

```

#### CLI Options

| Flag | Long Option | Description |
| --- | --- | --- |
| *(positional)* | `paths` | One or more files or directories to scan (default: `.`) |
| `-a` | `--virustotal` | Query VirusTotal for SHA256 hashes (requires `VT_API_KEY`) |
| `-t` | `--report` | Generate a text report (optional custom path; auto-named if omitted) |
| `-j` | `--json` | Generate a JSON report (optional custom path; auto-named if omitted) |
| `-p` | `--print` | Print the text report to stdout |
| `-r` | `--recursive` | Recurse into subdirectories |
| `-v` | `--verbose` | Extract and display additional format metadata (slower) |
| `-h` | `--help` | Show CLI help |

If none of `-t`, `-j`, or `-p` are specified, Triageboi defaults to generating a timestamped text report (`triageboi_report_<YYYYMMDD_HHMMSS>.txt`). Default JSON reports use `triageboi_json_<YYYYMMDD_HHMMSS>.json`. Previously generated `triageboi_report*` and `triageboi_json*` files are skipped during directory scans.

## Version History

* **3.0.0**
* Refactored parsers, metadata, and rendering into FormatParser/ParserRegistry, frozen metadata dataclasses, FormatPresenter, ReportRenderer, OutputSink, and TriageReporter
* Added TriageConfig, build_parser(), cli(), and main(config) -> int, replacing -l/--log with -t/--report and switching to logging and pathlib.Path streaming I/O
* Replaced VirusTotalData with VirusTotalScanner (session reuse, context manager, rate limiting, VT_API_KEY env support, and /files/{hash} lookups)
* Many other minor bugfixes


* **2.4.0** PE Parse Update
* New PE Directory parsing
* Better Version Information extraction
* Safer PE log generation
* Updated PE common section names


* **2.3.0** Mach-O Update
* Added Mach-O parsing


* **2.2.0** Progress bar Update
* Added progress bar to scan
* Additional readme notes on functionality
* Bugfix when no log method is selected


* **2.1.0** JSON Output Update
* Added basic JSON output logger
* New ELF parser
* SHA-1 Hashing is now commented out, MD5 and SHA256 remain
* Some readability changes


* **2.0.0**
* Reworked file type detection using pyfsig
* Added ELF parsing with pyelftools
* Many bugfixes
* Cleaner code throughout


* **1.2.1**
* Additional error handling and outlier detection
* Formatting updates


* **1.2.0**
* PE File Version Information is now parsed
* PE File Certificate Information is now parsed
* Additional cleanups for readability
* Additional error handling for outlier data
* Unusual Section Names now output to log
* Running non-verbose will now significantly reduce processing time


* **1.1.1**
* Recursive directory search bugfixes
* Additional Packer Identifications


* **1.1.0**
* Allow offline use with attached Python wheels


* **1.0.0**
* Major rework
* Added argparsing
* Better error handling
* Additional VirusTotal parsing
* Many many bugfixes


* **0.1.0**
* Initial Release