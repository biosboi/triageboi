"""
Triageboi is a reverse engineering tool designed to reduce
initial triage time by generating triage reports for files.
It supports PE, ELF, and Mach-O formats, and can also query
VirusTotal if provided an API key.
"""

# Standard Library Imports
import argparse
import hashlib
import json
import logging
import os
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import singledispatchmethod
from pathlib import Path
from typing import Any, override, Protocol, runtime_checkable

# Third Party Imports
import requests
import pefile
import pyfsig as sig
from asn1crypto import cms
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from elftools.elf.elffile import ELFFile
from elftools.elf.descriptions import describe_ei_osabi, describe_e_type
from elftools.common.exceptions import ELFError
from macholib import MachO as mac
from macholib import mach_o as mac_types
from tqdm import tqdm


logger: logging.Logger = logging.getLogger("triageboi")

CHUNK_SIZE: int = 0x1000
TS_FMT: str = "%Y-%m-%d %H:%M:%S UTC"

# --- Insert VT API key for VirusTotal access --- #
# Optionally, you can set the VirusTotal API key via an environment variable (VT_API_KEY)
VT_API_KEY: str = ""
# Delay between VirusTotal API requests to avoid rate limiting
VT_RATE_LIMIT_DELAY: int = 15

__version__ = "3.0.0"

MACHO_MAGICS: tuple[bytes, ...] = (
    b"\xfe\xed\xfa\xce",  # MH_MAGIC
    b"\xce\xfa\xed\xfe",  # MH_CIGAM
    b"\xfe\xed\xfa\xcf",  # MH_MAGIC_64
    b"\xcf\xfa\xed\xfe",  # MH_CIGAM_64
    b"\xca\xfe\xba\xbe",  # FAT_MAGIC
    b"\xbe\xba\xfe\xca",  # FAT_CIGAM
    b"\xca\xfe\xba\xbf",  # FAT_MAGIC_64
    b"\xbf\xba\xfe\xca",  # FAT_CIGAM_64
)

PE_COMMON_SECTIONS: set[str] = {
    "/4",
    "/14",
    "/19",
    "/29",
    "/41",
    "/48",
    "/55",
    "/67",
    "78",
    "89",
    ".text",
    ".bss",
    ".buildid",
    ".CRT",
    ".data",
    ".edata",
    ".idata",
    ".pdata",
    ".rdata",
    ".xdata",
    ".debug",
    ".gfids",
    ".reloc",
    ".rsrc",
    ".tls",
}

PE_PACKER_SECTIONS: dict[str, set[str]] = {
    # Sourced from: https://www.hexacorn.com/blog/2016/12/15/pe-section-names-re-visited/
    "Molebox": {"1\x00ata", "1\x00data", "1\x00TA", "ext"},
    "Alienyze": {".alien"},
    "Aspack": {".aspack", "ASPack", ".ASPack"},
    "Aspack/Armadillo": {".adata"},
    "The Boomerang List Builder (config+exe xored with a single byte key 0x77)": {
        ".boom"
    },
    "Themida": {".boot", "Themida", ".Themida", ".themida"},
    "CCG (Chinese)": {"ccg"},
    "Added by the PIN tool": {".charmve", ".pinclie"},
    "Crunch 2.0": {"BitArts"},
    "DAStub Dragon Armor protector": {"DAStub"},
    "Epack": {"!Epack"},
    "Built with EPL": {".ecode"},
    "Enigma Protector": {".enigma1", ".enigma2"},
    "Expressor": {".ex_cod"},
    "Eronana": {".packer"},
    "special section used for applications that can be loaded to OS desktop bands.": {
        ".imrsiv"
    },
    "Gentee installer": {".gentee"},
    "JDPack": {".jdpack"},
    "kkrunchy": {"kkrunchy"},
    "Crinkler": {"lz32.dll"},
    "ImpRec-created section": {".mackt"},
    "MaskPE": {".MaskPE"},
    "Mew": {
        "MEW",
        "MEW\x00F\x12\xd2\xc3",
        "2\xd2u\xdb\x8a\x16\xeb\xd4",
    },
    "most likely associated with Firseria PUP downloaders": {".mnbvcx1", ".mnbvcx2"},
    "Mpress": {".MPRESS1", ".MPRESS2"},
    "Neolite": {".neolit", ".neolite"},
    "NsPack": {".nsp1", ".nsp0", ".nsp2", "nsp0", "nsp1", "nsp2"},
    "Bero": {"packerBY"},
    "BeroPacker": {"bero^fr"},
    "Packman": {".PACKMAN"},
    "Pepack": {"PEPACK!!"},
    "PEBundle": {"pebundle", "PEBundle"},
    "PECompact": {
        "PEC2TO",
        "PEC2",
        "pec",
        "pec1",
        "pec2",
        "pec3",
        "pec4",
        "pec5",
        "pec6",
        "PEC2MO",
    },
    "PELock Protector": {"PELOCKnt"},
    "Perplex PE-Protector": {".perplex"},
    "PEShield": {"PESHiELD"},
    "Petite": {".petite"},
    "ProCrypt": {"ProCrypt"},
    "NightHawk C2 framework (by MDSec)": {".profile"},
    "RLPack (second section)": {".RLPack"},
    "Ramnit virus marker": {".rmnet"},
    "RPCrypt": {"RCryptor", ".RPCrypt"},
    "SeauSFX": {".seau"},
    "StarForce Protection": {".sforce3"},
    "Shrinker": {".shrink1", ".shrink2", ".shrink3"},
    "Simple Pack (by bagie)": {".spack"},
    "SVKP": {".svkp"},
    "FSG": {"ta"},
    "Some version os PESpin": {".taz"},
    "TSULoader": {".tsuarch", ".tsustub"},
    "Unknown": {".packed"},
    "Upack": {".Upack", ".ByDwing"},
    "Upack OR WinUPack": {"PS\xff\xd5\xab\xeb\xe7\xc3"},
    "UPX": {"UPX0", "UPX1", "UPX2", "UPX3", "UPX!", ".UPX0", ".UPX1", ".UPX2"},
    "VMProtect": {".vmp0", ".vmp1", ".vmp2"},
    "Vprotect": {"VProtect"},
    "Added by API Override tool": {".winapi"},
    "WinLicense (Themida) Protector": {"WinLicen"},
    "WinZip Self-Extractor": {"_winzip_"},
    "WWPACK": {".WWPACK"},
    "WWPACK (WWPack32)": {".WWP32"},
    "Yoda Crypter": {"yC"},
    "Y0da Protector": {".yP", ".y0da"},
}


def configure_logging(verbose: bool = False) -> None:
    """
    Configure logging settings
    """
    level: int = logging.DEBUG if verbose else logging.INFO
    logger.setLevel(level)
    if not logger.handlers:
        handler: logging.Handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        )
        logger.addHandler(handler)
    else:
        for handler in logger.handlers:
            handler.setLevel(level)
    logger.propagate = False


# ---------------------------- #
# Sinks
# ---------------------------- #
class OutputSink(Protocol):
    """
    Base protocol for output
    """

    def write(self, content: str) -> None:
        """
        Perform write
        """
        ...


class ConsoleSink(OutputSink):
    """
    Writes output directly to console
    """

    @override
    def write(self, content: str) -> None:
        """
        Perform write to console
        """
        print(content)


class FileSink(OutputSink):
    """
    Writes output to file
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    @override
    def write(self, content: str) -> None:
        """
        Perform write to file
        """
        self.path.write_text(content, encoding="utf-8")


# ---------------------------- #
# Metadata Formats
#
# These classes represent the
# metadata for different file
# formats (PE, ELF, Mach-O).
# ---------------------------- #
@dataclass(frozen=True, kw_only=True, slots=True)
class FormatMetadata:
    """
    Base class representing metadata for a generic file format
    """

    format_name: str = "Unknown"


@dataclass(frozen=True, kw_only=True, slots=True)
class PEMetadata(FormatMetadata):
    """
    Represents metadata for a PE file
    """

    bitness: str = "Unknown"
    certs: list[x509.Certificate] = field(default_factory=list)
    characteristics: list[str] = field(default_factory=list)
    compile_time: str = "Unknown"
    debug: list[dict[str, str | None]] = field(default_factory=list)
    delay_imports: dict[str, list[str]] = field(default_factory=dict)
    dll_characteristics: list[str] = field(default_factory=list)
    exphash: str = ""
    exports: dict[int, str] = field(default_factory=dict)
    format_name: str = "PE"
    funky_sections: list[str] = field(default_factory=list)
    imphash: str = ""
    imports: dict[str, list[str]] = field(default_factory=dict)
    is_dll: bool = False
    is_driver: bool = False
    is_exe: bool = False
    mach_type: str = "Unknown"
    packers: list[str] = field(default_factory=list)
    rich_header_hash: str = ""
    sections: dict[str, dict[str, Any]] = field(default_factory=dict)
    security_cookie: str | None = None
    version_info: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, kw_only=True, slots=True)
class ELFMetadata(FormatMetadata):
    """
    Represents metadata for an ELF file
    """

    abi: str = "Unknown"
    bitness: str = "Unknown"
    format_name: str = "ELF"
    mach_type: str = "Unknown"
    obj_type: str = "Unknown"
    sections: list[dict[str, Any]] = field(default_factory=list)
    segments: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True, kw_only=True, slots=True)
class MachOMetadata(FormatMetadata):
    """
    Represents metadata for a Mach-O file
    """

    bitness: str = "Unknown"
    format_name: str = "Mach-O"
    headers: list[dict[str, Any]] = field(default_factory=list)


# ---------------------------- #
# Presenters
#
# These classes are responsible
# for formatting and presenting
# the extracted metadata.
# ---------------------------- #
class FormatPresenter:
    """
    Central presenter
    """

    @singledispatchmethod
    def to_dict(self, metadata: Any) -> dict[str, Any]:
        """
        Return a dictionary representation of the metadata
        """
        return {}

    @to_dict.register
    def _(self, metadata: PEMetadata) -> dict[str, Any]:
        return {
            "pe_is_dll": metadata.is_dll,
            "pe_is_driver": metadata.is_driver,
            "pe_is_executable": metadata.is_exe,
            "pe_mach_type": metadata.mach_type,
            "pe_compile_time": metadata.compile_time,
            "pe_packers": list(metadata.packers),
            "pe_imphash": metadata.imphash,
            "pe_exphash": metadata.exphash,
            "pe_rich_header_hash": metadata.rich_header_hash,
            "pe_imports": metadata.imports,
            "pe_delay_imports": metadata.delay_imports,
            "pe_exports": metadata.exports,
            "pe_sections": metadata.sections,
            "pe_debug": metadata.debug,
            "pe_version_info": metadata.version_info,
            "pe_funky_sections": metadata.funky_sections,
            "pe_sec_cookie": metadata.security_cookie,
            "pe_certificates": [
                {
                    "issuer": cert.issuer.rfc4514_string(),
                    "subject": cert.subject.rfc4514_string(),
                    "version": cert.version,
                    "invalid_before": cert.not_valid_before_utc.strftime(TS_FMT),
                    "invalid_after": cert.not_valid_after_utc.strftime(TS_FMT),
                    "hash_algorithm": (
                        cert.signature_hash_algorithm.name
                        if cert.signature_hash_algorithm
                        else "Unknown"
                    ),
                }
                for cert in metadata.certs
            ],
        }

    @to_dict.register
    def _(self, metadata: ELFMetadata) -> dict[str, Any]:
        return {
            "elf_abi": metadata.abi,
            "elf_mach_type": metadata.mach_type,
            "elf_obj_type": metadata.obj_type,
            "elf_bitness": metadata.bitness,
            "elf_sections": metadata.sections,
            "elf_segments": metadata.segments,
        }

    @to_dict.register
    def _(self, metadata: MachOMetadata) -> dict[str, Any]:
        return {
            "macho_headers": metadata.headers,
        }

    @singledispatchmethod
    def to_text_lines(self, metadata: Any, verbose: bool = False) -> Iterator[str]:
        """
        Return an iterator of text lines representing the metadata
        """
        yield from ()

    @to_text_lines.register
    def _(self, metadata: PEMetadata, verbose: bool = False) -> Iterator[str]:
        yield "\nPE Data:"
        yield f"Machine Type: {metadata.mach_type}"
        yield f"Compile Time: {metadata.compile_time}"
        yield f"Packer: {', '.join(metadata.packers) if metadata.packers else 'None detected'}"

        if verbose:
            if metadata.imphash:
                yield f"Imphash: {metadata.imphash}"
            if metadata.exphash:
                yield f"Exphash: {metadata.exphash}"
            if metadata.rich_header_hash:
                yield f"Rich Header Hash: {metadata.rich_header_hash}"
            if metadata.imports:
                yield "\nImports:"
                yield from (f"  {dll}" for dll in metadata.imports)
            if metadata.exports:
                yield "\nExports:"
                yield from (
                    f"  #{ord_}: {name}" for ord_, name in metadata.exports.items()
                )
            if metadata.sections:
                yield "\nSections:"
                yield from (
                    f"  {name}: {sec}" for name, sec in metadata.sections.items()
                )
            if metadata.characteristics:
                yield f"\nCharacteristics:\n  {'\n  '.join(metadata.characteristics)}"
            if metadata.dll_characteristics:
                yield f"\nDLL Characteristics:\n  {'\n  '.join(metadata.dll_characteristics)}"
            if metadata.version_info:
                yield "\nVersion Information:"
                yield from (f"  {k}: {v}" for k, v in metadata.version_info.items())
            if metadata.certs:
                yield "\nCertificate Information:"
                for cert in metadata.certs:
                    yield "--CERT BEGIN--"
                    yield f"Issuer: {cert.issuer.rfc4514_string()}"
                    yield f"Subject: {cert.subject.rfc4514_string()}"
                    yield f"Version: {cert.version}"
                    yield f"Invalid Before: {cert.not_valid_before_utc.strftime(TS_FMT)}"
                    yield f"Invalid After: {cert.not_valid_after_utc.strftime(TS_FMT)}"
                    yield f"Hash Algorithm: {
                        cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else 'Unknown'
                    }"
                    yield "--CERT END--"
        if metadata.funky_sections:
            yield f"\nUnusual Section Names Found:\n  {'\n  '.join(metadata.funky_sections)}"

    @to_text_lines.register
    def _(self, metadata: ELFMetadata, verbose: bool = False) -> Iterator[str]:
        yield "\nELF Data:"
        yield f"ABI: {metadata.abi}"
        yield f"Object File Type: {metadata.obj_type}"
        yield f"Machine Type: {metadata.mach_type}"
        yield f"Bitness: {metadata.bitness}"

    @to_text_lines.register
    def _(self, metadata: MachOMetadata, verbose: bool = False) -> Iterator[str]:
        yield "\nMach-O Data:"
        yield "Machine Headers:"
        for header in metadata.headers:
            yield f"  CPU Type: {header.get('cputype')}"
            yield f"    - CPU Subtype: {header.get('cpusubtype')}"
            yield f"    - Size: {header.get('size')}"
            yield f"    - Offset: {header.get('offset')}"
            yield f"    - Filetype: {header.get('filetype')}"
            yield f"    - Flags: {', '.join(header.get('flags', []))}"


# Global Presenter
format_presenter: FormatPresenter = FormatPresenter()


# ---------------------------- #
# Report Renderers
#
# These classes are responsible
# for transforming file data
# collections into formatted
# output.
# ---------------------------- #
class ReportRenderer(Protocol):
    """
    Base protocol for transforming file data collections into formatted output
    """

    def render(self, files: Sequence[FileData], verbose: bool = False) -> str:
        """
        Base renderer for the report
        """
        ...


class JsonReportRenderer(ReportRenderer):
    """
    Serializes FileData objects to formatted JSON
    """

    @override
    def render(self, files: Sequence[FileData], verbose: bool = False) -> str:
        """
        Render the files as a JSON string
        """
        data_list: list[dict[str, Any]] = [
            {
                "name": file.name,
                "size": file.size,
                "type": file.type_description,
                "hashes": file.hashes,
                "vt_result": file.vt_result,
                **format_presenter.to_dict(file.format_details),
            }
            for file in files
        ]
        return json.dumps(data_list, indent=4, default=str)


class TextReportRenderer(ReportRenderer):
    """
    Renders text report using generator streams
    """

    @override
    def render(self, files: Sequence[FileData], verbose: bool = False) -> str:
        """
        Render the files as a text string
        """
        return "\n".join(
            line
            for file in files
            for line in self._generate_file_lines(file, verbose=verbose)
        )

    def _generate_file_lines(self, file: FileData, verbose: bool) -> Iterator[str]:
        """
        Generate lines for a single file
        """
        yield f"\n{'-' * 65}"
        yield f"Name: {file.name}"
        yield f"File Type: {file.type_description}"
        yield f"File Size: {file.size} Bytes"
        yield f"MD5: {file.hashes.get('MD5', '')}"
        yield f"SHA256: {file.hashes.get('SHA256', '')}"

        # VirusTotal
        if file.vt_result:
            yield from self._generate_vt_lines(file.vt_result)

        # Format-Specific Metadata
        if file.format_details:
            yield from format_presenter.to_text_lines(
                file.format_details, verbose=verbose
            )

    @staticmethod
    def _generate_vt_lines(data: dict[str, Any]) -> Iterator[str]:
        """
        Generate lines for VirusTotal data
        """
        yield "\nVirusTotal Data:"
        attr: dict[str, Any] = data.get("attributes", {})
        last_analysis: int | None = attr.get("last_analysis_date")
        last_analysis_ts: str = (
            datetime.fromtimestamp(last_analysis, tz=timezone.utc).strftime(TS_FMT)
            if last_analysis is not None
            else ""
        )
        stats: dict[str, int] = attr.get("last_analysis_stats", {})
        votes: dict[str, int] = attr.get("total_votes", {})
        classification = (attr.get("popular_threat_classification", {}) or {}).get(
            "suggested_threat_label"
        )

        yield "Score:"
        yield f"  Malicious: {stats.get('malicious', 0)}"
        yield f"  Suspicious: {stats.get('suspicious', 0)}"
        yield f"  Undetected: {stats.get('undetected', 0)}"
        yield f"  Harmless: {stats.get('harmless', 0)}"
        yield f"Votes (Harmless/Malicious): {votes.get('harmless', 0)}/{votes.get('malicious', 0)}"
        yield f"Tags: {attr.get('tags', [])}"
        yield f"Other Names: {attr.get('names', [])}"
        if last_analysis_ts:
            yield f"Last Analysis Date: {last_analysis_ts}"
        if classification:
            yield f"Suggested Threat Label: {classification}"


# ---------------------------- #
# Triage Configuration
#
# This class contains a default
# configuration for triageboi.
# ---------------------------- #
@dataclass(frozen=True, slots=True)
class TriageConfig:
    """
    Configuration data for triageboi
    """

    paths: tuple[Path, ...] = (Path("."),)
    recursive: bool = False
    verbose: bool = False
    print_console: bool = False
    virustotal: bool = False
    vt_api_key: str = ""
    report_path: Path | None = None
    json_path: Path | None = None


# ---------------------------- #
# Report Orchestrator
#
# This class orchestrates
# the rendering and output of
# reports.
# ---------------------------- #
class TriageReporter:
    """
    Composes a ReportRenderer and OutputSink to emit output
    """

    def __init__(self, renderer: ReportRenderer, sink: OutputSink) -> None:
        self.renderer: ReportRenderer = renderer
        self.sink: OutputSink = sink

    def emit(self, files: Sequence[FileData], verbose: bool = False) -> None:
        """
        Pass data to sink
        """
        content: str = self.renderer.render(files, verbose=verbose)
        self.sink.write(content)


# ---------------------------- #
# File Data Primary Class
#
# This class represents the
# primary data structure for
# individual file analysis.
# ---------------------------- #
@dataclass(frozen=False, kw_only=True, slots=True)
class FileData:
    """
    Represents individual file analysis which contains
    format specific metadata and base file information
    """

    format_details: FormatMetadata | None = None
    hashes: dict[str, str]
    path: Path
    size: int
    type: str = "Unknown"
    type_description: str = "Unknown"
    vt_result: dict[str, Any] | None = None

    @property
    def name(self) -> str:
        """
        Return the name of the file
        """
        return self.path.name


# ---------------------------- #
# Format Parsers
#
# These classes are responsible
# for parsing specific file
# formats and extracting
# metadata.
# ---------------------------- #
@runtime_checkable
class FormatParser(Protocol):
    """
    Base protocol for parsers
    """

    def handles(self, magic: bytes) -> bool:
        """
        Check if the file type is handled by this class
        """
        ...

    def parse(self, path: Path, verbose: bool = False) -> FormatMetadata:
        """
        Parse the file and return metadata
        """
        ...


class PEParser:
    """
    Parser for PE files
    """

    def handles(self, magic: bytes) -> bool:
        """
        Check if the file type is handled by this class
        """
        return magic.startswith(b"MZ")

    def parse(self, path: Path, verbose: bool = False) -> PEMetadata:
        """
        Parse the file and return metadata
        """
        pe: pefile.PE | None = None
        try:
            # Generate pefile PE object
            pe = pefile.PE(str(path), fast_load=not verbose)
            opt_header: pefile.Structure | None = getattr(pe, "OPTIONAL_HEADER", None)

            # ------------------------------------ #
            # Machine Type and Bitness
            # ------------------------------------ #
            mach_type: str = pefile.MACHINE_TYPE.get(
                getattr(pe.FILE_HEADER, "Machine", 0), "Unknown"
            )
            mach_type = (
                mach_type.removeprefix("IMAGE_FILE_MACHINE_")
                if isinstance(mach_type, str)
                else str(mach_type)
            )
            pe_type: int = getattr(pe, "PE_TYPE", -1)
            if pe_type == 0x10B:
                bitness = "32"
            elif pe_type == 0x20B:
                bitness = "64"
            else:
                bitness = "Unknown"

            # ------------------------------------ #
            # Import/Export/Rich Hashes
            # ------------------------------------ #
            imphash: str = self._safe_get_hash(getattr(pe, "get_imphash", None))
            exphash: str = self._safe_get_hash(getattr(pe, "get_exphash", None))
            rich_hash: str = self._safe_get_hash(
                getattr(pe, "get_rich_header_hash", None)
            )

            # ------------------------------------ #
            # Characteristics
            # ------------------------------------ #
            chars: list[str] = [
                attr.removeprefix("IMAGE_FILE_")
                for attr in dir(pe.FILE_HEADER)
                if attr.startswith("IMAGE_FILE_")
                and getattr(pe.FILE_HEADER, attr) is True
            ]
            raw_flags: int = getattr(opt_header, "DllCharacteristics", 0) or 0
            dll_chars: list[str] = list(
                dict.fromkeys(
                    name.removeprefix("IMAGE_DLLCHARACTERISTICS_")
                    for mask, name in pefile.DLL_CHARACTERISTICS.items()
                    if isinstance(mask, int)
                    and isinstance(name, str)
                    and mask != 0
                    and (raw_flags & mask) == mask
                )
            )

            # ------------------------------------ #
            # Sections and Packers
            # ------------------------------------ #
            sections, funky_secs, packers = self._extract_sections_and_packers(pe)

            # ------------------------------------ #
            # Imports and Exports
            # ------------------------------------ #
            imports: dict[str, list[str]] = {}
            delay_imports: dict[str, list[str]] = {}
            imports, delay_imports = self._extract_imports(pe) if verbose else ({}, {})
            exports: dict[int, str] = self._extract_exports(pe)

            # ------------------------------------ #
            # Version Info, Certs, Debug, Sec Cookie
            # ------------------------------------ #
            version_info: dict[str, str] = self._extract_version_info(
                getattr(pe, "FileInfo", None) or []
            )
            certs: list[x509.Certificate] = (
                self._extract_certificates(path, opt_header)
                if verbose and opt_header is not None
                else []
            )
            debug_info: list[dict[str, str | None]] = self._extract_debug_info(pe)
            cookie_val: int | None = (
                getattr(opt_header, "SecurityCookie", None)
                if opt_header is not None
                else None
            )
            cookie: str | None = (
                hex(cookie_val) if isinstance(cookie_val, int) else None
            )

            # ------------------------------------ #
            # Compile Time
            # ------------------------------------ #
            compile_time: str = "Unknown"
            ts: int = getattr(pe.FILE_HEADER, "TimeDateStamp", 0) or 0
            if ts > 0:
                dt: datetime = datetime.fromtimestamp(ts, tz=timezone.utc)
                compile_time = dt.strftime(TS_FMT)

            # Using gathered data, return a PEMetadata object
            return PEMetadata(
                bitness=bitness,
                certs=certs,
                compile_time=compile_time,
                characteristics=chars,
                debug=debug_info,
                delay_imports=delay_imports,
                dll_characteristics=dll_chars,
                exphash=exphash,
                exports=exports,
                funky_sections=funky_secs,
                imphash=imphash,
                imports=imports,
                is_dll=pe.is_dll(),
                is_driver=pe.is_driver(),
                is_exe=pe.is_exe(),
                mach_type=mach_type,
                packers=list(packers),
                rich_header_hash=rich_hash,
                sections=sections,
                security_cookie=cookie,
                version_info=version_info,
            )
        except Exception as e:
            logger.error("Error parsing PE file %s: %s", path, e)
            return PEMetadata()
        finally:
            if pe is not None:
                pe.close()

    @staticmethod
    def _safe_get_hash(func: Callable[[], str | None] | None) -> str:
        """
        Safely get a hash value from a function, returning an empty string on failure.
        """
        if not callable(func):
            return ""
        try:
            res = func()
            return str(res).upper() if res else ""
        except Exception:
            return ""

    @staticmethod
    def _extract_sections_and_packers(
        pe: pefile.PE,
    ) -> tuple[dict[str, dict[str, Any]], list[str], set[str]]:
        """
        Extract sections and identify abnormal names / potential packers from the PE file
        """
        sections: dict[str, dict[str, Any]] = {}
        funky_sections: list[str] = []
        packers: set[str] = set()

        for section in getattr(pe, "sections", []):
            name: str = section.Name.decode(errors="ignore").rstrip("\x00").strip()
            sections[name] = {
                "size": getattr(section, "SizeOfRawData", 0),
                "virtual_address": getattr(section, "VirtualAddress", 0),
                "sha256": (
                    section.get_hash_sha256().upper()
                    if hasattr(section, "get_hash_sha256")
                    else ""
                ),
            }

            if name not in PE_COMMON_SECTIONS:
                funky_sections.append(name)
                for packer_name, sec_names in PE_PACKER_SECTIONS.items():
                    if name in sec_names:
                        packers.add(packer_name)

        return sections, funky_sections, packers

    @staticmethod
    def _extract_imports(
        pe: pefile.PE,
    ) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
        """
        Extract imports and delay load imports from the PE file
        """
        imports: dict[str, list[str]] = {}
        delay_imports: dict[str, list[str]] = {}

        # Standard Imports
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll_bytes: bytes = getattr(entry, "dll", b"")
            dll_name: str = (
                dll_bytes.decode(errors="ignore") if dll_bytes else "Unknown"
            )
            imports[dll_name] = [
                (
                    imp.name.decode(errors="ignore")
                    if imp.name
                    else f"ordinal:{imp.ordinal}"
                )
                for imp in getattr(entry, "imports", [])
            ]

        # Delay Load Imports
        for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []):
            ddll_bytes: bytes = getattr(entry, "dll", b"")
            ddll_name: str = (
                ddll_bytes.decode(errors="ignore") if ddll_bytes else "Unknown"
            )
            delay_imports[ddll_name] = [
                (
                    imp.name.decode(errors="ignore")
                    if imp.name
                    else f"ordinal:{imp.ordinal}"
                )
                for imp in getattr(entry, "imports", [])
            ]

        return imports, delay_imports

    @staticmethod
    def _extract_exports(pe: pefile.PE) -> dict[int, str]:
        """
        Extract exports from the PE file
        """
        exports: dict[int, str] = {}
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            sec_dir: pefile.ExportDirData | None = getattr(
                pe, "DIRECTORY_ENTRY_EXPORT", None
            )
            for exp in getattr(sec_dir, "symbols", ()) or ():
                if exp.ordinal is None:
                    continue
                name: str = (
                    exp.name.decode(errors="ignore")
                    if exp.name
                    else f"ordinal:{exp.ordinal}"
                )
                exports[exp.ordinal] = name
        return exports

    @staticmethod
    def _extract_debug_info(pe: pefile.PE) -> list[dict[str, str | None]]:
        """
        Extract debug information from the PE file
        """
        debug_info: list[dict[str, str | None]] = []
        if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
            for dbg in pe.DIRECTORY_ENTRY_DEBUG:
                entry: pefile.Structure | None = getattr(dbg, "entry", None)
                if entry is not None:
                    sig_str: str = getattr(entry, "Signature_String", "")
                    raw_pdb: bytes = getattr(entry, "PdbFileName", b"")
                    pdb_name: str | None = None
                    name: str = getattr(entry, "name", "")

                    if isinstance(raw_pdb, bytes):
                        pdb_name = raw_pdb.decode("utf-8", "ignore").rstrip("\x00")
                    elif isinstance(raw_pdb, str):
                        pdb_name = raw_pdb.rstrip("\x00")
                    else:
                        pdb_name = None

                    debug_info.append(
                        {
                            "Name": name,
                            "Signature": sig_str,
                            "PdbFileName": pdb_name,
                        }
                    )
        return debug_info

    @staticmethod
    def _extract_certificates(
        path: Path, opt_header: pefile.Structure
    ) -> list[x509.Certificate]:
        """
        Extract certificates from the PE file
        """
        certs: list[x509.Certificate] = []
        sec_idx: int = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        data_dirs: list[pefile.Structure] = (
            getattr(opt_header, "DATA_DIRECTORY", None) or []
        )

        if sec_idx >= len(data_dirs):
            # Security Directory not present
            return certs

        sec_dir: pefile.Structure = data_dirs[sec_idx]
        sig_offset: int = getattr(sec_dir, "VirtualAddress", 0) or 0
        sig_size: int = getattr(sec_dir, "Size", 0) or 0

        if sig_offset <= 0 or sig_size <= 8:
            # Invalid security entry
            return certs

        try:
            with open(path, "rb") as fd:
                fd.seek(sig_offset)
                raw_cert_data: bytes = fd.read(sig_size)[8:]

            if not raw_cert_data:
                return certs

            signature: cms.ContentInfo = cms.ContentInfo.load(
                encoded_data=raw_cert_data
            )
            signed_data: cms.SignedData = signature["content"]
            try:
                certificates: cms.CertificateSet = signed_data["certificates"]
            except (KeyError, TypeError):
                return certs

            if not isinstance(certificates, cms.CertificateSet):
                return certs

            for cert in certificates:
                cert_obj: x509.Certificate = (
                    cert.chosen if hasattr(cert, "chosen") else cert
                )
                certs.append(
                    x509.load_der_x509_certificate(
                        cert_obj.dump(), backend=default_backend()
                    )
                )
        except Exception as e:
            logger.debug("Failed to extract certificates from %s: %s", path, e)

        return certs

    @staticmethod
    def _extract_version_info(
        file_info: list[list[pefile.Structure]],
    ) -> dict[str, str]:
        """
        Extract version information from the PE file
        """

        def _decode_entry(v: Any) -> str:
            return v.decode(errors="ignore") if isinstance(v, bytes) else str(v)

        def _store_entries(mapping: Any) -> None:
            pairs: Any | None = None
            if isinstance(mapping, dict):
                pairs = mapping.items()
            elif isinstance(mapping, list):
                pairs = [
                    pair
                    for entry in mapping
                    if isinstance(entry, dict)
                    for pair in entry.items()
                ]
            else:
                return
            for k, v in pairs:
                version_info[_decode_entry(k)] = _decode_entry(v)

        version_info: dict[str, str] = {}
        for file_info_entry in file_info:
            for item in file_info_entry:
                name: str = getattr(item, "name", "")
                if name == "StringFileInfo":
                    for string_table in getattr(item, "StringTable", ()) or ():
                        _store_entries(getattr(string_table, "entries", None))
                elif name == "VarFileInfo":
                    for var in getattr(item, "Var", ()) or ():
                        _store_entries(getattr(var, "entry", None))
        return version_info


class ELFParser:
    """
    Parser for ELF files
    """

    def handles(self, magic: bytes) -> bool:
        """
        Check if the file type is handled by this class
        """
        return magic.startswith(b"\x7fELF")

    def parse(self, path: Path, verbose: bool = False) -> ELFMetadata:
        """
        Parse the file and return metadata
        """
        try:
            with open(path, "rb") as fd:
                elf: ELFFile = ELFFile(fd)
                abi: str = describe_ei_osabi(elf.header["e_ident"]["EI_OSABI"])
                obj_type: str = describe_e_type(elf.header["e_type"], elf)
                mach_type: str = elf.get_machine_arch()

                sections: list[dict[str, Any]] = []
                try:
                    for sec in elf.iter_sections():
                        sec_dict: dict[str, Any] = dict(sec.header)
                        sec_dict["name"] = sec.name
                        sections.append(sec_dict)
                except ELFError:
                    sections.append({"error": "Failed to parse section header"})

                segments: list[dict[str, Any]] = []
                for seg in elf.iter_segments():
                    segments.append(dict(seg.header))

                return ELFMetadata(
                    abi=abi,
                    obj_type=obj_type,
                    mach_type=mach_type,
                    bitness=str(elf.elfclass),
                    sections=sections,
                    segments=segments,
                )
        except Exception as e:
            logger.error("Error parsing ELF file %s: %s", path, e)
            return ELFMetadata()


class MachOParser:
    """
    Parser for Mach-O files
    """

    def handles(self, magic: bytes) -> bool:
        """
        Check if the file type is handled by this class
        """
        return magic[:4] in MACHO_MAGICS

    def parse(self, path: Path, verbose: bool = False) -> MachOMetadata:
        """
        Parse Mach-O file and return metadata
        """
        headers: list[dict[str, Any]] = []
        try:
            macho = mac.MachO(filename=str(path))
            for header in macho.headers:
                cputype = mac_types.CPU_TYPE_NAMES.get(header.header.cputype, "Unknown")
                flags = [
                    flag
                    for bit_val, flag in mac_types.MH_FLAGS_NAMES.items()
                    if header.header.flags & bit_val
                ]
                headers.append(
                    {
                        "cputype": cputype,
                        "cpusubtype": mac_types.get_cpu_subtype(
                            header.header.cputype, header.header.cpusubtype
                        ),
                        "size": header.size,
                        "offset": header.offset,
                        "filetype": mac_types.MH_FILETYPE_NAMES.get(
                            header.header.filetype
                        ),
                        "flags": flags,
                    }
                )
            return MachOMetadata(headers=headers)
        except Exception as e:
            logger.error("Error parsing Mach-O file %s: %s", path, e)
            return MachOMetadata()


class ParserRegistry:
    """
    Registry for file parsers
    """

    def __init__(self) -> None:
        """
        Initialize the parser registry
        """
        self.parsers: list[FormatParser] = []

    def register(self, parser: FormatParser) -> None:
        """
        Register a new parser
        """
        if isinstance(parser, FormatParser):
            self.parsers.append(parser)
        else:
            raise TypeError("Parser must implement FormatParser protocol")

    def get_parser(self, magic: bytes) -> FormatParser | None:
        """
        Get a parser for the given magic number
        """
        for parser in self.parsers:
            if parser.handles(magic):
                return parser
        return None


# ---------------------------- #
# Factory
#
# This class is responsible for
# creating FileData instances.
# ---------------------------- #
class FileDataFactory:
    """
    Factory for creating FileData instances.
    Utilizes registered parsers for different file formats
    """

    def __init__(self, parser_registry: ParserRegistry) -> None:
        """
        Initialize the file data factory
        """
        self.registry = parser_registry

    def create(self, path: Path, verbose: bool = False) -> FileData:
        """
        Create a FileData instance from a file path.
        """
        if not path.is_file():
            raise FileNotFoundError(f"File not found: {path}")

        size: int = path.stat().st_size
        magic, hashes = self._magic_and_hash(path)

        type_str: str = "Unknown"
        type_desc: str = "Unknown"
        type_str, type_desc = self._get_file_type(magic)

        # Get parser appropriate for file type
        parser: FormatParser | None = self.registry.get_parser(magic)
        format_details: FormatMetadata | None = (
            parser.parse(path, verbose=verbose) if parser else None
        )

        return FileData(
            format_details=format_details,
            hashes=hashes,
            path=path,
            size=size,
            type=type_str,
            type_description=type_desc,
        )

    @staticmethod
    def _magic_and_hash(path: Path) -> tuple[bytes, dict[str, str]]:
        """
        Produce hashes
        """
        md5: hashlib._Hash = hashlib.md5()
        sha256: hashlib._Hash = hashlib.sha256()
        magic: bytes = b""

        with open(path, "rb") as fd:
            while chunk := fd.read(CHUNK_SIZE):
                if not magic:
                    magic = chunk[:0x10]
                md5.update(chunk)
                sha256.update(chunk)
        return magic, {
            "MD5": md5.hexdigest().upper(),
            "SHA256": sha256.hexdigest().upper(),
        }

    @staticmethod
    def _get_file_type(magic: bytes) -> tuple[str, str]:
        """
        Grab file type based on magic number
        """
        matches: list[sig.interface.FileSignature] = sig.find_matches_for_file_header(
            file_header=magic
        )

        # List matches as (extension, description) tuple.
        poss_types: list[tuple[str, str]] = [
            (match.display_string, match.description) for match in matches
        ]

        # TODO Verify first matches
        return poss_types[0] if poss_types else ("Unknown", "Unknown")


# ---------------------------- #
# VirusTotal
# ---------------------------- #
class VirusTotalScanner:
    """
    VirusTotal Processing
    """

    def __init__(
        self, api_key: str | None = None, rate_limit_delay: int = VT_RATE_LIMIT_DELAY
    ) -> None:
        self.headers = {
            "accept": "application/json",
            "X-Apikey": resolve_vt_api_key(api_key),
        }
        self.url: str = "https://www.virustotal.com/api/v3/"
        self.rate_limit_delay: int = rate_limit_delay
        self.session: requests.Session = requests.Session()
        self.session.headers.update(self.headers)

    def __enter__(self) -> "VirusTotalScanner":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def check_hash(self, file_hash: str) -> dict[str, Any] | None:
        """
        Send hash to VirusTotal for scanning
        """
        cleaned_hash: str = file_hash.strip()
        if not cleaned_hash:
            return None
        url: str = f"{self.url}files/{cleaned_hash}"
        try:
            response: requests.Response = self.session.get(url, timeout=10)
        except requests.RequestException as e:
            logger.error("Error querying VirusTotal for hash %s: %s", cleaned_hash, e)
            return None

        if response.status_code == 200:
            try:
                payload: dict[str, Any] = response.json()
            except ValueError:
                logger.error(
                    "Invalid JSON response from VirusTotal for hash: %s", cleaned_hash
                )
                return None

            data: dict[str, Any] = payload.get("data", {})

            if not isinstance(data, dict):
                return None

            votes: dict[str, int] = data.get("attributes", {}).get("total_votes", {})
            mal_votes: int = votes.get("malicious", 0)
            if isinstance(mal_votes, int) and mal_votes > 0:
                logger.critical(
                    "VirusTotal reports hash %s as malicious (%d votes)",
                    cleaned_hash,
                    mal_votes,
                )

            return data
        elif response.status_code == 403:
            logger.error(
                "Access forbidden when querying VirusTotal: %s. Check API key.",
                cleaned_hash,
            )
        elif response.status_code == 404:
            # No results found for the hash
            return None
        elif response.status_code == 429:
            logger.error(
                "Rate limit exceeded when querying VirusTotal for hash: %s.",
                cleaned_hash,
            )
        elif response.status_code >= 500:
            logger.error(
                "Server error from VirusTotal. Status code: %d", response.status_code
            )
        else:
            logger.error(
                "Unexpected response from VirusTotal. Status code: %d",
                response.status_code,
            )
        return None

    def check_hashes(self, files: list[FileData]) -> None:
        """
        Send multiple hashes to VirusTotal for analysis
        """
        scannable: list[FileData] = [
            f for f in files if f.hashes.get("SHA256", "").strip()
        ]
        logger.info("Sending %d hashes to VirusTotal for analysis...", len(scannable))
        for i, file in enumerate(scannable):
            sha256: str = file.hashes["SHA256"].strip()
            file.vt_result = self.check_hash(sha256)
            if i < len(scannable) - 1 and self.rate_limit_delay > 0:
                time.sleep(self.rate_limit_delay)

    def close(self) -> None:
        """
        Close Session
        """
        self.session.close()


def build_parser() -> argparse.ArgumentParser:
    """
    Build argument parser
    """
    parser: argparse.ArgumentParser = argparse.ArgumentParser(prog="triageboi")
    parser.add_argument("paths", nargs="*", type=Path, default=[Path(".")])
    parser.add_argument("-a", "--virustotal", action="store_true")
    parser.add_argument("-r", "--recursive", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("-p", "--print", dest="print_console", action="store_true")
    parser.add_argument("-t", "--report", nargs="?", const="", default=None)
    parser.add_argument("-j", "--json", nargs="?", const="", default=None)
    return parser


def cli(argv: Sequence[str] | None = None) -> int:
    """
    Generate configuration for execution via CLI
    """
    args: argparse.Namespace = build_parser().parse_args(argv)
    config: TriageConfig = TriageConfig(
        paths=tuple(args.paths),
        recursive=args.recursive,
        verbose=args.verbose,
        print_console=args.print_console,
        virustotal=args.virustotal,
        vt_api_key=resolve_vt_api_key(),
        report_path=resolve_report_path(args.report, "triageboi_report", "txt"),
        json_path=resolve_report_path(args.json, "triageboi_json", "json"),
    )
    return main(config)


def create_default_factory() -> FileDataFactory:
    """
    Assemble a default factory with all binary parsers registered
    """
    registry: ParserRegistry = ParserRegistry()
    registry.register(PEParser())
    registry.register(ELFParser())
    registry.register(MachOParser())

    return FileDataFactory(registry)


def default_report_name(prefix: str, ext: str) -> Path:
    """
    Generate a default report name based on the current timestamp
    """
    ts: str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return Path(f"{prefix}_{ts}.{ext}")


DEFAULT_FACTORY: FileDataFactory = create_default_factory()


def generate_file_data(
    file: Path,
    verbose: bool = False,
    factory: FileDataFactory = None,
) -> FileData | None:
    """
    Take individual file and extract information
    """
    active_factory: FileDataFactory = (
        factory if factory is not None else create_default_factory()
    )
    try:
        return active_factory.create(path=file, verbose=verbose)
    except (FileNotFoundError, PermissionError) as e:
        logger.error("Unreadable file: %s: %s", file, e)
        return None
    except Exception as e:
        logger.error("Failed to process file: %s: %s", file, e)
        return None


def parse_paths(path: Path, recurse: bool) -> list[Path]:
    """
    Check path type and recurse if requested, return list of files to process
    """
    working_triage_list: list[Path] = []

    try:
        if path.is_file():
            # Run against individual file
            working_triage_list.append(path)
        elif path.is_dir():
            # Run against directory
            for sub_path in path.iterdir():
                if sub_path.name.startswith(("triageboi_report", "triageboi_json")):
                    # Skip previously generated reports
                    continue
                elif sub_path.is_dir(follow_symlinks=False):
                    # File is directory
                    if recurse:
                        working_triage_list.extend(
                            parse_paths(sub_path, recurse=recurse)
                        )
                else:
                    # Individual file
                    working_triage_list.append(sub_path)
    except Exception as e:
        logger.warning("Error processing path %s: %s", path, e)
    return working_triage_list


def resolve_report_path(option: str | None, prefix: str, ext: str) -> Path | None:
    """
    Resolve the report path based on user input or defaults
    """
    if option is None:
        return None
    elif option == "":
        return default_report_name(prefix, ext)
    else:
        return Path(option)


def resolve_vt_api_key(api_key: str | None = None) -> str:
    """
    Retrieve VT API key
    """
    if api_key:
        return api_key.strip()
    env_key: str = os.getenv("VT_API_KEY", "").strip()
    return env_key or VT_API_KEY.strip()


def main(config: TriageConfig, factory: FileDataFactory | None = None) -> int:
    """
    Process files and generate output
    """
    configure_logging(verbose=config.verbose)

    report_path: Path | None = config.report_path
    json_path: Path | None = config.json_path

    # If user doesn't provide output method, default to text report
    if report_path is None and json_path is None and not config.print_console:
        report_path = default_report_name("triageboi_report", "txt")

    # ---------------------------- #
    # Parse files
    # ---------------------------- #
    logger.info("triageboi %s executing...", __version__)
    files_to_triage: list[Path] = []

    # Generate list of files to analyze
    for path in config.paths:
        # Iterate through every path in options and parse for files/directories
        files_to_triage.extend(parse_paths(path=path, recurse=config.recursive))

    # ---------------------------- #
    # Triage files
    # ---------------------------- #
    triaged_files: list[FileData] = []
    active_factory: FileDataFactory = (
        factory if factory is not None else create_default_factory()
    )
    logger.info("Processing %d files...", len(files_to_triage))
    try:
        for file_path in tqdm(files_to_triage, desc="[<>]", ascii=" TRIAGEBOI+"):
            file_data: FileData | None = generate_file_data(
                file=file_path, verbose=config.verbose, factory=active_factory
            )
            if file_data is not None:
                triaged_files.append(file_data)
    except KeyboardInterrupt:
        logger.info(
            "User interrupted execution. Populating report with processed files..."
        )

    # ---------------------------- #
    # VirusTotal if Requested
    # ---------------------------- #
    vt_api_key: str = (config.vt_api_key or resolve_vt_api_key()).strip()
    if config.virustotal and not vt_api_key:
        logger.info("VirusTotal API key not provided. Skipping VT checks.")
    elif config.virustotal and vt_api_key:
        logger.info("VirusTotal API key provided. VT checks enabled.")
        with VirusTotalScanner(api_key=vt_api_key) as vt_scanner:
            vt_scanner.check_hashes(triaged_files)

    # ---------------------------- #
    # Emit Output
    # ---------------------------- #
    if config.print_console:
        TriageReporter(TextReportRenderer(), ConsoleSink()).emit(
            triaged_files, verbose=config.verbose
        )
    if report_path is not None:
        TriageReporter(TextReportRenderer(), FileSink(report_path)).emit(
            triaged_files, verbose=config.verbose
        )
    if json_path is not None:
        TriageReporter(JsonReportRenderer(), FileSink(json_path)).emit(
            triaged_files, verbose=config.verbose
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(cli())
