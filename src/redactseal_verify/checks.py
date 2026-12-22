"""Read-only checks. Never modifies the input file. Stdlib only.

Search layers, in order:
1. Raw file bytes (UTF-8, UTF-16BE/LE, PDF literal-string escapes, hex strings).
2. FlateDecode streams, decompressed in memory with zlib, searched the same way.

This is a necessary-not-sufficient check: it cannot see text that is split
across PDF text-showing operators, encoded with a custom font encoding, or
rendered only as pixels. A PASS means "none of the listed terms were found
by these layers", never "this file is safe".
"""
from __future__ import annotations

import hashlib
import re
import zlib
from dataclasses import dataclass, field

SCHEMA = "redactseal-verify/1"

LIMITATIONS = [
    "Search covers raw bytes and decompressed Flate streams only; text split "
    "across PDF operators or encoded with custom font encodings can evade it.",
    "Absence of listed terms does not prove absence of other sensitive content.",
    "Scanned/image-only pages contain no text layer to search; check them visually.",
    "This tool is read-only and never redacts; it only reports.",
]


@dataclass
class Finding:
    code: str
    severity: str  # fail | warn | info
    message: str
    detail: dict = field(default_factory=dict)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _term_variants(term: str):
    raw = term.encode("utf-8")
    yield raw
    yield term.encode("utf-16-be")
    yield term.encode("utf-16-le")
    esc = term.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    if esc != term:
        yield esc.encode("utf-8")
    # PDF hex strings: <3132332D3435...> with optional whitespace ignored by
    # readers; we match the contiguous form in both cases.
    hexed = raw.hex()
    yield hexed.encode("ascii")
    yield hexed.upper().encode("ascii")


def decompressed_streams(data: bytes):
    """Yield zlib-decompressed contents of stream...endstream blocks."""
    out = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        blob = m.group(1)
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                out.append(zlib.decompress(blob, wbits))
                break
            except zlib.error:
                continue
    return out


def check_terms_absent(data: bytes, terms, streams=None):
    findings = []
    streams = decompressed_streams(data) if streams is None else streams
    layers = [("raw", data)] + [("flate_stream", s) for s in streams]
    seen = []
    for term in terms:
        if term and term not in seen:
            seen.append(term)
    if not seen:
        findings.append(Finding(
            "NO_TERMS", "warn",
            "No terms supplied; structural checks only, nothing was searched for"))
        return findings
    for term in seen:
        variants = set(_term_variants(term))
        hits = {}
        for name, blob in layers:
            count = sum(blob.count(v) for v in variants)
            if count:
                hits[name] = hits.get(name, 0) + count
        digest = sha256_hex(term.encode("utf-8"))[:12]
        if hits:
            findings.append(Finding(
                "TERM_PRESENT", "fail",
                "Sensitive term still present in the file",
                {"term_sha256": digest, "hits_by_layer": hits}))
        else:
            findings.append(Finding(
                "TERM_ABSENT", "info",
                "Term not found in raw bytes or decompressed streams",
                {"term_sha256": digest}))
    return findings


_STRUCTURE_MARKERS = [
    (b"/EmbeddedFile", "EMBEDDED_FILE", "Embedded file attachment present; attachments can carry unredacted originals"),
    (b"/EmbeddedFiles", "EMBEDDED_FILES", "Embedded-files name tree present"),
    (b"/JavaScript", "JAVASCRIPT", "JavaScript action present"),
    (b"/OpenAction", "OPEN_ACTION", "OpenAction present"),
    (b"/Annots", "ANNOTATIONS", "Annotations present; check comments do not leak redacted content"),
    (b"/AcroForm", "ACROFORM", "Form fields present; check field values"),
    (b"/Encrypt", "ENCRYPTED", "Encryption dictionary present; search coverage may be reduced"),
    (b"/Metadata", "XMP_METADATA", "XMP metadata stream present; check it for titles/authors"),
    (b"/OCProperties", "OPTIONAL_CONTENT", "Optional-content (layer) properties present; hidden layers can carry content"),
    (b"/PieceInfo", "PIECE_INFO", "PieceInfo present; application-private data may remain"),
]
_METADATA_KEYS = [b"/Author", b"/Creator", b"/Producer", b"/Title", b"/Keywords", b"/Subject"]


def check_structure(data: bytes):
    findings = []
    if not data.startswith(b"%PDF-"):
        findings.append(Finding("NOT_PDF", "fail", "File does not start with %PDF- header"))
        return findings
    findings.append(Finding("PDF_HEADER", "info", "PDF header present",
                            {"version": data[5:8].decode("latin1", "replace")}))
    for marker, code, msg in _STRUCTURE_MARKERS:
        if marker in data:
            findings.append(Finding(code, "warn", msg, {"count": data.count(marker)}))
    for key in _METADATA_KEYS:
        if key in data:
            findings.append(Finding("METADATA_KEY", "warn", "Metadata key present",
                                    {"key": key.decode()}))
    eofs = data.count(b"%%EOF")
    if eofs > 1:
        findings.append(Finding(
            "INCREMENTAL_UPDATES", "warn",
            "Multiple %%EOF markers: incremental updates can retain pre-redaction revisions",
            {"count": eofs}))
    pages = len(re.findall(rb"/Type\s*/Page[^s]", data))
    findings.append(Finding("PAGE_MARKERS", "info",
                            "Page markers counted (heuristic)", {"count": pages}))
    return findings


def verify(data: bytes, terms):
    streams = decompressed_streams(data)
    findings = check_structure(data) + check_terms_absent(data, terms, streams)
    failed = any(f.severity == "fail" for f in findings)
    warned = any(f.severity == "warn" for f in findings)
    unique_terms = len({t for t in terms if t})
    return {
        "schema": SCHEMA,
        "file_sha256": sha256_hex(data),
        "file_bytes": len(data),
        "terms_checked": unique_terms,
        "flate_streams_decompressed": len(streams),
        "verdict": "FAIL" if failed else "PASS_WITH_WARNINGS" if warned else "PASS",
        "limitations": LIMITATIONS,
        "findings": [f.__dict__ for f in findings],
    }
