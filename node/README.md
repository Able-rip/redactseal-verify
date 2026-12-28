# redactseal-verify (Node CLI 0.2.0-rc.3)

**Did the redaction actually remove it? Check before you send.**

This is the new Node CLI companion to the existing Python term-audit CLI in
Able-rip/redactseal-verify. It audits bounded PDF structure and content-stream
heuristics in memory; it does not redact, rewrite, upload, or certify PDFs.
No runtime npm dependencies or telemetry. Installation/download can require a
network connection; the audit itself does not.

## Local candidate usage

From an unpacked test package (not published to npm yet):

```sh
node bin/redactseal-verify.mjs ./redacted.pdf
node bin/redactseal-verify.mjs --json ./redacted.pdf
node bin/redactseal-verify.mjs --format json ./redacted.pdf
```

After this exact version is published, use `npx redactseal-verify@0.2.0-rc.3 ./redacted.pdf --json`.
Install a pinned, reviewed local package in CI rather than dynamically downloading
the latest package during a sensitive audit. On later offline runs use the
installed executable.

| Exit | Interpretation |
|---|---|
| 0 | No risk detected within the **completed supported checks**; no safety certificate |
| 2 | At least one confirmed risk category flagged, including confirmed indexed orphan objects; do not treat as safe |
| 3 | Unknown, unsupported or input failure; do not treat as safe |

Multiple explicitly named regular files are supported (up to 50); exit 2 takes
precedence over 3 if the batch contains both risk and unknown. If no confirmed risk exists and any result is unknown, exit 3. The JSON output
uses `redactseal-verify/2` and `redactseal-verify/batch/2`, only category IDs,
statuses, count, limitations, and exit status; no paths or source values or
document hashes. A risk count is a count of **categories**, not occurrences.

The legacy Python command `redactseal-verify verify ... --terms-file ...`,
its `redactseal-verify/1` schema and exit codes are unchanged. Use that separate
CLI for known-term searches. A no-hit result in either interface is not a
permission to share.

## Six requested risk surfaces (category mapping)

| Risk surface | Existing report category |
|---|---|
| RS-01 covered native text | `coveredText` |
| RS-02 annotations and forms | `notes`, `details` |
| RS-03 incremental history | `history` |
| RS-04 document metadata | `details` |
| RS-05 hidden native text | `hiddenText` |
| RS-06 navigation and embedded content | `navigation`, `notes` |

These are aggregate heuristic categories, not separate exhaustive RS-01–06 certifications.
A category can be unknown. Individual mechanisms such as every possible XMP,
AcroForm or JavaScript representation are not proven covered by this mapping.
The existing nine-category JSON schema and exit precedence are unchanged.

## What is checked

- Possible hidden/covered native text (content-stream geometry heuristics).
- Image metadata indicators (bounded inspection, not OCR).
- Document details, annotations, form fields, bookmarks/embedded resources,
  optional layers and incremental history indicators.
- Indexed unreachable logical objects for supported xref layouts.

**Limits:** 24 MiB, 100 pages, bounded parser subprocess (15 seconds and 256
MiB V8 old-space, not an OS memory sandbox). Encrypted, malformed or
unsupported structures and incomplete reachability checks return unknown.
Complex encodings, graphics patterns, image overlays, custom fonts, scanned
content, and intentionally missed visible information may escape detection.
No original-to-export matching, OCR or pixel-level redaction verification.
Always review all marks and recipient expectations. This tool does not
guarantee all sensitive information is removed, and visible text may include
unmarked sensitive information.

This Node CLI does not implement the proposed MCP write/redact/pattern scanning
tools. Its local audit API is available to reviewed integrations via
`auditBytes(Uint8Array)`; it does not read arbitrary paths unless a caller
passes one to the explicit CLI or `auditFile`. For agents, independently
authorize file access before invoking it.

## Development & provenance

The three vendored, unchanged source modules under `src/core/` originate from
the authorized RedactSeal M5 subset at commit `eb052321e4d362fea51bb7b0f42a2ebfedcec78f`.
See SOURCE-PINS.json and third-party license notices. No website commercial
licensing or deployment code is included. The Node bundle is built with pinned
versions listed in SOURCE-PINS.json; source and dependency notices accompany it.

Local tests use synthetic PDF fixtures only. No benchmark throughput or
universal coverage claim is made.

License: MIT; see LICENSE and licenses/.

### Package contents and release status

This standalone Node package is intended to live under `node/` in the existing
repository. It is not a replacement for the existing Python package or its
known-term verification policy. It exposes a typed ESM API (`AuditResult`,
`RiskCategory` and `auditBytes`/`auditFile`) and a `SBOM.cdx.json` inventory of
vendored runtime bundle components; the source pins and full notices are
included. This is not a vulnerability audit.

This package has no `--mcp` option; the separate stdio proof is not
part of this package. The candidate has no MCP server, PII scanner,
redaction command, page-level risk attribution, or automatic safety guarantee.
A local tool client or model can itself transmit arguments or results; local
execution is only a property of this CLI, not a claim about external hosts.

**Release gate:** the risk/unknown exit precedence in this prerelease is exactly
the existing implemented behavior above. The orphaned-object classification and
mixed-batch exit precedence are awaiting owner sign-off; do not publish a
changed same-version tarball or advertise a definitive exit-code interpretation
until the final approved implementation, documentation and package have been
rebuilt and independently re-tested together.
