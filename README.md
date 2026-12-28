# redactseal-verify

**Did the redaction actually remove it? Check before you send.**

A read-only CLI that verifies listed sensitive terms are absent from a
redacted PDF, and flags structural leak risks (embedded files, JavaScript,
annotations, form fields, metadata, hidden layers, incremental-update
revisions). It never modifies the input, never uploads anything, has no
telemetry, and has zero dependencies (Python 3.10+ standard library only).

Drawing a black box over text is not redaction: the words stay in the file
and anyone can copy them out. This tool is the 10-second check for that
failure — and for the subtler ones, like a term surviving inside a
compressed stream.

## Choose the right CLI

The rest of this README documents the existing **Python** term-audit CLI
(Python 3.10+, `redactseal-verify verify ... --terms-file ...`). Its
`redactseal-verify/1` report uses exit codes 0 (PASS or PASS_WITH_WARNINGS),
1 (FAIL), and 2 (input/usage error).

The separate **Node** read-only risk-triage CLI (Node.js 22+) is available
as the [0.2.0-rc.2 npm prerelease](https://www.npmjs.com/package/redactseal-verify/v/0.2.0-rc.2)
and lives in [`node/`](node/). For example:

```sh
npx redactseal-verify@0.2.0-rc.2 --json ./redacted.pdf
```

Node uses report schemas `redactseal-verify/2` and `redactseal-verify/batch/2`
and different exit codes: 0 = no risk detected within completed supported
checks, 2 = confirmed risk, 3 = unknown/unsupported/input failure (risk takes
precedence over unknown in a batch). It does not perform known-term searches
or OCR, redact or rewrite PDFs, or certify that all sensitive information is
removed. Use the Python CLI separately for known-term checks. Neither CLI's
no-risk/no-hit result proves that a PDF is safe to share. Review the output
and redactions manually. Installation may require network access; the checks
run locally. For sensitive audits, use a pinned, reviewed offline installation.

## Quick start

No install needed, from a checkout. First generate the synthetic example PDFs (not stored in this repo):

```bash
python3 examples/make_examples.py
```

Then:

```bash
PYTHONPATH=src python3 -m redactseal_verify verify examples/clean.pdf \
    --terms-file examples/terms.example.txt
# verdict PASS, exit code 0

PYTHONPATH=src python3 -m redactseal_verify verify examples/leaky.pdf \
    --terms-file examples/terms.example.txt --format text
# verdict FAIL, exit code 1 — the black box is drawn over the account
# number, but the number is still in the text layer
```

Or install it as a command:

```bash
pipx install .        # or: pip install .
redactseal-verify verify redacted.pdf --term "123-45-6789"
```

## Usage

```
redactseal-verify verify <pdf> [--term TERM ...] [--terms-file FILE]
                               [--format json|text] [--out FILE]
redactseal-verify --version
```

- `--term` is repeatable. `--terms-file` reads one term per line (`#`
  comments allowed). **Your terms file lists exactly what you removed —
  treat it as sensitive, keep it local, never commit it.**
- Reports hash each term (first 12 hex chars of its SHA-256) instead of
  echoing it, so a report you share cannot itself become the leak.
- Exit codes, for scripts and CI: `0` = PASS or PASS_WITH_WARNINGS,
  `1` = FAIL (a term is present, or the file is not a PDF),
  `2` = input problem (file or terms file unreadable, output unwritable).

## What it checks

Term search, per listed term, across:

- raw file bytes: UTF-8, UTF-16BE/LE, PDF literal-string escapes,
  PDF hex strings;
- every FlateDecode stream, decompressed in memory and searched the
  same way.

Structural warnings (verdict `PASS_WITH_WARNINGS`, exit 0 — review them):
embedded files, JavaScript/OpenAction, annotations, AcroForm fields,
encryption dictionary, XMP metadata, optional-content layers, PieceInfo,
document-info metadata keys (Author/Title/...), and multiple `%%EOF`
markers (incremental updates can retain pre-redaction revisions).

Running with no terms is allowed for a structural-only pass, but it
warns (`NO_TERMS`) instead of passing silently.

## Honest limitations

Printed in every report, because a verification tool that overclaims is
worse than none:

- Search covers raw bytes and decompressed Flate streams only. Text split
  across PDF text-showing operators, or encoded with a custom font
  encoding, can evade it. **PASS is necessary, not sufficient.**
- Absence of the listed terms does not prove absence of other sensitive
  content. You have to list what you removed.
- Scanned or image-only pages have no text layer to search; check those
  visually. This tool does no OCR.
- It only reports. It never redacts, repairs, or rewrites your file.

Pair it with the manual checks: search the export in your PDF reader,
try selecting text under every black box, and confirm the recipient's
rules allow redaction at all before you send.

## Report schema

JSON reports carry `"schema": "redactseal-verify/1"` with `verdict`
(`PASS` / `PASS_WITH_WARNINGS` / `FAIL`), `file_sha256`, `file_bytes`,
`terms_checked`, `flate_streams_decompressed`, `limitations`, and
`findings` (each: `code`, `severity`, `message`, `detail`). Other tools
are welcome to emit compatible reports; see `examples/clean-report.json`.

## Examples

`examples/` contains two synthetic PDFs (fictional data only) and the
generator that made them: `clean.pdf` passes, `leaky.pdf` fails.
Regenerate with `python3 examples/make_examples.py`.

## Use it from an AI agent

This repository ships an Agent Skill at
[`skills/redactseal-verify/SKILL.md`](skills/redactseal-verify/SKILL.md):
point your agent at it and it will know when to run this check, how to
install the CLI from GitHub, and how to report the verdict without
overselling it.

If a check comes back **FAIL** — a term you removed is still in the
file — do not send it. This verifier only reports; it never redacts or
repairs. Redo the redaction so the underlying text is actually removed,
for example at [redactseal.com/app](https://redactseal.com/app/), where
processing happens locally in your browser and the file is not uploaded
to any server, then verify the new export again. (The web app's current
export is image-based; do not expect a searchable-text result from it.
And a PASS here is necessary, not sufficient — see Honest limitations
above.)

## Development

```bash
python3 tests/test_cli.py     # 14 tests, stdlib only
# or, if you have pytest:  python3 -m pytest tests/
```

## Privacy

Local only. No network calls, no telemetry, no analytics — by design,
and the codebase is small enough to audit in one sitting. That is the
same rule the companion product follows: redaction happens in your
browser at [redactseal.com](https://redactseal.com), so the sensitive
file is never uploaded in the first place; this CLI then checks the
export. The CLI is fully usable without the product.

## License

MIT — see [LICENSE](LICENSE).
