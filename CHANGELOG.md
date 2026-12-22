# Changelog

## 0.1.0 — unreleased (prepared 2026-12-22, repository not yet published)

- Term search across raw bytes (UTF-8, UTF-16BE/LE, literal-string
  escapes, hex strings) and decompressed Flate streams.
- Structural warnings: embedded files, JavaScript/OpenAction,
  annotations, AcroForm, encryption, XMP metadata, optional-content
  layers, PieceInfo, metadata keys, incremental-update revisions.
- JSON report schema `redactseal-verify/1`; terms hashed, never echoed.
- `--format text`, `--out`, `--version`; exit codes 0/1/2 for CI.
- Synthetic examples (clean PASS / black-box leaky FAIL), 14 tests.
- Zero dependencies, Python 3.10+, MIT license.
