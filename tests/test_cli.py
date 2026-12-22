"""Plain-assert tests; run under pytest or the stdlib runner in README.

All fixtures are synthetic. The SSN-shaped value is the well-known fictional
example 123-45-6789; never put a real identifier in a test.
"""
import json
import sys
import tempfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from redactseal_verify.checks import verify
from redactseal_verify.cli import main

TERM = "123-45-6789"
CLEAN = b"%PDF-1.7\n/Type /Page\n%%EOF"


def codes(report):
    return [f["code"] for f in report["findings"]]


def test_clean_pdf_passes():
    r = verify(CLEAN, [TERM])
    assert r["verdict"] == "PASS", r


def test_leaked_term_fails():
    r = verify(b"%PDF-1.7\n" + TERM.encode() + b"\n%%EOF", [TERM])
    assert r["verdict"] == "FAIL"
    assert "TERM_PRESENT" in codes(r)


def test_not_pdf_fails():
    assert verify(b"hello", [])["verdict"] == "FAIL"


def test_report_is_json_serialisable_and_hides_term():
    r = verify(b"%PDF-1.7\n" + TERM.encode(), [TERM])
    assert TERM not in json.dumps(r)


def test_flate_stream_leak_fails():
    blob = zlib.compress(("BT (" + TERM + ") Tj ET").encode())
    pdf = b"%PDF-1.7\n/Type /Page\nstream\n" + blob + b"\nendstream\n%%EOF"
    r = verify(pdf, [TERM])
    assert r["verdict"] == "FAIL", r
    assert r["flate_streams_decompressed"] == 1
    hit = [f for f in r["findings"] if f["code"] == "TERM_PRESENT"][0]
    assert hit["detail"]["hits_by_layer"].get("flate_stream") == 1


def test_flate_stream_clean_passes():
    blob = zlib.compress(b"BT (nothing sensitive) Tj ET")
    pdf = b"%PDF-1.7\n/Type /Page\nstream\n" + blob + b"\nendstream\n%%EOF"
    assert verify(pdf, [TERM])["verdict"] == "PASS"


def test_hex_string_leak_fails():
    hexed = TERM.encode().hex().upper().encode()
    pdf = b"%PDF-1.7\n<" + hexed + b">\n%%EOF"
    assert verify(pdf, [TERM])["verdict"] == "FAIL"


def test_utf16_leak_fails():
    pdf = b"%PDF-1.7\n" + TERM.encode("utf-16-be") + b"\n%%EOF"
    assert verify(pdf, [TERM])["verdict"] == "FAIL"


def test_no_terms_warns_not_passes():
    r = verify(CLEAN, [])
    assert r["verdict"] == "PASS_WITH_WARNINGS"
    assert "NO_TERMS" in codes(r)


def test_duplicate_terms_checked_once():
    r = verify(CLEAN, [TERM, TERM, ""])
    assert r["terms_checked"] == 1
    assert codes(r).count("TERM_ABSENT") == 1


def test_incremental_update_warns():
    r = verify(CLEAN + b"\n" + TERM.encode()[:0] + b"%%EOF", [TERM])
    assert "INCREMENTAL_UPDATES" in codes(r)
    assert r["verdict"] == "PASS_WITH_WARNINGS"


def test_structure_warnings():
    pdf = (b"%PDF-1.7\n/Annots /AcroForm /EmbeddedFile /JavaScript "
           b"/Author (Someone) /Encrypt\n%%EOF")
    r = verify(pdf, [TERM])
    for code in ("ANNOTATIONS", "ACROFORM", "EMBEDDED_FILE", "JAVASCRIPT",
                 "METADATA_KEY", "ENCRYPTED"):
        assert code in codes(r), code
    assert r["verdict"] == "PASS_WITH_WARNINGS"


def test_cli_exit_codes_and_terms_file():
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        clean = tmp / "clean.pdf"
        clean.write_bytes(CLEAN)
        leaky = tmp / "leaky.pdf"
        leaky.write_bytes(b"%PDF-1.7\n" + TERM.encode() + b"\n%%EOF")
        terms = tmp / "terms.txt"
        terms.write_text("# fictional\n" + TERM + "\n\n", encoding="utf-8")
        out = tmp / "report.json"
        assert main(["verify", str(clean), "--terms-file", str(terms),
                     "--out", str(out)]) == 0
        assert json.loads(out.read_text())["verdict"] == "PASS"
        assert main(["verify", str(leaky), "--term", TERM,
                     "--out", str(out)]) == 1
        assert json.loads(out.read_text())["verdict"] == "FAIL"
        assert main(["verify", str(tmp / "missing.pdf")]) == 2
        assert main(["verify", str(clean), "--terms-file",
                     str(tmp / "missing.txt")]) == 2


def test_cli_text_format_hides_term():
    import contextlib
    import io
    with tempfile.TemporaryDirectory() as tmp:
        leaky = Path(tmp) / "leaky.pdf"
        leaky.write_bytes(b"%PDF-1.7\n" + TERM.encode() + b"\n%%EOF")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["verify", str(leaky), "--term", TERM,
                       "--format", "text"])
        assert rc == 1
        assert "verdict: FAIL" in buf.getvalue()
        assert TERM not in buf.getvalue()


if __name__ == "__main__":
    names = [n for n in sorted(dir()) if n.startswith("test_")]
    for name in names:
        globals()[name]()
        print("PASS", name)
    print("%d tests passed" % len(names))
