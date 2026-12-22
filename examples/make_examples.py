"""Generate the two synthetic example PDFs. Fictional data only.

clean.pdf  - the fictional account number was removed before export.
leaky.pdf  - a black rectangle is drawn over the number, but the number is
             still in the text layer. redactseal-verify must FAIL it.

Run: python3 examples/make_examples.py   (writes next to this script)
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent
ACCOUNT = "0000-1111-2222-3333"  # fictional


def build_pdf(lines, black_box=False):
    ops = ["BT /F1 14 Tf 72 720 Td"]
    for i, line in enumerate(lines):
        if i:
            ops.append("0 -24 Td")
        ops.append("(%s) Tj" % line.replace("(", "\\(").replace(")", "\\)"))
    ops.append("ET")
    if black_box:
        # Filled rectangle over the account line: looks redacted, is not.
        ops.append("0 g 72 668 260 20 re f")
    stream = "\n".join(ops).encode("ascii")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = bytearray(b"%PDF-1.7\n")
    offsets = []
    for i, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (i, body)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += (b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n"
            % (len(objects) + 1, xref))
    return bytes(out)


def main():
    clean = build_pdf([
        "Fictional bank statement (synthetic example)",
        "Account holder: Jane Example",
        "Account: ****-****-****-3333",
        "Payroll deposit: 2,500.00",
    ])
    leaky = build_pdf([
        "Fictional bank statement (synthetic example)",
        "Account holder: Jane Example",
        "Account: " + ACCOUNT,
        "Payroll deposit: 2,500.00",
    ], black_box=True)
    (HERE / "clean.pdf").write_bytes(clean)
    (HERE / "leaky.pdf").write_bytes(leaky)
    print("wrote clean.pdf (%d bytes), leaky.pdf (%d bytes)"
          % (len(clean), len(leaky)))


if __name__ == "__main__":
    main()
