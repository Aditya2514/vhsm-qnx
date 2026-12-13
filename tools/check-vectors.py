#!/usr/bin/env python3
"""check-vectors.py - prove the test vectors in vcrypto-test.c are the official ones.

Pulls every key/IV/plaintext/ciphertext/subkey/MAC out of vcrypto-test.c and
compares it byte for byte with the published documents:
  * NIST SP 800-38A (2001), Appendix F.1.1 (ECB) and F.2.1 (CBC), AES-128
  * RFC 4493 (2006), section 4 (AES-CMAC)

By default both documents are downloaded into a temporary directory. Pass
--nist / --rfc to use local copies instead. Needs `pdftotext` (poppler).

Exit status: 0 if everything matches, 1 on any difference, 2 on usage errors.

Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

NIST_URL = "https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf"
RFC_URL = "https://www.rfc-editor.org/rfc/rfc4493.txt"
HERE = os.path.dirname(os.path.abspath(__file__))


def fetch(url, path):
    """Download url to path. Returns False (after printing why) on failure."""
    print("downloading %s" % url)
    # nvlpubs.nist.gov answers 403 to Python's default User-Agent.
    req = urllib.request.Request(url, headers={"User-Agent": "check-vectors/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r, open(path, "wb") as f:
            f.write(r.read())
        return True
    except OSError as e:          # URLError / HTTPError / timeouts are all OSError
        print("download failed: %s (use --nist/--rfc with local copies)" % e, file=sys.stderr)
        return False


def hexbytes(body):
    """'0x2b, 0x7e, ...' -> '2b7e...'"""
    return "".join(b.lower() for b in re.findall(r"0x([0-9a-fA-F]{2})", body))


def c_array(src, name):
    m = re.search(r"\b%s\[\d*\]\s*=\s*\{(.*?)\};" % re.escape(name), src, re.S)
    if not m:
        sys.exit("vcrypto-test.c: array %s not found" % name)
    return hexbytes(m.group(1))


def nist_checks(src, nist):
    def section(heading, end):
        # Body headings use two spaces ("F.1.1  ECB-..."); the table of contents uses one.
        i = nist.index(heading)
        return nist[i:nist.index(end, i + 1)]

    def field(sec, label):
        # Concatenate every "<label>   <32 hex digits>" line in the section, in order.
        return "".join(re.findall(r"^%s\s+([0-9a-f]{32})\s*$" % label, sec, re.M))

    f11 = section("F.1.1  ECB-AES128.Encrypt", "F.1.2")
    f21 = section("F.2.1  CBC-AES128.Encrypt", "F.2.2")
    return [
        ("nist_key    = F.1.1 Key",        c_array(src, "nist_key"),    field(f11, "Key")),
        ("nist_key    = F.2.1 Key",        c_array(src, "nist_key"),    field(f21, "Key")),
        ("nist_iv     = F.2.1 IV",         c_array(src, "nist_iv"),     field(f21, "IV")),
        ("nist_pt     = F.1.1 Plaintext",  c_array(src, "nist_pt"),     field(f11, "Plaintext")),
        ("nist_pt     = F.2.1 Plaintext",  c_array(src, "nist_pt"),     field(f21, "Plaintext")),
        ("nist_ecb_ct = F.1.1 Ciphertext", c_array(src, "nist_ecb_ct"), field(f11, "Ciphertext")),
        ("nist_cbc_ct = F.2.1 Ciphertext", c_array(src, "nist_cbc_ct"), field(f21, "Ciphertext")),
        # F.1.2 / F.2.2 (decrypt) are the same values run backwards, so they are covered.
    ]


def rfc_checks(src, rfc):
    r = rfc[rfc.index("4.  Test Vectors"):]

    def groups(text):
        # The RFC prints hex as space-separated 8-digit groups.
        return "".join(re.findall(r"\b[0-9a-f]{8}\b", text))

    def line_after(label, start=0):
        i = r.index(label, start) + len(label)
        return groups(r[i:r.index("\n", i)])

    rows = [
        ("nist_key = RFC K",  c_array(src, "nist_key"), line_after("K              ")),
        ("rfc_k1   = RFC K1", c_array(src, "rfc_k1"),   line_after("K1             ")),
        ("rfc_k2   = RFC K2", c_array(src, "rfc_k2"),   line_after("K2             ")),
    ]

    macs = re.findall(r'\{\s*"RFC 4493 Example (\d)[^"]*",\s*(\d+),\s*\{(.*?)\}\s*\}', src, re.S)
    if len(macs) != 4:
        sys.exit("vcrypto-test.c: expected 4 rfc_macs entries, found %d" % len(macs))
    for num, length, body in macs:
        ex = r.index("Example %s:" % num)
        nxt = r.find("Example %d:" % (int(num) + 1), ex)
        block = r[ex:nxt if nxt > 0 else len(r)]
        rows.append(("Example %s length" % num, length, re.search(r"len = (\d+)", block).group(1)))
        rows.append(("Example %s MAC" % num, hexbytes(body), line_after("AES-CMAC       ", ex)))
        # The message is the first <length> bytes of nist_pt.
        m = block.index("M ") if int(length) else -1
        doc_msg = groups(block[m:block.index("AES-CMAC")]) if m >= 0 else ""
        rows.append(("Example %s M = nist_pt[0:%s]" % (num, length),
                     c_array(src, "nist_pt")[:2 * int(length)], doc_msg))
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--src", default=os.path.join(HERE, "..", "vcrypto-test.c"))
    ap.add_argument("--nist", help="local copy of the SP 800-38A PDF")
    ap.add_argument("--rfc", help="local copy of rfc4493.txt")
    a = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        nist_pdf = a.nist or os.path.join(tmp, "sp800-38a.pdf")
        rfc_txt = a.rfc or os.path.join(tmp, "rfc4493.txt")
        if (not a.nist and not fetch(NIST_URL, nist_pdf)) or (not a.rfc and not fetch(RFC_URL, rfc_txt)):
            return 2
        try:
            nist = subprocess.run(["pdftotext", "-layout", nist_pdf, "-"],
                                  check=True, capture_output=True, text=True).stdout
            with open(rfc_txt) as f:
                rfc = f.read()
            with open(a.src) as f:
                src = f.read()
        except FileNotFoundError as e:
            hint = " (install poppler)" if e.filename == "pdftotext" else ""
            print("not found: %s%s" % (e.filename or e, hint), file=sys.stderr)
            return 2
        except subprocess.CalledProcessError as e:
            print("pdftotext failed on %s: %s" % (nist_pdf, e.stderr.strip()), file=sys.stderr)
            return 2

    rows = nist_checks(src, nist) + rfc_checks(src, rfc)
    bad = 0
    for name, mine, doc in rows:
        ok = mine == doc and (mine != "" or name.startswith("Example 1 M"))
        bad += not ok
        if ok:
            print("OK    %-30s %s" % (name, mine if mine else "(empty)"))
        else:
            print("DIFF  %-30s\n      vcrypto-test.c: %s\n      document      : %s" % (name, mine, doc))
    print("%d/%d match" % (len(rows) - bad, len(rows)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
