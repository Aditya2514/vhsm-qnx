#!/usr/bin/env python3
"""extract-codelab.py CODELAB.md OUTDIR - vHSM for QNX: write out the files a reader
of the codelab creates. Every fenced block preceded by `<!-- file: NAME -->` is
appended to OUTDIR/NAME, in order (parts of one file are separated by a blank line).
Used by the dry run to build exactly what the codelab tells the reader to type.

Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
"""
import os, re, sys

md, out = open(sys.argv[1]).read(), sys.argv[2]
os.makedirs(out, exist_ok=True)
files = {}
for m in re.finditer(r"<!-- file: (\S+) -->\n```[a-z]*\n(.*?)\n```", md, re.S):
    files.setdefault(m.group(1), []).append(m.group(2))
for name, blocks in files.items():
    with open(os.path.join(out, name), "w") as f:
        f.write("\n\n".join(blocks) + "\n")
    print(f"{name}: {len(blocks)} block(s)")
