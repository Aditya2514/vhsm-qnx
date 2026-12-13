#!/usr/bin/env python3
"""gen-codelab.py - vHSM for QNX: build the codelab markdown from its template.

The code blocks in the codelab are cut from the tested sources in
examples/devcrypto-mini/, so the codelab never drifts from code that builds:
  docs/codelab/codelab.md.in  ->  docs/codelab/qnx-devcrypto-virtio/qnx-devcrypto-virtio.md

Copyright 2026 Aditya. SPDX-License-Identifier: Apache-2.0
"""
import os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX = os.path.join(ROOT, "examples", "devcrypto-mini")
plugin = open(os.path.join(EX, "mini-plugin.c")).read()

# mini-plugin.c is shown in four parts, split at these section comments
cuts = ["/* ---- per client session state", "/* Cipher init:", "/* ---- registration"]
pos = [0] + [plugin.index(c) for c in cuts] + [len(plugin)]
parts = [plugin[a:b].rstrip("\n") for a, b in zip(pos, pos[1:])]
fill = {
    "PLUGIN_A": parts[0], "PLUGIN_B": parts[1], "PLUGIN_C": parts[2], "PLUGIN_D": parts[3],
    "CLIENT": open(os.path.join(EX, "cbc-client.c")).read().rstrip("\n"),
    "MAKEFILE": open(os.path.join(EX, "Makefile")).read().rstrip("\n"),
}
text = open(os.path.join(ROOT, "docs", "codelab", "codelab.md.in")).read()
for k, v in fill.items():
    assert "{{%s}}" % k in text, k
    text = text.replace("{{%s}}" % k, v)
assert "{{" not in text
out = os.path.join(ROOT, "docs", "codelab", "qnx-devcrypto-virtio", "qnx-devcrypto-virtio.md")
os.makedirs(os.path.dirname(out), exist_ok=True)
open(out, "w").write(text)
print("wrote", os.path.relpath(out, ROOT))
