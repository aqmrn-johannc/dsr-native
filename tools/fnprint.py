#!/usr/bin/env python3
# Per-function fingerprints of an ARM64 .so (functions from .eh_frame FDEs): start, size, hash of the mnemonics,
# hash of the instructions with numbers masked, and the name (llvm-nm, when the library has symbols).
import hashlib, re, subprocess, sys
objdump, nm, lib = sys.argv[1], sys.argv[2], sys.argv[3]
frames = subprocess.run([objdump, '--dwarf=frames', lib], capture_output=True, text=True).stdout
ranges = sorted({(int(a, 16), int(b, 16)) for a, b in re.findall(r'pc=([0-9a-f]+)\.\.\.([0-9a-f]+)', frames)})
dis = subprocess.run([objdump, '-d', '--no-show-raw-insn', lib], capture_output=True, text=True).stdout
ins = {}
for line in dis.splitlines():
    m = re.match(r'\s+([0-9a-f]+):\s+(\S+)\s*(.*)', line)
    if m: ins[int(m.group(1), 16)] = (m.group(2), m.group(3))
names = {}
try:
    for line in subprocess.run([nm, '-C', '--defined-only', lib], capture_output=True, text=True).stdout.splitlines():
        p = line.split(' ', 2)
        if len(p) == 3 and p[1] in 'tTwW': names.setdefault(int(p[0], 16), p[2])
except Exception:
    pass
num = re.compile(r'(0x[0-9a-f]+|#-?[0-9]+|\b[0-9a-f]{4,}\b|<[^>]*>)')
for a, b in ranges:
    mn, full = hashlib.sha1(), hashlib.sha1()
    n = 0
    for x in range(a, b, 4):
        i = ins.get(x)
        if not i: continue
        n += 1
        mn.update(i[0].encode() + b';')
        full.update((i[0] + ' ' + num.sub('#', i[1])).encode() + b';')
    print('%x %d %s %s %s' % (a, b - a, mn.hexdigest()[:12], full.hexdigest()[:12], names.get(a, '')))
