#!/usr/bin/env python3
"""Feeds brsync broken and malicious peers.

Whatever arrives, it must end by itself, with an error of its own and not a trap or a crash, and
write nothing outside the destination.

    tests/hostile.py build/brsync [--rounds N] [--seed N]
"""
import argparse, os, random, shutil, struct, subprocess, sys, tempfile

RELAY = r'''#!/usr/bin/env python3
# Stands in for ssh: runs the server and corrupts a few bytes in one direction.
import os, random, select, subprocess, sys
r = random.Random(int(os.environ["SEED"])); way = r.choice("io"); skip = r.choice([0, 4, 8, 60, 400]); rate = r.choice([30, 300, 3000])
argv = sys.argv[1:]; argv = argv[2:] if argv[0] == "-l" else argv
p = subprocess.Popen(["sh", "-c", " ".join(argv[1:])], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
seen = {"i": 0, "o": 0}
def pass_on(data, which, write):
    data = bytearray(data)
    if which == way:
        at = max(0, skip - seen[which]) + r.randrange(rate)
        while at < len(data):
            how = r.random()
            if how < 0.6: data[at] = r.randrange(256)
            elif how < 0.8: data[at] ^= 1 << r.randrange(8)
            elif how < 0.9: del data[at:at + r.randrange(1, 9)]
            else: data[at:at] = r.randbytes(r.randrange(1, 9))
            at += 1 + r.randrange(rate)
    seen[which] += len(data)
    try: write(bytes(data))
    except OSError: pass
fds = [0, p.stdout.fileno()]
while p.stdout.fileno() in fds:
    ready = select.select(fds, [], [], 10)[0]
    if not ready: p.kill(); break
    if 0 in ready:
        data = os.read(0, 65536)
        if data: pass_on(data, "i", p.stdin.write)
        else: fds.remove(0); p.stdin.close()
    if p.stdout.fileno() in ready:
        data = os.read(p.stdout.fileno(), 65536)
        if data: pass_on(data, "o", lambda d: os.write(1, d))
        else: fds.remove(p.stdout.fileno())
p.kill(); sys.exit(p.wait() & 0x7f)
'''


def tree(root, r):
    for i in range(25):
        p = f"{root}/{r.choice('abc')}/{r.choice('xy')}/f{i}"; os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f: f.write(r.randbytes(r.choice([0, 10, 5000, 90_000])))
    os.symlink("target", f"{root}/link"); os.link(p, f"{root}/hard")


def outside(top): return sorted(os.path.relpath(os.path.join(d, f), top) for d, ds, fs in os.walk(top) for f in fs + ds if not os.path.join(d, f).startswith((f"{top}/src", f"{top}/dst")))


def corrupted(ours, tmp, rounds, seed):
    bad = 0; codes = {}
    relay = f"{tmp}/relay"; open(relay, "w").write(RELAY); os.chmod(relay, 0o755)
    for n in range(rounds):
        r = random.Random(seed + n); top = f"{tmp}/t"; shutil.rmtree(top, ignore_errors=True); os.makedirs(top)
        tree(f"{top}/src", r); shutil.copytree(f"{top}/src", f"{top}/dst", symlinks=True)
        for d, _, fs in os.walk(f"{top}/dst"):
            for f in fs:
                if r.random() < 0.5 and not os.path.islink(f"{d}/{f}"):
                    with open(f"{d}/{f}", "ab") as h: h.write(b"changed")
        before = outside(top)
        flags = ["-aH", "--no-whole-file", f"--protocol={r.choice([27, 28, 29, 30, 31])}"] + r.choice([[], ["-z"], ["--delete"], ["-c"], ["-z", "--delete-after"], ["--inplace"], ["-n"]])
        ends = r.choice([(f"{top}/src/", f"h:{top}/dst/"), (f"h:{top}/src/", f"{top}/dst/")])
        argv = [ours, *flags, "-e", relay, f"--rsync-path={ours}", "--timeout=15", *ends]
        try: p = subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=40, env=dict(os.environ, SEED=str(seed + n))); code, err = p.returncode, p.stderr
        except subprocess.TimeoutExpired as e: code, err = "HANG", e.stderr or b""
        codes[code] = codes.get(code, 0) + 1
        if code == "HANG" or code < 0 or code == 101 or b"blood trap" in err or outside(top) != before:
            bad += 1; print(f"FAIL seed {seed + n}: exit {code}\n    {' '.join(argv)}\n    {err[-600:].decode(errors='replace')}")
    print(f"corrupted streams: {rounds - bad} of {rounds} ended cleanly; exit statuses {dict(sorted(codes.items(), key=str))}")
    return bad


def md4(data):
    """RFC 1320. Python's own is gone from many builds of OpenSSL."""
    rol = lambda x, n: ((x << n) | (x & 0xffffffff) >> (32 - n)) & 0xffffffff
    h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]; size = len(data)
    data += b"\x80" + bytes((55 - size) % 64) + struct.pack("<Q", size * 8)
    for at in range(0, len(data), 64):
        x = struct.unpack("<16I", data[at:at + 64]); a, b, c, d = h
        for i in range(48):
            if i < 16: f, k, w, s = (b & c) | (~b & d), 0, i, (3, 7, 11, 19)[i % 4]
            elif i < 32: f, k, w, s = (b & c) | (b & d) | (c & d), 0x5a827999, i // 4 % 4 + i % 4 * 4, (3, 5, 9, 13)[i % 4]
            else: f, k, w, s = b ^ c ^ d, 0x6ed9eba1, (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)[i - 32], (3, 9, 11, 15)[i % 4]
            a, b, c, d = d, rol((a + f + k + x[w]) & 0xffffffff, s), b, c
        h = [(p + q) & 0xffffffff for p, q in zip(h, (a, b, c, d))]
    return struct.pack("<4I", *h)


def entry(name, mode, size=0, target=b"", flags=0):
    """A file list entry of protocol 29, with nothing shared with the one before."""
    out = struct.pack("<BB", flags | 0x40, 0)[:1] + struct.pack("<i", len(name)) + name + struct.pack("<iii", size, 1_600_000_000, mode)
    return out + (struct.pack("<i", len(target)) + target if target else b"")


def malicious(ours, tmp):
    """Servers that try to make a receiver write outside its destination."""
    S_LNK, S_REG, S_DIR = 0o120777, 0o100644, 0o040755; evil = f"{tmp}/m/outside".encode(); bad = 0
    lists = {
        # The same attack without an attack, to know that the forgery itself works.
        "honest server": [entry(b".", S_DIR, flags=1), entry(b"sub", S_DIR), entry(b"sub/planted", S_REG, 4)],
        "file through a symlink": [entry(b".", S_DIR, flags=1), entry(b"x", S_LNK, 1, evil), entry(b"x/planted", S_REG, 4)],
        "directory through a symlink": [entry(b".", S_DIR, flags=1), entry(b"x", S_LNK, 1, evil), entry(b"x/planted", S_DIR), entry(b"x/planted/f", S_REG, 4)],
        "climbing name": [entry(b".", S_DIR, flags=1), entry(b"../outside/planted", S_REG, 4)],
        "climb in the middle": [entry(b".", S_DIR, flags=1), entry(b"a", S_DIR), entry(b"a/../../outside/planted", S_REG, 4)],
        "absolute name": [entry(b".", S_DIR, flags=1), entry(evil + b"/planted", S_REG, 4)],
        "uninvited name": [entry(b"wanted", S_REG, 4), entry(b".ssh", S_DIR), entry(b".ssh/planted", S_REG, 4)],
        "excluded name": [entry(b".", S_DIR, flags=1), entry(b".ssh", S_DIR), entry(b".ssh/planted", S_REG, 4)],
        "endless name": [entry(b".", S_DIR, flags=1), b"\x40" + struct.pack("<i", 0x7fffffff)],
        "negative size": [entry(b".", S_DIR, flags=1), entry(b"f", S_REG, -5)],
    }
    server = f"{tmp}/evil"
    for name, items in lists.items():
        top = f"{tmp}/m"; shutil.rmtree(top, ignore_errors=True); os.makedirs(f"{top}/outside"); os.makedirs(f"{top}/dst")
        listing = b"".join(items) + b"\0" + struct.pack("<i", 0)
        # Then the contents of every file, whether or not they're asked for, with a good digest.
        files = [i for i, item in enumerate(items) if item[-4:] == struct.pack("<i", S_REG)]
        reply = b"".join(struct.pack("<iH", i, 0x8000) + bytes(16) + struct.pack("<i", 4) + b"evil" + bytes(4) + md4(struct.pack("<i", 7) + b"evil") for i in files)
        reply += struct.pack("<i", -1) * 3 + bytes(20)
        first, second = (struct.pack("<I", 7 << 24 | len(p)) + p for p in (listing, reply)); first = struct.pack("<ii", 29, 7) + first
        open(server, "w").write(f"#!/usr/bin/env python3\nimport os, signal, sys, time\nsignal.signal(signal.SIGPIPE, signal.SIG_DFL)\no = sys.stdout.buffer; o.write({first!r}); o.flush(); time.sleep(0.5); o.write({second!r}); o.flush(); time.sleep(0.5)\n"); os.chmod(server, 0o755)
        source, extra = {"uninvited name": ("h:wanted", []), "excluded name": ("h:x/", ["--exclude=.ssh"])}.get(name, ("h:x/", []))
        try: p = subprocess.run([ours, "-rlt", *extra, "--timeout=5", "-e", server, source, f"{top}/dst/"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=20); code, out = p.returncode, p.stdout
        except subprocess.TimeoutExpired as e: code, out = "HANG", e.stdout or b""
        if name == "honest server": ok = code == 0 and open(f"{top}/dst/sub/planted").read() == "evil"
        # Without its slash an absolute name is a relative one, which is what stock rsync makes of it.
        elif name == "absolute name": ok = os.listdir(f"{top}/outside") == [] and code == 0
        else: ok = os.listdir(f"{top}/outside") == [] and not any("planted" in f for _, _, f in os.walk(f"{top}/dst")) and code not in ("HANG", 0, 101) and code > 0
        bad += not ok; print(f"{'ok  ' if ok else 'FAIL'} {name}: exit {code}, {out[:160].decode(errors='replace').strip()!r}")
    return bad


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("brsync"); ap.add_argument("--rounds", type=int, default=300); ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args(); tmp = os.path.realpath(tempfile.mkdtemp(prefix="brsync-hostile."))
    try: failures = malicious(os.path.abspath(a.brsync), tmp) + corrupted(os.path.abspath(a.brsync), tmp, a.rounds, a.seed)
    finally: shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(1 if failures else 0)
