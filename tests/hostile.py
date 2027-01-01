#!/usr/bin/env python3
"""Feeds brsync broken and malicious peers.

Whatever arrives, it must end by itself, with an error of its own and not a trap or a crash, and
write nothing outside the destination. A daemon mustn't read anything outside its module either.

    tests/hostile.py build/brsync [--rounds N] [--seed N]
"""
import argparse, os, random, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time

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


class Prey:
    """A daemon with one module, and things around it that are none of its clients' business."""
    def __init__(self, ours, tmp):
        self.top = f"{tmp}/d"; self.ours = ours; shutil.rmtree(self.top, ignore_errors=True); self.fill()
        with socket.create_server(("127.0.0.1", 0)) as s: self.port = s.getsockname()[1]
        with open(f"{self.top}/conf", "w") as f: f.write(f"port = {self.port}\naddress = 127.0.0.1\nuse chroot = no\nmunge symlinks = no\nlog file = {self.top}/log\ntimeout = 10\n" + ("uid = 0\ngid = 0\n" if os.geteuid() == 0 else "") + f"[m]\npath = {self.top}/mod\nread only = no\nexclude = /kept\n[mro]\npath = {self.top}/mod\n")
        self.said = open(f"{self.top}/said", "wb"); self.p = subprocess.Popen([ours, "--daemon", "--no-detach", f"--config={self.top}/conf"], stdin=subprocess.DEVNULL, stdout=self.said, stderr=self.said)
        for _ in range(100):
            try: socket.create_connection(("127.0.0.1", self.port), 1).close(); break
            except OSError: time.sleep(0.05)

    def fill(self):
        t = self.top; [shutil.rmtree(f"{t}/{d}", ignore_errors=True) for d in ("mod", "secret", "dst", "src")]
        for f, text in (("mod/a", "inside"), ("mod/sub/b", "inside"), ("secret/s", "SECRET"), ("secret/deep/s", "SECRET"), ("mod/kept/s", "SECRET"), ("mod/kept/deep/s", "SECRET"), ("src/new", "planted"), ("src/a", "planted"), ("src/sub/b", "planted")):
            os.makedirs(os.path.dirname(f"{t}/{f}"), exist_ok=True); open(f"{t}/{f}", "w").write(text)
        for name, target in (("out", "../secret"), ("absolute", f"{t}/secret"), ("file", "../secret/s"), ("sub/up", "../../secret"), ("twice", "out/deep")): os.symlink(target, f"{t}/mod/{name}")
        os.makedirs(f"{t}/dst")

    def shape(self, part): return sorted((os.path.join(d, f), os.lstat(os.path.join(d, f)).st_mode, os.lstat(os.path.join(d, f)).st_size) for d, ds, fs in os.walk(f"{self.top}/{part}") for f in fs + ds)

    def around(self): return {os.path.join(d, f): open(os.path.join(d, f)).read() if os.path.isfile(os.path.join(d, f)) else "" for part in ("secret", "mod/kept") for d, ds, fs in os.walk(f"{self.top}/{part}") for f in fs + ds} | {n: "" for n in os.listdir(self.top) if n not in ("log", "said", "conf")}

    def leaked(self): return [os.path.join(d, f) for d, _, fs in os.walk(f"{self.top}/dst") for f in fs if not os.path.islink(os.path.join(d, f)) and b"SECRET" in open(os.path.join(d, f), "rb").read()]

    def run(self, *args, port=None, **more):
        words = [a.replace("{m}", f"rsync://127.0.0.1:{port or self.port}/m").replace("{t}", self.top) for a in args]
        try: return subprocess.run([self.ours, "--timeout=10", *words], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=100 if "-c" in words else 40, **({} if "input" in more else {"stdin": subprocess.DEVNULL}), **more).returncode
        except subprocess.TimeoutExpired: return "HANG"

    def calm(self):
        """Whether every session ends, and the daemon doesn't."""
        for _ in range(150):
            if self.p.poll() is not None: return False
            kids = subprocess.run(["ps", "-A", "-o", "ppid=,stat="], stdout=subprocess.PIPE).stdout.decode().splitlines()
            if not [k for k in kids if k.split()[0] == str(self.p.pid) and "Z" not in k.split()[1]]: return True
            time.sleep(0.1)
        return False

    def end(self):
        self.p.terminate(); self.p.wait(); self.said.close(); text = open(f"{self.top}/said", errors="replace").read()
        return "blood trap" not in text and "blood failure" not in text


def trespassing(ours, tmp):
    """Clients that ask a daemon for what's outside its module, or try to leave something there."""
    prey = Prey(ours, tmp); bad = 0; tried = 0
    ways = ["{m}/../secret/", "{m}/../../secret/s", "{m}//../secret", "{m}/sub/../../secret/", "{m}/out/", "{m}/out/s", "{m}/absolute/", "{m}/file", "{m}/sub/up/", "{m}/twice/", "{m}/*/../../secret/*", "{m}/o*/s", "{m}/s*/u*/s", "{m}/./../secret", "{m}/out/../../secret/s", "{m}/"]
    reads = [[*how, "--trust-sender", way, "{t}/dst/"] for way in ways for how in (["-a"], ["-aL"], ["-ak"], ["-a", "--copy-unsafe-links"], ["-aR"], ["-aRL"], ["-aLc"], ["-aLX"], ["-aL", "--append"])]
    reads += [["-a", *how, f"--files-from={names}", "{m}/", "{t}/dst/"] for names in (":../secret/s", ":/../secret/s", ":out/s", ":file", ":absolute/s") for how in ([], ["-L"])]
    lists = [["-aL", "--files-from=-", "{m}/", "{t}/dst/"], ["-a", "--files-from=-", "{m}/sub", "{t}/dst/"]]
    names = b"../secret/s\nout/s\nfile\n/../secret\nsub/up/s\nabsolute/deep/s\n../../secret/s\n" + prey.top.encode() + b"/secret/s\n"
    writes = [[*how, "{t}/src/", way] for way in ways if "*" not in way for how in (["-a"], ["-aK"], ["-a", "--delete"], ["-aK", "--delete", "--delete-excluded"], ["-a", "--inplace"], ["-aK", "--append"], ["-aR"], ["-a", "--mkpath"], ["-aK", "--remove-source-files"])]
    writes += [["-ab", "-c", f"--{option}={where}", *how, "{t}/src/", "{m}/"] for option in ("backup-dir", "temp-dir", "partial-dir", "link-dest", "copy-dest", "compare-dest") for where in ("../secret", "../../secret", "/../secret", "out", "/out", "{t}/secret", "sub/up/deep", "../new") for how in ([], ["-K"], ["--delete"])]
    for args in [*reads, *lists, *writes]:
        prey.fill(); before = prey.around(); tried += 1
        code = prey.run(*args, **({"input": names} if args in lists else {}))
        # What was lent by --link-dest or --copy-dest would be inside by now.
        inside = [f"{d}/{f}" for d, _, fs in os.walk(f"{prey.top}/mod") for f in fs if not os.path.islink(f"{d}/{f}") and not d.startswith(f"{prey.top}/mod/kept") and "SECRET" in open(f"{d}/{f}", errors="replace").read()]
        if code == "HANG" or prey.around() != before or prey.leaked() or inside: bad += 1; print(f"FAIL {' '.join(args)}: exit {code}, {prey.leaked() or inside or 'changed something outside'}")
    # A module that can only be read stays as it is, whatever they ask for.
    for how in ([], ["--remove-source-files"], ["--remove-sent-files"], ["-M--remove-source-files"], ["-M--remove-sent-files"], ["--remove-source-files", "-s"], ["--remove-source-files", "--protocol=29"], ["--delete", "-M--delete"], ["-M--backup", "-M--backup-dir=/new"], ["-M--write-devices"], ["-M--log-file=/new"], ["-M--fake-super", "--remove-source-files"]):
        for ends in (["{r}/", "{t}/dst/"], ["{t}/src/", "{r}/"]):
            prey.fill(); before = prey.shape("mod"); tried += 1; code = prey.run("-a", *how, *(e.replace("{r}", "{m}ro") for e in ends))
            if code == "HANG" or prey.shape("mod") != before or (ends[0] == "{r}/" and not how and code != 0): bad += 1; print(f"FAIL read-only module: {how} {ends}: exit {code}")
    ok = prey.calm() and prey.end(); bad += not ok
    print(f"clients of a daemon that go too far: {tried - bad} of {tried} stay in the module" + ("" if ok else ", and the daemon or a session didn't end well"))
    return bad


def disturbed(ours, tmp, rounds, seed):
    """Clients of a daemon whose words get garbled on the way."""
    prey = Prey(ours, tmp); bad = 0; codes = {}
    garble = {}; exec(RELAY[RELAY.index("def pass_on"):RELAY.index("fds = [")], garble)
    for n in range(rounds):
        r = random.Random(seed + n); prey.fill(); shutil.rmtree(f"{prey.top}/src"); tree(f"{prey.top}/src", r); before = prey.around()
        garble.update(r=r, way="i", skip=r.choice([0, 0, 20, 60, 150, 400]), rate=r.choice([10, 60, 600]), seen={"i": 0, "o": 0})
        door = socket.create_server(("127.0.0.1", 0)); door.settimeout(10)
        def carry(a, b, which):
            try:
                while data := a.recv(65536): garble["pass_on"](data, which, b.sendall)
            except OSError: pass
            try: b.shutdown(socket.SHUT_WR)
            except OSError: pass
        def relay():
            try: near, _ = door.accept()
            except OSError: return
            with near, socket.create_connection(("127.0.0.1", prey.port)) as far:
                t = threading.Thread(target=carry, args=(far, near, "o"), daemon=True); t.start(); carry(near, far, "i"); t.join(20)
        t = threading.Thread(target=relay, daemon=True); t.start()
        # With -c both sides wait for 60 times the limit, as the other one may be reading a whole file.
        args = r.choice([["-aHL"], ["-a", "-z"], ["-aH", "--delete"], ["-a", "-c", "--timeout=1"], ["-aK", "--inplace"], ["-rn"], ["-aX", "--backup", "--backup-dir=old"], ["-a", f"--protocol={r.choice([27, 28, 29, 30, 31])}"]])
        ends = r.choice([["{t}/src/", "{m}/"], ["{m}/", "{t}/dst/"]]); code = prey.run(*args, *ends, port=door.getsockname()[1]); door.close(); t.join(20); codes[code] = codes.get(code, 0) + 1
        if code == "HANG" or prey.around() != before or prey.leaked() or not prey.calm(): bad += 1; print(f"FAIL garbled client, seed {seed + n}: {args} {ends}: exit {code}")
    ok = prey.end(); bad += not ok
    print(f"garbled clients of a daemon: {rounds - bad} of {rounds} ended cleanly; exit statuses {dict(sorted(codes.items(), key=str))}" + ("" if ok else "; a session crashed"))
    return bad


def raced(ours, tmp, seconds, way):
    """Somebody with access to the module swaps a directory for a symlink while it's being copied. It leads out of the
    module, or to what the module excludes."""
    prey = Prey(ours, tmp); mod = f"{prey.top}/mod"; os.makedirs(f"{mod}/real"); open(f"{mod}/real/s", "w").write("inside"); os.symlink(way, f"{mod}/fake"); os.rename(f"{mod}/real", f"{mod}/swap"); going = [True]; swaps = [0]
    def swap():
        while going[0]:
            try: os.rename(f"{mod}/swap", f"{mod}/real"); os.rename(f"{mod}/fake", f"{mod}/swap"); os.rename(f"{mod}/swap", f"{mod}/fake"); os.rename(f"{mod}/real", f"{mod}/swap"); swaps[0] += 1
            except OSError: pass
    before = prey.around(); t = threading.Thread(target=swap, daemon=True); t.start(); end = time.time() + seconds; runs = bad = 0
    while time.time() < end and not bad:
        for args in (["-a", "{m}/swap/", "{t}/dst/"], ["-aL", "{m}/", "{t}/dst/"], ["-aRL", "{m}/swap/s", "{t}/dst/"], ["-a", "{t}/src/", "{m}/swap/"], ["-aK", "--delete", "{t}/src/", "{m}/swap/"], ["-aI", "--inplace", "{t}/src/a", "{m}/swap/s"]):
            code = prey.run(*args); runs += 1
            if code == "HANG" or prey.leaked() or prey.around() != before: bad += 1; print(f"FAIL race: {' '.join(args)}: exit {code}, {prey.leaked() or 'changed something outside'}"); break
    going[0] = False; t.join(); ok = prey.calm() and prey.end(); bad += not ok
    print(f"directories swapped for symlinks to {way}: {runs} copies during {swaps[0]} swaps, {'nothing got out' if not bad else 'FAILED'}")
    return bad


def meddling(ours, tmp):
    """Words for the programs that brsync runs: arguments of a client for those of a daemon, and hosts for those of a client."""
    top = f"{tmp}/w"; shutil.rmtree(top, ignore_errors=True); os.makedirs(f"{top}/mod"); open(f"{top}/mod/f", "w").write("f"); bad = 0
    open(f"{top}/hook", "w").write(f"#!/bin/sh\nexport -p > {top}/told\n"); open(f"{top}/rsh", "w").write(f'#!/bin/sh\nprintf "%s\\n" "$@" > {top}/argv\nexit 9\n'); [os.chmod(f"{top}/{f}", 0o755) for f in ("hook", "rsh")]
    with socket.create_server(("127.0.0.1", 0)) as s: port = s.getsockname()[1]
    with open(f"{top}/conf", "w") as f: f.write(f"port = {port}\naddress = 127.0.0.1\nuse chroot = no\n" + ("uid = 0\ngid = 0\n" if os.geteuid() == 0 else "") + f"[m]\npath = {top}/mod\npre-xfer exec = {top}/hook\n")
    daemon = subprocess.Popen([ours, "--daemon", "--no-detach", f"--config={top}/conf"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try: socket.create_connection(("127.0.0.1", port), 1).close(); break
        except OSError: time.sleep(0.05)
    for protocol, stop in ((28, b"\n"), (29, b"\n"), (31, b"\0")):
        for path in (b"m/f", b"m/f\0PLANTED=1", b"m/f\0\0PLANTED=1"):
            if os.path.exists(f"{top}/told"): os.remove(f"{top}/told")
            with socket.create_connection(("127.0.0.1", port)) as c:
                c.settimeout(10); f = c.makefile("rb"); f.readline(); c.sendall(b"@RSYNCD: %d.0%s\nm\n" % (protocol, b" md5" if protocol > 30 else b"")); f.readline()
                try: c.sendall(stop.join([b"--server", b"--sender", b"-r", b".", path]) + stop + stop); c.shutdown(socket.SHUT_WR); f.read()
                except OSError: pass
            time.sleep(0.2); told = open(f"{top}/told").read() if os.path.exists(f"{top}/told") else ""
            ok = not any(line.split("=")[0].endswith("PLANTED") for line in told.splitlines()) and ("RSYNC_REQUEST" in told or b"\0" in path); bad += not ok; print(f"{'ok  ' if ok else 'FAIL'} an argument for a daemon's program, protocol {protocol}: {path!r}")
    daemon.terminate(); daemon.wait()
    for host, good in (("far-1.example", True), ("[::1]", True), ("a;touch${IFS}mark;", False), ("$(touch${IFS}mark)", False), ("a|touch\tmark", False), ("a\ntouch\tmark\n", False), ("-oProxyCommand=x", False), ("[-x]", False), ("u@-x", False)):
        for kind, args, env in (("a shell", ["-e", f"{top}/rsh", "--", f"{host}:f", f"{top}/got"], {}), ("a shell to a daemon", ["-e", f"{top}/rsh", "--", f"{host}::m/f", f"{top}/got"], {}), ("a program", ["--", f"{host}::m/f", f"{top}/got"], {"RSYNC_CONNECT_PROG": f"{top}/rsh %H"})):
            if kind != "a program" and not good and "-" != host.strip("[")[0] and "@-" not in host: continue  # It's a single argument there.
            if os.path.exists(f"{top}/argv"): os.remove(f"{top}/argv")
            code = subprocess.run([ours, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=20, cwd=top, env=dict(os.environ, **env)).returncode
            ran = open(f"{top}/argv").read().split("\n")[0] if os.path.exists(f"{top}/argv") else None
            ok = not os.path.exists(f"{top}/mark") and (ran == host.strip("[]") if good else ran is None and code in (1, 10)); bad += not ok; print(f"{'ok  ' if ok else 'FAIL'} the host of {kind}: {host!r}, exit {code}")
    return bad


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("brsync"); ap.add_argument("--rounds", type=int, default=300); ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args(); tmp = os.path.realpath(tempfile.mkdtemp(prefix="brsync-hostile."))
    ours = os.path.abspath(a.brsync)
    try: failures = malicious(ours, tmp) + meddling(ours, tmp) + trespassing(ours, tmp) + raced(ours, tmp, 15, "../secret") + raced(ours, tmp, 15, "kept") + disturbed(ours, tmp, a.rounds, a.seed) + corrupted(ours, tmp, a.rounds, a.seed)
    finally: shutil.rmtree(tmp, ignore_errors=True)
    sys.exit(1 if failures else 0)
