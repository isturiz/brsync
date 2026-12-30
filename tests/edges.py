#!/usr/bin/env python3
"""Copies what's at the ends of every range, and stops copies halfway. A stock rsync says what should happen.

    tests/edges.py build/brsync [--rsync PATH] [-k WORD]

Names of 255 bytes, paths that no system call takes, times before 1970 and after 2106, owners that need 32 bits, files
around the sizes where blocks change. Then signals to each side, and whether a second run completes the copy. At last
--timeout, with work that takes longer and with servers that are dead.
"""
import argparse, concurrent.futures, hashlib, itertools, os, random, shutil, signal, subprocess, sys, tempfile, time

NS = 10**9; LINUX = sys.platform == "linux"; ROOT = os.geteuid() == 0
LONG = "a-directory-with-a-rather-long-name-to-get-there-soon"


def put(path, text="x", when=None):
    """Writes a file. At the destination it's older, so that it doesn't pass for the same."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f: f.write(text)
    when = (1_600_000_000 - (100 if path.startswith("d/") else 0)) * NS if when is None else when; os.utime(path, ns=(when, when))


def deep(top, levels):
    """A file so many directories down that its whole path may be longer than any call takes."""
    os.makedirs(top, exist_ok=True); here = os.open(top, os.O_RDONLY)
    for i in range(levels):
        os.mkdir(f"{LONG}-{i}", dir_fd=here); below = os.open(f"{LONG}-{i}", os.O_RDONLY, dir_fd=here); os.close(here); here = below
    fd = os.open("f", os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=here); os.write(fd, b"deep"); os.close(fd); os.utime("f", (1.6e9, 1.6e9), dir_fd=here); os.close(here)


def look(top):
    out = {}
    for d, dirs, files, fd in os.fwalk(top, follow_symlinks=False):
        for name in dirs + files:
            m = os.stat(name, dir_fd=fd, follow_symlinks=False); kind = m.st_mode & 0o170000; data = None
            if kind == 0o120000: data = os.readlink(name, dir_fd=fd)
            if kind == 0o100000 and (ROOT or m.st_mode & 0o400):
                with open(os.open(name, os.O_RDONLY, dir_fd=fd), "rb") as f: data = hashlib.md5(f.read()).hexdigest()
            out[os.path.join(os.path.relpath(d, top), name)] = (oct(m.st_mode), m.st_uid, m.st_gid, m.st_mtime_ns if kind == 0o100000 else 0, m.st_rdev, data)
    return out


def both(name, new, old): put(f"s/{name}", new); put(f"d/{name}", old)
def times(*seconds): return lambda: [put(f"s/{t}", "t", t * NS) for t in seconds]
def owners(*ids): return lambda: [(put(f"s/{i}"), os.chown(f"s/{i}", i, i)) for i in ids]
def nodes(): os.makedirs("s"); [os.mknod(f"s/{t}{a}.{b}", k | 0o600, os.makedev(a, b)) for t, k in (("c", 0o020000), ("b", 0o060000)) for a, b in ((0, 0), (1, 3), (255, 255), (256, 256), (4095, 1048575))]
def modes():
    for m in (0o400, 0o4755, 0o2755, 0o1755, 0o6444): put(f"s/{m:o}"); os.chmod(f"s/{m:o}", m)
    for m in (0o2775, 0o1777, 0o500): os.makedirs(f"s/d{m:o}"); os.chmod(f"s/d{m:o}", m)


N, U, HIDDEN = "n" * 255, "é" * 127 + "x", "." + "d" * 254
ODD = ["a\nb", " lead", "trail ", "\t", "\x01", "-rf", "--delete", "*", "?", "[a]", "\\", "a\\#012", "'", '"', "$HOME", "`id`", ";", "~", "#c", "a:b", ":x"]
SIZES = [6, 699, 700, 701, 1400, 32767, 32768, 32769, 262143, 262144, 262145, 490000, 490001]
# Name, options and what to make. The last ones only exist where they can.
CASES = [
    ("long names", "-a", lambda: ([put(f"s/{n}", n) for n in (N, N[1:], "t" * 246, "t" * 247, U, HIDDEN)], put(f"s/{'D' * 255}/{'f' * 255}"), os.symlink("l" * 255, "s/" + "L" * 255))),
    ("long names, delta", "-a --no-W", lambda: (both(N, "new" * 9000, "old" * 9000), both(U, "new", "old!"))),
    ("long names, backup", "-ab", lambda: (both(N, "new", "older"), both("b" * 254, "new", "older"))),
    ("long names, delayed", "-a --partial-dir=.p --delay-updates", lambda: both(N, "new", "older")),
    ("long names, in place", "-a --inplace", lambda: both(N, "new", "older")),
    ("long names, linked", "-aH", lambda: (put(f"s/{N}", "new"), os.link(f"s/{N}", "s/" + "m" * 255), put("d/" + "m" * 255, "old"))),
    ("long names, deleted", "-a --delete", lambda: (put("s/a"), put(f"d/{N}"), put(f"d/{'D' * 255}/{N}"))),
    ("path of 3000", "-a", lambda: deep("s", 50)), ("path of 4000", "-a", lambda: deep("s", 66)), ("path of 6000", "-a", lambda: deep("s", 100)),
    ("path of 4000, deleted", "-a --delete", lambda: (put("s/a"), deep("d", 66))), ("path of 6000, deleted", "-a --delete", lambda: (put("s/a"), deep("d", 100))),
    ("long target", "-a", lambda: (os.makedirs("s"), os.symlink("x/" * (2047 if LINUX else 511) + "y", "s/l"))),
    ("times", "-a", lambda: (times(-1, -2, 0, 1, 2**31 - 1, 2**31, 2**32 - 1, 2**32, 2**32 + 5, 2**33, -(2**31), -10**9)(), put("s/ns", "n", 1_600_000_000_999_999_999))),
    ("times of protocol 29", "-a --protocol=29", times(0, 1, 2**31 - 1, 2**31, 2**32 - 1)),
    ("times that are there", "-ai", lambda: [(put(f"s/{t}", "t", t * NS), put(f"d/{t}", "t", t * NS)) for t in (-1, 0, 2**31, 2**32 + 5)]),
    ("times that are newer", "-aiu", lambda: [(put(f"s/{t}", "t", t * NS), put(f"d/{t}", "tt", (t + 1) * NS)) for t in (-5, -1, 2**31 - 1, 2**32 - 1)]),
    ("modes", "-a", modes), ("odd names", "-ai --delete", lambda: ([put(f"s/{n}") for n in ODD], [put(f"d/{n}") for n in ("*b", "[b]", "x\ny")])),
    ("empty files", "-a --no-W -c", lambda: (both("e", "", "full"), both("f", "full", ""), both("g", "", ""))),
    ("a thousand names", "-aH", lambda: (put("s/0"), [os.link("s/0", f"s/{i}") for i in range(1, 1000)])),
    ("sizes", "-a --no-W", lambda: [both(str(n), "ab" * (n // 2) + "c" * (n % 2), "ab" * (n // 2 - 3) + "zz") for n in SIZES]),
    ("a long rule", "-ai --exclude-from=rules", lambda: ([put(f"s/{i}") for i in range(300)], open("rules", "w").write("".join(f"/{i}\n" for i in range(0, 300, 2)) + "x" * 4000 + "\n"))),
] + ([("bytes", "-ai", lambda: [put(os.fsdecode(b"s/" + n)) for n in (b"\xff", b"\xc3", b"a\x80b", b"\xf0\x9f\x98\x80", b"\xed\xa0\x80")])] if LINUX else []) + ([
    ("owners", "-a", owners(1, 65534, 65535, 65536, 2**31 - 1, 2**31, 2**32 - 2)), ("owners of protocol 28", "-a --protocol=28", owners(1, 65534, 2**31 - 1, 2**31)), ("devices", "-a", nodes)] if ROOT and LINUX else [])


def clean(*names):
    for n in names:
        if os.path.isdir(n): subprocess.run(["chmod", "-R", "u+rwx", n], stderr=subprocess.DEVNULL)
        subprocess.run(["rm", "-rf", n], check=True)


def pairs(ours, ref): return (("stock", ref, ref, "push"), ("local", ours, ours, "local"), ("stock->ours", ref, ours, "push"), ("ours->stock", ours, ref, "push"), ("ours<-stock", ours, ref, "pull"), ("stock<-ours", ref, ours, "pull"))


def command(client, server, way, options):
    here = os.getcwd(); far = [] if way == "local" else ["-e", f"{here}/rsh", f"--rsync-path={server}"]
    return [client, *options.split(), *far, f"h:{here}/s/" if way == "pull" else "s/", f"h:{here}/d/" if way == "push" else "d/"]


def copies(ours, ref, word):
    for name, options, make in CASES:
        if word not in name: continue
        want = None
        for who, client, server, way in pairs(ours, ref):
            clean("s", "d", "rules")
            try: make()
            except OSError as e: print(f"skip {name}: {e}"); break
            os.makedirs("d", exist_ok=True); got = []
            for _ in range(2):
                p = subprocess.run(command(client, server, way, options), stdin=subprocess.DEVNULL, capture_output=True, timeout=120)
                got.append((p.returncode, sorted(l[1:] for l in p.stdout.split(b"\n") if l[:1] in (b"<", b">", b"c", b"*", b".", b"h")), look("d"), p.stderr[-300:]))
            want = want or got
            fine = all(a[:3] == b[:3] for a, b in zip(want, got))
            if name.startswith("path of"):
                # Where it's too long for stock rsync, ours may get further, and all the way if it says so.
                here, there = look("d").keys(), look("s").keys(); fine = fine or all(g[0] == 0 for g in got) and here == there or got[1][0] == want[1][0] == 23 and want[1][2].keys() <= here <= there
            yield fine, f"{name} {who}: {[(g[0], g[3]) for g in got]}, stock {[(w[0], w[3]) for w in want]}" + "".join(f"\n    {k[-80:]!r}: want {w[2].get(k)}, got {g[2].get(k)}" for w, g in zip(want, got) for k in [k for k in {**w[2], **g[2]} if w[2].get(k) != g[2].get(k)][:3])


def children(pid):
    rows = [l.split(None, 2) for l in subprocess.run(["ps", "-axo", "pid,ppid,command"], capture_output=True, text=True).stdout.splitlines()[1:]]; found = []; todo = [pid]
    while todo:
        parent = todo.pop()
        for pid, above, text in rows:
            if int(above) == parent: found.append((int(pid), text)); todo.append(int(pid))
    return found


def stops(ours, ref, word):
    """A file that takes two seconds gets a signal in the middle."""
    r = random.Random(4); new, old = r.randbytes(6_000_000), r.randbytes(5_000_000); digest = lambda b: hashlib.md5(b).hexdigest(); names = {digest(new): "new", digest(old): "old", digest(b"small"): "small"}
    for options in ("-a", "-a --partial", "-a --partial-dir=.p", "-a --inplace", "-a --delay-updates", "-ab"):
        for victim, sig in (("client", signal.SIGINT), ("client", signal.SIGHUP), ("server", signal.SIGTERM)):
            if word not in f"stops {options}": continue
            want = {}
            for who, client, server, way in (*pairs(ours, ref), ("stock pull", ref, ref, "pull")):
                if way == "local" and victim == "server": continue
                clean("s", "d"); os.makedirs("s"); os.makedirs("d")
                for p, b in (("s/big", new), ("s/small", b"small"), ("d/big", old)):
                    with open(p, "wb") as f: f.write(b)
                os.utime("d/big", (1.5e9, 1.5e9)); argv = command(client, server, way, options)
                p = subprocess.Popen([argv[0], "--bwlimit=3000", *argv[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(0.7)
                servers = [pid for pid, text in children(p.pid) if "--server" in text and "sh -c" not in text and "/rsh" not in text]
                os.kill(p.pid if victim == "client" else servers[0], sig)
                try: status = p.wait(20)
                except subprocess.TimeoutExpired: p.kill(); p.wait(); status = "still running"
                time.sleep(0.3); left = sorted((k, names.get(v[-1], "part")) for k, v in look("d").items() if v[-1]); again = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True); done = look("d")
                complete = again.returncode == 0 and names.get(done["./big"][-1]) == "new" and "./small" in done
                yield complete and (status, left) == want.setdefault(way == "pull", (status, left)), f"stops {options}, {sig.name} to the {victim}, {who}: {(status, left)}, stock {want[way == 'pull']}, then {again.returncode} {again.stderr[-200:]}"


def waits(ours, ref, word):
    """Whoever reads a huge file has to notice a signal, too."""
    if word not in "waits": return
    clean("s", "d"); os.makedirs("s"); os.makedirs("d")
    for path, size in (("s/huge", 60 << 30), ("d/huge", 60 << 30), ("d/part", 50 << 30), ("s/part", 60 << 30)):
        with open(path, "wb") as f: f.truncate(size)
    for name, options in (("sums of whole files", "-ac --exclude=part"), ("sums of blocks", "-aI --no-W --exclude=part"), ("a new file", "-a --exclude=part --ignore-times --whole-file"), ("a longer file", "-a --append-verify --exclude=huge")):
        p = subprocess.Popen(command(ours, ours, "local", options), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(1); running = p.poll() is None; start = time.time(); p.send_signal(signal.SIGINT)
        try: status = p.wait(15)
        except subprocess.TimeoutExpired: p.kill(); status = p.wait()
        yield running and status == 20 and time.time() - start < 3, f"waits, {name}: {status} after {time.time() - start:.1f} s"
    # Work on one side only, which has to clean up after itself.
    clean("s", "d", "p"); os.makedirs("s"); os.makedirs("d"); os.makedirs("p")
    with open("p/huge", "wb") as f: f.truncate(60 << 30)
    os.link("p/huge", "s/huge"); p = subprocess.Popen(command(ours, ours, "local", "-aS --copy-dest=../p"), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(1); servers = [pid for pid, text in children(p.pid) if "--server" in text]
    for pid in servers: os.kill(pid, signal.SIGTERM)
    try: status = p.wait(15)
    except subprocess.TimeoutExpired: p.kill(); status = p.wait()
    yield servers and status == 20 and not os.listdir("d"), f"waits, a copy from --copy-dest: {status}, left {os.listdir('d')}"; clean("p")


def takes(seconds):
    """How big a file with nothing in it has to be for reading it to take that long here, 40 GB at most."""
    with open("probe", "wb") as f: f.truncate(2 << 30)
    start = time.time()
    with open("probe", "rb", buffering=0) as f:
        piece = f.read(1 << 20)
        while piece: piece = f.read(1 << 20)
    os.remove("probe"); return min(40 << 30, int((2 << 30) / (time.time() - start) * seconds))


def limits(ours, ref, word):
    """With --timeout, whoever works for longer than that isn't dead, and whoever is dead is noticed."""
    if word not in "limits": return
    clean("s", "d"); os.makedirs("s"); os.makedirs("d")
    size = takes(5)
    for path in ("s/huge", "d/huge"):
        with open(path, "wb") as f: f.truncate(size)
    for name, options in (("sums of whole files", "-ac"), ("sums of blocks", "-aI --no-W --inplace")):
        for who, client, server, way in pairs(ours, ref)[1:]:
            if way == "local": client, server, way = ours, ours, "pull"
            p = subprocess.run(command(client, server, way, f"{options} --timeout=2"), stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
            yield p.returncode == 0, f"limits, {name}, {way} {who}: {p.returncode} {p.stderr[-300:]}"
    clean("s", "d"); os.makedirs("s"); os.makedirs("d")
    with open("s/big", "wb") as f: f.write(random.Random(5).randbytes(20_000_000))
    for server, way in ((ours, "push"), (ours, "pull"), (ref, "push"), (ref, "pull")):
        clean("d"); os.makedirs("d"); p = subprocess.Popen(command(ours, server, way, "-a --timeout=2 --bwlimit=3000"), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(1)
        frozen = [pid for pid, text in children(p.pid) if "--server" in text]; [os.kill(pid, signal.SIGSTOP) for pid in frozen]
        try: status = p.wait(12)
        except subprocess.TimeoutExpired: p.kill(); p.wait(); status = "still waiting"
        for pid in frozen:
            try: os.kill(pid, signal.SIGKILL)
            except ProcessLookupError: pass
        yield frozen and status == 30, f"limits, a dead server, {way}: {status}"


# What makes a program slow without giving the machine anything to do: looking at a file or deleting one takes 5 ms, and
# reading 40 MB of one or writing them takes 8 s. On a Mac the system swaps the functions, and elsewhere the first one with the name counts.
SLOW = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static void lag(char what, unsigned us) { const char *s = getenv("SLOW"); if (s && strchr(s, what)) usleep(us); }
static int file(int fd) { struct stat st; return fstat(fd, &st) == 0 && S_ISREG(st.st_mode); }
#ifdef __APPLE__
#define SLOWER(type, f, args, names, what, us) static type slow_##f args { lag(what, us); return f names; } \
  __attribute__((used, section("__DATA,__interpose"))) static struct { const void *ours, *theirs; } swap_##f = { slow_##f, f };
#else
#define SLOWER(type, f, args, names, what, us) type f args { static type (*real) args; if (!real) real = dlsym(RTLD_NEXT, #f); lag(what, us); return real names; }
#endif
SLOWER(int, fstatat, (int d, const char *p, struct stat *b, int f), (d, p, b, f), 's', 5000)
SLOWER(int, lstat, (const char *p, struct stat *b), (p, b), 's', 5000)
SLOWER(int, unlink, (const char *p), (p), 'u', 5000)
SLOWER(int, unlinkat, (int d, const char *p, int f), (d, p, f), 'u', 5000)
SLOWER(ssize_t, read, (int fd, void *b, size_t n), (fd, b, n), 'r', n > 1000 && file(fd) ? n / 5 : 0)
SLOWER(ssize_t, pread, (int fd, void *b, size_t n, off_t o), (fd, b, n, o), 'r', n > 1000 && file(fd) ? n / 5 : 0)
SLOWER(ssize_t, write, (int fd, const void *b, size_t n), (fd, b, n), 'w', n > 1000 && file(fd) ? n / 5 : 0)
SLOWER(ssize_t, pwrite, (int fd, const void *b, size_t n, off_t o), (fd, b, n, o), 'w', n > 1000 && file(fd) ? n / 5 : 0)
"""


def slow(ours, ref, word):
    """The same with --timeout for work that has nothing to do with the contents that come and go."""
    if word not in "slow": return
    if sys.platform != "darwin" and subprocess.run(["ldd", ours], capture_output=True).returncode: print("skip slow: a static program keeps its own functions"); return
    top = os.getcwd()
    with open("slow.c", "w") as f: f.write(SLOW)
    preload, kinds = ("DYLD_INSERT_LIBRARIES", ["-arch", "arm64", "-arch", "arm64e", "-arch", "x86_64"]) if sys.platform == "darwin" else ("LD_PRELOAD", [])
    if not shutil.which("cc") or subprocess.run(["cc", "-w", "-shared", "-fPIC", *kinds, "-o", "slow.so", "slow.c", "-ldl"]).returncode: print("skip slow: there's no C compiler that works"); return
    # Without the protection of the system a Mac puts it into the shell too, which may refuse it.
    for line in (["/bin/sh", "-c", ":"], [ours, "--version"], [ref, "--version"]):
        if subprocess.run(line, env=dict(os.environ, **{preload: f"{top}/slow.so"}), capture_output=True).returncode: print(f"skip slow: {line[0]} doesn't start with other functions"); return
    for d in ("many", "same", "none", "big", "old", "prev"): os.makedirs(f"{top}/slow/{d}")
    for i in range(1800): put(f"slow/many/{i}"); put(f"slow/same/{i}")
    for d, text, when in (("big", "\0", 1.6e9), ("prev", "\0", 1.6e9), ("old", "x", 1.5e9)): put(f"slow/{d}/f", text * 40_000_000, int(when) * NS)
    def prepare(job):
        n, (what, options, source, there), (who, client, server, way) = job; w = f"{top}/slow/{n}"; os.makedirs(w); subprocess.run(["cp", "-Rp", f"{top}/slow/{there}", f"{w}/d"], check=True)
        # The one that works a lot is the receiver, or the sender for the first of these, and the other waits for it.
        sends = what in ("lists", "matches"); lazy = {"client": (way == "pull") != sends, "server": (way == "push") != sends}; letter = {"lists": "s", "looks": "s", "deletes": "u", "matches": "r", "sums": "r"}.get(what, "w")
        for name, program in (("client", client), ("server", server)):
            with open(f"{w}/{name}", "w") as f: f.write(f"#!/bin/sh\nexport SLOW={letter} {preload}={top}/slow.so\n" * lazy[name] or "#!/bin/sh\nunset SLOW\n"); f.write(f'exec {program} "$@"\n')
            os.chmod(f"{w}/{name}", 0o755)
        s, d = f"{top}/slow/{source}/", f"{w}/d/"; line = [f"{w}/client", *options.replace("PREV", f"{top}/slow/prev").split(), "--timeout=4", "-e", f"{top}/rsh", f"--rsync-path={w}/server", ("h:" if way == "pull" else "") + s, ("h:" if way == "push" else "") + d]
        return line
    def attempt(line):
        start = time.time(); p = subprocess.run(line, stdin=subprocess.DEVNULL, capture_output=True, timeout=120); return p.returncode, time.time() - start, p.stderr[-200:]
    cases = [("lists", "-a --no-i-r", "many", "none"), ("looks", "-a", "many", "same"), ("deletes", "-a --delete", "none", "same"), ("deletes", "-a --delete-before", "none", "same"), ("deletes", "-a --delete-delay", "none", "same"),
             ("copies", "-a --copy-dest=PREV", "big", "none"), ("backups", "-ab --inplace", "big", "old"),
             ("matches", "-aI --no-W", "big", "prev"), ("sums", "-aI --no-W", "big", "prev")]
    ways = [("stock", ref, ref), ("ours", ours, ours), ("stock->ours", ref, ours), ("ours->stock", ours, ref)]
    jobs = [(n, case, (who, c, s, way)) for n, (case, way, (who, c, s)) in enumerate(itertools.product(cases, ("push", "pull"), ways))]
    # They only sleep, so many can do it at once, but in Rosetta too many take longer to start than the limit. No script may be open for
    # writing by then: the system refuses to run those.
    lines = [prepare(j) for j in jobs]
    with concurrent.futures.ThreadPoolExecutor(min(len(jobs), 8 * os.cpu_count())) as pool: results = list(pool.map(attempt, lines))
    for (n, case, (who, _, _, way)), (status, took, err) in zip(jobs, results):
        stock = results[n - n % len(ways)][0]
        # With stock on both sides some of these fail, and then one of them may be to blame.
        if who != "stock": yield took > 5 and (status == 0 or who != "ours" and stock != 0) or status == stock != 0 and who != "ours", f"slow, {who} {way} {case}: {status} after {took:.1f} s, stock {stock}, {err}"
    clean("slow")


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("brsync"); ap.add_argument("--rsync", default=shutil.which("rsync")); ap.add_argument("-k", default="", help="only what has this in its name")
    ctx = ap.parse_args(); ours, ref = os.path.abspath(ctx.brsync), os.path.abspath(ctx.rsync); top = os.path.realpath(tempfile.mkdtemp(prefix="brsync-edges-")); os.chdir(top); os.umask(0o022)
    with open("rsh", "w") as f: f.write('#!/bin/sh\nshift\nexec sh -c "$*"\n')
    os.chmod("rsh", 0o755); passed = failed = 0
    for part in (copies, stops, waits, limits, slow):
        for ok, what in part(ours, ref, ctx.k):
            if ok: passed += 1
            else: failed += 1; print(f"FAIL {what[:1500]}", flush=True)
    clean("s", "d"); os.chdir("/"); shutil.rmtree(top); print(f"{passed} passed, {failed} failed"); sys.exit(bool(failed))


if __name__ == "__main__": main()
