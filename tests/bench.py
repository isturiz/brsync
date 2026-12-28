#!/usr/bin/env python3
"""Times brsync against a stock rsync doing the same work, and prints a Markdown table.

    tests/bench.py build/brsync [--rsync PATH] [--runs 7] [--scale 1.0]

Runs alternate between the two programs, so a busy machine slows both alike. Each figure is the
median. Memory is the largest peak of any one process: a copy takes several.
"""
import argparse, os, random, shutil, statistics, subprocess, sys, tempfile, time

T0 = 1_600_000_000


def put(path, data, mtime=T0):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f: f.write(data)
    os.utime(path, (mtime, mtime))


def text(n, seed):
    r = random.Random(seed)
    words = [bytes(r.choices(b"abcdefghijklmnopqrstuvwxyz", k=r.randint(2, 10))) for _ in range(5000)]
    # Never the same line twice: repeats far apart would measure window sizes, not text.
    out = bytearray()
    while len(out) < n: out += b" ".join(r.choices(words, k=2000)) + b"\n"
    return bytes(out[:n])


def small_files(root, count):
    r = random.Random(1)
    for i in range(count): put(f"{root}/{i % 100}/{i % 7}/file{i}", r.randbytes(r.randint(100, 8000)))


def edited(data):
    """A few scattered changes, and an insertion that moves everything after it."""
    out = bytearray(data)
    for at in range(0, len(out), len(out) // 40): out[at] ^= 255
    half = len(out) // 2
    return bytes(out[:half] + b"inserted" + out[half:])


def cases(scale):
    """name, arguments, function that fills the source and what the destination starts with"""
    mb = lambda n: int(n * 1_000_000 * scale); files = int(20_000 * scale)
    def big(s, old): put(f"{s}/big", random.Random(2).randbytes(mb(500)))
    def delta(s, old):
        data = random.Random(3).randbytes(mb(200)); put(f"{old}/big", data, T0 - 9); put(f"{s}/big", edited(data))
    def tree(s, old): small_files(s, files)
    def same(s, old): small_files(s, files); small_files(old, files)
    def words(s, old): put(f"{s}/words", text(mb(200), 4))
    return [
        (f"One new file, {mb(500) // 1_000_000} MB", ["-a"], big),
        (f"{files:,} new small files", ["-a"], tree),
        (f"{files:,} files, nothing to do", ["-a"], same),
        (f"{files:,} files, compare checksums (`-c`)", ["-ac"], same),
        (f"{mb(200) // 1_000_000} MB file with 41 edits, delta", ["-a", "--no-whole-file"], delta),
        (f"{mb(200) // 1_000_000} MB of text, compressed (`-z`)", ["-az"], words),
    ]


# Linux counts what a process weighed before exec, so a launcher as heavy as Python would hide
# the memory of small programs. This one weighs next to nothing.
LAUNCHER = r"""
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
int main(int argc, char **argv) {
    struct timespec a, b; struct rusage u; int status;
    clock_gettime(CLOCK_MONOTONIC, &a);
    pid_t pid = fork();
    if (pid == 0) { freopen("/dev/null", "w", stdout); execv(argv[1], argv + 1); _exit(127); }
    wait4(pid, &status, 0, &u);
    clock_gettime(CLOCK_MONOTONIC, &b);
    printf("%d %f %f %ld\n", status, (b.tv_sec - a.tv_sec) + (b.tv_nsec - a.tv_nsec) / 1e9,
           u.ru_utime.tv_sec + u.ru_stime.tv_sec + (u.ru_utime.tv_usec + u.ru_stime.tv_usec) / 1e6, u.ru_maxrss);
}
"""


def build_launcher(tmp):
    with open(f"{tmp}/launcher.c", "w") as f: f.write(LAUNCHER)
    subprocess.run([shutil.which("clang") or "cc", "-O1", "-o", f"{tmp}/launcher", f"{tmp}/launcher.c"], check=True)
    return f"{tmp}/launcher"


def timed(launcher, argv):
    """Seconds, CPU seconds and peak KiB of the largest process, children included."""
    out = subprocess.run([launcher, *argv], stdout=subprocess.PIPE, check=True).stdout.split()
    if out[0] != b"0": raise SystemExit(f"{argv} ended with status {out[0].decode()}")
    return float(out[1]), float(out[2]), int(out[3]) // (1024 if sys.platform == "darwin" else 1)


def wire_bytes(program, args, ssh_like, s, d):
    out = subprocess.run([program, *args, "--stats", "-e", ssh_like, f"--rsync-path={program}", s + "/", "h:" + d + "/"], stdout=subprocess.PIPE, check=True).stdout.decode()
    total = 0
    for line in out.splitlines():
        if line.startswith(("Total bytes sent", "Total bytes received")): total += int(line.split(":")[1].split()[0].replace(",", ""))
    return total


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("brsync"); ap.add_argument("--rsync", default="rsync"); ap.add_argument("--runs", type=int, default=7); ap.add_argument("--scale", type=float, default=1.0)
    a = ap.parse_args(); programs = {"rsync": shutil.which(a.rsync), "brsync": os.path.abspath(a.brsync)}
    tmp = tempfile.mkdtemp(prefix="brsync-bench."); rsh = f"{tmp}/rsh"
    with open(rsh, "w") as f: f.write('#!/bin/sh\n[ "$1" = -l ] && shift 2\nshift\nexec sh -c "$*"\n')
    os.chmod(rsh, 0o755); launcher = build_launcher(tmp)
    print("| | rsync | brsync | Time against rsync | Peak memory (rsync / brsync) | Sent over the wire (rsync / brsync) |\n|---|---|---|---|---|---|")
    try:
        for name, args, fill in cases(a.scale):
            s, old, d = f"{tmp}/src", f"{tmp}/old", f"{tmp}/dst"
            for p in (s, old): shutil.rmtree(p, ignore_errors=True); os.makedirs(p)
            fill(s, old)
            def reset():
                shutil.rmtree(d, ignore_errors=True); subprocess.run(["cp", "-Rp", old, d], check=True); os.sync()
            got = {k: [] for k in programs}
            for run in range(a.runs + 1):
                order = list(programs.items())
                if run % 2: order.reverse()
                for k, program in order:
                    reset(); m = timed(launcher, [program, *args, f"{s}/", f"{d}/"])
                    # The first round only warms the caches.
                    if run: got[k].append(m)
                    if subprocess.run(["diff", "-rq", s, d], stdout=subprocess.DEVNULL).returncode: raise SystemExit(f"{k}: {name}: the copy differs")
            wire = {}
            for k, program in programs.items(): reset(); wire[k] = wire_bytes(program, args, rsh, s, d)
            med = {k: [statistics.median(x[i] for x in v) for i in range(3)] for k, v in got.items()}
            r, b = med["rsync"], med["brsync"]; size = lambda n: f"{n / 1e6:,.1f} MB" if n >= 1e5 else f"{n / 1e3:,.1f} kB"
            print(f"| {name} | {r[0]:.2f} s | {b[0]:.2f} s | {b[0] / r[0]:.2f}x | {r[2] / 1024:.1f} / {b[2] / 1024:.1f} MiB | {size(wire['rsync'])} / {size(wire['brsync'])} |", flush=True)
            spread = {k: (min(x[0] for x in v), max(x[0] for x in v)) for k, v in got.items()}
            print(f"  {name}: range rsync {spread['rsync'][0]:.2f}-{spread['rsync'][1]:.2f}, brsync {spread['brsync'][0]:.2f}-{spread['brsync'][1]:.2f}; CPU {r[1]:.2f} / {b[1]:.2f} s", file=sys.stderr)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__": main()
