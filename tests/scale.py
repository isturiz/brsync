#!/usr/bin/env python3
"""Copies large trees, with options that make either side say a lot while the other has nothing to answer.

    tests/scale.py build/brsync [--rsync PATH]

What can go wrong with thousands of files and not with a few is that both sides end up waiting for each other. Only the
time and the status count here: the other tests look at what is copied.
"""
import argparse, os, shutil, subprocess, sys, tempfile, time

LIMIT = 40


def plant(root, dirs, files, make):
    for d in range(dirs):
        p = f"{root}/d{d % 40:02}/e{d:05}" if dirs > 1 else root; os.makedirs(p, exist_ok=True)
        for f in range(files): make(f"{p}/a-name-of-usual-length-{f:05}")


def plain(p):
    with open(p, "w") as f: f.write("x")
def linked(p): plain(p); os.link(p, p + ".2")

# Options, what is copied, and what's at the destination.
CASES = [("-a --delete", "none", "flat"), ("-a --delete", "none", "wide"), ("-av --delete-before", "none", "flat"), ("-a --delete-after", "none", "wide"), ("-av --delete-delay", "none", "flat"), ("-ab --delete", "none", "flat"),
         ("-an --delete", "none", "flat"), ("-a --delete --no-i-r", "wide", "flat"), ("-a --delete --protocol=28", "none", "flat"), ("-a --delete", "none", "syms"), ("-a --delete", "flat", "flat"), ("-a", "flat", "none"),
         ("-a", "wide", "none"), ("-aivv", "flat", "flat"), ("-aivv --ignore-existing", "flat", "flat"), ("-aivvu", "flat", "newer"), ("-aivv --max-size=0", "flat", "none"), ("-avv --existing", "flat", "none"), ("-rivv", "pipes", "none"),
         ("-rivv", "syms", "none"), ("-aH", "links", "none"), ("-aHvv", "links", "links"), ("-aH --delay-updates", "links", "none"), ("-a --remove-source-files", "flat", "none"), ("-a --chmod=a-w -vv", "flat", "flat"),
         ("-ab", "newer", "flat"), ("-a --exclude=* --debug=filter", "flat", "none"), ("-a --compare-dest=../flat -vv", "flat", "none"), ("-a --copy-dest=../flat", "flat", "none")]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("brsync"); ap.add_argument("--rsync", default=shutil.which("rsync")); ctx = ap.parse_args(); ours, ref = os.path.abspath(ctx.brsync), os.path.abspath(ctx.rsync)
    w = os.path.realpath(tempfile.mkdtemp(prefix="brsync-scale-")); os.chdir(w); failed = runs = 0; started = time.time()
    with open("rsh", "w") as f: f.write('#!/bin/sh\nshift\nexec sh -c "$*"\n')
    os.chmod("rsh", 0o755); os.makedirs("none"); plant("flat", 1, 6000, plain); plant("wide", 1500, 4, plain); plant("newer", 1, 6000, plain); plant("links", 1, 3000, linked); plant("pipes", 1, 6000, os.mkfifo); plant("syms", 1, 6000, lambda p: os.symlink("elsewhere", p))
    for b, _, fs in os.walk("newer"):
        for f in fs: os.utime(f"{b}/{f}", (2e9, 2e9))
    try:
        for options, source, there in CASES:
            for way, client, server in (("local", ours, ours), ("push", ref, ours), ("pull", ours, ref), ("push", ours, ref)):
                # What the last one left may be read-only.
                for x in ("src", "out"): subprocess.run(["chmod", "-R", "u+rwx", x], stderr=subprocess.DEVNULL); shutil.rmtree(x, ignore_errors=True)
                subprocess.run(["cp", "-Rp", source, "src"], check=True); subprocess.run(["cp", "-Rp", there, "out"], check=True); runs += 1
                far = [] if way == "local" else ["-e", f"{w}/rsh", f"--rsync-path={server}"]; s, d = ("h:" if way == "pull" else "") + f"{w}/src/", ("h:" if way == "push" else "") + f"{w}/out/"
                p = subprocess.Popen([client, *options.split(), *far, s, d], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True)
                try: _, err = p.communicate(timeout=LIMIT); status = p.returncode
                except subprocess.TimeoutExpired: os.killpg(p.pid, 9); p.communicate(); status, err = "HANG", b""
                if status != 0: failed += 1; print(f"FAIL {way} {'ours' if client == ours else 'stock'}->{'ours' if server == ours else 'stock'}: {options}, {source} over {there}: status {status} {err[-200:]!r}", flush=True)
    finally: os.chdir("/"); shutil.rmtree(w, ignore_errors=True)
    print(f"{runs - failed} passed, {failed} failed in {time.time() - started:.0f} s"); sys.exit(failed > 0)


if __name__ == "__main__": main()
