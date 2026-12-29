#!/usr/bin/env python3
"""Copies as an ordinary user, with directories that can't be listed, entered or written, and checks that brsync does as
a stock rsync.

Root hides mistakes with permissions, and the other tests have directories that their user owns and may do anything
with. Run as root, this one starts both programs as somebody else, and then some directories belong to root.

    tests/permissions.py build/brsync [--rsync PATH] [--ways WAY,WAY] [--step N] [--start N] [-j N]

There are about 360000 copies as root, and 220000 as a user. With --step only one in N is made.
"""
import argparse, concurrent.futures, itertools, os, random, re, shutil, socket, stat, subprocess, sys, tempfile, time

from interop import T0, plain_lines, settle, write

ROOT = os.geteuid() == 0
USER = 1000 if ROOT else os.geteuid()
AS = dict(user=USER, group=USER, extra_groups=[]) if ROOT else {}
# On a Mac, stock rsync goes nowhere that it can't list, and there's nothing to compare with.
BLIND = [] if sys.platform == "darwin" else [0o300, 0o311]
MODES = [("mine", m) for m in (0o000, 0o200, *BLIND, 0o400, 0o500, 0o555, 0o600, 0o711)] + [("root's", m) for m in (0o700, 0o711, 0o755, 0o777, 0o1777, 0o2775) if ROOT]
# Which directories have the mode: "." is what the others are in.
PLACES = [".", "s", "s/k", "s/k/sub", "d", "d/k", "d/k/sub", "d/gone", "d/gone/deep", "s/k d/k", "prev", "prev/k", "tmp", "bk", "bk/k"]
COPIES = [("s/", "d/"), ("s/", "d/"), ("s/k/", "d/k/"), ("s/k", "d/"), ("s/k/f", "d/k/"), ("s/a", "d/k/name"), ("s/k/sub", "d/k/sub/new/"), ("s/k/./sub", "d/k/"), ("s/k/sub/", "new/")]
OPTIONS = ["-a", "-rt", "-rltO", "-rlt -i", "-r", "-rtu", "-a --no-i-r", "-aH", "-aX", "-aS", "-ac", "-aW", "-ay", "-aL", "-rtK", "-dt", "-am", "-an", "-aR", "-aR --no-implied-dirs", "-a --protocol=29", "-a --inplace", "-rlt --append",
           "-a --existing", "-a --ignore-existing", "-a --chmod=D755,F644", "-a --remove-source-files", "-a --partial-dir=.p", "-a --delay-updates", "-a --files-from={W}/names", "-a --mkpath", "-a --force",
           "-ab", "-ab --backup-dir={W}/bk", "-ab --backup-dir={W}/bk --delete", "-a --temp-dir={W}/tmp", "-a --partial-dir={W}/tmp", "-a --link-dest={W}/prev", "-a --copy-dest={W}/prev", "-a --compare-dest={W}/prev",
           "-rt --delete", "-a --delete", "-a --delete-before", "-a --delete-after", "-a --delete-delay", "-a --delete --no-i-r", "-a --delete-before --ignore-errors", "-an --delete", "-rt --delete --max-delete=1",
           "-a --delete --exclude=extra", "-ab --delete", "-a --delete --protocol=29", "-rtO --delete-excluded --exclude=sub"]
WAYS = ["local", "push", "pull", "upload", "download"]  # The last two are to and from a daemon.


def wipe(w):
    subprocess.run(["chmod", "-R", "u+rwx", w], stderr=subprocess.DEVNULL); shutil.rmtree(w, ignore_errors=True)


def build(w, places, whose, mode):
    wipe(w)
    for top in ("s", "prev", "d"):
        old = top == "d"
        for f, new in (("a", 1), ("k/f", 1), ("k/sub/g", 1), ("k/same", 0), ("z/h", 1)): write(f"{w}/{top}/{f}", "old" if old and new else f"{f}, new", T0 - 90 * (old and new))
        if not old: write(f"{w}/{top}/k/new", "new"); write(f"{w}/{top}/k/fresh/i", "new"); os.symlink("f", f"{w}/{top}/k/link")
    for f in ("extra", "k/extra", "k/sub/extra", "gone/x", "gone/deep/y"): write(f"{w}/d/{f}", "e")
    os.link(f"{w}/s/k/new", f"{w}/s/z/hard"); write(f"{w}/names", "k/f\nk/sub/g\nz\n"); os.makedirs(f"{w}/tmp"); os.makedirs(f"{w}/bk/k"); settle(w)
    if ROOT:
        for base, _, files in os.walk(w):
            for p in [base] + [f"{base}/{f}" for f in files]: os.lchown(p, USER, USER)
    for p in places.split():
        # What's inside belongs to the user even so, and the last group is theirs too.
        if whose != "mine": os.chown(f"{w}/{p}", 0, USER if mode & 0o020 and not mode & 0o002 or mode == 0o2775 else 0)
        os.chmod(f"{w}/{p}", mode)


def look(w):
    """What there is, with the modes as they were found: without root they have to change to see what's behind them."""
    out, links = {}, {}; waiting = [w]
    if not ROOT: os.chmod(w, 0o700)
    while waiting:
        base = waiting.pop()
        for n in os.listdir(base):
            p = f"{base}/{n}"; m = os.lstat(p); rec = [oct(m.st_mode), m.st_uid, m.st_gid]
            if stat.S_ISDIR(m.st_mode):
                waiting.append(p)
                if not ROOT and m.st_mode & 0o700 != 0o700: os.chmod(p, 0o700)
            elif stat.S_ISLNK(m.st_mode): rec.append(os.readlink(p))
            else:
                with open(p) as f: rec += [f.read(), int(m.st_mtime) - T0 if m.st_mtime < T0 + 10_000_000 else "now"]
                if m.st_nlink > 1: links.setdefault(m.st_ino, []).append(p[len(w) + 1:])
            out[p[len(w) + 1:]] = rec
    for names in links.values():
        for n in names: out[n].append(sorted(names))
    return out


def run(client, server, way, options, copy, setting, w, ctx):
    build(w, *setting)
    name = os.path.basename(w); module = f"rsync://127.0.0.1:{ctx.ports.get(server)}/m/{name}"; source, destination = (f"{w}/{p}" for p in copy)
    # In a module, paths start at its root. What the client reads by itself is elsewhere.
    options = options.replace("={W}/names", f"={w}/names").replace("{W}", f"/{name}" if way == "upload" else w)
    if way == "push": destination = f"h:{destination}"
    if way == "pull": source = f"h:{source}"
    if way == "upload": destination = f"{module}/{copy[1]}"
    if way == "download": source = f"{module}/{copy[0]}"
    remote = [f"--rsync-path={server}", "-e", ctx.rsh] if way in ("push", "pull") else []
    try: p = subprocess.run([client, *options.split(), *remote, source, destination], cwd="/", stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=30, **AS)
    except subprocess.TimeoutExpired: return "HANG", [], {}, ""
    lines = [l for l in p.stdout.split(b"\n") if l and b"file list" not in l and not re.match(rb"created \d+ director", l)]
    return p.returncode, sorted(plain_lines(lines)), look(w), p.stderr.decode(errors="replace")


def differences(want, got, setting, options):
    if "HANG" in (want[0], got[0]): return [] if want[0] == "HANG" else ["hangs"]
    out = []; files, ours = want[2], got[2]; places, whose, mode = setting
    # Without -p, stock takes back too soon the permission that it gave itself for a directory, and may not reach or finish
    # what's deeper. What ours has there has to be the new version.
    hasty = whose == "mine" and not mode & 0o100 and "d/k" in places and want[0] == 23
    # A --temp-dir that can't be entered: stock fails with every file, and ours at once.
    if places == "tmp" and want[0] == 23 and got[0] == 11 and "can't open --temp-dir" in got[3]: return []
    # Which side sees the other one leave, and which status wins, is a matter of time.
    # Stock tells when it can't give a backup the group of what it was, or look for a similar file for --fuzzy, and ours doesn't.
    untold = r'\[generator\] opendir "' if options == "-ay" else r'chgrp "\S+/bk/'
    if want[0] != got[0] and not {want[0], got[0]} <= {3, 11, 12} and not (hasty and got[0] in (0, 25)) and not (got[0] == 0 and re.search(untold, want[3])): out.append(f"status {got[0]}, not {want[0]}: {got[3][:200]!r}, stock said {want[3][:200]!r}")
    for k in sorted({*files, *ours}):
        a, b = files.get(k), ours.get(k)
        if a == b: continue
        # Errors of the sender stop the deletion as soon as they are known here, and what's gone by then may not be the same.
        if want[0] == got[0] == 23 and any(b"skipping file deletion" in l for l in got[1] + [got[3].encode()]) and re.search("extra|gone", k): continue
        # Without its backups the copy stops, and what was done by then is a matter of time too.
        if {want[0], got[0]} <= {11, 12} and (a is None or b is None or "old" in b): continue
        # Stock leaves a backup of what it couldn't delete.
        if k.startswith("bk/") and b is None and ours.get("d/" + k[3:]): continue
        if hasty and b and (a is None or "new" in str(b)): continue
        if a and b and a[0].startswith("0o4"):
            # Stock gives itself what it needs to work inside, and doesn't always take it back when that fails.
            if a[1:] == b[1:] and int(a[0], 8) in [int(b[0], 8) | bits for bits in (0o200, 0o400, 0o700)]: continue
            # Backups of somebody else's directory: stock gives up the mode when it can't give the owner.
            if k.startswith("bk/"): continue
        out.append(f"{k}: want {a}, got {b}")
    # When something fails, one may tell what it was going to do and the other what it did.
    if want[0] == got[0] == 0 and want[1] != got[1]: out.append(f"missing {[l for l in want[1] if l not in got[1]][:4]}, extra {[l for l in got[1] if l not in want[1]][:4]}")
    return out


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("brsync"); ap.add_argument("--rsync", default=shutil.which("rsync")); ap.add_argument("--step", type=int, default=1); ap.add_argument("--start", type=int, default=0)
    ap.add_argument("-j", type=int, default=os.cpu_count()); ap.add_argument("--ways", default=",".join(WAYS)); ap.add_argument("--only", default=""); ctx = ap.parse_args(); ref = os.path.abspath(ctx.rsync); os.umask(0o022)
    ctx.tmp = os.path.realpath(tempfile.mkdtemp(prefix="brsync-permissions-")); ctx.rsh = f"{ctx.tmp}/rsh"; os.chmod(ctx.tmp, 0o755)
    # The user may not be allowed to where it was built.
    ours = shutil.copy(ctx.brsync, f"{ctx.tmp}/brsync"); os.chmod(ours, 0o755)
    with open(ctx.rsh, "w") as f: f.write('#!/bin/sh\nshift\nexec sh -c "$*"\n')
    os.chmod(ctx.rsh, 0o755)
    # A place that a copy doesn't use isn't worth trying. A stock daemon looks for the names of --files-from elsewhere, and
    # on a Mac stock rsync locks itself out of the directories that it makes with -X.
    used = lambda job: all(p.split("/")[0] in ("s", "d", ".") or "{W}/" + p.split("/")[0] in job[2] for p in job[0].split()) and not ("--files-from" in job[2] and job[4] == "download") and not (sys.platform == "darwin" and "-aX" in job[2] and job[0][0] == "s")
    jobs = [(i, j) for i, j in enumerate(filter(used, itertools.product(PLACES, MODES, OPTIONS, COPIES, ctx.ways.split(",")))) if ctx.only in describe(j)][ctx.start::ctx.step]
    # Both sockets at once, so that the ports are two.
    with socket.create_server(("127.0.0.1", 0)) as a, socket.create_server(("127.0.0.1", 0)) as b: ctx.ports = {ref: a.getsockname()[1], ours: b.getsockname()[1]}
    daemons = []
    for program, port in ctx.ports.items():
        config = f"{ctx.tmp}/{port}.conf"
        with open(config, "w") as f: f.write(f"port = {port}\naddress = 127.0.0.1\nuse chroot = no\nmunge symlinks = no\n[m]\npath = {ctx.tmp}\nread only = no\n")
        daemons.append(subprocess.Popen([program, "--daemon", "--no-detach", f"--config={config}"], cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **AS))
    # The first run of a program that was just copied can take seconds on a Mac.
    for port in ctx.ports.values():
        for _ in range(200):
            try: socket.create_connection(("127.0.0.1", port), 1).close(); break
            except OSError: time.sleep(0.1)
    def attempt(job):
        i, (places, (whose, mode), options, copy, way) = job; w = f"{ctx.tmp}/{i}"; setting = (places, whose, mode)
        client, server = (ours, ours) if way == "local" else random.Random(i).choice([(ours, ref), (ref, ours), (ours, ours)])
        compare = lambda: differences(run(ref, ref, way, options, copy, setting, w, ctx), run(client, server, way, options, copy, setting, w, ctx), setting, options)
        # Now and then stock rsync does something else.
        found = compare() and compare(); wipe(w)
        who = "" if way == "local" else f" {'ours' if client == ours else 'stock'}->{'ours' if server == ours else 'stock'}"
        return found and f"FAIL {describe(job[1])}{who}\n" + "\n".join("    " + l[:500] for l in found[:5])
    try:
        with concurrent.futures.ThreadPoolExecutor(ctx.j) as pool: failed = [r for r in pool.map(attempt, jobs) if r]
    finally:
        for d in daemons: d.terminate(); d.wait()
        wipe(ctx.tmp)
    print("\n".join(failed[:60])); print(f"{len(jobs) - len(failed)} passed, {len(failed)} failed"); sys.exit(bool(failed))


def describe(job):
    places, (whose, mode), options, copy, way = job
    return f"{places} {whose} {mode:o}, {way}: {options} {' '.join(copy)}"


if __name__ == "__main__": main()
