#!/usr/bin/env python3
"""Calls brsync in every shape that a copy can have, and checks that it does as a stock rsync.

interop.py and combinations.py copy a tree into a directory, nearly always. This is about the rest: what kind of
source, how many, what kind of destination, whether it's there, and a second run over what the first one left.
Everything around the destination counts, so that a copy that deletes or writes beside it is noticed.

    tests/shapes.py build/brsync [--rsync PATH] [--ways WAY,WAY] [--step N] [--start N] [-j N]

There are about 60000 copies. With --step only one in N is made.
"""
import argparse, concurrent.futures, itertools, os, random, re, shutil, socket, subprocess, sys, tempfile, time

import interop
from interop import T0, plain_lines, settle, snapshot, write

SOURCES = ["s/f", "s/f s/g", "s/dir", "s/dir/", "s/dir s/f", "s/dir/ s/empty/", "s/dir s/other", "s/dir/ s/other/", "s/empty", "s/empty/", "s/link", "s/dlink", "s/dlink/", "s/.", "s/dir/.",
           "s/none", "s/none s/f", "s/f s/f", "s/dir/f s/f", "s//dir//", "s", "s/bad", "s/fifo"]
DESTINATIONS = ["d/", "d", "new", "new/", "new/deep", "new/deep/", "file", "file/", "file/x", "dl", "dl/", "gone", "gone/", "d/f", "d/dir", "d/fresh", "."]
OPTIONS = ["", "-r", "-a", "-d", "-rR", "-aR --no-implied-dirs", "-an", "-a --mkpath", "-an --mkpath", "-a --delete", "-a --delete-before", "-a --delete-after", "-ab", "-ab --backup-dir={W}/bk", "-aH",
           "-a --link-dest={W}/prev", "-an --link-dest={W}/prev", "-aH --copy-dest={W}/prev", "-au", "-a --existing", "-a --ignore-existing", "-a --remove-source-files", "-a --inplace --no-W",
           "-a --partial-dir=.p --delay-updates", "-aK", "-aL", "-ac --no-W", "-a -m", "-rv",
           "-ab --backup-dir={W}/bk --suffix=~ --delete", "-aH --delay-updates --copy-dest={W}/prev"]
WAYS = ["local", "push", "pull", "upload", "download"]  # The last two are to and from a daemon.


def build(w):
    shutil.rmtree(w, ignore_errors=True); os.makedirs(w)
    for f, t in (("s/f", "f1"), ("s/g", "g1"), ("s/dir/f", "dir f"), ("s/dir/x", "x" * 3000), ("s/dir/sub/y", "y"), ("s/other/f", "other f"), ("s/other/sub/z", "z"), ("d/f", "old"), ("d/dir/f", "dir f"),
                 ("d/dir/extra", "e"), ("d/extra", "e"), ("file", "a file"), ("prev/f", "f1"), ("prev/dir/f", "dir f"), ("prev/x", "x" * 3000), ("prev/dir/x", "x" * 3000), ("real/keep", "k")):
        write(f"{w}/{f}", t, T0 + len(f))
    os.makedirs(f"{w}/s/empty"); os.makedirs(f"{w}/s/dir/void"); os.link(f"{w}/s/g", f"{w}/s/dir/g2"); os.mkfifo(f"{w}/s/fifo")
    for n, t in (("s/link", "f"), ("s/dlink", "dir"), ("s/bad", "nowhere"), ("dl", "real"), ("gone", "nowhere")): os.symlink(t, f"{w}/{n}")
    for d in ("s", "d", "prev", "real"): settle(f"{w}/{d}")


def run(client, server, way, options, sources, destination, w, ctx):
    build(w); sources = sources.split(" "); out = []
    if way == "push": destination = f"h:{w}/{destination}"
    if way == "pull": sources = [f"h:{w}/{s}" for s in sources]
    # In a module, paths start at its root.
    name = os.path.basename(w); module = f"rsync://127.0.0.1:{ctx.ports.get(server)}/m/{name}"; place = f"/{name}" if way == "upload" else w
    if way == "upload": destination = f"{module}/{destination}"
    if way == "download": sources = [f"{module}/{s}" for s in sources]
    remote = [f"--rsync-path={server}", "-e", ctx.rsh] if way in ("push", "pull") else []
    for _ in range(2):
        try: p = subprocess.run([client, "-i", *options.replace("{W}", place).split(), *remote, *sources, destination], cwd=w, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=30)
        except subprocess.TimeoutExpired: out.append(("HANG", [], {}, "")); break
        # How many directories there are to make, and whether the list comes in pieces, is told differently now and then.
        lines = [l.replace(w.encode(), b"{W}").replace(f"/{name}/".encode(), b"{W}/") for l in p.stdout.split(b"\n") if l and b"file list" not in l and not re.match(rb"created \d+ director", l)]
        out.append((p.returncode, join_links(plain_lines(sorted(lines))), {k: v for k, v in snapshot(w, dict(no_link_times=True)).items() if k != b"."}, p.stderr.decode(errors="replace")[-300:]))
    return out


def join_links(lines):
    """Which of a file's names gets the data depends on how much of the list has come by then. So this puts them together."""
    out = list(lines)
    for l in lines:
        if not l.startswith(b"hf"): continue
        flags, names = l.split(b" ", 1); link, first = names.split(b" => ")
        sent = [s for s in out if s[1:2] == b"f" and s[:1] != b"h" and s.split(b" ", 1)[1] == first]
        out.remove(l); out.append(b" ".join([b"links", flags, *sorted((link, first))]))
        for s in sent: out.remove(s); out.append(s.split(b" ", 1)[0] + b" one of them")
    return sorted(out)


def differences(want, got, options, way):
    for n, (a, b) in enumerate(zip(want, got), 1):
        if a[0] == "HANG" or b[0] == "HANG": return [] if a[0] == "HANG" else [f"run {n}: hangs"]
        out = []; files, ours = dict(a[2]), dict(b[2])
        if "--remove-source-files" in options:
            # Copied onto themselves, symlinks are lost with stock rsync. Directories change when what's in them goes.
            for k, v in ours.items():
                if k.startswith(b"s/") and v[0].startswith("0o12") and k not in files: files[k] = v
                elif v[0].startswith("0o4") and k in files: files[k] = v
        # A source that the copy itself deletes is gone sooner or later, and the statuses for that are two.
        if a[0] != b[0] and not {a[0], b[0]} <= {23, 24}: out.append(f"run {n}: status {b[0]}, not {a[0]}: {b[3]!r}, stock said {a[3]!r}")
        out += [f"run {n}: {k.decode(errors='replace')}: want {files.get(k)}, got {ours.get(k)}" for k in sorted({*files, *ours}) if files.get(k) != ours.get(k)]
        if a[1] != b[1] and not {a[0], b[0]} <= {23, 24}: out.append(f"run {n}: missing {[l for l in a[1] if l not in b[1]][:4]}, extra {[l for l in b[1] if l not in a[1]][:4]}")
        if out: return out
    return []


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("brsync"); ap.add_argument("--rsync", default=shutil.which("rsync")); ap.add_argument("--step", type=int, default=1); ap.add_argument("--start", type=int, default=0)
    ap.add_argument("-j", type=int, default=os.cpu_count()); ap.add_argument("--ways", default=",".join(WAYS)); ctx = ap.parse_args(); ours, ref = os.path.abspath(ctx.brsync), os.path.abspath(ctx.rsync)
    ctx.tmp = os.path.realpath(tempfile.mkdtemp(prefix="brsync-shapes-")); ctx.rsh = f"{ctx.tmp}/rsh"; os.umask(0o022)
    with open(ctx.rsh, "w") as f: f.write('#!/bin/sh\nshift\nexec sh -c "$*"\n')
    os.chmod(ctx.rsh, 0o755)
    jobs = list(enumerate(itertools.product(SOURCES, DESTINATIONS, OPTIONS, ctx.ways.split(","))))[ctx.start::ctx.step]
    # Both sockets at once, so that the ports are two.
    with socket.create_server(("127.0.0.1", 0)) as a, socket.create_server(("127.0.0.1", 0)) as b: ctx.ports = {ref: a.getsockname()[1], ours: b.getsockname()[1]}
    daemons = []
    for program, port in ctx.ports.items():
        config = f"{ctx.tmp}/{port}.conf"; who = "uid = 0\ngid = 0\n" if os.geteuid() == 0 else ""
        with open(config, "w") as f: f.write(f"port = {port}\naddress = 127.0.0.1\nuse chroot = no\nmunge symlinks = no\n{who}[m]\npath = {ctx.tmp}\nread only = no\n")
        daemons.append(subprocess.Popen([program, "--daemon", "--no-detach", f"--config={config}"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    time.sleep(1)
    def attempt(job):
        i, (sources, destination, options, way) = job; w = f"{ctx.tmp}/{i}"
        client, server = (ours, ours) if way == "local" else random.Random(i).choice([(ours, ref), (ref, ours), (ours, ours)])
        look = lambda: differences(run(ref, ref, way, options, sources, destination, w, ctx), run(client, server, way, options, sources, destination, w, ctx), options, way)
        # Now and then stock rsync does something else.
        found = look() and look(); shutil.rmtree(w, ignore_errors=True)
        who = "" if way == "local" else f" {'ours' if client == ours else 'stock'}->{'ours' if server == ours else 'stock'}"
        return found and f"FAIL {way}{who}: {options} {sources} {destination}\n" + "\n".join("    " + l[:300] for l in found[:5])
    with concurrent.futures.ThreadPoolExecutor(ctx.j) as pool: failed = [r for r in pool.map(attempt, jobs) if r]
    for d in daemons: d.terminate(); d.wait()
    shutil.rmtree(ctx.tmp, ignore_errors=True); print("\n".join(failed[:40])); print(f"{len(jobs) - len(failed)} passed, {len(failed)} failed"); sys.exit(bool(failed))


if __name__ == "__main__": main()
