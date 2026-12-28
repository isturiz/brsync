#!/usr/bin/env python3
"""Copies random trees with random options, and checks that brsync does as a stock rsync.

The scenarios of interop.py say what each option does. This looks for what nobody thought of: what
options do to each other. When a case fails, the options that don't matter are taken out of it.

    tests/combinations.py build/brsync [--rsync PATH] [--cases N] [--seed N] [--only CASE] [-j N]
"""
import argparse, concurrent.futures, os, random, shlex, shutil, subprocess, sys, tempfile

import interop
from interop import T0, plain_lines, settle, snapshot, text, write

BASES = ["-r", "-a", "-a", "-a", "-rt", "-rl", "-rlt", "-rlpt", "-rltD", "-d", "-dlt", "-rp", "-rltgo", ""]
# Of each line at most one is taken.
CHOICES = [
    ["-c", "-u", "-I", "--size-only", "-uc", "-Iu", "--size-only -c"],
    ["-W", "--no-W", "--no-W", "--no-W -B700", "-W -B1000"],
    ["-R", "-R --no-implied-dirs", "--no-R"],
    ["-b", "-b --suffix=.bak", "-b --backup-dir=../kept", "--backup-dir=.kept", "-b --backup-dir=../kept --suffix=.x"],
    ["--inplace", "--append", "--append-verify", "--partial", "--partial-dir=.part", "--delay-updates", "-P --no-progress", "--inplace --partial", "-T {W}/tmp", "--inplace -S"],
    ["-l", "-L", "--copy-unsafe-links", "--safe-links", "--munge-links", "--no-l", "-l --safe-links", "-l --copy-unsafe-links", "--copy-unsafe-links --safe-links"],
    ["-k", "-K", "-kK"],
    ["-H", "-H", "-H --no-H"],
    ["-p", "--no-p", "-E", "-pE", "--chmod=u+w,go-rwx", "--chmod=D755,F640", "-p --chmod=a+X", "--no-p --chmod=ugo=rwX", "--chmod=Fa-x"],
    ["--no-t", "-O", "-J --no-t", "-J", "-t", "-tO", "-tOJ"],
    ["--devices", "--specials", "--no-D", "-D", "--no-specials", "--no-devices", "--drop-D"],
    ["--no-o", "--no-g", "-o", "-g", "--numeric-ids", "--chown=:0"],
    ["-S", "--preallocate", "--no-S"],
    ["-n", "-n"],
    ["--existing", "--ignore-existing", "--existing --ignore-existing"],
    ["--remove-source-files"],
    ["--delete", "--delete", "--delete", "--delete-before", "--del", "--delete-delay", "--delete-after", "--delete-excluded", "--delete --delete-excluded", "--delete-delay --delete-excluded"],
    ["--ignore-errors", "--force", "--max-delete=1", "--force --max-delete=2"],
    ["--max-size=1K", "--min-size=1", "--min-size=10 --max-size=5000", "--max-size=0"],
    ["-m"],
    ["--modify-window=1", "--modify-window=5", "--modify-window=-1"],
    ["-y", "-yy"],
    ["--compare-dest=../prev", "--copy-dest=../prev", "--link-dest=../prev", "--link-dest=../prev --link-dest=../prev2", "--compare-dest=../prev2 --compare-dest=../prev", "--copy-dest=../prev2 --copy-dest=../nowhere"],
    ["-z", "-zz", "--zc=zstd", "--zc=lz4", "--zc=zlib", "-z --skip-compress=o"],
    ["-C", "--exclude=*.o", "--include=*/ --include=a* --exclude=*", "-F", "-FF", "--exclude=/b", "--exclude=b/", "-f 'P *.o'", "-f 'H *.o'", "-f 'R c'", "-f '-s a'", "-f '-r a'", "-f '-! */'", "--exclude=a --delete-excluded",
     "-f 'dir-merge /.rules'", "-f ': .rules'", "-f ':- .rules'", "-f '-p a'", "-f '-x user.a'", "-f '-xr *'", "--include=b/*** --exclude=*", "--exclude=b/**", "--exclude=[ab]", "-f '- /b/'"],
    ["-s", "--old-args", "--no-s"],
    ["--no-i-r", "--i-r", "--no-i-r"],
    ["-v", "-vv", "-q", "--stats", "--info=skip", "--info=name2,del", "-ii", "--no-i", "-8"],
    ["--cc=md5", "--cc=xxh64", "--cc=md4", "--cc=xxh128", "--cc=none,md5"],
    ["-U", "--open-noatime", "-UU"],
    ["-X", "-A", "-XA"],
    ["-x", "-xx"],
    ["--fsync"], ["--mkpath"], ["--trust-sender"],
    ["--files-from=NAMES", "--files-from=NAMES --no-R", "--files-from=NAMES -r"],
    ["--protocol=30", "--protocol=31", "--protocol=29", "--protocol=28"],
]
# Only root can do these in the same way on both sides.
ROOT_CHOICES = [["--usermap=0:7", "--groupmap=*:3", "--chown=1:2"], ["--super", "--no-super", "--fake-super", "-M--fake-super"], ["--copy-devices", "--write-devices"]]
NAMES = ["a", "b", "c", "a.o", "b.o", "sp ace", "ñ", "-x", "#h", ".rules", "a-", "aa", "CVS"]


def fill(r, root, depth=0, loops=True):
    """A random tree. What it does first, it does alike for the same `r`."""
    os.makedirs(root, exist_ok=True)
    for name in r.sample(NAMES, r.randint(1, 6) if depth else r.randint(3, 9)):
        path, kind = f"{root}/{name}", r.random()
        if name == ".rules": write(path, r.choice(["- *.o\n", "+ a\n- *\n", "- /b\n", "P c\n", "!\n- aa\n"]), T0 + r.randint(0, 3))
        elif kind < 0.3 and depth < 3: fill(r, path, depth + 1, loops); os.chmod(path, r.choice([0o755, 0o755, 0o700, 0o775, 0o2755, 0o1777]))
        elif kind < 0.45:
            target = r.choice(["a", "b", "../a", "nowhere", "/etc/hostname", "../../../a", "b/a", "."])
            os.symlink(target if loops or target[0] != "." else "c", path)
        elif kind < 0.48: os.mkfifo(path, 0o644)
        elif kind < 0.50 and os.geteuid() == 0 and sys.platform == "linux": os.mknod(path, 0o20644, os.makedev(1, 3))
        else: write(path, body(r), T0 + r.randint(-3, 3), r.choice([0o644, 0o644, 0o600, 0o755, 0o444 if os.geteuid() == 0 else 0o640, 0o664]))


def body(r):
    size = r.choice([0, 1, 5, 9, 700, 1024, 1025, 5000, 40000])
    return b"\0" * size if r.random() < 0.1 else text(size, r.randint(1, 3))


def rewrite(path, data, st):
    os.chmod(path, 0o600); write(path, data, T0 - 50 if len(data) != st.st_size else int(st.st_mtime), st.st_mode & 0o7777)


def files_of(root): return sorted(os.path.join(b, n) for b, ds, fs in os.walk(root) for n in ds + fs)


def disturb(r, root, amount):
    """Changes a copy, as time would."""
    for path in files_of(root):
        if r.random() > amount or not os.path.lexists(path) or path.endswith(".rules"): continue
        st = os.lstat(path); real = os.path.isfile(path) and not os.path.islink(path) and os.access(path, os.R_OK); what = r.randint(0, 9)
        if what <= 2: shutil.rmtree(path) if os.path.isdir(path) and not os.path.islink(path) else os.remove(path)
        elif what == 3 and real: rewrite(path, body(r), st)
        elif what == 4 and real: os.utime(path, (T0, st.st_mtime + r.choice([-9, -2, -1, 1, 2, 9])))
        elif what == 5 and real: data = open(path, "rb").read(); rewrite(path, data[:len(data) // 2] + b"!" + data[len(data) // 2:], st)
        elif what == 6 and real: data = open(path, "rb").read(); rewrite(path, data[:len(data) * 2 // 3], st)
        elif what == 7 and not os.path.islink(path): os.chmod(path, r.choice([0o755, 0o700, 0o744]))
        elif what == 8:
            shutil.rmtree(path) if os.path.isdir(path) and not os.path.islink(path) else os.remove(path)
            r.choice([lambda: write(path, "other", T0 + 1), lambda: os.symlink("a", path), lambda: write(f"{path}/in", "side")])()
        elif what == 9 and os.path.isdir(path) and not os.path.islink(path) and not os.path.lexists(more := f"{path}/{r.choice(['extra', 'x.o', 'a'])}"): write(more, "more")


def link_some(r, root):
    """Gives some files another name."""
    files = [f for f in files_of(root) if os.path.isfile(f) and not os.path.islink(f)]
    for f in files:
        if len(files) > 1 and r.random() < 0.15 and (to := r.choice(files)) != f: os.remove(f); os.link(to, f)


def build(work, case_seed, in_place=False, loops=True, flat=False):
    """The trees of a case: src, dst, prev and prev2 beside them, and a list of names."""
    subprocess.run(["chmod", "-R", "u+rwx", work], stderr=subprocess.DEVNULL); shutil.rmtree(work, ignore_errors=True); os.makedirs(work)
    r = random.Random(case_seed); s = f"{work}/src"; fill(r, s, loops=loops); link_some(r, s)
    for name, amount in (("dst", r.choice([0.2, 0.5, 1])), ("prev", 0.3), ("prev2", 0.6)):
        if name == "dst" and r.random() < 0.15: os.makedirs(f"{work}/dst"); continue
        subprocess.run(["cp", "-a", *(["--no-preserve=links"] if in_place else []), s, f"{work}/{name}"], check=True); disturb(r, f"{work}/{name}", amount)
        # Written in place, what happens to one name happens to the others, and when they are looked at is a matter of luck.
        if not in_place: link_some(r, f"{work}/{name}")
    os.makedirs(f"{work}/tmp")
    names = [os.path.relpath(p, s) for p in files_of(s)]
    chosen = r.sample(names, min(len(names), r.randint(1, 5)))
    if flat: chosen = list({os.path.basename(n): n for n in chosen}.values())
    with open(f"{work}/names", "w") as f: f.write("".join(f"{n}{'' if flat else r.choice(['', '', '/'])}\n" for n in chosen))
    for d in ("src", "dst", "prev", "prev2"): settle(f"{work}/{d}")


def pick(r, root):
    options = shlex.split(r.choice(BASES))
    for group in r.sample(CHOICES + (ROOT_CHOICES if root else []), r.choice([1, 2, 2, 3, 3, 4, 5, 7])): options.append(r.choice(group))
    words = " ".join(options).split()
    # Without -p a file has the mode of the similar one it starts from, and what counts as similar is each program's own choice.
    if {"-y", "-yy"} & set(words): options.append("-p")
    # What stock rsync itself gets wrong: some combinations with old protocols or --append, and --no-dirs with names it asked for.
    if "--protocol=28" in words or "--protocol=29" in words: options = [o for o in options if not {"-A", "-X", "-XA", "-C", "--no-implied-dirs"} & set(o.split())]
    # brsync keeps the old version where stock rsync loses it: when --link-dest or --compare-dest has the new one.
    if any(w.startswith(("--link-dest", "--compare-dest")) for w in words): options = [o for o in options if not o.startswith(("-b", "--backup"))]
    # Reading a file to compare it changes its access time.
    if "-U" in words or "-UU" in words: options = [o for o in options if "-c" not in o.split() and "-uc" not in o.split()]
    # Which name of a new file is sent depends on what has arrived by then.
    if "-H" in words: options.append("--no-i-r")
    if "--append" in words or "--append-verify" in words: options = [o for o in options if "-dest=" not in o and o not in ("-y", "-yy")]
    return options


def run(client, server, direction, options, work, case_seed, rsh):
    in_place = any(w in ("--inplace", "--append", "--append-verify", "--write-devices") for o in options for w in o.split())
    # Stock rsync can't put backups outside then, unless it's told from the root.
    if in_place: options = [o.replace("../kept", f"{work}/kept") for o in options]
    # Followed, a symlink to where it is grows without end.
    follows = any(w == "--copy-unsafe-links" or w[:1] == "-" and w[1:2] != "-" and set("LkK") & set(w) for o in options for w in o.split())
    build(work, case_seed, in_place, not follows, any("--no-R" in o for o in options)); r = random.Random(case_seed + 1)
    s, d = f"{work}/src" + r.choice(["/", "/", "/", ""]), f"{work}/dst/"
    remote = [f"--rsync-path={server}", "-e", rsh] if direction != "local" else []
    if direction == "push": d = "h:" + d
    if direction == "pull": s = "h:" + s
    flat = [w.replace("NAMES", f"{work}/names").replace("{W}", work) for o in options for w in shlex.split(o)]
    try: p = subprocess.run([client, "-i", *flat, *remote, s, d], stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=30, cwd=work)
    except subprocess.TimeoutExpired: return dict(status="HANG", files={}, source={}, out=[], err=b"")
    # What's refused before anything happens may have another status, but has to be refused.
    status = "refused" if p.returncode in (1, 4) else p.returncode
    dated = "-t" in flat or "-a" in flat
    result = dict(status=status, files=snapshot(work, dict(no_dir_times=True, no_link_times=not dated)), out=plain_lines(sorted(l for l in p.stdout.split(b"\n") if l and b" file list" not in l)), err=p.stderr)
    # The temporary directory and the list aren't part of what counts.
    if any("--ignore-existing" in o for o in options): result["ignored"] = True
    if b"Too many levels of symbolic links" in p.stderr: result["loops"] = True
    result["files"] = {k: v for k, v in result["files"].items() if k not in (b".", b"names", b"tmp")}
    return result


def differences(want, got):
    out = []
    # How deep a loop of symlinks goes depends on how the names are looked up.
    if want.get("loops"): return out
    # It fails to open files of others with --open-noatime, and to write down what a real symlink or pipe should be with --fake-super.
    if b"Operation not permitted" in want["err"]: return out
    if want["status"] != got["status"]: out.append(f"status {got['status']}, not {want['status']}: {got['err'][-300:].decode(errors='replace')!r}, stock said {want['err'][-300:].decode(errors='replace')!r}")
    for k in sorted(set(want["files"]) | set(got["files"])):
        if want["files"].get(k) != got["files"].get(k): out.append(f"{k!r}: want {want['files'].get(k)}, got {got['files'].get(k)}")
    # Stock rsync gives the file that stays the time of the directory it couldn't make, and says that it made it.
    if "ignored" in want: out = [l for l in out if str(T0 + 77) not in l]; want["out"] = [l for l in want["out"] if not l.startswith(b"cd+++++++++")]; got["out"] = [l for l in got["out"] if not l.startswith(b"cd+++++++++")]
    if want["status"] != "refused":
        out += [f"missing {l!r}" for l in want["out"] if l not in got["out"]] + [f"extra {l!r}" for l in got["out"] if l not in want["out"]]
    return out


def attempt(case, ctx):
    work = tempfile.mkdtemp(dir=ctx.tmp); case_seed = ctx.seed * 1_000_003 + case; r = random.Random(case_seed + 2)
    options = pick(r, os.geteuid() == 0); direction = r.choice(["push", "pull", "local"]); far = r.choice(["client", "server", "both"])
    client, server = (ctx.brsync if far != "server" or direction == "local" else ctx.rsync), (ctx.brsync if far != "client" else ctx.rsync)
    def compare(options):
        want = run(ctx.rsync, ctx.rsync, direction, options, f"{work}/w", case_seed, ctx.rsh); return want, differences(want, run(client, server, direction, options, f"{work}/w", case_seed, ctx.rsh))
    try:
        want, found = compare(options)
        # Stock rsync doesn't always do the same with itself.
        if not found or differences(want, run(ctx.rsync, ctx.rsync, direction, options, f"{work}/w", case_seed, ctx.rsh)) or not (found := compare(options)[1]): return None
        shrinking = True
        while shrinking:
            shrinking = False
            for i in range(len(options)):
                fewer = options[:i] + options[i + 1:]; left = compare(fewer)[1]
                if left: options, found, shrinking = fewer, left, True; break
        who = {"client": "ours->stock", "server": "stock->ours", "both": "ours->ours"}[far] if direction != "local" else "local"
        return f"FAIL case {case} {direction} {who}: {shlex.join(options)}\n" + "\n".join("    " + l[:260] for l in found[:8])
    finally:
        subprocess.run(["chmod", "-R", "u+rwx", work], stderr=subprocess.DEVNULL); shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("brsync"); ap.add_argument("--rsync", default=shutil.which("rsync")); ap.add_argument("--cases", type=int, default=500)
    ap.add_argument("--seed", type=int, default=1); ap.add_argument("--only", type=int); ap.add_argument("-j", type=int, default=os.cpu_count()); ctx = ap.parse_args()
    ctx.brsync = os.path.abspath(ctx.brsync); ctx.tmp = tempfile.mkdtemp(prefix="brsync-combinations-"); ctx.rsh = f"{ctx.tmp}/rsh"
    with open(ctx.rsh, "w") as f: f.write('#!/bin/sh\nshift\nexec sh -c "$*"\n')
    os.chmod(ctx.rsh, 0o755); os.umask(0o022); failed = 0
    cases = [ctx.only] if ctx.only is not None else range(ctx.cases)
    with concurrent.futures.ThreadPoolExecutor(ctx.j) as pool:
        for report in pool.map(lambda c: attempt(c, ctx), cases):
            if report: failed += 1; print(report, flush=True)
    shutil.rmtree(ctx.tmp, ignore_errors=True); print(f"{len(cases) - failed} passed, {failed} failed, seed {ctx.seed}"); sys.exit(failed > 0)


if __name__ == "__main__": main()
