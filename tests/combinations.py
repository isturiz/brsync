#!/usr/bin/env python3
"""Copies random trees with random options, and checks that brsync does as a stock rsync.

The scenarios of interop.py say what each option does. This looks for what nobody thought of: what
options do to each other. When a case fails, the options that don't matter are taken out of it.

    tests/combinations.py build/brsync [--rsync PATH] [--cases N] [--seed N] [--only CASE] [-j N] [--daemon]

With --daemon the other side is a daemon, and the trees are in a module of it. Many have a module of
their own, with random settings: those are listed with an @.
"""
import argparse, concurrent.futures, os, random, re, shlex, shutil, socket, subprocess, sys, tempfile, time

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
    ["-k", "-K"],
    ["-H", "-H", "-H --no-H"],
    ["-p", "--no-p", "-E", "-pE", "--chmod=u+w,go-rwx", "--chmod=D755,F640", "-p --chmod=a+X", "--no-p --chmod=ugo=rwX", "--chmod=Fa-x"],
    ["--no-t", "-O", "-J --no-t", "-J", "-t", "-tO", "-tOJ"],
    ["--devices", "--specials", "--no-D", "-D", "--no-specials", "--no-devices", "--drop-D"],
    ["--no-o", "--no-g", "-o", "-g", "--numeric-ids", "--chown=:0"],
    ["-S", "--preallocate", "--no-S"],
    ["-n", "-n"],
    ["--existing", "--ignore-existing"],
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
# What the daemons serve. Only root can change the root.
MODULES = ["open", "jailed"]
# What a module says, at most one of each line. {P} is where the trees of the case are in it.
SETTINGS = [
    ["exclude = *.o", "exclude = {P}/src/a {P}/dst/a", "exclude = b/", "exclude = {P}/src/b/** {P}/dst/b/**", "exclude = + a.o *.o", "include = a.o\nexclude = *.o", "exclude = {P}/src/c {P}/dst/c/a"],
    ["filter = - *.o", "filter = + a.o - *.o - {P}/dst/b/", "filter = R aa P b"],
    ["incoming chmod = Dg+s,Fo-r", "incoming chmod = a+rwX", "incoming chmod = F600,D755"],
    ["outgoing chmod = go-w,Fa-x", "outgoing chmod = D711,F644"],
    ["munge symlinks = yes"], ["numeric ids = yes", "numeric ids = no"], ["max verbosity = 0", "max verbosity = 3"], ["dont compress = *"], ["ignore nonreadable = yes"], ["ignore errors = yes"],
    ["refuse options = delete", "refuse options = c", "refuse options = * !a !v !no-iconv", "refuse options = compress checksum", "refuse options = p*", "refuse options = !write-devices !copy-devices", "refuse options = partial backup"],
    ["fake super = yes"], ["temp dir = {P}/tmp"], ["read only = yes", "read only = yes", "write only = yes"], ["timeout = 20"], ["transfer logging = yes"],
]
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
            # Unless the directory it was in is something else by now.
            if os.path.isdir(os.path.dirname(path)) and not os.path.lexists(path): r.choice([lambda: write(path, "other", T0 + 1), lambda: os.symlink("a", path), lambda: write(f"{path}/in", "side")])()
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
    # Two names for one file, and it's gone after the first: sometimes the second comes in time.
    if any(o.startswith("--files-from") for o in options): options = [o for o in options if o != "--remove-source-files"]
    if {"-L", "-k", "--copy-unsafe-links"} & set(words): options = [o for o in options if o != "--remove-source-files"]
    # Now and then it takes a device for one that has changed, and leaves it.
    if "--copy-devices" in words: options = [o for o in options if o != "--remove-source-files"]
    # A similar file that's written in place can change while it's still read.
    if {"-y", "-yy"} & set(words): options = [o for o in options if "--inplace" not in o]
    # With some names of a file in --compare-dest and others not, stock rsync waits forever or leaves the file out.
    if any("--compare-dest" in o for o in options): options = [o for o in options if o != "-H"]
    # Whether a directory of a list counts as named or as being on the way isn't clear then.
    if any(o.startswith("--files-from") for o in options): options = [o.replace("-R --no-implied-dirs", "-R") for o in options]
    # The rules of a directory stay on for the next names of the list, in some orders.
    if any(o.startswith("--files-from") for o in options): options = [o for o in options if ".rules" not in o and not {"-F", "-FF"} & set(o.split())]
    # Reading a file to compare it changes its access time.
    if "-U" in words or "-UU" in words: options = [o for o in options if "-c" not in o.split() and "-uc" not in o.split()]
    # With -U and --link-dest, stock rsync changes the mode of the older copy.
    if any(w.startswith("--link-dest") for w in words): options = [o for o in options if o not in ("-U", "-UU")]
    # Which name of a new file is sent depends on what has arrived by then.
    if "-H" in words: options.append("--no-i-r")
    if "--append" in words or "--append-verify" in words: options = [o for o in options if "-dest=" not in o and o not in ("-y", "-yy", "-S")]
    return options


def run(client, server, direction, options, work, case_seed, ctx):
    settings = [o[1:] for o in options if o[0] == "@"]; options = [o for o in options if o[0] != "@"]
    in_place = any(w in ("--inplace", "--append", "--append-verify", "--write-devices") for o in options for w in o.split())
    # Stock rsync can't put backups outside then, unless it's told from the root.
    # In a stock daemon "../kept" is in the destination, as if ".." weren't there.
    if in_place or ctx.ports: options = [o.replace("../kept", "{W}/kept") for o in options]
    # Followed, a symlink to where it is grows without end.
    follows = any(w == "--copy-unsafe-links" or w[:1] == "-" and w[1:2] != "-" and set("LkK") & set(w) for o in options for w in o.split())
    build(work, case_seed, in_place, not follows, any("--no-R" in o for o in options)); r = random.Random(case_seed + 1)
    s, d = f"{work}/src" + r.choice(["/", "/", "/", ""]), f"{work}/" + r.choice(["dst/", "dst/", "dst/", "dst", "new", "new/"])
    # With -R it matters how the source is written.
    if direction != "pull" and any("-R" in o.split() for o in options): s = r.choice([s, "./src", "src/", "./src/", "././src", "src/./a", "./src/a/"])
    if r.random() < 0.15 and not any("--files-from" in o for o in options):
        # Not a tree: a directory without anything, one file, or nothing at all.
        os.makedirs(f"{work}/bare"); os.utime(f"{work}/bare", (T0, T0)); alone = [p for p in files_of(f"{work}/src") if os.path.isfile(p) and not os.path.islink(p)] or [f"{work}/bare"]
        s = r.choice([f"{work}/bare", f"{work}/bare/", r.choice(alone), f"{work}/src/none"])
    remote, place = [f"--rsync-path={server}", "-e", ctx.rsh] if direction != "local" and not ctx.ports else [], work
    if ctx.ports:
        module = r.choice(MODULES if os.geteuid() == 0 else MODULES[:1])
        if settings:
            # Both daemons read their files again for every client.
            jail, module = module == "jailed", f"case{case_seed}"; text = "\n".join(settings).replace("{P}", work[len(ctx.tmp):])
            write(f"{ctx.tmp}/modules/{module}.new", f"[{module}]\npath = {ctx.tmp}\nuse chroot = {'yes' if jail else 'no'}\n{text}\n"); os.rename(f"{ctx.tmp}/modules/{module}.new", f"{ctx.tmp}/modules/{module}.conf")
        there = f"rsync://127.0.0.1:{ctx.ports[server]}/{module}"
        inside = lambda p: there + p[len(ctx.tmp):]
        # What the options name is on the side that receives.
        if direction == "push": d = inside(d); place = work[len(ctx.tmp):]
        else: s = inside(s)
    elif direction == "push": d = "h:" + d
    elif direction == "pull": s = "h:" + s
    flat = [w.replace("NAMES", f"{work}/names").replace("{W}", place) for o in options for w in shlex.split(o)]
    try:
        # The second copy over the first is what counts then.
        for _ in range(2 if ctx.twice else 1): p = subprocess.run([client, "-i", *flat, *remote, s, d], stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=30, cwd=work)
    except subprocess.TimeoutExpired: return dict(status="HANG", files={}, source={}, out=[], err=b"")
    # What's refused before anything happens may have another status, but has to be refused.
    status = "refused" if p.returncode in ((1, 2, 4, 5, 10, 12) if ctx.ports else (1, 4)) else p.returncode
    dated = "-t" in flat or "-a" in flat
    result = dict(status=status, files=snapshot(work, dict(no_dir_times=True, no_link_times=not dated)), out=plain_lines(sorted(l for l in p.stdout.split(b"\n") if l and b" file list" not in l)), err=p.stderr)
    # The temporary directory and the list aren't part of what counts.
    if any("--ignore-existing" in o for o in options): result["ignored"] = True
    if any("-dest=" in o for o in options): result["copies"] = True
    result["said"] = " ".join(settings); result["served"] = bool(ctx.ports)
    if any(s.startswith(("exclude", "include", "filter")) for s in settings): result["hides"] = True
    # What the other names of a file are compared with, when only some are elsewhere, is a matter of taste too.
    if "-H" in flat and result.get("copies"): result["out"] = [l for l in result["out"] if not l.startswith(b"hf")]
    # So is which name starts from something similar.
    if "-H" in flat and {"-y", "-yy"} & set(flat): result["out"] = [l for l in result["out"] if l[:2] not in (b"hf", b">f", b"<f")]
    # Before protocol 29 the two sides list different things, and which of a group of links a dry run names is a matter of taste.
    if "--protocol=28" in flat or "-n" in flat and "-H" in flat: result["out"] = []
    # Files that go through a symlink that stays may find nothing behind it, and stock rsync lists them first.
    if any("--ignore-existing" in o for o in options): result["out"] = []
    # Stock daemons find "./" where others don't, and with chroot they give names a slash in front.
    if ctx.ports: result["out"] = [l.replace(b"skipping directory /", b"skipping directory ") for l in result["out"] if l != b"skipping directory ."]
    # Neither does what is asked of a daemon and how it's found.
    result["out"] = [l for l in result["out"] if not l.startswith((b"total size is", b"sending daemon args", b"opening tcp connection", b"protected args")) and b"arg does not exist" not in l]
    # A list with names inside each other counts what they share as often as it's sent, which depends on how the list is cut.
    if any("--files-from" in o for o in options): result["listed"] = True; result["out"] = [l for l in result["out"] if not l.startswith(b"Number of files:")]
    # Stock rsync tells of a backup of an unsafe symlink that it doesn't make, and makes the directory for it. It does that
    # for more that has no backup, when it writes in place.
    if any("--safe-links" in o for o in options): result["out"] = [l for l in result["out"] if not l.startswith(b"backed up")]
    result["files"] = {k: v for k, v in result["files"].items() if not (k == b"kept" or k.startswith(b"kept/")) or not v[0].startswith("0o4") or any(n.startswith(k + b"/") and not w[0].startswith("0o4") for n, w in result["files"].items())}
    # Stock rsync makes a directory for backups inside the destination when that has its time already, and lists it for that
    # the next time.
    if any("--backup-dir=." in w for w in flat): result["out"] = [l for l in result["out"] if l != b".d..t...... ./"]
    # With an old protocol and a name that sorts before ".", it doesn't apply --chmod to a new destination.
    if "--protocol=28" in flat and any(w.startswith("--chmod") for w in flat): result["files"] = {k: v for k, v in result["files"].items() if k != b"new"}
    # In a dry run under "fake super" it lists directories as new that --compare-dest has, and that a real run doesn't list.
    if "-n" in flat and any(w.startswith("fake super") for w in settings) and any("-dest=" in w for w in flat): result["out"] = [l for l in result["out"] if not l.startswith(b"cd+++++++++")]
    # With -K stock rsync gives a directory's time to the symlink that's in its place, and ours to the directory behind it.
    if "-K" in flat: result["files"] = {k: v[:3] + v[3 + (isinstance(v[3], int) or v[3] == "now"):] if v[0].startswith(("0o4", "0o12")) and len(v) > 3 else v for k, v in result["files"].items()}
    # A dry run only tells of backups that it doesn't make.
    if "-n" in flat: result["out"] = [l for l in result["out"] if not l.startswith(b"backed up")]
    # With -R the directories around the trees count as well, and other cases change them meanwhile.
    result["out"] = [l for l in result["out"] if not (l[1:2] == b"d" and l.endswith(b"/") and l[12:].strip(b"/") and b"/" + l[12:].strip(b"/") + b"/" in os.fsencode(work) + b"/")]
    # Which side looks at a rule, and how often, says nothing about the copy.
    result["out"] = [l for l in result["out"] if not l.startswith((b"[sender]", b"[generator]"))]
    # Whether an access time differs depends on who looked last.
    result["out"] = [l[:8] + b"." + l[9:] if l[8:9] == b"u" and l[11:12] == b" " else l for l in result["out"]]
    if b"Too many levels of symbolic links" in p.stderr: result["loops"] = True
    result["files"] = {k: v for k, v in result["files"].items() if k not in (b".", b"names", b"tmp")}
    return result


def differences(want, got):
    out = []
    # How deep a loop of symlinks goes depends on how the names are looked up.
    if want.get("loops"): return out
    # Without chroot, a daemon of ours says that a symlink leads out of the module. Stock's says nothing if there's nothing there.
    if got.get("loops") and "use chroot" not in want["said"] and want["served"]: return out
    # What stock rsync finds behind symlinks that aren't followed under "fake super" has endless names.
    if b"File name too long" in want["err"] and "fake super" in want["said"]: return out
    # It fails to open files of others with --open-noatime, and to write down what a real symlink or pipe should be with --fake-super.
    if b"Operation not permitted" in want["err"]: return out
    # Stock rsync itself waits forever for some of these, or loses count of its own list, or confuses the copy that it starts
    # of itself. And a bad rule file ends a copy wherever it happens to be.
    # Without chroot, a stock daemon with "fake super" finds nothing behind a symlink.
    if b"file has vanished" in want["err"] and "fake super" in want["said"]: return out
    if want["status"] == "HANG" or any(t in want["err"] for t in (b"File-list index", b"at pipe.c", b"unexpected tag", b"Unknown filter rule", b"rule has trailing characters", b"over-long filter", b"rejecting excluded file-list name")): return out
    # In a dry run it can't look at the attributes of what isn't there.
    if b"gen_entry_copy_xattrs" in want["err"] and got["status"] == 0: return out
    # It refuses some options with old protocols that brsync has no trouble with.
    if b"requires protocol" in want["err"] and got["status"] == 0: return out
    if want["status"] != got["status"]: out.append(f"status {got['status']}, not {want['status']}: {got['err'][-300:].decode(errors='replace')!r}, stock said {want['err'][-300:].decode(errors='replace')!r}")
    # After an error at the source, stock rsync still deletes in the directories that it was through with. Ours stops when
    # it hears of the error, so it may leave more than that, but never less.
    stopped = b"IO error encountered -- skipping file deletion"
    if stopped in got["out"]:
        got["files"] = {k: v for k, v in got["files"].items() if k in want["files"]}
        want["out"], got["out"] = ([l for l in r["out"] if l != stopped and not l.startswith(b"*deleting")] for r in (want, got))
    # A copy from --copy-dest that replaces a symlink gets the symlink's mode: everything for everybody.
    if want.get("copies"): want["files"] = {k: got["files"].get(k) if v[0] == "0o100777" else v for k, v in want["files"].items()}
    # With a list of names, ours may take more `..` away from where a symlink leads.
    if want["served"] and want.get("listed"):
        for k, theirs in want["files"].items():
            ours = got["files"].get(k)
            if ours and ours[0] == theirs[0] == "0o120777" and re.fullmatch(rb"(\.\./)+" + re.escape(ours[-1]), theirs[-1]): want["files"][k] = ours
    # Told to keep something, a stock daemon still puts a private directory in the place of what was there.
    if want.get("hides"): want["files"] = {k: got["files"].get(k) if v and v[0] in ("0o40700", "0o42700") else v for k, v in want["files"].items()}
    for k in sorted(set(want["files"]) | set(got["files"])):
        if want["files"].get(k) != got["files"].get(k): out.append(f"{k!r}: want {want['files'].get(k)}, got {got['files'].get(k)}")
    # Stock rsync gives the file that stays the time of the directory it couldn't make, and says that it made it.
    if "ignored" in want: out = [l for l in out if str(T0 + 77) not in l]; want["out"] = [l for l in want["out"] if not l.startswith((b"cd+++++++++", b"skipping non-regular"))]; got["out"] = [l for l in got["out"] if not l.startswith((b"cd+++++++++", b"skipping non-regular"))]
    if want["status"] != "refused":
        out += [f"missing {l!r}" for l in want["out"] if l not in got["out"]] + [f"extra {l!r}" for l in got["out"] if l not in want["out"]]
    return out


def attempt(case, ctx):
    work = tempfile.mkdtemp(dir=ctx.tmp); case_seed = ctx.seed * 1_000_003 + case; r = random.Random(case_seed + 2)
    options = pick(r, os.geteuid() == 0)
    direction = r.choice(["push", "pull"] if ctx.ports else ["push", "pull", "local"]); far = r.choice(["client", "server", "both"])
    if ctx.ports:
        # That's for the administrator of a daemon to say, and stock's doesn't listen.
        options = [o for o in options if o != "-M--fake-super"]
        # A stock daemon without chroot loses the files that a list names.
        if direction == "pull": options = [o for o in options if "--files-from" not in o]
        options += ["@" + r.choice(group) for group in r.sample(SETTINGS, r.choice([0, 0, 1, 1, 2, 3]))]
        # Where a module excludes something, old protocols and files with several names go their own way in stock rsync.
        if any(o.startswith(("@exclude", "@include", "@filter")) for o in options): options = [o for o in options if o not in ("-H", "--protocol=28")]
    client, server = (ctx.brsync if far != "server" or direction == "local" else ctx.rsync), (ctx.brsync if far != "client" else ctx.rsync)
    def compare(options):
        want = run(ctx.rsync, ctx.rsync, direction, options, f"{work}/w", case_seed, ctx); return want, differences(want, run(client, server, direction, options, f"{work}/w", case_seed, ctx))
    try:
        want, found = compare(options)
        # Stock rsync doesn't always do the same with itself.
        if not found or differences(want, run(ctx.rsync, ctx.rsync, direction, options, f"{work}/w", case_seed, ctx)) or not (found := compare(options)[1]): return None
        shrinking = True
        while shrinking:
            shrinking = False
            for i in range(len(options)):
                # These are there to make stock rsync do the same each time.
                if options[i] in ("-p", "--no-i-r"): continue
                fewer = options[:i] + options[i + 1:]; left = compare(fewer)[1]
                if left: options, found, shrinking = fewer, left, True; break
        who = {"client": "ours->stock", "server": "stock->ours", "both": "ours->ours"}[far] if direction != "local" else "local"
        return f"FAIL case {case} {direction} {who}: {shlex.join(options)}\n" + "\n".join("    " + l[:260] for l in found[:8])
    finally:
        subprocess.run(["chmod", "-R", "u+rwx", work], stderr=subprocess.DEVNULL); shutil.rmtree(work, ignore_errors=True)


def start_daemon(program, ctx):
    with socket.create_server(("127.0.0.1", 0)) as s: port = s.getsockname()[1]
    conf = f"{ctx.tmp}/conf.{port}"
    with open(conf, "w") as f:
        f.write(f"port = {port}\naddress = 127.0.0.1\nmunge symlinks = no\nread only = no\n" + ("uid = 0\ngid = 0\n" if os.geteuid() == 0 else ""))
        os.makedirs(f"{ctx.tmp}/modules", exist_ok=True); f.write(f"&include {ctx.tmp}/modules\n")
        for m in MODULES: f.write(f"[{m}]\npath = {ctx.tmp}\nuse chroot = {'yes' if m == 'jailed' else 'no'}\n")
    p = subprocess.Popen([program, "--daemon", "--no-detach", f"--config={conf}"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        try: socket.create_connection(("127.0.0.1", port), 1).close(); break
        except OSError: time.sleep(0.03)
    return p, port


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("brsync"); ap.add_argument("--rsync", default=shutil.which("rsync")); ap.add_argument("--cases", type=int, default=500)
    ap.add_argument("--seed", type=int, default=1); ap.add_argument("--only", type=int); ap.add_argument("-j", type=int, default=os.cpu_count()); ap.add_argument("--daemon", action="store_true"); ap.add_argument("--twice", action="store_true"); ctx = ap.parse_args()
    ctx.brsync = os.path.abspath(ctx.brsync); ctx.rsync = os.path.abspath(ctx.rsync); ctx.tmp = os.path.realpath(tempfile.mkdtemp(prefix="brsync-combinations-")); ctx.rsh = f"{ctx.tmp}/rsh"
    with open(ctx.rsh, "w") as f: f.write('#!/bin/sh\nshift\nexec sh -c "$*"\n')
    os.chmod(ctx.rsh, 0o755); os.umask(0o022); failed = 0
    started = [(program, *start_daemon(program, ctx)) for program in ((ctx.rsync, ctx.brsync) if ctx.daemon else ())]; ctx.ports = {program: port for program, _, port in started}
    cases = [ctx.only] if ctx.only is not None else range(ctx.cases)
    with concurrent.futures.ThreadPoolExecutor(ctx.j) as pool:
        for report in pool.map(lambda c: attempt(c, ctx), cases):
            if report: failed += 1; print(report, flush=True)
    for _, p, _ in started: p.terminate(); p.wait()
    shutil.rmtree(ctx.tmp, ignore_errors=True); print(f"{len(cases) - failed} passed, {failed} failed, seed {ctx.seed}"); sys.exit(failed > 0)


if __name__ == "__main__": main()
