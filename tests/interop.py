#!/usr/bin/env python3
"""Checks brsync against a stock rsync.

Every scenario runs first with the stock rsync at both ends. Then brsync takes one end, or both,
and has to leave the same files, exit with the same status and list the same changes.

    tests/interop.py build/brsync [--rsync PATH] [-k TEXT] [--protocols 27,31]
"""
import argparse, functools, glob, hashlib, itertools, os, platform, random, re, shutil, signal, socket, stat, struct, subprocess, sys, tempfile, threading, time

T0 = 1_600_000_000
OLD_MAC = platform.mac_ver()[0].startswith("15.")
SCENARIOS = []


def scenario(args, protocols=False, itemize=True, **kw):
    def add(fn):
        SCENARIOS.append(dict(name=fn.__name__, setup=fn, args=args.split() if isinstance(args, str) else args,
                              protocols=protocols, itemize=itemize, **kw))
        return fn
    return add


def write(path, data=b"", mtime=T0, mode=0o644):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    os.chmod(path, mode)
    os.utime(path, (mtime, mtime))


@functools.lru_cache(32)
def noise(n, seed=1):
    return random.Random(seed).randbytes(n)


@functools.lru_cache(32)
def text(n, seed=1):
    r = random.Random(seed)
    words = [bytes(r.choices(b"abcdefghijklmnop", k=r.randint(2, 9))) for _ in range(500)]
    out = bytearray()
    while len(out) < n:
        out += r.choice(words) + b" "
    return bytes(out[:n])


def settle(root):
    """Gives symlinks and directories a fixed time, deepest first."""
    for d, dirs, files in os.walk(root, topdown=False):
        for n in dirs + files:
            if os.path.islink(f"{d}/{n}"): os.utime(f"{d}/{n}", (T0 + 33, T0 + 33), follow_symlinks=False)
        os.utime(d, (T0 + 77, T0 + 77))


def basic(s):
    write(f"{s}/a.txt", "hello\n")
    write(f"{s}/empty")
    write(f"{s}/script", "#!/bin/sh\n", mode=0o755)
    write(f"{s}/sub/b", "bee\n", T0 + 5, 0o600)
    write(f"{s}/sub/deep/c", "sea\n", T0 + 9)
    write(f"{s}/sub.x/dot", "dot\n")
    write(f"{s}/sub-dash/d", "dash\n")
    os.makedirs(f"{s}/void")
    os.symlink("a.txt", f"{s}/link")
    os.symlink("nowhere/at/all", f"{s}/dangling")
    write(f"{s}/big", text(300_000))


# ---- scenarios: each fills src and dst

@scenario("-a", protocols=True)
def archive_into_nothing(s, d): basic(s)

@scenario("-a", protocols=True)
def archive_again(s, d):
    basic(s); shutil.rmtree(d); shutil.copytree(s, d, symlinks=True); settle(d)

@scenario("-a --no-whole-file", protocols=True)
def delta(s, d):
    old = text(700_000, 2)
    write(f"{s}/f", old[:1000] + b"inserted" + old[1000:400_000] + old[410_000:] + b"tail", T0 + 1)
    write(f"{d}/f", old)
    write(f"{s}/same-size", noise(50_000, 3), T0 + 1); write(f"{d}/same-size", noise(50_000, 4))
    write(f"{s}/shrunk", old[:5000], T0 + 1); write(f"{d}/shrunk", old[:90_000])
    write(f"{s}/grown", old[:90_000], T0 + 1); write(f"{d}/grown", old[:5000])
    write(f"{s}/emptied", b"", T0 + 1); write(f"{d}/emptied", b"full")
    write(f"{s}/filled", b"full", T0 + 1); write(f"{d}/filled", b"")

@scenario("-az --no-whole-file", protocols=True)
def compressed_delta(s, d):
    delta(s, d)
    write(f"{s}/zeros", bytes(2_000_000)); write(f"{s}/noise", noise(400_000, 9))
    base = text(3_000_000, 5)
    write(f"{s}/runs", b"".join(base[i:i + 100_000] + noise(50, i) for i in range(0, 3_000_000, 100_000)), T0 + 3)
    write(f"{d}/runs", base)

@scenario("-az", protocols=True)
def compressed_new(s, d):
    basic(s); write(f"{s}/t", text(2_500_000, 6)); write(f"{s}/n", noise(300_000, 6))

@scenario("-a --delete", protocols=True)
def delete(s, d):
    basic(s); basic(d)
    write(f"{d}/extra"); write(f"{d}/sub/extra"); write(f"{d}/gone/x/y"); os.symlink("x", f"{d}/void/l")

@scenario("-a --delete-before")
def delete_before(s, d): delete(s, d)

@scenario("-a --delete-after")
def delete_after(s, d): delete(s, d)

@scenario("-a --delete --exclude=*.keep --exclude=/top/", protocols=True)
def delete_spares_excluded(s, d):
    basic(s); basic(d)
    write(f"{d}/x.keep"); write(f"{d}/old/y.keep"); write(f"{d}/old/z"); write(f"{d}/top/t"); write(f"{d}/sub/top/t")

@scenario("-a --delete-excluded --exclude=*.keep")
def delete_excluded(s, d):
    delete_spares_excluded(s, d); write(f"{s}/new.keep")

@scenario(["-a", "--delete", "--filter=P saved", "--filter=H hidden"])
def protect_and_hide(s, d):
    write(f"{s}/f"); write(f"{s}/hidden"); write(f"{d}/saved"); write(f"{d}/hidden"); write(f"{d}/other")

@scenario("-a --delete --max-delete=2", itemize=False, only_status_and_count=True)
def max_delete(s, d):
    write(f"{s}/f")
    for i in range(5): write(f"{d}/x{i}")

@scenario(["-a", "--include=*/", "--include=*.c", "--exclude=*"], protocols=True)
def only_some(s, d):
    for n in ("a.c", "a.h", "d/b.c", "d/b.h", "d/e/c.c"): write(f"{s}/{n}", n)

@scenario(["-a", "--exclude=/a", "--exclude=b/c", "--exclude=**/x/**", "--exclude=[0-9]*.t?t", "--exclude=q/***"])
def patterns(s, d):
    for n in ("a", "d/a", "b/c", "e/b/c", "e/x/y/z", "x/y", "1.txt", "n1.txt", "2.tet", "q/r/s", "w/q/t"): write(f"{s}/{n}", n)

@scenario("-ac --no-whole-file", protocols=True)
def checksum(s, d):
    write(f"{s}/quiet", b"aaaa"); write(f"{d}/quiet", b"aaab")
    write(f"{s}/touched", b"same", T0 + 50); write(f"{d}/touched", b"same")
    write(f"{s}/new", noise(70_000)); os.symlink("x", f"{s}/l"); os.makedirs(f"{s}/dir")

@scenario("-au")
def update(s, d):
    for n, ds, dd in (("older", 0, 10), ("newer", 10, 0), ("same", 0, 0)):
        write(f"{s}/{n}", "source", T0 + ds); write(f"{d}/{n}", "target", T0 + dd)

@scenario("-a --existing")
def existing(s, d): basic(s); write(f"{d}/a.txt", "old", T0 - 1); os.makedirs(f"{d}/sub")

@scenario("-a --ignore-existing")
def ignore_existing(s, d): basic(s); write(f"{d}/a.txt", "old", T0 - 1); write(f"{d}/sub/b", "old", T0 - 1)

@scenario("-a --size-only")
def size_only(s, d): write(f"{s}/f", "aaa", T0 + 9); write(f"{d}/f", "bbb"); write(f"{s}/g", "aaaa"); write(f"{d}/g", "b")

@scenario("-aI")
def ignore_times(s, d): write(f"{s}/f", "aaa"); write(f"{d}/f", "bbb")

@scenario("-rl", check_times=False)
def without_times_or_modes(s, d): basic(s); write(f"{d}/a.txt", "old", T0 - 1, 0o640); write(f"{d}/script", "old", T0 - 1, 0o600)

@scenario("-rlt")
def without_modes(s, d): without_times_or_modes(s, d)

@scenario("-an", protocols=True)
def dry_run(s, d): basic(s); write(f"{d}/a.txt", "old", T0 - 1)

@scenario("-an --delete")
def dry_run_delete(s, d): delete(s, d)

# With incremental recursion, stock rsync picks the name that gets the contents before it knows them
# all, so the lists can't be compared. The links can.
@scenario("-aH", protocols=True, itemize=False)
def hard_links(s, d):
    write(f"{s}/one", "1"); os.link(f"{s}/one", f"{s}/two"); os.makedirs(f"{s}/d"); os.link(f"{s}/one", f"{s}/d/three")
    write(f"{s}/z1", text(90_000)); os.link(f"{s}/z1", f"{s}/z2"); write(f"{s}/alone")
    write(f"{d}/two", "old"); write(f"{d}/z1", text(90_000)); write(f"{d}/z2", "other")

@scenario("-aH --no-inc-recursive", protocols=(29, 30, 31))
def hard_links_listed(s, d): hard_links(s, d)

@scenario("-aH --no-inc-recursive")
def hard_links_here(s, d):
    # Groups where none, one or several of the names are at the destination, old or up to date.
    for n, (old, same) in enumerate((("", ""), ("b", ""), ("c", ""), ("bc", ""), ("", "b"), ("", "c"), ("b", "c"), ("c", "b"), ("a", "c"))):
        write(f"{s}/{n}a", f"new{n}")
        for x in "bc": os.link(f"{s}/{n}a", f"{s}/{n}{x}")
        for x in old: write(f"{d}/{n}{x}", "old", T0 - 5)
        for x in same: write(f"{d}/{n}{x}", f"new{n}")

@scenario("-aH --no-inc-recursive --ignore-existing")
def hard_links_ignoring(s, d): hard_links_here(s, d)

@scenario("-aH --no-inc-recursive --existing")
def hard_links_existing(s, d): hard_links_here(s, d)

@scenario("-aHii --no-inc-recursive")
def hard_links_again(s, d): hard_links_here(s, d); write(f"{s}/x"); os.link(f"{s}/x", f"{s}/y"); write(f"{d}/x"); os.link(f"{d}/x", f"{d}/y")

@scenario("-anH --no-inc-recursive")
def hard_links_dry(s, d): hard_links_here(s, d)

def linked_nodes(s, d):
    os.makedirs(f"{s}/d"); os.mkfifo(f"{s}/pipe"); os.symlink("pipe", f"{s}/link"); os.utime(f"{s}/pipe", (T0, T0))
    for n in ("pipe", "link"): os.link(f"{s}/{n}", f"{s}/{n}2", follow_symlinks=False); os.link(f"{s}/{n}", f"{s}/d/{n}3", follow_symlinks=False)

@scenario("-aH", protocols=(29, 31), itemize=False, linux=True)
def hard_links_of_nodes(s, d): linked_nodes(s, d)

@scenario("-aH --no-inc-recursive", linux=True)
def hard_links_of_nodes_listed(s, d): linked_nodes(s, d)

@scenario("-aH", linux=True)
def hard_links_of_nodes_again(s, d): linked_nodes(s, d); subprocess.run(["cp", "-a", f"{s}/.", d], check=True)

# Nothing is sent here, so nothing wakes up whoever waits for it.
@scenario("-aH", itemize=False)
def hard_links_without_data(s, d):
    write(f"{s}/a", "same"); os.link(f"{s}/a", f"{s}/b"); os.makedirs(f"{s}/d"); os.link(f"{s}/a", f"{s}/d/c"); write(f"{d}/d/c", "same")

@scenario("-aH --link-dest=../prev", itemize=False)
def hard_links_elsewhere(s, d):
    p = os.path.dirname(d) + "/prev"; hard_links_without_data(s, d); shutil.rmtree(f"{d}/d"); write(f"{p}/d/c", "same"); write(f"{p}/a", "same"); settle(p)

@scenario("-a")
def types_change(s, d):
    write(f"{s}/f2d/x", "x"); write(f"{d}/f2d", "file")
    write(f"{s}/d2f", "file"); os.makedirs(f"{d}/d2f")
    os.symlink("t", f"{s}/f2l"); write(f"{d}/f2l", "file")
    write(f"{s}/l2f", "file"); os.symlink("t", f"{d}/l2f")
    write(f"{s}/l2d/in", "in"); os.makedirs(f"{d}/elsewhere"); os.symlink("elsewhere", f"{d}/l2d")
    os.symlink("new", f"{s}/l2l"); os.symlink("old", f"{d}/l2l")

@scenario("-a --delete")
def full_directory_becomes_file(s, d): write(f"{s}/x", "file"); write(f"{d}/x/y/z", "deep")

@scenario("-a")
def full_directory_blocks_file(s, d): write(f"{s}/x", "file"); write(f"{d}/x/y/z", "deep")

@scenario("-ab")
def backup(s, d): basic(s); write(f"{d}/a.txt", "old", T0 - 1); write(f"{d}/sub/b", "old", T0 - 1)

@scenario("-ab --suffix=.bak --delete")
def backup_suffix(s, d): backup(s, d); write(f"{d}/extra", "x")

@scenario("-a --backup-dir=kept", itemize=False)
def backup_dir(s, d): backup(s, d)

@scenario("-a --inplace --no-whole-file", protocols=True)
def inplace(s, d): delta(s, d)

@scenario("-rlt --inplace")
def inplace_without_modes(s, d): without_times_or_modes(s, d)

@scenario("-aR --no-implied-dirs", check_times=False)
def relative_without_implied(s, d): basic(s); os.chmod(f"{s}/sub", 0o700)
relative_without_implied.sources = lambda s: [f"{s}/./sub/deep/c"]

@scenario("-a")
def new_destination(s, d): basic(s)
new_destination.target = lambda d: f"{d}/new/"

def snapshots(s, d):
    """prev/ is an earlier copy: some files unchanged, some not."""
    p = os.path.dirname(d) + "/prev"; basic(s); shutil.copytree(s, p, symlinks=True)
    write(f"{s}/a.txt", "changed\n", T0 + 50); write(f"{s}/sub/new", "new"); write(f"{p}/script", "#!/bin/sh\n", mode=0o700)
    write(f"{p}/big", text(300_000)[:-9] + b"different", T0 - 50); os.utime(f"{p}/sub/b", (T0 + 99, T0 + 99))
    settle(p)

# What stock lists for directories depends on whether prev/ has them too, which brsync doesn't look at.
@scenario("-a --link-dest=../prev", protocols=True, itemize=False)
def link_dest(s, d): snapshots(s, d)

@scenario("-aH --no-whole-file --link-dest=../nope --link-dest=../prev", itemize=False)
def link_dest_twice(s, d): snapshots(s, d); os.link(f"{s}/big", f"{s}/big2")

@scenario("-ac --copy-dest=../prev --no-whole-file", protocols=True, itemize=False)
def copy_dest(s, d): snapshots(s, d)

@scenario("-a --compare-dest=../prev", protocols=True, itemize=False)
def compare_dest(s, d): snapshots(s, d)

@scenario("-a --link-dest=../prev --delete", itemize=False)
def link_dest_over_files(s, d): snapshots(s, d); write(f"{d}/a.txt", "old"); write(f"{d}/extra"); write(f"{d}/sub/b", "bee\n", T0 + 5, 0o600)

def outdated(s, d): snapshots(s, d); write(f"{d}/script", "old", T0 - 9); write(f"{d}/sub/b", "old", T0 - 9); write(f"{d}/sub/deep/c", "old", T0 - 9); write(f"{d}/big", "old", T0 - 9)

@scenario("-a --link-dest=../prev", itemize=False)
def link_dest_replaces(s, d): outdated(s, d)

@scenario("-a --compare-dest=../prev", itemize=False)
def compare_dest_removes(s, d): outdated(s, d)

@scenario("-a --copy-dest=../prev", itemize=False)
def copy_dest_replaces(s, d): outdated(s, d)

NAMES = "a.txt\n# comment\n; another\n\nsub/deep/c\n/sub.x\nsub-dash/\n../../climb\nabsent\n"

@scenario("-a --files-from=NAMES", files_from=NAMES, protocols=True)
def files_from(s, d): basic(s)

@scenario("-ar --files-from=NAMES", files_from="sub\nvoid\n")
def files_from_recursive(s, d): basic(s)

@scenario("-a --no-R -0 --files-from=NAMES", files_from="sub/b\0#odd\0sub/deep/c\0")
def files_from_flat(s, d): basic(s); write(f"{s}/#odd", "odd")

@scenario("-a --files-from=NAMES --delete-excluded --exclude=b", files_from="sub/\n", itemize=False)
def files_from_excluded(s, d): basic(s); write(f"{d}/sub/b"); write(f"{d}/kept")

# What a run says about a file it started from somewhere else isn't compared: only what it leaves.
@scenario("-a --no-whole-file --partial-dir=.part", protocols=True, itemize=False)
def partial_dir(s, d):
    delta(s, d); write(f"{s}/d/new", text(200_000, 8)); write(f"{d}/d/.part/new", text(200_000, 8)[:90_000]); write(f"{d}/.part/f", text(700_000, 2)[:9000])

@scenario("-a --delete --partial-dir=.part", itemize=False)
def partial_dir_survives_delete(s, d): basic(s); write(f"{d}/.part/other", "waiting"); write(f"{d}/gone")

# Stock 3.5.0 fails when the directory is given with "..".
@scenario("-a --no-whole-file --temp-dir=tmp", itemize=False)
def temp_dir(s, d): delta(s, d); os.makedirs(f"{d}/tmp")

@scenario("-ab --temp-dir=/dev/shm", itemize=False, linux=True)
def temp_dir_elsewhere(s, d): delta(s, d); write(f"{s}/mode", "x", mode=0o751)

@scenario("-aH --delay-updates --no-whole-file", protocols=True)
def delay_updates(s, d): delta(s, d); write(f"{s}/d/x", "x"); os.link(f"{s}/d/x", f"{s}/d/y")

@scenario("-ab --delay-updates --delete-after", itemize=False)
def delay_updates_with_backup(s, d): basic(s); write(f"{d}/a.txt", "old", T0 - 9); write(f"{d}/extra")

def grown(s, d):
    whole = text(400_000, 12)
    for n, had in (("half", whole[:200_000]), ("damaged", b"!" + whole[1:150_000]), ("same", whole), ("longer", whole + b"x"), ("empty", b""), ("tiny", whole[:10])):
        write(f"{s}/{n}", whole, T0 + 5); write(f"{d}/{n}", had)
    write(f"{s}/new", whole)

@scenario("-a --append", protocols=True)
def append(s, d): grown(s, d)

@scenario("-a --append-verify", protocols=True)
def append_verify(s, d): grown(s, d)

@scenario("-az --append-verify", itemize=False)
def append_verify_compressed(s, d): grown(s, d)

# Stock refuses it before protocol 29, although only the receiver is concerned.
@scenario("-a --fuzzy --no-whole-file", protocols=(29, 30, 31), itemize=False)
def fuzzy(s, d):
    write(f"{s}/report-2.txt", text(300_000, 20) + b"more", T0 + 1); write(f"{d}/report-1.txt", text(300_000, 20))
    write(f"{s}/sub/renamed", text(50_000, 21)); write(f"{d}/sub/original", text(50_000, 21)); write(f"{s}/lonely", "x")

@scenario("-a --preallocate", itemize=False, linux=True)
def preallocate(s, d): basic(s); write(f"{d}/a.txt", "a longer old version", T0 - 1)

def tagged(s, d):
    big, other = b"v" * 3000, noise(300, 31)
    write(f"{s}/none"); write(f"{s}/small"); write(f"{s}/twin"); write(f"{s}/long"); write(f"{s}/many"); write(f"{s}/sub/f"); write(f"{s}/locked", mode=0o444)
    for n in ("small", "twin"): os.setxattr(f"{s}/{n}", "user.a", b"1")
    os.setxattr(f"{s}/long", "user.big", big); os.setxattr(f"{s}/locked", "user.a", b"1", follow_symlinks=False) if os.geteuid() == 0 else None
    for i in range(30): os.setxattr(f"{s}/many", f"user.n{i}", (b"%d" % i) * (i + 1))
    os.setxattr(f"{s}/many", "user.empty", b""); os.setxattr(f"{s}/sub", "user.dir", other); os.setxattr(f"{s}/sub/f", "user.big", big); os.symlink("none", f"{s}/link")

@scenario("-aX", protocols=(30, 31), linux=True, xattrs=True)
def xattrs(s, d): tagged(s, d)

@scenario("-aX --no-whole-file", protocols=(30, 31), linux=True, xattrs=True)
def xattrs_change(s, d):
    tagged(s, d); shutil.copytree(s, d, symlinks=True, dirs_exist_ok=True); settle(d)
    os.setxattr(f"{d}/small", "user.a", b"2"); os.setxattr(f"{d}/none", "user.extra", b"x"); os.setxattr(f"{d}/long", "user.big", b"w" * 3000)
    os.removexattr(f"{d}/many", "user.n7"); os.setxattr(f"{d}/sub", "user.dir", b"short"); write(f"{s}/twin", "new contents", T0 + 4); os.setxattr(f"{s}/twin", "user.a", b"3" * 100)

@scenario("-aXH", protocols=(30, 31), linux=True, xattrs=True, itemize=False)
def xattrs_and_links(s, d): tagged(s, d); os.link(f"{s}/long", f"{s}/long2"); os.link(f"{s}/none", f"{s}/z")

def nodes(d, devices=True):
    os.makedirs(d, exist_ok=True); os.mkfifo(f"{d}/pipe"); os.symlink("pipe", f"{d}/link"); write(f"{d}/file", "f")
    with socket.socket(socket.AF_UNIX) as s:
        here = os.getcwd(); os.chdir(d); s.bind("socket"); os.chdir(here)
    if os.geteuid() == 0 and devices: os.mknod(f"{d}/null", 0o20644, os.makedev(1, 3))
    for n in ("pipe", "socket", "null"): os.path.exists(f"{d}/{n}") and os.utime(f"{d}/{n}", (T0, T0))
    return [n for n in ("pipe", "link", "socket", "null", "file") if os.path.lexists(f"{d}/{n}")]

def trust(path, **values):
    for k, v in values.items(): os.setxattr(path, f"trusted.{k}", v, follow_symlinks=False)

def tagged_nodes(s, d):
    for n in nodes(s): trust(f"{s}/{n}", one=b"1", long=n.encode() * 100)

@scenario("-aX", protocols=(30, 31), xattrs=True, trusted=True)
def xattrs_of_nodes(s, d): tagged_nodes(s, d)

@scenario("-aX", xattrs=True, trusted=True)
def xattrs_of_nodes_change(s, d):
    tagged_nodes(s, d)
    for n in nodes(d): trust(f"{d}/{n}", one=b"other", extra=b"x")
    os.unlink(f"{d}/link"); os.symlink("elsewhere", f"{d}/link")

@scenario("-aXH", xattrs=True, trusted=True)
def xattrs_of_linked_nodes(s, d):
    tagged_nodes(s, d)
    for n in ("pipe", "link"): os.link(f"{s}/{n}", f"{s}/{n}2", follow_symlinks=False)

@scenario("-aXx --delete", xattrs=True, trusted=True)
def xattrs_of_nodes_again(s, d): tagged_nodes(s, d); subprocess.run(["cp", "-a", f"{s}/.", d], check=True)

@scenario("-aX -n", linux=True, xattrs=True)
def xattrs_dry_run(s, d): tagged(s, d)

@scenario("-aX --copy-dest=../prev", linux=True, xattrs=True)
def xattrs_copy_dest(s, d): xattrs_link_dest(s, d); os.mkfifo(f"{s}/p"); os.mkfifo(f"{os.path.dirname(d)}/prev/p"); [os.utime(p, (T0, T0)) for p in (f"{s}/p", f"{os.path.dirname(d)}/prev/p")]

@scenario("-aX --compare-dest=../prev", linux=True, xattrs=True)
def xattrs_compare_dest(s, d): xattrs_link_dest(s, d)

@scenario("-aX --link-dest=../prev", linux=True, xattrs=True)
def xattrs_link_dest(s, d):
    p = os.path.dirname(d) + "/prev"; tagged(s, d); shutil.copytree(s, p, symlinks=True); settle(p); os.setxattr(f"{p}/small", "user.a", b"other")

def acl(path, *entries, default=False):
    """Sets an ACL without setfacl: entries are (tag, permissions, id)."""
    raw = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", t, p, i) for t, p, i in entries)
    os.setxattr(path, "system.posix_acl_default" if default else "system.posix_acl_access", raw)

U, USER, G, GROUP, MASK, O, NOID = 1, 2, 4, 8, 16, 32, 0xffffffff

@scenario("-rA --no-p", linux=True, xattrs=True, itemize=False)
def acls_without_modes(s, d):
    for n in ("new", "old", "same"):
        write(f"{s}/{n}/f", "f", mode=0o664); write(f"{s}/{n}/plain", "f", mode=0o664); os.chmod(f"{s}/{n}", 0o775)
        acl(f"{s}/{n}/f", (U, 6, NOID), (USER, 7, 5), (G, 6, NOID), (MASK, 7, NOID), (O, 4, NOID)); acl(f"{s}/{n}", (U, 7, NOID), (USER, 7, 5), (G, 5, NOID), (MASK, 7, NOID), (O, 5, NOID))
        if n != "new": write(f"{d}/{n}/f", "f" if n == "same" else "older", mode=0o600); write(f"{d}/{n}/plain", "older", mode=0o600)

def listed_nodes(d, user=77):
    for n in nodes(d):
        if n != "link": acl(f"{d}/{n}", (U, 6, NOID), (USER, 7, user), (G, 4, NOID), (MASK, 7, NOID), (O, 0, NOID))

@scenario("-aA", protocols=(30, 31), linux=True, xattrs=True)
def acls_of_nodes(s, d): listed_nodes(s)

@scenario("-aA", linux=True, xattrs=True)
def acls_of_nodes_change(s, d): listed_nodes(s); listed_nodes(d, 88)

@scenario("-aA", linux=True, xattrs=True)
def acls_of_nodes_gone(s, d): nodes(s); listed_nodes(d)

def guarded(s, d):
    for n in ("a", "same", "plain", "group", "tight"): write(f"{s}/{n}", n)
    for n in ("a", "same"): acl(f"{s}/{n}", (U, 6, NOID), (USER, 6, 1234), (G, 4, NOID), (MASK, 6, NOID), (O, 4, NOID)); os.utime(f"{s}/{n}", (T0, T0))
    acl(f"{s}/group", (U, 7, NOID), (USER, 1, 1), (USER, 5, 777), (G, 5, NOID), (GROUP, 4, 1), (GROUP, 6, 2345), (MASK, 5, NOID), (O, 0, NOID))
    acl(f"{s}/tight", (U, 6, NOID), (USER, 7, 1234), (G, 7, NOID), (MASK, 0, NOID), (O, 0, NOID))
    os.makedirs(f"{s}/dir/inner"); acl(f"{s}/dir", (U, 7, NOID), (G, 5, NOID), (GROUP, 7, 1), (MASK, 7, NOID), (O, 5, NOID))
    acl(f"{s}/dir", (U, 7, NOID), (USER, 7, 1234), (G, 5, NOID), (MASK, 7, NOID), (O, 0, NOID), default=True)
    write(f"{s}/dir/child", "x", mode=0o640); os.removexattr(f"{s}/dir/child", "system.posix_acl_access"); os.chmod(f"{s}/dir/child", 0o640)
    os.symlink("a", f"{s}/link")

@scenario("-aA", protocols=(30, 31), linux=True, xattrs=True)
def acls(s, d): guarded(s, d)

@scenario("-rtA", linux=True, xattrs=True)
def acls_without_owners(s, d): guarded(s, d)

@scenario("-aA --numeric-ids", linux=True, xattrs=True)
def acls_numeric(s, d): guarded(s, d)

@scenario("-aAXH", protocols=(30, 31), linux=True, xattrs=True, itemize=False)
def acls_and_xattrs(s, d): guarded(s, d); os.setxattr(f"{s}/a", "user.k", b"v" * 99); os.link(f"{s}/a", f"{s}/z"); os.setxattr(f"{s}/dir", "user.k", b"v")

@scenario("-aA --no-whole-file", protocols=(30, 31), linux=True, xattrs=True)
def acls_change(s, d):
    guarded(s, d)
    for n in ("a", "same", "plain", "group", "tight"): write(f"{d}/{n}", n)
    acl(f"{d}/same", (U, 6, NOID), (USER, 6, 1234), (G, 4, NOID), (MASK, 6, NOID), (O, 4, NOID)); acl(f"{d}/a", (U, 6, NOID), (USER, 1, 1234), (G, 4, NOID), (MASK, 6, NOID), (O, 4, NOID))
    acl(f"{d}/plain", (U, 6, NOID), (USER, 7, 9), (G, 4, NOID), (MASK, 7, NOID), (O, 4, NOID)); write(f"{s}/group", "other contents", T0 + 4)
    write(f"{s}/mode", "m", mode=0o640); write(f"{d}/mode", "m", mode=0o604)
    for n in (f"{s}/masked", f"{d}/masked"): write(n, "k"); acl(n, (U, 6, NOID), (USER, 6, 9), (G, 4, NOID), (MASK, 6, NOID), (O, 4, NOID))
    os.chmod(f"{d}/masked", 0o604)

# Without -A a file inherits what its directory hands out.
@scenario("-a", linux=True, xattrs=True)
def inherited_acls(s, d): write(f"{s}/f", "f"); os.makedirs(f"{s}/d"); acl(d, (U, 7, NOID), (USER, 7, 55), (G, 5, NOID), (MASK, 7, NOID), (O, 5, NOID), default=True)

@scenario("-a --mkpath --fsync")
def mkpath(s, d): write(f"{s}/f", "f")
mkpath.sources = lambda s: [f"{s}/f"]
mkpath.target = lambda d: f"{d}/new/path/name"

@scenario("-a --modify-window=2")
def modify_window(s, d):
    for n, apart in (("same", 0), ("near", 2), ("far", 3)): write(f"{s}/{n}", "aaa", T0 + apart); write(f"{d}/{n}", "bbb")

@scenario("-az --no-whole-file --compress-choice=zlib --checksum-choice=md5")
def chosen_zlib_md5(s, d): compressed_delta(s, d)

@scenario("-acz --no-whole-file --compress-choice=zlibx --checksum-choice=xxh64")
def chosen_zlibx_xxh64(s, d): compressed_delta(s, d)

@scenario("-az --no-whole-file --compress-choice=zstd --checksum-choice=md4")
def chosen_zstd_md4(s, d): compressed_delta(s, d)

@scenario("-aS")
def sparse(s, d):
    write(f"{s}/holes", b"start" + bytes(3_000_000) + b"end"); write(f"{s}/all-zero", bytes(500_000)); write(f"{s}/tail", b"x" * 5000 + bytes(100_000))

@scenario("-a --max-size=1K --min-size=3")
def size_limits(s, d):
    for n in (0, 2, 3, 1024, 1025): write(f"{s}/{n}", b"x" * n)

@scenario("-aR")
def relative(s, d): basic(s)
relative.sources = lambda s: [f"{s}/./sub/deep/c", f"{s}/./sub.x"]

@scenario("-a")
def without_slash(s, d): basic(s)
without_slash.sources = lambda s: [s]

@scenario("-a")
def several_sources(s, d): write(f"{s}/1/a", "1a"); write(f"{s}/1/both", "first"); write(f"{s}/2/b", "2b"); write(f"{s}/2/both", "second"); write(f"{s}/f", "f")
several_sources.sources = lambda s: [f"{s}/1/", f"{s}/2/", f"{s}/f"]

@scenario("-a")
def file_to_new_name(s, d): write(f"{s}/f", "f")
file_to_new_name.sources = lambda s: [f"{s}/f"]
file_to_new_name.target = lambda d: f"{d}/renamed"

@scenario("-a --no-whole-file")
def file_over_file(s, d): write(f"{s}/f", text(90_000)); write(f"{d}/other", text(80_000), T0 - 5)
file_over_file.sources = lambda s: [f"{s}/f"]
file_over_file.target = lambda d: f"{d}/other"

@scenario("-a")
def file_into_directory(s, d): write(f"{s}/f", "f")
file_into_directory.sources = lambda s: [f"{s}/f"]

@scenario("-t", itemize=False)
def directory_without_recursion(s, d): basic(s)
directory_without_recursion.sources = lambda s: [s, f"{s}/a.txt"]

@scenario("-dt")
def one_level(s, d): basic(s)

@scenario("-aO")
def omit_dir_times(s, d): basic(s)
omit_dir_times.no_dir_times = True

@scenario("-aL")
def copy_links(s, d): basic(s); os.unlink(f"{s}/dangling"); os.symlink("sub", f"{s}/dirlink")

@scenario("-aL", itemize=False)
def copy_dangling_link(s, d): write(f"{s}/f"); os.symlink("nope", f"{s}/bad")

@scenario("-a --safe-links")
def safe_links(s, d):
    write(f"{s}/d/f"); os.symlink("f", f"{s}/d/in"); os.symlink("../../out", f"{s}/d/out"); os.symlink("/etc/passwd", f"{s}/abs")

@scenario("-a --remove-source-files", itemize=False, protocols=True)
def remove_source(s, d): basic(s)
remove_source.compare_source = True

@scenario("-a", itemize=False)
def missing_source(s, d): write(f"{s}/f")
missing_source.sources = lambda s: [f"{s}/f", f"{s}/absent"]

@scenario("-a", protocols=True)
def odd_names(s, d):
    for n in ("with space", "tab\there", "-dash", "ünï", "日本", "quote'\"", "star*", "back\\slash", "$HOME", "x" * 200, ".hidden", "~", "a.b", "a-b", "a b"):
        write(f"{s}/{n}", n); write(f"{s}/dir {n[:20]}/{n}", n)
    write(f"{s}/new\nline", "n")
    if sys.platform != "darwin":
        write(os.fsencode(s).decode("utf-8", "surrogateescape") + "/bad\udcff\udcfe", b"raw")

@scenario("-a", protocols=True, itemize=False)
def many_files(s, d):
    for i in range(3000): write(f"{s}/{i % 37}/{i % 11}/f{i}", str(i), T0 + i)

@scenario("-a --no-whole-file")
def big_file(s, d):
    data = bytearray(noise(30_000_000, 11)); write(f"{d}/f", bytes(data), T0 - 9)
    for at in range(0, len(data), 1_700_001): data[at] ^= 255
    write(f"{s}/f", bytes(data[:20_000_000] + b"!" + data[20_000_000:]))

@scenario("-a -B 1000 --no-whole-file")
def fixed_block_size(s, d): delta(s, d)

@scenario("-a")
def modes(s, d):
    for m in (0o400, 0o444, 0o604, 0o711, 0o755, 0o777): write(f"{s}/{m:o}", "x", mode=m)
    for m in (0o500, 0o555, 0o700, 0o711): write(f"{s}/d{m:o}/f", "x")
    for m in (0o500, 0o555, 0o700, 0o711): os.chmod(f"{s}/d{m:o}", m)
    write(f"{d}/755", "x", mode=0o600); write(f"{d}/d555/old", "x"); os.chmod(f"{d}/d555", 0o555)

@scenario("-a", root=True, protocols=True)
def owners(s, d):
    for u, g in ((0, 0), (1, 1), (12345, 54321), (33, 0)):
        write(f"{s}/{u}.{g}", "x"); os.chown(f"{s}/{u}.{g}", u, g); os.symlink("x", f"{s}/l{u}"); os.lchown(f"{s}/l{u}", u, g)
    write(f"{s}/setuid", "x"); os.chown(f"{s}/setuid", 1, 1); os.chmod(f"{s}/setuid", 0o6755)
    write(f"{d}/1.1", "x"); os.chown(f"{d}/1.1", 7, 7)

@scenario("-a --numeric-ids", root=True)
def numeric_ids(s, d): owners(s, d)

@scenario("-a", root=True, protocols=True)
def devices(s, d):
    os.mknod(f"{s}/null", stat.S_IFCHR | 0o666, os.makedev(1, 3)); os.mknod(f"{s}/zero", stat.S_IFCHR | 0o600, os.makedev(1, 5))
    os.mknod(f"{s}/block", stat.S_IFBLK | 0o600, os.makedev(259, 70_000)); os.mkfifo(f"{s}/pipe"); write(f"{s}/f")
    os.mknod(f"{d}/zero", stat.S_IFCHR | 0o600, os.makedev(1, 7))
    for n in ("null", "zero", "block", "pipe"): os.utime(f"{s}/{n}", (T0, T0))


# ---- permissions and owners on the way

@scenario("-a --chmod=Dg+s,ug+w,Fo-w,+X", protocols=True)
def chmod(s, d): modes_to_change(s); write(f"{d}/640", "x", mode=0o640)

@scenario("-a --chmod=D755 --chmod=F600")
def chmod_twice(s, d): modes_to_change(s)

@scenario("-rlt --chmod=ugo=rwX")
def chmod_without_perms(s, d): modes_to_change(s); write(f"{d}/640", "old", T0 - 1, 0o600)

def modes_to_change(s):
    for m in (0o400, 0o640, 0o755, 0o711): write(f"{s}/{m:o}", "x", mode=m)
    write(f"{s}/dir/f", "x"); os.chmod(f"{s}/dir", 0o700); os.symlink("640", f"{s}/link")

@scenario("-rltE")
def executability(s, d):
    for a in (0o644, 0o755, 0o744, 0o711):
        for b in (0o600, 0o755, 0o640, 0o444, 0o611):
            write(f"{s}/{a:o}.{b:o}", "x", mode=a); write(f"{d}/{a:o}.{b:o}", "x" if b != 0o640 else "old", T0 if b != 0o640 else T0 - 1, b)
    write(f"{s}/new", "x", mode=0o755)

@scenario("-a --chown=bin:sys", root=True, protocols=True)
def chown(s, d): owners(s, d)

@scenario("-rt --chown=:sys", root=True)
def chown_group_alone(s, d): owners(s, d)

@scenario(["-a", "--usermap=0-5:77,www*:4,:88,*:99", "--groupmap=root:9,bin:nogroup"], root=True, protocols=True)
def id_maps(s, d): owners(s, d)

@scenario(["-a", "--numeric-ids", "--usermap=33:8,bin:9", "--groupmap=*:7"], root=True)
def id_maps_by_number(s, d): owners(s, d)

@scenario("-a --usermap=1:nosuchuser", root=True, itemize=False)
def id_map_to_nobody(s, d): owners(s, d)

@scenario("-aJ")
def omit_link_times(s, d): basic(s); os.symlink("a.txt", f"{d}/link")
omit_link_times.no_link_times = True


# ---- filter rules kept in files. "{W}" in an argument is the directory that holds both trees.

def ruled(s, d, name=".r"):
    for t in (s, d):
        for n in ("a", "b", "c", "d/a", "d/b", "d/c", "d/e/a", "d/e/b", "d/e/c", "d/e/x.o", "keep/b"): write(f"{t}/{n}", n)
        for n in ("a", "b", "old/a", "old/b", "d/e/z"): write(f"{d}/{n}" if t == d else f"{s}/only/{n}", n)
    for t in (s, d):
        write(f"{t}/{name}", "# a comment\n; another\n\n- b\n"); write(f"{t}/d/{name}", "+ b\n- /c\n"); write(f"{t}/d/e/{name}", "!\n- a\n-s x.o\n")

# Before protocol 29 stock rsync refuses these rules even when nobody has to be told.
@scenario(["-a", "--filter=: .r"], protocols=(29, 30, 31))
def dir_merge(s, d): ruled(s, d); shutil.rmtree(d); os.makedirs(d)

@scenario(["-a", "--delete", "--filter=: .r"])
def dir_merge_delete(s, d): ruled(s, d)

@scenario(["-a", "--delete", "--delete-excluded", "--filter=: .r"])
def dir_merge_delete_excluded(s, d): ruled(s, d)

@scenario(["-a", "--delete", "--filter=+ c", "--filter=:ne .r", "--filter=- z"])
def dir_merge_not_inherited(s, d): ruled(s, d)

@scenario(["-a", "--delete", "--filter=:w- .words", "--filter=:s .q"])
def dir_merge_words(s, d): ruled(s, d); write(f"{s}/keep/.q", "- b\n"); write(f"{d}/only/.q", "- old\n"); write(f"{s}/d/.words", "a  b\tx.o\n"); write(f"{d}/d/.words", "a  b\tx.o\n")

@scenario("-aF --delete", protocols=True)
def filter_files(s, d): ruled(s, d, ".rsync-filter")

@scenario("-aFF --delete")
def filter_files_hidden(s, d): ruled(s, d, ".rsync-filter")

@scenario("-aF --delete")
def filter_file_above(s, d):
    ruled(s, d); write(f"{s}/../.rsync-filter", "- /src/d/a\n- /dst/d/a\n- keep/\n")

@scenario("-aF")
def filter_file_above_without_slash(s, d): ruled(s, d, ".rsync-filter"); write(f"{s}/../.rsync-filter", "- /src/d/a\n- c\n")
filter_file_above_without_slash.sources = lambda s: [s]

@scenario(["-a", "--filter=: .r"])
def dir_merge_without_slash(s, d): ruled(s, d); write(f"{s}/../.r", "- *\n")
dir_merge_without_slash.sources = lambda s: [s, f"{s}/d/e"]

@scenario(["-aR", "--filter=: .r"])
def dir_merge_relative(s, d): ruled(s, d)
dir_merge_relative.sources = lambda s: [f"{s}/./d/e", f"{s}/./keep"]

@scenario(["-a", "--delete", "--filter=. {W}/rules"], protocols=(29, 30, 31))
def merge_file(s, d):
    ruled(s, d); write(f"{s}/../rules", f"- a\n. {s}/../more\n+ b\n"); write(f"{s}/../more", "- c\n: .r\n")

@scenario(["-a", "--filter=.w- {W}/words", "--exclude-from={W}/more"])
def merge_words(s, d): ruled(s, d); write(f"{s}/../words", "a b\nx.o"); write(f"{s}/../more", "+ d/a\n# no\nz\n")

@scenario(["-a", "--delete", "--filter=-p junk", "--filter=-p *.tmp"], protocols=True)
def perishable(s, d):
    write(f"{s}/f"); write(f"{s}/junk"); write(f"{d}/junk"); write(f"{d}/gone/junk"); write(f"{d}/gone/x"); write(f"{d}/also/gone/a.tmp"); write(f"{d}/a.tmp")

@scenario(["-a", "--filter=-/ {W}/src/d/a", "--filter=-/ e/b", "--filter=-/ keep"])
def absolute_rules(s, d): ruled(s, d); shutil.rmtree(d); os.makedirs(d)

@scenario("-aC --delete", protocols=True)
def cvs_exclude(s, d):
    for t in (s, d):
        for n in ("a.o", "a.c", "core", "tags", "x~", "#x#", ".git/config", "d/CVS/Root", "d/b.old", "d/mine", "d/e/mine", "price$", "_$tmp"): write(f"{t}/{n}", n)
        write(f"{t}/d/.cvsignore", "mine\nother")
    write(f"{d}/gone/a.o"); write(f"{d}/gone/x"); write(f"{d}/kept.o")

@scenario(["-a", "--delete", "--filter=:C", "--filter=-C"])
def cvs_rules(s, d): cvs_exclude(s, d)

@scenario(["-a", "--filter=: .r"], itemize=False, only_status_and_count=True, push_only=True)
def bad_filter_file(s, d): write(f"{s}/f"); write(f"{s}/.r", "nonsense\n")

def seen(s, d):
    """Files last read long ago, some of them copied before."""
    basic(s); os.mkfifo(f"{s}/pipe"); write(f"{d}/a.txt", "hello\n"); write(f"{d}/sub/b", "old", T0 - 9)
    for b, _, fs in os.walk(s):
        for f in fs: os.utime(f"{b}/{f}", (T0 - 5000, os.lstat(f"{b}/{f}").st_mtime), follow_symlinks=False)
    os.utime(f"{d}/a.txt", (T0 - 7000, T0))

# Protocol 27 has no room for the flag, and stock rsync fails.
@scenario("-aU", protocols=(28, 29, 30, 31), atimes=True)
def atimes(s, d): seen(s, d)

@scenario("-aUU --no-whole-file", atimes=True, linux=True)
def atimes_untouched(s, d): seen(s, d)

@scenario("-rlU --size-only", atimes=True, check_times=False)
def atimes_alone(s, d): seen(s, d)

@scenario("-ac --open-noatime", linux=True, source_atimes=True)
def open_noatime(s, d): seen(s, d)

def munged(s, d): write(f"{s}/f"); os.symlink("f", f"{s}/plain"); os.symlink("/rsyncd-munged/../x", f"{s}/munged"); os.symlink("/rsyncd-munged/", f"{s}/nothing"); os.symlink("old", f"{d}/plain")

@scenario("-a --munge-links", protocols=(29, 31))
def munge_links(s, d): munged(s, d)

@scenario("-a -M--munge-links", protocols=(29, 31))
def munge_links_there(s, d): munged(s, d)

@scenario("-av --safe-links --munge-links", itemize=False)
def munge_safe_links(s, d): munged(s, d)

@scenario("-a --no-super")
def without_powers(s, d): owners(s, d) if os.geteuid() == 0 else basic(s)

@scenario("-a", linux=True)
def device_file(s, d): pass
device_file.sources = lambda s: ["/dev/null"]

@scenario("-a --super", linux=True, itemize=False)
def device_file_super(s, d): write(f"{s}/f")
device_file_super.sources = lambda s: ["/dev/null", f"{s}/f"]

@scenario("-rt --copy-devices", linux=True, check_times=False)
def copy_devices(s, d): write(f"{s}/f")
copy_devices.sources = lambda s: ["/dev/null", f"{s}/f"]

@scenario("-a --write-devices", linux=True, root=True)
def write_devices(s, d):
    for n in ("null", "other"): write(f"{s}/{n}", text(300_000))
    os.mknod(f"{d}/null", 0o600 | stat.S_IFCHR, os.makedev(1, 3)); write(f"{d}/other", "x")

@scenario("-a --copy-as=nobody", linux=True, root=True)
def copy_as(s, d): basic(s); os.chmod(d, 0o777); write(f"{s}/secret", "s", mode=0o600)

@scenario("-a --copy-as=nobody:daemon", linux=True, root=True, push_only=True)
def copy_as_group(s, d): basic(s); os.chmod(d, 0o777); write(f"{s}/daemons", "s", mode=0o640); os.chown(f"{s}/daemons", 0, 1)

def awkward(s, d): basic(s); write(f"{s}/two  words/it's", "1"); write(f"{s}/two  words/$HOME;x", "2"); write(f"{s}/st*r", "3"); write(f"{s}/star", "4"); write(f"{s}/-dash", "5")

@scenario("-a -s", protocols=(27, 29, 30, 31))
def secluded_args(s, d): awkward(s, d)

@scenario(["-a", "--protect-args", "--delete", "--exclude=*'s", "--backup-dir={W}/a b$c"])
def secluded_options(s, d): awkward(s, d); write(f"{d}/star", "old", T0 - 9); write(f"{d}/x y")

@scenario("-a -s")
def secluded_wildcards(s, d): awkward(s, d)
secluded_wildcards.sources = lambda s: [f"{s}/two*/*;x", f"{s}/s[tc]*r*", f"{s}/su?/deep", f"{s}/-d*"]
secluded_wildcards.local = "expanded"

@scenario("-a --old-args")
def old_args(s, d): basic(s); write(f"{s}/two words", "2")
old_args.sources = lambda s: [f"{s}/s*/b", f"{s}/a.txt"]
old_args.local = "expanded"

@scenario("-a --files-from=:{W}/names --exclude=zz", protocols=True, remote=True, itemize=False)
def files_from_there(s, d): basic(s); write(f"{s}/../names", "a.txt\n# comment\nsub/deep/\nabsent\n")

@scenario("-a --no-R --from0 --files-from=h:{W}/names", remote=True, itemize=False)
def files_from_there_flat(s, d): basic(s); write(f"{s}/../names", "a.txt\0#x\0sub/deep/c\0")

@scenario("-a -s --files-from=:{W}/names", remote=True, itemize=False)
def files_from_there_secluded(s, d): files_from_there(s, d)

def privileged(s, d):
    """Things that take root's powers to have. A user makes do with what they can."""
    for n, mode in (("reg", 0o644), ("suid", 0o4755), ("own", 0o640), ("closed", 0o044), ("d/f", 0o600), ("shared/f", 0o644), ("tight/f", 0o644)): write(f"{s}/{n}", n, mode=mode)
    os.chmod(f"{s}/shared", 0o1777); os.chmod(f"{s}/tight", 0o500 if os.geteuid() == 0 else 0o755); os.symlink("target/of link", f"{s}/link"); os.mkfifo(f"{s}/pipe")
    if os.geteuid() != 0: os.chmod(f"{s}/closed", 0o444); return
    os.mknod(f"{s}/null", 0o666 | stat.S_IFCHR, os.makedev(1, 3)); os.mknod(f"{s}/loop", 0o640 | stat.S_IFBLK, os.makedev(7, 300))
    for n, u, g in (("own", 123, 45), ("suid", 5, 6), ("shared", 7, 8), ("link", 9, 9), ("null", 1, 2)): os.chown(f"{s}/{n}", u, g, follow_symlinks=False)
    for n in ("null", "loop", "pipe"): os.utime(f"{s}/{n}", (T0, T0))
    os.chmod(f"{s}/suid", 0o4755)

@scenario("-a -M--fake-super", protocols=(29, 31), linux=True, xattrs=True)
def fake_super_there(s, d): privileged(s, d)

@scenario("-aH -M--fake-super --chown=77:88", linux=True, xattrs=True, itemize=False)
def fake_super_owners(s, d): privileged(s, d); os.link(f"{s}/reg", f"{s}/z")

# Without -o and -g, stock 3.5.0 writes down owners out of memory nobody has set.
@scenario("-rltog -M--fake-super", linux=True, xattrs=True)
def fake_super_without_modes(s, d): privileged(s, d)

@scenario("-a --fake-super -M--fake-super", linux=True, xattrs=True)
def fake_super_from_fake(s, d):
    privileged(s, d); subprocess.run([shutil.which("rsync"), "-a", "-M--fake-super", f"{s}/", f"{s}/kept/"], check=True); settle(f"{s}/kept")
    for n in ("reg", "link", "own"): os.setxattr(f"{d}/{n}", "user.rsync.%stat", b"100600 0,0 4:4") if write(f"{d}/{n}", "old") else None
fake_super_from_fake.sources = lambda s: [f"{s}/kept/"]

@scenario("-a --fake-super", linux=True, xattrs=True)
def fake_super_restored(s, d): fake_super_from_fake(s, d)
fake_super_restored.sources = lambda s: [f"{s}/kept/"]

@scenario("-a -M--fake-super --delete", linux=True, xattrs=True)
def fake_super_changes(s, d):
    privileged(s, d); subprocess.run([shutil.which("rsync"), "-a", "-M--fake-super", f"{s}/", f"{d}/"], check=True)
    os.chmod(f"{s}/reg", 0o600); os.chmod(f"{s}/suid", 0o755); os.unlink(f"{s}/link"); os.symlink("elsewhere", f"{s}/link"); os.unlink(f"{s}/pipe"); write(f"{s}/pipe", "a file"); os.unlink(f"{s}/own"); os.mkfifo(f"{s}/own"); shutil.rmtree(f"{s}/d"); write(f"{s}/d", "x")
    if os.geteuid() == 0: os.chown(f"{s}/reg", 50, 51); os.unlink(f"{s}/null"); os.mknod(f"{s}/null", 0o666 | stat.S_IFCHR, os.makedev(1, 5)); os.utime(f"{s}/null", (T0, T0))

@scenario("-aX -M--fake-super", protocols=(30, 31), linux=True, xattrs=True)
def fake_super_xattrs(s, d):
    privileged(s, d); os.setxattr(f"{s}/reg", "user.k", b"v" * 99); os.setxattr(f"{s}/reg", "user.rsync.odd", b"4")

@scenario("-aXX", linux=True, xattrs=True, itemize=False)
def fake_super_copied_whole(s, d): fake_super_from_fake(s, d)
fake_super_copied_whole.sources = lambda s: [f"{s}/kept/"]

@scenario("-aA -M--fake-super", protocols=(30, 31), linux=True, xattrs=True)
def fake_super_acls(s, d): guarded(s, d)

def foreign_names(s, d, charset="utf-8"):
    """Names that sort differently, or don't exist, in another character set."""
    n = lambda x: os.fsencode(s) + b"/" + x.encode(charset)
    for x in ("b", "z", "y~", "éa", "ñ/fñ", "ñ/x", "über", "a\xa0b"):
        os.makedirs(os.path.dirname(n(x)), exist_ok=True); open(n(x), "wb").write(x.encode()); os.utime(n(x), (T0, T0))
    os.symlink("ñ/x".encode(charset), n("link")); os.link(n("éa"), n("ñ/same"))

@scenario("-aH --iconv=utf-8,iso-8859-1", protocols=(29, 30, 31), linux=True, itemize=False)
def iconv(s, d): foreign_names(s, d)

@scenario("-a --iconv=utf-8,iso-8859-1 --delete --no-whole-file", linux=True, itemize=False)
def iconv_changes(s, d):
    foreign_names(s, d)
    for x in ("éa", "über", "ö"): open(os.fsencode(d) + b"/" + x.encode("latin-1"), "wb").write(b"old"); open(os.fsencode(d) + b"/" + x.encode(), "wb").write(b"old")

@scenario("-a --iconv=utf-8,iso-8859-1", linux=True, itemize=False)
def iconv_impossible(s, d): foreign_names(s, d); write(f"{s}/日本", "x"); open(os.fsencode(s) + b"/\xff\xfe", "wb").close(); os.symlink("日", f"{s}/l2")

@scenario("-a -s --iconv=utf-8,iso-8859-1", linux=True, itemize=False)
def iconv_secluded(s, d): foreign_names(s, d)
iconv_secluded.sources = lambda s: [f"{s}/ñ", f"{s}/é*"]
iconv_secluded.local = "expanded"

@scenario("-a -s --iconv=utf-8,iso-8859-1", linux=True, itemize=False, remote=True, pull_only=True)
def iconv_secluded_pull(s, d): foreign_names(s, d, "latin-1")
iconv_secluded_pull.sources = lambda s: [f"{s}/ñ", f"{s}/é*"]

@scenario("-a -s --iconv=utf-8,iso-8859-1 --files-from=NAMES", files_from="ñ/x\néa\n", protocols=(29, 30, 31), linux=True, itemize=False, push_only=True)
def iconv_files_from(s, d): foreign_names(s, d)

@scenario("-a -s --iconv=utf-8,iso-8859-1 --files-from=NAMES", files_from="ñ/x\néa\n", protocols=(29, 30, 31), linux=True, itemize=False, remote=True, pull_only=True)
def iconv_files_from_pull(s, d): foreign_names(s, d, "latin-1")

@scenario("-a --iconv=utf-8,iso-8859-1 --files-from=:{W}/names", linux=True, itemize=False, remote=True)
def iconv_files_from_there(s, d): foreign_names(s, d); open(f"{s}/../names", "wb").write("ñ/x\néa\n".encode())

@scenario("-a --remove-source-files --iconv=utf-8,utf-8", linux=True)
def iconv_remove_source(s, d): foreign_names(s, d)
iconv_remove_source.compare_source = True

def branches(s, d, dirs=40, files=3):
    """Many directories, some inside others, some empty."""
    for i in range(dirs):
        p = f"{s}/{i % 7}/{i}" if i % 3 else f"{s}/{i}/deep/er"; os.makedirs(p, exist_ok=True)
        for j in range(files if i % 5 else 0): write(f"{p}/f{j}", f"{i} {j}")

@scenario("-aH --delete", protocols=(29, 30, 31))
def piecewise(s, d):
    branches(s, d); shutil.copytree(s, d, symlinks=True, dirs_exist_ok=True); settle(d)
    shutil.rmtree(f"{d}/3"); write(f"{d}/1/1/extra"); write(f"{d}/1/gone/x"); write(f"{d}/9/deep/er/f1", "old", T0 - 5); write(f"{d}/zz/y"); write(f"{s}/new/one/two/three", "3")

# Which name of a group comes first depends on the order of the pieces.
@scenario("-aH", protocols=(30, 31), itemize=False)
def piecewise_links(s, d):
    branches(s, d)
    for i, p in enumerate((f"{s}/1/1/f0", f"{s}/9/deep/er/f1", f"{s}/new")): os.link(f"{s}/2/2/f0", f"{p}.link{i}") if os.path.isdir(os.path.dirname(p)) else None
    os.link(f"{s}/2/2/f1", f"{s}/2/2/again"); os.link(f"{s}/2/2/f1", f"{s}/top"); write(f"{d}/1/1/f0.link0", "in the way")

@scenario("-a --no-inc-recursive")
def in_one_piece(s, d): branches(s, d)

@scenario("-a", itemize=False)
def many_pieces(s, d): branches(s, d, 2500, 3)

# How much is deleted before the error is known depends on how fast the list arrives.
@scenario("-a --delete", linux=True, itemize=False, only="4/4/f1")
def unreadable_directory(s, d):
    branches(s, d); shutil.copytree(s, d, dirs_exist_ok=True); settle(d); write(f"{d}/1/1/extra"); write(f"{d}/4/4/extra"); os.chmod(f"{s}/2/2", 0o300); os.chmod(f"{d}/2/2", 0o300)

@scenario("-a --append-verify --no-whole-file", itemize=False)
def piecewise_damaged(s, d):
    branches(s, d); whole = text(60_000, 3)
    for n in ("1/1/f0", "2/2/f1", "9/deep/er/f2", "4/4/f0"): write(f"{s}/{n}", whole, T0 + 5); write(f"{d}/{n}", b"!" + whole[1:9000])
    os.link(f"{s}/2/2/f1", f"{s}/2/2/other")

@scenario("-rx --delete-during -u --exclude=er", itemize=False, check_times=False)
def piecewise_rules(s, d): branches(s, d); write(f"{d}/3/deep/er/kept"); write(f"{d}/3/deep/gone"); write(f"{d}/1/1/f0", "newer", T0 + 9)

def followed(s, d):
    basic(s); os.unlink(f"{s}/dangling"); os.symlink("sub", f"{s}/dirlink"); os.symlink("big", f"{s}/biglink"); shutil.copytree(s, d, dirs_exist_ok=True); settle(d); write(f"{d}/link", "HELLO\n"); write(f"{d}/sub/b", "BEE\n", T0 + 5, 0o600)

@scenario("-aLc")
def copy_links_by_checksum(s, d): followed(s, d)

# A directory without anything takes the name of a destination that isn't there. What's around it stays.
def beside(s, d): os.makedirs(f"{s}/void"); write(f"{d}/keep", "k"); write(f"{d}/other/deep/k", "k"); os.makedirs(f"{d}/none")
for number, options in enumerate(itertools.product(("--delete", "--delete-before", "--delete-during", "--delete-delay", "--delete-after", "--delete-excluded", "--delete-after --mkpath", "--delete-before --force"), ("void", "void/"), ("new", "new/", "other/new"))):
    how, source, place = options; named = type(beside)(beside.__code__, globals(), f"beside_{number}")
    named.sources = lambda s, source=source: [f"{s}/{source}"]; named.target = lambda d, place=place: f"{d}/{place}"
    scenario(f"-a {how}")(named)

@scenario("-a --drop-D -M--drop-D", linux=True)
def drop_nodes(s, d): basic(s); os.mkfifo(f"{s}/pipe"); os.mkfifo(f"{d}/pipe"); os.mkfifo(f"{s}/new"); os.geteuid() == 0 and os.mknod(f"{s}/null", 0o666 | stat.S_IFCHR, os.makedev(1, 3))

@scenario("-a --trust-sender")
def trust_sender(s, d): basic(s)

def through_links(s, d):
    """Sources reached through symlinks, in and out of the tree."""
    basic(s); write(f"{s}/../out/o", "o"); write(f"{s}/../out/d/e", "e"); os.symlink("sub", f"{s}/in"); os.symlink("../out", f"{s}/away"); os.symlink("in", f"{s}/twice")

@scenario("-aR", protocols=(29, 31))
def relative_through_links(s, d): through_links(s, d)
relative_through_links.sources = lambda s: [f"{s}/./in/b", f"{s}/./in/deep", f"{s}/./twice/b", f"{s}/./link"]

# A stock daemon lists these files and then can't open them.
@scenario("-aR")
def relative_through_links_outside(s, d): through_links(s, d)
relative_through_links_outside.sources = lambda s: [f"{s}/./away/d"]

@scenario("-a --files-from=NAMES", files_from="in/b\naway/o\ntwice/deep/c\nin\nlink\n", itemize=False)
def files_from_through_links(s, d): through_links(s, d)

@scenario("-a --no-R --files-from=NAMES", files_from="in/b\naway/d/e\n", itemize=False)
def files_from_flat_through_links(s, d): through_links(s, d)

# Names of the running user's own symlinks are followed in every path that an option gives.
@scenario("-a --backup-dir={W}/way/kept --temp-dir={W}/way/tmp --exclude-from={W}/way/ex --link-dest={W}/way/prev", itemize=False)
def options_through_links(s, d):
    basic(s); write(f"{d}/a.txt", "old", T0 - 9); w = os.path.dirname(s); os.makedirs(f"{w}/real/tmp"); write(f"{w}/real/ex", "dangling\n"); os.symlink("real", f"{w}/way"); shutil.copytree(s, f"{w}/real/prev", symlinks=True); settle(f"{w}/real/prev")

def foreign(s, d):
    """evil/ is somebody else's symlink to a directory with the destination and a list of patterns."""
    basic(s); w = os.path.dirname(s); write(f"{w}/ex", "link\n"); write(f"{d}/a.txt", "old", T0 - 9); os.symlink(".", f"{w}/evil"); os.chown(f"{w}/evil", 1234, 1234, follow_symlinks=False)

@scenario("-a", linux=True, root=True)
def foreign_link_to_destination(s, d): foreign(s, d)
foreign_link_to_destination.target = lambda d: f"{os.path.dirname(d)}/evil/dst/"

@scenario("-a --exclude-from={W}/evil/ex", linux=True, root=True)
def foreign_link_to_patterns(s, d): foreign(s, d)

@scenario("-a --backup-dir={W}/evil/kept", linux=True, root=True, itemize=False, only="a.txt", any_failure=True)
def foreign_link_to_backups(s, d): foreign(s, d)

@scenario("-a --insecure-links -M--insecure-links --exclude-from={W}/evil/ex --backup-dir={W}/evil/kept", linux=True, root=True)
def insecure_links(s, d): foreign(s, d)
insecure_links.target = foreign_link_to_destination.target

# When both halves of a stock receiver fail, it's up to chance which one's status it ends with.
@scenario("-a --confine-root={W}/dst -M--confine-root={W}/dst --backup-dir={W}/kept", itemize=False, only="a.txt", any_failure=True)
def confine_backups(s, d): basic(s); write(f"{d}/a.txt", "old", T0 - 9)

# On a Mac, stock rsync 3.5.2 leaves some of these files without their time and mode.
@scenario("-a --confine-root={W}/src --files-from={W}/src/names", linux=True)
def confine_root(s, d): through_links(s, d); write(f"{s}/names", "in/b\naway/o\na.txt\n")


# ---- symlinks followed or kept, empty directories, sources that aren't there

def linked(s, d):
    write(f"{s}/real/f", "f"); write(f"{s}/real/sub/g", "g"); write(f"{s}/../out/o", "out"); write(f"{s}/../out/od/p", "p")
    for n, t in (("dl", "real"), ("fl", "real/f"), ("uf", "../out/o"), ("ud", "../out/od"), ("bad", "nowhere"), ("real/uf2", "../../out/o")): os.symlink(t, f"{s}/{n}")

@scenario("-a --copy-unsafe-links", protocols=True)
def copy_unsafe_links(s, d): linked(s, d)

@scenario("-a --copy-unsafe-links", itemize=False)
def copy_unsafe_dangling(s, d): linked(s, d); os.symlink("../out/none", f"{s}/ubad")

@scenario("-a --copy-unsafe-links")
def copy_unsafe_arguments(s, d): linked(s, d)
copy_unsafe_arguments.sources = lambda s: [f"{s}/ud", f"{s}/uf", f"{s}/dl"]

@scenario("-ak", protocols=True)
def copy_dirlinks(s, d): linked(s, d)

@scenario("-a -k --copy-unsafe-links --safe-links")
def copy_dirlinks_and_unsafe(s, d): linked(s, d)

@scenario("-aL", itemize=False)
def link_loop(s, d): write(f"{s}/a/f"); os.symlink(".", f"{s}/a/loop"); os.symlink("self", f"{s}/self")

@scenario("-ak", itemize=False)
def dirlink_loop(s, d): write(f"{s}/f"); os.symlink(".", f"{s}/loop")

@scenario("-aL --exclude=bad")
def excluded_dangling_link(s, d): write(f"{s}/f"); os.symlink("nope", f"{s}/bad")

@scenario("-aK", protocols=True)
def keep_dirlinks(s, d):
    write(f"{s}/real/f", "f"); write(f"{s}/real/sub/g", "g"); write(f"{s}/two/x"); write(f"{s}/three/y"); write(f"{s}/four/z")
    write(f"{d}/inner/old"); write(f"{d}/deep/er/f", "old", T0 - 1); os.symlink("inner", f"{d}/real"); os.symlink("real/../deep/er", f"{d}/two"); os.symlink("gone", f"{d}/three"); os.symlink("inner/old", f"{d}/four")
# Stock rsync gives the time of such a directory to the symlink. brsync gives it to the directory.
keep_dirlinks.no_dir_times = keep_dirlinks.no_link_times = True

@scenario("-aK --delete")
def keep_dirlinks_delete(s, d): write(f"{s}/a/f"); write(f"{s}/z/f"); write(f"{d}/z/extra"); os.symlink("z", f"{d}/a")
keep_dirlinks_delete.no_dir_times = keep_dirlinks_delete.no_link_times = True

@scenario("-aK", itemize=False)
def keep_dirlinks_outside(s, d):
    write(f"{s}/up/f"); write(f"{s}/abs/f"); write(f"{s}/fine"); write(f"{d}/../outside/x"); os.symlink("../outside", f"{d}/up"); os.symlink(os.path.realpath(f"{d}/../outside"), f"{d}/abs")
keep_dirlinks_outside.no_dir_times = keep_dirlinks_outside.no_link_times = True

def hollow(s, d):
    os.makedirs(f"{s}/e1/e2"); os.makedirs(f"{s}/keep/me"); write(f"{s}/full/f"); write(f"{s}/skip/a.o"); os.makedirs(f"{d}/e1/e2"); os.makedirs(f"{d}/other")

@scenario("-am", protocols=(29, 30, 31))
def prune(s, d): hollow(s, d)

@scenario("-am --delete --exclude=*.o")
def prune_delete(s, d): hollow(s, d)

@scenario(["-am", "--delete", "--filter=P me/", "--filter=P e2/"])
def prune_protected(s, d): hollow(s, d)

@scenario("-am --min-size=1")
def prune_by_size(s, d): hollow(s, d)

def vanished(s, d): write(f"{s}/f", "f"); write(f"{d}/gone/x/y"); write(f"{d}/old"); os.makedirs(f"{d}/g2")
missing_args = lambda s: [f"{s}/{n}" for n in ("f", "old", "gone", "never", "g2")]

@scenario("-a --ignore-missing-args", protocols=True)
def ignore_missing(s, d): vanished(s, d)
ignore_missing.sources = missing_args

@scenario("-a --delete-missing-args", protocols=True)
def delete_missing(s, d): vanished(s, d)
delete_missing.sources = missing_args

@scenario("-a --delete-missing-args --force")
def delete_missing_force(s, d): vanished(s, d)
delete_missing_force.sources = missing_args

@scenario("-an --delete-missing-args")
def delete_missing_dry(s, d): vanished(s, d)
delete_missing_dry.sources = missing_args

@scenario("-a --delete --partial-dir=.part")
def partial_dir_left_behind(s, d): write(f"{s}/f"); write(f"{d}/gone/.part/half"); write(f"{d}/kept/x"); write(f"{s}/kept/x"); write(f"{d}/kept/.part/half")


def born(path, when, mtime=None):
    """Creates files with a past: a modification time before the creation moves it back."""
    if not os.path.lexists(path): write(path, path)
    st = os.lstat(path)
    for t in (when, mtime or int(st.st_mtime)): os.utime(path, (t, t), follow_symlinks=False)

def with_births(s, d):
    basic(s)
    for i, n in enumerate(("a.txt", "script", "sub/b", "big", "link", "sub", "void", "")): born(f"{s}/{n}", T0 - 1000 * (i + 1))
    write(f"{s}/fine"); os.utime(f"{s}/fine", ns=((T0 + 1) * 10**9 + 123456789,) * 2); os.link(f"{s}/big", f"{s}/big2")
    write(f"{s}/later", mtime=T0 - 9); write(f"{d}/later", mtime=T0 - 9); shutil.copy2(f"{s}/a.txt", f"{d}/a.txt"); born(f"{d}/a.txt", T0 - 5000); write(f"{d}/sub.x/dot", "dot\n"); write(f"{d}/big", "old", T0 - 7)

# The stock rsync of this run.
REFERENCE = []

def links_with_modes(s, d):
    basic(s)
    for n, m in (("one", 0o700), ("two", 0o4711), ("three", 0o644)): os.symlink("a.txt", f"{s}/{n}"); os.chmod(f"{s}/{n}", m, follow_symlinks=False); os.utime(f"{s}/{n}", (T0, T0), follow_symlinks=False)
    os.makedirs(d, exist_ok=True); os.symlink("a.txt", f"{d}/one"); os.symlink("other", f"{d}/two")
    for n in ("one", "two"): os.utime(f"{d}/{n}", (T0 + 9, T0 + 9), follow_symlinks=False)

# A Mac's symlinks have permissions of their own, and attributes that anybody can write.
for number, options in enumerate(("-a", "-rlt", "-a --chmod=D711,F600", "-a -M--fake-super --chown=7:8", "-a -M--fake-super", "-a -M--fake-super --groupmap=*:9")):
    scenario(options, macos=True, xattrs=True)(type(links_with_modes)(links_with_modes.__code__, globals(), f"links_with_modes_{number}"))

@scenario("-a --fake-super -M--fake-super", macos=True, xattrs=True)
def links_faked_already(s, d):
    links_with_modes(s, d); subprocess.run([REFERENCE[0], "-a", "--fake-super", "--chown=7:8", f"{s}/", f"{s}/kept/"], check=True); settle(f"{s}/kept")
links_faked_already.sources = lambda s: [f"{s}/kept/"]

CRTIMES = dict(births=True, macos=True)

@scenario("-aN", **CRTIMES)
def crtimes(s, d): with_births(s, d)

@scenario("-aHN --no-inc-recursive", **CRTIMES)
def crtimes_and_links(s, d): with_births(s, d)

@scenario("-aUN", **CRTIMES)
def crtimes_and_atimes(s, d): with_births(s, d)

@scenario("-rlN", **CRTIMES)
def crtimes_alone(s, d): with_births(s, d)

@scenario("-aN --inplace", **CRTIMES)
def crtimes_in_place(s, d): with_births(s, d)

@scenario("-anN", **CRTIMES)
def crtimes_dry(s, d): with_births(s, d)

@scenario("-aN", linux=True)
def crtimes_without_support(s, d): basic(s)


def with_old_versions(name, options, **kw):
    def setup(s, d):
        old(s, d); write(f"{d}/a.txt", "before\n", T0 - 500, 0o640); write(f"{s}/longer", "start, and the rest"); write(f"{d}/longer", "start"); os.symlink("elsewhere", f"{s}/turned"); os.symlink("here", f"{d}/turned")
        write(f"{s}/big2", text(90_000)); write(f"{d}/big2", text(90_000).replace(b"a", b"b", 40)); write(f"{d}/sub/gone"); write(f"{s}/new")
    setup.__name__ = "keeps_" + name; scenario(options)(setup)

def old(s, d): basic(s); basic(d); write(f"{s}/sub/b", "changed")

# With --inplace there's nothing to rename: the old version has to be copied before it's lost.
for name, options in (("inplace", "-ab --inplace"), ("inplace_without_times", "-rlb --inplace"), ("inplace_suffix", "-ab --inplace --suffix=.old --delete"), ("inplace_inside", "-a --inplace --backup-dir=.kept --delete"),
                      ("inplace_delta", "-ab --inplace --no-whole-file"), ("append", "-ab --append"), ("append_verify", "-ab --append-verify"), ("append_verify_without_times", "-rb --append-verify"), ("devices", "-ab --write-devices"),
                      ("dry", "-abn --inplace"), ("told", "-ab --info=backup --debug=backup"), ("inplace_told", "-ab --inplace --info=backup")): with_old_versions(name, options)

# Written in place, but starting from another file: nothing of it is where it should be yet.
def starts_elsewhere(s, d):
    whole = text(300_000, 31); prev = f"{os.path.dirname(d)}/prev"
    for n, old in (("cut", whole[:200_000]), ("grown", whole + b"more"), ("edited", whole[:150_000] + b"!" + whole[150_000:]), ("damaged", b"!" + whole[1:])):
        write(f"{s}/{n}", whole, T0 + 5); write(f"{prev}/{n}", old); write(f"{s}/both/{n}", whole, T0 + 5); write(f"{prev}/both/{n}", old); write(f"{d}/both/{n}", old[:100_000])
    write(f"{s}/name.one", whole, T0 + 5); write(f"{d}/name.two", whole[:250_000] + b"!")

for way in ("--inplace", "--write-devices", "--append", "--append-verify", "--inplace --sparse"):
    for kind in ("--link-dest=../prev", "--copy-dest=../prev", "--compare-dest=../prev", "--fuzzy"):
        setup = lambda s, d: starts_elsewhere(s, d); setup.__name__ = "elsewhere_in_place" + re.sub("[^a-z]+", "_", way + kind)
        # Stock rsync doesn't get it right with --append.
        if "append" not in way: scenario(f"-a --no-whole-file {way} {kind}", itemize=False)(setup)

# ---- the environment

def with_lists(name, value, args):
    def setup(s, d): zipped(s, d)
    setup.__name__ = f"env_{name}_" + (re.sub("[^a-z0-9]+", "_", value) or "empty")
    scenario(args, told=True, env={f"RSYNC_{name.upper()}_LIST": value})(setup)

for value in ("md5", "sha1 xxh3", "nosuch md5", "nosuch", "md5 & sha1", "& md5", "none", " "): with_lists("checksum", value, "-a --debug=nstr --no-whole-file")
for value in ("zlib", "lz4 zstd", "nosuch", "zlib & zstd", "none"): with_lists("compress", value, "-az --debug=nstr")
with_lists("checksum", "md5", "-a --checksum-choice=md5")

@scenario("-a --partial --delete", env=dict(RSYNC_PARTIAL_DIR=".kept"))
def env_partial_dir(s, d): delta(s, d); write(f"{d}/gone/.kept/x"); write(f"{d}/.kept/x")

@scenario("-a --delete", env=dict(RSYNC_PARTIAL_DIR=".kept"))
def env_partial_dir_unused(s, d): env_partial_dir(s, d)


# ---- what is told: these compare everything that's printed

def told(args, **kw): return scenario(args, told=True, **kw)

def outdated(s, d):
    basic(s); shutil.copytree(s, d, symlinks=True, dirs_exist_ok=True)
    write(f"{s}/a.txt", "newer\n", T0 + 50); write(f"{d}/big", text(300_000), mode=0o600); os.unlink(f"{d}/sub/b"); shutil.rmtree(f"{d}/sub-dash")
    write(f"{d}/gone"); write(f"{d}/old/file"); os.unlink(f"{d}/link"); os.symlink("elsewhere", f"{d}/link"); os.chmod(f"{d}/sub.x", 0o700)

@told("-av")
def told_names(s, d): outdated(s, d)

@told("-avv")
def told_everything(s, d): outdated(s, d)

@told("-a --info=name2")
def told_unchanged(s, d): outdated(s, d)

@told("-anvv")
def told_dry(s, d): outdated(s, d)

@told("-aii")
def told_twice(s, d): outdated(s, d)

@told("-avvi --delete")
def told_changes_and_more(s, d): outdated(s, d)

@told("-av --info=name0,stats0 --delete")
def told_deletions(s, d): outdated(s, d)

@told("-a --delete --info=del")
def told_only_deletions(s, d): outdated(s, d)

@told("-aq --delete --info=name2,del,stats2")
def told_nothing(s, d): outdated(s, d)

@told("-ai --out-format=%n --delete")
def format_names(s, d): outdated(s, d)

@told(["-a", "--delete", "--out-format=%o|%i|%n|%L|%f|%l|%B|%U|%G|%M|%%"])
def format_everything(s, d): outdated(s, d)

@told(["-aH", "--out-format=[%-12n] [%12l] [%'l]%L"])
def format_widths(s, d): outdated(s, d); os.link(f"{s}/big", f"{s}/big2")

@told("-a --existing --info=skip2")
def skip_new(s, d): outdated(s, d)

@told("-a --ignore-existing --info=skip")
def skip_existing(s, d): outdated(s, d)

@told("-a --ignore-existing --info=skip2")
def skip_existing_why(s, d): outdated(s, d); os.unlink(f"{d}/script"); os.symlink("x", f"{d}/script")

@told("-a --max-size=1000 --min-size=6 --info=skip")
def skip_sizes(s, d): outdated(s, d)

@told("-au --info=skip")
def skip_newer(s, d): outdated(s, d); write(f"{d}/script", "mine", T0 + 100)

@told("-ab --info=backup --delete")
def told_backups(s, d): outdated(s, d)
told_backups.no_dir_times = True

@told("-ab --backup-dir={W}/bak --info=backup --delete")
def told_backup_dir(s, d): outdated(s, d)

@told("-a --remove-source-files --info=remove")
def told_removals(s, d): outdated(s, d)

@told("-a --copy-unsafe-links --info=symsafe")
def told_unsafe(s, d): basic(s); os.unlink(f"{s}/dangling"); write(f"{s}/../out", "out"); os.symlink("../out", f"{s}/unsafe")

@told("-a --safe-links --info=name")
def told_ignored_links(s, d): basic(s); os.symlink("/etc/hosts", f"{s}/unsafe")

def screened(s, d):
    for f in ("a.o", "b.txt", "d/c.o", "d/obj/z", "d/k", "keep/m.o", "v/p.q"): write(f"{s}/{f}", f)
    write(f"{s}/v/.r", "- *.q\n+ p.txt\n- /k\n"); write(f"{s}/d/.r", "- c.o\n+ k\n"); os.symlink("b.txt", f"{s}/ln.o"); os.mkfifo(f"{s}/ff.o")
    shutil.copytree(s, d, symlinks=True, dirs_exist_ok=True, copy_function=lambda a, b: stat.S_ISFIFO(os.lstat(a).st_mode) or shutil.copy2(a, b, follow_symlinks=False), ignore=lambda b, n: ["ff.o"])
    write(f"{d}/gone/q.o"); write(f"{d}/gone/r"); write(f"{d}/a2.o")

DEBUG_FILTER = ["-a", "--delete", "--debug=filter", "-M--debug=filter"]

@told(DEBUG_FILTER + ["--filter=+ /keep/*.o", "--filter=- *.o", "--filter=P /gone/r", "--filter=- /d/obj/", "--filter=H b.*"])
def told_rules(s, d): screened(s, d)

@told(DEBUG_FILTER + ["--filter=S *.txt", "--filter=R *.o", "--filter=: .r", "--filter=-! */"])
def told_rules_per_directory(s, d): screened(s, d)

# In a local copy, the receiving half of a stock rsync knows where its rules came from.
@told(DEBUG_FILTER + ["-C"], no_local=True)
def told_rules_of_cvs(s, d): screened(s, d)

@told(DEBUG_FILTER + ["--exclude-from=NAMES"], no_local=True, files_from="*.o\n# a comment\n/d/k\nd/obj/***\n")
def told_rules_from_file(s, d): screened(s, d)

@told("-avv --delete --exclude=*.o --exclude=**/obj")
def told_rules_with_names(s, d): screened(s, d)

@told("-aq --debug=filter --exclude=*.o")
def untold_rules(s, d): screened(s, d)

@told("-a --debug=nosuch")
def unknown_debug_subject(s, d): basic(s)

@told("-a --debug=hash,time2,filter0,none")
def told_no_insides(s, d): basic(s)

@told("-a --debug=fuzzy -M--debug=fuzzy --fuzzy --no-whole-file")
def told_fuzzy(s, d): write(f"{s}/data-1.txt", text(50_000)); write(f"{d}/data-0.txt", text(49_000), T0 - 5)

@told("-rlt")
def told_special(s, d): basic(s); os.mkfifo(f"{s}/pipe")

@told("-rlt --info=nonreg0")
def untold_special(s, d): basic(s); os.mkfifo(f"{s}/pipe")

@told("-a --stats --delete", protocols=(30, 31))
def stats(s, d): outdated(s, d); os.mkfifo(f"{s}/pipe")

@told("-an --stats --delete")
def stats_dry(s, d): outdated(s, d)

@told("-a --info=stats")
def stats_short(s, d): outdated(s, d)

@told("-av --stats")
def stats_and_names(s, d): outdated(s, d)

@told("-a --progress")
def progress_names(s, d): outdated(s, d)

@told("-a --delete --log-file={W}/log")
def log_file(s, d): outdated(s, d)

@told("-av --delete --log-file={W}/log")
def log_file_and_names(s, d): outdated(s, d)

@told("-ai --delete --log-file={W}/log")
def log_file_and_changes(s, d): outdated(s, d)

@told("-aq --log-file={W}/log")
def log_file_quiet(s, d): outdated(s, d)

@told("-an --delete --log-file={W}/log")
def log_file_dry(s, d): outdated(s, d)

@told(["-a", "--delete", "--log-file={W}/log", "--log-file-format=%o %n%L"])
def log_file_format(s, d): outdated(s, d)

@told("-a --log-file={W}/log --log-file-format=")
def log_file_without_items(s, d): outdated(s, d)

@told("-a --log-file={W}/none/log")
def log_file_nowhere(s, d): outdated(s, d)

@told("-av8")
def raw_names(s, d): write(f"{s}/new\nline"); write(f"{s}/back\\#101"); sys.platform == "darwin" or write(os.fsdecode(f"{s}/bad".encode() + b"\xe9"))

@told("-a --stderr=all -v")
def told_on_stderr(s, d): outdated(s, d)

@told("-a --stop-after=5")
def stops_later(s, d): basic(s)

@told("-a --stop-after=0")
def stops_never(s, d): basic(s)

@told("-a --stop-at=1999-12-31T10:00")
def stops_in_the_past(s, d): basic(s)

@told("-a --stop-at=soon")
def stops_whenever(s, d): basic(s)

@told("-a --contimeout=5")
def connect_timeout_without_daemon(s, d): basic(s)

@told("-a --info=nosuch")
def unknown_subject(s, d): basic(s)


def summed(s, d): delta(s, d); basic(s); write(f"{d}/a.txt", "HELLO\n"); write(f"{d}/sub/b", "bee\n", T0 + 5, 0o600)

for name in ("xxh128", "xxh3", "xxh64", "xxhash", "md5", "md4", "sha1", "none", "xxh3,sha1", "none,md5", "sha1,none", "auto,md5", "xxh128,auto", "auto"):
    summed.__name__ = "sums_" + name.replace(",", "_"); scenario(f"-a --no-whole-file --checksum-choice={name}", protocols=(29, 30, 31))(summed)
    summed.__name__ += "_first"; scenario(f"-ac --no-whole-file --checksum-choice={name}", push_only=name.endswith("none"))(summed)

@scenario("-a --checksum-choice=md5,")
def sums_unfinished(s, d): basic(s)

def zipped(s, d): packed(s, d); write(f"{s}/noise", noise(400_000)); basic(s)

for name in ("lz4", "zstd", "zlib", "zlibx", "none", "auto"):
    zipped.__name__ = "zip_" + name; scenario(f"-az --no-whole-file --compress-choice={name}", protocols=(29, 30, 31))(zipped)

@scenario("-az --no-whole-file --compress-choice=lz4 --skip-compress=gz/mp[34]/txt")
def skip_compress_lz4(s, d): packed(s, d)

@scenario("-a --compress-choice=nosuch")
def zip_unknown(s, d): basic(s)

PACKED = ["-az", "--skip-compress=gz/mp[34]/txt"]

@scenario(PACKED + ["--zc=zlibx"])
def skip_compress(s, d): packed(s, d)

@scenario(PACKED + ["--zc=zlib"])
def skip_compress_zlib(s, d): packed(s, d)

@scenario(PACKED)
def skip_compress_without_effect(s, d): packed(s, d)

def packed(s, d):
    delta(s, d)
    for i, n in enumerate(("a.gz", "b.MP4", "c.txt", "d.dat", "empty.gz")): write(f"{s}/{n}", b"" if n.startswith("e") else noise(150_000, i) + text(200_000))
    write(f"{d}/a.gz", noise(150_000, 0) + text(120_000) + b"!" * 5000, T0 - 5)

@scenario("-az --compress-threads=1")
def one_thread(s, d): basic(s)

def big(s, d):
    write(f"{s}/big", text(18_000_000)); write(f"{s}/small", text(9_000), T0 + 1); write(f"{s}/noise", noise(6_000_000)); basic(s)
    write(f"{s}/edited", text(9_000_000, 3) + b"end"); write(f"{d}/edited", b"start" + text(9_000_000, 3), T0 - 9)

@scenario("-az --zt=4 --no-whole-file")
def threads(s, d): big(s, d)

@scenario("-az --zc=zlib --zt=3 --no-whole-file")
def threads_zlib(s, d): big(s, d)

@scenario("-az --zc=zlibx --zt=3 --no-whole-file")
def threads_zlibx(s, d): big(s, d)

@scenario("-a --max-alloc=2M")
def memory_limit(s, d): basic(s)

@scenario("-a --max-alloc=0")
def memory_unlimited(s, d): basic(s)

@scenario("-a --max-alloc=1000")
def memory_limit_too_low(s, d): basic(s)

# On a Mac the side that gives up may be gone before its reason is read, in stock rsync too.
# There, too, it may be gone too soon to say with which status.
@scenario("-a --no-whole-file -B 64 --max-alloc=1M", linux=True, any_failure=True)
def memory_limit_reached(s, d): write(f"{s}/f", noise(12_000_000)); write(f"{d}/f", noise(12_000_000, 2), T0 - 9)

@told("-av --outbuf=B")
def output_in_blocks(s, d): outdated(s, d)

@told("-av --outbuf=x")
def output_somehow(s, d): basic(s)


# ---- numbers and lists

def sized(s, d):
    for n in (0, 1, 2, 998, 999, 1000, 1001, 1002, 1022, 1023, 1024, 1025, 1026, 1499, 1500, 1501, 1535, 1536, 1537, 2047, 2048, 2049): write(f"{s}/{n}", b"x" * n)

def with_size(value):
    def setup(s, d): sized(s, d)
    setup.__name__ = "size_" + re.sub("[^A-Za-z0-9]", lambda m: {"-": "minus", "+": "plus", ".": "_"}.get(m[0], "x"), value); scenario(["-r", f"--max-size={value}"], push_only=True)(setup)

for value in ("1K", "1kb", "1KiB", "1kib", "1K-1", "1K+1", "1KB-1", "1KB+1", "1KiB+1", "1.5K", "1.5kb", "1.5KiB-1", "1500b", "0", "1P", "1Kx", "K", "", "1K-2", "1 K", "1e3", "-1", "2k+1"): with_size(value)

def huge(s, d): sized(s, d); write(f"{s}/million", b"y" * 1234567); write(f"{s}/sub/half", b"z" * 999996)

def with_level(level):
    new = dict(since=(3, 5, 2)) if "-h" in level.replace("--no-h", "") else {}
    def stats(s, d): huge(s, d)
    def lines(s, d): huge(s, d)
    stats.__name__ = "numbers" + re.sub("[^a-z]+", "_", level); lines.__name__ = stats.__name__ + "_formatted"
    told(f"-r --stats {level} --no-inc-recursive".split(), **new)(stats); told(["-r", *level.split(), "--out-format=%l %'l %12'l %n"], **new)(lines)

for level in ("", "-h", "-hh", "-hhh", "--no-h", "--no-h -h"): with_level(level)

@told(["-r", "--out-format=%l %''l %'''l %12''l %n"], since=(3, 5, 2))
def numbers_formatted_in_units(s, d): huge(s, d)

@scenario("-a --modify-window=-1", protocols=(30, 31))
def nanoseconds(s, d):
    for n, a, b in (("same", 5, 5), ("other", 5, 6), ("newer", 7, 6), ("later", 5, 10**9 + 5)):
        write(f"{s}/{n}", n); write(f"{d}/{n}", n); os.utime(f"{s}/{n}", ns=(T0 * 10**9 + a,) * 2); os.utime(f"{d}/{n}", ns=(T0 * 10**9 + b,) * 2)

@scenario("-au --modify-window=-1")
def nanoseconds_newer(s, d): nanoseconds(s, d)

def with_compression(options, **kw):
    def setup(s, d): compressed_delta(s, d); write(f"{s}/words", b" ".join(b"%d" % (i * i % 7919) for i in range(90000)))
    setup.__name__ = "zipped" + re.sub("[^a-z0-9]+", "_", options.replace("=-", "_minus")); told(f"-a --no-whole-file --debug=nstr {options}", **kw)(setup)

for level in ("", "0", "-1", "-7", "-200000", "1", "6", "9", "10", "19", "30"):
    with_compression(f"-z --compress-level={level}")
    for name in ("zlib", "zlibx", "zstd", "lz4"): with_compression(f"--zc={name} --zl={level}")
for options in ("-zz", "-zzz", "-z --no-z", "-z --no-z -z", "--zc=zstd --no-z", "--no-z --zc=zstd", "--zc=zlib --no-z -z", "--zc=none -z", "-z --zc=none", "--zc=none --zl=5", "--zl=5 --zc=none", "--zc=none --no-z --zl=5",
                "--zl=5 --no-z", "--zl=5 --zc=auto", "-z --zc=auto", "--zc=auto", "--old-compress --no-z", "--old-compress --zc=auto", "--new-compress", "--zl=x", "--zl=-", "--no-old-compress", "--no-new-compress", "--no-zl"): with_compression(options)
for level in ("0", "12", "-1", "3"): with_compression(f"-z --zl={level} --protocol=29")

def with_window(size):
    def setup(s, d):
        for k in range(-7, 8): write(f"{s}/{k}", "ours", T0 + k, 0o600); write(f"{d}/{k}", "them", T0)
    setup.__name__ = f"window_{size}".replace("-", "minus"); told(f"-au --modify-window={size} --info=skip")(setup)

for size in (-3, -1, 0, 1, 5): with_window(size)

@scenario("-a --timeout=30 --no-timeout --bwlimit=9 --no-bwlimit --contimeout=4 --no-contimeout --delete --max-delete=-1 --info=name,,del --debug=")
def taken_back(s, d): basic(s); write(f"{d}/gone")

def with_mistake(option):
    def setup(s, d): basic(s)
    setup.__name__ = "refused" + re.sub("[^a-zA-Z0-9]+", "_", option); scenario(["-ab", option], push_only=True, any_failure=True)(setup)

for option in ("--block-size=200000", "--usermap=", "--suffix=a/b", "--suffix=", "--files-from=", "--password-file=NAMES", "--block-size=1M"): with_mistake(option)


# ---- what is somewhere else, and what is in the way

def elsewhere(s, d):
    """Everything there is, as it is in another directory, or with another mode, time or contents."""
    prev = f"{os.path.dirname(d)}/prev"
    for how in ("same", "mode", "time", "text", "here", "stale"):
        for root in (s, prev):
            other = root == prev
            write(f"{root}/{how}/f", "right" if how != "text" or not other else "wrong", T0 + 7 * (how == "time" and other), 0o600 if how == "mode" and other else 0o644)
            write(f"{root}/{how}/in/g", "g"); os.chmod(f"{root}/{how}/in", 0o700 if how == "mode" and other else 0o755)
            os.symlink("a" if how != "text" or not other else "b", f"{root}/{how}/l"); os.mkfifo(f"{root}/{how}/p", 0o600 if how == "mode" and other else 0o640); os.utime(f"{root}/{how}/p", (T0, T0))
            for n in ("one", "two"): os.link(f"{root}/{how}/f", f"{root}/{how}/{n}")
    write(f"{d}/here/f", "right"); write(f"{d}/here/one", "right"); write(f"{d}/stale/f", "old", T0 - 9, 0o640); os.symlink("old", f"{d}/stale/l"); os.makedirs(f"{d}/stale/in")

def with_elsewhere(kind, options):
    def setup(s, d): elsewhere(s, d); settle(f"{os.path.dirname(d)}/prev")
    setup.__name__ = f"elsewhere_{kind}{options.replace(' ', '')}".replace("-", "_"); told(f"{options} -i --{kind}-dest=../prev", no_dir_times="t" not in options and "a" not in options)(setup)

for kind in ("link", "copy", "compare"):
    # Without -H, "one" and "two" are files like any other. With it, stock rsync hangs now and then when it has only some of the names.
    for options in ("-a", "-r", "-rt", "-rlD", "-a -ii", "-rlt --checksum", "-a --size-only", "-aI"): with_elsewhere(kind, options)

def linked_group(there):
    """Three names of one file. `there` says how each is at the destination: newer, older, right or absent."""
    def setup(s, d):
        write(f"{s}/a", "source", T0)
        for n in "bc": os.link(f"{s}/a", f"{s}/{n}")
        for n, how in zip("abc", there):
            if how != "-": write(f"{d}/{n}", {"n": "newer!!", "o": "old", "r": "source"}[how], T0 + {"n": 50, "o": -50, "r": 0}[how])
    return setup

for there in ("n--", "nr-", "no-", "-n-", "--n", "nnn", "o--", "-o-", "r--", "rrr", "-r-", "rn-", "r-n", "rnn", "ron", "-rn"):
    for name, options in (("update", "-aHu"), ("ignore_existing", "-aH --ignore-existing"), ("existing", "-aH --existing"), ("too_big", "-aH --max-size=2"), ("removing", "-aH --remove-source-files")):
        setup = linked_group(there); setup.__name__ = f"group_{name}_{there.replace('-', '_')}"; setup.compare_source = True; scenario(options)(setup)

@scenario("-aH --compare-dest=../prev")
def group_elsewhere(s, d): linked_group("---")(s, d); linked_group("---")(f"{os.path.dirname(d)}/prev", d)

def in_the_way(s, d):
    write(f"{s}/dir/f", "f"); write(f"{s}/dir/in/g", "g"); write(f"{d}/dir", "a file"); write(f"{s}/file", "f"); write(f"{d}/file/in/g", "g"); os.symlink("q", f"{s}/link"); write(f"{d}/link/k", "k"); os.mkfifo(f"{s}/pipe"); os.makedirs(f"{d}/pipe")
    os.symlink("q", f"{s}/link2"); os.makedirs(f"{d}/link2"); write(f"{s}/through/f", "f"); os.makedirs(f"{d}/real"); os.symlink("real", f"{d}/through")

for name, options in (("plain", "-a"), ("dry", "-an"), ("delete", "-a --delete"), ("delete_dry", "-an --delete"), ("force_dry", "-an --force"), ("protected", "-an --delete --exclude=k"), ("backup", "-ab"), ("backup_delete", "-ab --delete"), ("existing", "-a --existing")):
    setup = lambda s, d: in_the_way(s, d); setup.__name__ = "in_the_way_" + name; setup.no_dir_times = True; scenario(options)(setup)

def crowded(s, d): write(f"{s}/y"); write(f"{d}/y/in"); write(f"{s}/z"); write(f"{d}/z/q/in"); write(f"{s}/e"); os.makedirs(f"{d}/e"); os.symlink("q", f"{s}/l"); write(f"{d}/l/one"); write(f"{d}/l/two"); write(f"{d}/zz")
for most in range(8):
    for name, options in (("force", "-a --force"), ("delete", "-a --delete"), ("dry", "-an --delete")):
        setup = lambda s, d: crowded(s, d); setup.no_dir_times = True; setup.__name__ = f"in_the_way_{name}_at_most_{most}"; scenario(f"{options} --max-delete={most}")(setup)

# Stock rsync gives the file that stays the time of the directory that couldn't be made.
@scenario("-a --ignore-existing", itemize=False)
def in_the_way_ignored(s, d): in_the_way(s, d); os.remove(f"{d}/dir"); os.mkdir(f"{d}/dir")
in_the_way_ignored.no_dir_times = in_the_way_ignored.no_link_times = True

@scenario("-rlD")
def without_modes(s, d):
    """Pipes keep the mode of what they replace, files don't."""
    for n, make in (("link", lambda p: os.symlink("x", p)), ("file", lambda p: write(p, "x", mode=0o604)), ("pipe", lambda p: os.mkfifo(p, 0o604))): os.mkfifo(f"{s}/p.{n}", 0o640); make(f"{d}/p.{n}"); write(f"{s}/f.{n}", "f", mode=0o640); make(f"{d}/f.{n}")

@scenario("-r")
def inherits_group(s, d): write(f"{s}/a/b/f"); os.makedirs(f"{d}/x"); os.chmod(d, 0o2755); write(f"{s}/x/y/f"); os.chmod(f"{d}/x", 0o2775)
inherits_group.no_dir_times = True

@scenario("-rtb --backup-dir=../kept --delete")
def backup_directories(s, d):
    for n, mode in (("a", 0o700), ("a/b", 0o1777), ("gone", 0o750)): write(f"{d}/{n}/f", "old", T0 - 9); os.chmod(f"{d}/{n}", mode)
    write(f"{s}/a/f", "new"); write(f"{s}/a/b/f", "new")

# With --no-dirs, a stock client refuses names that it asked for itself.
NAMED = "a/\nfile/\nlnk/\ndeep/er/\n#not a comment\n;nor this\nabsent/\n"
def named(s, d): write(f"{s}/a/f"); write(f"{s}/a/b/g"); write(f"{s}/file"); write(f"{s}/target/t"); os.symlink("target", f"{s}/lnk"); write(f"{s}/deep/er/h"); write(f"{s}/#not a comment"); write(f"{s}/;nor this")
for name, options in (("relative", "-lt"), ("flat", "-lt --no-R"), ("recursive", "-ltr"), ("flat_recursive", "-ltr --no-R"), ("no_dirs", "-lt --no-dirs"), ("no_dirs_flat", "-lt --no-dirs --no-R")):
    setup = lambda s, d: named(s, d); setup.__name__ = "names_with_slash_" + name; scenario(options + " --files-from=NAMES", files_from=NAMED if "no_dirs" not in name else NAMED.replace("#not a comment\n;nor this\n", ""), push_only="no_dirs" in name)(setup)

# When it sends with -R, brsync makes the whole list at once, and a stock client says so.
def from_root(s, d): write(f"{s}/a/f"); write(f"{s}/a/b/g"); os.symlink("f", f"{s}/a/l")
for name, options in (("all", "-aR"), ("contents", "-dRl"), ("skipped", "-R"), ("excluded", "-aR --exclude=/a"), ("not_implied", "-aR --no-implied-dirs"), ("verbose", "-aRv --no-i")):
    setup = lambda s, d: from_root(s, d); setup.sources = lambda s: [f"{s}/a/"]; setup.__name__ = "from_root_" + name; told(options + ("" if "v" in options else " -i"), push_only="v" in options)(setup)

@scenario("-a --modify-window=0 -zz --protocol=28")
def itemized_before_29(s, d): basic(s); write(f"{d}/a.txt", "old", T0 - 5); write(f"{s}/turned/x"); write(f"{d}/turned", "file")

for name, options in (("fuzzy", "-ay"), ("prune", "-am"), ("several_dirs", "-a --link-dest=../x --link-dest=../y"), ("merge", "-aF"), ("negated", "-a --filter=-!_*.o"), ("acls", "-aA"), ("xattrs", "-aX")):
    setup = lambda s, d: basic(s); setup.__name__ = "too_old_for_" + name; scenario(options + " --protocol=28", linux=name in ("acls", "xattrs"), no_local=name in ("acls", "xattrs"))(setup)

def labelled(s, d):
    write(f"{s}/f", "f"); write(f"{d}/f", "f")
    for n, v in (("a", b"1"), ("ab", b"2"), ("b", b"3")): os.setxattr(f"{s}/f", "user." + n, v)
    for n, v in (("a", b"old"), ("old", b"5")): os.setxattr(f"{d}/f", "user." + n, v)

for name, rules in (("exclude", "-x_user.a*"), ("negated", "-x!_user.b"), ("receiver", "-xr_*"), ("sender", "-xs_*"), ("protect", "Px_user.old"), ("hide", "Hx_user.a"), ("include", "+x_user.a,-x_*"), ("anchored", "-x_/user.a"), ("leaf", "-x_a"), ("perishable", "-xp_user.a"), ("deleting", "-xr_user.old")):
    setup = lambda s, d: labelled(s, d); setup.__name__ = "xattr_rule_" + name; scenario(["-aX", *(["--delete"] if name == "deleting" else []), *("--filter=" + r for r in rules.split(","))], linux=True)(setup)

@scenario("-a --inplace --no-whole-file")
def in_place_read_only(s, d): delta(s, d); [os.chmod(f"{b}/{f}", 0o444) for b, _, fs in os.walk(d) for f in fs]

@scenario("-ab --backup-dir=.kept --delete-delay")
def delayed_and_kept(s, d): basic(s); write(f"{d}/.kept/old/x"); write(f"{d}/a.txt", "old", T0 - 9); write(f"{d}/gone/y"); write(f"{d}/sub/z")

for name, options in (("dirlinks", "-aXk"), ("unsafe", "-aX --copy-unsafe-links"), ("all", "-aXL"), ("unsafe_acls", "-aA --copy-unsafe-links")):
    def setup(s, d):
        out = f"{os.path.dirname(d)}/out"; write(f"{s}/real/f"); write(f"{out}/o"); os.symlink("real", f"{s}/dl"); os.symlink(out, f"{s}/ol"); os.symlink(f"{out}/o", f"{s}/of"); os.symlink("real/f", f"{s}/fl")
        for p in (f"{s}/real", f"{s}/real/f", out, f"{out}/o"): os.setxattr(p, "user.k", b"v")
    setup.__name__ = "followed_with_attributes_" + name; scenario(options, linux=True)(setup)

# Nothing of what was asked for comes, and nothing else either.
for name, options in (("at_once", "-r --no-i-r"), ("in_pieces", "-r"), ("links", "-rH")):
    def setup(s, d, links=name == "links"):
        for n in ("only", "x/one", "x/two"): write(f"{s}/{n}", "secret", mode=0)
        if links: [os.link(f"{s}/only", f"{s}/{n}") for n in ("another", "x/three")]
    setup.__name__ = "unreadable_" + name; scenario(options, unprivileged=True)(setup)

def not_below(s, d): write(f"{s}/f"); os.makedirs(f"{s}/x"); write(f"{d}/x/keep"); write(f"{d}/x/in/keep"); write(f"{d}/gone"); write(f"{d}/{os.path.basename(s)}/x/keep")

@scenario("-rlt --delete", protocols=True)
def sorts_before_root(s, d):
    for n in ("-x", "+", "#h", "a"): write(f"{s}/{n}/f"); write(f"{d}/{n}/gone"); write(f"{d}/{n}/in/gone")

for name, options in (("contents", "-dlt --delete"), ("excluded", "-dt --delete-excluded --exclude=zz"), ("itself", "-dt --delete")):
    setup = lambda s, d: not_below(s, d); setup.__name__ = "not_below_" + name
    if name == "itself": setup.sources = lambda s: [s]
    scenario(options, protocols=True)(setup)

for name, options in (("all", "-aL"), ("dirlinks", "-ak"), ("unsafe", "-a --copy-unsafe-links"), ("none", "-a")):
    def setup(s, d): write(f"{s}/f"); os.symlink("f", f"{s}/l"); os.symlink("/etc/hosts", f"{s}/u"); write(f"{s}/x/g"); os.symlink("x", f"{s}/dl"); os.symlink("none", f"{s}/z")
    setup.__name__ = "followed_and_removed_" + name; setup.compare_source = True; scenario(options + " --remove-source-files", itemize=False)(setup)

@scenario("-a --remove-source-files -kK", itemize=False)
def removed_by_another_name(s, d): write(f"{s}/real/f"); os.symlink("real", f"{s}/again")

def labelled_deep(s, d):
    for n in ("f", "sub/f", "sub/in/f", "other/f"):
        write(f"{s}/{n}", "f")
        for k in "ab": os.setxattr(f"{s}/{n}", "user." + k, b"1")
    write(f"{s}/sub/.f", "-x user.a\n")

@scenario(["-aX", "-f", ": .f"], linux=True)
def xattr_rule_in_a_directory(s, d): labelled_deep(s, d)

for line in ("- *.o", "*.o", "+ a.o\n*.o", "*.o\n!\nc", "# c\n*.o", "-*.o", "P a.o", "exclude *.o"):
    for kind in (":-", ":+", ":n-", ":-w", ":C", ".-", "exclude-from"):
        def setup(s, d, line=line, kind=kind):
            for n in ("a.o", "b.o", "- x.o", "+ a.o", "c", "sub/a.o", "sub/c"): write(f"{s}/{n}")
            write(f"{s}/{'.cvsignore' if kind == ':C' else '.f'}", line + "\n")
        setup.__name__ = "patterns_only_" + re.sub("[^A-Za-z0-9]+", lambda m: "_" + "".join(f"{ord(c):x}" for c in m[0]) + "_", kind + line)
        scenario(["-a", f"--exclude-from={{W}}/src/.f" if kind == "exclude-from" else f"--filter={kind} {{W}}/src/.f" if kind == ".-" else f"--filter={kind}" if kind == ":C" else f"--filter={kind} .f"], push_only=True)(setup)

for there in ("o--", "-o-", "nr-", "nnn", "-r-", "rn-", "r-n", "rnn"):
    setup = linked_group(there); setup.__name__ = f"group_append_{there.replace('-', '_')}"; scenario("-aH --append")(setup)

@scenario("-rt --usermap=0:7 --groupmap=0:7 --no-o --no-g", linux=True, root=True)
def maps_taken_back(s, d): basic(s)

TWICE = "a\na/b/c/one\na/b/c/two\na/b/three\na/b/c/one\nx\na/b\n"
for name, options in (("named", ""), ("named_deep", "-r"), ("pruned", "-rm --no-R")):
    def setup(s, d): [write(f"{s}/{n}", n) for n in ("a/b/c/one", "a/b/c/two", "a/b/three", "x")]; os.makedirs(f"{s}/a/empty")
    setup.__name__ = "counts_" + name; told(f"-ai --stats --files-from=NAMES {options}", files_from=TWICE)(setup)

@told("-rmi --stats")
def counts_empty(s, d): write(f"{s}/c/f"); os.makedirs(f"{s}/a/b")

# The files end up right without a single match, but everything is sent again.
for name in ("md4", "md5", "sha1", "xxh64", "xxh3", "xxh128", "md5,md4", "md4,md5", "auto"):
    setup = lambda s, d: delta(s, d); setup.__name__ = "matches_with_" + name.replace(",", "_"); told(f"-a --stats --no-whole-file --checksum-choice={name}", protocols=(29, 30, 31), no_local=True)(setup)

def named_twice(s, d):
    write(f"{s}/h/f"); write(f"{s}/h/q/g"); write(f"{s}/t"); write(f"{d}/h/x"); write(f"{d}/h/q/x"); write(f"{d}/k"); os.symlink("h", f"{s}/l")
for number, names in enumerate(("h", "h/", "h/f\nh", "h\nh/f", "h/f\nh/", "h/q\nh", "h\nh/q/g", "h/f", "h/q/g", ".", "t\n.", "l/", "l/f\nl")):
    for name, options in (("deep", "-rlt --delete"), ("shallow", "-dlt --delete"), ("flat", "-rlt --delete --no-R"), ("before", "-rlt --delete-before")):
        setup = lambda s, d: named_twice(s, d); setup.__name__ = f"named_twice_{name}_{number}"; scenario(options + " --files-from=NAMES", files_from=names + "\n", push_only=name == "before")(setup)

# A symlink and what it leads to, by one name.
def both_ways(s, d): write(f"{s}/a/f"); write(f"{s}/b/g"); os.symlink("../b", f"{s}/a/l"); os.symlink("b", f"{s}/m"); write(f"{s}/z")
for number, names in enumerate(("a/l/\na", "a\na/l/", "a/l/g\na", "m/\nm", "m\nm/", "m/g\nm", "a/l/\na/l\nz")):
    for name, options in (("", "-rt"), ("_kept", "-rlt"), ("_flat", "-dlt"), ("_delete", "-rlt --delete")):
        setup = lambda s, d: both_ways(s, d); setup.__name__ = f"both_ways{name}_{number}"; scenario(options + " --files-from=NAMES", files_from=names + "\n", protocols=(28, 31) if name == "_kept" else False)(setup)

for name, where in (("nothing", "none"), ("a_file", "t")):
    setup = lambda s, d: named_twice(s, d); setup.sources = lambda s, where=where: [f"{s}/{where}"]; setup.__name__ = "names_from_" + name; scenario("-r --files-from=NAMES", files_from="h\n", push_only=True, any_failure=True)(setup)

# The other names of a file say little in a list, and what comes next is compared with what they have.
def after_other_names(s, d):
    for n, seen in (("a", 7), ("b", 9), ("d", 7), ("e", 9), ("g", 9), ("i", 7)): write(f"{s}/{n}", n, T0 + seen)
    os.link(f"{s}/a", f"{s}/c"); os.link(f"{s}/b", f"{s}/f"); os.link(f"{s}/a", f"{s}/h")
    for n, seen in (("a", 7), ("b", 9), ("d", 7), ("e", 9), ("g", 9), ("i", 7)): os.utime(f"{s}/{n}", (T0 - seen, T0 + seen))
for name, options in (("", "-aHU"), ("_at_once", "-aHU --no-i-r")):
    setup = lambda s, d: after_other_names(s, d); setup.__name__ = "after_other_names" + name; scenario(options, protocols=(30, 31), atimes=True)(setup)

def nodes_after_other_names(s, d):
    os.makedirs(s, exist_ok=True)
    for n, major, minor in (("a", 1, 3), ("b", 5, 0), ("d", 1, 5), ("e", 5, 1), ("g", 5, 2), ("i", 1, 7)): os.mknod(f"{s}/{n}", stat.S_IFCHR | 0o600, os.makedev(major, minor))
    os.link(f"{s}/a", f"{s}/c"); os.link(f"{s}/b", f"{s}/f"); os.link(f"{s}/a", f"{s}/h")
    # And back to the one before, with pipes in between.
    os.mkfifo(f"{s}/n"); os.link(f"{s}/n", f"{s}/p")
    for n, major, minor in (("j", 5, 3), ("l", 5, 4), ("o", 5, 5), ("q", 5, 6), ("s", 1, 8)): os.mknod(f"{s}/{n}", stat.S_IFCHR | 0o600, os.makedev(major, minor))
    os.link(f"{s}/a", f"{s}/k"); os.link(f"{s}/a", f"{s}/r")
for name, options in (("", "-aH"), ("_at_once", "-aH --no-i-r")):
    setup = lambda s, d: nodes_after_other_names(s, d); setup.__name__ = "nodes_after_other_names" + name; scenario(options, protocols=True, root=True, itemize=False)(setup)

# Reading a file for one of its names is no access for the others.
@scenario("-aU", atimes=True)
def atimes_of_other_names(s, d):
    for k in range(40): write(f"{s}/d{k:02}/f", noise(3000 + k)); os.utime(f"{s}/d{k:02}/f", (T0 - k, T0 + k)); os.makedirs(f"{s}/e{k:02}"); os.link(f"{s}/d{k:02}/f", f"{s}/e{k:02}/g")

def alike_elsewhere(s, d, here=False):
    p = os.path.dirname(d) + "/prev"
    for n in ("chapter-one", "x/chapter-two", "x/moved"): write(f"{s}/{n}", text(60_000, n)); write(f"{p}/{n}.old", text(60_000, n)[:-5000], T0 - 50)
    write(f"{p}/x/twin", text(60_000, "x/moved")); os.unlink(f"{p}/x/moved.old"); os.makedirs(f"{d}/x")
    if here: write(f"{d}/x/chapter-twoo", text(60_000, "x/chapter-two")[:-900], T0 - 60)
for kind in ("link", "copy", "compare"):
    for name, options in (("", "-yy"), ("_once", "-y"), ("_undone", "-yy --no-y -y")):
        for here in (False, True): setup = lambda s, d, here=here: alike_elsewhere(s, d, here); setup.__name__ = f"alike_{kind}{name}{'_and_here' * here}"; told(f"-a {options} --no-whole-file --stats --{kind}-dest=../prev")(setup)

# What is in the way of a name whose file has others. The names of one that waited are told about differently.
IN_THE_WAY = {"nothing": lambda p, s: None, "link": lambda p, s: os.symlink("q", p), "dir": lambda p, s: os.mkdir(p), "same": lambda p, s: shutil.copy2(f"{s}/a", p), "other": lambda p, s: write(p, "x")}

def names_of_one(s, d, first, second):
    write(f"{s}/a", "contents"); os.link(f"{s}/a", f"{s}/b"); os.makedirs(d, exist_ok=True); IN_THE_WAY[first](f"{d}/a", s); IN_THE_WAY[second](f"{d}/b", s)
for first in IN_THE_WAY:
    for second in IN_THE_WAY:
        for name, options in (("", "-aH"), ("_dry", "-aHn"), ("_later", "-aH --delay-updates")):
            setup = lambda s, d, first=first, second=second: names_of_one(s, d, first, second); setup.__name__ = f"linked_over_{first}_{second}{name}"; scenario(options, push_only=name != "")(setup)

def other_names_elsewhere(s, d, names):
    p = os.path.dirname(d) + "/prev"; names_of_one(s, d, "other", "nothing"); os.makedirs(p); [shutil.copy2(f"{s}/a", f"{p}/{n}") for n in names]
for names in ("b", "ab"):
    for how in ("copy", "link"):
        setup = lambda s, d, names=names: other_names_elsewhere(s, d, names); setup.__name__ = f"linked_{how}_elsewhere_{names}"; scenario(f"-aH --{how}-dest=../prev")(setup)

# With --update, a newer file is still made a link if an older one of its names came before it.
AGES = {"none": None, "same": T0, "old": T0 - 9, "new": T0 + 9}
def aged_names(s, d, ages):
    write(f"{s}/a", "contents"); os.makedirs(d, exist_ok=True)
    for n in "bc": os.link(f"{s}/a", f"{s}/{n}")
    for n, age in zip("abc", ages):
        if AGES[age]: write(f"{d}/{n}", "contents" if age == "same" else "x", AGES[age])
for ages in itertools.product(AGES, repeat=3):
    if sum(a in ("old", "new") for a in ages) > 1 or ages == ("old", "same", "same"):
        for name, options in (("", "-aHu --no-i-r"), ("_window", "-aHu --no-i-r --modify-window=1")):
            setup = lambda s, d, ages=ages: aged_names(s, d, ages); setup.__name__ = "aged_names_" + "_".join(ages) + name; scenario(options, push_only=True)(setup)

def dotted_path(s, d): write(f"{s}/a/f"); write(f"{s}/b"); settle(s); os.makedirs(d, exist_ok=True); os.utime(d, (T0 - 9, T0 - 9))
for number, tail in enumerate(("./a", "././a", "./././a", "././a/f", "./a/", "a/././f", "././", "a/./f")):
    for name, options in (("", "-aR"), ("_ruled", "-aR --exclude=*"), ("_some", "-aR --include=a/ --include=f --exclude=*")):
        setup = lambda s, d: dotted_path(s, d); setup.sources = lambda s, tail=tail: [f"{s}/{tail}"]; setup.__name__ = f"dotted_path{name}_{number}"; scenario(options, push_only=name != "")(setup)

for number, tail in enumerate(("./a", "././a", "./b")):
    setup = lambda s, d: dotted_path(s, d); setup.sources = lambda s, tail=tail: [f"{s}/{tail}"]; setup.__name__ = f"dotted_path_unimplied_{number}"; scenario("-aR --no-implied-dirs", protocols=(28, 29, 31))(setup)

# Whatever comes alone takes the name of a destination that isn't there, unless that ends in a slash.
def plainly(s, d):
    write(f"{s}/f"); write(f"{s}/g"); write(f"{s}/one/f"); write(f"{s}/two/f"); write(f"{s}/two/g"); os.makedirs(f"{s}/empty"); os.symlink("two", f"{s}/link"); write(f"{d}/there", "old")
    settle(s); os.makedirs(f"{d}/prev"); subprocess.run(["cp", "-a", f"{s}/two/f", f"{d}/prev/f"], check=True)
for number, options in enumerate(("-v", "-rv", "-dv", "-nv", "-anv", "-av --mkpath", "-anv --mkpath", "-rmv", "-aiv --link-dest=../prev", "-aniv --link-dest=../prev")):
    for where, target in (("new", "new"), ("into", "new/"), ("deep", "new/deep"), ("deep_into", "new/deep/"), ("there", "there")):
        for what, sources in (("file", ("f",)), ("files", ("f", "g")), ("dir", ("two",)), ("inside", ("two/",)), ("empty", ("empty",)), ("nothing", ("empty/",)), ("link", ("link",)), ("mixed", ("f", "empty"))):
            setup = lambda s, d: plainly(s, d); setup.sources = lambda s, sources=sources: [f"{s}/{x}" for x in sources]; setup.target = lambda d, target=target: f"{d}/{target}"
            setup.__name__ = f"plainly_{number}_{what}_{where}"; told(options, push_only=what in ("files", "mixed") or number > 2, any_failure=True)(setup)

for number, options in enumerate(("--max-size=0", "--existing", "--exclude=f", "-n", "-t")):
    setup = lambda s, d: dotted_path(s, d); setup.sources = lambda s: [f"{s}/./a/f"]; setup.__name__ = f"unimplied_{number}"; scenario("-R --no-implied-dirs " + options, no_dir_times=True)(setup)

# Rules from the directories above, and what they mean for what is named and for what is in it.
def ruled_above(s, d, body, where): [write(f"{s}/top/{n}") for n in ("f", "g", "x/f", "x/g")]; write(f"{s}/{where}/.rules", body)
for number, rule in enumerate(("dir-merge /.rules", "dir-merge .rules", "dir-merge,n /.rules")):
    for where in (".", "top", "top/x"):
        for what, body in (("f", "- f\n"), ("all", "- *\n"), ("dir", "- x/\n"), ("top", "- top\n")):
            for name, sources in (("file", ("top/f",)), ("inside", ("top/",)), ("dir", ("top",)), ("both", ("top/f", "top/x"))):
                setup = lambda s, d, body=body, where=where: ruled_above(s, d, body, where); setup.sources = lambda s, sources=sources: [f"{s}/{x}" for x in sources]
                setup.__name__ = f"ruled_above_{number}_{what}_{name}_{where.replace('/', '_').replace('.', 'above')}"; scenario(["-r", f"--filter={rule}"], push_only=True)(setup)

# The rules of a directory that's skipped don't matter.
def ruled_badly(s, d): write(f"{s}/.rules", "nonsense\n"); write(f"{s}/f")
for number, options in enumerate(("-v", "-t", "-vR", "-r")):
    setup = lambda s, d: ruled_badly(s, d); setup.__name__ = f"ruled_badly_{number}"; told(["--filter=: .rules", options], any_failure=True)(setup)

def delayed_from_elsewhere(s, d):
    p = os.path.dirname(d) + "/prev"; write(f"{s}/c", noise(4000)); write(f"{s}/z", noise(4000, 2)); os.makedirs(f"{s}/a"); os.link(f"{s}/c", f"{s}/a/x"); write(f"{s}/b", "b"); os.link(f"{s}/b", f"{s}/y")
    for n in ("c", "z", "b"): os.makedirs(p, exist_ok=True); shutil.copy2(f"{s}/{n}", f"{p}/{n}")
    write(f"{p}/a/x", "other", T0 - 9); write(f"{p}/y", "other", T0 - 9)
for number, options in enumerate(("-rH", "-aH", "-a", "-aH --no-i-r", "-a --remove-source-files", "-aH -b")):
    for kind in ("copy", "compare", "link"):
        if kind == "compare" and "H" in options and "no-i-r" not in options: continue
        setup = lambda s, d: delayed_from_elsewhere(s, d); setup.compare_source = "remove" in options; setup.__name__ = f"delayed_from_elsewhere_{number}_{kind}"; scenario(f"{options} --delay-updates --{kind}-dest=../prev", itemize=kind != "compare")(setup)

def several_tops(s, d): write(f"{s}/a/f"); write(f"{s}/b/c/f"); write(f"{d}/a/gone"); write(f"{d}/b/c/gone"); write(f"{d}/b/gone")
for when in ("during", "before", "after", "delay"):
    for name, options in (("told", "-a -vv"), ("asked", "-a --debug=del -M--debug=del"), ("dry", "-an -vv"), ("shallow", "-dlt -vv"), ("relative", "-aR -vv")):
        for number, sources in enumerate((("",), ("a", "b"), ("a/", "b"), ("b/c",))):
            setup = lambda s, d: several_tops(s, d); setup.sources = lambda s, sources=sources: [f"{s}/{x}" for x in sources]; setup.__name__ = f"tops_{when}_{name}_{number}"; told(f"{options} --delete-{when}", push_only=number > 0 or name == "relative")(setup)

def without_referent(s, d): write(f"{s}/a/f"); write(f"{s}/b/f"); os.symlink("nowhere", f"{s}/a/bad")
for name, options in (("during", "-aL --delete"), ("before", "-aL --delete-before"), ("after", "-aL --delete-after"), ("ignored", "-aL --delete --ignore-errors")):
    for there in (False, True):
        def setup(s, d, there=there):
            without_referent(s, d)
            if there: write(f"{d}/a/extra"); write(f"{d}/b/f")
        setup.__name__ = f"without_referent_{name}{'_there' * there}"; told(options + " --no-i-r -v", any_failure=True)(setup)

# With --ignore-existing, whatever has one of the names leaves the other to be made.
for first, second in (("nothing", "link"), ("nothing", "other"), ("nothing", "dir"), ("link", "nothing"), ("other", "nothing"), ("dir", "nothing")):
    for kind in ("compare", "copy", "link"):
        for names in ("", "b" if first != "nothing" else ""):
            def setup(s, d, first=first, second=second, names=names):
                p = os.path.dirname(d) + "/prev"; names_of_one(s, d, first, second); os.makedirs(p); [shutil.copy2(f"{s}/a", f"{p}/{n}") for n in names]
            setup.__name__ = f"linked_ignoring_{kind}_{first}_{second}{'_there' * bool(names)}"; scenario(f"-aH --ignore-existing --{kind}-dest=../prev")(setup)

def linked_already(s, d): hard_links(s, d); subprocess.run(["cp", "-a", f"{s}/.", d], check=True)
for name, options in (("told", "-aH -vv"), ("itemized", "-aH -vvi"), ("twice", "-aH -ii"), ("once", "-aHv"), ("dry", "-aHn -vvi"), ("at_once", "-aH -vvi --no-i-r")):
    setup = lambda s, d: linked_already(s, d); setup.__name__ = "linked_already_" + name; told(options)(setup)

def outward(s, d): write(f"{s}/x", "n"); os.symlink("other", f"{s}/y"); os.makedirs(f"{s}/z"); os.makedirs(d, exist_ok=True); [os.symlink(t, f"{d}/{n}") for n, t in (("x", "/etc/hostname"), ("y", "../../up"), ("z", "/etc"), ("gone", "/etc/hostname"), ("near", "x"))]
for name, options in (("", "-ab --delete"), ("_safe", "-ab --delete --safe-links -v"), ("_munged", "-ab --delete --munge-links"), ("_copied", "-ab --delete --copy-unsafe-links --safe-links")):
    setup = lambda s, d: outward(s, d); setup.__name__ = "backup_of_links" + name; told(options)(setup)

def in_the_place_of(s, d): write(f"{s}/e/x", "n"); os.symlink("u", f"{s}/e/y"); write(f"{s}/e/z", "n"); write(f"{d}/e/x/in"); write(f"{d}/e/x/deep/in"); os.symlink("q", f"{d}/e/x/l"); os.makedirs(f"{d}/e/y"); os.mkfifo(f"{d}/e/z"); write(f"{d}/gone/in")
for name, options in (("deleting", "-rl --delete"), ("forced", "-rl --force"), ("both", "-rl --delete --force"), ("after", "-rl --delete-after"), ("neither", "-rl"), ("backed_up", "-rlb --delete")):
    setup = lambda s, d: in_the_place_of(s, d); setup.__name__ = "counts_what_makes_room_" + name; told(options + " --stats")(setup)

# What is there from earlier backups.
def backed_up_before(s, d, suffix, delayed=False):
    k = os.path.dirname(d) + "/kept"; write(f"{s}/x/f", "new"); write(f"{d}/x/f", "old", T0 - 9); write(f"{d}/x/gone"); write(f"{d}/x/gone{suffix}", "older"); write(f"{d}/room/in{suffix}", "older"); os.symlink("q", f"{s}/room")
    write(f"{s}/link/f", "new"); write(f"{d}/link/f", "old", T0 - 9); write(f"{s}/file/f", "new"); write(f"{d}/file/f", "old", T0 - 9); write(f"{s}/dir", "new"); write(f"{d}/dir", "old", T0 - 9); os.makedirs(k); os.symlink("a", f"{k}/link"); write(f"{k}/file"); write(f"{k}/dir{suffix}/deep/in"); write(f"{k}/x/f{suffix}", "older")
    write(f"{s}/e", "new"); write(f"{d}/e", "old", T0 - 9); delayed or os.makedirs(f"{d}/e{suffix}")
for number, (options, suffix) in enumerate((("-ab", "~"), ("-ab --force", "~"), ("-ab --delete", "~"), ("-ab --delete-excluded --exclude=k", "~"), ("-ab --delete --suffix=.bak", ".bak"), ("-ab --backup-dir=../kept", ""), ("-ab --backup-dir=../kept --suffix=~", "~"), ("-ab --backup-dir=../kept --delete --suffix=.old", ".old"), ("-ab --delete-delay --delete-excluded --exclude=k", "~"))):
    setup = lambda s, d, suffix=suffix or ".x", delayed="delay" in options: backed_up_before(s, d, suffix, delayed); setup.__name__ = f"backed_up_before_{number}"; scenario(options)(setup)

def nearly_as_old(s, d):
    for k in (-3, -2, -1, 0, 1, 2, 3): write(f"{s}/f{k}", "same"); write(f"{d}/f{k}", "same", T0 + k)
    for k in (0, 1, 2, 3): os.makedirs(f"{s}/d{k}"); os.makedirs(f"{d}/d{k}"); os.utime(f"{s}/d{k}", (T0, T0)); os.utime(f"{d}/d{k}", (T0 + k, T0 + k))
for name, options in (("", ""), ("_by_contents", "-c"), ("_by_size", "--size-only"), ("_anyway", "-I")):
    for size in (0, 1, 2): setup = lambda s, d: nearly_as_old(s, d); setup.__name__ = f"nearly_as_old_{size}{name}"; scenario(f"-a --modify-window={size} {options}")(setup)

for name, options in (("list", "-av"), ("list_at_once", "-av --no-i-r"), ("deltas", "-avv --no-whole-file"), ("whole", "-avv -W"), ("stats", "-a --stats --no-i-r"), ("silenced", "-av --info=flist0"), ("quiet", "-avq")):
    setup = lambda s, d: delta(s, d); setup.__name__ = "announces_" + name; told(options)(setup)


# ---- running

def snapshot(root, opts):
    out, inodes = {}, {}
    for base, dirs, files in os.walk(os.fsencode(root)):
        for n in [b"."] * (base == os.fsencode(root)) + dirs + files:
            p = os.path.join(base, n); st = os.lstat(p); kind = stat.S_IFMT(st.st_mode)
            rec = [oct(st.st_mode), st.st_uid, st.st_gid]
            times = opts.get("check_times", True) and not (stat.S_ISDIR(st.st_mode) and opts.get("no_dir_times")) and not (stat.S_ISLNK(st.st_mode) and opts.get("no_link_times"))
            if times and not (sys.platform == "darwin" and stat.S_ISFIFO(st.st_mode)): rec.append(int(st.st_mtime) if st.st_mtime < T0 + 10_000_000 else "now")
            if opts.get("atimes") and not stat.S_ISDIR(st.st_mode): rec.append(int(st.st_atime) if st.st_atime < T0 + 10_000_000 else "now")
            if opts.get("births"): rec.append(("born", int(st.st_birthtime) if st.st_birthtime < T0 + 10_000_000 else "now"))
            if stat.S_ISREG(st.st_mode):
                h = hashlib.md5(open(p, "rb").read() if os.access(p, os.R_OK) else b"?").hexdigest()
                rec += [st.st_size, h]
                if st.st_nlink > 1: rec.append(("links", inodes.setdefault(st.st_ino, os.path.relpath(p, os.fsencode(root)))))
            if opts.get("xattrs") and sys.platform == "darwin" and not stat.S_ISFIFO(st.st_mode):
                # Python doesn't reach them here. The system adds its own to what a program creates.
                names = subprocess.run(["/usr/bin/xattr", "-s", p], stdout=subprocess.PIPE).stdout.decode().splitlines()
                rec.append(tuple((n, subprocess.run(["/usr/bin/xattr", "-s", "-p", n, p], stdout=subprocess.PIPE).stdout) for n in sorted(names) if n != "com.apple.provenance"))
            elif opts.get("xattrs") and sys.platform == "linux": rec.append(tuple((n, os.getxattr(p, n, follow_symlinks=False)) if n.startswith("user.rsync.%") else (n, hashlib.md5(os.getxattr(p, n, follow_symlinks=False)).hexdigest()) for n in sorted(os.listxattr(p, follow_symlinks=False))))
            if stat.S_ISLNK(st.st_mode): rec.append(os.readlink(p))
            if kind in (stat.S_IFCHR, stat.S_IFBLK): rec.append(st.st_rdev)
            out[os.path.relpath(p, os.fsencode(root))] = tuple(rec)
    return out


# What stock rsync tells that has no equal here, and numbers that depend on the implementation.
UNTOLD = re.compile(rb"done$|building file list \.\.\. $|Total bytes |opening connection using|\(new\) backup_dir is |.*\r")
COUNTS = re.compile(rb"(?<=sent )[\d,.]+|(?<=received )[\d,.]+|[\d,.]+(?:[KMG]i?)?(?= bytes/sec)|(?<=speedup is )[\d,.]+|(?<=hash_hits=)\d+|(?<=false_alarms=)\d+|(?<=File list size: ).+|[\d.]+(?= seconds)")


# Since some version after 3.5.0.
TOUCHED = b"Number of 4 KiB logical blocks "
counts_blocks = False

def plain_lines(lines):
    if not counts_blocks: lines = [l for l in lines if not l.startswith(TOUCHED)]
    return [COUNTS.sub(b"N", l) for l in lines if not UNTOLD.match(l)]


def unlucky(name, err):
    """A block can pass for another, as the checksums of a first try are short. Then the file is sent again, which tells
    more than usual. It happens once in thousands of runs, to stock rsync by itself too."""
    return b"failed verification" in err and "append" not in name


def run(sc, *args, **more):
    for _ in range(3):
        result = run_once(sc, *args, **more)
        if not unlucky(sc["name"], result["err"]): break
    return result


def run_once(sc, client, server, direction, protocol, ctx, itemize, url=None):
    work = os.path.join(ctx.tmp, "w"); subprocess.run(["chmod", "-R", "u+rwx", work], stderr=subprocess.DEVNULL); shutil.rmtree(work, ignore_errors=True)
    s, d = f"{work}/src", f"{work}/dst"; os.makedirs(s); os.makedirs(d)
    sc["setup"](s, d)
    # Directories made read-only on purpose keep their mode; only times are fixed.
    settle(s); settle(d)
    fn = sc["setup"]
    sources = getattr(fn, "sources", lambda s: [s + "/"])(s); target = getattr(fn, "target", lambda d: d + "/")(d)
    remote = [f"--rsync-path={server}", "-e", ctx.rsh]
    if url:
        remote = []
        inside = lambda p: url + p[len(work):]
        if direction == "push": target = inside(target)
        else: sources = [inside(x) for x in sources]
    elif direction == "push": target = "h:" + target
    elif direction == "pull": sources = ["h:" + x for x in sources]
    else: remote = [f"--rsync-path={server}"] if server != client else []
    if direction != "pull" and getattr(fn, "local", None): sources = [p for x in sources for p in sorted(glob.glob(x))]
    if "files_from" in sc:
        with open(f"{ctx.tmp}/names", "w") as f: f.write(sc["files_from"])
    argv = [client] + [a.replace("NAMES", f"{ctx.tmp}/names").replace("{W}", work) for a in sc["args"]] + (["-i"] if itemize and not sc.get("told") else []) + ([f"--protocol={protocol}"] if protocol else []) + remote + sources + [target]
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=60, env=dict(os.environ, **sc.get("env", {})))
        status, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        status, out, err = "HANG", e.stdout or b"", e.stderr or b""
    opts = dict(sc, no_dir_times=getattr(fn, "no_dir_times", False), no_link_times=getattr(fn, "no_link_times", False))
    result = dict(status=status, files=snapshot(d, opts), out=sorted(l for l in out.split(b"\n") if l), err=err, argv=argv)
    if sc.get("told"): result["out"] = plain_lines(result["out"])
    # With incremental recursion stock rsync may look at a directory twice.
    result["out"] = [l for i, l in enumerate(result["out"]) if not l.startswith(b"[generator]") or l != result["out"][i - 1]]
    if os.path.exists(f"{work}/log"):
        with open(f"{work}/log", "rb") as f: lines = f.read().splitlines()
        stamp = re.compile(rb"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[\d+\] ")
        result["log"] = plain_lines(sorted(l[m.end():] if (m := stamp.match(l)) else b"no time: " + l for l in lines))
    prev = f"{work}/prev"
    if os.path.isdir(prev):
        # Which files share their inode with the earlier copy.
        result["shared"] = sorted(os.path.relpath(f"{b}/{f}", d) for b, _, fs in os.walk(d) for f in fs
                                  if os.path.isfile(p := f"{prev}/{os.path.relpath(f'{b}/{f}', d)}") and not os.path.islink(p) and os.path.samefile(p, f"{b}/{f}"))
    if sc.get("source_atimes"): result["source"] = snapshot(s, dict(opts, atimes=True))
    if getattr(fn, "compare_source", False): result["source"] = snapshot(s, dict(opts, check_times=False))
    if sc.get("any_failure") and status not in (0, "HANG"): result["status"] = "failed"
    if "only" in sc: result["files"] = {k: v for k, v in result["files"].items() if k == sc["only"].encode()}
    if sc.get("only_status_and_count"): result["files"] = len(result["files"])
    return result


def measure(sc, ref, *args, **more):
    """What stock rsync does. It hangs once in a thousand runs, which says nothing about ours."""
    for _ in range(3):
        want = run(sc, ref, ref, *args, **more)
        if want["status"] != "HANG": break
    return want


CONF = """port = {port}
address = 127.0.0.1
munge symlinks = no
{root}[open]
path = {work}
read only = no
[closed]
path = {work}
[linked]
path = {work}
use chroot = no
read only = no
[latin]
path = {work}
read only = no
charset = iso-8859-1
[faked]
path = {work}
read only = no
fake super = yes
[guarded]
path = {work}
use chroot = no
read only = no
include = /m/pub/open.key
exclude = /m/secret *.key
[kept]
path = {work}
use chroot = no
read only = no
munge symlinks = no
exclude = /k/one/f /k/up/f~ /k/up/.parts/f /k/shut/
[kept-jailed]
path = {work}
use chroot = yes
read only = no
munge symlinks = no
exclude = /k/one/f /k/up/f~ /k/up/.parts/f /k/shut/
[jailed]
path = {work}
use chroot = yes
munge symlinks = no
[munged]
path = {work}
read only = no
munge symlinks = yes
[locked]
path = {work}
read only = no
auth users = ann, bob
secrets file = {tmp}/secrets
"""


# Only root may say who to become: stock rsync fails on these lines without it.
ROOT_CONF = """uid = 0
gid = 0
[dropped]
path = {work}
read only = no
uid = nobody
gid = nogroup
"""


def list_checks(ours, ref, ctx):
    """Lists instead of copies, which nothing else here looks at."""
    results = []; w = f"{ctx.tmp}/w"; subprocess.run(["chmod", "-R", "u+rwx", w], stderr=subprocess.DEVNULL); shutil.rmtree(w, ignore_errors=True)
    huge(f"{w}/s", None); basic(f"{w}/s"); os.mkfifo(f"{w}/s/pipe"); write(f"{w}/s/new\nline"); write(f"{w}/s/sticky", mode=0o4755); os.makedirs(f"{w}/x"); os.chmod(f"{w}/s/void", 0o1777)
    if os.geteuid() == 0 and sys.platform == "linux": os.mknod(f"{w}/s/char", 0o20644, os.makedev(1, 3)); os.mknod(f"{w}/s/block", 0o60644, os.makedev(1, 3))
    for b, _, fs in os.walk(f"{w}/s", topdown=False):
        for f in fs: os.utime(f"{b}/{f}", (T0 + 5, T0), follow_symlinks=False)
        os.utime(b, (T0 + 5, T0))
    def go(program, args):
        p = subprocess.run([program, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=30, cwd=w); return p.returncode, plain_lines(p.stdout.split(b"\n"))
    cases = ["s/", "s", "s/a.txt", "s/a.txt s/sub/ --list-only x", "-r s/", "-a s/", "-aU s/", "-r --list-only s/ x/", "-r --no-h s/", "-rq s/", "-rv s/", "-r8 s/", "-ai s/", "-an s/", "-a --out-format=%n s/",
             "-d s", "-r --exclude=*.x --exclude=sub s/", "-r --include=sub/ --include=b --exclude=* s/", "nothing", "-r --max-size=10 s/", "-rL s/", "-r --delete --list-only s/ x/", "-aR s/./sub", "-r --files-from=names s/"]
    if sys.platform == "darwin": cases += ["-aN s/", "-aUN s/"]
    if ctx.version >= (3, 5, 2): cases += ["-rh s/", "-rhh s/"]
    write(f"{w}/names", "a.txt\nsub\n")
    for args in cases:
        for far in ("", "h:"):
            line = [f"{far}{w}/{a}" if far and a.startswith(("s", "nothing")) else a for a in args.split()]; shell = [f"--rsync-path={ref}", "-e", ctx.rsh] if far else []
            want, got = go(ref, [*shell, *line]), go(ours, [*shell, *line]); results.append(want == got)
            if want != got: print(f"FAIL list {far}{args}\n    status {got[0]}, not {want[0]}\n    missing {[l for l in want[1] if l not in got[1]][:4]}\n    extra   {[l for l in got[1] if l not in want[1]][:4]}")
    # A list never touches the destination, not even a remote one.
    for program in (ref, ours):
        want = go(program, ["-r", "--list-only", f"--rsync-path={ref}", "-e", ctx.rsh, "s/", f"h:{w}/x/"]); results.append(want[0] == 0 and b"a.txt" in b"".join(want[1]) and not os.listdir(f"{w}/x"))
        results[-1] or print(f"FAIL list to another place with {program}: {want}")
    # A stock client asks the server for that list, and ours doesn't.
    for args in ("-r", "", "-a", "-ai", "-rv", "-rq", "-r --no-h", "-r -h", "-r8", "-aR", "-r --delete", "-aU", "-r --protocol=29", "-r --no-i-r", "-r --exclude=sub", "-r --files-from=names", "-r --out-format=%n"):
        want, got = (go(ref, [*args.split(), "--list-only", f"--rsync-path={there}", "-e", ctx.rsh, "s/", f"h:{w}/x/"]) for there in (ref, ours)); results.append(want == got and not os.listdir(f"{w}/x"))
        results[-1] or print(f"FAIL list by a server {args}\n    status {got[0]}, not {want[0]}\n    missing {[l for l in want[1] if l not in got[1]][:4]}\n    extra   {[l for l in got[1] if l not in want[1]][:4]}")
    return results


def argument_checks(ours, ref, ctx):
    """Which options can be turned off with --no-, and which ones about deleting go together. Whether it deletes before it copies counts too."""
    results = []; w = f"{ctx.tmp}/w"; moments = ("--delete", "--del", "--delete-before", "--delete-during", "--delete-delay", "--delete-after", "--delete-excluded")
    # The names are those that ours has in its help, and -a with some letters that stand for them.
    names = sorted(set(re.findall(r"--([a-z0-9][a-z0-9-]+)", subprocess.run([ours, "--help"], stdout=subprocess.PIPE).stdout.decode())) | {"8", "D", "H", "W", "a", "i-r", "i-d", "u", "v", "z"})
    cases = [f"--no-{n}" for n in names if not n.startswith("no-")] + [" ".join(c) for c in itertools.product(moments, moments)]
    def go(program, args):
        shutil.rmtree(w, ignore_errors=True)
        for n in "abc": write(f"{w}/s/{n}"); write(f"{w}/s/k/{n}"); write(f"{w}/d/x{n}"); write(f"{w}/d/k/x{n}")
        p = subprocess.run([program, "-ri", *args.split(), "s/", "d/"], cwd=w, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=30)
        return p.returncode, [l[:1] for l in p.stdout.split(b"\n") if l[:1] in (b"*", b">")][:1], sorted(os.path.join(b, f)[len(w):] for b, _, fs in os.walk(f"{w}/d") for f in fs)
    for args in cases:
        want, got = go(ref, args), go(ours, args); results.append(want == got); results[-1] or print(f"FAIL arguments {args}: want {want}, got {got}")
    return results


def crowded_checks(ours, ctx):
    """Files with several names and no room for one of them. Stock rsync waits forever, or leaves out the others."""
    results = []; w = f"{ctx.tmp}/w"
    for taken in ("a", "b", "c", "ab", "bc", "ac", "abc"):
        for options in ("", "--no-i-r", "--delay-updates", "--no-i-r --delay-updates", "--copy-dest=../prev", "--no-i-r --link-dest=../prev", "--no-i-r --compare-dest=../nothing", "--protocol=29"):
            for far in (False, True):
                subprocess.run(["chmod", "-R", "u+rwx", w], stderr=subprocess.DEVNULL); shutil.rmtree(w, ignore_errors=True); write(f"{w}/s/a/f", "same"); write(f"{w}/prev/b/f", "same"); os.makedirs(f"{w}/d"); os.makedirs(f"{w}/nothing")
                for n in "bc": os.makedirs(f"{w}/s/{n}"); os.link(f"{w}/s/a/f", f"{w}/s/{n}/f")
                for n in taken: write(f"{w}/d/{n}/f/in")
                there = [f"--rsync-path={ours}", "-e", ctx.rsh, f"{w}/s/", f"h:{w}/d/"] if far else [f"{w}/s/", f"{w}/d/"]
                try: code = subprocess.run([ours, "-aH", *options.split(), *there], stderr=subprocess.DEVNULL, timeout=20).returncode
                except subprocess.TimeoutExpired: code = "HANG"
                made = [n for n in "abc" if os.path.isfile(f"{w}/d/{n}/f")]; inodes = {os.stat(f"{w}/d/{n}/f").st_ino for n in made}
                results.append(code == 23 and made == [n for n in "abc" if n not in taken] and len(inodes) <= 1); results[-1] or print(f"FAIL no room for {taken} {options} {far}: status {code}, made {made}, {len(inodes)} files")
    # What came from a source that isn't there now is still wanted. And a list of names is about one source.
    for sources, options, status, kept in ((("a/", "none/"), ("--delete",), 23, True), (("none", "a/"), ("--delete-after",), 23, True), (("a/", "b/"), ("--delete",), 0, False), (("a/", "b/"), ("--files-from=names",), 1, True)):
        shutil.rmtree(w, ignore_errors=True); write(f"{w}/a/f", "f"); write(f"{w}/b/g", "g"); write(f"{w}/d/own", "own"); write(f"{w}/names", "f\n")
        code = subprocess.run([ours, "-a", *options, *sources, "d/"], cwd=w, stderr=subprocess.DEVNULL).returncode
        results.append(code == status and os.path.exists(f"{w}/d/own") == kept and os.path.exists(f"{w}/d/f") == (status != 1)); results[-1] or print(f"FAIL {sources} {options}: status {code}, there {os.listdir(f'{w}/d')}")
    # What a backup took the place of was to be deleted at the end, and the backup isn't.
    for far in (False, True):
        shutil.rmtree(w, ignore_errors=True); write(f"{w}/s/f", "new"); write(f"{w}/d/f", "old", T0 - 9); os.makedirs(f"{w}/d/f~"); there = [f"--rsync-path={ours}", "-e", ctx.rsh, f"{w}/s/", f"h:{w}/d/"] if far else [f"{w}/s/", f"{w}/d/"]
        code = subprocess.run([ours, "-ab", "--delete-delay", "--delete-excluded", *there]).returncode; kept = os.path.isfile(f"{w}/d/f~") and open(f"{w}/d/f~").read()
        results.append(code == 0 and kept == "old"); results[-1] or print(f"FAIL backup in the place of what goes: status {code}, kept {kept}")
    return results


def append_checks(ours, ctx):
    """--append with a version elsewhere, which stock rsync leaves half done: it has to end up right."""
    results = []; w = f"{ctx.tmp}/w"
    for way in ("--append", "--append-verify"):
        for kind in ("--link-dest", "--copy-dest", "--compare-dest", "--fuzzy"):
            subprocess.run(["chmod", "-R", "u+rwx", w], stderr=subprocess.DEVNULL); shutil.rmtree(w, ignore_errors=True); starts_elsewhere(f"{w}/s", f"{w}/d"); option = kind if kind == "--fuzzy" else f"{kind}=../prev"
            code = subprocess.run([ours, "-a", way, option, f"--rsync-path={ours}", "-e", ctx.rsh, f"{w}/s/", f"h:{w}/d/"]).returncode
            bad = [n for n in ("cut", "grown", "edited", "damaged", "name.one", "both/cut") if open(f"{w}/s/{n}", "rb").read() != open(f"{w}/d/{n}", "rb").read()]
            results.append(code == 0 and not bad); results[-1] or print(f"FAIL {way} {option}: status {code}, wrong: {bad}")
    return results


def mount_checks(ours, ref, ctx):
    """-x stays in one file system, also when it deletes. Only root can mount, and not everywhere."""
    results = []; w = f"{ctx.tmp}/w"; places = [f"{w}/{p}" for p in ("d/m", "d/n/o", "d/both", "s/there")]
    def clear():
        for p in places: subprocess.run(["umount", p], stderr=subprocess.DEVNULL)
        shutil.rmtree(w, ignore_errors=True)
    def fill():
        clear(); basic(f"{w}/s"); write(f"{w}/s/both/f"); write(f"{w}/d/gone/x"); os.makedirs(f"{w}/s/there")
        for p in places:
            os.makedirs(p, exist_ok=True)
            if subprocess.run(["mount", "-t", "tmpfs", "none", p], stderr=subprocess.DEVNULL).returncode: return False
            write(f"{p}/keep", "precious")
        return True
    if sys.platform != "linux" or os.geteuid() != 0 or not fill(): clear(); return []
    for options in ("-ax --delete -vv", "-ax --delete-excluded --exclude=zz -v", "-axn --delete -v", "-axx --delete -vv", "-axx", "-ax --delete-before", "-ax --delete-delay", "-a"):
        def go(program):
            fill(); p = subprocess.run([program, *options.split(), f"{w}/s/", f"{w}/d/"], stdout=subprocess.PIPE, stderr=subprocess.PIPE); return p.returncode, plain_lines(sorted(p.stdout.split(b"\n"))), snapshot(f"{w}/d", dict(no_dir_times=True))
        want, got = go(ref), go(ours); results.append(want == got)
        if want != got: print(f"FAIL mounts {options}\n    want {[x for x in want[1] if x not in got[1]]} {want[0]}\n    got  {[x for x in got[1] if x not in want[1]]} {got[0]}\n    files {set(want[2].items()) ^ set(got[2].items())}")
    clear(); return results


def other_checks(ours, ctx):
    """What stock rsync can't be the measure of."""
    results = []
    def check(name, ok, detail=""): results.append(ok); ok or print(f"FAIL {name}\n    {detail}")
    w = f"{ctx.tmp}/w"; subprocess.run(["chmod", "-R", "u+rwx", w], stderr=subprocess.DEVNULL); shutil.rmtree(w, ignore_errors=True)
    write(f"{w}/src/f", noise(3_000_000))
    start = time.time(); subprocess.run([ours, "-a", "--bwlimit=1000", f"{w}/src/", f"{w}/slow/"], check=True); took = time.time() - start
    check("bandwidth limit", 2.5 < took < 4.0, f"3 MB at 1000 KiB/s took {took:.1f} s")
    if sys.platform == "linux":
        # -K keeps a directory behind a symlink, and its attributes belong to the directory. Stock 3.5.0
        # tries to set them on the symlink, and fails.
        write(f"{w}/k/sub/f", "f"); os.setxattr(f"{w}/k/sub", "user.k", b"v"); os.makedirs(f"{w}/kd/real"); os.symlink("real", f"{w}/kd/sub")
        acl(f"{w}/k/sub", (U, 7, NOID), (USER, 7, 55), (G, 5, NOID), (MASK, 7, NOID), (O, 5, NOID))
        code = subprocess.run([ours, "-aAXK", f"{w}/k/", f"{w}/kd/"]).returncode
        same = all(os.getxattr(f"{w}/k/sub", n) == os.getxattr(f"{w}/kd/real", n) for n in ("user.k", "system.posix_acl_access"))
        # With -L a file brings the attributes of what it's a copy of. Stock looks for them on the symlink.
        write(f"{w}/l/f", "f"); os.setxattr(f"{w}/l/f", "user.k", b"v"); os.symlink("f", f"{w}/l/link"); followed_code = subprocess.run([ours, "-aLX", f"{w}/l/", f"{w}/ld/"]).returncode
        check("attributes behind a symlink", followed_code == 0 and os.getxattr(f"{w}/ld/link", "user.k") == b"v", followed_code)
        check("attributes of a linked directory", code == 0 and os.path.islink(f"{w}/kd/sub") and same, code)
    for sig, keep in ((signal.SIGINT, False), (signal.SIGTERM, False), (signal.SIGTERM, True)):
        d = f"{w}/{sig.name}{keep}"
        p = subprocess.Popen([ours, "-a", "--bwlimit=500", *(["--partial"] if keep else []), f"{w}/src/", d], stderr=subprocess.PIPE, start_new_session=True)
        time.sleep(1.5); seen = os.listdir(d); os.killpg(p.pid, sig)
        try: p.communicate(timeout=10); code = p.returncode
        except subprocess.TimeoutExpired: p.kill(); code = "HANG"
        time.sleep(0.3); left = os.listdir(d)
        check(f"{sig.name} partial={keep}", len(seen) == 1 and seen[0].startswith(".f.") and code == 20 and left == (["f"] if keep else []), (seen, code, left))
    return results


# Settings of a module, and what a client does with it. {m} is the module's address and {o} a
# directory of the client. Everybody has to end up with what stock rsync leaves.
READ = [["-a", "{m}/", "{o}/"], ["-r", "{m}/f", "{o}/"]]
WRITE = [["-a", "{w}/x/", "{m}/"], ["-r", "{w}/x/new", "{m}/f"]]
SETTINGS = {
    # What a client only does on its own side is nothing that a daemon has to allow.
    "refuses what readers do at home": ("refuse options = delete* partial max-size min-size size-only omit-dir-times dirs devices", [["-r", *how, "{m}/", "{o}/"] for how in (["--delete"], ["--delete-after"], ["--delete-excluded", "--exclude=*.o"], ["-P"], ["--max-size=8"], ["--min-size=8"], ["--size-only"], ["-t", "-O"], ["--devices"], ["-b"])]),
    "allowed by address": ("hosts allow = 10.0.0.1, 127.0.0.1", READ), "allowed by mask": ("hosts allow = 127.0.0.0/255.0.0.0", READ),
    "allowed by name": ("hosts allow = localhost", READ), "allowed elsewhere": ("hosts allow = 10.0.0.0/8 *.example.org", READ),
    "denied": ("hosts deny = 127.0.0.0/8", READ), "denied but allowed": ("hosts allow = 127.0.0.1\nhosts deny = *", READ),
    "denied and hidden": ("hosts deny = 127.0.0.1\nlist = no", READ), "denied elsewhere": ("hosts deny = 10.0.0.0/8", READ),
    "no room": ("max connections = -1", READ), "room": ("max connections = 2\nlock file = {tmp}/lock.{port}", READ),
    "refuses letters": ("refuse options = c delete", [["-ac", "{m}/", "{o}/"], ["-a", "--delete", "{w}/x/", "{m}/"], ["-a", "--delete-after", "{w}/x/", "{m}/"], ["-r", "--remove-source-files", "{m}/f", "{o}/"], ["-a", "{m}/", "{o}/"]]),
    "refuses all but": ("refuse options = * !a !v !compress*", [["-av", "{m}/", "{o}/"], ["-az", "{m}/", "{o}/"], ["-aH", "{m}/", "{o}/"], ["-an", "{m}/", "{o}/"], ["-aS", "{w}/x/", "{m}/"]]),
    "refuses some deletes": ("refuse options = delete-* !delete-during", [["-a", "--delete-during", "{w}/x/", "{m}/"], ["-a", "--delete-after", "{w}/x/", "{m}/"]]),
    "refuses plain names": ("refuse options = no-iconv\ncharset = utf-8", [["-a", "{m}/", "{o}/"], ["-a", "--iconv=utf-8", "{m}/", "{o}/"]]),
    "outgoing modes": ("outgoing chmod = Fo-r,Fu+x,D711", READ + WRITE), "incoming modes": ("incoming chmod = F640,D2751", READ + WRITE),
    "read only": ("read only = yes", READ + WRITE), "write only": ("write only = yes", READ + WRITE),
    "filter": ("filter = + /sub/keep.o - *.o\t- /pr*\ninclude = private\nexclude = *.tmp + /never", READ + WRITE + [["-a", "--delete", "{w}/x/", "{m}/"]]),
    "patterns from files": ("exclude from = {tmp}/patterns", READ + WRITE), "no numeric names": ("numeric ids = yes", READ + WRITE),
    "faked root": ("fake super = yes", READ + WRITE), "its own temporary files": ("temp dir = /sub", WRITE), "no temporary files": ("temp dir = {tmp}", WRITE), "variables": ("path = {tmp}/w/%RSYNC_MODULE_NAME%\n", READ),
    "logs visits": ("read only = yes", READ + WRITE), "logs denials": ("hosts deny = 127.0.0.1", READ), "logs a full house": ("max connections = -1", READ),
    "logs files": ("transfer logging = yes\nlog format = %o|%h|%a|%m|%u|%f|%l|%P|%i|%n%L|%%", READ + WRITE + [["-a", "--delete", "{w}/x/", "{m}/"], ["-an", "{m}/", "{o}/"], ["-a", "{m}/sub/", "{o}/"]]),
    "logs as usual": ("transfer logging = yes", READ + WRITE + [["-a", "--delete", "{w}/x/", "{m}/"]]),
    "a comment": ("comment = %RSYNC_MODULE_NAME% 100%\nmax verbosity = 0\ntimeout = 30\nopen noatime = yes\nignore errors = yes\ndont compress = *", READ + [["-az", "{m}/", "{o}/"], ["-avv", "{w}/x/", "{m}/"]]),
}


def settings_checks(ours, ref, ctx, check):
    """A module for each setting."""
    w = f"{ctx.tmp}/w"; base = random.randint(20000, 32000); servers = {ref: base, ours: base + 1}; daemons = []
    write(f"{ctx.tmp}/patterns", "# not a rule\n*.o\n+ /private\n/private/*\n")
    names = {title: title.replace(" ", "_") for title in SETTINGS}
    def fill(name):
        shutil.rmtree(w, ignore_errors=True)
        for n, mode in (("f", 0o644), ("sub/keep.o", 0o600), ("sub/lose.o", 0o644), ("private/p", 0o644), ("never", 0o755), ("extra.tmp", 0o644)): write(f"{w}/{name}/{n}", "there " + n, mode=mode)
        for n in ("f", "new", "sub/keep.o", "sub/new.o", "private/p", "private/q", "x.tmp", "never", "deep/er/file"): write(f"{w}/x/{n}", "from the client " + n, T0 + 5)
        os.symlink("f", f"{w}/{name}/there"); os.symlink("f", f"{w}/x/here")
        settle(w)
    try:
        for program, port in servers.items():
            conf = f"{ctx.tmp}/conf.{port}"
            with open(conf, "w") as f:
                f.write(f"port = {port}\naddress = 127.0.0.1\nlog file = {ctx.tmp}/log.{port}\npid file = {ctx.tmp}/pid.{port}\nuse chroot = no\nread only = no\n" + ("uid = 0\ngid = 0\n" if os.geteuid() == 0 else ""))
                for title, (text, _) in SETTINGS.items(): f.write(f"[{names[title]}]\npath = {w}/{names[title]}\n" + text.replace("{tmp}", ctx.tmp).replace("{port}", str(port)) + "\n")
            fill("x"); daemons.append(launch_daemon(program, port, conf))
            check(f"pid file {program}", open(f"{ctx.tmp}/pid.{port}").read() == f"{daemons[-1].pid}\n")
            check(f"a second daemon {program}", subprocess.run([program, "--daemon", "--no-detach", f"--config={conf}"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20).returncode != 0)
        for title, (_, runs) in SETTINGS.items():
            for args in runs:
                seen = {}
                for program, server in ((ref, ref), (ref, ours), (ours, ref), (ours, ours)):
                    name = names[title]; fill(name); out = f"{ctx.tmp}/got5"; shutil.rmtree(out, ignore_errors=True); os.makedirs(out)
                    words = [a.replace("{m}", f"rsync://127.0.0.1:{servers[server]}/{name}").replace("{o}", out).replace("{w}", w) for a in args]
                    p = subprocess.run([program, *words], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=30)
                    # Without the time and the process. What only one of them says isn't compared.
                    log = f"{ctx.tmp}/log.{servers[server]}"; time.sleep(0.1 if title.startswith("logs") else 0); lines = [l.split("] ", 1)[-1] for l in open(log, errors="replace").read().splitlines()]; open(log, "w").close()
                    kept = sorted(l for l in lines if l.startswith(("connect from", "rsync on", "rsync to", "rsync denied", "rsync allowed", "send", "recv", "del.", "building", "receiving"))) if title.startswith("logs") else []
                    # A client that's refused may hear about it or lose the connection first.
                    seen[program, server] = ("ends well" if p.returncode == 0 else "partial" if p.returncode in (23, 24) else "fails"), snapshot(out, dict(check_times="-a" in args)), snapshot(f"{w}/{name}", dict(check_times="-a" in args)), kept, p.stdout[:300]
                for who, what in seen.items(): check(f"setting: {title}: {' '.join(args)} {'ours' if who[0] == ours else 'stock'}->{'ours' if who[1] == ours else 'stock'}", what[:4] == seen[ref, ref][:4], (f"log {what[3]}\n     not {seen[ref, ref][3]}" if what[:3] == seen[ref, ref][:3] else "") or f"{what}\n     not {seen[ref, ref]}")
    finally:
        for d in daemons: d.terminate(); d.wait()


HOOKS = {
    "all three": ("early exec = {hook} early\npre-xfer exec = {hook} pre\npost-xfer exec = {hook} post", [["-a", "--early-input={tmp}/early", "{m}/f", "{m}/missing", "{o}/"], ["-a", "{m}/", "{o}/"], ["-r", "{x}/", "{m}/sub/"], ["{m}/"]]),
    "early says no": ("early exec = {hook} early 3\npre-xfer exec = {hook} pre\npost-xfer exec = {hook} post", [["-a", "{m}/f", "{o}/"]]),
    "before says no": ("pre-xfer exec = {hook} pre 7\npost-xfer exec = {hook} post", [["-a", "{m}/f", "{o}/"], ["-r", "{x}/", "{m}/"]]),
    "after fails": ("post-xfer exec = {hook} post 5", [["-a", "{m}/f", "{o}/"]]),
    "names in the command": ("pre-xfer exec = {hook} pre-%RSYNC_MODULE_NAME%-%RSYNC_HOST_ADDR%", [["-a", "{m}/f", "{o}/"]]),
    "not let in": ("pre-xfer exec = {hook} pre\npost-xfer exec = {hook} post\nhosts deny = *", [["{m}/"]]),
    "not writable": ("read only = yes\npre-xfer exec = {hook} pre\npost-xfer exec = {hook} post", [["-r", "{x}/", "{m}/"]]),
    "a user": ("auth users = *\nsecrets file = {tmp}/users\npre-xfer exec = {hook} pre-%RSYNC_USER_NAME%\npost-xfer exec = {hook} post", [["-a", "{ann}/f", "{o}/"], ["-a", "{odd}/f", "{o}/"]]),
}

def service_checks(ours, ref, ctx):
    """How a daemon lives with the system: the programs it runs, how it starts, and who it listens to."""
    results = []; root = os.geteuid() == 0; w = f"{ctx.tmp}/w"; hook = f"{ctx.tmp}/hook"; told = f"{ctx.tmp}/told"
    def check(name, ok, detail=""): results.append(ok); ok or print(f"FAIL service {name}\n    {detail}")
    def same(name, seen): check(name, seen[ours] == seen[ref], f"{seen[ours]}\n    not {seen[ref]}")
    def fresh():
        subprocess.run(["chmod", "-R", "u+rwx", w], stderr=subprocess.DEVNULL); shutil.rmtree(w, ignore_errors=True)
        for n in ("m/f", "m/sub/g", "x/new"): write(f"{w}/{n}", n)
        os.symlink("/f", f"{w}/m/sub/up"); os.symlink("/sub/g", f"{w}/m/sub/here"); settle(w); os.makedirs(f"{w}/o")
        if root: os.chown(f"{w}/m/f", 65534, 65534)
    def configure(program, text):
        conf = f"{ctx.tmp}/conf.service"; port = random.randint(20000, 32000)
        with open(conf, "w") as f: f.write(f"port = {port}\naddress = 127.0.0.1\n" + ("uid = 0\ngid = 0\n" if root else "") + text.replace("{w}", w).replace("{tmp}", ctx.tmp).replace("{hook}", hook))
        return conf, port
    def pull(program, port, *args, env=None):
        shutil.rmtree(f"{w}/o"); os.makedirs(f"{w}/o")
        p = subprocess.run([program, *(args or ["-a"]), f"rsync://127.0.0.1:{port}/m/", f"{w}/o/"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=30)
        return p.returncode, snapshot(f"{w}/o", dict(check_times=False))
    def until(done):
        for _ in range(60):
            if done(): return True
            time.sleep(0.05)
        return False
    write(hook, f'''#!/bin/sh
{{ echo "== $1"; env | grep ^RSYNC_ | grep -v "^RSYNC_PID=" | sort; [ "$1" != early ] || cat; }} >> {told}
echo "out of $1"; exit ${{2:-0}}
''', mode=0o755); write(f"{ctx.tmp}/early", "early words\n")
    write(f"{ctx.tmp}/users", "ann:tiger\nodd;name:tiger\n", mode=0o600); write(f"{ctx.tmp}/pass", "tiger\n", mode=0o600)
    for title, (text, runs) in HOOKS.items():
        for args in runs:
            seen = {}
            for program in (ref, ours):
                fresh(); open(told, "w").close(); conf, port = configure(program, "use chroot = no\nread only = no\n[m]\npath = {w}/m\n" + text + "\n"); d = launch_daemon(program, port, conf)
                try:
                    at = f"127.0.0.1:{port}/m"; words = [a.replace("{m}", f"rsync://{at}").replace("{ann}", f"rsync://ann@{at}").replace("{odd}", f"rsync://odd;name@{at}").replace("{o}", f"{w}/o").replace("{x}", f"{w}/x").replace("{tmp}", ctx.tmp) for a in args]
                    p = subprocess.run([ref, f"--password-file={ctx.tmp}/pass", *words], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=30)
                    until(lambda: "== post" in open(told).read() or "exec = {hook} post" not in text or title == "not let in"); time.sleep(0.1)
                finally: d.terminate(); d.wait()
                seen[program] = p.returncode == 0, open(told).read().replace(str(port), "PORT").splitlines(), sorted(set(re.findall(rb"out of \S+", p.stdout))), snapshot(w, dict(check_times=False))
            same(f"hooks: {title}: {' '.join(args)}", seen)
    # With "lz4 zstd" a stock daemon and its client don't come to the same one.
    for sums, zips in (("md5", "zlib"), ("xxh64 md5", "lz4"), ("md5 & xxh3", "zstd & zlibx"), ("nonsense", "nonsense")):
        seen = {}
        for program in (ref, ours):
            fresh(); conf, port = configure(program, "use chroot = no\n[m]\npath = {w}/m\n"); d = launch_daemon(program, port, conf, RSYNC_CHECKSUM_LIST=sums, RSYNC_COMPRESS_LIST=zips)
            try: p = subprocess.run([ref, "-az", "--debug=nstr2", f"rsync://127.0.0.1:{port}/m/", f"{w}/o/"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=30)
            finally: d.terminate(); d.wait()
            seen[program] = p.returncode == 0, sorted(l for l in p.stdout.decode(errors="replace").splitlines() if "negotiated" in l), snapshot(f"{w}/o", dict(check_times=False))
        same(f"offering {sums} and {zips}", seen)
    seen = {}
    for program in (ref, ours):
        # Without --no-detach it goes on by itself, and says where in the file.
        fresh(); conf, port = configure(program, "use chroot = no\npid file = {tmp}/pid.service\nlog file = {tmp}/log.service\n[m]\npath = {w}/m\n")
        code = subprocess.run([program, "--daemon", f"--config={conf}"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20).returncode
        until(lambda: os.path.exists(f"{ctx.tmp}/pid.service") and open(f"{ctx.tmp}/pid.service").read()); pid = int(open(f"{ctx.tmp}/pid.service").read())
        until(lambda: socket.socket().connect_ex(("127.0.0.1", port)) == 0); got = pull(ref, port); os.kill(pid, signal.SIGTERM)
        seen[program] = code, got, until(lambda: not os.path.exists(f"{ctx.tmp}/pid.service"))
    same("in the background", seen)
    seen = {}
    for program in (ref, ours):
        # Somebody else accepted the connection, as inetd does.
        fresh(); conf, _ = configure(program, "use chroot = no\n[m]\npath = {w}/m\nhosts allow = 127.0.0.1\n")
        s = socket.create_server(("127.0.0.1", 0)); port = s.getsockname()[1]
        def serve():
            c, _ = s.accept(); p = subprocess.Popen([program, "--daemon", f"--config={conf}"], stdin=c, stdout=c, stderr=subprocess.DEVNULL); c.close(); p.wait(timeout=30)
        t = threading.Thread(target=serve); t.start(); seen[program] = pull(ref, port); t.join(); s.close()
    same("started by inetd", seen)
    # What the command line of a daemon does. The first one of each pair is the port, if it moves.
    spare = random.randint(20000, 32000)
    for args in (["--dparam=port={spare}"], ["-M", "port = {spare}"], ["--port={spare}"], ["-Mread only=no", "--dparam=comment=x"], ["-M", "path=/nowhere"], ["-M", "nonsense=1"], ["-M", "port"], ["-Mhosts deny=*"], ["-4"], ["-6"], ["--ipv4", "--address=127.0.0.1"], ["--address=localhost"],
                 ["--bwlimit=100"], ["--bwlimit=x"], ["-v"], ["-a"], ["-q"], ["--delete"], ["--no-verbose"], ["--port"], ["--log-file-format=%n is %l"], ["--sockopts=SO_RCVBUF=65536"], ["extra"]):
        seen = {}
        for program in (ref, ours):
            fresh(); write(f"{w}/m/big", noise(150_000)); conf, port = configure(program, "use chroot = no\nlog file = {tmp}/log.service\n[m]\npath = {w}/m\n[n]\npath = {w}/m\nhosts deny =\ncomment = own\n"); s = open(conf).read().replace("address = 127.0.0.1\n", ""); write(conf, s); write(f"{ctx.tmp}/log.service", "")
            words = [a.replace("{spare}", str(spare)).replace("{tmp}", ctx.tmp) for a in args]; there = spare if str(spare) in " ".join(words) else port
            d = subprocess.Popen([program, "--daemon", "--no-detach", f"--config={conf}", *words], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                until(lambda: d.poll() is not None or any(socket.socket(f).connect_ex((h, there)) == 0 for f, h in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")))); got = [d.poll() is None]
                for host in ("127.0.0.1", "[::1]"):
                    begun = time.time(); p = subprocess.run([ref, "-rt", f"rsync://{host}:{there}/m/", f"{w}/o/"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=30)
                    got += [p.returncode == 0, time.time() - begun > 0.8]
                got.append(subprocess.run([ref, f"rsync://127.0.0.1:{there}/"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=30).stdout); got.append(subprocess.run([ref, "-r", f"{w}/x/", f"rsync://127.0.0.1:{there}/n/"], stderr=subprocess.DEVNULL, timeout=30).returncode == 0)
            finally: d.terminate(); d.wait()
            time.sleep(0.05); seen[program] = got, sorted(l.split("] ")[1] for l in open(f"{ctx.tmp}/log.service") if re.search(r" is \d+$", l))
        same(f"a daemon with {' '.join(args)}", seen)
    v2 = b"\r\n\r\n\0\r\nQUIT\n"; four = v2 + b"\x21\x11\0\x0c" + bytes([10, 1, 2, 3, 10, 0, 0, 1, 4, 87, 3, 105]); six = v2 + b"\x21\x21\0\x24" + socket.inet_pton(socket.AF_INET6, "2001:db8::7") + bytes(16) + b"\4\x57\3\x69"
    for title, module, head in (("a first version", "four", b"PROXY TCP4 10.1.2.3 10.0.0.1 1111 873\r\n"), ("another address", "four", b"PROXY TCP4 10.1.2.4 10.0.0.1 1111 873\r\n"), ("a first version, IPv6", "six", b"PROXY TCP6 2001:db8::7 ::1 1111 873\r\n"),
                                ("a second version", "four", four), ("a second version, IPv6", "six", six), ("a second version, wrong module", "six", four), ("its own connection", "local", v2 + b"\x20\0\0\0"),
                                ("none", "four", b""), ("nonsense", "four", b"PROXY TCP4 10.1.2.3\r\n"), ("not an address", "four", b"PROXY TCP4 10.1.2.333 10.0.0.1 1111 873\r\n"), ("a third version", "four", four[:12] + b"\x31" + four[13:]), ("too short", "four", four[:14] + b"\0\4" + four[16:20])):
        for hosts in ("127.0.0.1", "10.9.9.9"):
            seen = {}
            for program in (ref, ours):
                conf, port = configure(program, f"use chroot = no\nproxy protocol = yes\nproxy protocol hosts = {hosts}\n" + "".join(f"[{n}]\npath = {w}/m\nhosts allow = {a}\n" for n, a in (("four", "10.1.2.3"), ("six", "2001:db8::7"), ("local", "127.0.0.1")))); d = launch_daemon(program, port, conf)
                try:
                    with socket.create_connection(("127.0.0.1", port), 5) as c:
                        c.settimeout(5); c.sendall(head + b"@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n" + module.encode() + b"\n"); said = b""
                        try:
                            while b"OK\n" not in said and b"@ERROR" not in said and (more := c.recv(4096)): said += more
                        except OSError: pass
                finally: d.terminate(); d.wait()
                seen[program] = "let in" if b"@RSYNCD: OK" in said else "refused"
            same(f"behind a proxy: {title}, trusting {hosts}", seen)
    for floor in ("sha512", "sha256", "md5", "md4"):
        for greeting in ("31.0 sha512 sha256 sha1 md5 md4", "31.0 sha256 md5", "31.0 sha1", "31.0 md5 md4", "31.0 md4", "31.0", "29.0"):
            seen = {}
            for program in (ref, ours):
                conf, port = configure(program, f"use chroot = no\n[m]\npath = {w}/m\nauth users = ann\nsecrets file = {ctx.tmp}/users\nauth digest = {floor}\n"); d = launch_daemon(program, port, conf)
                try:
                    with socket.create_connection(("127.0.0.1", port), 5) as c:
                        c.settimeout(5); c.sendall(f"@RSYNCD: {greeting}\nm\n".encode()); said = b""
                        try:
                            while b"AUTHREQD" not in said and b"@ERROR" not in said and (more := c.recv(4096)): said += more
                        except OSError: pass
                finally: d.terminate(); d.wait()
                seen[program] = "asked" if b"AUTHREQD" in said else "refused"
            same(f"passwords with {floor} or better, from {greeting}", seen)
    # The protocol lets a proxy say more after the addresses. Stock hangs up then.
    conf, port = configure(ours, f"use chroot = no\nproxy protocol = yes\nproxy protocol hosts = 127.0.0.1\n[four]\npath = {w}/m\nhosts allow = 10.1.2.3\n"); d = launch_daemon(ours, port, conf)
    try:
        with socket.create_connection(("127.0.0.1", port), 5) as c:
            c.settimeout(5); c.sendall(four[:14] + b"\0\x10" + four[16:] + b"\4\0\1x" + b"@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\nfour\n"); said = b""
            try:
                while b"OK\n" not in said and b"@ERROR" not in said and (more := c.recv(4096)): said += more
            except OSError: pass
    finally: d.terminate(); d.wait()
    check("behind a proxy: with more after the addresses", b"@RSYNCD: OK" in said, said)
    if root and sys.platform == "linux":
        fresh(); os.chmod(ctx.tmp, 0o755); os.chown(f"{w}/m/sub/g", 1, 1)
        for title, text, args in (("a root of its own", "use chroot = yes\n[m]\npath = {w}/m\n", ("-a",)), ("following links in it", "use chroot = yes\nmunge symlinks = no\n[m]\npath = {w}/m\n", ("-aL",)), ("a root above it", "use chroot = yes\n[m]\npath = {w}/./m\n", ("-aL",)), ("names in it", "use chroot = yes\nnumeric ids = no\n[m]\npath = {w}/m\n", ("-a",)), *((f"a daemon that's nobody{more}", "use chroot = no\ndaemon uid = nobody\ndaemon gid = nogroup\nlog file = {tmp}/log.service\n[m]\npath = {w}/m\n" + text, ("-a",)) for more, text in (("", "uid = nobody\ngid =\n"), (" and can't be root", ""), (" nor daemon", "uid = daemon\ngid =\n"), (" nor in another group", "uid = nobody\ngid = daemon\n")))):
            seen = {}
            for program in (ref, ours):
                conf, port = configure(program, text); os.chmod(conf, 0o600); open(f"{ctx.tmp}/log.service", "w").close(); os.chmod(f"{ctx.tmp}/log.service", 0o600); d = launch_daemon(program, port, conf)
                try: ids = [l.split()[1:] for l in open(f"/proc/{d.pid}/status") if l.startswith(("Uid", "Gid", "Groups"))]; got = pull(ref, port, *args); time.sleep(0.1); seen[program] = got, ids, sorted({l.split("] ")[1] for l in open(f"{ctx.tmp}/log.service") if "] connect from" in l or "] rsync on" in l})
                finally: d.terminate(); d.wait(); os.remove(conf)
            same(title, seen)
        # A program that knows other users than the system does.
        write(f"{ctx.tmp}/names", '''#!/usr/bin/python3
import os, sys
known = {"uid 1": "bin", "gid 1": "games", "usr bin": "777", "usr daemon": "778", "usr odd one": "779", "grp daemon": "888", "grp games": "889", "usr empty": ""}
for line in iter(sys.stdin.readline, ""):
    if sys.argv[1:] == ["dies"]: sys.exit(1)
    print(known.get(line.rstrip("\\n"), "777" if line == f"usr {os.environ['RSYNC_MODULE_NAME']}{os.environ['RSYNC_ARG1']}\\n" else ""), flush=True)
''', mode=0o755)
        # Stock forgets about "numeric ids = yes" if there's a chroot too.
        for text in ("use chroot = no\nname converter = {tmp}/names", "use chroot = yes\nname converter = {tmp}/names", "use chroot = no\nnumeric ids = yes\nname converter = {tmp}/names", "use chroot = no\nname converter = {tmp}/names dies", "use chroot = no\nname converter = {tmp}/nosuch", "use chroot = yes\nname converter = {tmp}/names %RSYNC_MODULE_NAME%"):
            for args in (["-a", "{m}", "{o}"], ["-a", "--no-i-r", "{m}", "{o}"], ["-a", "{x}", "{m}"], ["-a", "--usermap=0:odd one,2:empty,*:m--server", "{x}", "{m}"], ["-a", "--groupmap=0:nosuch", "{x}", "{m}"]):
                seen = {}
                for program in (ref, ours):
                    fresh(); [os.chown(f"{w}/{n}", i, i) for n, i in (("m/f", 1), ("m/sub/g", 12345), ("x/new", 1))]; write(f"{w}/x/two", "two"); os.chown(f"{w}/x/two", 2, 60); write(f"{w}/x/zero", "zero")
                    conf, port = configure(program, f"read only = no\n{text}\n[m]\npath = {{w}}/m\n"); d = launch_daemon(program, port, conf)
                    try: code = subprocess.run([ref, *(a.replace("{m}", f"rsync://127.0.0.1:{port}/m/").replace("{o}", f"{w}/o/").replace("{x}", f"{w}/x/") for a in args)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=30).returncode
                    finally: d.terminate(); d.wait()
                    seen[program] = code == 0, snapshot(w, dict(check_times=False)) if code == 0 else None
                same(f"names from a program: {text!r} {' '.join(args)}", seen)
        # The daemon in a root of its own, and a module in another inside.
        for text, args in (("[m]\npath = /m\nuse chroot = no\n", ("-a",)), ("[m]\npath = /m\nuse chroot = yes\n", ("-aL",)), ("[m]\npath = {w}/m\nuse chroot = no\n", ("-a",))):
            seen = {}
            for program in (ref, ours):
                fresh(); conf, port = configure(program, "daemon chroot = {w}\nlog file = {tmp}/log.service\n" + text); d = launch_daemon(program, port, conf)
                try: seen[program] = pull(ref, port, *args)
                finally: d.terminate(); d.wait()
            same(f"a daemon in a root of its own: {text!r}", seen)
        if not os.path.exists("/dev/log"):
            seen = {}
            for program in (ref, ours):
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
                    s.bind("/dev/log"); s.settimeout(1); conf, port = configure(program, "use chroot = yes\nsyslog facility = local3\nsyslog tag = mirror\ntransfer logging = yes\n[m]\npath = {w}/m\n"); d = launch_daemon(program, port, conf); lines = []
                    try: pull(ref, port)
                    finally: d.terminate(); d.wait(); os.unlink("/dev/log")
                    try:
                        while True: lines.append(s.recv(4096).decode())
                    except OSError: pass
                lines = [m.groups() for l in lines if (m := re.fullmatch(r"(<\d+>)\w{3} [ \d]\d \d\d:\d\d:\d\d (\w+)\[\d+\]: (.*?)[\n\0]*", l))]
                seen[program] = sorted(l for l in lines if l[2].startswith(("connect from", "rsync on", "send", "building")))
            same("the system's log", seen)
    return results


def launch_daemon(program, port, conf, **env):
    p = subprocess.Popen([program, "--daemon", "--no-detach", f"--config={conf}"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={**os.environ, **env})
    for _ in range(100):
        try: socket.create_connection(("127.0.0.1", port), 1).close(); return p
        except OSError: time.sleep(0.05)
    raise SystemExit(f"{program} --daemon doesn't answer")


def start_daemon(program, port, ctx):
    conf = f"{ctx.tmp}/conf.{port}"
    with open(conf, "w") as f: f.write(CONF.format(port=port, work=f"{ctx.tmp}/w", tmp=ctx.tmp, root=ROOT_CONF.format(work=f"{ctx.tmp}/w") if os.geteuid() == 0 else ""))
    return launch_daemon(program, port, conf)


def http_proxy(answer, port):
    """A proxy for one connection, which leads to a daemon here wherever it's asked to go."""
    srv = socket.create_server(("127.0.0.1", 0)); seen = []
    def pump(a, b):
        try:
            while data := a.recv(65536): b.sendall(data)
            b.shutdown(socket.SHUT_WR)
        except OSError: pass
    def serve():
        with srv, srv.accept()[0] as c:
            asked = b""
            while not asked.endswith(b"\r\n\r\n") and (data := c.recv(1)): asked += data
            seen.append(asked); c.sendall(f"HTTP/1.0 {answer}\r\nVia: us\r\n\r\n".encode())
            if answer[0] != "2": return
            with socket.create_connection(("127.0.0.1", port)) as d:
                t = threading.Thread(target=pump, args=(d, c), daemon=True); t.start(); pump(c, d); t.join(20)
    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1], seen


@functools.cache
def may_trust(tmp):
    """Whether this is root with all its powers. A container's usually isn't."""
    if sys.platform != "linux": return False
    with tempfile.TemporaryDirectory(dir=tmp) as d:
        try: os.setxattr(d, "trusted.x", b""); return True
        except OSError: return False


def daemon_checks(ours, ref, ctx):
    """The same scenarios through rsync://, then what a daemon has to refuse."""
    with open(f"{ctx.tmp}/secrets", "w") as f: f.write("ann:wrong\nbob:tiger\n")
    os.chmod(f"{ctx.tmp}/secrets", 0o600); os.makedirs(f"{ctx.tmp}/w", exist_ok=True)
    base = random.randint(20000, 32000); ports = {ref: base, ours: base + 1}
    daemons = [start_daemon(prog, port, ctx) for prog, port in ports.items()]
    results = []
    def check(name, ok, detail=""): results.append(ok); ok or print(f"FAIL daemon {name}\n    {detail}")
    try:
        chosen = [s for s in SCENARIOS if s["name"] in ("archive_into_nothing", "delta", "compressed_delta", "delete_spares_excluded", "hard_links", "hard_links_here", "odd_names", "relative", "file_to_new_name", "remove_source", "link_dest", "files_from", "backup_dir", "partial_dir", "delay_updates", "temp_dir", "relative_through_links")]
        # Without chroot, a stock 3.5.0 daemon finds none of the files that --files-from names, and says
        # they vanished. It can't be the measure of that.
        if os.geteuid() != 0: chosen = [s for s in chosen if s["name"] != "files_from"]
        for sc in chosen:
            for protocol in (27, 29, 30, 31, None) if sc["protocols"] else (None,):
                for direction in ("push", "pull"):
                    itemize = sc["itemize"] and (protocol or 31) >= 29
                    want = measure(sc, ref, direction, protocol, ctx, itemize, f"rsync://127.0.0.1:{ports[ref]}/open")
                    for client, server in ((ours, ref), (ref, ours), (ours, ours)):
                        got = run(sc, client, server, direction, protocol, ctx, itemize, f"rsync://127.0.0.1:{ports[server]}/open")
                        bad = differences(want, got, itemize)
                        who = f"{'ours' if client == ours else 'stock'}->{'ours' if server == ours else 'stock'}"
                        check(f"{sc['name']} {direction} {who} protocol={protocol}", not bad, "\n    ".join(bad[:5]) + got["err"][:300].decode(errors="replace"))
        w = f"{ctx.tmp}/w"; shutil.rmtree(w, ignore_errors=True); os.makedirs(f"{w}/dir"); write(f"{w}/f", "f"); write(f"{ctx.tmp}/out/secret", "s")
        os.symlink(f"{ctx.tmp}/out", f"{w}/escape")
        write(f"{ctx.tmp}/early", "hello\nworld"); write(f"{ctx.tmp}/early-big", "x" * 5121)
        def go(program, *args, password="tiger", stdin=None, **more):
            p = subprocess.run([program, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=20, env=dict(os.environ, RSYNC_PASSWORD=password, **more))
            return p.returncode, p.stdout
        for client in (ours, ref):
            for server in (ours, ref):
                who = f"{'ours' if client == ours else 'stock'}->{'ours' if server == ours else 'stock'}"; url = f"rsync://bob@127.0.0.1:{ports[server]}"
                for protocol in (28, 31, None):
                    p = f"--protocol={protocol}" if protocol else "--times"
                    code, out = go(client, "-a", p, f"{url}/locked/f", f"{ctx.tmp}/got"); check(f"password {who} {p}", code == 0, out)
                    code, out = go(client, "-a", p, f"{url}/locked/f", f"{ctx.tmp}/got", password="lion"); check(f"wrong password {who} {p}", code == 5, (code, out))
                    code, out = go(client, "-a", p, f"{w}/f", f"{url}/closed/new"); check(f"read only {who} {p}", code != 0 and not os.path.exists(f"{w}/new"), (code, out))
                if os.geteuid() == 0:
                    code, out = go(client, "-a", f"{w}/f", f"{url}/dropped/root-only"); check(f"root becomes nobody {who}", code != 0 and not os.path.exists(f"{w}/root-only"), (code, out))
                code, out = go(client, f"{url}/"); check(f"module list {who}", code == 0 and b"locked" in out and b"open" in out, (code, out))
                conf = f"{ctx.tmp}/conf.{ports[server]}"; far = [f"--rsync-path={server} --config={conf}", "-e", ctx.rsh]
                for name, args, expected in (("by a shell", [*far, "h::open/f"], 0), ("by a shell, as a user", [*far, "bob@h::locked/f"], 0), ("by a shell with its own user", [far[0], "-e", f"{ctx.rsh} -l ann", "bob@h::locked/f"], 0),
                                             ("by a shell as an address", [*far, "rsync://bob@h:77/locked/f"], 0), ("by a shell, unknown", [*far, "h::nothing/f"], 5)):
                    code, out = go(client, "-a", *args, f"{ctx.tmp}/got"); check(f"{name} {who}", code == expected, (code, out))
                code, out = go(client, *far, "h::"); check(f"module list by a shell {who}", code == 0 and b"locked" in out, (code, out))
                for how, command in (("a server", f"exec {server} --server --daemon --config={conf} ."), ("a daemon", f"test %H = far.example -a %% = % && exec {server} --config={conf} --daemon")):
                    code, out = go(client, "-a", "bob@far.example::locked/f", f"{ctx.tmp}/got", RSYNC_CONNECT_PROG=command); check(f"by a program that is {how} {who}", code == 0, (code, out))
                for answer, spec, expected in (("200 OK", "ann:se:cret@127.0.0.1", 0), ("200 OK", "127.0.0.1", 0), ("403 Forbidden", "127.0.0.1", 10)):
                    port, seen = http_proxy(answer, ports[server]); code, out = go(client, "-a", "rsync://bob@far.example:8999/locked/f", f"{ctx.tmp}/got", RSYNC_PROXY=f"{spec}:{port}")
                    asked = b"CONNECT far.example:8999 HTTP/1.0\r\n" + (b"Proxy-Authorization: Basic YW5uOnNlOmNyZXQ=\r\n" if "@" in spec else b"") + b"\r\n"
                    check(f"by a proxy that says {answer} {who}", code == expected and seen == [asked], (code, out, seen))
                code, out = go(client, "-a", f"{url}/open/f", f"{ctx.tmp}/got", RSYNC_PROXY="127.0.0.1"); check(f"proxy without port {who}", code == 10, (code, out))
                code, out = go(client, f"{url}/nothing/"); check(f"unknown module {who}", code == 5, (code, out))
                code, out = go(client, f"{url}/open/"); check(f"file list {who}", code == 0 and b" dir" in out and b" f" in out, (code, out))
                for option, expected in (("-4", 0), ("-6", 10), ("--sockopts=SO_KEEPALIVE,SO_SNDBUF=65536,TCP_NODELAY=1", 0), ("--contimeout=5", 0), (f"--early-input={ctx.tmp}/early", 0), (f"--early-input={ctx.tmp}/early-big", 5), (f"--early-input={ctx.tmp}/none", 5)):
                    if option == "-6" and client == ref and sys.platform == "darwin": continue  # It settles for IPv4 there.
                    code, out = go(client, "-a", option, f"{url}/open/f", f"{ctx.tmp}/got"); check(f"{option} {who}", code == expected, (code, out))
        # Paths with symlinks and wildcards: stock rsync says what they mean.
        shutil.rmtree(w); basic(f"{w}/m"); write(f"{w}/m/st*r", "odd"); write(f"{w}/m/star", "even"); write(f"{w}/out/o", "o"); os.symlink("sub", f"{w}/m/in"); os.symlink("../out", f"{w}/m/away"); settle(w)
        for path in ("m/in/b", "m/in/", "m/in", "m/s*", "m/*/b", "m/st\\*r", "m/st[a]r", "m/none*", "m/*/", "*/a.txt", "m/.*", "m/su?/deep", "m/away/../in/b", "m/sub/.", "m/in/.", "m/.", "./m/./sub/."):
            seen = {}
            for program, server in ((ref, ref), (ref, ours), (ours, ours)):
                got = f"{ctx.tmp}/got3"; shutil.rmtree(got, ignore_errors=True); code, out = go(program, "-a", "--out-format=%i %n", f"rsync://127.0.0.1:{ports[server]}/linked/{path}", f"{got}/")
                seen[program, server] = code, snapshot(got, dict(check_times=False)) if os.path.isdir(got) else None
            for who, what in seen.items(): check(f"path {path} {who}", what == seen[ref, ref], f"{what}, not {seen[ref, ref]}")
        # Destinations that symlinks lead to, inside and outside of the module, or that a file is in the way of.
        for destination in ("gone", "gone/", "gone/x", "away", "away/", "away/x", "away/x/y", "away-file", "away-gone", "in", "in/", "in/.", "in/new", "in-file", "in-file/", "loop", "loop/", "loop/x", "file", "file/", "file/x", "file/x/"):
            for sources in (["f"], ["dir"], ["dir/"], ["f", "dir"]):
                seen = {}
                for program, server in ((ref, ref), (ref, ours), (ours, ref), (ours, ours)):
                    shutil.rmtree(w); shutil.rmtree(f"{ctx.tmp}/out"); write(f"{ctx.tmp}/out/secret", "s"); basic(f"{w}/s/dir"); write(f"{w}/s/f", "new"); write(f"{w}/open/file", "old"); write(f"{w}/open/d/a.txt", "old"); write(f"{w}/out/file", "outside")
                    for name, target in (("gone", "nowhere"), ("away", "../../out"), ("away-file", "../../out/secret"), ("away-gone", "../../out/none"), ("in", "d"), ("in-file", "file"), ("loop", "loop")): os.symlink(target, f"{w}/open/{name}")
                    settle(w); before = snapshot(f"{ctx.tmp}/out", {})
                    code, out = go(program, "-a", *[f"{w}/s/{s}" for s in sources], f"rsync://127.0.0.1:{ports[server]}/open/open/{destination}")
                    # Ours has one error for every path that leads out. A slash after a link to a file means something else to macOS 15, and stock ends with another one.
                    seen[program, server] = bool(code) if destination.startswith("away/") or OLD_MAC and destination == "in-file/" else code, snapshot(f"{w}/open", dict(check_times=False))
                    if server == ours: check(f"nothing outside {sources} {destination}", snapshot(f"{ctx.tmp}/out", {}) == before, out)
                for who, what in seen.items(): check(f"destination {sources} {destination} {who}", what == seen[ref, ref], f"{what}\n    not {seen[ref, ref]}")
        shutil.rmtree(f"{ctx.tmp}/out"); write(f"{ctx.tmp}/out/secret", "s")
        # Where several places match, stock rsync picks one, and ours refuses.
        # There's no shell on the way to take away what protects these from one.
        for args in (["--suffix=~ $a*\\x", "--backup-dir=old *fi[l]es\\y"], ["--suffix=\\\\", "--exclude=su[b]"], ["--protocol=29", "--suffix='\\"], ["-s", "--suffix=~ *\\x"], ["--old-args", "--suffix=~ *\\x"], ["--usermap=0:no such,*:bin", "--groupmap=*:7"]):
            seen = {}
            for program, server in ((ref, ref), (ref, ours), (ours, ref), (ours, ours)):
                shutil.rmtree(w, ignore_errors=True); basic(f"{w}/s"); basic(f"{w}/open"); write(f"{w}/open/a.txt", "older", T0 - 9); write(f"{w}/open/sub/b", "older", T0 - 9); settle(w)
                code, out = go(program, "-ab", *args, f"{w}/s/", f"rsync://127.0.0.1:{ports[server]}/open/open/"); seen[program, server] = code, snapshot(f"{w}/open", dict(check_times=False))
            for who, what in seen.items(): check(f"options as they are {args} {who}", what == seen[ref, ref], f"{what}\n    not {seen[ref, ref]}")
        # Lists of names that are in the module. Stock 3.5.0 only manages with a chroot.
        if os.geteuid() == 0:
            shutil.rmtree(w); basic(f"{w}/m"); write(f"{w}/list", "a.txt\n# not this\nsub/b\n"); write(f"{w}/m/list", "script\n"); write(f"{w}/nul", "big\0sub/b\0"); os.symlink("list", f"{w}/linked"); os.symlink("../../secret", f"{w}/out"); write(f"{ctx.tmp}/secret", "a.txt\n")
            for args in (["--files-from=:/list", "m/"], ["--files-from=:list", "m/"], ["--files-from=:m/list", "m/"], ["-r0", "--files-from=:/nul", "m/"], ["--files-from=:/missing", "m/"], ["--files-from=:/../../list", "m/"], ["--files-from=:/m", "m/"]):
                seen = {}
                for program, server in ((ref, ref), (ref, ours), (ours, ref), (ours, ours)):
                    got = f"{ctx.tmp}/got6"; shutil.rmtree(got, ignore_errors=True); code, out = go(program, *args[:-1], f"rsync://127.0.0.1:{ports[server]}/jailed/{args[-1]}", f"{got}/")
                    seen[program, server] = code == 0, snapshot(got, dict(check_times=False)) if os.path.isdir(got) and code == 0 else None
                for who, what in seen.items(): check(f"names from the module {args} {who}", what == seen[ref, ref], f"{what} not {seen[ref, ref]}: {out[:200]}")
        # Followed symlinks lead anywhere in the module, and nowhere else.
        shutil.rmtree(w); basic(f"{w}/m"); os.unlink(f"{w}/m/dangling"); write(f"{w}/aside/o", "aside"); write(f"{w}/aside/d/e", "deep"); write(f"{w}/secret/s", "secret")
        for n, t in (("in", "sub"), ("aside", "../aside"), ("file", "../aside/o"), ("out", "../../out"), ("file-out", "../../out/secret"), ("absolute", "/aside"), ("loop", "loop"), ("twice", "in/deep")): os.symlink(t, f"{w}/m/{n}")
        os.symlink("../../../out", f"{w}/aside/d/up"); settle(w)
        for module in ("linked", "jailed") if os.geteuid() == 0 else ("linked",):
            for args in (["-aL", "m/"], ["-aL", "m/aside"], ["-aL", "m/file"], ["-aL", "m/file-out"], ["-aL", "m/out/"], ["-aLc", "m/twice/"], ["-ak", "m/"], ["-a", "--copy-unsafe-links", "m/"], ["-rLR", "m/aside/d"], ["-rL", "m/absolute/"], ["-a", "m/absolute/"]):
                seen = {}
                for program, server in ((ref, ref), (ref, ours), (ours, ours)):
                    got = f"{ctx.tmp}/got6"; shutil.rmtree(got, ignore_errors=True); code, out = go(program, *args[:-1], f"rsync://127.0.0.1:{ports[server]}/{module}/{args[-1]}", f"{got}/")
                    files = snapshot(got, dict(check_times=False)) if os.path.isdir(got) else {}
                    if module == "linked":
                        # Stock doesn't open what's outside, but it does tell that it's there: it sends
                        # an empty directory with its owner and permissions.
                        if "-ak" in args: code = None
                        files = {k: v for k, v in files.items() if k.split(b"/")[-1] not in (b"out", b"up")}
                        if list(files) == [b"."]: files = {}
                    seen[program, server] = code, files
                for who, what in seen.items(): check(f"following {module} {args} {who}", what == seen[ref, ref], f"{what}\n    not {seen[ref, ref]}")
        shutil.rmtree(w); basic(f"{w}/m"); write(f"{w}/out/o", "o")
        for path in ("m/in/", "m/su[b]/", "m/in/new/", "m/newer"):
            seen = {}
            for program, server in ((ref, ref), (ref, ours), (ours, ours)):
                shutil.rmtree(f"{w}/m"); basic(f"{w}/m"); os.symlink("sub", f"{w}/m/in"); settle(w)
                code, out = go(program, "-a", f"{w}/out/o", f"rsync://127.0.0.1:{ports[server]}/linked/{path}")
                seen[program, server] = code, snapshot(f"{w}/m", dict(check_times=False))
            for who, what in seen.items(): check(f"writing to path {path} {who}", what == seen[ref, ref], f"{what}, not {seen[ref, ref]}")
        for program, server in ((ref, ref), (ref, ours), (ours, ref), (ours, ours)):
            shutil.rmtree(f"{w}/k", ignore_errors=True); shutil.rmtree(f"{w}/back", ignore_errors=True); url = f"rsync://127.0.0.1:{ports[server]}/munged"
            codes = go(program, "-a", f"{w}/m/", f"{url}/k/")[0], go(program, "-a", f"{url}/k/", f"{w}/back/")[0]
            links = [os.readlink(f"{w}/{x}/link") for x in ("k", "back")]
            check(f"munged module {program} {server}", codes == (0, 0) and links == ["/rsyncd-munged/a.txt", "a.txt"], (codes, links))
        shutil.rmtree(w); os.makedirs(f"{w}/dir"); write(f"{w}/f", "f"); os.symlink(f"{ctx.tmp}/out", f"{w}/escape")
        if sys.platform == "linux":
            privileged(f"{w}/own", None); seen = {}
            for program, server in ((ref, ref), (ref, ours), (ours, ref), (ours, ours)):
                shutil.rmtree(f"{w}/there", ignore_errors=True); subprocess.run(["chmod", "-R", "u+rwx", f"{w}/here"], stderr=subprocess.DEVNULL); shutil.rmtree(f"{w}/here", ignore_errors=True); url = f"rsync://127.0.0.1:{ports[server]}/faked/there/"
                codes = go(program, "-a", f"{w}/own/", url)[0], go(program, "-a", url, f"{w}/here/")[0]
                seen[program, server] = codes, snapshot(f"{w}/there", dict(check_times=False, xattrs=True)), snapshot(f"{w}/here", dict(check_times=False))
            for who, what in seen.items(): check(f"module that fakes root {who}", what == seen[ref, ref] and len(what[2]) > 9, f"{what}, not {seen[ref, ref]}")
            foreign_names(f"{w}/names", None); seen = {}
            for program, server in ((ref, ref), (ref, ours), (ours, ref), (ours, ours)):
                shutil.rmtree(f"{w}/there", ignore_errors=True); shutil.rmtree(f"{w}/here", ignore_errors=True); url = f"rsync://127.0.0.1:{ports[server]}"
                codes = go(program, "-a", "--iconv=utf-8", f"{w}/names/", f"{url}/latin/there/")[0], go(program, "-a", "--iconv=utf-8", f"{url}/latin/there/", f"{w}/here/")[0], go(program, "-a", "--iconv=utf-8", f"{url}/open/f", f"{w}/refused")[0] == 0
                seen[program, server] = codes, snapshot(f"{w}/there", dict(check_times=False)), snapshot(f"{w}/here", dict(check_times=False))
            for who, what in seen.items(): check(f"module with a charset {who}", what == seen[ref, ref] and len(what[2]) > 9, f"{what}, not {seen[ref, ref]}")
        # What a module excludes is out of reach: not listed, not sent, not written, not deleted, not used.
        def fill():
            for x in ("m", "x", "none"): shutil.rmtree(f"{w}/{x}", ignore_errors=True); os.makedirs(f"{w}/{x}")
            for n in ("secret/key", "secret/deep/er", "pub/f", "pub/x.key", "pub/open.key", "only.key"): write(f"{w}/m/{n}", "original " + n)
            for n in ("secret/key", "secret/deep/er", "ok", "y.key", "pub/x.key", "pub/f"): write(f"{w}/x/{n}", "from the client " + n)
            settle(w)
        reads = [["m/"], ["m/secret/"], ["m/secret/key"], ["m/secret"], ["m/secret/deep"], ["m/pub/"], ["m/pub/x.key"], ["m/pub/open.key"], ["m/s*/"], ["m/*/key"], ["m/pub/*"], ["m/pub/../secret/key"], ["-R", "m/secret/key"], ["-R", "m/./pub/x.key"]]
        writes = [["m/"], ["m/secret/"], ["--delete", "m/"], ["--delete", "m/pub/"], ["-c", "--link-dest=/m/secret", "m/pub/"], ["--backup-dir=/m/secret", "-b", "m/"], ["--delete", "--force", "--exclude=*", "--delete-excluded", "m/"]]
        for direction, cases in (("reading", reads), ("writing", writes)):
            for args in cases:
                seen = {}
                for program, server in ((ref, ref), (ref, ours), (ours, ref), (ours, ours)):
                    fill(); got = f"{ctx.tmp}/got4"; shutil.rmtree(got, ignore_errors=True); os.makedirs(got); url = f"rsync://127.0.0.1:{ports[server]}/guarded/{args[-1]}"
                    code, out = go(program, "-a", *args[:-1], *((url, f"{got}/") if direction == "reading" else (f"{w}/x/", url)))
                    seen[program, server] = code, snapshot(got if direction == "reading" else f"{w}/m", dict(check_times=False))
                for who, what in seen.items(): check(f"{direction} around what is excluded {args} {who}", what == seen[ref, ref], f"{what}, not {seen[ref, ref]}")
        # Ours never follows a symlink out of a module, in any part of a path.
        url = f"rsync://127.0.0.1:{ports[ours]}/open"; leak = f"{ctx.tmp}/leak"
        for path in ("escape/secret", "escape/", "../out/secret", "dir/../../out/secret", "/../out/"):
            shutil.rmtree(leak, ignore_errors=True); go(ref, "-rL", f"{url}/{path}", f"{leak}/"); go(ref, "-r", f"{url}/{path}", f"{leak}/")
            check(f"reading {path}", not any("secret" in f for _, _, f in os.walk(leak)), "read a file outside the module")
        for path in ("escape/planted", "escape/", "../out/planted"):
            go(ref, "-a", f"{w}/f", f"{url}/{path}"); check(f"writing {path}", os.listdir(f"{ctx.tmp}/out") == ["secret"], os.listdir(f"{ctx.tmp}/out"))
        # Nor does an option that names another place, or a symlink, reach a single file that a module excludes.
        kept = ("one/f", "up/f~", "up/.parts/f", "shut/f")
        def fill_kept():
            for x in ("k", "x"): shutil.rmtree(f"{w}/{x}", ignore_errors=True)
            for n in kept: write(f"{w}/k/{n}", b"hidden" + text(5000))
            write(f"{w}/k/up/f", "old"); os.symlink("one", f"{w}/k/way"); os.symlink("shut", f"{w}/k/open"); os.symlink("/k/one", f"{w}/k/far"); os.symlink("/k/shut", f"{w}/k/wide")
            write(f"{w}/x/f", b"client" + text(5000)); write(f"{w}/x/open/f", b"client" + text(5000)); write(f"{w}/x/open/new"); write(f"{w}/rules", "- g*\n"); shutil.rmtree(f"{w}/bare", ignore_errors=True); os.makedirs(f"{w}/bare/way"); os.makedirs(f"{w}/bare/far"); write(f"{w}/bare/way/g")
        for program, module in [(p, m) for p in (ref, ours) for m in ("kept", "kept-jailed") if m == "kept" or os.geteuid() == 0]:
            url = f"rsync://127.0.0.1:{ports[ours]}/{module}/k"
            for options, place in [([f"--{kind}-dest={at}", "--size-only"], "up/") for kind in ("link", "copy", "compare") for at in ("/k/one", "../one", "/k/way", "/k/far")] + [
                    (["-yy", "--copy-dest=/k/one", "-I"], "up/"), (["--partial-dir=/k/one"], "up/"), (["--partial-dir=../one"], "up/"), (["--partial-dir=.parts"], "up/"), (["--delay-updates", "--partial-dir=/k/one"], "up/"),
                    (["-b"], "up/"), (["-b", "--inplace"], "up/"), (["-b", "--backup-dir=/k/one"], "up/"), (["-b", "--backup-dir=../way"], "up/"), (["-b", "--backup-dir=/k/far"], "up/"), (["--partial-dir=/k/far"], "up/"), (["-K"], ""), (["-K", "--delete"], ""), (["-K", "--inplace"], ""), (["-Kb"], ""), (["-K", "--ignore-existing"], ""),
                    ([], "way/"), (["--delete"], "way/"), (["--inplace"], "way/"), (["-b"], "way/"), ([], "way/."), (["-R"], "way/"), (["--delete"], "open/"), ([], "far/"), (["-b"], "far/"), ([], "wide/")]:
                fill_kept(); go(program, "-r", "--no-whole-file", *options, f"{w}/x/", f"{url}/{place}")
                seen = {n: open(f"{w}/k/{n}", errors="replace").read(6) if os.path.exists(f"{w}/k/{n}") else None for n in (*kept, "up/f", "shut/new")}
                check(f"what the module {module} keeps, with {options} in {place}", all(seen[n] == "hidden" for n in kept) and seen["up/f"] in ("old", "client", None) and seen["shut/new"] is None, seen)
            # A symlink to something hidden isn't hidden itself. Without chroot its target is changed on arrival.
            if module == "kept-jailed":
                fill_kept(); os.symlink("../shut", f"{w}/x/ln"); os.makedirs(f"{w}/k/alt"); os.symlink("../shut", f"{w}/k/alt/ln"); got = go(program, "-rl", "--compare-dest=/k/alt", f"{w}/x/", f"{url}/up/")
                check(f"a symlink that the module {module} has elsewhere", not os.path.lexists(f"{w}/k/up/ln") and b"ln" not in got[1], got)
            # A name that's refused doesn't take the file's other names with it.
            fill_kept(); write(f"{w}/x/ok"); os.makedirs(f"{w}/x/shut"); os.link(f"{w}/x/ok", f"{w}/x/shut/z"); got = go(program, "-rH", "--no-i-r", f"{w}/x/", f"{url}/")
            check(f"the other name of a file that the module {module} refuses", os.path.exists(f"{w}/k/ok") and not os.path.exists(f"{w}/k/shut/z"), got)
            for options in (["--delete"], ["--delete-delay"], ["--delete", "-b", "--backup-dir=/old"], ["--delete", "--force"], ["--delete", "-y"]):
                fill_kept(); go(program, "-rK", *options, f"{w}/bare/", f"{url}/"); seen = [os.path.exists(f"{w}/k/{n}") for n in kept[:1]]
                check(f"what the module {module} keeps in a linked directory, with {options}", seen == [True], seen)
            # A file of rules counts as read if what it leaves out isn't there.
            for path, options, name in [("way/", o, "g") for o in ([], ["-L"], ["-k"])] + [("", ["-L"], "way/g"), ("", ["-k"], "way/g")] + [("far/", [], "g")] * (module == "kept-jailed"):
                fill_kept(); shutil.copy(f"{w}/rules", f"{w}/k/one/f"); write(f"{w}/k/one/g"); write(f"{w}/k/up/f", "- z\n"); shutil.rmtree(leak, ignore_errors=True)
                got = go(program, "-r", *options, "-f", ": f", f"{url}/{path}", f"{leak}/"); check(f"rules that the module {module} keeps, from {path} with {options}", os.path.exists(f"{leak}/{name}"), got)
            for options in ([], ["-L"], ["-k"], ["-R"], ["-RL"], ["--copy-unsafe-links"]):
                for path in ("", "open/", "open/f", "open/.", "way/f", "way/", "way/.", "up/../way/", "one/f", "far/", "far/f", "wide/", "wide/f"):
                    fill_kept(); shutil.rmtree(leak, ignore_errors=True); go(program, "-r", *options, f"{url}/{path}", f"{leak}/")
                    check(f"reading {module} {path} with {options}", not any(open(f"{b}/{n}", errors="replace").read(6) == "hidden" for b, _, fs in os.walk(leak) for n in fs if not os.path.islink(f"{b}/{n}")), "read what the module keeps")
        for option in ("--exclude-from=/etc/passwd", "--insecure-links", "--copy-devices", "--copy-as=root", f"--log-file={ctx.tmp}/planted"):
            code, out = go(ref, "-a", f"-M{option}", f"{url}/f", f"{ctx.tmp}/got2"); check(f"refuses {option}", code != 0 and b"root:" not in out, (code, out))
    finally:
        for d in daemons: d.terminate(); d.wait()
    settings_checks(ours, ref, ctx, check)
    return results


BATCHED = ("archive_into_nothing", "archive_again", "delta", "compressed_delta", "compressed_new", "delete", "delete_spares_excluded", "hard_links", "odd_names",
           "types_change", "inplace", "append", "append_verify", "checksum", "sparse", "relative", "file_to_new_name", "numeric_ids", "devices", "xattrs", "xattrs_change", "acls", "backup", "crtimes")


def batch_checks(ours, ref, ctx):
    """What one side writes with --write-batch, the other has to turn into the same files."""
    results = []; w = f"{ctx.tmp}/w"; batch = f"{ctx.tmp}/batch"
    def check(name, bad, err=b""):
        results.append(not bad)
        if bad: print(f"FAIL batch {name}\n    " + "\n    ".join(str(b)[:500] for b in bad[:5]) + (f"\n    stderr: {err[:300].decode(errors='replace').strip()}" if err else ""))
    def fresh(sc, alter=None):
        subprocess.run(["chmod", "-R", "u+rwx", w], stderr=subprocess.DEVNULL); shutil.rmtree(w, ignore_errors=True)
        for f in (batch, batch + ".sh"):
            if os.path.exists(f): os.unlink(f)
        os.makedirs(f"{w}/src"); os.makedirs(f"{w}/dst"); sc["setup"](f"{w}/src", f"{w}/dst"); settle(f"{w}/src"); settle(f"{w}/dst")
        subprocess.run(["cp", "-a", f"{w}/dst", f"{w}/copy"], check=True)
        if alter: alter(f"{w}/copy"); settle(f"{w}/copy")
    def go(program, *args):
        try: p = subprocess.run([program, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=60, cwd=w)
        except subprocess.TimeoutExpired as e: return "HANG", plain_lines(sorted(l for l in (e.stdout or b"").split(b"\n") if l)), e.stderr or b""
        return p.returncode, plain_lines(sorted(l for l in p.stdout.split(b"\n") if l)), p.stderr
    def write_and_play(sc, *args, **more):
        for _ in range(3):
            result = write_and_play_once(sc, *args, **more)
            if not unlucky(sc["name"], result["err"] + result.get("told", b"")): break
        return result
    def write_and_play_once(sc, writer, reader, protocol, direction="local", only=False, alter=None, script=False):
        fresh(sc, alter); fn = sc["setup"]; before = snapshot(f"{w}/dst", sc)
        source = getattr(fn, "sources", lambda s: [s + "/"])(f"{w}/src"); target = getattr(fn, "target", lambda d: d + "/")(f"{w}/dst")
        remote = [] if direction == "local" else [f"--rsync-path={ref}", "-e", ctx.rsh]
        args = list(sc["args"]) + ["-i"] + ([f"--protocol={protocol}"] if protocol else [])
        # Protocol 30 with the list in one piece, and the newer ones in many. Stock 3.5.0 waits forever
        # for the end of its own batch when a file in pieces has to be sent again.
        code, out, err = go(writer, *args, *(["--no-inc-recursive"] if protocol == 30 or sc["name"].startswith("append") else []), f"--{'only-' * only}write-batch={batch}", *remote,
                            *(["h:" + s for s in source] if direction == "pull" else source), ("h:" if direction == "push" else "") + target)
        bad = [] if code in sc.get("batch_codes", (0,)) else [f"writing ended with {code}"]
        if only and snapshot(f"{w}/dst", sc) != before: bad.append("the destination changed")
        if bad: return dict(bad=bad, err=err)
        copy = target.replace("/dst", "/copy")
        told = err; code, listed, err = go("sh", batch + ".sh", copy) if script else go(reader, *args, f"--read-batch={batch}", copy)
        return dict(told=told, bad=[], status=code, out=listed, err=err, files=snapshot(f"{w}/copy", sc), written=out)
    def alone(sc, protocol, only):
        """What stock rsync makes of its own batch, unless it waits forever for the end of it."""
        for _ in range(3):
            want = write_and_play(sc, ref, ref, protocol, only=only)
            if want.get("status") != "HANG": break
        return want
    for sc in SCENARIOS:
        if sc["name"] not in BATCHED or sc.get("root") and os.geteuid() != 0 or sc.get("macos") and sys.platform != "darwin" or sc.get("linux") and sys.platform != "linux": continue
        for protocol in (27, 28, 29, 30, 31, None) if sc["protocols"] else (None,):
            if protocol and protocol < 30 and (sc.get("xattrs") or sc["name"] in ("acls",)): continue
            # Without changing the destination, stock rsync too may not notice what a real update would.
            wants = [alone(sc, protocol, only) for only in (False, True)]
            if wants[0]["bad"] or wants[1]["bad"]: check(f"{sc['name']} stock alone", wants[0]["bad"] + wants[1]["bad"]); continue
            for label, writer, reader, direction, only, script in (
                ("ours->stock", ours, ref, "local", False, False), ("stock->ours", ref, ours, "local", False, False), ("ours->ours", ours, ours, "local", True, False),
                ("ours->script", ours, ours, "local", False, True), ("push ours->stock", ours, ref, "push", False, False), ("pull ours->stock", ours, ref, "pull", False, False),
                ("push only ours->stock", ours, ref, "push", True, False), ("pull only ours->stock", ours, ref, "pull", True, False),
            ):
                # Nobody checks the result of an update that isn't made, so a damaged start goes unnoticed.
                if only and sc["name"].startswith("append"): continue
                got = write_and_play(sc, writer, reader, protocol, direction, only, script=script)
                # Stock rsync looks at an attribute while it changes it, and sometimes trips over that.
                if reader == ref and b"Numerical result out of range" in got["err"]: got = write_and_play(sc, writer, reader, protocol, direction, only, script=script)
                if only:
                    # Stock rsync lists what the batch recorded, and links and directories change only later.
                    for r in (wants[1], got): r["out"] = [l for l in r.get("out", []) if l[:2] not in (b"hf", b".d")]
                check(f"{sc['name']} {label} protocol={protocol or 'newest'}", got["bad"] or differences(wants[only], got, (protocol or 31) >= 29), got["err"])
    # A copy that isn't what the batch was made for.
    sc = next(s for s in SCENARIOS if s["name"] == "delta")
    def already(d): shutil.copy2(f"{w}/src/same", f"{d}/same") if os.path.exists(f"{w}/src/same") else None; shutil.copytree(f"{w}/src", d, dirs_exist_ok=True)
    want = write_and_play(sc, ref, ref, None, alter=already); got = write_and_play(sc, ours, ours, None, alter=already)
    check("already up to date", got["bad"] or differences(want, got, True), got["err"])
    fresh(sc); shutil.copytree(f"{w}/src", f"{w}/dst", dirs_exist_ok=True); shutil.rmtree(f"{w}/copy"); os.makedirs(f"{w}/copy")
    go(ours, "-a", f"--write-batch={batch}", f"{w}/src/", f"{w}/dst/"); code, out, err = go(ours, "-a", f"--read-batch={batch}", f"{w}/copy/")
    check("files the batch hasn't got", [] if code == 23 and any(b"No batched update" in l for l in out) else [(code, out, err)])
    for args, expected in ((["-a", f"--read-batch={batch}", f"--write-batch={batch}2", "copy/"], 1), (["-a", f"--read-batch={w}/none", "copy/"], 11),
                           (["-a", f"--read-batch={batch}", "h:copy/"], 1), (["-a", f"--write-batch={w}/none/b", "src/", "dst/"], 3), (["-a", "--protocol=28", f"--read-batch={batch}", "copy/"], 2)):
        codes = [go(p, *args)[0] for p in (ref, ours)]; check(f"error of {args[1:3]}", [] if codes == [expected] * 2 else [f"exit status {codes}, not {expected}"])
    # Damaged on the way: it has to end, by itself, without touching anything else.
    fresh(sc); go(ours, "-az", "--checksum-seed=7", f"--write-batch={batch}", f"{w}/src/", f"{w}/dst/"); whole = open(batch, "rb").read(); r = random.Random(7); worst = []
    write(f"{w}/outside", "here")
    for n in range(60):
        data = bytearray(whole)
        for _ in range(r.randint(1, 6)): data[int(len(data) * r.random() ** 2)] = r.randrange(256)
        with open(batch, "wb") as f: f.write(data[:r.randrange(len(data))] if n % 4 == 0 else data)
        try: code, _, err = go(ours, "-a", f"--read-batch={batch}", f"{w}/copy/")
        except subprocess.TimeoutExpired: code = "HANG"
        if code == "HANG" or code < 0 or code > 35: worst.append((n, code))
    check("damaged files", worst or ([] if open(f"{w}/outside").read() == "here" and sorted(os.listdir(w)) == ["copy", "dst", "outside", "src"] else [os.listdir(w)]))
    fresh(sc); go(ours, "-an", f"--write-batch={batch}", f"{w}/src/", f"{w}/dst/"); check("a dry run writes no batch", [batch] if os.path.exists(batch) else [])
    return results


def differences(want, got, itemize):
    out = []
    if want["status"] != got["status"]: out.append(f"exit status {got['status']}, not {want['status']}")
    if want.get("shared") != got.get("shared"): out.append(f"linked to the earlier copy: {got.get('shared')}, not {want.get('shared')}")
    for part in ("files", "source"):
        a, b = want.get(part), got.get(part)
        if a == b: continue
        if not isinstance(a, dict): out.append(f"{part}: {b}, not {a}"); continue
        for k in sorted(set(a) | set(b)):
            if a.get(k) != b.get(k): out.append(f"{part}: {k!r}\n      want {a.get(k)}\n      got  {b.get(k)}")
    for part in ("out", "log"):
        a, b = want.get(part) or [], got.get(part) or []
        if itemize and a != b: out += [f"{part}: missing {l!r}" for l in a if l not in b] + [f"{part}: extra   {l!r}" for l in b if l not in a] or [f"{part}: {a}, not {b}"]
    return out


# What openrsync does its own way, or fails at with stock rsync too.
OPENRSYNC_DIFFERS = {
    **dict.fromkeys(("partial_dir", "partial_dir_survives_delete", "temp_dir", "delay_updates", "delay_updates_with_backup",
                     "append", "append_verify", "append_verify_compressed", "fuzzy"), "not checked: its versions of these differ or are missing"),
    "link_dest": "links files whose mode differs", "link_dest_over_files": "the same", "link_dest_twice": "aborts",
    "compare_dest": "copies links that are the same",
    "files_from": "reads names its own way", "files_from_recursive": "the same", "files_from_flat": "the same", "files_from_excluded": "the same",
    "relative_without_implied": "has no /./", "mkpath": "has no such option", "modify_window": "has no such option",
    "chosen_zlib_md5": "doesn't negotiate", "chosen_zlibx_xxh64": "doesn't negotiate", "chosen_zstd_md4": "doesn't negotiate",
    "delete_excluded": "breaks the protocol, against stock rsync as well", "protect_and_hide": "ignores the side of a rule",
    "patterns": "**/ doesn't match at the root", "existing": "creates directories", "backup_suffix": "backs up with mode 0",
    "link_dest_replaces": "doesn't", "compare_dest_removes": "doesn't", "copy_dest_replaces": "aborts",
    "backup_dir": "deletes the backups", "backup": "changes directory times", "relative": "has no /./",
    "one_level": "changes directory times", "remove_source": "leaves directories' links",
    "link_dest": "links files whose mode differs", "link_dest_over_files": "the same", "link_dest_twice": "fails an assertion",
    "compare_dest": "copies symlinks it could leave out", "executability": "has its own idea of it", "omit_link_times": "has no such option",
    "keep_dirlinks": "has no such option", "keep_dirlinks_delete": "the same", "keep_dirlinks_outside": "the same",
    "perishable": "speaks protocol 29, which has none", "cvs_exclude": "deletes what it excludes", "cvs_rules": "the same",
    "absolute_rules": "takes them for relative ones", "merge_file": "reads nested files its own way",
}
OPENRSYNC_DIFFERS.update({n: "gives up on symlinks that lead nowhere" for n in ("copy_unsafe_links", "copy_unsafe_dangling", "copy_dirlinks", "copy_dirlinks_and_unsafe", "excluded_dangling_link")})
OPENRSYNC_DIFFERS.update({n: "stops elsewhere in a loop" for n in ("link_loop", "dirlink_loop")})
OPENRSYNC_DIFFERS.update({n: "has no such option" for n in ("ignore_missing", "delete_missing", "delete_missing_force", "delete_missing_dry")})
OPENRSYNC_DIFFERS.update({"prune_protected": "prunes what a rule protects", "partial_dir_left_behind": "keeps the directory"})
OPENRSYNC_DIFFERS.update({s["name"]: "has one checksum and one compression" for s in SCENARIOS if s["name"].startswith(("sums_", "zip_"))})
OPENRSYNC_DIFFERS.update({s["name"]: "reads numbers its own way" for s in SCENARIOS if s["name"].startswith(("size_", "nanoseconds", "taken_back", "refused_", "window_", "zipped", "keeps_", "elsewhere_", "group_", "in_the_way", "without_modes", "names_with_slash", "from_root", "too_old", "xattr_rule", "patterns_only", "maps_taken_back", "in_place_read", "delayed_and_kept", "followed_with", "removed_by_another", "followed_and", "starts_elsewhere", "announces_", "counts_", "named_twice", "both_ways", "names_from", "matches_with", "not_below", "unreadable_", "itemized_before", "inherits_group", "backup_directories", "linked_", "alike_", "aged_names", "dotted_path", "backed_up_before", "unimplied_", "delayed_from_elsewhere", "plainly_", "tops_", "without_referent", "backup_of_links", "nearly_as_old"))})
OPENRSYNC_DIFFERS.update({s["name"]: "doesn't read it" for s in SCENARIOS if s["name"].startswith("env_")})
OPENRSYNC_DIFFERS.update({s["name"]: "tells things its own way" for s in SCENARIOS if s.get("told")})
OPENRSYNC_DIFFERS.update({n: "has no such option" for n in ("skip_compress", "skip_compress_zlib", "skip_compress_without_effect", "skip_compress_lz4", "one_thread", "threads", "threads_zlib", "threads_zlibx", "memory_limit", "memory_unlimited", "memory_limit_too_low", "memory_limit_reached")})
OPENRSYNC_DIFFERS.update({n: "has no such option" for n in ("atimes", "atimes_alone", "atimes_of_other_names", "after_other_names", "after_other_names_at_once", "confine_backups", "confine_root", "munge_links", "munge_links_there", "munge_safe_links", "trust_sender")})
OPENRSYNC_DIFFERS.update({s["name"]: "puts the directory in the new one, and has no --mkpath" for s in SCENARIOS if s["name"].startswith("beside_")})
OPENRSYNC_DIFFERS.update({"copy_links_by_checksum": "takes the checksum of the symlink"})
OPENRSYNC_DIFFERS.update({s["name"]: "has no --fake-super, and leaves the permissions of symlinks" for s in SCENARIOS if s["name"].startswith("links_")})
OPENRSYNC_DIFFERS.update({"files_from_through_links": "reads names its own way", "relative_through_links": "has no /./", "relative_through_links_outside": "the same"})
OPENRSYNC_DIFFERS.update({n: "has no such option" for n in ("secluded_args", "secluded_options", "secluded_wildcards", "old_args", "files_from_there", "files_from_there_flat", "files_from_there_secluded")})
OPENRSYNC_DIFFERS.update({s["name"]: "speaks protocol 29, which has none" for s in SCENARIOS if s["name"].startswith("crtimes")})
OPENRSYNC_DIFFERS.update({n: "has no --no-inc-recursive" for n in ("hard_links_listed", "hard_links_here", "hard_links_ignoring", "hard_links_existing", "hard_links_again", "hard_links_dry")})
OPENRSYNC_DIFFERS.update({"in_one_piece": "has no such option", "piecewise_damaged": "not checked: its --append differs"})
OPENRSYNC_DIFFERS.update({n: "ignores --chmod" for n in ("chmod", "chmod_twice", "chmod_without_perms")})
OPENRSYNC_DIFFERS.update({s["name"]: "doesn't anchor patterns at their file, nor clear them" for s in SCENARIOS if s["name"].startswith(("dir_merge", "filter_file", "ruled_above"))})

if OLD_MAC: OPENRSYNC_DIFFERS["sparse"] = "leaves a file of nothing but zeros empty, up to macOS 15"


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("brsync"); ap.add_argument("--rsync", default="rsync"); ap.add_argument("-k", default="")
    ap.add_argument("--protocols", default="27,28,29,30,31,32,33"); ap.add_argument("-v", action="store_true")
    ctx = ap.parse_args(); ours = os.path.abspath(ctx.brsync); ref = os.path.abspath(shutil.which(ctx.rsync))
    REFERENCE.append(ref); ctx.tmp = os.path.realpath(tempfile.mkdtemp(prefix="brsync-interop."))
    ctx.rsh = os.path.join(ctx.tmp, "rsh")
    with open(ctx.rsh, "w") as f: f.write('#!/bin/sh\n[ "$1" = -l ] && shift 2\nshift\nexec sh -c "$*"\n')
    os.chmod(ctx.rsh, 0o755); os.umask(0o022)
    about = subprocess.run([ref, "--version"], stdout=subprocess.PIPE).stdout; stock = b"openrsync" not in about
    # From some version after 3.5.0 on, stock rsync leaves deletions out of the log file.
    ctx.version = tuple(int(n) for n in m[1].split(b".")) if stock and (m := re.search(rb"version v?(\d+\.\d+\.\d+)", about)) else (0,)
    ctx.logs_deletions = ctx.version == (3, 5, 0)
    global counts_blocks
    newest = int((re.search(rb"protocol version (\d+)", about) or [0, b"29"])[1]); counts_blocks = newest >= 33
    passed = failed = 0; start = time.time()
    for sc in SCENARIOS:
        if ctx.k not in sc["name"] or (sc.get("root") and os.geteuid() != 0) or (sc.get("unprivileged") and os.geteuid() == 0): continue
        if sc.get("trusted") and not may_trust(ctx.tmp): continue
        # What looks different in older versions.
        if ctx.version < sc.get("since", (0,)): continue
        if sc.get("linux") and sys.platform != "linux" or sc.get("macos") and sys.platform != "darwin": continue
        if not stock and sc["name"] in OPENRSYNC_DIFFERS: continue
        asked = [int(p) for p in ctx.protocols.split(",") if int(p) <= newest and int(p) not in (32,) * (newest > 32)]
        for protocol in [p for p in asked if sc["protocols"] is True or p in sc["protocols"]] if sc["protocols"] and stock else [None]:
            for direction in ("push",) if sc.get("push_only") else ("pull",) if sc.get("pull_only") else ("push", "pull"):
                # Before protocol 29 the two ends list different things, and openrsync always does.
                itemize = sc["itemize"] and stock and (protocol or 31) >= 29
                want = measure(sc, ref, direction, protocol, ctx, itemize)
                pairs = [("ours->stock", ours, ref), ("stock->ours", ref, ours)] + ([("ours->ours", ours, ours)] if direction == "push" or sc.get("remote") else [])
                if direction == "push" and protocol in (None, 31) and not sc.get("remote") and not sc.get("no_local"): pairs.append(("local", ours, ours))
                for label, client, server in pairs:
                    if label == "local": want = measure(sc, ref, "local", protocol, ctx, itemize)
                    got = run(sc, client, server, "local" if label == "local" else direction, protocol, ctx, itemize)
                    if not ctx.logs_deletions:
                        for r in (want, got): r["log"] = [l for l in r.get("log", []) if not l.startswith((b"*deleting", b"del. "))]
                    bad = differences(want, got, itemize)
                    if not bad: passed += 1; continue
                    failed += 1
                    print(f"FAIL {sc["name"]} {direction} {label} protocol={protocol or 'newest'}")
                    for b in bad[:6]: print("   ", b)
                    if got["err"]: print("    stderr:", got["err"][:400].decode(errors="replace").strip())
                    if ctx.v: print("    ran:", " ".join(got["argv"]))
    if ctx.k in "other": results = other_checks(ours, ctx); passed += sum(results); failed += results.count(False)
    if ctx.k in "crowded names": results = crowded_checks(ours, ctx); passed += sum(results); failed += results.count(False)
    if ctx.k in "appended elsewhere": results = append_checks(ours, ctx); passed += sum(results); failed += results.count(False)
    if stock and ctx.k in "mounts": results = mount_checks(ours, ref, ctx); passed += sum(results); failed += results.count(False)
    if stock and ctx.k in "arguments": results = argument_checks(ours, ref, ctx); passed += sum(results); failed += results.count(False)
    if stock and ctx.k in "lists":
        results = list_checks(ours, ref, ctx); passed += sum(results); failed += results.count(False)
    if stock and ctx.k in "batch":
        results = batch_checks(ours, ref, ctx); passed += sum(results); failed += results.count(False)
    if stock and ctx.k in "service":
        results = service_checks(ours, ref, ctx); passed += sum(results); failed += results.count(False)
    if stock and ctx.k in "daemon":
        results = daemon_checks(ours, ref, ctx); passed += sum(results); failed += results.count(False)
    subprocess.run(["chmod", "-R", "u+rwx", ctx.tmp]); shutil.rmtree(ctx.tmp, ignore_errors=True)
    print(f"{passed} passed, {failed} failed in {time.time() - start:.0f} s")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
