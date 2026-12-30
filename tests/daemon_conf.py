#!/usr/bin/env python3
"""Checks what the settings of rsyncd.conf do, against a stock daemon with the same file.

A stock rsync is the client of both daemons, so any difference comes from the daemon. What counts is
the exit status, the files on both sides and, where a case asks for it, what was printed, what the
log says, or what a program of the administrator was told.

    tests/daemon_conf.py build/brsync [--rsync PATH] [-k TEXT]
"""
import argparse, concurrent.futures, glob, itertools, os, random, re, shutil, signal, socket, stat, subprocess, sys, tempfile, time

T0 = 1_600_000_000
CASES = []
# Each daemon has a port that no other gets, below those that systems hand out. One that anybody could take would let
# another case's daemon answer for one that doesn't start.
PORTS = itertools.count(random.randint(20000, 28000))


def free_port():
    for port in PORTS:
        try: socket.create_server(("127.0.0.1", port)).close(); return port
        except OSError: pass


def case(name, conf, *steps, root=None, **more):
    """`conf` is the module, or a tuple of what goes before it and the module. A step is a command line for
    the client, or a function. {U} is the daemon, {M} the module's directory, {W} everything's.

    `stops` is for a file that stock rsync serves and brsync doesn't start with, on purpose."""
    CASES.append(dict(name=name, conf=conf if isinstance(conf, tuple) else ("", conf), steps=steps, root=root, **more))


def write(path, data="", mode=0o644, mtime=T0):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f: f.write(data if isinstance(data, bytes) else data.encode())
    os.chmod(path, mode); os.utime(path, (mtime, mtime))


def fill(w):
    for f, d in (("a.txt", "a"), ("b.o", "o"), ("sub/c.txt", "c"), ("sub/deep/d.o", "d"), ("secret/key", "k")): write(f"{w}/m/{f}", d)
    write(f"{w}/m/run", "#!/bin/sh\n", 0o755); os.symlink("a.txt", f"{w}/m/link"); write(f"{w}/m2/two", "2")
    for f, d in (("new.txt", "new"), ("a.txt", "changed"), ("sub/e.txt", "e"), ("up.o", "u")): write(f"{w}/s/{f}", d, mtime=T0 + 9)
    write(f"{w}/s/go", "x", 0o755); os.symlink("/etc/passwd", f"{w}/s/away"); os.makedirs(f"{w}/o")
    write(f"{w}/secrets", "# people\nann:lion\nbob:tiger\n@sys:shared\n", 0o600); write(f"{w}/open-secrets", "bob:tiger\n", 0o644)
    for d, _, _ in os.walk(w, topdown=False): os.utime(d, (T0, T0))


PULL, PUSH = "-rltp {U}/m/ {W}/o/", "-rltp {W}/s/ {U}/m/"
RW = "read only = no\n"

# ---- who may do what

case("plain", "", PULL, PUSH)
case("writable", RW, PUSH, PULL)
case("write only", RW + "write only = yes", PUSH, PULL)
case("listing", "comment = some words", "{U}/", "{U}/m/", shows=True)
case("not listed", "list = no", "{U}/", PULL, shows=True)
case("motd", ("motd file = {W}/motd\n", ""), "{U}/", PULL, "--no-motd {U}/", before=lambda w: write(f"{w}/motd", "hello\nthere\n"), shows=True)
case("unknown module", "", "{U}/nothing/", "{U}/nothing/x {W}/o/")
case("disabled", "max connections = -1", PULL)
for allow in ("127.0.0.1", "127.0.0.0/8", "127.0.0.0/255.0.0.0", "10.0.0.0/8", "10.1.1.1 127.0.0.1", "10.1.1.1,127.0.0.1", "localhost", "*.example", "127.0.0.1/33", "::1", "128.0.0.0/1", "0.0.0.0/0", "nosuch.invalid"):
    case(f"hosts allow {allow}", f"hosts allow = {allow}", PULL)
    case(f"hosts deny {allow}", f"hosts deny = {allow}", PULL)
case("hosts deny all", "hosts deny = *", PULL, "{U}/")
case("hosts both", "hosts allow = 127.0.0.1\nhosts deny = *", PULL)
case("hosts neither", "hosts allow = 10.0.0.1\nhosts deny = 10.0.0.2", PULL)
case("hosts denied and hidden", "hosts deny = *\nlist = no", PULL, shows=True)

AUTH = "auth users = {}\nsecrets file = {{W}}/secrets\n"
def people(*names): return [f"-rltp rsync://{n}@{{H}}/m/ {{W}}/o/{n}/" for n in names]
for users in ("bob", "bob ann", "bob,ann", "b*", "bob:deny ann", "*:deny", "bob:ro", ", bob, ann", "joe", "bob:rw", "BOB", "b?b ann:deny"):
    case(f"auth {users}", AUTH.format(users), *people("bob", "ann", "joe"), password="tiger")
case("auth ro on a writable module", RW + AUTH.format("bob:ro"), "-rltp {W}/s/ rsync://bob@{H}/m/", *people("bob"), password="tiger")
case("auth rw on a read-only module", AUTH.format("bob:rw ann"), "-rltp {W}/s/ rsync://bob@{H}/m/", password="tiger")
case("auth wrong password", AUTH.format("bob"), *people("bob"), password="lion")
case("auth group", AUTH.format("@sys"), *people("sys", "root", "bob"), password="shared")
case("auth no secrets", "auth users = bob", *people("bob"), password="tiger")
case("auth missing secrets", "auth users = bob\nsecrets file = {W}/none", *people("bob"), password="tiger")
case("auth open secrets", "auth users = bob\nsecrets file = {W}/open-secrets", *people("bob"), password="tiger")
case("auth without strict modes", "auth users = bob\nsecrets file = {W}/open-secrets\nstrict modes = no", *people("bob"), password="tiger")
for least in ("sha512", "sha1", "md5"):
    case(f"auth digest {least}", AUTH.format("bob") + f"auth digest = {least}", *people("bob"), password="tiger")

# Stock lets nobody in, but only says so to who tries.
case("auth digest nosuch", AUTH.format("bob") + "auth digest = nosuch", *people("bob"), password="tiger", stops=True)

# ---- what is there

for rules in ("exclude = *.o", "exclude = *.o /secret/", "exclude = /secret/***", "include = b.o\nexclude = *.o", "filter = - *.o", "filter = - /secret/  + *.o", "filter = + b.o - *.o",
              "exclude from = {W}/rules", "include from = {W}/rules\nexclude = *", "exclude = + a.txt *.txt", "filter = P a.txt", "exclude = sub"):
    case(f"rules {rules.splitlines()}", RW + rules, PULL, "-rltp --delete {W}/s/ {U}/m/", "{U}/m/b.o {W}/o/", "{U}/m/secret/key {W}/o/", "-rltp {W}/s/up.o {U}/m/b.o", before=lambda w: write(f"{w}/rules", "*.o\n# not this\n/secret\n"))
case("incoming chmod", RW + "incoming chmod = Dg+s,ug+w,Fo-r", PUSH, "-rlt {W}/s/ {U}/m/again/")
def private_copy(w):
    for f in ("a.txt", "sub/e.txt"): write(f"{w}/m/alt/{f}", "x", mtime=T0 - 9)
    os.chmod(f"{w}/m/alt/sub", 0o700)
for kind in ("link", "copy", "compare"): case(f"incoming chmod and --{kind}-dest", RW + "incoming chmod = F600,D755", f"-ri --exclude=away --{kind}-dest=/alt {{W}}/s/ {{U}}/m/fresh/", f"-rti --exclude=away --{kind}-dest=/alt {{W}}/s/ {{U}}/m/newer/", before=private_copy, shows=True)
case("outgoing chmod", "outgoing chmod = a+rwX,go-w", PULL, "-rlt {U}/m/ {W}/o/again/")
case("ignore nonreadable", "ignore nonreadable = yes", PULL, before=lambda w: os.chmod(f"{w}/m/a.txt", 0), root=False)
case("nonreadable", "", PULL, before=lambda w: os.chmod(f"{w}/m/a.txt", 0), root=False)
case("numeric ids", "numeric ids = yes", "-rltpog {U}/m/ {W}/o/", root=True)
case("munged", RW + "munge symlinks = yes", PUSH, PULL)
case("not munged", RW + "munge symlinks = no", PUSH, PULL)
case("munged by itself", RW, PUSH)
case("temp dir", RW + "temp dir = /tmp-here", PUSH, before=lambda w: os.makedirs(f"{w}/m/tmp-here"))
case("fake super", RW + "fake super = yes", "-rltpog {W}/s/ {U}/m/", "-rltpog {U}/m/ {W}/o/")
case("charset", RW + "charset = latin1", "-rltp --iconv=utf8 {W}/s/ {U}/m/", before=lambda w: write(f"{w}/s/caf\u00e9", "c"))
case("no charset", RW, "-rltp --iconv=utf8 {W}/s/ {U}/m/")
case("path with a dot", "path = {W}/./m", PULL, root=False)
case("path from the environment", "path = {W}/%WHERE%", PULL, env=dict(WHERE="m2"))
case("path of a user", AUTH.format("bob") + "path = {W}/%RSYNC_USER_NAME%", *people("bob"), password="tiger", before=lambda w: write(f"{w}/bob/mine", "b"))
case("unknown variable", "comment = 100%% %NOSUCH% 5% x", "{U}/", shows=True)
case("path that isn't there", "path = {W}/none", PULL)

# ---- how the file is read

case("names of settings", "Read Only = No\nCOMMENT = x\nh o s t s allow=127.0.0.1", PUSH, "{U}/", shows=True)
case("words for yes and no", "read only = false\nlist = 0", PUSH, "{U}/", shows=True)
# Stock takes it for one or the other, and that decides who may write.
case("odd word for yes", "read only = maybe", PUSH, stops=True)
case("comments and lines that go on", "# one\n  ; two\ncomment = first \\\n   second\nread only = \\\nno", PUSH, "{U}/", shows=True)
case("defaults before modules", ("read only = no\ncomment = for all\n", ""), PUSH, "{U}/", shows=True)
case("back to global", ("[first]\npath = {W}/m2\n[global]\ncomment = later\nread only = no\n", ""), PUSH, "{U}/", "-r {W}/s/ {U}/first/", shows=True)
case("spaces in a name", ("[ two   words ]\npath = {W}/m2\n", ""), "{U}/", "-r {W}/s/ {U}/two words/", shows=True, whole=True)
# It could be a "hosts allow" with a typing mistake.
case("unknown setting", "no such thing = 1", PULL, stops=True)
case("the same module twice", "comment = one\n[m]\npath = {W}/m2\ncomment = two", "{U}/", "-rltp {U}/m/ {W}/o/", shows=True)
case("included file", ("&include {W}/more.conf\n", ""), "{U}/", "-r {U}/extra/ {W}/o/", before=lambda w: write(f"{w}/more.conf", f"[extra]\npath = {w}/m2\ncomment = from a file\n"), shows=True)
case("included directory", ("&include {W}/conf.d\n", ""), "{U}/", before=lambda w: (write(f"{w}/conf.d/b.conf", f"[b]\npath = {w}/m2\n"), write(f"{w}/conf.d/a.conf", f"[a]\npath = {w}/m2\n"), write(f"{w}/conf.d/c.txt", "[c]\n")), shows=True)
case("merged file", ("&merge {W}/more.conf\n", ""), "{U}/", PUSH, before=lambda w: write(f"{w}/more.conf", "comment = merged\nread only = no\n"), shows=True)

# ---- options

for refused in ("delete", "c", "checksum", "compress", "z", "* !a !v", "delete-* !delete-during", "a", "* !a !delete !delete-during", "links", "p*", "checksum-choice", "times", "*", "timeout", "owner"):
    case(f"refuse {refused}", RW + f"refuse options = {refused}", "-r {W}/s/ {U}/m/", "-rltp {W}/s/ {U}/m/", "-rltpv --delete {W}/s/ {U}/m/", "-rltpv --delete-after {W}/s/ {U}/m/", "-rltpvc {W}/s/ {U}/m/", "-rltpvz {W}/s/ {U}/m/",
         "-r --checksum-choice=md5 --timeout=9 {W}/s/ {U}/m/", "-rn {W}/s/ {U}/m/", "-rlptgoD {U}/m/ {W}/o/")
# Options with several names, and those that turn on another.
for refused, how in (("del", "--delete-during"), ("delete-during", "-M--del"), ("cc", "--checksum-choice=md5"), ("compress-choice", "--zc=zlib"), ("protect-args", "-s"), ("out-format", "-M--log-format=%n"), ("time-limit", "-M--stop-after=9"),
                     ("i-r", "-M--inc-recursive"), ("ignore-non-existing", "--existing"), ("partial", "--inplace"), ("partial", "--append"), ("partial", "--partial-dir=.p"), ("inplace", "--append-verify"), ("append", "--append-verify"),
                     ("backup", "--backup-dir=k"), ("devices", "-a"), ("specials", "-D"), ("specials", "--devices"), ("no-specials", "--devices"), ("* !a !d !r", "--no-i-r"), ("* !a", "-a --no-devices"), ("* !a", "-a --no-specials"), ("a", "--specials"), ("a", "--devices"), ("* !a !d !r !no-*", "--no-i-r"), ("compress", "--skip-compress=o"), ("compress", "--compress-level=3")):
    case(f"refuse {refused}, asked for {how}", RW + f"refuse options = {refused}", f"-r {how} {{W}}/s/ {{U}}/m/", f"-r {how} {{U}}/m/ {{W}}/o/")
case("log file asked by a client", RW, "-r -M--log-file={W}/theirs {W}/s/ {U}/m/")
case("devices asked by a client", RW, "-r -M--write-devices {W}/s/ {U}/m/", "-r -M--copy-devices {U}/m/ {W}/o/")
case("dont compress", "dont compress = *", "-rz {U}/m/ {W}/o/")
case("ignore errors", "ignore errors = yes", "-r --delete {U}/m/ {W}/o/")
case("timeout", "timeout = 5", PULL)

# ---- what is written down

LOG = "log file = {W}/log\ntransfer logging = yes\n"
for form in (None, "%o %n %l", "%i %n%L", "%h [%a] %m (%u) %f %l", "%-12n|%8l|%'l", "%P/%f %B %U %G"):
    case(f"log format {form}", (LOG + (f"log format = {form}\n" if form else ""), RW + "reverse lookup = no"), PULL, "-rltp --delete {W}/s/ {U}/m/", logs="log")
case("log without transfers", ("log file = {W}/log\n", RW + "reverse lookup = no"), PUSH, "{U}/", "{U}/nothing/", logs="log")
case("log of a module", ("log file = {W}/log\n", RW + "reverse lookup = no\nlog file = {W}/own\ntransfer logging = yes"), PUSH, logs="own")
case("pid file", ("pid file = {W}/pid\n", ""), PULL, lambda t: t.note("pid", os.path.exists(f"{t.w}/pid") and open(f"{t.w}/pid").read().strip() == str(t.daemon.pid)))

# Each in a file of its own: the last program of a visit can still run when the first of the next one does.
SAY = "sh -c 'exec > {W}/told.$$; env | grep ^RSYNC_ | grep -v \"PID=\\|HOST_NAME\\|RAW_STATUS\" | sort; echo {0}'"
def told(when, how=SAY): return f"{when} exec = {how.replace('{0}', when)}\n"
case("programs around a transfer", RW + told("pre-xfer") + told("post-xfer") + told("early"), PULL, PUSH, "{U}/m/nothing {W}/o/", tells="told")
case("programs told of the user", AUTH.format("bob") + told("pre-xfer") + told("post-xfer"), *people("bob"), password="tiger", tells="told")
for when in ("early", "pre-xfer", "post-xfer"):
    case(f"{when} exec fails", RW + told("post-xfer") + f"{when} exec = sh -c 'echo no way; exit 3'\n", PUSH, tells="told", shows=when == "pre-xfer")
case("early input", "early exec = sh -c 'cat > {W}/told'", "-r --early-input={W}/a-file {U}/m/ {W}/o/", before=lambda w: write(f"{w}/a-file", "early\nwords"), tells="told")

# ---- who it runs as

case("uid and gid", RW + "uid = daemon\ngid = daemon", "-rltpog {W}/s/ {U}/m/", before=lambda w: subprocess.run(["chown", "-R", "daemon:daemon", f"{w}/m"]), root=True)
case("uid by number", RW + "uid = 1\ngid = 1", "-rltpog {W}/s/ {U}/m/", before=lambda w: subprocess.run(["chown", "-R", "1:1", f"{w}/m"]), root=True)
case("several groups", RW + "uid = daemon\ngid = daemon sys", "-rltpog --chown=:sys {W}/s/ {U}/m/", before=lambda w: subprocess.run(["chown", "-R", "daemon:daemon", f"{w}/m"]), root=True)
case("nobody by itself", RW, PUSH, before=lambda w: os.chmod(f"{w}/m", 0o777), root=True, whoever=True)
case("root on purpose", RW + "uid = 0\ngid = 0", "-rltpog {W}/s/ {U}/m/", root=True, whoever=True)
case("a user that isn't there", RW + "uid = nosuch", PUSH, root=True)
for chroot in ("yes", "no", "unset"):
    case(f"chroot {chroot}", RW + f"use chroot = {chroot}", PUSH, "-rL {U}/m/ {W}/o/", root=True, whoever=True, before=lambda w: (os.symlink("/etc/hostname", f"{w}/m/out"), os.symlink("/a.txt", f"{w}/m/in")))
case("chroot of a split path", RW + "path = {W}/./m\nuse chroot = yes", PUSH, PULL, root=True)

# ---- the connection

def talk(t, *lines, port=None):
    with socket.create_connection(("127.0.0.1", port or t.port), 5) as c:
        c.settimeout(3); f = c.makefile("rb"); got = []
        for l in lines: c.sendall(l.encode())
        try:
            while line := f.readline(): got.append(re.sub(r"\d\d\.\d.*|(?<=AUTHREQD ).*", "", line.decode(errors="replace").rstrip()))
        except OSError: pass
        return got

HELLO = "@RSYNCD: 31.0 md5\n"
case("asked for the list", "comment = c", lambda t: t.note("list", talk(t, HELLO, "#list\n")), lambda t: t.note("empty", talk(t, HELLO, "\n")), lambda t: t.note("command", talk(t, HELLO, "#nosuch\n")))
case("proxy protocol", ("proxy protocol = yes\nproxy protocol hosts = 127.0.0.1\n", "hosts allow = 1.2.3.4"), PULL,
     *[(lambda h: lambda t: t.note(h, talk(t, h, HELLO, "m\n")[-1:]))(h) for h in ("PROXY TCP4 1.2.3.4 5.6.7.8 99 873\r\n", "PROXY TCP4 9.9.9.9 5.6.7.8 99 873\r\n", "PROXY UNKNOWN\r\n", "PROXY nonsense\r\n")])
def crowd(t):
    held = socket.create_connection(("127.0.0.1", t.port), 5); held.sendall((HELLO + "m\n").encode()); held.settimeout(3); time.sleep(0.4)
    t.run(PULL); held.close(); time.sleep(0.4); t.run(PULL)
case("too many connections", "max connections = 1\nlock file = {W}/lock", crowd)


# ---- running

class Trial:
    def __init__(t, c, server, ctx):
        t.c, t.w, t.notes, t.out = c, tempfile.mkdtemp(prefix="w", dir=ctx.tmp), [], []; os.chmod(t.w, 0o755); t.client = ctx.ref; t.server = server
        fill(t.w)
        if c.get("before"): c["before"](t.w)
        before, module = c["conf"]
        t.port = free_port()
        # As root, a daemon becomes nobody, who could write nothing here.
        who = "" if os.geteuid() or c.get("whoever") or "uid =" in module else "uid = 0\ngid = 0\n"
        plain = "" if "use chroot" in module or os.geteuid() == 0 else "use chroot = no\n"
        path = "" if "path =" in module else "path = {W}/m\n"
        text = f"port = {t.port}\naddress = 127.0.0.1\n{before}[m]\n{path}{who}{plain}{module}\n"
        write(f"{t.w}/conf", text.replace("{W}", t.w))
        t.daemon = subprocess.Popen([server, "--daemon", "--no-detach", f"--config={t.w}/conf"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=dict(os.environ, **c.get("env", {})))
        for _ in range(100):
            try: socket.create_connection(("127.0.0.1", t.port), 1).close(); break
            except OSError: time.sleep(0.03)
        else: t.notes.append("the daemon doesn't answer")

    def note(t, what, value): t.notes.append((what, value))

    def run(t, line):
        here = f"127.0.0.1:{t.port}"; words = line.split(" ") if not t.c.get("whole") else [w for w in re.split(r" (?=-|\{)", line) if w]
        args = [w.replace("{U}", f"rsync://{here}").replace("{H}", here).replace("{W}", t.w) for w in words]
        try:
            p = subprocess.run([t.client, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, env=dict(os.environ, RSYNC_PASSWORD=t.c.get("password", "")))
            # A client that's refused hears why, or finds the connection closed first.
            t.notes.append((line, "refused" if p.returncode in (4, 5, 10, 12) else p.returncode)); t.out.append(p.stdout.decode(errors="replace") if t.c.get("shows") else ""); t.err = p.stderr
        except subprocess.TimeoutExpired: t.notes.append((line, "HANG"))

    def finish(t):
        # What runs after the last visit takes its time on a busy machine.
        size = lambda: [os.path.getsize(p) for k in ("logs", "tells") if k in t.c for p in sorted(glob.glob(f"{t.w}/{t.c[k]}*"))]
        time.sleep(0.15); before = None
        # Nobody waits for the program after a transfer, and in Rosetta it's slow to start.
        late = "post-xfer" in t.c["conf"][1]
        while before != size(): before = size(); time.sleep(1.5 if late else 0.3 if before else 0)
        t.daemon.send_signal(signal.SIGTERM)
        try: t.daemon.wait(5)
        except subprocess.TimeoutExpired: t.daemon.kill(); t.notes.append("the daemon doesn't stop")
        seen = {f"status of {n[0]}" if isinstance(n, tuple) and isinstance(n[1], (int, str)) else f"note {i}": n[1] if isinstance(n, tuple) else n for i, n in enumerate(t.notes)}
        for i, o in enumerate(t.out):
            # The module's own directory is as old as this run.
            if t.c.get("shows"): seen[f"printed by {i}"] = re.sub(r"\S+ \S+ \.\n", ".\n", o)
        for d in ("m", "m2", "o"):
            for b, ds, fs in os.walk(f"{t.w}/{d}"):
                for n in ds + fs:
                    p = os.path.join(b, n); s = os.lstat(p); kind = "->" + os.readlink(p) if stat.S_ISLNK(s.st_mode) else open(p, "rb").read()[:200] if stat.S_ISREG(s.st_mode) and os.access(p, os.R_OK) else ""
                    when = int(s.st_mtime) if s.st_mtime < T0 + 10_000_000 else "now"
                    seen[os.path.relpath(p, t.w)] = (oct(s.st_mode), s.st_uid, s.st_gid, when if not stat.S_ISDIR(s.st_mode) else "", kind)
        for key in ("logs", "tells"):
            if key not in t.c: continue
            files = sorted(glob.glob(f"{t.w}/{t.c[key]}*")) if key == "tells" else [p] if os.path.exists(p := f"{t.w}/{t.c[key]}") else []
            texts = [open(p, errors="replace").read() for p in files] or ["no file"]
            # What each program was told is one thing, whatever the order they ran in.
            lines = [l for x in texts for l in x.splitlines()] if key == "logs" else [x.replace("\n", " ") for x in texts]
            clean = [re.sub(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[\d+\] ", "", l).replace(str(t.port), "PORT").replace(t.w, "{W}") for l in lines]
            clean = [re.sub(r"(sent|received) [\d,]+ bytes", r"\1 N bytes", l) for l in clean if not re.match(r"rsyncd version|brsync|connect from|name lookup|sent 0 bytes", l)]
            # The connection that only found out whether it listens can end in a complaint.
            clean = [l for l in clean if not re.match(r"rsync: .*(safe_read failed|connection unexpectedly closed \(0 bytes)|rsync error: error in rsync protocol data stream \(code 12\)", l)]
            seen[key] = sorted(clean)
        return seen


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("brsync"); ap.add_argument("--rsync", default="rsync"); ap.add_argument("-k", default=""); ap.add_argument("-j", type=int, default=8); ap.add_argument("--stock", action="store_true", help="only print what stock rsync does")
    ctx = ap.parse_args(); ours = os.path.abspath(ctx.brsync); ctx.ref = shutil.which(ctx.rsync); ctx.tmp = os.path.realpath(tempfile.mkdtemp(prefix="brsync-conf.")); os.chmod(ctx.tmp, 0o755); os.umask(0o022)
    passed = failed = 0; start = time.time()
    def look(c, server):
        t = Trial(c, server, ctx)
        for s in c["steps"]: s(t) if callable(s) else t.run(s)
        return t.finish()
    chosen = [c for c in CASES if ctx.k in c["name"] and (c["root"] is None or c["root"] == (os.geteuid() == 0))]
    with concurrent.futures.ThreadPoolExecutor(ctx.j) as pool:
        looks = [(c, [pool.submit(look, c, server) for server in ((ctx.ref,) if ctx.stock else (ctx.ref, ours))]) for c in chosen]
    for c, futures in looks:
        seen = [f.result() for f in futures]
        if ctx.stock: print(f"== {c['name']}"); [print("   ", k, "=", v) for k, v in seen[0].items()]; continue
        want, got = seen
        if c.get("stops"): want = {k: v for k, v in got.items() if not k.startswith("note")} | {"note 0": "the daemon doesn't answer"}
        def apart(k):
            a, b = got.get(k), want.get(k)
            if not (isinstance(a, list) and isinstance(b, list)): return f"{k}: {a!r}, not {b!r}"
            return f"{k}: {[x for x in a if a.count(x) > b.count(x)]} too much, {[x for x in b if b.count(x) > a.count(x)]} missing"
        bad = [apart(k) for k in dict.fromkeys([*want, *got]) if want.get(k) != got.get(k)]
        if not bad: passed += 1; continue
        failed += 1; print(f"FAIL {c['name']}"); [print("   ", b[:400]) for b in bad[:6]]
    subprocess.run(["chmod", "-R", "u+rwx", ctx.tmp]); shutil.rmtree(ctx.tmp, ignore_errors=True)
    print(f"{passed} passed, {failed} failed in {time.time() - start:.0f} s")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
