# brsync

rsync, written in [Blood](https://github.com/anomalyco/blood). It speaks the
rsync wire protocol, so the other end can be a stock `rsync`.

> [!WARNING]
> **Early days.** Blood itself is pre-alpha, and its ownership checker still
> accepts some unsafe programs. Don't point this at data you can't lose.

```sh
brsync -az --delete site/ user@host:/var/www/     # push over ssh
brsync -av user@host:notes/ notes/                # pull
brsync -aH --no-whole-file old/ new/              # both ends here
brsync -av rsync://host/module/dir/ dir/          # from a daemon
brsync -a --link-dest=../monday home/ backup/tuesday/   # a snapshot
```

`brsync --help` lists the options. They mean what they mean in rsync, and one
that brsync doesn't have is an error, never ignored.

## What works

- Push, pull and local copies, over ssh or any other remote shell
- Delta transfer, with all the checksums of rsync: XXH128, XXH3, XXH64, SHA-1,
  MD5, MD4 or none
- Compression (`-z`) with zstd, LZ4 or zlib. `--compress-threads` works for zlib
  too. `--skip-compress` really leaves out files that are compressed already,
  except with zstd; stock rsync 3.5 accepts it without doing it
- `--compress-level` reaches the other side as it is. When brsync itself
  compresses with zstd, it always works as hard, and from level 10 on it looks
  8 MB back instead of 1 MB
- Filters, also from `.rsync-filter` and `.cvsignore` files in each directory
- Access times (`-U`), if you keep them, and reading without changing them
- Changing permissions and owners on the way (`--chmod`, `--chown`,
  `--usermap`, `--groupmap`)
- `--delete` in all its variants, backups, hard links, sparse files,
  devices, and owners matched by name
- Symlinks copied, followed (`-L`, `-k`, `--copy-unsafe-links`), left out or
  kept at the destination (`-K`)
- Files on their way while the rest of the tree is still being read
- Snapshots with `--link-dest`, and lists of names with `--files-from`. With
  `--backup`, the version that `--link-dest` or `--compare-dest` replaces is
  kept; stock rsync loses it
- Interrupted copies that go on: `--partial-dir`, `--append`
- Batches to repeat an update elsewhere (`--write-batch`, `--read-batch`), in
  rsync's own format. One that rsync writes needs `--no-inc-recursive`
- Extended attributes (`-X`), ACLs on Linux (`-A`), both on special files too,
  and creation times on macOS (`-N`). Filters choose which attributes
  (`--filter='-x user.cache*'`)
- Lists and records that say what you ask for: `--info`, `--out-format`,
  `--log-file`, `--stats`, and `--debug=filter` for why a file is left out
- An end at a set time: `--stop-at`, `--stop-after`
- File names converted between character sets (`--iconv`)
- Arguments that the remote shell never sees (`-s`)
- Paths on the command line that nobody else can redirect: symlinks of other
  users aren't followed there, as in rsync 3.5
- Backups that keep owners, devices and ACLs without being root
  (`--fake-super`), written down as rsync does
- Copying as another user, on this side only (`--copy-as`)
- `rsync://` daemons, as client and as server, also over ssh, through an HTTP
  proxy (`RSYNC_PROXY`) or a program of yours (`RSYNC_CONNECT_PROG`)
- Protocols 27 to 33, which rsync 2.6 to 3.5 and openrsync speak

Copies aren't atomic as a set, only file by file, as in rsync.

## Compared with rsync

brsync does what people use rsync for, at about the same speed. Median of 15
runs of each, copying between two directories of one machine:

| | rsync 3.5.0 | brsync | brsync takes |
|---|---|---|---|
| New 500 MB file | 0.24 s | 0.22 s | 0.93x |
| 20,000 new small files (82 MB) | 0.41 s | 0.48 s | 1.15x |
| 20,000 files, nothing to do | 0.09 s | 0.07 s | 0.80x |
| 20,000 files, compared by checksum (`-c`) | 0.18 s | 0.19 s | 1.03x |
| 200 MB file with 41 edits, delta | 0.14 s | 0.16 s | 1.16x |
| 200 MB of text, compressed (`-z`) | 0.74 s | 0.65 s | 0.88x |

Both send about the same: 0.7 MB for the delta, and 71.4 MB (rsync) against
70.5 MB (brsync) for the compressed text. The largest process peaked at 7 to
11 MiB of memory in rsync and 5 to 10 MiB in brsync. It grows with the number of
files: with 200,000 of them it was 8 MiB against 49.

Measured with the program for Linux of [the release](#install), on an Apple M5
Pro in an arm64 Debian container, with the defaults, which are the same in both:
XXH128 and zstd. Runs alternated between the two, with little else going on. No
network was involved, and over one it usually sets the pace.
`tests/bench.py build/brsync` repeats it.

| | rsync 3.5.3 | brsync |
|---|---|---|
| Long options, without the `--no-` forms | 162 | all but a dozen, most new in 3.5.3 |
| Newest protocol | 33 | 33 |
| Starts copying | while it still reads the tree | the same, except from a source with `--relative`, `--files-from` or `--iconv` |
| Memory for the file list | freed as it goes | mostly kept until the end |
| Program size, arm64 Linux | 0.7 MB | 2.2 MB, static |
| Age | since 1996 | since December 2026 |

A few things differ on purpose, besides those of [the daemon](#a-daemon):

- `--fuzzy` has its own idea of how alike two names are.
- A full disk doesn't end the copy. brsync goes on with the files that fit and
  ends with status 23, where rsync stops with 11.
- `--backup` doesn't delete a directory of yours that has the name a backup is
  to get, such as `f~`, unless it's empty. rsync deletes it with all it has.
- With `--timeout`, a server that hangs ends the copy, after 60 times the limit
  at most if it may only be busy with a big file. rsync goes on waiting for one
  that it receives from.
- With `--keep-dirlinks` rsync gives a directory's time to the symlink that
  stands in its place; brsync gives it to the directory it leads to.

For data that matters, use rsync.

## Install

With [Homebrew](https://brew.sh), on macOS and Linux:

```sh
brew install isturiz/tap/brsync
```

Or download it from the [latest release](https://github.com/isturiz/brsync/releases/latest)
and put it in a directory of your `PATH`, such as `~/.local/bin`:

```sh
mkdir -p ~/.local/bin
curl -fsSL https://github.com/isturiz/brsync/releases/latest/download/brsync-aarch64-apple-darwin.tar.gz | tar -xz -C ~/.local/bin brsync
```

| System | File |
|---|---|
| macOS 15 or later, Apple silicon | `brsync-aarch64-apple-darwin.tar.gz` |
| macOS 15 or later, Intel | `brsync-x86_64-apple-darwin.tar.gz` |
| Linux, ARM | `brsync-aarch64-unknown-linux-musl.tar.gz` |
| Linux, x86-64 | `brsync-x86_64-unknown-linux-musl.tar.gz` |

Those for Linux are static and run on any distribution. In exchange, they only
know the users and groups in `/etc/passwd` and `/etc/group`, not those of LDAP or
the like, whose files keep their numbers. `--iconv` has fewer character sets, and
takes `.` for UTF-8 in any locale but `C`. A program that you build has neither
limit. That needs [Blood](https://github.com/anomalyco/blood), in the version that
[`package.blood`](package.blood) asks for, and Clang 16 or newer, on macOS (Apple
silicon) or Linux:

```sh
git clone https://github.com/isturiz/brsync && cd brsync
blood build brsync.main -o build/brsync
```

To use it at the far end too, put it there and add `--rsync-path=brsync`.

## A daemon

```ini
# rsyncd.conf
port = 8730

[backup]
path = /srv/backup
read only = no
auth users = ann
secrets file = /etc/rsyncd.secrets
```

`brsync --daemon --config=rsyncd.conf` goes to the background, unless
`--no-detach` is there too. Started by inetd, with a connection as its standard
input, it serves that one.

It honours the settings that `rsyncd.conf(5)` describes for rsync 3.5: chroot,
users and passwords, `hosts allow`, filters, the programs that run around a
transfer, logs in a file or in syslog, limits, and the PROXY protocol. A setting
that it doesn't know stops it, as ignoring a misspelt `hosts allow` would open
what you meant to close. So do these, on purpose:

- `insecure links = yes`. Symlinks are followed when a client asks for it, but
  never out of the module.
- `filter` with a `dir-merge` rule. rsync applies it to what is read from the
  module and not to what is written, which looks like more protection than it is.
- `filter` with a rule for the sender alone, such as `hide` or `H`. In a module
  rsync takes it and hides nothing.
- `daemon chroot` together with programs to run around a transfer.

Clients get two things from it that rsync's daemon doesn't give them:

- `--backup-dir=../kept` is beside the destination, as in a copy without a
  daemon. rsync drops the `..`. Neither lets it out of the module.
- `-M--fake-super` works. rsync's daemon ignores it without a word.

What a module excludes, brsync doesn't write either as a backup or as a partial
file. With `exclude = *~`, a client that replaces a file with `--backup` is told
that the daemon refuses, and the old version stays.

Like every rsync daemon, it sends data unencrypted.

## Distrust of the other end

- Below the destination, or a daemon's module, every directory is opened
  relative to the one above and never through a symlink. A sender can't plant
  a link and then write through it. Where symlinks are to be followed, brsync
  works out where each one leads before it goes there.
- A pull takes only the names that were asked for, minus the excluded ones,
  and only contents that were requested.
- Names from the other side are escaped before they reach the terminal.
- What a module excludes is out of its clients' reach: they can't list, read,
  replace or delete it, not even with an option or a symlink that leads there.
- A daemon started by root serves as `nobody` unless its module says otherwise.

`tests/hostile.py` tries these with forged servers, with clients that ask a
daemon for what is outside its module, and with directories that turn into
symlinks during a copy. It also corrupts real sessions, to see that brsync always
ends by itself, with an error of its own.

## Tests

```sh
blood test                          # units
tests/interop.py build/brsync       # against the rsync on this machine
tests/combinations.py build/brsync  # the same, with random trees and options
tests/linux.sh                      # everything, in a container with Debian's
tests/macos.sh                      # everything, against Apple's and Homebrew's
```

Each scenario of `tests/interop.py` runs with stock rsync at both ends first.
brsync then takes one end, or both, and has to leave the same files, exit with
the same status and print the same `-i` list. `tests/combinations.py` does it with
options that nobody thought of together, and says which of them a failure needs.

## Origins

There is no code from rsync, which is GPL, in brsync. The documentation in
[openrsync](https://github.com/kristapsdz/openrsync) (ISC) describes the
protocol up to version 27. What came later was checked by recording what real
rsync processes send each other. XXH3 and LZ4 follow the published descriptions
of [xxHash](https://github.com/Cyan4973/xxHash) and
[LZ4](https://github.com/lz4/lz4), without their code.

## License

[MIT](LICENSE)
