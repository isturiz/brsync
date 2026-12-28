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
```

`brsync --help` lists the options. They mean what they mean in rsync, and one
that brsync doesn't have is an error, never ignored.

## What works

- Push, pull and local copies, over ssh or any other remote shell
- Delta transfer, with XXH64, MD5 or MD4 checksums
- Compression (`-z`) with zstd or zlib
- `--delete` in all its variants, filters, backups, hard links, sparse files,
  devices, and owners matched by name
- `rsync://` daemons, as client and as server
- Protocols 27 to 31, which rsync 2.6 to 3.5 and openrsync speak

Not there: ACLs and extended attributes (`-A`, `-X`), incremental recursion
(the whole list is built before the first file moves), `--files-from`,
`--link-dest` and its relatives, `--partial-dir`, per-directory filter files,
and `-s`. Copies aren't atomic as a set, only file by file, as in rsync.

## Install

There are no binaries yet. Building needs [Blood](https://blood-lang.org)
0.0.25 and Clang 16 or newer, on macOS (Apple silicon) or Linux:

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

`brsync --daemon --config=rsyncd.conf` stays in the foreground. It reads
`port`, `address` and `motd file`, and for each module `path`, `comment`,
`read only`, `write only`, `list`, `uid`, `gid`, `auth users`, `secrets file`
and `exclude`. Any other setting stops it: ignoring `hosts allow` would open
what you meant to close. Like every rsync daemon, it sends data unencrypted.

## Distrust of the other end

- Below the destination, or a daemon's module, every directory is opened
  relative to the one above and never through a symlink. A sender can't plant
  a link and then write through it.
- A pull takes only the names that were asked for, minus the excluded ones,
  and only contents that were requested.
- Names from the other side are escaped before they reach the terminal.
- A daemon started by root serves as `nobody` unless its module says otherwise.

`tests/hostile.py` tries these with forged servers, and corrupts real sessions
to see that brsync always ends by itself, with an error of its own.

## Tests

```sh
blood test                          # units
tests/interop.py build/brsync       # against the rsync on this machine
tests/linux.sh                      # everything, in a container with Debian's
```

Each scenario of `tests/interop.py` runs with stock rsync at both ends first.
brsync then takes one end, or both, and has to leave the same files, exit with
the same status and print the same `-i` list.

## Origins

There is no code from rsync, which is GPL, in brsync. The documentation in
[openrsync](https://github.com/kristapsdz/openrsync) (ISC) describes the
protocol up to version 27. What came later was checked by recording what real
rsync processes send each other.

## License

[MIT](LICENSE)
