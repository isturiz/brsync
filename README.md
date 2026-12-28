# brsync

rsync, written in [Blood](https://github.com/anomalyco/blood). It speaks the
rsync wire protocol, so the other end can be a stock `rsync`.

> [!WARNING]
> **Early days.** Blood itself is pre-alpha, and its ownership checker still
> accepts some unsafe programs. Don't point this at data you can't lose.

## Status

- [x] Push, pull and local copies, over any remote shell
- [x] Delta transfer, compression (`-z`), checksums (`-c`)
- [x] `--delete`, filters, backups, hard links, devices, owners by name
- [x] Protocols 27 to 31, with rsync 3.5 and openrsync at the other end
- [x] `rsync://` daemons, as client and as server
- [ ] ACLs, extended attributes, incremental recursion

## Build

Needs Blood 0.0.25 and Clang 16 or newer, on macOS (Apple silicon) or Linux.

```sh
blood test
blood build brsync.main -o build/brsync
```

`tests/interop.py build/brsync` runs every scenario with stock rsync at both
ends, then puts brsync at one end or both, and compares files, exit status
and `-i` output. `tests/linux.sh` does it all in a container.

## Origins

brsync is not a translation of rsync's source, which is GPL. The protocol
comes from the documentation in [openrsync](https://github.com/kristapsdz/openrsync)
(ISC) and from recording what real rsync processes send each other.

## License

[MIT](LICENSE)
