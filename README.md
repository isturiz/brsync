# brsync

rsync, written in [Blood](https://github.com/anomalyco/blood). It speaks the
rsync wire protocol, so the other end can be a stock `rsync`.

> [!WARNING]
> **Work in progress: it can't transfer files yet.** Blood itself is early
> pre-alpha, and its ownership checker still accepts some unsafe programs.
> Don't point this at data you can't lose.

## Status

- [x] MD4 and MD5, streaming
- [ ] Wire encoding, multiplexed connection
- [ ] File list, filters
- [ ] Push and pull over a remote shell
- [ ] Delta transfer, compression (`-z`)
- [ ] `--delete`
- [ ] Interoperability tests against rsync 3.x and openrsync
- [ ] `rsync://` daemons

The target is protocols 27 to 31, which rsync 2.6 to 3.5 and openrsync accept.

## Build

Needs Blood 0.0.25 and Clang 16 or newer, on macOS (Apple silicon) or Linux.

```sh
blood test
blood build brsync.main -o brsync
```

## Origins

brsync is not a translation of rsync's source, which is GPL. The protocol
comes from the documentation in [openrsync](https://github.com/kristapsdz/openrsync)
(ISC) and from recording what real rsync processes send each other.

## License

[MIT](LICENSE)
