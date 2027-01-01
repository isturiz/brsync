# brsync

rsync's wire protocol in Blood. One package, sources and unit tests in `src/`.

- `blood guide` has the language, `blood guide std` the standard library. Blood is newer than most
  training data: look things up instead of recalling them.
- Before a commit: `blood check`, `blood test`, `tests/interop.py build/brsync` and
  `tests/hostile.py build/brsync`, `tests/daemon_conf.py build/brsync` for what is about `rsyncd.conf`,
  and `tests/shapes.py build/brsync --step 17` for sources and destinations of every kind, also through a daemon.
  `tests/scale.py build/brsync` copies thousands of files: do it after touching who waits for whom.
  `tests/permissions.py build/brsync --step 197` copies as a user who may not list, enter or write some directories.
  `tests/edges.py build/brsync` has the longest names, the oldest times, and copies that are stopped or time out.
  `tests/linux.sh` runs it all against stock rsync in a container.
- Stock rsync is the measure of what an option does. When unsure, record a session of it.
- Don't open rsync's own source: it's GPL and this is MIT. openrsync (ISC) is fine.
- An option that isn't supported is an error. Never accept one and ignore it.
- Bytes from the other side are hostile: every length and index has a limit, and names go through
  `check_name`. Reach files through `Tree`, never by joining paths.
- The version of Blood is written only in `package.blood`. `.github/workflows/upgrade.yml` opens a pull
  request when there's a new one, and `test.yml` merges it if only the version changes and the tests pass.
- The version of brsync is written in `package.blood` and in `src/options.blood`. A tag such as `v0.1.0`
  builds and tests the programs of a release, and leaves them in a draft. Once it's published,
  `Formula/brsync.rb` in isturiz/homebrew-tap gets its checksums.
- The programs for Linux are linked with musl: `STATIC=1 tests/linux.sh` tests one. What comes from the C
  library may differ there from Debian's.
- Commits follow Conventional Commits.
