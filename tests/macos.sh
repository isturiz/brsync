#!/bin/sh
# Builds brsync on a Mac and tests it against Apple's openrsync and, if it's installed, against the
# rsync of Homebrew, which is the only one here that knows about creation times. PART=scenarios is only
# what interop.py has, by far the longest, and PART=rest is everything else. With TARGET,
# such as macos-x64, it's the program that's released for it.
set -e
cd "$(dirname "$0")/.."
blood test
blood build ${TARGET:+--target "$TARGET"} brsync.main -o build/brsync
PART="${PART:-}"
[ "$PART" = rest ] || python3 tests/interop.py build/brsync --rsync /usr/bin/rsync
stock="${RSYNC:-$(brew --prefix 2>/dev/null)/bin/rsync}"
[ -x "$stock" ] || exit 0
[ "$PART" = rest ] || python3 tests/interop.py build/brsync --rsync "$stock"
[ "$PART" = scenarios ] && exit
python3 tests/daemon_conf.py build/brsync --rsync "$stock"
python3 tests/shapes.py build/brsync --rsync "$stock" --step 43
python3 tests/scale.py build/brsync --rsync "$stock"
python3 tests/permissions.py build/brsync --rsync "$stock" --step 197
python3 tests/edges.py build/brsync --rsync "$stock"
