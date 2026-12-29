#!/bin/sh
# Builds brsync on a Mac and tests it against Apple's openrsync and, if it's installed, against the
# rsync of Homebrew, which is the only one here that knows about creation times.
set -e
cd "$(dirname "$0")/.."
blood test
blood build brsync.main -o build/brsync
python3 tests/interop.py build/brsync --rsync /usr/bin/rsync
stock="${RSYNC:-$(brew --prefix 2>/dev/null)/bin/rsync}"
if [ -x "$stock" ]; then
    python3 tests/interop.py build/brsync --rsync "$stock"
    python3 tests/daemon_conf.py build/brsync --rsync "$stock"
    python3 tests/shapes.py build/brsync --rsync "$stock" --step 43
    python3 tests/scale.py build/brsync --rsync "$stock"
    python3 tests/permissions.py build/brsync --rsync "$stock" --step 197
    python3 tests/edges.py build/brsync --rsync "$stock"
fi
