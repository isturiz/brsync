#!/bin/sh
# Builds brsync in a Linux container and tests it there against Debian's rsync.
set -e
cd "$(dirname "$0")/.."
docker build -q -t brsync-dev -f tests/Dockerfile tests >/dev/null
docker volume create brsync-cache >/dev/null
exec docker run --rm -v "$PWD:/src:ro" -v brsync-cache:/root/.cache brsync-dev sh -c '
    set -e
    cp -r /src/src /src/tests /src/package.blood /work/
    blood build brsync.main -o build/brsync >&2
    python3 tests/interop.py build/brsync "$@"
    # Again without the powers of root, which hide mistakes with permissions.
    useradd -m tester
    exec su tester -c "python3 tests/interop.py build/brsync $*"' sh "$@"
