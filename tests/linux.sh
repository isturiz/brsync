#!/bin/sh
# Builds brsync in a Linux container and tests it there against Debian's rsync, as root and then as
# somebody else. With PART=root or PART=user it's only one of them. With STATIC=1 it's the program
# that's released, which is left in build/linux.
set -e
cd "$(dirname "$0")/.."
blood=$(sed -n 's/.*toolchain: "\(.*\)".*/\1/p' package.blood)
docker build -q -t brsync-dev --build-arg BLOOD="$blood" -f tests/Dockerfile tests >/dev/null
mkdir -p build/linux
docker volume create brsync-cache >/dev/null
# The power is for attributes that only root may set, which containers usually lack.
exec docker run --rm --cap-add SYS_ADMIN -e PART="${PART:-}" -e STATIC="${STATIC:-}" -v "$PWD:/src:ro" -v "$PWD/build/linux:/out" -v brsync-cache:/root/.cache brsync-dev sh -c '
    set -e
    cp -r /src/src /src/tests /src/package.blood /work/
    blood test >&2
    if [ -n "$STATIC" ]; then
        # For any x86-64, not only recent ones.
        BLOOD_CPU=generic blood build --target "$(uname -m)-unknown-linux-musl" brsync.main -o build/brsync >&2
        cp build/brsync /out/
    else
        blood build brsync.main -o build/brsync >&2
    fi
    if [ "$PART" != user ]; then
        python3 tests/hostile.py build/brsync --rounds 40
        python3 tests/interop.py build/brsync "$@" || failed=1
        python3 tests/daemon_conf.py build/brsync || failed=1
        python3 tests/combinations.py build/brsync --cases 600 || failed=1
        python3 tests/combinations.py build/brsync --cases 300 --daemon || failed=1
        python3 tests/combinations.py build/brsync --cases 300 --seed 3 --twice || failed=1
        python3 tests/shapes.py build/brsync --step 17 || failed=1
        python3 tests/scale.py build/brsync || failed=1
        python3 tests/permissions.py build/brsync --step 197 || failed=1
        python3 tests/edges.py build/brsync || failed=1
    fi
    if [ "$PART" = root ]; then [ -z "${failed:-}" ]; exit; fi
    # Again without the powers of root, which hide mistakes with permissions.
    useradd -m tester
    su tester -c "python3 tests/interop.py build/brsync $* && python3 tests/daemon_conf.py build/brsync && python3 tests/combinations.py build/brsync --cases 600 --seed 2 && python3 tests/combinations.py build/brsync --cases 300 --seed 2 --daemon && python3 tests/combinations.py build/brsync --cases 300 --seed 4 --twice && python3 tests/shapes.py build/brsync --step 17 --start 8 && python3 tests/permissions.py build/brsync --step 97 && python3 tests/edges.py build/brsync" && [ -z "${failed:-}" ]' sh "$@"
