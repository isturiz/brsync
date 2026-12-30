# Blood, a C compiler and stock rsync, to build brsync on Linux and test it against the real one.
FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl clang lld git python3 rsync openssh-client openssh-server libc6-dev musl-dev && \
    rm -rf /var/lib/apt/lists/*
# The version of Blood comes from package.blood, by way of linux.sh.
ARG BLOOD
RUN set -e; case "$(uname -m)" in aarch64) host=linux-arm64;; *) host=linux-x86_64;; esac; \
    base="https://github.com/anomalyco/blood/releases/download/v$BLOOD"; \
    cd /tmp; curl -fsSLO "$base/blood-$BLOOD-$host.tar.gz"; curl -fsSLO "$base/SHA256SUMS.txt"; \
    grep " blood-$BLOOD-$host.tar.gz\$" SHA256SUMS.txt | sha256sum -c -; \
    mkdir -p /opt/blood; tar -xzf "blood-$BLOOD-$host.tar.gz" -C /opt/blood; rm -f /tmp/blood-* /tmp/SHA256SUMS.txt
ENV PATH="/opt/blood:$PATH"
WORKDIR /work
