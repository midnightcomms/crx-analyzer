ARG BASE=ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
FROM ${BASE}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    libc6 libgcc-s1 python3 nodejs bubblewrap systemd dbus-user-session coreutils \
    util-linux ca-certificates desktop-file-utils && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 19001 --shell /bin/sh reviewer
WORKDIR /tmp
