ARG BASE=crx-deb-test:debian13
FROM ${BASE}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    gnupg gpgv debsigs debsig-verify binutils python3-gi gir1.2-gtk-4.0 \
    gir1.2-adw-1 libfontconfig1 xvfb xauth python3-pil fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*
