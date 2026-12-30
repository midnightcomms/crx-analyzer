FROM crx-deb-test:debian13-midnight AS guest
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    linux-image-cloud-amd64 initramfs-tools iproute2 python3-websockets xvfb xauth \
    fonts-liberation libasound2t64 libatk-bridge2.0-0t64 libatk1.0-0t64 \
    libatspi2.0-0t64 libcairo2 libcups2t64 libcurl4t64 libgbm1 libgtk-3-0t64 \
    libnspr4 libnss3 libpango-1.0-0 libudev1 libvulkan1 libx11-6 libxcb1 \
    libxcomposite1 libxdamage1 libxext6 libxfixes3 libxkbcommon0 libxrandr2 \
    && rm -rf /var/lib/apt/lists/*
COPY chrome/ /opt/google/chrome/
COPY package.deb /opt/crx-test/package.deb
COPY guest_acceptance.py /opt/crx-test/guest_acceptance.py
COPY chrome_ui_smoke.py /opt/crx-test/repo/tests/chrome_ui_smoke.py
COPY setup_ui_smoke.py /opt/crx-test/repo/tests/setup_ui_smoke.py
COPY report.json /opt/crx-test/report.json
COPY crx-package-acceptance.service /etc/systemd/system/crx-package-acceptance.service
RUN ln -s /opt/google/chrome/google-chrome /usr/bin/google-chrome \
    && mkdir -p /opt/crx-test/repo/target/debug \
    && ln -s /usr/lib/crx-local-analyzer/crx-local-host /opt/crx-test/repo/target/debug/crx-local-host \
    && systemctl enable crx-package-acceptance.service \
    && truncate -s 0 /etc/machine-id

FROM crx-deb-test:debian13-midnight AS runner
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    qemu-system-x86 e2fsprogs && rm -rf /var/lib/apt/lists/*
COPY --from=guest / /guest-root/
COPY vm_runner.py /usr/local/bin/crx-vm-runner
ENTRYPOINT ["/usr/bin/python3", "/usr/local/bin/crx-vm-runner"]
