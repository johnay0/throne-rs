# Headless throne-rs, as Throne 1.4.5's docker/Dockerfile builds its image; compose.yaml is an example.
#
# The build context holds the Linux release zips unpacked as linux-amd64/ and linux-arm64/ (one is enough for a
# single platform): each Throne-<version>-linux-<arch>.zip unzipped, its Throne/ dir renamed to linux-<arch>/.
#   docker build -f docker/Dockerfile -t throne-rs <context>
#   docker buildx build --platform linux/amd64,linux/arm64 -f docker/Dockerfile <context>
# The zips carry thronectl (throneproj/Throne-api at 1.4.5's pin), so no Go stage builds it here.

FROM ubuntu:24.04
ARG TARGETARCH
ARG DEBIAN_FRONTEND=noninteractive
LABEL org.opencontainers.image.title="Throne" \
      org.opencontainers.image.description="Throne proxy manager (throne-rs), headless; managed with thronectl" \
      org.opencontainers.image.source="https://github.com/johnay0/throne-rs" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"
# Throne links fontconfig (the window's text, never opened headless) and nothing else outside glibc.
# No machine-id in the image: each container then generates its own HWID into the data dir instead of every pull sharing one.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tini libfontconfig1 \
 && rm -rf /var/lib/apt/lists/* /etc/machine-id /var/lib/dbus/machine-id \
 && install -d -m 0700 /var/lib/throne
COPY linux-${TARGETARCH}/ /opt/Throne/
RUN ln -s /opt/Throne/thronectl /usr/local/bin/thronectl
# A missing library fails the build here rather than in the first container's dynamic loader.
RUN missing=$(ldd /opt/Throne/Throne /opt/Throne/ThroneCore 2>&1 | grep -F 'not found'); \
    if [ -n "$missing" ]; then echo "$missing" >&2; exit 1; fi
# With THRONE_WEB_LISTEN set, thronectl web runs beside Throne in this container, so it shares Throne's network and
# restarts with it; it starts once --print-connection finds the API, and again whenever it exits.
RUN printf '%s\n' '#!/bin/sh' \
        'if [ -n "${THRONE_WEB_LISTEN:-}" ]; then' \
        '    (' \
        '        while :; do' \
        '            if conn=$(/opt/Throne/Throne --print-connection 2>/dev/null); then' \
        '                (eval "$conn" && exec thronectl web)' \
        '            fi' \
        '            sleep 3' \
        '        done' \
        '    ) &' \
        'fi' \
        'exec /opt/Throne/Throne --headless "$@"' >/usr/local/bin/throne-entrypoint \
 && chmod 0755 /usr/local/bin/throne-entrypoint

# Change the data dir with THRONE_DATA_DIR, not --data-dir: the health check finds the instance through it.
ENV THRONE_DATA_DIR=/var/lib/throne \
    THRONE_RESTART_MODE=exit \
    THRONE_WEB_STATE_DIR=/var/lib/throne/web \
    HOME=/var/lib/throne
VOLUME /var/lib/throne
# --health exits 0 healthy, 1 unhealthy or starting, 2 no instance; Docker counts any non-zero as a failed probe.
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s CMD ["/opt/Throne/Throne", "--health"]
STOPSIGNAL SIGTERM
# tini without -g: SIGTERM reaches Throne alone (the entrypoint execs it), which then stops the core in order.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/throne-entrypoint"]
