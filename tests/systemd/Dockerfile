FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd dbus sudo \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --user-group bind-admin

COPY bind-admin-test.service /etc/systemd/system/
COPY smoke.sh /opt/systemd-test/
ENV container=docker
CMD ["sh", "-ec", "mount -o remount,rw /sys/fs/cgroup; exec /usr/lib/systemd/systemd"]
