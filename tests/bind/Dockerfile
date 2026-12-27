ARG BIND_VARIANT=trixie

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS base

FROM base AS trixie
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends bind9 bind9-utils bind9-dnsutils \
    && rm -f /etc/bind/rndc.key \
    && rm -rf /var/lib/apt/lists/*

FROM trixie AS trixie-browser
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends chromium \
    && rm -rf /var/lib/apt/lists/*

FROM base AS isc-build
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl gcc libc6-dev libcap-dev libjemalloc-dev \
        libjson-c-dev libnghttp2-dev libssl-dev liburcu-dev libuv1-dev make perl pkg-config xz-utils \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
RUN curl --fail --silent --show-error --location --retry 3 \
        --output /tmp/bind.tar.xz https://ftp.isc.org/isc/bind9/9.20.32/bind-9.20.32.tar.xz \
    && echo '309b1acdd82cf7da0d43c2d4b6d995a41f8764dec9df7f214acdd741199bbf3c  /tmp/bind.tar.xz' | sha256sum --check \
    && tar -xJf /tmp/bind.tar.xz --strip-components=1 \
    && ./configure --disable-static --with-json-c \
    && make -j4 \
    && make DESTDIR=/install install-strip

FROM base AS isc
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libcap2 libjemalloc2 libjson-c5 libnghttp2-14 libssl3t64 liburcu8t64 libuv1t64 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=isc-build /install/usr/local /usr/local
RUN ldconfig

FROM trixie-browser AS isc-browser
COPY --from=isc /usr/local /usr/local
RUN ldconfig

FROM ${BIND_VARIANT} AS fixture
WORKDIR /opt/bind-test
COPY fixture ./fixture
COPY smoke.sh .
USER nobody:nogroup
CMD ["/opt/bind-test/smoke.sh"]
