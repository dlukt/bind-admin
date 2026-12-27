#!/bin/sh
set -eu

umask 077
workdir=$(mktemp -d)
named_pid=
dynamic_pid=

cleanup() {
    status=$?
    if [ -n "$named_pid" ]; then
        kill "$named_pid" 2>/dev/null || true
        wait "$named_pid" 2>/dev/null || true
    fi
    if [ -n "$dynamic_pid" ]; then
        kill "$dynamic_pid" 2>/dev/null || true
        wait "$dynamic_pid" 2>/dev/null || true
    fi
    if [ "$status" -ne 0 ]; then
        for log in "$workdir/named.log" "$workdir/dynamic/named.log"; do
            if [ -f "$log" ]; then
                cat "$log" >&2
            fi
        done
    fi
    rm -rf "$workdir"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cp -R "$(dirname "$0")/fixture/." "$workdir"
cd "$workdir"
rndc-confgen -a -c rndc.key -k bind-test

named -v
named-checkconf named.conf
named-checkconf -z named.conf
named-checkzone example.test zones/internal.db
named-checkzone example.test zones/public.db

named -g -n 1 -c "$workdir/named.conf" > named.log 2>&1 &
named_pid=$!

check_answer() {
    source_ip=$1
    expected=$2
    answer=$(dig -r -b "$source_ip" @127.0.0.1 -p 15353 www.example.test. A \
        +norecurse +time=1 +tries=1 +short) || {
        printf '%s\n' "$answer" >&2
        return 1
    }
    if [ "$answer" != "$expected" ]; then
        printf 'DNS from %s returned "%s", expected "%s"\n' "$source_ip" "$answer" "$expected" >&2
        return 1
    fi
    printf 'DNS from %s returned %s\n' "$source_ip" "$answer"
}

probe() {
    timeout 2 rndc -c rndc.conf status &&
        check_answer 127.0.0.2 192.0.2.10 &&
        check_answer 127.0.0.3 192.0.2.10 &&
        check_answer 127.0.0.1 198.51.100.10
}

# The control listener can come up before BIND starts serving the zones.
attempt=0
until probe > smoke.log 2>&1; do
    if ! kill -0 "$named_pid" 2>/dev/null || [ "$attempt" -ge 20 ]; then
        cat smoke.log >&2
        exit 1
    fi
    attempt=$((attempt + 1))
    sleep 0.2
done
cat smoke.log

export BIND_FIXTURE_DIR="$workdir"
if [ "$#" -eq 0 ] || [ "${BIND_DYNAMIC_TEST:-}" = 1 ]; then
    tsig-keygen -a hmac-sha256 dynamic-admin > dynamic/update.key
    named-checkconf -z dynamic/named.conf
    named -g -n 1 -c "$workdir/dynamic/named.conf" > dynamic/named.log 2>&1 &
    dynamic_pid=$!
    attempt=0
    until timeout 2 rndc -c rndc.conf -p 19540 zonestatus dynamic.test IN internal > dynamic/smoke.log 2>&1; do
        if ! kill -0 "$dynamic_pid" 2>/dev/null || [ "$attempt" -ge 20 ]; then
            cat dynamic/smoke.log >&2
            exit 1
        fi
        attempt=$((attempt + 1))
        sleep 0.2
    done
    export BIND_DYNAMIC_TEST=1
fi

if [ "$#" -gt 0 ]; then
    "$@"
else
    /opt/bind-test/bind.test -test.run '^TestIsolatedBind' -test.v
fi
