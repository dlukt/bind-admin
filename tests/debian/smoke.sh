#!/bin/sh
set -eu

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

[ "$#" -eq 1 ] && [ "$1" = --disposable-vm ] ||
    fail "Usage: sudo $0 --disposable-vm (fresh Debian 13 VM)"
if [ "$(id -u)" -ne 0 ] || ! systemd-detect-virt --vm --quiet; then
    fail "The test needs root and a disposable virtual machine."
fi
# shellcheck disable=SC1091
. /etc/os-release
[ "$ID" = debian ] && [ "$VERSION_CODENAME" = trixie ] ||
    fail "The test needs Debian 13 Trixie."
if [ -e /etc/bind-admin ] || [ -e /srv/bind-admin ] || getent passwd bind-admin >/dev/null; then
    fail "The test needs a fresh install."
fi
apparmor_status --enabled || fail "Enable AppArmor in the guest kernel."

root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
deploy="$root/deploy/debian"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
env_file=/etc/bind-admin/bind-admin.env
dropins=/etc/systemd/system/bind-admin.service.d
probe=/var/lib/bind-admin/setup.json
zone=install.example.test
default_zones=/var/lib/bind/bind-admin
override=/srv/bind-admin

write_zone() {
    cat > "$scratch/zone" <<EOF_ZONE
\$TTL 60
@ IN SOA ns.$zone. hostmaster.$zone. ($2 60 60 60 60)
@ IN NS ns.$zone.
ns IN A 192.0.2.53
www IN A $3
EOF_ZONE
    install -o bind-admin -g bind -m 0640 "$scratch/zone" "$1"
}

check_named() {
    pid=$(systemctl show -p MainPID --value named.service)
    [ "$(cat "/proc/$pid/attr/current")" = 'named (enforce)' ] ||
        fail "named is not running under its enforcing AppArmor profile."
    [ "$(ps -o user= -p "$pid" | tr -d ' ')" = bind ] ||
        fail "named is not running as bind."
    for _ in 1 2 3 4 5; do
        answer=$(dig -r @127.0.0.1 "www.$zone." A +norecurse +time=1 +tries=1 +short) || answer=
        [ "$answer" != "$1" ] || return 0
        sleep 1
    done
    fail "DNS returned '$answer', expected '$1'."
}

probe_with_service() {
    # ExecStartPre uses the installed unit's user, environment and mount namespace.
    cat > "$dropins/smoke.conf" <<EOF_PROBE
[Service]
ExecStartPre=/bin/sh -ec '/usr/local/bin/bind-admin bind-setup > $probe'
ExecStartPre=/bin/sh -ec 'cd $1; exec /usr/bin/named-checkconf -z $2'
EOF_PROBE
    systemctl daemon-reload
    systemctl restart bind-admin.service
    # The fixture restarts the unit repeatedly within the start-limit interval.
    systemctl reset-failed bind-admin.service
}

assert_probe() {
    jq -e "$1" "$probe" >/dev/null || {
        cat "$probe" >&2
        fail "Unexpected bind-setup report."
    }
}

bootstrap() {
    systemd-run --wait --collect --pipe --uid=bind-admin --gid=bind-admin \
        -p "EnvironmentFile=$env_file" -p StateDirectory=bind-admin \
        -p StateDirectoryMode=0700 -p UMask=0077 \
        /usr/local/bin/bind-admin bootstrap-admin --email admin@example.test --username admin
}

curl_local() {
    curl --noproxy '*' --silent --show-error --retry 6 --retry-connrefused --retry-delay 1 --max-time 3 "$@"
}

dpkg-query -W acl apparmor bind9 bind9-utils nginx sudo systemd
printf '%s\n' 'Installing with Debian defaults'
adduser --system --group --no-create-home --home /nonexistent bind-admin
install -d -o root -g root -m 0750 /etc/bind-admin
install -d -o root -g root -m 0755 "$dropins"
install -o root -g root -m 0600 "$deploy/bind-admin.env" "$env_file"
install -o root -g root -m 0755 "$root/bin/server" /usr/local/bin/bind-admin
install -o root -g root -m 0644 "$deploy/bind-admin.service" /etc/systemd/system/bind-admin.service
systemd-analyze verify /etc/systemd/system/bind-admin.service

setfacl -m u:bind-admin:r-- /etc/bind/rndc.key
install -d -o bind-admin -g bind -m 2750 "$default_zones"
install -d -o root -g root -m 0700 /var/backups/bind-admin
write_zone "$default_zones/zone.db" 1 192.0.2.10
systemctl stop named.service
cat > /etc/bind/named.conf.options <<'EOF_OPTIONS'
options {
    directory "/var/cache/bind";
    listen-on { 127.0.0.1; };
    listen-on-v6 { none; };
    recursion no;
    dnssec-validation no;
};
EOF_OPTIONS
printf 'zone "%s" { type primary; file "%s/zone.db"; };\n' "$zone" "$default_zones" > /etc/bind/named.conf.local
systemctl start named.service
check_named 192.0.2.10

password=debian-installation-test-password
printf '%s\n' "$password" | bootstrap
probe_with_service /var/cache/bind /etc/bind/named.conf
curl_local --fail http://127.0.0.1:8080/healthz | grep -qx ok
assert_probe '
    .mainConfig.path == "/etc/bind/named.conf" and
    .initialWorkingDirectory == "/var/cache/bind" and
    .workingDirectory.path == "/var/cache/bind" and
    .managedZonesDirectory.path == "/var/lib/bind/bind-admin" and
    .stateDirectory.path == "/var/lib/bind-admin" and
    (.readRoots | length == 4 and all(.available)) and
    (.writeRoots | length == 1 and all(.available)) and
    (.tools | all(.available)) and (.capabilities | all(.)) and
    .systemd.unit == "named.service" and .systemd.activeState == "active" and
    (.systemd.actions | length == 3 and all(.problem == "delegation_missing"))
'
[ "$(stat -c '%U:%G %a' /var/lib/bind-admin)" = 'bind-admin:bind-admin 700' ]
[ "$(stat -c '%U:%G %a' /var/lib/bind-admin/accounts.sqlite3)" = 'bind-admin:bind-admin 600' ]
if runuser -u bind -- test -r /var/lib/bind-admin/accounts.sqlite3 ||
    runuser -u bind-admin -- test -x /var/backups/bind-admin; then
    fail "App state or operator backups are visible to the wrong service."
fi

printf '%s\n' 'Checking optional sudo delegation'
visudo -cf "$deploy/bind-admin.sudoers"
install -o root -g root -m 0440 "$deploy/bind-admin.sudoers" /etc/sudoers.d/bind-admin
visudo -c
install -o root -g root -m 0644 "$deploy/sudo-delegation.conf" "$dropins/"
probe_with_service /var/cache/bind /etc/bind/named.conf
assert_probe '.systemd.actions | length == 3 and all(.available)'
rm /etc/sudoers.d/bind-admin "$dropins/sudo-delegation.conf"

printf '%s\n' 'Checking missing prerequisites without losing DNS or HTTP'
setfacl -x u:bind-admin /etc/bind/rndc.key
chmod 2550 "$default_zones"
printf '%s\n' 'BIND_NAMED_CHECKZONE=/usr/local/bin/missing-named-checkzone' >> "$env_file"
probe_with_service /var/cache/bind /etc/bind/named.conf
assert_probe '
    (.capabilities | .readConfiguration and .checkConfiguration and .storeAppState and
        (.controlStatus | not) and (.checkZone | not) and (.writeManagedZones | not)) and
    .tools.namedCheckzone.problem == "path does not exist" and
    .managedZonesDirectory.problem == "permission denied" and
    (.systemd.actions | length == 3 and all(.problem == "delegation_missing"))
'
curl_local --fail http://127.0.0.1:8080/healthz | grep -qx ok
check_named 192.0.2.10
setfacl -m u:bind-admin:r-- /etc/bind/rndc.key
chmod 2750 "$default_zones"

printf '%s\n' 'Checking HTTPS and the bootstrapped account through nginx'
origin=https://bind-admin.example.com
sed 's|^BASE_URL=.*|BASE_URL=https://bind-admin.example.com|' "$deploy/bind-admin.env" > "$env_file"
printf '%s\n' 'BIND_ADMIN_TRUSTED_PROXY=127.0.0.1' >> "$env_file"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=bind-admin.example.com \
    -addext subjectAltName=DNS:bind-admin.example.com \
    -keyout /etc/ssl/private/bind-admin.key -out /etc/ssl/certs/bind-admin.pem 2>/dev/null
install -m 0644 "$deploy/bind-admin.nginx.conf" /etc/nginx/sites-available/bind-admin
ln -s /etc/nginx/sites-available/bind-admin /etc/nginx/sites-enabled/bind-admin
nginx -t
systemctl restart nginx.service
probe_with_service /var/cache/bind /etc/bind/named.conf
https() {
    curl_local --cacert /etc/ssl/certs/bind-admin.pem --resolve bind-admin.example.com:443:127.0.0.1 "$@"
}
https --fail -c "$scratch/cookies" "$origin/login" > "$scratch/login"
csrf=$(sed -n 's/.*name="csrf" value="\([A-Za-z0-9_-]*\)".*/\1/p' "$scratch/login")
[ -n "$csrf" ]
code=$(https -b "$scratch/cookies" -D "$scratch/headers" -o /dev/null -w '%{http_code}' \
    -H "Origin: $origin" --data-urlencode "csrf=$csrf" --data-urlencode 'email=admin@example.test' \
    --data-urlencode "password=$password" "$origin/login")
[ "$code" = 303 ] || fail "HTTPS sign-in returned HTTP $code."
grep -i '^set-cookie: __Host-bind_admin_session=' "$scratch/headers" |
    grep -i 'HttpOnly' | grep -i 'Secure' | grep -iq 'SameSite='
code=$(curl_local -o /dev/null -w '%{http_code}' -H 'Host: bind-admin.example.com' http://127.0.0.1:8080/healthz)
[ "$code" = 403 ] || fail "Direct backend request returned HTTP $code."

printf '%s\n' 'Checking custom paths with enforcing AppArmor'
systemctl stop named.service
install -d -o root -g bind -m 0750 "$override/conf"
install -d -o bind -g bind -m 0750 "$override/cache"
install -d -o bind-admin -g bind -m 2750 "$override/zones"
install -d -o root -g bind-admin -m 0750 "$override/control"
setfacl -m u:bind-admin:r-x "$override/conf" "$override/cache"
write_zone "$override/zones/zone.db" 2 192.0.2.20
sed "s|/var/cache/bind|$override/cache|" /etc/bind/named.conf.options > "$override/conf/named.conf"
printf 'zone "%s" { type primary; file "%s/zones/zone.db"; };\n' "$zone" "$override" >> "$override/conf/named.conf"
chown root:bind "$override/conf/named.conf"
chmod 0640 "$override/conf/named.conf"
setfacl -m u:bind-admin:r-- "$override/conf/named.conf"
cat > "$override/control/rndc.conf" <<'EOF_RNDC'
include "/etc/bind/rndc.key";
options { default-server 127.0.0.1; default-key "rndc-key"; };
EOF_RNDC
chown root:bind-admin "$override/control/rndc.conf"
chmod 0640 "$override/control/rndc.conf"
runuser -u bind -- /usr/bin/named-checkconf -z "$override/conf/named.conf"
printf 'OPTIONS="-u bind -c %s/conf/named.conf"\n' "$override" > /etc/default/named
before=$(date '+%Y-%m-%d %H:%M:%S')
if systemctl start named.service > "$scratch/denied.log" 2>&1; then
    fail "named unexpectedly loaded a configuration outside the packaged profile."
fi
journalctl --sync
if ! journalctl -u named.service --since "$before" -o cat |
    grep -F "$override/conf/named.conf" | grep -qi 'permission denied'; then
    cat "$scratch/denied.log" >&2
    fail "Expected an access denial for the custom configuration."
fi
systemctl stop named.service
cat "$deploy/named.apparmor" >> /etc/apparmor.d/local/usr.sbin.named
apparmor_parser -r /etc/apparmor.d/usr.sbin.named
systemctl reset-failed named.service
systemctl start named.service
check_named 192.0.2.20

sed 's|^BIND_ADMIN_STATE_DIR=.*|BIND_ADMIN_STATE_DIR=/var/lib/bind-admin-alt|' "$deploy/bind-admin.env" > "$env_file"
cat >> "$env_file" <<EOF_ENV
BIND_NAMED_CONF=$override/conf/named.conf
BIND_WORK_DIR=$override/cache
BIND_MANAGED_ZONES_DIR=$override/zones
BIND_READ_ROOTS=$override/conf:$override/cache:$override/zones
BIND_WRITE_ROOTS=$override/zones
BIND_RNDC_CONF=$override/control/rndc.conf
EOF_ENV
cat > "$dropins/paths.conf" <<'EOF_PATHS'
[Service]
StateDirectory=
StateDirectory=bind-admin-alt
StateDirectoryMode=0700
EOF_PATHS
probe=/var/lib/bind-admin-alt/setup.json
probe_with_service "$override/cache" "$override/conf/named.conf"
assert_probe '
    .capabilities.readConfiguration and .capabilities.controlStatus and .capabilities.storeAppState and
    .stateDirectory.path == "/var/lib/bind-admin-alt" and
    .managedZonesDirectory.problem == "permission denied"
'
cat >> "$dropins/paths.conf" <<EOF_PATHS
ReadWritePaths=
ReadWritePaths=$override/zones
EOF_PATHS
probe_with_service "$override/cache" "$override/conf/named.conf"
assert_probe '
    .mainConfig.path == "/srv/bind-admin/conf/named.conf" and
    .initialWorkingDirectory == "/srv/bind-admin/cache" and
    .workingDirectory.path == "/srv/bind-admin/cache" and
    .managedZonesDirectory.path == "/srv/bind-admin/zones" and
    (.readRoots | length == 3 and all(.available)) and
    (.writeRoots | length == 1 and all(.available)) and
    (.capabilities | all(.))
'
curl_local --fail http://127.0.0.1:8080/healthz | grep -qx ok
printf '%s\n' 'Debian installation smoke test passed.'
