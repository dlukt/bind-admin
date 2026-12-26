#!/bin/sh
set -eu

[ "$(systemd-detect-virt --container)" = docker ]
[ "$(cat /proc/1/comm)" = systemd ]
timeout 20 systemctl is-system-running --wait

rule_file=/etc/sudoers.d/bind-admin-test
unit=bind-admin-test.service
command='/usr/bin/systemctl --system --no-ask-password --no-pager --job-mode fail'
run_test() {
    runuser -u bind-admin -- env BIND_ADMIN_SYSTEMD_TEST=1 /opt/systemd-test/systemd.test -test.run "^$1\$" -test.v
}

run_test TestSystemdWithoutDelegation

install -m 0440 /dev/null "$rule_file"
cat > "$rule_file" <<EOF_RULE
Defaults:bind-admin listpw=never
bind-admin ALL=(root) TIMEOUT=5 NOPASSWD: NOSETENV: $command start -- $unit
bind-admin ALL=(root) PASSWD: NOSETENV: $command stop -- $unit
bind-admin ALL=(root) NOPASSWD: NOSETENV: $command restart -- bind-admin-test.*
EOF_RULE
visudo -c
run_test TestSystemdWithPartialDelegation

for action in start stop restart; do
    printf 'bind-admin ALL=(root) TIMEOUT=5 NOPASSWD: NOSETENV: %s %s -- %s\n' "$command" "$action" "$unit"
done > "$rule_file"
visudo -c

# List permissions only when testing operations outside the fixture grant.
for unexpected in 'reload -- bind-admin-test.service' 'start -- bind-admin-other.service'; do
    if runuser -u bind-admin -- sudo -n -k -u root -l -- $command $unexpected >/dev/null 2>&1; then
        echo "Unexpected sudo permission for $unexpected" >&2
        exit 1
    fi
done
run_test TestSystemdWithDelegation
