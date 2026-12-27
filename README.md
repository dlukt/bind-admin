# BIND Admin

BIND Admin is a self-hosted web UI for BIND 9. Inspect server configuration and
views, edit DNS zones through drafts that BIND validates, and check live DNS
responses and DNSSEC status.

[Quick start](#quick-start) · [Walkthrough](#walkthrough)

[Project specification](docs/SPEC.md) · [Template](https://github.com/dlukt/templ-datastar-starter)

[Debian 13 installation and operations guide](docs/debian-installation.md) · [Release acceptance matrix](docs/release-acceptance.md)

![BIND Admin overview showing a running BIND server and zone transfer counters](docs/screenshots/overview.png)

## Quick start

Install Go 1.27.5 or newer and Make. Go can fetch a compatible toolchain automatically. The templ, shadcn-templ, goi18n, and Air CLIs are pinned in `go.mod`.

```sh
make build
BIND_ADMIN_STATE_DIR="$PWD/.bind-admin" ./bin/server bootstrap-admin --email admin@example.com --username admin
make dev
```

Sign in at [the local home page](http://127.0.0.1:8080/) or check `/healthz` for `ok`.
The account menu sets the browser language and color scheme and provides sign-out.

| Variable | Default | Purpose |
| --- | --- | --- |
| `ADDR` | `127.0.0.1:8080` | Listen IP and port. A network listener requires an HTTPS proxy. |
| `BASE_URL` | `http://127.0.0.1:8080` | Public origin used for canonical links and CSRF checks. An optional trailing slash is accepted. |
| `BIND_ADMIN_TRUSTED_PROXY` | | IP of the immediate HTTPS proxy. Requires an HTTPS `BASE_URL`. |

Set `ADDR` and `BASE_URL` together when changing the local port. For network
access, configure a reverse proxy to terminate TLS, preserve the public
`Host`, and overwrite `X-Forwarded-Proto` with `https` on HTTPS requests. The
backend accepts proxy requests from the configured IP only. A proxy on the same
host can use the default loopback listener.

```sh
BASE_URL=https://bind-admin.example.com BIND_ADMIN_TRUSTED_PROXY=127.0.0.1 ./bin/server
```

## Walkthrough

This walkthrough uses an isolated BIND 9 instance with sample zones and views.
It changes the A record for `www.example.test.` from `192.0.2.10` to
`192.0.2.42` in the `internal` view.

### 1. Find the right zone

In **Zones**, open `example.test.` in the `internal` view. The inventory lists
each zone declaration by view and class, including the `shared` view's `in-view`
reference.

![Zones inventory showing example.test. in the internal, shared, and public views](docs/screenshots/zones.png)

### 2. Review and activate a record change

Select the `www.example.test.` A record set, choose **Add or edit RRsets**, and
enter `192.0.2.42` as the IPv4 address. Choose **Preview changes** to see BIND's
validation results, the affected views, the proposed SOA serial, and the zone
file diff. Choose **Apply and activate** after reviewing the change.

![Draft preview showing successful validation and the proposed A record change](docs/screenshots/change-preview.png)

### 3. Verify the DNS answer

In **Operations**, use **DNS diagnostics** to query `www.example.test` for type
`A` in the `internal` view. The authoritative response confirms that BIND is
serving `192.0.2.42`.

![Operations in dark mode showing the authoritative DNS answer 192.0.2.42 for www.example.test.](docs/screenshots/operations.png)

### 4. Review the change history

Open **Change history** to see the draft preview, activation, and DNS lookup.
Filter by actor, target, action, result, or UTC date.

![Change history showing successful draft preview, activation, and DNS lookup events](docs/screenshots/change-history.png)

## Local accounts

The server initializes the account and app schemas on startup. To create the first
administrator, run the following command as the service user with the same
account database settings as the server.

```sh
./bin/server bootstrap-admin --email admin@example.com --username admin
```

The command prompts for the password twice without echoing it on a terminal.
When stdin is redirected, it reads the password from the first line. The command
creates an administrator only if the database has no administrator.

Open **Administration** to create a user with a password or generate an
invitation. Share the invitation page address and code privately with the
recipient, who chooses their own password. Each code can be used once within
24 hours. Generating a new code replaces the previous one.

Administrators can change roles and revoke all active sessions for an account.
Role changes take effect on the next request, including in browsers that are
already signed in. At least one active administrator must remain.

| Variable | Default | Purpose |
| --- | --- | --- |
| `BIND_ADMIN_AUTH_BACKEND` | `sqlite` | Storage backend for accounts and the app journal, either `sqlite` or `postgres`. |
| `BIND_ADMIN_STATE_DIR` | `/var/lib/bind-admin` | Private app state directory. On SQLite, `accounts.sqlite3` holds both schemas. `make dev` and `make dev-watch` default to `.bind-admin` in the project directory. |
| `BIND_ADMIN_POSTGRES_DSN` | | Connection string for PostgreSQL 19 or newer. Required when `BIND_ADMIN_AUTH_BACKEND=postgres`. The service needs permission to create tables and indexes for both schemas. |

For an administrator in the development database, use
`BIND_ADMIN_STATE_DIR="$PWD/.bind-admin"` with the bootstrap command. For SQLite
deployments, give the service user write access to a private state directory.
For PostgreSQL, supply the DSN in the service environment.

Administrators can access all sections and perform administrative and BIND
actions. Read accounts can access the overview and operations status. Set
`BIND_ADMIN_READ_GRANTS` in the service environment to grant additional read
access by account ID. For example, an account with the ID `reader-id` can
receive access to the configuration and zones sections.

```json
{"reader-id":[{"kind":"configuration"},{"kind":"zones"}]}
```

An entry with an `id` grants that specific object as well as access to its
section. A configuration file ID is its resolved absolute path. A zone ID has
the form `view/CLASS/absolute-name.`, for example
`internal/IN/example.test.`. Use `_default` for the implicit view and URL
path-escape a view or DNS name containing a slash. A section grant permits
opening its overview. Add object grants to populate it.

The service writes changes and failed actions to the database and emits the
same structured events as JSON on stderr. Each event records the actor, time,
target, action, and result. Sign-in failures use an anonymous actor. If a
journal write fails, the service logs the failure on stderr.

Open **Change history** to search by actor ID or target, and filter by UTC date,
action, and result. Administrators can audit account and session activity.
Read accounts see historical entries for targets they can currently open.

Goose tracks the app migrations in `bind_admin_schema_version`.
`deicod/auth` manages the account schema independently. The SQL migrations
in `internal/journal/migrations` are also the schema input for sqlc. Run
`make generate-sql` after changing those migrations or the queries.

`make test` and `make test-e2e` verify SQLite by default. To run both backends,
provide a PostgreSQL 19+ test database URL. Its user needs permission to create
test schemas, which the tests remove when they finish.

```sh
BIND_ADMIN_TEST_POSTGRES_DSN='postgres://localhost/bind_admin_test' make test test-e2e
```

## BIND setup

Run the setup probe as the app's service user with the deployment environment.

```sh
./bin/server bind-setup
```

The JSON report lists the installed tool versions, RNDC connectivity, configured
unit, and file access checks. Each capability reports whether its prerequisites
are available. The app state directory requires read, write, and search access
for the service user and private permissions, such as mode `0700`.

| Variable | Debian default | Purpose |
| --- | --- | --- |
| `BIND_NAMED_CONF` | `/etc/bind/named.conf` | Main BIND configuration. |
| `BIND_WORK_DIR` | `/var/cache/bind` | Working directory before BIND encounters `options { directory … }`. |
| `BIND_MANAGED_ZONES_DIR` | `/var/lib/bind/bind-admin` | Directory for newly managed zones. |
| `BIND_READ_ROOTS` | `/etc/bind:/var/cache/bind:/var/lib/bind:/usr/share/dns` | Colon-separated list of readable roots. |
| `BIND_WRITE_ROOTS` | `/var/lib/bind/bind-admin` | Colon-separated list of writable roots. |
| `BIND_ADMIN_STATE_DIR` | `/var/lib/bind-admin` | Private directory shared with the account setup. |
| `BIND_NAMED` | `/usr/sbin/named` | Installed `named` executable. |
| `BIND_NAMED_CHECKCONF` | `/usr/bin/named-checkconf` | Configuration checker executable. |
| `BIND_NAMED_CHECKZONE` | `/usr/bin/named-checkzone` | Zone checker executable. |
| `BIND_RNDC` | `/usr/sbin/rndc` | `rndc` executable. |
| `BIND_RNDC_CONF` | Installed `rndc` default | Explicit operator-managed `rndc.conf`. |
| `BIND_RNDC_KEY` | Installed `rndc` default | Fallback key file for `rndc` when it runs without a configuration file. |
| `BIND_RNDC_SERVER`, `BIND_RNDC_PORT` | Installed `rndc` defaults | Optional control host or IP address and port. |
| `BIND_DNS_TARGETS` | `127.0.0.1:53` for the implicit IN view | JSON list of DNS verification destinations and optional client addresses per view and class. |
| `BIND_DNS_UPDATE_KEYS` | | JSON list of TSIG key names authorized for individual dynamic zones by view and class. |
| `BIND_STATUS_LOG` | | Optional absolute path to a BIND text log inside a readable root. |
| `BIND_UNIT` | `named.service` | Configured systemd service unit. |

Use absolute BIND paths. A relative `BIND_ADMIN_STATE_DIR` is resolved from the
app process's working directory. Setting either root list replaces its defaults.
Grant the required read and write roots when overriding the main configuration
or managed zone directory. The operator controls the roots and their parent
directories. Relative includes use BIND's working directory at the point of
the include, and symlinks are resolved within the configured grants.
[BIND working directory](https://bind9.readthedocs.io/en/v9.20.32/reference.html#namedconf-statement-directory)

`rndc` normally uses the local control channel on port 953. Supply connection
credentials through the configured file. Relative includes in an explicit
`BIND_RNDC_CONF` use that file's directory. Each tool process has a five-second
deadline and a 64 KiB combined stdout and stderr limit.
[`rndc` manual](https://bind9.readthedocs.io/en/v9.20.32/manpages.html#rndc-name-server-control-utility)

For zone activation, give each affected explicit view its own DNS destination
or client address. Match these settings to the view's BIND ACLs. The app binds
each verification query to the given client address and sends it without
recursion. Port numbers are required and the class defaults to IN.

```sh
export BIND_DNS_TARGETS='[
  {"view":"internal","address":"127.0.0.1:53","source":"127.0.0.2"},
  {"view":"public","address":"127.0.0.1:53","source":"127.0.0.1"}
]'
```

Activation holds the instance lock through file installation and checks the
loaded serial via RNDC and the authoritative DNS response in each affected
view. If activation fails, the app restores the protected originals and
checks the restored service. When the candidate might have been published,
restoration advances the SOA serial according to RFC 1982. Startup resumes
recovery for an interrupted activation.

If recovery needs operator action, the service logs the transaction ID,
protected image paths, file state, zone IDs and failed operation. Restore
access to the original files, RNDC or the DNS targets as applicable and
restart BIND Admin to retry. If the files must be reconciled manually, keep
the app stopped and use the originals and restoration images from the
transaction directory. Compare checksums before replacing files. Remove a
file created by the transaction only if its checksum matches the candidate.
Restore ownership, mode and ACLs from the protected manifest.

Before reloading an existing zone, compare the proposed restoration serial
against the original, candidate and currently served serials. If a candidate
could have been served, select a restoration serial that follows all these
values under RFC 1982. Run `named-checkconf -z`, apply the reported
`rndc reconfig` and `rndc reload <zone> <class> <view>` operations, then check
`rndc zonestatus <zone> <class> <view>` and the authoritative SOA and data with
`dig -r -b <source> @<address> -p <port> <zone> <class> SOA +norecurse`.
Omit `-b <source>` when the target uses the default client address. Once both
the files and service are verified, preserve the transaction by renaming the
`pending` directory to its recorded transaction ID in the same private store.
[RFC 1982](https://www.rfc-editor.org/rfc/rfc1982)

Open **Overview** or **Operations** to see the installed version, RNDC status
and incoming transfer counts. **Configuration** lists readable files, include
positions, views and selected directives. **Zones** filters the inventory by
name, view and type. Open a row to see its loaded SOA serial, transfer schedule
and DNSSEC status in that class and view. Configuration and live status can
differ after a failed reload.
[BIND `rndc zonestatus`](https://bind9.readthedocs.io/en/v9.20.32/manpages.html#cmdoption-rndc-arg-zonestatus)

For recent zone load failures and transfer results, point `BIND_STATUS_LOG`
at a BIND file channel receiving the `zoneload` and `xfer-in` categories.
Set the channel's severity to `info` and use `print-time iso8601-utc;` for
timestamps. BIND Admin reads the last 256 KiB from that file, which may be
empty after rotation. The app extracts recognized, view-specific events and
safe fields. It needs read permission on the file and search permission on
its directory. Include the directory in `BIND_READ_ROOTS`.

Administrators can view **BIND logs** and **BIND statistics** on **Operations**.
The log view checks `BIND_STATUS_LOG` first and then configured file channels
under `BIND_READ_ROOTS`. It reads up to four files and displays up to 25
recognized service, zone load, and transfer events from the last 256 KiB of each
file. Event times, zone identities and SOA serials come from the approved
sources and the configured zone inventory. The overview and zone details use
`BIND_STATUS_LOG` to show recent load errors and transfer results according to
the user's zone grants.

The statistics view reads selected numeric counters and timestamps from the
first loopback or wildcard listener in `statistics-channels`. Wildcard
listeners are queried through the corresponding loopback address. Prefer
`inet 127.0.0.1 port 8053 allow { 127.0.0.1; };` in the BIND configuration.
The request uses the server counters in JSON or XML, with a two-second
deadline and a 256 KiB response limit.
[BIND statistics channels](https://bind9.readthedocs.io/en/v9.20.32/reference.html#statistics-channels-block-definition-and-usage)

Administrators can add a secondary zone or edit its configuration through the
same preview, validation and activation workflow. Enter primary addresses with
optional ports or reference an existing named `primaries` list. A new local
transfer file uses a path inside the configured read and write roots. Its
directory must also be writable by `named`. BIND maintains the local copy. The
record table and download read that copy in either text or raw format. The
zone detail shows its SOA serial alongside the live serial.

On BIND 9.20, use the actions on the zone detail to notify eligible recipients,
refresh a secondary or retransfer it at the same serial. A successful action
in the journal records BIND's acceptance of the request. The status log and
live SOA serial show the observed transfer result for that class and view.

Use **Create another zone type** for Forward, Stub, Static Stub, Hint,
Redirect, and Mirror declarations. The form supports forwarding endpoints,
primary servers, static-stub servers, and the zone files applicable to each
type. Advanced settings remain available in the configuration source editor.
All six types use the checked configuration draft to apply changes. Stub and
Mirror zones offer refresh and retransfer. Redirect zones can reload an
existing masterfile or retransfer data from their primaries. An `in-view`
zone links to its data source when the account can read both declarations.

### Configuration checks and DNS diagnostics

Administrators can check the files on disk from **Operations**. The check
uses `named-checkconf` and `named-checkconf -z` through the same private
workspace as draft validation. **Reconfigure BIND** runs those checks before
`rndc reconfig`. **Reload a static primary zone** checks its masterfile,
reloads the selected zone, class and view, and shows the serial BIND reports
for that target. The actions share the lock used by draft activation.

Cache controls appear for the view-scoped commands advertised by the
installed `rndc`. Choose a view with a unique name. Views sharing its cache
are also affected. **DNS diagnostics** sends ordinary queries without
recursion to the destination and optional source IP in `BIND_DNS_TARGETS`.
The implicit IN view defaults to `127.0.0.1:53`. The result shows the
response code, authoritative flag and bounded record sections.
[BIND administrator manual](https://bind9.readthedocs.io/en/v9.20.32/manpages.html#rndc-name-server-control-utility)

### Optional systemd service control

**Operations** shows the observed load and runtime state of `BIND_UNIT` from
systemd. Start, stop, and restart are available to app administrators when the
BIND Admin service account has the corresponding delegation. Each operation
records the configured unit, actor, and result in **Change history**.

Install `sudo` and run the app under its own unprivileged account. The host
needs the systemd system manager, the system bus, and `/usr/bin/systemctl`.
Use `visudo -f /etc/sudoers.d/bind-admin` to grant each desired command. This
example uses the `bind-admin` account and the default `named.service` unit.
Replace them with your deployment's account and `BIND_UNIT`.

```sudoers
bind-admin ALL=(root) TIMEOUT=5 NOPASSWD: NOSETENV: /usr/bin/systemctl --system --no-ask-password --no-pager --job-mode fail start -- named.service
bind-admin ALL=(root) TIMEOUT=5 NOPASSWD: NOSETENV: /usr/bin/systemctl --system --no-ask-password --no-pager --job-mode fail stop -- named.service
bind-admin ALL=(root) TIMEOUT=5 NOPASSWD: NOSETENV: /usr/bin/systemctl --system --no-ask-password --no-pager --job-mode fail restart -- named.service
```

Keep the unit file, its drop-ins, and root-executed programs under administrator
control. Use literal commands with `NOPASSWD` and `NOSETENV`. The service
sandbox must allow `sudo` to gain its configured privileges. Validate the rule
with `visudo -c` and run `server bind-setup` as the service account to check each
action. After an unconfirmed result, refresh the observed state before retrying.
[Debian sudoers manual](https://manpages.debian.org/trixie/sudo/sudoers.5.en.html)

## Project layout

| Path | Purpose |
| --- | --- |
| `cmd/server` | Server entry point and listener |
| `internal/accounts` | Local accounts, database setup, and session operations |
| `internal/access` | Role and object access rules |
| `internal/journal` | Structured application events, app migrations, and SQL queries |
| `internal/bind` | BIND configuration, bounded file access, and tool probes |
| `internal/http` | Routes, environment configuration, security headers, and asset serving |
| `internal/views` | templ pages and the application layout |
| `internal/localize` | Embedded English and German message catalogs |
| `internal/datastar` | Request parsing and HTML/SSE response helpers for Datastar endpoints |
| `components` | Reusable shadcn-templ components and their browser behavior |
| `assets` | Embedded CSS, browser scripts, and optional Datastar extensions |
| `tests/e2e` | Production binary smoke test |

The base layout loads the local Datastar v1.0.5 client and the shadcn-templ behavior bundle. Datastar uses the document nonce under the server’s Content Security Policy. For Datastar responses, use the pinned Go SDK or the helpers under `internal/datastar`. Review the server’s write timeout when adding long-lived SSE endpoints. [Datastar extension reference](docs/extensions.md)

The semantic tokens in `assets/css/tokens.css` provide system light and dark themes and reduced-motion values. The Tailwind entry is `assets/css/tailwind.css`, and the compiled stylesheet is committed at `assets/css/ui.css`. Install the standalone Tailwind CSS v4.3.5 CLI as `tailwindcss` on your `PATH` to rebuild it with `make css` after changing utility classes. Use `go tool shadcn-templ` for component tooling.

## Add UI components

Browse the [shadcn-templ component catalog](https://shadcn-templ.com/docs/components). With the standalone Tailwind CSS CLI installed as described above, run from the project root:

```sh
make component NAME=card
make component NAME="input select table pagination"
```

To install every available UI component at once:

```sh
make component NAME=--all
```

The `--all` flag uses the registry's current UI component index, including components not yet listed in the [LLM-friendly catalog](https://shadcn-templ.com/llms.txt). No hard-coded list needs to be maintained. For individual component names and usage examples, consult the full component catalog.

The target uses the pinned shadcn-templ CLI, installs local component sources and their registry dependencies, regenerates templ output, rebuilds Tailwind CSS, reconciles Go dependencies, and runs tests. Existing component files are not silently overwritten. No Node.js or separate shadcn-templ installation is needed.

For the individual steps:

```sh
go tool shadcn-templ add card
make generate
make css
make tidy
make test
```

Import the resulting packages from your project's module path under `components/`, and use them in your templ views. For application-specific components, create your own `.templ` sources under `components/` and run `make fmt`, `make css`, and `make test`.

The CLI refreshes the component behavior bundle when adding components with JavaScript. After manually editing component scripts, run `go tool shadcn-templ bundle`. The base layout already renders `@components.Scripts()`. Review the changes, run `make test-e2e` for embedded asset or route changes, and use Chromium to verify interactive behavior. Commit the component sources, generated Go files, updated module files, and generated CSS and browser assets as applicable; the production binary embeds the committed assets.

## Translations

The language selected in the account menu takes precedence over the browser’s `Accept-Language` header. English is the fallback. Cookies store language, color scheme, and desktop sidebar preferences for the browser.

Add message IDs to `internal/localize/active.en.json` and their German translations to `internal/localize/active.de.json`. Use the request locale to look up interface messages. Pass DNS types, BIND directives, and sanitized diagnostics as data.

Run the pinned merge tool into a temporary directory to compare catalogs and identify messages that still need translation.

```sh
translation_dir=$(mktemp -d)
go tool goi18n merge -format json -outdir "$translation_dir" internal/localize/active.en.json internal/localize/active.de.json
```

## Development commands

| Command | Purpose |
| --- | --- |
| `make dev` | Generate templ and run the local server |
| `make dev-watch` | Regenerate and restart with the optional Air watcher |
| `make test` | Generate templ and run the Go tests |
| `make build` | Generate templ and write `bin/server` |
| `make test-e2e` | Build and HTTP-smoke the production binary |
| `make test-bind-browser` | Drive static-zone editing, configuration settings and operations in Chromium against BIND on isolated Trixie |
| `make test-bind-secondary` | Verify Secondary configuration and transfers across views with BIND and Chromium on isolated Trixie |
| `make test-bind-classic` | Verify classic zone forms, actions, and shared views with BIND and Chromium on isolated Trixie |
| `make test-bind-dnssec` | Verify DNSSEC settings, signing status, DS downloads and key operations with BIND and Chromium on isolated Trixie |
| `make test-systemd` | Test service control in an isolated Trixie Docker container with cgroup v2 |
| `make generate` | Regenerate committed templ output |
| `make generate-sql` | Regenerate committed sqlc output for both database backends |
| `make fmt` | Format templ and Go sources and regenerate templ output |
| `make tidy` | Reconcile Go module requirements |
| `make css` | Rebuild committed Tailwind utilities |
| `make component NAME="card table"` | Add shadcn-templ components, refresh generated assets and dependencies, and run tests |
| `make component NAME=--all` | Install all UI components available in the registry and run the same refresh and test workflow |

Browser regression tests run with `make test` when Chromium is available. Set `CHROME` to point to a compatible executable. The HTTP smoke test runs independently of Chromium.

For automatic server restart, run `make dev-watch`. Air is pinned as a module tool, so no separate install is needed. Air rebuilds embedded assets and restarts the server. Refresh the browser after the restart.

## Logging, statistics, access policies and credentials

Open **Configuration → Server and view settings** and select a scope.
Global options and views support transfer, update and update-forwarding ACLs.
A Primary zone also supports ordered update policies or BIND's `local` policy.
Transfer forms accept address and TSIG key references with optional port and
transport. For a Secondary or Mirror, the zone scope offers update forwarding
instead of the Primary update policy.

Create a logging channel before using its name in a logging category. File
destinations resolve against BIND's working directory and require an approved
`BIND_WRITE_ROOTS` path. BIND statistics channels require JSON or XML support.
The form starts with a loopback listener and a loopback access rule.

Provision TSIG keys and TLS profiles on the BIND host. Attach an absolute path
to a file in `BIND_READ_ROOTS` containing one complete `key` or `tls`
declaration. TSIG files and TLS private keys may allow group access. Keep
them inaccessible to other users. Attach a key globally or within a view
and refer to its name in the policy. TLS profiles reference PEM files under
`BIND_READ_ROOTS`. Select the profile by name in listener or upstream
settings. Rotate private key material on the host. The forms expose TSIG
algorithms and TLS options such as protocols, while source and diff views
mask key material and TLS credential paths.

The BIND adapter offers server-side projections for later operations.
`Inventory.FindZones` and `Zone.EffectiveOptions` give the effective
`allow-update`, `update-policy` and transfer options in the selected view.
`Instance.ConfiguredLogFiles` lists approved file destinations with their
declaration positions. Reopen files with `Instance.OpenRead`
to apply the read grant again. `Instance.StatisticsListeners` gives the
configured listen address, port and declaration. A statistics reader must
use an approved local endpoint, including when a listener has a wildcard
address.

### Dynamic Primary RRsets

Assign a TSIG key to each dynamic Primary you want to edit. The service uses
the zone's `BIND_DNS_TARGETS` address, port and optional client address for
both signed TCP requests. Check that the signed route reaches the intended
view. The view and class default to `_default` and `IN`.

```sh
export BIND_DNS_UPDATE_KEYS='[
  {"view":"internal","class":"IN","zone":"example.test.","key":"bind-admin-internal"}
]'
```

Attach the key declaration from a protected file in `BIND_READ_ROOTS`. Use a
TSIG HMAC SHA algorithm supported by the adapter. When the same zone and class
are served independently by multiple views, use a unique key declared
exclusively inside the target view. Grant that key AXFR in the selected zone
so BIND Admin can read its full active RRsets, including delegations and
wildcards. Grant only the intended record updates through BIND's policy.

```conf
allow-transfer { key "bind-admin-internal"; };
update-policy { grant "bind-admin-internal" zonesub A AAAA CNAME MX TXT; };
```

The existing editor previews one dynamic zone per draft and checks the active
RRsets before submitting a single DNS UPDATE. BIND manages the SOA serial
and journal. The result is checked against a fresh signed transfer and RNDC
status in the selected view. If the result is unconfirmed after a lost reply,
open the zone and check its live RRsets before submitting another draft.

### Inline-signing sources

The zone detail shows the configured unsigned masterfile and BIND's observed
signing status, including the unsigned and signed SOA serials. Static edits
use the usual write grants and reload the unsigned source. Dynamic edits use
DNS UPDATE. Include the unsigned masterfile, its includes and its journal
directory in `BIND_READ_ROOTS` so the application can check the source RRsets
and serial before sending an update. BIND generates the signed zone and
manages signing keys and journals.

## BIND integration smoke test

Use Docker with BuildKit to run the smoke test on Debian 13 Trixie. The default variant installs `bind9`, `bind9-utils`, and `bind9-dnsutils` from the Debian repositories. The `isc` variant builds the pinned ISC 9.20.32 release from source and verifies its archive checksum. [ISC release archive](https://ftp.isc.org/isc/bind9/9.20.32/)

```sh
make test-bind
make test-bind BIND_TEST_VARIANT=isc
```

Each run uses its own container loopback. DNS listens on `127.0.0.1:15353` and RNDC on `127.0.0.1:19530`. A temporary filesystem holds the working files and the per-run RNDC key.

The test checks the included configuration and both Primary masterfiles with `named-checkconf` and `named-checkzone`, starts `named`, and calls `rndc status`. Then it queries `www.example.test` from two loopback addresses and checks that the internal and public views return different expected records. The Go adapter probes the same running instance and checks that it reports a disconnected control channel and a read-only zone directory. A separate instance on the container loopback exercises dynamic RRset changes, view selection, competing updates, policy refusal and an unconfirmed reply timeout. Inline-signing integration verifies BIND-generated signatures over edited static and dynamic RRsets.

Run `make test-bind-browser` to exercise static zone creation, batch RRset editing, conflict review, removal and import with Chromium and the Trixie BIND package. The tests verify SOA and record answers through the appropriate view and check zone access as a reader with an individual grant. They check TSIG file attachment, update rules and statistics activation, and exercise configuration, reload, cache and DNS actions under the nonce CSP. The dynamic-zone workflow also checks the signed update preview, CSRF, live DNS verification and the read-only editor state for granted readers. Use `make test-bind-browser BIND_TEST_VARIANT=isc` for the pinned ISC release.

Run `make test-bind-secondary` to start isolated Primary and Secondary instances
and configure a secondary in Chromium. The test checks refresh, retransfer,
loaded and copied serials, and transfer results for two views of the same zone.
Use `make test-bind-secondary BIND_TEST_VARIANT=isc` for the pinned ISC release.

Run `make test-bind-classic` to configure the six classic zone types in
Chromium, exercise their RNDC actions, and verify forwarding and data shared
across views. Use `make test-bind-classic BIND_TEST_VARIANT=isc` for the
pinned ISC release.

Run `make test-bind-dnssec` to validate and apply DNSSEC policies and trust
anchors in Chromium, observe signing in the configured view, and check DS
downloads as a reader with an individual zone grant. The browser test submits
DS publication, rollover, key refresh and a manual step to BIND and checks
the observed status, action results in the journal and the Datastar nonce.
It also verifies the missing prerequisites for unsigned zones, `in-view`
aliases and automatic policies. The HTTP test checks role and CSRF enforcement
for DS withdrawal and covers an unconfirmed RNDC reply. Use
`make test-bind-dnssec BIND_TEST_VARIANT=isc` for the pinned ISC release.
Both variants of `make test-bind` also exercise a live KSK rollover with
isolated parent and child authorities. The test removes the old DS at the
parent, confirms withdrawal through the app adapter, and observes the old DS
state reach `hidden` and the replacement key remain in the child's DS export.
[Release acceptance and test scope](docs/release-acceptance.md#beobachteter-ds-rollover)

An administrator can import a masterfile already under a configured read root. Zone downloads contain the parsed records, including records from includes, in masterfile format. Changes to static zones require write access to the affected paths and a DNS verification target for every affected view and class. If you use a reverse proxy, allow a three-minute response window for `POST /zones/activate` and `POST /configuration/activate` so BIND can finish activation or recovery.

Use the DNSSEC policy scope in **Configuration → Settings** to define a policy
and assign it under global options, a view, or a primary or secondary zone.
Configure trust anchors globally or in the relevant view. The installed BIND
release validates these drafts before reconfiguration. A signed zone’s detail
page shows BIND’s key and signing state and downloads SHA-256 DS records from
published delegation keys. The export uses the zone’s configured DNS endpoint
and checks its authoritative answer against RNDC. Configure `BIND_DNS_TARGETS`
for named views. BIND retains control of the private keys.

Administrators can use **Key operations** on a directly configured zone with
an active policy. BIND Admin checks the installed BIND 9.20 tools for `rndc
dnssec -rollover`, `rndc dnssec -checkds`, `rndc dnssec -step` and `rndc
loadkeys`. It rechecks the class, view, active policy and eligible key before
submitting a command. Report DS publication or withdrawal only after checking
the parent zone for the selected key. The manual step requires `manual-mode`
in the configured policy matching the live policy name. Read BIND’s log to
identify which changes it is ready to perform. After BIND accepts the request,
the zone detail shows fresh RNDC observations and policy timers govern when
the key states change.
[BIND `rndc dnssec`](https://bind9.readthedocs.io/en/v9.20.32/manpages.html#cmdoption-rndc-arg-dnssec)

To refresh the cached Debian packages, run `docker build --no-cache -t bind-admin-bind-test:trixie tests/bind` before `make test-bind`.

## License

Released under the [MIT License](LICENSE).
