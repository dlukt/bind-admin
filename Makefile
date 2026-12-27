.PHONY: init dev dev-watch build test test-e2e test-bind test-bind-browser test-bind-secondary test-bind-classic test-bind-dnssec test-systemd generate generate-sql fmt tidy css component

.DEFAULT_GOAL := test

# Initialize a fresh project; MODULE is optional for interactive use.
init: export INIT_MODULE = $(MODULE)
init:
	@if [ -n "$$INIT_MODULE" ]; then ./init.sh "$$INIT_MODULE"; else ./init.sh; fi
	$(MAKE) generate
	$(MAKE) tidy
	$(MAKE) test
	$(MAKE) test-e2e
	git --no-pager diff --stat

generate:
	go tool templ generate

generate-sql:
	go tool sqlc generate

fmt:
	go tool templ fmt .
	go tool templ generate
	gofmt -w .

tidy:
	go mod tidy

dev dev-watch: export BIND_ADMIN_STATE_DIR ?= $(CURDIR)/.bind-admin

dev: generate
	go run ./cmd/server

# Optional Air hot-restart workflow; plain `make dev` requires no extra tool.
# Air is pinned as a module tool, and the browser proxy stays off (nonce CSP).
dev-watch:
	go tool air -c .air.toml

build: generate
	mkdir -p bin
	go build -o bin/server ./cmd/server

test: generate
	go test ./...

test-e2e: build
	go test -tags e2e -count=1 ./tests/e2e

BIND_TEST_VARIANT ?= trixie

test-bind:
	@case "$(BIND_TEST_VARIANT)" in \
		trixie|isc) ;; \
		*) echo 'Set BIND_TEST_VARIANT to trixie or isc.' >&2; exit 2 ;; \
	esac
	docker build --build-arg "BIND_VARIANT=$(BIND_TEST_VARIANT)" -t "bind-admin-bind-test:$(BIND_TEST_VARIANT)" tests/bind
	@set -e; scratch=$$(mktemp -d); trap 'rm -rf "$$scratch"' EXIT; \
	GOOS=linux CGO_ENABLED=0 go test -c -tags bindintegration -o "$$scratch/bind.test" ./internal/bind; \
	docker run --rm --init --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777 \
		--cap-drop ALL --security-opt no-new-privileges \
		--mount "type=bind,source=$$scratch/bind.test,target=/opt/bind-test/bind.test,readonly" \
		--env "BIND_TEST_VARIANT=$(BIND_TEST_VARIANT)" "bind-admin-bind-test:$(BIND_TEST_VARIANT)"

# Drive zone editing, configuration settings and operations in Chromium on Trixie.
test-bind-browser: generate
	@case "$(BIND_TEST_VARIANT)" in \
		trixie|isc) ;; \
		*) echo 'Set BIND_TEST_VARIANT to trixie or isc.' >&2; exit 2 ;; \
	esac
	docker build --build-arg "BIND_VARIANT=$(BIND_TEST_VARIANT)-browser" -t "bind-admin-bind-test:$(BIND_TEST_VARIANT)-browser" tests/bind
	@set -e; scratch=$$(mktemp -d); trap 'rm -rf "$$scratch"' EXIT; \
	GOOS=linux CGO_ENABLED=0 go test -c -tags bindbrowser -o "$$scratch/browser.test" ./internal/http; \
	docker run --rm --init --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777 \
		--cap-drop ALL --security-opt no-new-privileges \
		--mount "type=bind,source=$$scratch/browser.test,target=/opt/bind-test/browser.test,readonly" \
		--env BIND_DYNAMIC_TEST=1 --env "BIND_TEST_VARIANT=$(BIND_TEST_VARIANT)" \
		"bind-admin-bind-test:$(BIND_TEST_VARIANT)-browser" /opt/bind-test/smoke.sh \
		/opt/bind-test/browser.test -test.run '^Test(ConfigurationServiceSettings|DynamicZoneWorkflow|OperationalObservations|Operations|ZoneWorkflow)Browser$$' -test.v

# Use a separate image tag so both BIND browser fixtures can run concurrently.
test-bind-secondary: generate
	@case "$(BIND_TEST_VARIANT)" in \
		trixie|isc) ;; \
		*) echo 'Set BIND_TEST_VARIANT to trixie or isc.' >&2; exit 2 ;; \
	esac
	docker build --build-arg "BIND_VARIANT=$(BIND_TEST_VARIANT)-browser" -t "bind-admin-bind-secondary-test:$(BIND_TEST_VARIANT)" tests/bind
	@set -e; scratch=$$(mktemp -d); trap 'rm -rf "$$scratch"' EXIT; \
	GOOS=linux CGO_ENABLED=0 go test -c -tags bindbrowser -o "$$scratch/browser.test" ./internal/http; \
	docker run --rm --init --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777 \
		--cap-drop ALL --security-opt no-new-privileges \
		--mount "type=bind,source=$$scratch/browser.test,target=/opt/bind-test/browser.test,readonly" \
		--env BIND_SECONDARY_TEST=1 "bind-admin-bind-secondary-test:$(BIND_TEST_VARIANT)" \
		/opt/bind-test/browser.test -test.run '^TestSecondaryZoneTransfersBrowser$$' -test.v

# Verify configuration and eligible actions for the classic zone types.
test-bind-classic: generate
	@case "$(BIND_TEST_VARIANT)" in \
		trixie|isc) ;; \
		*) echo 'Set BIND_TEST_VARIANT to trixie or isc.' >&2; exit 2 ;; \
	esac
	docker build --build-arg "BIND_VARIANT=$(BIND_TEST_VARIANT)-browser" -t "bind-admin-bind-classic-test:$(BIND_TEST_VARIANT)" tests/bind
	@set -e; scratch=$$(mktemp -d); trap 'rm -rf "$$scratch"' EXIT; \
		GOOS=linux CGO_ENABLED=0 go test -c -tags bindbrowser -o "$$scratch/browser.test" ./internal/http; \
		docker run --rm --init --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777 \
			--cap-drop ALL --security-opt no-new-privileges \
			--mount "type=bind,source=$$scratch/browser.test,target=/opt/bind-test/browser.test,readonly" \
			--env BIND_CLASSIC_TEST=1 "bind-admin-bind-classic-test:$(BIND_TEST_VARIANT)" \
			/opt/bind-test/browser.test -test.run '^TestClassicZonesBrowser$$' -test.v

# Drive DNSSEC configuration, observations, export and key operations in Chromium.
test-bind-dnssec: generate
	@case "$(BIND_TEST_VARIANT)" in \
		trixie|isc) ;; \
		*) echo 'Set BIND_TEST_VARIANT to trixie or isc.' >&2; exit 2 ;; \
	esac
	docker build --build-arg "BIND_VARIANT=$(BIND_TEST_VARIANT)-browser" -t "bind-admin-bind-dnssec-test:$(BIND_TEST_VARIANT)" tests/bind
	@set -e; scratch=$$(mktemp -d); trap 'rm -rf "$$scratch"' EXIT; \
	GOOS=linux CGO_ENABLED=0 go test -c -tags bindbrowser -o "$$scratch/browser.test" ./internal/http; \
	docker run --rm --init --network none --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777 \
		--cap-drop ALL --security-opt no-new-privileges \
		--mount "type=bind,source=$$scratch/browser.test,target=/opt/bind-test/browser.test,readonly" \
		--env BIND_DNSSEC_TEST=1 "bind-admin-bind-dnssec-test:$(BIND_TEST_VARIANT)" \
		/opt/bind-test/browser.test -test.run '^TestDNSSECZonesBrowser$$' -test.v

# Exercise the operations routes against a disposable systemd system manager.
test-systemd:
	docker build -t bind-admin-systemd-test:trixie tests/systemd
	@set -e; scratch=$$(mktemp -d); container=; \
		trap 'if [ -n "$$container" ]; then docker rm -f "$$container" >/dev/null; fi; rm -rf "$$scratch"' EXIT; \
		GOOS=linux CGO_ENABLED=0 go test -c -tags systemdintegration -o "$$scratch/systemd.test" ./internal/http; \
		container=$$(docker run --rm --detach --hostname localhost --network none --cgroupns private \
			--cap-add SYS_ADMIN --tmpfs /run --tmpfs /tmp \
			--mount "type=bind,source=$$scratch/systemd.test,target=/opt/systemd-test/systemd.test,readonly" \
			bind-admin-systemd-test:trixie); \
		docker exec "$$container" /opt/systemd-test/smoke.sh

# Rebuild Tailwind utilities into the served stylesheet.
# Not part of make test. The committed assets/css/ui.css is what the binary embeds.
# Pin: Tailwind CSS v4.3.5 standalone CLI.
# linux-arm64 sha256 ffcd0d21dbd7c605dc12743ff0c0b47debc963c86b399674084c1c8f2c96ecad
# linux-x64 sha256 e47695cee3f0d90623a91f3939b08bdee610eb5ad99340adff9d4145b284d6cc
# https://github.com/tailwindlabs/tailwindcss/releases/tag/v4.3.5
css:
	tailwindcss -i assets/css/tailwind.css -o assets/css/ui.css --minify

# Install one or more local shadcn-templ components and refresh generated assets.
component:
ifeq ($(strip $(NAME)),)
	@echo 'Usage: make component NAME="card table pagination"' >&2; exit 1
else
	@command -v tailwindcss >/dev/null 2>&1 || { echo 'Install the standalone Tailwind CSS v4.3.5 CLI first.' >&2; exit 1; }
	go tool shadcn-templ add $(NAME)
	$(MAKE) generate
	$(MAKE) css
	$(MAKE) tidy
	$(MAKE) test
endif
