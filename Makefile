.PHONY: help setup dev run build install install-pam install-server test lint fmt vet e2e verify clean docker-build compose-up compose-down logs docs gen

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

setup: ## Run go mod tidy
	go mod tidy

dev: ## Run the server locally
	go run ./core/cmd/oiafd

run: dev ## Same as dev

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
VERSION_LDFLAGS := -X github.com/Schildkrote/oiaf/core/internal/server.Version=$(VERSION) -X github.com/Schildkrote/oiaf/core/internal/server.Commit=$(COMMIT) -X github.com/Schildkrote/oiaf/core/internal/server.BuildDate=$(BUILD_DATE)

build: ## Build oiafd, oiafctl, oiaf-pam-helper, and oiaf-okta-adapter to bin/
	@mkdir -p bin
	go build -ldflags "$(VERSION_LDFLAGS)" -o bin/oiafd ./core/cmd/oiafd
	go build -o bin/oiafctl ./cli/oiafctl
	go build -o bin/oiaf-pam-helper ./adapters/pam/oiaf-pam-helper
	go build -o bin/oiaf-okta-adapter ./adapters/okta

install: ## Install all packages
	go install ./...

install-pam: ## Install the PAM hook on this (client) host (requires provisioned /etc/oiaf/pam-env)
	@sudo bash -c 'set -eu; \
	cfg=/etc/oiaf/pam-env; \
	die() { printf "error: %s\n" "$$1" >&2; printf "Provision /etc/oiaf/pam-env as root:root, mode 0600, with real OIAF_SERVER (http:// or https://) and OIAF_ADAPTER_TOKEN; see adapters/pam/INSTALL.md. Nothing was installed.\n" >&2; exit 1; }; \
	[ -e "$$cfg" ] || die "/etc/oiaf/pam-env does not exist"; \
	[ ! -L "$$cfg" ] || die "/etc/oiaf/pam-env must not be a symlink"; \
	[ -f "$$cfg" ] || die "/etc/oiaf/pam-env must be a regular file"; \
	mode=$$(stat -c %a "$$cfg" 2>/dev/null || stat -f %Lp "$$cfg" 2>/dev/null || true); \
	[ "$$mode" = 600 ] || die "/etc/oiaf/pam-env must have mode 0600"; \
	uid=$$(stat -c %u "$$cfg" 2>/dev/null || stat -f %u "$$cfg" 2>/dev/null || true); \
	[ "$$uid" = 0 ] || die "/etc/oiaf/pam-env must be owned by root"; \
	trim() { local s="$$1"; s="$${s#"$${s%%[![:space:]]*}"}"; s="$${s%"$${s##*[![:space:]]}"}"; printf "%s" "$$s"; }; \
	cfg_value() { \
		local key="$$1" val="" line sq; \
		while IFS= read -r line || [ -n "$$line" ]; do \
			line="$$(trim "$$line")"; \
			case "$$line" in export[[:space:]]*) line="$${line#export}"; line="$$(trim "$$line")";; esac; \
			case "$$line" in \#*) continue;; esac; \
			case "$$line" in "$$key="*) val="$${line#"$$key="}";; esac; \
		done < <(tr -d "\r" < "$$cfg"); \
		val="$$(trim "$$val")"; \
		case "$$val" in \"*\") val="$${val#\"}"; val="$${val%\"}";; esac; \
		sq=$$(printf "\047"); \
		case "$$val" in "$$sq"*"$$sq") val="$${val#"$$sq"}"; val="$${val%"$$sq"}";; esac; \
		printf "%s" "$$val"; \
	}; \
	is_placeholder() { \
		local v; \
		v=$$(printf "%s" "$$1" | tr "[:upper:]" "[:lower:]"); \
		case "$$v" in \
			""|__*__|"<"*">"|"\$${"*|*fill_me*|*fill-me*|*fillme*|*changeme*|*change_me*|*change-me*) return 0;; \
			*replace*|*placeholder*|*todo*|*your_*|*your-*|*example*|*xxxx*|*"..."*) return 0;; \
		esac; \
		return 1; \
	}; \
	srv=$$(cfg_value OIAF_SERVER); \
	tok=$$(cfg_value OIAF_ADAPTER_TOKEN); \
	if is_placeholder "$$srv"; then die "OIAF_SERVER is missing or a placeholder in /etc/oiaf/pam-env"; fi; \
	if is_placeholder "$$tok"; then die "OIAF_ADAPTER_TOKEN is missing or a placeholder in /etc/oiaf/pam-env"; fi; \
	case "$$srv" in http://?*|https://?*) ;; *) die "OIAF_SERVER in /etc/oiaf/pam-env must start with http:// or https://";; esac; \
	fo=$$(cfg_value OIAF_PAM_FAIL_OPEN | tr "[:upper:]" "[:lower:]"); \
	case "$$fo" in 1|t|true|yes|on) die "OIAF_PAM_FAIL_OPEN is enabled in /etc/oiaf/pam-env; the installer only installs a fail-closed hook";; esac'
	$(MAKE) build
	sudo install -m 0755 -o root -g root bin/oiaf-pam-helper /usr/local/bin/oiaf-pam-helper
	sudo bash adapters/pam/oiaf-pam-install.sh /usr/local/bin/oiaf-pam-helper

install-server: build ## Install oiafd + oiafctl and the systemd unit (server host)
	sudo install -m 0755 -o root -g root bin/oiafd bin/oiafctl /usr/local/bin/
	sudo useradd --system --create-home --home /var/lib/oiaf --shell /usr/sbin/nologin oiaf
	sudo install -d -o oiaf -g oiaf -m 0750 /var/lib/oiaf
	sudo install -d -o root -g oiaf -m 0750 /etc/oiaf
	sudo install -m 0640 -o root -g oiaf deploy/systemd/oiafd.env /etc/oiaf/oiafd.env
	sudo install -m 0644 deploy/systemd/oiafd.service /etc/systemd/system/
	sudo systemctl daemon-reload
	sudo systemctl enable oiafd
	@echo "server installed — start with: sudo systemctl start oiafd"

test: ## Run tests
	go test ./...

lint: ## Run go vet and gofmt check
	go vet ./...
	gofmt -l .

fmt: ## Format code
	gofmt -w .

vet: ## Run go vet
	go vet ./...

e2e: ## Run end-to-end tests
	bash test/e2e/e2e.sh

verify: fmt vet test e2e ## Run fmt, vet, test, and e2e

clean: ## Remove bin/ and tmp/
	rm -rf bin/ tmp/

docker-build: ## Build Docker image
	docker build -f deploy/docker/Dockerfile -t oiaf:latest .

compose-up: ## Start docker compose
	docker compose -f deploy/docker/docker-compose.yml up -d

compose-down: ## Stop docker compose
	docker compose -f deploy/docker/docker-compose.yml down

logs: ## Tail docker compose logs
	docker compose -f deploy/docker/docker-compose.yml logs -f

docs: ## Serve docs with mkdocs (if available)
	@command -v mkdocs >/dev/null 2>&1 && mkdocs serve || echo "mkdocs not installed"

gen: ## Placeholder for code generation
	@echo "code generation placeholder"
