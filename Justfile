set dotenv-load := true

# ------------------------------------------------------------------
# Paths / Config
# ------------------------------------------------------------------

root          := justfile_directory()
tool_path     := root / ".tool/bin"
gen_path      := root / "gen"
bin_path      := root / "bin"

export PATH := tool_path + ":" + env_var("PATH")
export AQUA_ROOT_DIR := root + "/.tool"
export AQUA_DISABLE_POLICY := "true"
export VAULT_ADDR := env_var_or_default("VAULT_ADDR", "http://127.0.0.1:18200")
export VAULT_TOKEN := env_var_or_default("VAULT_TOKEN", "root")

default:
    @just --list



shell:
    exec "${SHELL:-/bin/sh}" -i

# -----------------------------
# aqua bootstrap + installs
# -----------------------------

# install aqua itself into .tool/bin — no global install needed
aqua:
    mkdir -p "{{ tool_path }}"
    test -x "{{ tool_path }}/aqua" || curl -sSfL https://raw.githubusercontent.com/aquaproj/aqua-installer/v4.1.1/aqua-installer | bash

# Install the pinned tools. Arguments are passed to aqua install.
tools *args: aqua
    aqua install {{args}}

check: tools
    just regen
    just format-check
    just lint
    just test-ci
    just tidy
    @if [ -n "$(git status --porcelain)" ]; then \
        echo "Generation, tidy, or formatting left changes:"; \
        git status --porcelain; \
        git diff --stat; \
        exit 1; \
    fi

# Apply the Go formatters configured in .golangci.yml.
format target="./...":
    golangci-lint fmt {{ target }}

alias fmt := format

# Check formatting without rewriting files; propagate formatter errors too.
format-check target="./...":
    diff="$(golangci-lint fmt -d {{ target }})" && { printf '%s' "$diff"; test -z "$diff"; }

lint target="./...":
    golangci-lint run {{ target }}

alias lint-go := lint

lint-fix target="./...":
    golangci-lint run --fix {{ target }}

tidy:
    go mod tidy

test-ci:
    go test -short -timeout 2m ./...

test:
    go test -timeout 10m ./...

build: build-go

build-go:
  mkdir -p "{{ bin_path }}"
  go build -o "{{ bin_path }}/otpki-vault" ./cmd

# Check reachable code for known vulnerabilities.
vulncheck:
    govulncheck ./...

regen: clean gen

clean:
    rm -rf "{{gen_path}}" && \
    mkdir -p "{{gen_path}}"

gen: gen-proto gen-mocks

gen-proto:
    cd proto && \
    buf generate --template buf.gen.common.yaml && \
    buf generate --template buf.gen.public.yaml && \
    buf generate --template buf.gen.x509.yaml

# Run the compiled plugin in a disposable local Vault with the mock OT PKI API.
test-integration:
    OTPKI_VAULT_INTEGRATION=1 go test -race -count=1 -timeout 5m ./test/integration

gen-mocks:
    mockgen -destination=internal/plugin/mocks/client.go -package=mocks -mock_names=API=MockClient -source=internal/plugin/otpki/api.go

## Local development scripts ##
up:
    docker compose up -d --wait --wait-timeout 300

down:
    docker compose down --volumes --remove-orphans
    rm -f scripts/bootstrap.json

bootstrap:
    go run ./scripts/bootstrap.go

vault-up:
    bash ./scripts/vault-dev.sh up

vault-down:
    bash ./scripts/vault-dev.sh down

configure-vault:
    bash ./scripts/configure-vault.sh

mount-vault: build
    bash ./scripts/mount-vault.sh "{{ bin_path }}"

vault-test:
    bash ./scripts/test-vault.sh

