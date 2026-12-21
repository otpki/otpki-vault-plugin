set dotenv-load := true

# ------------------------------------------------------------------
# Paths / Config
# ------------------------------------------------------------------

root          := justfile_directory()
tool_path     := root / ".tool/bin"
gen_path                    := root / "gen"

export PATH := tool_path + ":" + env_var("PATH")
export AQUA_ROOT_DIR := root + "/.tool"
export AQUA_DISABLE_POLICY := "true"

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

lint target="./...": gen-proto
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
  mkdir -p bin
  go build -o bin/otpki-vault ./cmd 

# Check reachable code for known vulnerabilities.
vulncheck:
    govulncheck ./...

regen: clean gen

clean:
    rm -rf gen && \
    mkdir -p gen

gen: gen-proto

gen-proto:
    cd proto && \
    buf generate --template buf.gen.common.yaml && \
    buf generate --template buf.gen.public.yaml && \
    buf generate --template buf.gen.x509.yaml

# Read a real CA through the Vault backend using .env credentials.
live-test ca_id:
    OTPKI_LIVE_TEST=1 OTPKI_CA_ID="{{ ca_id }}" go test ./internal/plugin -run '^TestLiveCAChain$' -v -count=1

# Issue a certificate for each key type using existing OT PKI profiles and .env credentials.
live-issue ca_id end_entity_profile_id certificate_profile_id:
    OTPKI_LIVE_ISSUE=1 OTPKI_CA_ID="{{ ca_id }}" OTPKI_END_ENTITY_PROFILE_ID="{{ end_entity_profile_id }}" OTPKI_CERTIFICATE_PROFILE_ID="{{ certificate_profile_id }}" go test ./internal/plugin -run '^TestLiveIssue$' -v -count=1

# Sign one CSR using existing OT PKI profiles and .env credentials.
live-sign ca_id end_entity_profile_id certificate_profile_id:
    OTPKI_LIVE_SIGN=1 OTPKI_CA_ID="{{ ca_id }}" OTPKI_END_ENTITY_PROFILE_ID="{{ end_entity_profile_id }}" OTPKI_CERTIFICATE_PROFILE_ID="{{ certificate_profile_id }}" go test ./internal/plugin -run '^TestLiveSign$' -v -count=1

# Run the compiled plugin in a disposable local Vault with the mock OT PKI API.
test-integration:
    OTPKI_VAULT_INTEGRATION=1 go test -race -count=1 -timeout 5m ./test/integration
