#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
state_dir="$root/bin/vault"
pid_file="$state_dir/vault.pid"
config="$state_dir/vault.hcl"

case "${1-up}" in
    down)
        if [[ -f "$pid_file" ]]; then
            read -r pid < "$pid_file"
            if kill -0 "$pid" 2>/dev/null; then
                process_command="$(ps -p "$pid" -o args=)"
                if [[ "$process_command" != *"$config"* ]]; then
                    echo "PID $pid does not belong to this project's Vault server" >&2
                    exit 1
                fi
                kill -INT "$pid"
                for _ in {1..30}; do
                    kill -0 "$pid" 2>/dev/null || break
                    sleep 1
                done
                if kill -0 "$pid" 2>/dev/null; then
                    echo "Vault did not stop" >&2
                    exit 1
                fi
            fi
            rm -f "$pid_file"
        fi
        exit 0
        ;;
    up) ;;
    *) echo "Usage: $0 [up|down]" >&2; exit 1 ;;
esac

export VAULT_ADDR="${VAULT_ADDR-http://127.0.0.1:18200}"
export VAULT_TOKEN="${VAULT_TOKEN-root}"
if [[ ! "$VAULT_ADDR" =~ ^http://127\.0\.0\.1:[0-9]+$ ]]; then
    echo "Local dev Vault requires VAULT_ADDR=http://127.0.0.1:<port>" >&2
    exit 1
fi
if vault status >/dev/null 2>&1; then
    vault token lookup >/dev/null
    echo "Vault is ready at $VAULT_ADDR"
    exit 0
fi

umask 077
mkdir -p "$state_dir"
printf 'plugin_directory = "%s"\ndisable_mlock = true\ndisable_clustering = true\n' "$root/bin" > "$config"
nohup vault server -dev -dev-no-store-token \
    -dev-root-token-id="$VAULT_TOKEN" \
    -dev-listen-address="${VAULT_ADDR#http://}" \
    -config="$config" > "$state_dir/vault.log" 2>&1 < /dev/null &
pid=$!
printf '%s\n' "$pid" > "$pid_file"

for _ in {1..60}; do
    if vault status >/dev/null 2>&1; then
        vault token lookup >/dev/null
        echo "Vault is ready at $VAULT_ADDR"
        exit 0
    fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 1
done

echo "Vault failed to start; see $state_dir/vault.log" >&2
exit 1
