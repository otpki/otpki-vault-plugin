#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ids_file="$script_dir/bootstrap.json"
if [[ ! -f "$ids_file" ]]; then
    echo "Missing $ids_file; run just bootstrap first" >&2
    exit 1
fi

if [[ -f .env ]]; then
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
        if [[ ! "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([a-zA-Z_][a-zA-Z0-9_]*)[[:space:]]*=(.*)$ ]]; then
            echo "Invalid .env entry" >&2
            exit 1
        fi
        key="${BASH_REMATCH[2]}"
        value="${BASH_REMATCH[3]}"
        [[ ${!key+x} ]] && continue
        value="${value#"${value%%[![:space:]]*}"}"
        value="${value%"${value##*[![:space:]]}"}"
        value="${value#\"}"
        value="${value%\"}"
        value="${value#\'}"
        value="${value%\'}"
        export "$key=$value"
    done < .env
fi

export VAULT_ADDR="${VAULT_ADDR-http://127.0.0.1:18200}"
export VAULT_TOKEN="${VAULT_TOKEN-root}"
export OTPKI_ENDPOINT="${OTPKI_ENDPOINT-https://pki.localhost:8443}"
export OTPKI_TOKEN_URL="${OTPKI_TOKEN_URL-https://pki.localhost:8443/kc/realms/otpki/protocol/openid-connect/token}"
export OTPKI_CLIENT_ID="${OTPKI_CLIENT_ID-otpki-service}"
export OTPKI_CLIENT_SECRET="${OTPKI_CLIENT_SECRET-dev-service-secret-change-me}"

case "${OTPKI_TLS_SKIP_VERIFY-true}" in
    1|t|T|true|TRUE|True) skip_verify=true ;;
    0|f|F|false|FALSE|False) skip_verify=false ;;
    *) echo "OTPKI_TLS_SKIP_VERIFY must be a boolean" >&2; exit 1 ;;
esac

resource_id() {
    jq -er --arg key "$1" '
        .[$key] | strings |
        select(test("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"; "i"))
    ' "$ids_file" || {
        echo "Bootstrap JSON must contain a valid UUID for $1" >&2
        return 1
    }
}

ca_id="$(resource_id certificate_authority_id)"
certificate_profile_id="$(resource_id certificate_profile_id)"
end_entity_profile_id="$(resource_id end_entity_profile_id)"

jq -n --arg ca "$ca_id" --argjson skip_verify "$skip_verify" '{
    endpoint: env.OTPKI_ENDPOINT,
    token_url: env.OTPKI_TOKEN_URL,
    client_id: env.OTPKI_CLIENT_ID,
    client_secret: env.OTPKI_CLIENT_SECRET,
    certificate_authority_id: $ca,
    tls_skip_verify: $skip_verify
}' | vault write otpki/config -

jq -n --arg ee "$end_entity_profile_id" --arg cp "$certificate_profile_id" '{
    end_entity_profile_id: $ee,
    certificate_profile_id: $cp,
    key_type: "ec",
    key_bits: 256
}' | vault write otpki/roles/service-ec -

echo "Configured otpki/config and otpki/roles/service-ec"
