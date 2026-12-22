#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
plugin_dir="${1-${VAULT_PLUGIN_DIR-$root/bin}}"

mount_type="$(vault secrets list -format=json | jq -r '."otpki/".type // empty')"
case "$mount_type" in
    ""|otpki) ;;
    *) echo "otpki/ is already mounted with type $mount_type" >&2; exit 1 ;;
esac
mkdir -p "$plugin_dir"
binary="$root/bin/otpki-vault"
target="$plugin_dir/otpki-vault"
if [ ! "$binary" -ef "$target" ]; then
    install -m 755 "$binary" "$target.new"
    mv -f "$target.new" "$target"
fi
checksum="$(shasum -a 256 "$target" | cut -d ' ' -f 1)"
vault plugin register -sha256="$checksum" -command=otpki-vault secret otpki
if [ "$mount_type" = otpki ]; then
    vault plugin reload -type=secret -plugin=otpki
else
    vault secrets enable -path=otpki otpki
fi
