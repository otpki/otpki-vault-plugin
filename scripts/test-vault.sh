set -euo pipefail

vault read otpki/config
vault read otpki/roles/service-ec
vault read otpki/cert/ca_chain
vault write otpki/issue/service-ec common_name=service.local
# issue then revoke
issued="$(vault write -format=json otpki/issue/service-ec common_name=service.local)"
printf '%s\n' "$issued"
serial_number="$(printf '%s\n' "$issued" | jq -er '.data.serial_number | select(type == "string" and length > 0)')"
vault write otpki/revoke serial_number="$serial_number"
