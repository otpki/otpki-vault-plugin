# OT PKI Vault secrets engine

A minimal Vault plugin that reads one X.509 CA chain per mount from OT PKI using
the generated Go ConnectRPC client. Certificate issuance is not implemented.

## Build

Requires Go 1.27.5 or later and [just](https://github.com/casey/just).

```sh
git submodule update --init --recursive
just tools
just build
```

The binary is `bin/otpki-vault`. Generated code is ignored; run `just gen-proto`
before direct Go commands on a fresh checkout.

## Configure Vault

Copy the binary into the Vault server's `plugin_directory`, using the server's
OS and architecture. Register the unchanged binary and mount it:

```sh
vault write sys/plugins/catalog/secret/otpki \
  sha256="$(shasum -a 256 bin/otpki-vault | cut -d ' ' -f 1)" \
  command=otpki-vault
vault secrets enable -path=otpki otpki
```

Create `connection.json` with mode `0600`:

```json
{
  "endpoint": "https://otpki.example.com",
  "token_url": "https://keycloak.example.com/realms/otpki/protocol/openid-connect/token",
  "client_id": "vault",
  "client_secret": "<service client secret>",
  "certificate_authority_id": "<CA UUID>"
}
```

```sh
vault write otpki/config @connection.json
vault read otpki/config
```

The OAuth client needs OT PKI CA read permission (`RESOURCE_CERTIFICATE_AUTHORITY`
/ `ACTION_READ`) for the selected CA. Config writes replace all settings; reads
omit the client secret. Each mount reuses its client and refreshes OAuth tokens
as needed, rebuilding the client when configuration changes.

Both URLs require HTTPS with system trust. For local development only, add
`"tls_skip_verify": true` to disable verification for both connections.

## Read the chain

```sh
# JSON: data.certificate contains the PEM bundle.
vault read -format=json otpki/cert/ca_chain

# Save the PEM bundle.
vault read -field=certificate otpki/cert/ca_chain > ca-chain.pem

# Raw PEM via the Vault HTTP API.
curl --fail --silent --show-error \
  -H "X-Vault-Token: $VAULT_TOKEN" "$VAULT_ADDR/v1/otpki/ca_chain"
```

Both paths require Vault authentication and read permission. Each read fetches
the current chain from OT PKI, preserving CA-to-root order. Only `x509-der`
artifacts are accepted; certificates are parsed and PEM encoded without trust
path verification. The plugin does not persist certificates or OAuth tokens.

## Verify

```sh
just test-ci
just lint
just format-check
```

To check a local OT PKI instance, populate `.env` from [.env.example](.env.example),
then run:

```sh
just live-test <CA-UUID>
```

This opt-in test reads the CA through the Vault backend without starting a Vault
server. It does not issue certificates or change CA configuration. A mounted
plugin uses its stored configuration rather than `.env`.
