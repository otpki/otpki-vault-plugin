# OT PKI Vault secrets engine

A minimal Vault plugin that issues X.509 certificates and reads one CA chain per
mount from OT PKI using generated Go ConnectRPC clients.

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

Use `vault delete otpki/config` to remove the connection settings and reset the
cached client. Roles remain configured; operations require new connection settings.
Requests already in progress may finish using the previous client.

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

## Issue a certificate

Create a role selecting existing OT PKI profiles and generated key settings:

```sh
vault write otpki/roles/service-ec \
  end_entity_profile_id="<end-entity-profile-UUID>" \
  certificate_profile_id="<certificate-profile-UUID>" \
  key_type=ec \
  key_bits=256

vault write otpki/issue/service-ec \
  common_name=service.example.com \
  alt_names=service.example.com,www.example.com \
  ttl=24h
```

Key settings belong to the selected role:

| `key_type` | Supported `key_bits`   | Default |
| ---------- | ---------------------- | ------- |
| `rsa`      | 2048, 3072, 4096, 8192 | 2048    |
| `ec`       | 256, 384, 521          | 256     |
| `ed25519`  | Ignored                | —       |
| `ml-dsa`   | Ignored                | —       |
| `any`      | Ignored; signing only  | —       |

For `ml-dsa`, `parameter_set` selects `ml-dsa-44` (default), `ml-dsa-65`, or
`ml-dsa-87`; signing requires the CSR to use that parameter set. A role with
`key_type=any` accepts RSA (at least 2048 bits), EC (at least 224 bits), Ed25519,
or ML-DSA CSRs, subject to OT PKI profile constraints. It cannot generate keys
through `issue/<role>`.

Omitting `key_type` defaults to `rsa`. Roles are stored per mount. Read a role
with `vault read otpki/roles/service-ec` or delete it with
`vault delete otpki/roles/service-ec`. Writing a role replaces its settings.
List configured role names with `vault list otpki/roles` (requires `list` permission
on `otpki/roles`).

Issuance accepts the following optional fields. OT PKI profiles still enforce
allowed identities, required attributes, key types, and validity overrides.

| Field | Meaning |
| --- | --- |
| `common_name` | Subject CN; may be omitted for SAN-only certificates when profiles permit. |
| `alt_names` | DNS names and email addresses. |
| `ip_sans` | IPv4 and IPv6 addresses. |
| `uri_sans` | Absolute URI identities, such as `spiffe://example.com/service`. |
| `other_sans` | Custom UTF8 SANs in `<oid>;UTF8:<value>` format; `UTF-8` is also accepted. |
| `exclude_cn_from_sans` | Defaults to `false`: CN is automatically requested as a DNS/email SAN. Set to `true` to omit that automatic SAN. |
| `organization`, `ou`, `country`, `locality`, `province`, `street_address`, `postal_code` | Subject DN values. |
| `serial_number` | Subject DN serial number, distinct from the CA-assigned certificate serial number. |
| `ttl` | Positive duration, such as `24h`. |
| `not_after` | Future RFC3339 expiry, such as `2027-01-01T00:00:00Z`; mutually exclusive with `ttl`. |
| `format` | `pem` (default), `der` (base64), or `pem_bundle`. |
| `private_key_format` | `pkcs8` (default) or `der` for algorithm-specific encoding where supported. |
| `remove_roots_from_chain` | Remove self-signed roots from the returned `ca_chain`; defaults to `false`. |

List fields accept comma-separated strings or JSON arrays. Email SANs are
separated from DNS names, IP/URI inputs are validated, and duplicate DNS/email
names are removed. An explicitly supplied SAN is retained even if it matches a
CN excluded by `exclude_cn_from_sans`.

Both the CSR and inline end entity include the requested subject and SAN values.
Omit both validity fields to use profile defaults. Requested validity overrides
require permission in the OT PKI profiles and may be constrained by those
profiles. Use profiles that permit immediate issuance. The OAuth client needs
enrollment permission and access to the selected profiles and CA.

With `format=der`, certificates, the CA chain, and the private key are base64 DER;
`private_key_format` selects the key's inner encoding. Algorithm-specific key
encoding uses PKCS#1 for RSA and SEC1 for EC; Ed25519 and ML-DSA use PKCS#8.
With `format=pem_bundle`, the `certificate` field contains the private key, leaf,
and intermediate certificates, excluding self-signed roots. The separate
`private_key` field remains available. `issuing_ca` identifies the immediate
issuer even when root removal leaves `ca_chain` empty.

Issuance now uses `issue/<role>`; profile IDs and key settings are configured on
the role rather than supplied in each issuance request. Vault ACLs can restrict
callers to particular `issue/<role>` paths and limit writes to `roles/*`.

## TODO:

additional role parameters need to be supported including additional key types, DN, SAN, and other fields.
See https://developer.hashicorp.com/vault/api-docs/secret/pki#create-update-role for more

The response contains `certificate`, `private_key` (PKCS#8 PEM by default),
`private_key_type`, `issuing_ca`, `ca_chain` (issuer first), `serial_number` (hex),
and `expiration` (Unix seconds).
The plugin generates the private key locally and sends a PKCS#10 CSR through the
ConnectRPC `Enroll` method with an inline end entity and a unique login ID. OT PKI
may persist the end entity and certificate according to its configuration. The
plugin returns the key once and does not store it. Certificates have no Vault
lease or automatic revocation. Deferred enrollments return an error with the
request ID; approval polling is not implemented.

## Sign a CSR

Use an existing role and submit a PEM-encoded PKCS#10 CSR. With the example mount
named `otpki`, the route is `otpki/sign/<role>` (or `pki/sign/<role>` when mounted
at `pki`):

```sh
vault write otpki/sign/service-ec csr=@request.csr ttl=24h
```

The caller generates and retains the private key. The plugin checks the CSR's
signature, key type, and minimum key size against the role, then forwards the
original CSR to OT PKI using the same enrollment RPC as issuance. `ttl` is
optional and defaults to the OT PKI profile's validity. A requested TTL requires
`allow_validity_override` on the OT PKI certificate profile and validity overrides
on its end entity profile; otherwise OT PKI uses the profile lifetime.

The plugin maps the CSR's standard subject DN attributes, subject email and
domain components, custom string-valued subject OIDs, and DNS, email, IP, and URI
SANs into the OT PKI end entity. Repeated subject values are retained. Other SAN
forms and non-string subject values remain in the original CSR but are not
mapped into the end entity. OT PKI profiles control allowed attributes, defaults,
and CSR subject/extension overrides; the original CSR's RDN grouping is preserved
only in the forwarded CSR. OT PKI applies its own profile constraints.

The response contains `certificate`, `ca_chain`, `serial_number`, and `expiration`.
It contains no private key. Grant Vault update permission on `otpki/sign/<role>`
to authorize signing with that role. Deferred enrollment and revocation behave
as described for issuance above.

## Revoke a certificate

Submit the hexadecimal serial returned by `issue` or `sign`:

```sh
vault write otpki/revoke serial_number="<hex-serial>"
# When mounted at pki, use pki/revoke instead.
```

The plugin looks up the certificate in OT PKI, checks that its issuance metadata
identifies the mount's configured CA, and submits revocation with reason code
`0` (unspecified). Colon or hyphen separated hex serials are also accepted.
The OAuth client needs certificate lookup and revocation permissions.

Accepted submissions return HTTP 200 with `data.state` set to `pending`,
`data.work_item_ids` containing the OT PKI work-item IDs, and the warning
"Revocation is pending approval on OTPKI". Clients can ignore the work-item IDs.
The plugin returns immediately without polling or retrying pending requests.
No revocation timestamps are returned until completion is known; submission does
not confirm completed revocation or CRL publication. Failures use Vault error
responses. Vault lease based revocation is not implemented. Grant Vault
`update` permission on `<mount>/revoke` only to callers authorized to revoke
certificates from that mount's CA.

## Verify

```sh
just test-ci
just lint
just format-check
```

Run the compiled plugin in a disposable Vault server against the mock OT PKI API
(requires `vault` on PATH):

```sh
just test-integration
```

See [integration test documentation](test/integration/README.md) for coverage and setup.

To check a local OT PKI instance, populate `.env` from [.env.example](.env.example),
then run:

```sh
just live-test <CA-UUID>
```

This opt-in test reads the CA through the Vault backend without starting a Vault
server. It does not issue certificates or change CA configuration. A mounted
plugin uses its stored configuration rather than `.env`.

To issue one real test certificate for each key type using existing profiles:

```sh
just live-issue <CA-UUID> <END-ENTITY-PROFILE-UUID> <CERTIFICATE-PROFILE-UUID>
```

This opt-in check verifies the requested subject and DNS SAN, the private key,
and the issuer signature. Local hostnames in `.env` must resolve on your machine.

To sign one real CSR with an EC P-256 key and verify its subject, SANs, public
key, metadata, and issuer signature:

```sh
just live-sign <CA-UUID> <END-ENTITY-PROFILE-UUID> <CERTIFICATE-PROFILE-UUID>
```
