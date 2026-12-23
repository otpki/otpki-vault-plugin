# OTPKI Vault secrets plugin

The official OTPKI Hashicorp Vault Secrets Plugin!

Now featuring support for:

- otpki/config
- otpki/roles
- otpki/cert/ca_chain
- otpki/issue
- otpki/sign
- otpki/revoke

## Install

- go 1.27.5
- [just](https://github.com/casey/just)
- docker

_Vault will be installed via `just tools`_

### Setup

One time setup steps:

- `git submodule update --init --recursive`
- `just tools`

### Generate

Generate go source from protos:

- `just regen`

## Test

`just test`

Or run all checks with:
`just check`

## Build

`just build`

For usage with an existing vault, follow the instructions for mounting a new plugin binary.

## Local Development

A series of scripts are provided to provision a local docker compose setup for otpki and its dependencies, complete with seeded data, and vault scripts to run and test the plugin with locally.

```sh
just down # clear any docker compose resource running including volumes
just up # docker compose up
just bootstrap # seeds otpki data
just vault-up # starts vault
just mount-vault # builds plugin go binary, checksum, mounts, and reloads vault plugin state
just configure-vault # configures vault using the bootstrap data from otpki
just vault-test # Runs a series of vault commands to test issue/sign/revoke/cacert paths (repeatable)
# cleanup
just vault-down
just down
```

While otpki services are up it can be reached via traefik with `https://pki.localhost/`

_Note: the env, compose, scripts, and dev/keycloak realm are all to facilitate local development in this repo and should not be used in production._
