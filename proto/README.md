# Buf generation

Run `just gen-proto` from the repository root, or the following commands from this directory:

```sh
buf generate --template buf.gen.common.yaml
buf generate --template buf.gen.public.yaml
buf generate --template buf.gen.x509.yaml
```

Install pinned tools with `just tools`. Common generation owns common and local OpenAPI descriptors; public generation owns public service messages and Connect Go v2 clients; X.509 generation owns provider messages without regenerating imports. Every local package uses `github.com/otpki/otpki-vault/gen`. Pagination, Google API annotations, and validation descriptors use external Go modules pinned by `go.mod`.

`gen/` is ignored: generate it on every clean checkout before direct Go commands. Do not change supplied upstream schemas to fix Go import paths; use managed Buf overrides instead.
