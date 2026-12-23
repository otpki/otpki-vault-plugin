package plugin

import (
	"context"
	"net/http"
	"strings"

	"github.com/otpki/otpki-vault/internal/plugin/store"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

func (b *backend) pathCAChain() *framework.Path {
	return &framework.Path{
		Pattern:         "(cert/)?ca_chain$",
		HelpSynopsis:    "Read the configured CA certificate chain (CA first, root last).",
		HelpDescription: "Both ca_chain and cert/ca_chain require a Vault token, unlike the unauthenticated endpoints in Vault's built-in PKI secrets engine.",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.readCAChain},
		},
	}
}

func (b *backend) readCAChain(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	cfg, err := store.LoadConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse("configure OTPKI at config before reading the CA chain"), nil
	}
	client, err := b.clients.Get(ctx, *cfg)
	if err != nil {
		return nil, err
	}
	chain, err := client.FetchCAChain(ctx, cfg.CertificateAuthorityID)
	if err != nil {
		return nil, err
	}
	bundle := strings.Join(chain, "")
	if req.Path == "ca_chain" {
		return &logical.Response{Data: map[string]any{
			logical.HTTPStatusCode:  http.StatusOK,
			logical.HTTPContentType: "application/pem-certificate-chain",
			logical.HTTPRawBody:     []byte(bundle),
		}}, nil
	}
	return &logical.Response{Data: map[string]any{"certificate": bundle}}, nil
}
