package plugin

import (
	"context"
	"net/http"
	"strings"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/otpki"
)

func (b *backend) pathCAChain() *framework.Path {
	return &framework.Path{
		Pattern:      "(cert/)?ca_chain$",
		HelpSynopsis: "Read the configured CA certificate chain (CA first, root last).",
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{Callback: b.readCAChain},
		},
	}
}

func (b *backend) readCAChain(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	cfg, err := loadConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse("configure OT PKI at config before reading the CA chain"), nil
	}
	client, err := b.getClient(ctx, *cfg)
	if err != nil {
		return nil, err
	}
	chain, err := otpki.FetchCAChain(ctx, client, cfg.CertificateAuthorityID)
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
