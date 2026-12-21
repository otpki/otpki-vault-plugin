package plugin

import (
	"context"

	"github.com/otpki/otpki-vault/internal/plugin/store"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/plugin/otpki"
)

func (b *backend) pathConfig() *framework.Path {
	return &framework.Path{
		Pattern:      "config$",
		HelpSynopsis: "Configure the OT PKI connection and issuing CA.",
		Fields: map[string]*framework.FieldSchema{
			"endpoint":                 {Type: framework.TypeString, Description: "OT PKI HTTPS base URL."},
			"token_url":                {Type: framework.TypeString, Description: "OAuth2 client credentials token URL."},
			"client_id":                {Type: framework.TypeString, Description: "OAuth2 client ID."},
			"client_secret":            {Type: framework.TypeString, Description: "OAuth2 client secret."},
			"certificate_authority_id": {Type: framework.TypeString, Description: "UUID of the OT PKI CA."},
			"tls_skip_verify":          {Type: framework.TypeBool, Description: "Disable TLS certificate verification for local development only."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.writeConfig},
			logical.ReadOperation:   &framework.PathOperation{Callback: b.readConfig},
			logical.DeleteOperation: &framework.PathOperation{Callback: b.deleteConfig},
		},
	}
}

func (b *backend) deleteConfig(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	if err := req.Storage.Delete(ctx, "config"); err != nil {
		return nil, err
	}
	b.clients.Close()
	return nil, nil
}

func (b *backend) writeConfig(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	endpoint, _ := data.Get("endpoint").(string)
	tokenURL, _ := data.Get("token_url").(string)
	clientID, _ := data.Get("client_id").(string)
	clientSecret, _ := data.Get("client_secret").(string)
	caID, _ := data.Get("certificate_authority_id").(string)
	skipVerify, _ := data.Get("tls_skip_verify").(bool)
	cfg := otpki.Config{
		Endpoint: endpoint, TokenURL: tokenURL,
		ClientID: clientID, ClientSecret: clientSecret,
		CertificateAuthorityID: caID, TLSSkipVerify: skipVerify,
	}
	if err := cfg.Validate(); err != nil {
		return logical.ErrorResponse("%s", err), nil
	}
	entry, err := logical.StorageEntryJSON("config", cfg)
	if err != nil {
		return nil, err
	}
	return nil, req.Storage.Put(ctx, entry)
}

func (b *backend) readConfig(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	cfg, err := store.LoadConfig(ctx, req.Storage)
	if err != nil || cfg == nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]any{
		"endpoint":                 cfg.Endpoint,
		"token_url":                cfg.TokenURL,
		"client_id":                cfg.ClientID,
		"certificate_authority_id": cfg.CertificateAuthorityID,
		"tls_skip_verify":          cfg.TLSSkipVerify,
	}}, nil
}
