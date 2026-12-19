package plugin

import (
	"context"
	"fmt"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/otpki"
)

func (b *backend) pathConfig() *framework.Path {
	return &framework.Path{
		Pattern:      "config$",
		HelpSynopsis: "Configure the OT PKI connection and CA to read.",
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
		},
	}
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

func loadConfig(ctx context.Context, storage logical.Storage) (*otpki.Config, error) {
	entry, err := storage.Get(ctx, "config")
	if err != nil || entry == nil {
		return nil, err
	}
	var cfg otpki.Config
	if err := entry.DecodeJSON(&cfg); err != nil {
		return nil, fmt.Errorf("decode OT PKI configuration: %w", err)
	}
	return &cfg, nil
}

func (b *backend) readConfig(ctx context.Context, req *logical.Request, _ *framework.FieldData) (*logical.Response, error) {
	cfg, err := loadConfig(ctx, req.Storage)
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
