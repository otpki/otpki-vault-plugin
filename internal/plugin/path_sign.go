package plugin

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"time"

	"github.com/otpki/otpki-vault/internal/plugin/fields"
	"github.com/otpki/otpki-vault/internal/plugin/store"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/plugin/otpki"
)

func (b *backend) pathSign() *framework.Path {
	return &framework.Path{
		Pattern:      "sign/" + framework.GenericNameRegex("name"),
		HelpSynopsis: "Sign a PEM CSR using the selected role's profiles and key constraints.",
		Fields: map[string]*framework.FieldSchema{
			"name": {Type: framework.TypeString, Description: "Signing role name."},
			"csr":  {Type: framework.TypeString, Required: true, Description: "PEM-encoded PKCS#10 certificate signing request."},
			"ttl":  {Type: framework.TypeString, Description: "Optional validity duration, for example 24h; defaults to the OT PKI profile."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.signCertificate},
		},
	}
}

func (b *backend) signCertificate(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	csrPEM, err := fields.Get[string](data, "csr")
	if err != nil {
		return logical.ErrorResponse("%s", err), nil
	}
	cfg, err := store.LoadConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse("configure OT PKI at config before signing a certificate"), nil
	}
	name, _ := data.Get("name").(string)
	role, err := store.LoadRole(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if role == nil {
		return logical.ErrorResponse("unknown role %q", name), nil
	}
	block, rest := pem.Decode([]byte(csrPEM))
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") || strings.TrimSpace(string(rest)) != "" {
		return logical.ErrorResponse("csr must contain one PEM-encoded certificate request"), nil
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return logical.ErrorResponse("invalid CSR: %s", err), nil
	}
	if err := csr.CheckSignature(); err != nil {
		return logical.ErrorResponse("invalid CSR signature: %s", err), nil
	}
	if err := role.CheckPublicKey(csr.PublicKey); err != nil {
		return logical.ErrorResponse("%s", err), nil
	}
	var ttl time.Duration
	if value, _ := data.Get("ttl").(string); value != "" {
		ttl, err = time.ParseDuration(value)
		if err != nil {
			return logical.ErrorResponse("invalid ttl: %s", err), nil
		}
		if ttl <= 0 {
			return logical.ErrorResponse("ttl must be a positive duration, for example 24h"), nil
		}
	}
	client, err := b.clients.Get(ctx, *cfg)
	if err != nil {
		return nil, err
	}
	issued, err := client.Sign(ctx, otpki.IssueRequest{
		KeyConfig: role.KeyConfig, CertificateAuthorityID: cfg.CertificateAuthorityID,
		EndEntityProfileID: role.EndEntityProfileID, CertificateProfileID: role.CertificateProfileID,
		CommonName: csr.Subject.CommonName, DNSNames: csr.DNSNames, TTL: ttl,
	}, csr)
	if err != nil {
		return nil, err
	}
	return &logical.Response{Data: map[string]any{
		"certificate": issued.Certificate, "ca_chain": issued.CAChain,
		"serial_number": issued.SerialNumber, "expiration": issued.Expiration,
	}}, nil
}
