package plugin

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"strings"

	"github.com/otpki/otpki-vault/internal/plugin/fields"
	"github.com/otpki/otpki-vault/internal/plugin/issuance"
	"github.com/otpki/otpki-vault/internal/plugin/store"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

func (b *backend) pathSign() *framework.Path {
	return &framework.Path{
		Pattern:         "sign/" + framework.GenericNameRegex("name"),
		HelpSynopsis:    "Sign a PEM CSR using the selected role's profiles and key constraints.",
		HelpDescription: "OTPKI profiles are authoritative and may accept, change, or reject supplied certificate values, including not_after, ttl, and CSR subject and SAN values. The response reflects the issued certificate's actual values. Use profiles that issue certificates immediately; avoid profiles that defer issuance, such as approval workflows. Deferred issuance is unsupported.",
		Fields: map[string]*framework.FieldSchema{
			"name":                    {Type: framework.TypeString, Description: "Signing role name."},
			"csr":                     {Type: framework.TypeString, Required: true, Description: "PEM-encoded PKCS#10 certificate signing request. Custom otherName SANs must be UTF8 strings; Microsoft UPNs and other custom OIDs are forwarded for OTPKI profile validation."},
			"ttl":                     {Type: framework.TypeString, Description: "Optional positive validity duration; mutually exclusive with not_after and subject to OTPKI profile settings."},
			"not_after":               {Type: framework.TypeString, Description: "Requested absolute expiry in RFC3339 format; mutually exclusive with ttl. OTPKI profile settings take precedence."},
			"format":                  {Type: framework.TypeString, Default: "pem", Description: "Response format: pem, der (base64), or pem_bundle."},
			"remove_roots_from_chain": {Type: framework.TypeBool, Description: "Remove self-signed root certificates from ca_chain."},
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
	enrollment, options, err := issuance.ParseCommonFields(data)
	if err != nil {
		return logical.ErrorResponse("%s", err), nil
	}
	options.IncludePrivateKey = false
	cfg, err := store.LoadConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse("configure OTPKI at config before signing a certificate"), nil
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
	client, err := b.clients.Get(ctx, *cfg)
	if err != nil {
		return nil, err
	}
	enrollment.CertificateAuthorityID = cfg.CertificateAuthorityID
	enrollment.EndEntityProfileID = role.EndEntityProfileID
	enrollment.CertificateProfileID = role.CertificateProfileID
	issued, err := client.Sign(ctx, enrollment, csr)
	if err != nil {
		return issuanceError(err)
	}
	result, err := issuance.FormatResponse(issued, options)
	if err != nil {
		return nil, err
	}
	return &logical.Response{Data: result}, nil
}
