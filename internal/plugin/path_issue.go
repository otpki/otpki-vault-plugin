package plugin

import (
	"context"

	"github.com/otpki/otpki-vault/internal/plugin/issuance"
	"github.com/otpki/otpki-vault/internal/plugin/store"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

func (b *backend) pathIssue() *framework.Path {
	return &framework.Path{
		Pattern:         "issue/" + framework.GenericNameRegex("name"),
		HelpSynopsis:    "Issue a certificate using the selected role's profiles and key settings.",
		HelpDescription: "OTPKI profiles are authoritative and may accept, change, or reject supplied certificate values, including not_after, ttl, subject, and SAN values. The response reflects the issued certificate's actual values. Use profiles that issue certificates immediately; avoid profiles that defer issuance, such as approval workflows. Deferred issuance is unsupported, and generated private keys are not retained for pending requests.",
		Fields: map[string]*framework.FieldSchema{
			"name":                    {Type: framework.TypeString, Description: "Issuance role name."},
			"common_name":             {Type: framework.TypeString, Description: "Optional certificate subject common name; profile requirements still apply."},
			"alt_names":               {Type: framework.TypeCommaStringSlice, Description: "DNS and email subject alternative names."},
			"ip_sans":                 {Type: framework.TypeCommaStringSlice, Description: "IPv4 and IPv6 subject alternative names."},
			"uri_sans":                {Type: framework.TypeCommaStringSlice, Description: "Absolute URI subject alternative names."},
			"other_sans":              {Type: framework.TypeCommaStringSlice, Description: "Custom SANs in <oid>;UTF8:<value> format."},
			"exclude_cn_from_sans":    {Type: framework.TypeBool, Description: "Exclude the common name from automatically requested DNS or email SANs."},
			"organization":            {Type: framework.TypeCommaStringSlice, Description: "Subject organization values."},
			"ou":                      {Type: framework.TypeCommaStringSlice, Description: "Subject organizational unit values."},
			"country":                 {Type: framework.TypeCommaStringSlice, Description: "Subject country values."},
			"locality":                {Type: framework.TypeCommaStringSlice, Description: "Subject locality values."},
			"province":                {Type: framework.TypeCommaStringSlice, Description: "Subject province values."},
			"street_address":          {Type: framework.TypeCommaStringSlice, Description: "Subject street address values."},
			"postal_code":             {Type: framework.TypeCommaStringSlice, Description: "Subject postal code values."},
			"serial_number":           {Type: framework.TypeString, Description: "Subject DN serial number, distinct from the certificate serial number."},
			"ttl":                     {Type: framework.TypeString, Description: "Optional positive validity duration; mutually exclusive with not_after."},
			"not_after":               {Type: framework.TypeString, Description: "Requested absolute expiry in RFC3339 format; mutually exclusive with ttl. OTPKI profile settings take precedence."},
			"format":                  {Type: framework.TypeString, Default: "pem", Description: "Response format: pem, der (base64), or pem_bundle."},
			"private_key_format":      {Type: framework.TypeString, Default: "pkcs8", Description: "Private key encoding: pkcs8 or der (algorithm-specific where supported)."},
			"remove_roots_from_chain": {Type: framework.TypeBool, Description: "Remove self-signed root certificates from ca_chain."},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{Callback: b.issueCertificate},
		},
	}
}

func (b *backend) issueCertificate(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	issue, options, err := issuance.ParseFields(data)
	if err != nil {
		return logical.ErrorResponse("%s", err), nil
	}
	options.IncludePrivateKey = true
	cfg, err := store.LoadConfig(ctx, req.Storage)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return logical.ErrorResponse("configure OTPKI at config before issuing a certificate"), nil
	}
	name, _ := data.Get("name").(string)
	role, err := store.LoadRole(ctx, req.Storage, name)
	if err != nil {
		return nil, err
	}
	if role == nil {
		return logical.ErrorResponse("unknown role %q", name), nil
	}
	if role.KeyType == "any" {
		return logical.ErrorResponse("key_type=any supports signing CSRs only; use sign/%s or configure a concrete key_type", name), nil
	}
	client, err := b.clients.Get(ctx, *cfg)
	if err != nil {
		return nil, err
	}
	issue.KeyConfig = role.KeyConfig
	issue.CertificateAuthorityID = cfg.CertificateAuthorityID
	issue.EndEntityProfileID = role.EndEntityProfileID
	issue.CertificateProfileID = role.CertificateProfileID
	issued, err := client.Issue(ctx, issue)
	if err != nil {
		return issuanceError(err)
	}
	result, err := issuance.FormatResponse(issued, options)
	if err != nil {
		return nil, err
	}
	return &logical.Response{Data: result}, nil
}
