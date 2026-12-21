package otpki

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"

	cav1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate_authority/v1"
)

// FetchCAChain returns PEM certificates in OT PKI's order: selected CA first,
// followed by its issuers, with the root last. No CA material is stored locally.
func (c *Client) FetchCAChain(ctx context.Context, caID string) ([]string, error) {
	resp, err := c.certificateAuthorities.GetCertificateAuthority(ctx, &cav1.GetCertificateAuthorityRequest{Id: caID})
	if err != nil {
		return nil, fmt.Errorf("fetch OT PKI CA: %w", err)
	}
	artifacts := resp.GetCertificateAuthority().GetCertificateChain()
	if len(artifacts) == 0 {
		return nil, fmt.Errorf("OT PKI CA has no certificate chain")
	}
	chain := make([]string, 0, len(artifacts))
	for _, artifact := range artifacts {
		if artifact.GetFormat() != "x509-der" {
			return nil, fmt.Errorf("unsupported CA certificate format %q; expected x509-der", artifact.GetFormat())
		}
		if _, err := x509.ParseCertificate(artifact.GetData()); err != nil {
			return nil, fmt.Errorf("parse OT PKI CA certificate: %w", err)
		}
		chain = append(chain, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: artifact.GetData()})))
	}
	return chain, nil
}
