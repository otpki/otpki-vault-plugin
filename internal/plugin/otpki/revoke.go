package otpki

import (
	"context"
	"fmt"

	certv1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate/v1"
)

// Revoke submits revocation for a certificate belonging to the selected CA.
// Work item IDs identify asynchronous OT PKI jobs, not completed revocations.
func (c *Client) Revoke(ctx context.Context, caID string, serial []byte) ([]string, error) {
	found, err := c.certificates.GetCertificateBySerialNumber(ctx, &certv1.GetCertificateBySerialNumberRequest{SerialNumber: serial})
	if err != nil {
		return nil, fmt.Errorf("find OT PKI certificate: %w", err)
	}
	cert := found.GetCertificate()
	if cert.GetId() == "" || cert.GetIssuanceMetadata().GetIssuedByCertificateAuthorityId() != caID {
		return nil, fmt.Errorf("certificate does not belong to the configured CA")
	}
	resp, err := c.certificates.RevokeCertificates(ctx, &certv1.RevokeCertificatesRequest{CertificateIds: []string{cert.GetId()}, RevocationReasonCode: "0"})
	if err != nil {
		return nil, fmt.Errorf("revoke OT PKI certificate: %w", err)
	}
	return resp.GetWorkItemIds(), nil
}
