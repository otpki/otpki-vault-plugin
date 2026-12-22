package otpki

import (
	"context"
	"fmt"
	"math/big"
	"strconv"

	certv1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate/v1"
)

func (c *Client) Revoke(ctx context.Context, caID string, serial []byte, reason int) ([]string, error) {
	found, err := c.certificates.GetCertificateBySerialNumber(ctx, &certv1.GetCertificateBySerialNumberRequest{SerialNumber: []byte(new(big.Int).SetBytes(serial).String())})
	if err != nil {
		return nil, fmt.Errorf("find OT PKI certificate: %w", err)
	}
	cert := found.GetCertificate()
	if cert.GetId() == "" || cert.GetIssuanceMetadata().GetIssuedByCertificateAuthorityId() != caID {
		return nil, fmt.Errorf("certificate does not belong to the configured CA")
	}
	resp, err := c.certificates.RevokeCertificates(ctx, &certv1.RevokeCertificatesRequest{CertificateIds: []string{cert.GetId()}, RevocationReasonCode: strconv.Itoa(reason)})
	if err != nil {
		return nil, fmt.Errorf("revoke OT PKI certificate: %w", err)
	}
	return resp.GetWorkItemIds(), nil
}
