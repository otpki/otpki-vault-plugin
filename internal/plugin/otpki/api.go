package otpki

import (
	"context"
	"crypto/x509"
)

type API interface {
	FetchCAChain(context.Context, string) ([]string, error)
	Issue(context.Context, IssueRequest) (*IssuedCertificate, error)
	Sign(context.Context, EnrollmentOptions, *x509.CertificateRequest) (*IssuedCertificate, error)
	Revoke(context.Context, string, []byte, int) ([]string, error)
	Close()
}
