package otpki

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/vault/sdk/helper/certutil"
	"github.com/otpki/otpki-pkg/oids"
	cav1 "github.com/otpki/otpki-vault/gen/otpki/common/core/certificate_authority/v1"
	eev1 "github.com/otpki/otpki-vault/gen/otpki/common/core/end_entity/v1"
	enrollmentv1 "github.com/otpki/otpki-vault/gen/otpki/common/core/enroller/v1"
	x509v1 "github.com/otpki/otpki-vault/gen/otpki/common/x509/v1"
	enrollerv1 "github.com/otpki/otpki-vault/gen/otpki/public/enrollment/enroller/v1"
	providerx509 "github.com/otpki/otpki-vault/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// IssueRequest selects existing OT PKI profiles and the certificate identity.
type IssueRequest struct {
	KeyConfig
	CertificateAuthorityID string
	EndEntityProfileID     string
	CertificateProfileID   string
	CommonName             string
	Subject                pkix.Name
	DNSNames               []string
	EmailAddresses         []string
	IPAddresses            []net.IP
	URIs                   []*url.URL
	OtherSANs              map[string][]string
	TTL                    time.Duration
	NotAfter               time.Time
}

// IssuedCertificate contains PEM material returned once to the caller.
type IssuedCertificate struct {
	Certificate  string
	PrivateKey   string
	CAChain      []string
	SerialNumber string
	Expiration   int64
}

// Issue generates a key locally using the role settings and enrolls through OT PKI.
func (c *Client) Issue(ctx context.Context, req IssueRequest) (*IssuedCertificate, error) {
	key, err := req.generate()
	if err != nil {
		return nil, err
	}
	subject := req.Subject
	subject.CommonName = req.CommonName
	template := &x509.CertificateRequest{
		Subject: subject, DNSNames: req.DNSNames, EmailAddresses: req.EmailAddresses,
		IPAddresses: req.IPAddresses, URIs: req.URIs,
	}
	if err := certutil.HandleOtherCSRSANs(template, req.OtherSANs); err != nil {
		return nil, fmt.Errorf("build other SANs: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		return nil, err
	}
	issued, err := c.enroll(ctx, req, csr)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	privateKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	issued.PrivateKey = privateKey
	return issued, nil
}

// Sign enrolls a caller-provided CSR without generating or receiving its private key.
func (c *Client) Sign(ctx context.Context, req IssueRequest, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	return c.enroll(ctx, req, csr.Raw)
}

func (c *Client) enroll(ctx context.Context, req IssueRequest, csr []byte) (*IssuedCertificate, error) {
	request, err := x509.ParseCertificateRequest(csr)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}
	config := csrIdentity(request)
	for oid, values := range req.OtherSANs {
		for _, value := range values {
			attr := &x509v1.SANAttribute{AttributeType: x509v1.SANAttrType_SAN_ATTR_TYPE_OID, Oid: oid, AttributeValue: value}
			if oid == oids.OidMSUserPrincipalName.String() {
				attr.AttributeType = x509v1.SANAttrType_SAN_ATTR_TYPE_MS_UPN
				attr.Oid = ""
			}
			config.SubjectAlternativeNameAttributes = append(config.SubjectAlternativeNameAttributes, attr)
		}
	}
	providerConfig, err := anypb.New(config)
	if err != nil {
		return nil, err
	}
	entity := &eev1.EndEntity{
		LoginId: "vault-" + uuid.NewString(), DisplayName: req.CommonName,
		EndEntityProfileId: req.EndEntityProfileID, CertificateProfileId: req.CertificateProfileID,
		CertificateAuthorityId: req.CertificateAuthorityID, ProviderId: "x509", ProviderConfig: providerConfig,
	}
	if req.TTL > 0 {
		entity.ValidityEndTimeOffset = durationpb.New(req.TTL)
	}
	if !req.NotAfter.IsZero() {
		entity.ValidityEndDate = timestamppb.New(req.NotAfter)
	}
	resp, err := c.enroller.Enroll(ctx, &enrollerv1.EnrollRequest{
		EndEntity:  entity,
		Enrollment: &enrollmentv1.EnrollmentRequest{Request: &cav1.CertificateAuthorityArtifact{Format: "pkcs10-der", Data: csr}},
	})
	if err != nil {
		return nil, fmt.Errorf("enroll OT PKI certificate: %w", err)
	}
	enrollment := resp.GetEnrollment()
	artifacts := enrollment.GetCertificate().GetCertificateChain()
	if len(artifacts) == 0 {
		return nil, fmt.Errorf("OT PKI did not issue a certificate (request_id=%q); use profiles that allow immediate issuance", enrollment.GetRequestId())
	}
	chain := make([]string, 0, len(artifacts))
	for _, artifact := range artifacts {
		if artifact.GetFormat() != "x509-der" {
			return nil, fmt.Errorf("unsupported certificate format %q", artifact.GetFormat())
		}
		if _, err := x509.ParseCertificate(artifact.GetData()); err != nil {
			return nil, fmt.Errorf("parse issued certificate: %w", err)
		}
		chain = append(chain, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: artifact.GetData()})))
	}
	cert, err := x509.ParseCertificate(artifacts[0].GetData())
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(cert.RawSubjectPublicKeyInfo, request.RawSubjectPublicKeyInfo) {
		return nil, fmt.Errorf("issued certificate public key does not match CSR")
	}
	return &IssuedCertificate{
		Certificate: chain[0], CAChain: chain[1:],
		SerialNumber: cert.SerialNumber.Text(16), Expiration: cert.NotAfter.Unix(),
	}, nil
}

func csrIdentity(csr *x509.CertificateRequest) *providerx509.EndEntityConfig {
	config := &providerx509.EndEntityConfig{}
	for _, name := range csr.Subject.Names {
		value, ok := name.Value.(string)
		if !ok {
			continue
		}
		attr := &x509v1.SubjectDNAttribute{AttributeValue: value}
		switch {
		case name.Type.Equal(oids.OidCommonName):
			attr.AttributeType = x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COMMON_NAME
		case name.Type.Equal(oids.OidCountry):
			attr.AttributeType = x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_COUNTRY
		case name.Type.Equal(oids.OidOrganization):
			attr.AttributeType = x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATION
		case name.Type.Equal(oids.OidOrganizationalUnit):
			attr.AttributeType = x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_ORGANIZATIONAL_UNIT
		case name.Type.Equal(oids.OidLocality):
			attr.AttributeType = x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_LOCALITY
		case name.Type.Equal(oids.OidProvince):
			attr.AttributeType = x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_PROVINCE
		case name.Type.Equal(oids.OidStreetAddress):
			attr.AttributeType = x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_STREET_ADDRESS
		case name.Type.Equal(oids.OidPostalCode):
			attr.AttributeType = x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_POSTAL_CODE
		case name.Type.Equal(oids.OidSerialNumber):
			attr.AttributeType = x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_SERIAL_NUMBER
		case name.Type.Equal(oids.OidEmail):
			attr.AttributeType = x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_EMAIL
		case name.Type.Equal(oids.OidDomainComponent):
			attr.AttributeType = x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_DOMAIN_COMPONENT
		default:
			attr.AttributeType = x509v1.SubjectDNAttrType_SUBJECT_DN_ATTR_TYPE_OID
			attr.Oid = name.Type.String()
		}
		config.SubjectDnAttributes = append(config.SubjectDnAttributes, attr)
	}
	for _, name := range csr.DNSNames {
		config.SubjectAlternativeNameAttributes = append(config.SubjectAlternativeNameAttributes, &x509v1.SANAttribute{AttributeType: x509v1.SANAttrType_SAN_ATTR_TYPE_DNS_NAME, AttributeValue: name})
	}
	for _, email := range csr.EmailAddresses {
		config.SubjectAlternativeNameAttributes = append(config.SubjectAlternativeNameAttributes, &x509v1.SANAttribute{AttributeType: x509v1.SANAttrType_SAN_ATTR_TYPE_EMAIL_ADDRESS, AttributeValue: email})
	}
	for _, ip := range csr.IPAddresses {
		config.SubjectAlternativeNameAttributes = append(config.SubjectAlternativeNameAttributes, &x509v1.SANAttribute{AttributeType: x509v1.SANAttrType_SAN_ATTR_TYPE_IP_ADDRESS, AttributeValue: ip.String()})
	}
	for _, uri := range csr.URIs {
		config.SubjectAlternativeNameAttributes = append(config.SubjectAlternativeNameAttributes, &x509v1.SANAttribute{AttributeType: x509v1.SANAttrType_SAN_ATTR_TYPE_URI, AttributeValue: uri.String()})
	}
	return config
}
