// Package integration provides fixtures for plugin integration tests.
package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/google/uuid"
	certv1 "github.com/otpki/otpki-vault/gen/otpki/common/core/certificate/v1"
	cav1 "github.com/otpki/otpki-vault/gen/otpki/common/core/certificate_authority/v1"
	enrollmentv1 "github.com/otpki/otpki-vault/gen/otpki/common/core/enroller/v1"
	enrollerv1 "github.com/otpki/otpki-vault/gen/otpki/public/enrollment/enroller/v1"
	"github.com/otpki/otpki-vault/gen/otpki/public/enrollment/enroller/v1/enrollerv1connect"
	publiccert "github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate/v1"
	"github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate/v1/certificatev1connect"
	publiccav1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate_authority/v1"
	"github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate_authority/v1/certificate_authorityv1connect"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// OTPKIMock serves the OAuth, CA lookup, enrollment, certificate lookup,
// and revocation routes used by the plugin. It accepts inline end entities and immediately
// issues certificates, copying the CSR subject and SANs. It does not emulate
// OT PKI profile policies, persistence, or deferred enrollment.
// Exported fixture values must not be modified after construction.
type OTPKIMock struct {
	certificatev1connect.UnimplementedCertificateServiceHandler
	issued      map[string]*certv1.Certificate
	revocations []*publiccert.RevokeCertificatesRequest
	certificate_authorityv1connect.UnimplementedCertificateAuthorityServiceHandler
	enrollerv1connect.UnimplementedEnrollerServiceHandler

	Server               *httptest.Server
	ClientID             string
	ClientSecret         string
	CAID                 string
	EndEntityProfileID   string
	CertificateProfileID string
	// CAChain is PEM encoded, intermediate first and root last.
	CAChain []string

	issuer    *x509.Certificate
	issuerKey ed25519.PrivateKey
	chain     []*cav1.CertificateAuthorityArtifact
	token     string
	mu        sync.Mutex
	requests  []*enrollerv1.EnrollRequest
}

// NewOTPKIMock starts an isolated HTTPS fixture and registers cleanup with tb.
// Config enables tls_skip_verify for the fixture's self-signed TLS certificate.
func NewOTPKIMock(tb testing.TB) *OTPKIMock {
	tb.Helper()
	m := &OTPKIMock{
		issued:   make(map[string]*certv1.Certificate),
		ClientID: "vault", ClientSecret: uuid.NewString(), token: uuid.NewString(),
		CAID: uuid.NewString(), EndEntityProfileID: uuid.NewString(), CertificateProfileID: uuid.NewString(),
	}
	root, rootKey := mockCA(tb, "Mock OT PKI Root", nil, nil)
	m.issuer, m.issuerKey = mockCA(tb, "Mock OT PKI Intermediate", root, rootKey)
	for _, cert := range []*x509.Certificate{m.issuer, root} {
		m.chain = append(m.chain, &cav1.CertificateAuthorityArtifact{Format: "x509-der", Data: cert.Raw})
		m.CAChain = append(m.CAChain, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})))
	}
	rpc := connect.NewServer()
	certificatev1connect.RegisterCertificateServiceHandler(rpc, m)
	certificate_authorityv1connect.RegisterCertificateAuthorityServiceHandler(rpc, m)
	enrollerv1connect.RegisterEnrollerServiceHandler(rpc, m)
	rpcMux := http.NewServeMux()
	connecthttp.Mount(rpcMux, rpc)
	mux := http.NewServeMux()
	mux.HandleFunc("/token", m.serveToken)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+m.token {
			http.Error(w, "invalid bearer token", http.StatusUnauthorized)
			return
		}
		rpcMux.ServeHTTP(w, r)
	})
	m.Server = httptest.NewTLSServer(mux)
	tb.Cleanup(m.Server.Close)
	return m
}

// Config returns settings suitable for writing to the plugin's config path.
func (m *OTPKIMock) Config() map[string]any {
	return map[string]any{
		"endpoint": m.Server.URL, "token_url": m.Server.URL + "/token",
		"client_id": m.ClientID, "client_secret": m.ClientSecret,
		"certificate_authority_id": m.CAID, "tls_skip_verify": true,
	}
}

// Enrollments returns independent snapshots of authenticated enrollment attempts,
// including attempts rejected by the mock's request validation.
func (m *OTPKIMock) Enrollments() []*enrollerv1.EnrollRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	requests := make([]*enrollerv1.EnrollRequest, len(m.requests))
	for i, req := range m.requests {
		requests[i] = proto.CloneOf(req)
	}
	return requests
}

func (m *OTPKIMock) serveToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	id, secret, ok := r.BasicAuth()
	if !ok || id != m.ClientID || secret != m.ClientSecret {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
		return
	}
	if r.PostFormValue("grant_type") != "client_credentials" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"unsupported_grant_type"}`))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": m.token, "token_type": "Bearer", "expires_in": 3600})
}

// GetCertificateAuthority returns the fixture's intermediate-to-root chain.
func (m *OTPKIMock) GetCertificateAuthority(_ context.Context, req *publiccav1.GetCertificateAuthorityRequest) (*publiccav1.GetCertificateAuthorityResponse, error) {
	if req.GetId() != m.CAID {
		return nil, connect.NewError(connect.CodeNotFound, "unknown CA")
	}
	ca := &cav1.CertificateAuthority{CertificateChain: m.chain}
	return &publiccav1.GetCertificateAuthorityResponse{CertificateAuthority: proto.CloneOf(ca)}, nil
}

// Enroll signs a DER PKCS#10 CSR with the mock intermediate CA.
func (m *OTPKIMock) Enroll(_ context.Context, req *enrollerv1.EnrollRequest) (*enrollerv1.EnrollResponse, error) {
	m.mu.Lock()
	m.requests = append(m.requests, proto.CloneOf(req))
	m.mu.Unlock()
	entity := req.GetEndEntity()
	if entity == nil || entity.GetCertificateAuthorityId() != m.CAID ||
		entity.GetEndEntityProfileId() != m.EndEntityProfileID || entity.GetCertificateProfileId() != m.CertificateProfileID {
		return nil, connect.NewError(connect.CodeInvalidArgument, "unknown CA or profile")
	}
	artifact := req.GetEnrollment().GetRequest()
	if artifact.GetFormat() != "pkcs10-der" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "expected pkcs10-der CSR")
	}
	csr, err := x509.ParseCertificateRequest(artifact.GetData())
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invalid CSR")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "invalid CSR signature")
	}
	ttl := time.Hour
	if offset := entity.GetValidityEndTimeOffset(); offset != nil {
		if err := offset.CheckValid(); err != nil || offset.AsDuration() <= 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, "invalid validity offset")
		}
		ttl = offset.AsDuration()
	}
	now := time.Now()
	if ttl > m.issuer.NotAfter.Sub(now) {
		return nil, connect.NewError(connect.CodeInvalidArgument, "validity exceeds mock CA lifetime")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, "generate serial")
	}
	cert := &x509.Certificate{
		SerialNumber: serial.Add(serial, big.NewInt(1)), RawSubject: csr.RawSubject,
		DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses, EmailAddresses: csr.EmailAddresses, URIs: csr.URIs,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(ttl),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, m.issuer, csr.PublicKey, m.issuerKey)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, "sign certificate")
	}
	chain := append([]*cav1.CertificateAuthorityArtifact{{Format: "x509-der", Data: der}}, m.chain...)
	m.mu.Lock()
	m.issued[string(serial.Bytes())] = &certv1.Certificate{Id: uuid.NewString(), CertificateChain: chain, IssuanceMetadata: &certv1.CertificateIssuanceMetadata{IssuedByCertificateAuthorityId: m.CAID}}
	m.mu.Unlock()
	return &enrollerv1.EnrollResponse{Enrollment: &enrollmentv1.EnrollmentResponse{
		Certificate: proto.CloneOf(&certv1.Certificate{CertificateChain: chain}),
	}}, nil
}

func mockCA(tb testing.TB, name string, parent *x509.Certificate, parentKey ed25519.PrivateKey) (*x509.Certificate, ed25519.PrivateKey) {
	tb.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(tb, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if parent == nil {
		parent, parentKey = template, key
	} else {
		template.SerialNumber = big.NewInt(2)
		template.MaxPathLenZero = true
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, parentKey)
	require.NoError(tb, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(tb, err)
	return cert, key
}

// GetCertificateBySerialNumber looks up an issued mock certificate.
func (m *OTPKIMock) GetCertificateBySerialNumber(_ context.Context, r *publiccert.GetCertificateBySerialNumberRequest) (*publiccert.GetCertificateBySerialNumberResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cert := m.issued[string(r.GetSerialNumber())]
	if cert == nil {
		return nil, connect.NewError(connect.CodeNotFound, "unknown certificate")
	}
	return &publiccert.GetCertificateBySerialNumberResponse{Certificate: proto.CloneOf(cert)}, nil
}

// RevokeCertificates records a revocation submission for an issued certificate.
func (m *OTPKIMock) RevokeCertificates(_ context.Context, r *publiccert.RevokeCertificatesRequest) (*publiccert.RevokeCertificatesResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(r.GetCertificateIds()) != 1 {
		return nil, connect.NewError(connect.CodeInvalidArgument, "expected one certificate")
	}
	for _, cert := range m.issued {
		if cert.GetId() == r.GetCertificateIds()[0] {
			m.revocations = append(m.revocations, proto.CloneOf(r))
			return &publiccert.RevokeCertificatesResponse{WorkItemIds: []string{uuid.NewString()}}, nil
		}
	}
	return nil, connect.NewError(connect.CodeNotFound, "unknown certificate")
}

// Revocations returns independent snapshots of revocation submissions.
func (m *OTPKIMock) Revocations() []*publiccert.RevokeCertificatesRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*publiccert.RevokeCertificatesRequest, len(m.revocations))
	for i, r := range m.revocations {
		out[i] = proto.CloneOf(r)
	}
	return out
}
