package integration_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"testing"

	"github.com/hashicorp/vault/sdk/helper/certutil"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/plugin"
	"github.com/otpki/otpki-vault/test/integration"
	"github.com/stretchr/testify/require"
)

type backendHarness struct {
	backend logical.Backend
	storage logical.Storage
}

func testBackend(t *testing.T) backendHarness {
	t.Helper()
	storage := &logical.InmemStorage{}
	cfg := logical.TestBackendConfig()
	cfg.StorageView = storage
	b, err := plugin.Factory(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { b.Cleanup(context.Background()) })
	return backendHarness{backend: b, storage: storage}
}

func (b backendHarness) request(t *testing.T, op logical.Operation, path string, data map[string]any) *logical.Response {
	t.Helper()
	resp, err := b.backend.HandleRequest(t.Context(), &logical.Request{Operation: op, Path: path, Storage: b.storage, Data: data})
	require.NoError(t, err, "%s", path)
	if resp != nil {
		require.False(t, resp.IsError(), "%s: %v", path, resp.Error())
	}
	return resp
}

func verifyChain(t *testing.T, mock *integration.OTPKIMock, cert *x509.Certificate) {
	t.Helper()
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM([]byte(mock.CAChain[1])), "invalid mock root")
	require.True(t, intermediates.AppendCertsFromPEM([]byte(mock.CAChain[0])), "invalid mock intermediate")
	_, err := cert.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: "service.example.com"})
	require.NoError(t, err)
}

func roleData(mock *integration.OTPKIMock, keyType string) map[string]any {
	return map[string]any{
		"end_entity_profile_id":  mock.EndEntityProfileID,
		"certificate_profile_id": mock.CertificateProfileID,
		"key_type":               keyType,
	}
}

func certificateRequest(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: "service.example.com", Organization: []string{"Integration Test"}},
		DNSNames:       []string{"service.example.com"},
		IPAddresses:    []net.IP{net.ParseIP("192.0.2.1")},
		EmailAddresses: []string{"test@example.com"},
	}
	require.NoError(t, certutil.HandleOtherCSRSANs(template, map[string][]string{
		"1.3.6.1.4.1.311.20.2.3": {"user@example.com"},
		"1.2.3.4":                {"device-1", "device-2"},
	}))
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	require.NoError(t, err)
	return key, der
}
