package plugin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/plugin/mocks"
	"github.com/otpki/otpki-vault/internal/plugin/otpki"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

const (
	testCAID          = "11111111-1111-4111-8111-111111111111"
	testEEProfileID   = "22222222-2222-4222-8222-222222222222"
	testCertProfileID = "33333333-3333-4333-8333-333333333333"
)

type testClients struct{ client otpki.API }

func (c testClients) Get(context.Context, otpki.Config) (otpki.API, error) { return c.client, nil }
func (c testClients) Close()                                               { c.client.Close() }

func testBackend(t *testing.T) (*backend, logical.Storage, *mocks.MockClient) {
	t.Helper()
	storage := &logical.InmemStorage{}
	b := newBackend()
	require.NoError(t, b.Setup(t.Context(), &logical.BackendConfig{StorageView: storage}))
	client := mocks.NewMockClient(gomock.NewController(t))
	b.clients = testClients{client: client}
	t.Cleanup(func() { b.Cleanup(context.Background()) })
	client.EXPECT().Close()
	return b, storage, client
}

func request(t *testing.T, b *backend, storage logical.Storage, op logical.Operation, path string, data map[string]any) *logical.Response {
	t.Helper()
	resp, err := b.HandleRequest(t.Context(), &logical.Request{Operation: op, Path: path, Storage: storage, Data: data})
	require.NoError(t, err)
	if resp != nil {
		require.False(t, resp.IsError(), "%v", resp.Error())
	}
	return resp
}

func badRequest(t *testing.T, b *backend, storage logical.Storage, op logical.Operation, path string, data map[string]any, message string) {
	t.Helper()
	resp, err := b.HandleRequest(t.Context(), &logical.Request{Operation: op, Path: path, Storage: storage, Data: data})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.ErrorContains(t, resp.Error(), message)
}

func configData() map[string]any {
	return map[string]any{"endpoint": "https://otpki.example.com", "token_url": "https://auth.example.com/token", "client_id": "vault", "client_secret": "test-secret", "certificate_authority_id": testCAID}
}

func roleData() map[string]any {
	return map[string]any{"end_entity_profile_id": testEEProfileID, "certificate_profile_id": testCertProfileID}
}

func configure(t *testing.T, b *backend, storage logical.Storage) {
	t.Helper()
	request(t, b, storage, logical.UpdateOperation, "config", configData())
	role := roleData()
	role["key_type"] = "ec"
	role["key_bits"] = 256
	request(t, b, storage, logical.UpdateOperation, "roles/service", role)
}

func issueRequest() otpki.IssueRequest {
	req := otpki.IssueRequest{
		CertificateAuthorityID: testCAID, EndEntityProfileID: testEEProfileID, CertificateProfileID: testCertProfileID,
		KeyType: "ec",
		KeyBits: 256,
	}
	return req
}

func certificateMaterial(t *testing.T) (*otpki.IssuedCertificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "service.example.com"}, NotBefore: root.NotBefore, NotAfter: root.NotAfter}
	certDER, err := x509.CreateCertificate(rand.Reader, leaf, root, key.Public(), key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	encode := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	return &otpki.IssuedCertificate{Certificate: encode("CERTIFICATE", certDER), PrivateKey: encode("PRIVATE KEY", keyDER), CAChain: []string{encode("CERTIFICATE", caDER)}, SerialNumber: "2a", Expiration: leaf.NotAfter.Unix()}, key
}
