package plugin

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/hashicorp/vault/sdk/logical"
	corev1 "github.com/otpki/otpki-vault/gen/otpki/common/core/certificate_authority/v1"
	cav1 "github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate_authority/v1"
	"github.com/otpki/otpki-vault/gen/otpki/public/issuance/certificate_authority/v1/certificate_authorityv1connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testCAID = "d1440d8b-821b-4455-86fb-e300838b6964"

type caService struct {
	certificate_authorityv1connect.UnimplementedCertificateAuthorityServiceHandler
	ca *corev1.CertificateAuthority
}

func (s *caService) GetCertificateAuthority(_ context.Context, req *cav1.GetCertificateAuthorityRequest) (*cav1.GetCertificateAuthorityResponse, error) {
	if req.GetId() != testCAID {
		return nil, connect.NewError(connect.CodeNotFound, "unknown CA")
	}
	return &cav1.GetCertificateAuthorityResponse{CertificateAuthority: s.ca}, nil
}

func TestCAChain(t *testing.T) {
	// A real two-certificate chain checks DER-to-PEM conversion and ordering.
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	ca := &corev1.CertificateAuthority{}
	want := make([]string, 0, 2)
	for i, name := range []string{"Test Intermediate", "Test Root"} {
		cert := *root
		cert.Subject = pkix.Name{CommonName: name}
		cert.SerialNumber = big.NewInt(int64(i + 2))
		der, err := x509.CreateCertificate(rand.Reader, &cert, root, pub, key)
		require.NoError(t, err)
		ca.CertificateChain = append(ca.CertificateChain, &corev1.CertificateAuthorityArtifact{Format: "x509-der", Data: der})
		want = append(want, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	}
	rpcServer := connect.NewServer()
	certificate_authorityv1connect.RegisterCertificateAuthorityServiceHandler(rpcServer, &caService{ca: ca})
	rpcMux := http.NewServeMux()
	connecthttp.Mount(rpcMux, rpcServer)
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "vault" || secret != "test-secret" || r.FormValue("grant_type") != "client_credentials" {
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"access_token":"test-token","token_type":"Bearer","expires_in":60}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "missing token", http.StatusUnauthorized)
			return
		}
		rpcMux.ServeHTTP(w, r)
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	b, storage := testBackend(t)
	request(t, b, storage, logical.UpdateOperation, "config", map[string]any{
		"endpoint": server.URL, "token_url": server.URL + "/token",
		"client_id": "vault", "client_secret": "test-secret",
		"certificate_authority_id": testCAID, "tls_skip_verify": true,
	})
	config := request(t, b, storage, logical.ReadOperation, "config", nil)
	assert.NotContains(t, config.Data, "client_secret", "config read exposed the client secret")
	jsonResp := request(t, b, storage, logical.ReadOperation, "cert/ca_chain", nil)
	assert.Equal(t, strings.Join(want, ""), jsonResp.Data["certificate"], "JSON chain differs from the upstream chain")
	pemResp := request(t, b, storage, logical.ReadOperation, "ca_chain", nil)
	raw, _ := pemResp.Data[logical.HTTPRawBody].([]byte)
	assert.Equal(t, strings.Join(want, ""), string(raw))
	assert.Equal(t, "application/pem-certificate-chain", pemResp.Data[logical.HTTPContentType])
}

// Run explicitly with credentials loaded by `just live-test <ca-uuid>`.
func TestLiveCAChain(t *testing.T) {
	if os.Getenv("OTPKI_LIVE_TEST") != "1" {
		t.Skip("set OTPKI_LIVE_TEST=1 to read a real OT PKI CA")
	}
	b, storage := liveBackend(t)
	resp := request(t, b, storage, logical.ReadOperation, "cert/ca_chain", nil)
	bundle, _ := resp.Data["certificate"].(string)
	count := 0
	for len(bundle) > 0 {
		block, rest := pem.Decode([]byte(bundle))
		require.NotNil(t, block, "invalid PEM certificate chain")
		assert.Equal(t, "CERTIFICATE", block.Type)
		_, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		count++
		bundle = string(rest)
	}
	assert.Positive(t, count, "empty certificate chain")
	t.Logf("Read %d CA certificate(s) through the Vault backend and OT PKI ConnectRPC", count)
}

func testBackend(t *testing.T) (logical.Backend, logical.Storage) {
	t.Helper()
	storage := &logical.InmemStorage{}
	cfg := logical.TestBackendConfig()
	cfg.StorageView = storage
	b, err := Factory(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { b.Cleanup(context.Background()) })
	return b, storage
}

func request(t *testing.T, b logical.Backend, storage logical.Storage, op logical.Operation, path string, data map[string]any) *logical.Response {
	t.Helper()
	resp, err := b.HandleRequest(t.Context(), &logical.Request{Operation: op, Path: path, Storage: storage, Data: data})
	require.NoError(t, err)
	if resp != nil {
		require.NoError(t, resp.Error(), "%s", path)
	}
	return resp
}

func liveBackend(t *testing.T) (logical.Backend, logical.Storage) {
	t.Helper()
	b, storage := testBackend(t)
	firstEnv := func(primary, alias string) string {
		if value := os.Getenv(primary); value != "" {
			return value
		}
		return os.Getenv(alias)
	}
	request(t, b, storage, logical.UpdateOperation, "config", map[string]any{
		"endpoint": os.Getenv("OTPKI_ENDPOINT"), "token_url": os.Getenv("OTPKI_TOKEN_URL"),
		"client_id":                firstEnv("OTPKI_CLIENT_ID", "OTPKI_AUTH_DEFAULT_PROVIDER_CLIENT_ID"),
		"client_secret":            firstEnv("OTPKI_CLIENT_SECRET", "KEYCLOAK_OTPKI_SERVICE_CLIENT_SECRET"),
		"certificate_authority_id": os.Getenv("OTPKI_CA_ID"),
		"tls_skip_verify":          os.Getenv("OTPKI_TLS_SKIP_VERIFY") == "true",
	})

	return b, storage
}

// This opt-in check issues one certificate per supported key type.
func TestLiveIssue(t *testing.T) {
	if os.Getenv("OTPKI_LIVE_ISSUE") != "1" {
		t.Skip("set OTPKI_LIVE_ISSUE=1 to issue a real certificate")
	}
	b, storage := liveBackend(t)
	for _, keyType := range []string{"rsa", "ec", "ed25519"} {
		t.Run(keyType, func(t *testing.T) {
			request(t, b, storage, logical.UpdateOperation, "roles/"+keyType, map[string]any{
				"end_entity_profile_id":  os.Getenv("OTPKI_END_ENTITY_PROFILE_ID"),
				"certificate_profile_id": os.Getenv("OTPKI_CERTIFICATE_PROFILE_ID"),
				"key_type":               keyType,
			})
			resp := request(t, b, storage, logical.UpdateOperation, "issue/"+keyType, map[string]any{
				"common_name": "vault-test.example.com", "alt_names": "vault-test.example.com",
			})
			certPEM, _ := resp.Data["certificate"].(string)
			keyPEM, _ := resp.Data["private_key"].(string)
			pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
			require.NoError(t, err)
			assert.Equal(t, keyType, resp.Data["private_key_type"], "response key type differs from role")
			switch key := pair.Leaf.PublicKey.(type) {
			case *rsa.PublicKey:
				assert.Equal(t, "rsa", keyType)
				assert.Equal(t, 2048, key.N.BitLen())
			case *ecdsa.PublicKey:
				assert.Equal(t, "ec", keyType)
				assert.Equal(t, 256, key.Curve.Params().BitSize)
			case ed25519.PublicKey:
				assert.Equal(t, "ed25519", keyType, "incorrect Ed25519 key")
			default:
				assert.Fail(t, "unexpected public key type")
			}
			assert.Equal(t, "vault-test.example.com", pair.Leaf.Subject.CommonName)
			assert.Equal(t, []string{"vault-test.example.com"}, pair.Leaf.DNSNames)
			chain, _ := resp.Data["ca_chain"].([]string)
			require.NotEmpty(t, chain, "missing issuer chain")
			issuerPEM, _ := pem.Decode([]byte(chain[0]))
			require.NotNil(t, issuerPEM, "invalid issuer PEM")
			issuer, err := x509.ParseCertificate(issuerPEM.Bytes)
			require.NoError(t, err)
			require.NoError(t, pair.Leaf.CheckSignatureFrom(issuer))
			t.Logf("Issued certificate %s through the Vault backend and OT PKI ConnectRPC", pair.Leaf.SerialNumber.Text(16))
		})
	}
}

func TestRoles(t *testing.T) {
	b, storage := testBackend(t)
	for _, tc := range []struct {
		name, keyType                  string
		keyBits, wantBits              int
		parameterSet, wantParameterSet string
	}{
		{"default", "", 0, 2048, "", ""},
		{"rsa", "rsa", 3072, 3072, "", ""},
		{"ec", "ec", 384, 384, "", ""},
		{"ed25519", "ed25519", 0, 0, "", ""},
		{"ml-dsa-default", "ml-dsa", 0, 0, "", "ml-dsa-44"},
		{"ml-dsa-87", "ml-dsa", 0, 0, "ml-dsa-87", "ml-dsa-87"},
		{"any", "any", 0, 0, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request(t, b, storage, logical.UpdateOperation, "roles/"+tc.name, map[string]any{
				"end_entity_profile_id": testCAID, "certificate_profile_id": testCAID,
				"key_type": tc.keyType, "key_bits": tc.keyBits, "parameter_set": tc.parameterSet,
			})
			role := request(t, b, storage, logical.ReadOperation, "roles/"+tc.name, nil)
			wantType := tc.keyType
			if wantType == "" {
				wantType = "rsa"
			}
			assert.Equal(t, wantType, role.Data["key_type"])
			assert.Equal(t, tc.wantBits, role.Data["key_bits"])
			assert.Equal(t, tc.wantParameterSet, role.Data["parameter_set"])
			assert.Equal(t, testCAID, role.Data["certificate_profile_id"])
		})
	}
	resp, err := b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.UpdateOperation, Path: "roles/invalid", Storage: storage,
		Data: map[string]any{"end_entity_profile_id": testCAID, "certificate_profile_id": testCAID, "key_type": "ec", "key_bits": 2048},
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.True(t, resp.IsError(), "invalid EC key size accepted")
}

// This opt-in check signs a CSR while the private key stays with the caller.
func TestLiveSign(t *testing.T) {
	if os.Getenv("OTPKI_LIVE_SIGN") != "1" {
		t.Skip("set OTPKI_LIVE_SIGN=1 to sign a real CSR")
	}
	b, storage := liveBackend(t)
	request(t, b, storage, logical.UpdateOperation, "roles/sign-test", map[string]any{
		"end_entity_profile_id":  os.Getenv("OTPKI_END_ENTITY_PROFILE_ID"),
		"certificate_profile_id": os.Getenv("OTPKI_CERTIFICATE_PROFILE_ID"),
		"key_type":               "ec", "key_bits": 256,
	})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "vault-sign.example.com", Organization: []string{"Vault sign test"}},
		DNSNames: []string{"vault-sign.example.com"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")},
	}, key)
	require.NoError(t, err)
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	resp := request(t, b, storage, logical.UpdateOperation, "sign/sign-test", map[string]any{"csr": csrPEM})
	assert.NotContains(t, resp.Data, "private_key", "sign returned a private key")
	assert.NotContains(t, resp.Data, "private_key_type", "sign returned a private key type")
	certPEM, _ := resp.Data["certificate"].(string)
	block, _ := pem.Decode([]byte(certPEM))
	require.NotNil(t, block, "missing certificate PEM")
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	wantPublicKey, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	assert.Equal(t, wantPublicKey, cert.RawSubjectPublicKeyInfo, "certificate does not match caller's key")
	assert.Equal(t, "vault-sign.example.com", cert.Subject.CommonName)
	assert.Equal(t, []string{"Vault sign test"}, cert.Subject.Organization)
	assert.Equal(t, []string{"vault-sign.example.com"}, cert.DNSNames)
	if assert.Len(t, cert.IPAddresses, 1) {
		assert.True(t, cert.IPAddresses[0].Equal(net.ParseIP("192.0.2.1")))
	}
	assert.Equal(t, cert.NotAfter.Unix(), resp.Data["expiration"])
	assert.Equal(t, cert.SerialNumber.Text(16), resp.Data["serial_number"])
	chain, _ := resp.Data["ca_chain"].([]string)
	require.NotEmpty(t, chain, "missing issuer chain")
	issuerBlock, _ := pem.Decode([]byte(chain[0]))
	require.NotNil(t, issuerBlock, "invalid issuer PEM")
	issuer, err := x509.ParseCertificate(issuerBlock.Bytes)
	require.NoError(t, err)
	require.NoError(t, cert.CheckSignatureFrom(issuer))
	t.Logf("Signed certificate %s through the Vault backend and OT PKI ConnectRPC", cert.SerialNumber.Text(16))
}
