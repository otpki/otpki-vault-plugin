package plugin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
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
	if err != nil {
		t.Fatal(err)
	}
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
		if err != nil {
			t.Fatal(err)
		}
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
	if _, ok := config.Data["client_secret"]; ok {
		t.Fatal("config read exposed the client secret")
	}
	jsonResp := request(t, b, storage, logical.ReadOperation, "cert/ca_chain", nil)
	if jsonResp.Data["certificate"] != strings.Join(want, "") {
		t.Fatal("JSON chain differs from the upstream chain")
	}
	pemResp := request(t, b, storage, logical.ReadOperation, "ca_chain", nil)
	raw, _ := pemResp.Data[logical.HTTPRawBody].([]byte)
	if string(raw) != strings.Join(want, "") || pemResp.Data[logical.HTTPContentType] != "application/pem-certificate-chain" {
		t.Fatal("unexpected raw PEM response")
	}
}

// Run explicitly with credentials loaded by `just live-test <ca-uuid>`.
func TestLiveCAChain(t *testing.T) {
	if os.Getenv("OTPKI_LIVE_TEST") != "1" {
		t.Skip("set OTPKI_LIVE_TEST=1 to read a real OT PKI CA")
	}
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
	resp := request(t, b, storage, logical.ReadOperation, "cert/ca_chain", nil)
	bundle, _ := resp.Data["certificate"].(string)
	count := 0
	for len(bundle) > 0 {
		block, rest := pem.Decode([]byte(bundle))
		if block == nil || block.Type != "CERTIFICATE" {
			t.Fatal("invalid PEM certificate chain")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			t.Fatal(err)
		}
		count++
		bundle = string(rest)
	}
	if count == 0 {
		t.Fatal("empty certificate chain")
	}
	t.Logf("Read %d CA certificate(s) through the Vault backend and OT PKI ConnectRPC", count)
}

func testBackend(t *testing.T) (logical.Backend, logical.Storage) {
	t.Helper()
	storage := &logical.InmemStorage{}
	cfg := logical.TestBackendConfig()
	cfg.StorageView = storage
	b, err := Factory(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Cleanup(context.Background()) })
	return b, storage
}

func request(t *testing.T, b logical.Backend, storage logical.Storage, op logical.Operation, path string, data map[string]any) *logical.Response {
	t.Helper()
	resp, err := b.HandleRequest(t.Context(), &logical.Request{Operation: op, Path: path, Storage: storage, Data: data})
	if err != nil {
		t.Fatal(err)
	}
	if resp != nil && resp.IsError() {
		t.Fatalf("%s: %v", path, resp.Error())
	}
	return resp
}
