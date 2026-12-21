package integration_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otpki/otpki-vault/test/integration"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type vaultHarness struct {
	address, token string
	client         *http.Client
}

func (v vaultHarness) request(t *testing.T, method, path string, data any, status int) []byte {
	t.Helper()
	var body bytes.Buffer
	if data != nil {
		require.NoError(t, json.NewEncoder(&body).Encode(data))
	}
	req, err := http.NewRequestWithContext(t.Context(), method, v.address+"/v1/"+path, &body)
	require.NoError(t, err)
	req.Header.Set("X-Vault-Token", v.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	result, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, status, resp.StatusCode, "%s %s: %s", method, path, result)
	if path == "otpki/ca_chain" && status == 200 {
		assert.Equal(t, "application/pem-certificate-chain", resp.Header.Get("Content-Type"))
	}
	return result
}

func (v vaultHarness) read(t *testing.T, path string) map[string]any {
	t.Helper()
	return responseData(t, v.request(t, "GET", path, nil, 200))
}

func (v vaultHarness) write(t *testing.T, path string, data any) {
	t.Helper()
	v.request(t, "POST", path, data, 204)
}

func responseData(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var resp struct{ Data map[string]any }
	require.NoError(t, json.Unmarshal(raw, &resp))
	return resp.Data
}

func startVault(t *testing.T) vaultHarness {
	t.Helper()
	vault, err := exec.LookPath("vault")
	require.NoError(t, err, "vault executable required on PATH")
	dir := t.TempDir()
	binary := filepath.Join(dir, "otpki-vault")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "../../cmd")
	out, err := build.CombinedOutput()
	require.NoError(t, err, "build: %s", out)
	content, err := os.ReadFile(binary)
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	_ = listener.Close()
	config := filepath.Join(dir, "vault.hcl")
	require.NoError(t, os.WriteFile(config, fmt.Appendf(nil, "plugin_directory = %q\ndisable_mlock = true\ndisable_clustering = true\n", dir), 0o600))
	logs, err := os.Create(filepath.Join(dir, "vault.log"))
	require.NoError(t, err)
	cmd := exec.Command(vault, "server", "-dev", "-dev-no-store-token", "-dev-root-token-id=integration-root", "-dev-listen-address="+address, "-config="+config)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "VAULT_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Stdout, cmd.Stderr = logs, logs
	t.Cleanup(func() { _ = logs.Close() })
	require.NoError(t, cmd.Start())
	done := make(chan struct{})
	var exitErr error
	go func() { exitErr = cmd.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
		if t.Failed() {
			out, _ := os.ReadFile(logs.Name())
			t.Logf("Vault logs:\n%s", out)
		}
	})
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	v := vaultHarness{"http://" + address, "integration-root", &http.Client{Transport: transport, Timeout: 5 * time.Second}}
	deadline := time.Now().Add(20 * time.Second)
	for {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, v.address+"/v1/sys/health", nil)
		resp, err := v.client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		select {
		case <-done:
			require.FailNow(t, "Vault exited", "%v", exitErr)
		default:
		}
		require.False(t, time.Now().After(deadline), "Vault readiness timed out")
		time.Sleep(50 * time.Millisecond)
	}
	v.write(t, "sys/plugins/catalog/secret/otpki", map[string]any{"sha256": fmt.Sprintf("%x", sha256.Sum256(content)), "command": "otpki-vault"})
	v.write(t, "sys/mounts/otpki", map[string]any{"type": "otpki"})
	return v
}

func TestVaultPlugin(t *testing.T) {
	if testing.Short() || os.Getenv("OTPKI_VAULT_INTEGRATION") != "1" {
		t.Skip("set OTPKI_VAULT_INTEGRATION=1 to run the compiled plugin in Vault")
	}
	mock := integration.NewOTPKIMock(t)
	v := startVault(t)
	role := map[string]any{"end_entity_profile_id": mock.EndEntityProfileID, "certificate_profile_id": mock.CertificateProfileID, "key_type": "ec", "key_bits": 256}
	t.Run("config", func(t *testing.T) {
		v.request(t, "GET", "otpki/config", nil, 404)
		bad := mock.Config()
		bad["endpoint"] = "http://invalid.example.com"
		v.request(t, "POST", "otpki/config", bad, 400)
		v.write(t, "otpki/config", mock.Config())
		got := v.read(t, "otpki/config")
		assert.NotContains(t, got, "client_secret", "secret exposed")
		for key, want := range mock.Config() {
			if key != "client_secret" {
				assert.Equal(t, fmt.Sprint(want), fmt.Sprint(got[key]), "config %s mismatch", key)
			}
		}
	})
	t.Run("roles", func(t *testing.T) {
		v.write(t, "otpki/roles/service", role)
		got := v.read(t, "otpki/roles/service")
		for key, want := range role {
			assert.Equal(t, fmt.Sprint(want), fmt.Sprint(got[key]), "role %s mismatch", key)
		}
		v.write(t, "otpki/roles/disposable", role)
		v.request(t, "DELETE", "otpki/roles/disposable", nil, 204)
		v.request(t, "GET", "otpki/roles/disposable", nil, 404)
		bad := map[string]any{"end_entity_profile_id": mock.EndEntityProfileID, "certificate_profile_id": mock.CertificateProfileID, "key_type": "ec", "key_bits": 2048}
		v.request(t, "POST", "otpki/roles/invalid", bad, 400)
	})
	checkChain := func(t *testing.T) {
		t.Helper()
		assert.Equal(t, strings.Join(mock.CAChain, ""), v.read(t, "otpki/cert/ca_chain")["certificate"], "chain mismatch")
	}
	t.Run("cert_ca_chain", checkChain)
	t.Run("ca_chain", func(t *testing.T) {
		assert.Equal(t, strings.Join(mock.CAChain, ""), string(v.request(t, "GET", "otpki/ca_chain", nil, 200)), "raw chain mismatch")
	})
	var csr string
	checkIssued := func(t *testing.T, raw []byte, signing bool) {
		t.Helper()
		var envelope struct {
			LeaseID       string `json:"lease_id"`
			Renewable     bool
			LeaseDuration int `json:"lease_duration"`
		}
		require.NoError(t, json.Unmarshal(raw, &envelope))
		assert.Empty(t, envelope.LeaseID)
		assert.False(t, envelope.Renewable)
		assert.Zero(t, envelope.LeaseDuration)
		data := responseData(t, raw)
		certPEM, _ := data["certificate"].(string)
		block, _ := pem.Decode([]byte(certPEM))
		require.NotNil(t, block, "missing certificate")
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		verifyChain(t, mock, cert)
		assert.Equal(t, "service.example.com", cert.Subject.CommonName)
		assert.Equal(t, []string{"service.example.com"}, cert.DNSNames)
		assert.Equal(t, cert.SerialNumber.Text(16), data["serial_number"])
		assert.Equal(t, float64(cert.NotAfter.Unix()), data["expiration"])
		chain, _ := data["ca_chain"].([]any)
		assert.Equal(t, []any{mock.CAChain[0], mock.CAChain[1]}, chain)
		if signing {
			assert.NotContains(t, data, "private_key", "sign returned key")
			request, _ := pem.Decode([]byte(csr))
			parsed, err := x509.ParseCertificateRequest(request.Bytes)
			require.NoError(t, err)
			assert.Equal(t, parsed.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo, "CSR public key mismatch")
		} else {
			key, _ := data["private_key"].(string)
			_, err := tls.X509KeyPair([]byte(certPEM), []byte(key))
			require.NoError(t, err)
			// Reuse the caller-held key to create the signing request.
			keyBlock, _ := pem.Decode([]byte(key))
			private, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
			require.NoError(t, err)
			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: cert.Subject, DNSNames: cert.DNSNames}, private)
			require.NoError(t, err)
			csr = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
		}
	}
	issue := map[string]any{"common_name": "service.example.com", "alt_names": "service.example.com", "ttl": "2h"}
	t.Run("issue", func(t *testing.T) { checkIssued(t, v.request(t, "POST", "otpki/issue/service", issue, 200), false) })
	sign := func(t *testing.T) {
		t.Helper()
		checkIssued(t, v.request(t, "POST", "otpki/sign/service", map[string]any{"csr": csr}, 200), true)
	}
	t.Run("sign", sign)
	t.Run("revoke", func(t *testing.T) {
		issued := responseData(t, v.request(t, "POST", "otpki/issue/service", issue, 200))
		raw := v.request(t, "POST", "otpki/revoke", map[string]any{"serial_number": issued["serial_number"]}, 200)
		data := responseData(t, raw)
		assert.Equal(t, "pending", data["state"], "expected pending revocation state")
		for _, field := range []string{"revocation_time", "revocation_time_rfc3339"} {
			assert.NotContains(t, data, field, "pending response contains %s", field)
		}
		var envelope struct {
			Warnings []string `json:"warnings"`
		}
		require.NoError(t, json.Unmarshal(raw, &envelope))
		assert.Equal(t, []string{"Revocation is pending approval on OTPKI"}, envelope.Warnings)
		jobs, _ := data["work_item_ids"].([]any)
		assert.Len(t, jobs, 1, "missing revocation work item")
		requests := mock.Revocations()
		if assert.Len(t, requests, 1) {
			assert.Len(t, requests[0].GetCertificateIds(), 1)
			assert.Equal(t, "0", requests[0].GetRevocationReasonCode())
		}
		for _, serial := range []string{"", "0", "xyz", "+01"} {
			v.request(t, "POST", "otpki/revoke", map[string]any{"serial_number": serial}, 400)
		}
		v.request(t, "POST", "otpki/revoke", map[string]any{"serial_number": "01"}, 500)
		foreign := mock.Config()
		foreign["certificate_authority_id"] = "a3980a5f-a9d9-4220-9a9b-e2c3c5864510"
		v.write(t, "otpki/config", foreign)
		v.request(t, "POST", "otpki/revoke", map[string]any{"serial_number": issued["serial_number"]}, 500)
		v.write(t, "otpki/config", mock.Config())

		assert.Len(t, mock.Revocations(), 1, "invalid serial reached revocation")
	})

	t.Run("invalid_requests", func(t *testing.T) {
		before := len(mock.Enrollments())
		v.request(t, "POST", "otpki/sign/service", map[string]any{"csr": "invalid"}, 400)
		v.request(t, "POST", "otpki/issue/missing", issue, 400)
		v.request(t, "POST", "otpki/issue/service", map[string]any{"common_name": "service.example.com", "ttl": "-1h"}, 400)
		assert.Len(t, mock.Enrollments(), before, "invalid request reached enrollment")
	})
	t.Run("reload", func(t *testing.T) {
		v.request(t, "POST", "sys/plugins/reload/backend", map[string]any{"plugin": "otpki"}, 200)
		checkChain(t)
		sign(t)
	})
	t.Run("acl", func(t *testing.T) {
		v.write(t, "sys/policies/acl/signer", map[string]any{"policy": `path "otpki/sign/service" { capabilities = ["update"] }`})
		raw := v.request(t, "POST", "auth/token/create", map[string]any{"policies": []string{"signer"}, "no_default_policy": true}, 200)
		var token struct {
			Auth struct {
				ClientToken string `json:"client_token"`
			}
		}
		require.NoError(t, json.Unmarshal(raw, &token))
		restricted := v
		restricted.token = token.Auth.ClientToken
		restricted.request(t, "POST", "otpki/sign/service", map[string]any{"csr": csr}, 200)
		restricted.request(t, "POST", "otpki/sign/other", map[string]any{"csr": csr}, 403)
		restricted.request(t, "POST", "otpki/revoke", map[string]any{"serial_number": "01"}, 403)
		restricted.request(t, "POST", "otpki/config", mock.Config(), 403)
		restricted.request(t, "POST", "otpki/roles/service", role, 403)
	})
	t.Run("mount_isolation", func(t *testing.T) {
		other := integration.NewOTPKIMock(t)
		v.write(t, "sys/mounts/other", map[string]any{"type": "otpki"})
		v.write(t, "other/config", other.Config())
		assert.Equal(t, strings.Join(other.CAChain, ""), v.read(t, "other/cert/ca_chain")["certificate"], "second mount chain mismatch")
		v.request(t, "GET", "other/roles/service", nil, 404)
		checkChain(t)
	})
}
