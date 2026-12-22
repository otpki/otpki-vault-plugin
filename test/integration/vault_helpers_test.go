package integration_test

import (
	"bytes"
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
	v := vaultHarness{
		address: "http://" + address,
		token:   "integration-root",
		client:  &http.Client{Transport: transport, Timeout: 5 * time.Second},
	}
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

func checkIssued(t *testing.T, mock *integration.OTPKIMock, raw []byte, csr string) {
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
	if csr != "" {
		assert.NotContains(t, data, "private_key", "sign returned key")
		request, _ := pem.Decode([]byte(csr))
		require.NotNil(t, request, "missing CSR")
		parsed, err := x509.ParseCertificateRequest(request.Bytes)
		require.NoError(t, err)
		assert.Equal(t, parsed.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo, "CSR public key mismatch")
	} else {
		key, _ := data["private_key"].(string)
		_, err := tls.X509KeyPair([]byte(certPEM), []byte(key))
		require.NoError(t, err)
	}
}
