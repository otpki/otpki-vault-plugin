package integration_test

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/helper/certutil"
	"github.com/otpki/otpki-vault/test/integration"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVaultPlugin(t *testing.T) {
	if testing.Short() || os.Getenv("OTPKI_VAULT_INTEGRATION") != "1" {
		t.Skip("set OTPKI_VAULT_INTEGRATION=1 to run the compiled plugin in Vault")
	}
	mock := integration.NewOTPKIMock(t)
	v := startVault(t)
	role := roleData(mock, "ec")
	role["key_bits"] = 256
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
				assert.Equal(t, want, got[key], "config %s mismatch", key)
			}
		}
	})
	v.write(t, "otpki/config", mock.Config())

	t.Run("roles", func(t *testing.T) {
		v.write(t, "otpki/roles/service", role)
		got := v.read(t, "otpki/roles/service")
		for key, want := range role {
			assert.EqualValues(t, want, got[key], "role %s mismatch", key)
		}
		v.write(t, "otpki/roles/disposable", role)
		v.request(t, "DELETE", "otpki/roles/disposable", nil, 204)
		v.request(t, "GET", "otpki/roles/disposable", nil, 404)
		bad := roleData(mock, "ec")
		bad["key_bits"] = 2048
		v.request(t, "POST", "otpki/roles/invalid", bad, 400)
	})
	v.write(t, "otpki/roles/service", role)
	_, csrDER := certificateRequest(t)
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))

	checkChain := func(t *testing.T) {
		t.Helper()
		assert.Equal(t, strings.Join(mock.CAChain, ""), v.read(t, "otpki/cert/ca_chain")["certificate"], "chain mismatch")
	}
	t.Run("cert_ca_chain", checkChain)
	t.Run("ca_chain", func(t *testing.T) {
		assert.Equal(t, strings.Join(mock.CAChain, ""), string(v.request(t, "GET", "otpki/ca_chain", nil, 200)), "raw chain mismatch")
	})
	issue := map[string]any{"common_name": "service.example.com", "alt_names": "service.example.com", "ttl": "2h"}
	t.Run("issue", func(t *testing.T) {
		checkIssued(t, mock, v.request(t, "POST", "otpki/issue/service", issue, 200), "")
	})
	sign := func(t *testing.T) {
		t.Helper()
		checkIssued(t, mock, v.request(t, "POST", "otpki/sign/service", map[string]any{"csr": csr}, 200), csr)
	}
	t.Run("sign", sign)
	t.Run("revoke", func(t *testing.T) {
		issued := responseData(t, v.request(t, "POST", "otpki/issue/service", issue, 200))
		raw := v.request(t, "POST", "otpki/revoke", map[string]any{"serial_number": issued["serial_number"], "revocation_reason": 1}, 200)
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
			assert.Equal(t, "1", requests[0].GetRevocationReasonCode())
		}
		for _, serial := range []string{"", "0", "xyz", "+01", "-01"} {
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
		key, _ := certificateRequest(t)
		sans, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true}})
		require.NoError(t, err)
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			ExtraExtensions: []pkix.Extension{{Id: certutil.OidExtensionSubjectAltName, Value: sans}},
		}, key)
		require.NoError(t, err)
		malformed := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
		v.request(t, "POST", "otpki/sign/service", map[string]any{"csr": malformed}, 400)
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
