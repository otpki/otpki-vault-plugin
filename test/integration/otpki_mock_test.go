package integration_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/helper/certutil"
	"github.com/hashicorp/vault/sdk/logical"
	providerx509 "github.com/otpki/otpki-vault/gen/otpki/public/plugin/certificate_authority/x509/v1"
	"github.com/otpki/otpki-vault/test/integration"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOTPKIMockIssueOptions(t *testing.T) {
	for _, format := range []string{"pem", "der", "pem_bundle"} {
		t.Run(format, func(t *testing.T) {
			mock := integration.NewOTPKIMock(t)
			b := testBackend(t)
			b.request(t, logical.UpdateOperation, "config", mock.Config())
			b.request(t, logical.UpdateOperation, "roles/options", roleData(mock, "ec"))
			notAfter := time.Now().Add(30 * time.Minute).UTC().Truncate(time.Second)
			data := map[string]any{
				"common_name": "cn.example.com", "alt_names": "service.example.com,test@example.com",
				"ip_sans": "192.0.2.1,2001:db8::1", "uri_sans": "spiffe://example.com/service",
				"other_sans":   "1.3.6.1.4.1.311.20.2.3;UTF8:user@example.com",
				"organization": []string{"Example", "Other"}, "ou": "Engineering", "country": "US",
				"locality": "Boston", "province": "MA", "street_address": "Main St", "postal_code": "02101",
				"serial_number": "device-123", "not_after": notAfter.Format(time.RFC3339),
				"format": format, "exclude_cn_from_sans": format == "pem", "remove_roots_from_chain": true,
			}
			if format == "der" {
				delete(data, "common_name")
				data["private_key_format"] = "der"
			}
			resp := b.request(t, logical.UpdateOperation, "issue/options", data)
			certValue, _ := resp.Data["certificate"].(string)
			keyValue, _ := resp.Data["private_key"].(string)
			var cert *x509.Certificate
			if format == "der" {
				der, err := base64.StdEncoding.DecodeString(certValue)
				require.NoError(t, err)
				cert, err = x509.ParseCertificate(der)
				require.NoError(t, err)
				keyDER, err := base64.StdEncoding.DecodeString(keyValue)
				require.NoError(t, err)
				key, err := x509.ParseECPrivateKey(keyDER)
				require.NoError(t, err)
				assert.True(t, key.PublicKey.Equal(cert.PublicKey))
				assert.Empty(t, cert.Subject.CommonName)
			} else {
				pair, err := tls.X509KeyPair([]byte(certValue), []byte(keyValue))
				require.NoError(t, err)
				cert = pair.Leaf
				if format == "pem_bundle" {
					assert.True(t, strings.HasPrefix(certValue, keyValue))
					assert.Len(t, pair.Certificate, 2)
				}
			}
			assert.Len(t, resp.Data["ca_chain"], 1)
			assert.NotEmpty(t, resp.Data["issuing_ca"])
			assert.ElementsMatch(t, []string{"Example", "Other"}, cert.Subject.Organization)
			assert.Equal(t, []string{"Engineering"}, cert.Subject.OrganizationalUnit)
			assert.Equal(t, "device-123", cert.Subject.SerialNumber)
			assert.Equal(t, []string{"test@example.com"}, cert.EmailAddresses)
			assert.Len(t, cert.IPAddresses, 2)
			require.Len(t, cert.URIs, 1)
			assert.Equal(t, "spiffe://example.com/service", cert.URIs[0].String())
			wantDNS := []string{"service.example.com"}
			if format == "pem_bundle" {
				wantDNS = append(wantDNS, "cn.example.com")
			}
			assert.ElementsMatch(t, wantDNS, cert.DNSNames)
			requests := mock.Enrollments()
			require.Len(t, requests, 1)
			enrollment := requests[0]
			assert.Equal(t, notAfter, enrollment.EndEntity.GetValidityEndDate().AsTime())
			csr, err := x509.ParseCertificateRequest(enrollment.Enrollment.Request.Data)
			require.NoError(t, err)
			require.NoError(t, csr.CheckSignature())
			others, err := certutil.GetOtherSANsFromX509Extensions(csr.Extensions)
			require.NoError(t, err)
			require.Len(t, others, 1)
			assert.Equal(t, "user@example.com", others[0].Value)
			config := &providerx509.EndEntityConfig{}
			require.NoError(t, enrollment.EndEntity.ProviderConfig.UnmarshalTo(config))
			assert.Len(t, config.SubjectAlternativeNameAttributes, len(wantDNS)+5)
		})
	}
}

func TestOTPKIMockPlugin(t *testing.T) {
	for _, keyType := range []string{"rsa", "ec", "ed25519"} {
		t.Run(keyType, func(t *testing.T) {
			mock := integration.NewOTPKIMock(t)
			b := testBackend(t)
			b.request(t, logical.UpdateOperation, "config", mock.Config())
			chain := b.request(t, logical.ReadOperation, "cert/ca_chain", nil)
			assert.Equal(t, strings.Join(mock.CAChain, ""), chain.Data["certificate"], "plugin did not receive the mock CA chain in issuer-to-root order")
			b.request(t, logical.UpdateOperation, "roles/"+keyType, roleData(mock, keyType))
			resp := b.request(t, logical.UpdateOperation, "issue/"+keyType, map[string]any{
				"common_name": "service.example.com", "alt_names": "service.example.com,www.example.com", "ttl": "2h",
			})
			certPEM, _ := resp.Data["certificate"].(string)
			keyPEM, _ := resp.Data["private_key"].(string)
			pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
			require.NoError(t, err)
			assert.Equal(t, "service.example.com", pair.Leaf.Subject.CommonName)
			assert.Equal(t, []string{"service.example.com", "www.example.com"}, pair.Leaf.DNSNames)
			delta := time.Until(pair.Leaf.NotAfter) - 2*time.Hour
			assert.GreaterOrEqual(t, delta, -10*time.Second, "mock did not honor requested TTL")
			assert.LessOrEqual(t, delta, time.Second, "mock did not honor requested TTL")
			verifyChain(t, mock, pair.Leaf)
			requests := mock.Enrollments()
			require.Len(t, requests, 1)
			requests[0].EndEntity.DisplayName = "changed"
			assert.Equal(t, "service.example.com", mock.Enrollments()[0].GetEndEntity().GetDisplayName(), "enrollment snapshots share mutable state")
		})
	}
	t.Run("sign", func(t *testing.T) {
		mock := integration.NewOTPKIMock(t)
		b := testBackend(t)
		b.request(t, logical.UpdateOperation, "config", mock.Config())
		b.request(t, logical.UpdateOperation, "roles/ec", roleData(mock, "ec"))
		key, csrDER := certificateRequest(t)
		resp := b.request(t, logical.UpdateOperation, "sign/ec", map[string]any{
			"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		})
		certPEM, _ := resp.Data["certificate"].(string)
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		require.NoError(t, err)
		pair, err := tls.X509KeyPair([]byte(certPEM), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
		require.NoError(t, err)
		csr, err := x509.ParseCertificateRequest(csrDER)
		require.NoError(t, err)
		assert.Equal(t, csr.RawSubject, pair.Leaf.RawSubject)
		assert.Equal(t, csr.DNSNames, pair.Leaf.DNSNames)
		assert.Equal(t, csr.EmailAddresses, pair.Leaf.EmailAddresses)
		if assert.Len(t, pair.Leaf.IPAddresses, 1) {
			assert.True(t, pair.Leaf.IPAddresses[0].Equal(csr.IPAddresses[0]))
		}
		assert.NotContains(t, resp.Data, "private_key", "sign response included a private key")
		verifyChain(t, mock, pair.Leaf)
		require.Len(t, mock.Enrollments(), 1)
	})
}

func TestOTPKIMockRejectsInvalidConfiguration(t *testing.T) {
	for _, tc := range []struct{ name, field, value string }{
		{"credentials", "client_secret", "incorrect"},
		{"ca", "certificate_authority_id", "a3980a5f-a9d9-4220-9a9b-e2c3c5864510"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := integration.NewOTPKIMock(t)
			b := testBackend(t)
			config := mock.Config()
			config[tc.field] = tc.value
			b.request(t, logical.UpdateOperation, "config", config)
			resp, err := b.backend.HandleRequest(t.Context(), &logical.Request{Operation: logical.ReadOperation, Path: "cert/ca_chain", Storage: b.storage})
			assert.True(t, err != nil || (resp != nil && resp.IsError()), "expected request to fail")
		})
	}
}
