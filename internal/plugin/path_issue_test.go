package plugin

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/plugin/otpki"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestPathIssue(t *testing.T) {
	issued, key := certificateMaterial(t)
	ecKeyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	ecKeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecKeyDER}))
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	pkcs8PEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	certificateBlock, _ := pem.Decode([]byte(issued.Certificate))
	caBlock, _ := pem.Decode([]byte(issued.CAChain[0]))
	pending := errors.New("OTPKI did not issue a certificate (request_id=\"pending-1\"); use profiles that allow immediate issuance")
	minimalRequest := issueRequest()
	minimalRequest.OtherSANs = map[string][]string{}
	for _, tc := range []struct {
		name            string
		data            map[string]any
		wantRequest     otpki.IssueRequest
		wantCertificate string
		wantPrivateKey  string
		wantChain       []string
		result          *otpki.IssuedCertificate
		clientError     error
		wantError       string
	}{
		{
			name:            "minimal",
			data:            map[string]any{},
			wantRequest:     minimalRequest,
			wantCertificate: issued.Certificate,
			wantPrivateKey:  pkcs8PEM,
			wantChain:       issued.CAChain,
			result:          issued,
		},
		{
			name:            "der with pkcs8 private key",
			data:            map[string]any{"format": "der", "private_key_format": "pkcs8"},
			wantRequest:     minimalRequest,
			wantCertificate: base64.StdEncoding.EncodeToString(certificateBlock.Bytes),
			wantPrivateKey:  pkcs8PEM,
			wantChain:       []string{base64.StdEncoding.EncodeToString(caBlock.Bytes)},
			result:          issued,
		},
		{
			name: "complex",
			data: map[string]any{
				"common_name": "service.example.com", "alt_names": "service.example.com,admin@example.com", "ip_sans": "192.0.2.1,2001:db8::1",
				"uri_sans": "spiffe://example.com/service", "other_sans": "1.2.3.4;UTF8:custom", "exclude_cn_from_sans": true,
				"organization": "Example", "ou": "Engineering", "country": "US", "locality": "Boston", "province": "MA",
				"street_address": "1 Main St", "postal_code": "02101", "serial_number": "device-123", "ttl": "2h",
				"format": "pem_bundle", "private_key_format": "der", "remove_roots_from_chain": true,
			},
			wantRequest: otpki.IssueRequest{
				KeyType: "ec", KeyBits: 256,
				CertificateAuthorityID: testCAID, EndEntityProfileID: testEEProfileID, CertificateProfileID: testCertProfileID,
				CommonName:     "service.example.com",
				Subject:        pkix.Name{Organization: []string{"Example"}, OrganizationalUnit: []string{"Engineering"}, Country: []string{"US"}, Locality: []string{"Boston"}, Province: []string{"MA"}, StreetAddress: []string{"1 Main St"}, PostalCode: []string{"02101"}, SerialNumber: "device-123"},
				DNSNames:       []string{"service.example.com"},
				EmailAddresses: []string{"admin@example.com"},
				IPAddresses:    []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")},
				URIs:           []*url.URL{{Scheme: "spiffe", Host: "example.com", Path: "/service"}},
				OtherSANs:      map[string][]string{"1.2.3.4": {"custom"}},
				TTL:            2 * time.Hour,
			},
			wantCertificate: ecKeyPEM + issued.Certificate,
			wantPrivateKey:  ecKeyPEM,
			wantChain:       []string{},
			result:          issued,
		},
		{name: "bad request", data: map[string]any{"ttl": "-1h"}, wantError: "ttl"},
		{name: "pending", wantRequest: minimalRequest, clientError: pending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, storage, client := testBackend(t)
			configure(t, b, storage)
			if tc.wantError != "" {
				badRequest(t, b, storage, logical.UpdateOperation, "issue/service", tc.data, tc.wantError)
				return
			}
			client.EXPECT().Issue(gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, got otpki.IssueRequest) (*otpki.IssuedCertificate, error) {
				assert.Equal(t, tc.wantRequest.KeyConfig, got.KeyConfig)
				assert.Equal(t, tc.wantRequest.CertificateAuthorityID, got.CertificateAuthorityID)
				assert.Equal(t, tc.wantRequest.EndEntityProfileID, got.EndEntityProfileID)
				assert.Equal(t, tc.wantRequest.CertificateProfileID, got.CertificateProfileID)
				assert.Equal(t, tc.wantRequest.CommonName, got.CommonName)
				assert.Equal(t, tc.wantRequest.Subject.String(), got.Subject.String())
				assert.Equal(t, tc.wantRequest.DNSNames, got.DNSNames)
				assert.Equal(t, tc.wantRequest.EmailAddresses, got.EmailAddresses)
				assert.Equal(t, tc.wantRequest.IPAddresses, got.IPAddresses)
				assert.Equal(t, tc.wantRequest.URIs, got.URIs)
				assert.Equal(t, tc.wantRequest.OtherSANs, got.OtherSANs)
				assert.Equal(t, tc.wantRequest.TTL, got.TTL)
				return tc.result, tc.clientError
			})
			resp, err := b.HandleRequest(t.Context(), &logical.Request{Operation: logical.UpdateOperation, Path: "issue/service", Storage: storage, Data: tc.data})
			if tc.clientError != nil {
				require.ErrorIs(t, err, tc.clientError)
				assert.Nil(t, resp)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.False(t, resp.IsError(), "%v", resp.Error())
			assert.Equal(t, issued.SerialNumber, resp.Data["serial_number"])
			assert.Equal(t, tc.wantCertificate, resp.Data["certificate"])
			assert.Equal(t, tc.wantPrivateKey, resp.Data["private_key"])
			assert.Equal(t, tc.wantChain, resp.Data["ca_chain"])
		})
	}
}
