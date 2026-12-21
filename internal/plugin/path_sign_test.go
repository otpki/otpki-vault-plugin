package plugin

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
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

func TestPathSign(t *testing.T) {
	issued, key := certificateMaterial(t)
	pending := errors.New("OT PKI did not issue a certificate (request_id=\"pending-1\"); use profiles that allow immediate issuance")
	for _, tc := range []struct {
		name        string
		template    x509.CertificateRequest
		data        map[string]any
		result      *otpki.IssuedCertificate
		clientError error
		wantError   string
		want        otpki.IssueRequest
	}{
		{name: "minimal", data: map[string]any{}, want: issueRequest(), result: issued},
		{
			name: "complex",
			template: x509.CertificateRequest{
				Subject:        pkix.Name{CommonName: "service.example.com", Organization: []string{"Example"}, OrganizationalUnit: []string{"Engineering"}, Country: []string{"US"}, Province: []string{"MA"}, Locality: []string{"Boston"}, StreetAddress: []string{"1 Main St"}, PostalCode: []string{"02101"}, SerialNumber: "device-123"},
				DNSNames:       []string{"service.example.com", "other.example.com"},
				EmailAddresses: []string{"admin@example.com"},
				IPAddresses:    []net.IP{net.ParseIP("192.0.2.1")},
				URIs:           []*url.URL{{Scheme: "spiffe", Host: "example.com", Path: "/service"}},
			},
			data:   map[string]any{"ttl": "2h"},
			result: issued,
			want: otpki.IssueRequest{
				KeyType: "ec", KeyBits: 256,
				CertificateAuthorityID: testCAID, EndEntityProfileID: testEEProfileID, CertificateProfileID: testCertProfileID,
				CommonName: "service.example.com", DNSNames: []string{"service.example.com", "other.example.com"}, TTL: 2 * time.Hour,
			},
		},
		{name: "bad request", data: map[string]any{"csr": "invalid"}, wantError: "csr"},
		{name: "pending", data: map[string]any{}, want: issueRequest(), clientError: pending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, storage, client := testBackend(t)
			configure(t, b, storage)
			if tc.wantError != "" {
				badRequest(t, b, storage, logical.UpdateOperation, "sign/service", tc.data, tc.wantError)
				return
			}
			der, err := x509.CreateCertificateRequest(rand.Reader, &tc.template, key)
			require.NoError(t, err)
			csr, err := x509.ParseCertificateRequest(der)
			require.NoError(t, err)
			tc.data["csr"] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
			client.EXPECT().Sign(gomock.Any(), tc.want, csr).Return(tc.result, tc.clientError)
			resp, err := b.HandleRequest(t.Context(), &logical.Request{Operation: logical.UpdateOperation, Path: "sign/service", Storage: storage, Data: tc.data})
			if tc.clientError != nil {
				require.ErrorIs(t, err, tc.clientError)
				assert.Nil(t, resp)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.False(t, resp.IsError(), "%v", resp.Error())
			assert.Equal(t, issued.Certificate, resp.Data["certificate"])
			assert.Equal(t, issued.SerialNumber, resp.Data["serial_number"])
			assert.NotContains(t, resp.Data, "private_key")
		})
	}
}
