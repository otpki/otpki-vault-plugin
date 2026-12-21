package plugin

import (
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/plugin/store"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPathConfig(t *testing.T) {
	for _, tc := range []struct {
		name           string
		data           map[string]any
		wantError      string
		wantSkipVerify bool
	}{
		{name: "minimal", data: configData()},
		{
			name: "complex",
			data: map[string]any{
				"endpoint": "https://otpki.example.com/api", "token_url": "https://auth.example.com/oauth/token",
				"client_id": "vault", "client_secret": "test-secret", "certificate_authority_id": testCAID,
				"tls_skip_verify": true,
			},
			wantSkipVerify: true,
		},
		{name: "bad request", data: map[string]any{"endpoint": "http://otpki.example.com", "token_url": "https://auth.example.com/token", "client_id": "vault", "client_secret": "test-secret", "certificate_authority_id": testCAID}, wantError: "endpoint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, storage, client := testBackend(t)
			if tc.wantError != "" {
				badRequest(t, b, storage, logical.UpdateOperation, "config", tc.data, tc.wantError)
				return
			}
			request(t, b, storage, logical.UpdateOperation, "config", tc.data)
			resp := request(t, b, storage, logical.ReadOperation, "config", nil)
			require.NotNil(t, resp)
			assert.Equal(t, tc.data["endpoint"], resp.Data["endpoint"])
			assert.Equal(t, tc.wantSkipVerify, resp.Data["tls_skip_verify"])
			assert.NotContains(t, resp.Data, "client_secret")
			cfg, err := store.LoadConfig(t.Context(), storage)
			require.NoError(t, err)
			require.NotNil(t, cfg)
			assert.Equal(t, tc.data["client_secret"], cfg.ClientSecret)
			client.EXPECT().Close()
			request(t, b, storage, logical.DeleteOperation, "config", nil)
			assert.Nil(t, request(t, b, storage, logical.ReadOperation, "config", nil))
		})
	}
}
