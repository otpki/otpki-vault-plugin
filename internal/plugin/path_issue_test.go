package plugin

import (
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIssueRejectsInvalidFields(t *testing.T) {
	b, storage := testBackend(t)
	for _, tc := range []struct {
		field string
		value any
	}{
		{"ip_sans", "192.0.2.999"},
		{"uri_sans", "/relative/path"},
		{"alt_names", "user@@example.com"},
		{"other_sans", "1.2.3;IA5:value"},
		{"other_sans", "3.2.3;UTF8:value"},
		{"not_after", "2020-01-01T00:00:00Z"},
		{"not_after", "tomorrow"},
		{"ttl", "-1h"},
		{"format", "unknown"},
		{"private_key_format", "unknown"},
		{"exclude_cn_from_sans", []string{"invalid"}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			resp, err := b.HandleRequest(t.Context(), &logical.Request{
				Operation: logical.UpdateOperation, Path: "issue/service", Storage: storage,
				Data: map[string]any{"common_name": "service.example.com", tc.field: tc.value},
			})
			require.NoError(t, err)
			require.NotNil(t, resp)
			require.True(t, resp.IsError())
			assert.Contains(t, resp.Error().Error(), tc.field)
		})
	}
	resp, err := b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.UpdateOperation, Path: "issue/service", Storage: storage,
		Data: map[string]any{"ttl": "1h", "not_after": "2099-01-01T00:00:00Z"},
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.ErrorContains(t, resp.Error(), "mutually exclusive")
}
