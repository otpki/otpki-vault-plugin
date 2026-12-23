package plugin

import (
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPathRole(t *testing.T) {
	for _, tc := range []struct {
		name             string
		data             map[string]any
		wantError        string
		wantBits         int
		wantParameterSet string
	}{
		{name: "minimal", data: roleData(), wantBits: 2048},
		{
			name: "complex",
			data: map[string]any{
				"end_entity_profile_id": testEEProfileID, "certificate_profile_id": testCertProfileID,
				"key_type": "rsa", "key_bits": 3072, "parameter_set": "ml-dsa-87",
			},
			wantBits: 3072,
		},
		{
			name: "ed25519 ignores unrelated key settings",
			data: map[string]any{
				"end_entity_profile_id": testEEProfileID, "certificate_profile_id": testCertProfileID,
				"key_type": "ed25519", "key_bits": 4096, "parameter_set": "ml-dsa-87",
			},
		},
		{
			name: "ml-dsa defaults",
			data: map[string]any{
				"end_entity_profile_id": testEEProfileID, "certificate_profile_id": testCertProfileID,
				"key_type": "ml-dsa", "key_bits": 4096,
			},
			wantParameterSet: "ml-dsa-44",
		},
		{name: "bad request", data: map[string]any{"end_entity_profile_id": "invalid", "certificate_profile_id": testCertProfileID}, wantError: "end_entity_profile_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, storage, _ := testBackend(t)
			if tc.wantError != "" {
				badRequest(t, b, storage, logical.UpdateOperation, "roles/service", tc.data, tc.wantError)
				return
			}
			request(t, b, storage, logical.UpdateOperation, "roles/service", tc.data)
			resp := request(t, b, storage, logical.ReadOperation, "roles/service", nil)
			require.NotNil(t, resp)
			assert.Equal(t, testEEProfileID, resp.Data["end_entity_profile_id"])
			assert.Equal(t, tc.wantBits, resp.Data["key_bits"])
			assert.Equal(t, tc.wantParameterSet, resp.Data["parameter_set"])
			request(t, b, storage, logical.DeleteOperation, "roles/service", nil)
			assert.Nil(t, request(t, b, storage, logical.ReadOperation, "roles/service", nil))
		})
	}
}
