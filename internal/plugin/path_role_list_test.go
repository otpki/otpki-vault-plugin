package plugin

import (
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPathRoleList(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		roles      []string
		operation  logical.Operation
		wantError  error
	}{
		{name: "minimal", path: "roles", roles: []string{"service"}, operation: logical.ListOperation},
		{name: "complex", path: "roles/", roles: []string{"service", "other", "signer"}, operation: logical.ListOperation},
		{name: "bad request", path: "roles", operation: logical.UpdateOperation, wantError: logical.ErrUnsupportedOperation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, storage, _ := testBackend(t)
			for _, name := range tc.roles {
				request(t, b, storage, logical.UpdateOperation, "roles/"+name, roleData())
			}
			resp, err := b.HandleRequest(t.Context(), &logical.Request{Operation: tc.operation, Path: tc.path, Storage: storage})
			if tc.wantError != nil {
				require.ErrorIs(t, err, tc.wantError)
				assert.Nil(t, resp)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, resp)
			assert.ElementsMatch(t, tc.roles, resp.Data["keys"])
		})
	}
}
