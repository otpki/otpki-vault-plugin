package plugin

import (
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestPathRevoke(t *testing.T) {
	for _, tc := range []struct {
		name, serial string
		serialBytes  []byte
		jobs         []string
		wantError    string
	}{
		{name: "minimal pending", serial: "2a", serialBytes: []byte{0x2a}, jobs: []string{"job-1"}},
		{name: "complex", serial: " 01:23-ab:cd ", serialBytes: []byte{0x01, 0x23, 0xab, 0xcd}, jobs: []string{"job-1", "job-2"}},
		{name: "bad request", serial: "invalid", wantError: "serial_number"},
		{name: "negative serial", serial: " -2a ", wantError: "serial_number"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, storage, client := testBackend(t)
			if tc.wantError != "" {
				badRequest(t, b, storage, logical.UpdateOperation, "revoke", map[string]any{"serial_number": tc.serial}, tc.wantError)
				return
			}
			request(t, b, storage, logical.UpdateOperation, "config", configData())
			client.EXPECT().Revoke(gomock.Any(), testCAID, tc.serialBytes, 0).Return(tc.jobs, nil)
			resp := request(t, b, storage, logical.UpdateOperation, "revoke", map[string]any{"serial_number": tc.serial})
			require.NotNil(t, resp)
			assert.Equal(t, "pending", resp.Data["state"])
			assert.Equal(t, tc.jobs, resp.Data["work_item_ids"])
			assert.NotEmpty(t, resp.Warnings)
		})
	}
}
