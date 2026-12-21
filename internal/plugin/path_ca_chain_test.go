package plugin

import (
	"strings"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestPathCAChain(t *testing.T) {
	for _, tc := range []struct {
		name      string
		chain     []string
		wantError string
	}{
		{name: "minimal", chain: []string{"issuing-ca"}},
		{name: "complex", chain: []string{"issuing-ca", "intermediate-ca", "root-ca"}},
		{name: "bad request", wantError: "configure OT PKI"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, storage, client := testBackend(t)
			if tc.wantError != "" {
				badRequest(t, b, storage, logical.ReadOperation, "ca_chain", nil, tc.wantError)
				return
			}
			request(t, b, storage, logical.UpdateOperation, "config", configData())
			client.EXPECT().FetchCAChain(gomock.Any(), testCAID).Return(tc.chain, nil).Times(2)
			raw := request(t, b, storage, logical.ReadOperation, "ca_chain", nil)
			require.NotNil(t, raw)
			assert.Equal(t, []byte(strings.Join(tc.chain, "")), raw.Data[logical.HTTPRawBody])
			resp := request(t, b, storage, logical.ReadOperation, "cert/ca_chain", nil)
			require.NotNil(t, resp)
			assert.Equal(t, strings.Join(tc.chain, ""), resp.Data["certificate"])
		})
	}
}
