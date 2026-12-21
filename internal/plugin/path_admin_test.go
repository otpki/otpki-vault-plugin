package plugin

import (
	"context"
	"errors"
	"testing"

	"github.com/otpki/otpki-vault/internal/plugin/store"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListRoles(t *testing.T) {
	b, storage := testBackend(t)
	for _, name := range []string{"service", "other"} {
		request(t, b, storage, logical.UpdateOperation, "roles/"+name, map[string]any{
			"end_entity_profile_id": testCAID, "certificate_profile_id": testCAID,
		})
	}
	for _, path := range []string{"roles", "roles/"} {
		resp := request(t, b, storage, logical.ListOperation, path, nil)
		require.NotNil(t, resp)
		assert.ElementsMatch(t, []string{"service", "other"}, resp.Data["keys"])
	}
	request(t, b, storage, logical.DeleteOperation, "roles/other", nil)
	resp := request(t, b, storage, logical.ListOperation, "roles", nil)
	assert.Equal(t, []string{"service"}, resp.Data["keys"])
}

func TestAnyRoleCannotIssue(t *testing.T) {
	b, storage := testBackend(t)
	request(t, b, storage, logical.UpdateOperation, "config", map[string]any{
		"endpoint": "https://otpki.example.com", "token_url": "https://auth.example.com/token",
		"client_id": "vault", "client_secret": "test-secret", "certificate_authority_id": testCAID,
	})
	request(t, b, storage, logical.UpdateOperation, "roles/signer", map[string]any{
		"end_entity_profile_id": testCAID, "certificate_profile_id": testCAID, "key_type": "any",
	})
	resp, err := b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.UpdateOperation, Path: "issue/signer", Storage: storage,
		Data: map[string]any{"common_name": "service.example.com"},
	})
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.True(t, resp.IsError())
	assert.Contains(t, resp.Error().Error(), "sign")
}

type deleteErrorStorage struct {
	logical.Storage
	err error
}

func (s deleteErrorStorage) Delete(context.Context, string) error { return s.err }

func TestDeleteConfig(t *testing.T) {
	logicalBackend, storage := testBackend(t)
	b, ok := logicalBackend.(*backend)
	require.True(t, ok)
	request(t, b, storage, logical.UpdateOperation, "config", map[string]any{
		"endpoint": "https://otpki.example.com", "token_url": "https://auth.example.com/token",
		"client_id": "vault", "client_secret": "test-secret", "certificate_authority_id": testCAID,
	})
	cfg, err := store.LoadConfig(t.Context(), storage)
	require.NoError(t, err)
	client, err := b.clients.Get(t.Context(), *cfg)
	require.NoError(t, err)
	wantErr := errors.New("storage unavailable")
	_, err = b.HandleRequest(t.Context(), &logical.Request{
		Operation: logical.DeleteOperation, Path: "config",
		Storage: deleteErrorStorage{Storage: storage, err: wantErr},
	})
	require.ErrorIs(t, err, wantErr)
	cached, err := b.clients.Get(t.Context(), *cfg)
	require.NoError(t, err)
	assert.Same(t, client, cached)
	request(t, b, storage, logical.DeleteOperation, "config", nil)
	replacement, err := b.clients.Get(t.Context(), *cfg)
	require.NoError(t, err)
	assert.NotSame(t, client, replacement)
	assert.Nil(t, request(t, b, storage, logical.ReadOperation, "config", nil))
	request(t, b, storage, logical.DeleteOperation, "config", nil)
}
