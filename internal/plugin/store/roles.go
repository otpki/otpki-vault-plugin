package store

import (
	"context"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/plugin/otpki"
)

type Role struct {
	EndEntityProfileID   string `json:"end_entity_profile_id"`
	CertificateProfileID string `json:"certificate_profile_id"`
	otpki.KeyConfig
}

func LoadRole(ctx context.Context, storage logical.Storage, name string) (*Role, error) {
	entry, err := storage.Get(ctx, "roles/"+name)
	if err != nil || entry == nil {
		return nil, err
	}
	var role Role
	if err := entry.DecodeJSON(&role); err != nil {
		return nil, err
	}
	return &role, nil
}
