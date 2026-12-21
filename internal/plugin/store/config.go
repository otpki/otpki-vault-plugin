package store

import (
	"context"
	"fmt"

	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/plugin/otpki"
)

// LoadConfig reads the mount configuration.
func LoadConfig(ctx context.Context, storage logical.Storage) (*otpki.Config, error) {
	entry, err := storage.Get(ctx, "config")
	if err != nil || entry == nil {
		return nil, err
	}
	var cfg otpki.Config
	if err := entry.DecodeJSON(&cfg); err != nil {
		return nil, fmt.Errorf("decode OT PKI configuration: %w", err)
	}
	return &cfg, nil
}
