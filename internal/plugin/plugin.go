package plugin

import (
	"context"
	"sync"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/otpki"
)

// Factory constructs a separate secrets backend for each Vault mount.
func Factory(ctx context.Context, c *logical.BackendConfig) (logical.Backend, error) {
	b := newBackend()
	if err := b.Setup(ctx, c); err != nil {
		return nil, err
	}
	return b, nil
}

type backend struct {
	*framework.Backend
	mu           sync.Mutex
	client       *otpki.Client
	clientConfig otpki.Config
}

// newBackend constructs the OT PKI secrets engine. Setup is performed by Factory.
func newBackend() *backend {
	b := &backend{}
	b.Backend = &framework.Backend{
		BackendType:  logical.TypeLogical,
		Help:         "Fetch an X.509 CA certificate chain from OT PKI.",
		PathsSpecial: &logical.Paths{SealWrapStorage: []string{"config"}},
		Clean: func(context.Context) {
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.client != nil {
				b.client.Close()
				b.client = nil
			}
		},
	}
	b.Paths = []*framework.Path{b.pathConfig(), b.pathCAChain()}
	return b
}

func (b *backend) getClient(ctx context.Context, cfg otpki.Config) (*otpki.Client, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client != nil && b.clientConfig == cfg {
		return b.client, nil
	}
	client, err := otpki.NewClient(context.WithoutCancel(ctx), cfg)
	if err != nil {
		return nil, err
	}
	if b.client != nil {
		b.client.Close()
	}
	b.client, b.clientConfig = client, cfg
	return client, nil
}
