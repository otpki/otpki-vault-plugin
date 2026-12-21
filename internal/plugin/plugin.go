package plugin

import (
	"context"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/otpki/otpki-vault/internal/plugin/otpki"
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
	clients interface {
		Get(context.Context, otpki.Config) (otpki.API, error)
		Close()
	}
}

// newBackend constructs the OT PKI secrets engine. Setup is performed by Factory.
func newBackend() *backend {
	b := &backend{clients: &otpki.Cache{}}
	b.Backend = &framework.Backend{
		BackendType:  logical.TypeLogical,
		Help:         "Issue X.509 certificates and fetch the CA chain from OT PKI.",
		PathsSpecial: &logical.Paths{SealWrapStorage: []string{"config"}},
		Clean: func(context.Context) {
			b.clients.Close()
		},
	}
	b.Paths = []*framework.Path{b.pathConfig(), b.pathCAChain(), b.pathRoleList(), b.pathRole(), b.pathIssue(), b.pathSign(), b.pathRevoke()}
	return b
}
