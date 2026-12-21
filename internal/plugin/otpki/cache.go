package otpki

import (
	"context"
	"sync"
)

// Cache owns the OT PKI client for a mount. Its zero value is ready for use.
type Cache struct {
	mu     sync.Mutex
	client API
	config Config
}

// Close discards the cached client and configuration.
func (c *Cache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client != nil {
		c.client.Close()
		c.client = nil
	}
	c.config = Config{}
}

// Get reuses a client while the mount configuration is unchanged.
func (c *Cache) Get(ctx context.Context, cfg Config) (API, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client != nil && c.config == cfg {
		return c.client, nil
	}
	client, err := NewClient(context.WithoutCancel(ctx), cfg)
	if err != nil {
		return nil, err
	}
	if c.client != nil {
		c.client.Close()
	}
	c.client, c.config = client, cfg
	return client, nil
}
